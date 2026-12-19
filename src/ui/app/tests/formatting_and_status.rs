use super::*;

#[::core::prelude::v1::test]
fn totp_detail_text_distinguishes_undecryptable_from_invalid_secret() {
    let reason = Some("TOTP シークレットを解釈できません".to_string());
    let undecryptable = totp_detail_text(
        crate::vault_sync::UNDECRYPTABLE_TOTP,
        "コード生成失敗".to_string(),
        reason.clone(),
    );
    assert!(undecryptable.contains("復号不可"), "{undecryptable}");
    assert!(!undecryptable.contains("不正"), "{undecryptable}");

    let invalid = totp_detail_text("not base32!", "コード生成失敗".to_string(), reason);
    assert!(invalid.contains("コード生成失敗"), "{invalid}");
    assert!(invalid.contains("不正"), "{invalid}");
    assert!(
        invalid.contains("TOTP シークレットを解釈できません"),
        "{invalid}"
    );
    assert!(!invalid.contains("復号不可"), "{invalid}");
    assert_ne!(undecryptable, invalid);

    // Successful codes and cached values are passed through unchanged.
    assert_eq!(
        totp_detail_text("JBSWY3DPEHPK3PXP", "123 456 (あと20秒)".to_string(), None),
        "123 456 (あと20秒)"
    );
}

#[::core::prelude::v1::test]
fn totp_copy_uses_the_detail_rows_invisible_secret_rule() {
    // A blank, whitespace-only and Unicode Cf-only secret all render as
    // "なし" in the detail row. The copy path must skip generation for the
    // same values instead of surfacing a bogus parse failure.
    for secret in ["", "  \t", "\u{200b}", "\u{202e}"] {
        assert!(is_visually_empty(secret), "precondition: {secret:?}");
        assert_eq!(
            totp_code_text(secret, |_| panic!("an absent secret must not be generated")),
            "なし",
            "{secret:?}"
        );
        for dirty in [false, true] {
            let status = totp_copy_absent_status_for(secret, dirty)
                .expect("an absent secret must be skipped on copy");
            assert_eq!(status, totp_copy_absent_status(dirty), "{secret:?}");
            assert!(status.contains("TOTP"), "{status}");
            assert!(status.contains("なし"), "{status}");
            assert_eq!(
                status.contains("[未保存の設定変更があります]"),
                dirty,
                "{status}"
            );
        }
    }

    // A visible secret stays a generation target in both marker states.
    for dirty in [false, true] {
        assert_eq!(totp_copy_absent_status_for("JBSWY3DPEHPK3PXP", dirty), None);
    }
}

#[::core::prelude::v1::test]
fn totp_copy_reports_the_undecryptable_sentinel_before_a_parse_failure() {
    // R2-UI-122: the sentinel carries visible text, so the visual emptiness
    // rule alone let it reach generation and be labelled an invalid secret.
    // The undecryptable branch must win and keep the unsaved marker.
    let sentinel = crate::vault_sync::UNDECRYPTABLE_TOTP;
    assert!(crate::vault_sync::is_undecryptable_totp(sentinel));
    assert!(
        !is_visually_empty(sentinel),
        "precondition: the sentinel has visible content"
    );

    for dirty in [false, true] {
        let status = totp_copy_absent_status_for(sentinel, dirty)
            .expect("an undecryptable field must be skipped on copy");
        assert!(status.contains("復号不可"), "{status}");
        assert!(!status.contains("不正"), "{status}");
        assert!(
            !status.contains("コピーできる TOTP がありません"),
            "{status}"
        );
        assert_eq!(status, totp_copy_undecryptable_status(dirty), "{status}");
        assert_ne!(status, totp_copy_absent_status(dirty), "{status}");
        assert_eq!(
            status.contains("[未保存の設定変更があります]"),
            dirty,
            "{status}"
        );
    }

    // A genuine malformed secret is not the sentinel and stays a generation
    // target; the detail row, not the copy skip, reports its parse failure.
    for dirty in [false, true] {
        assert_eq!(totp_copy_absent_status_for("not base32!", dirty), None);
    }
}

#[::core::prelude::v1::test]
fn favorite_toggle_status_keeps_the_unsaved_marker() {
    let set = favorite_toggle_status(true, true, false);
    assert_eq!(set, "お気に入りを設定にしました");
    assert!(!set.contains("[未保存"));
    let set_dirty = favorite_toggle_status(true, true, true);
    assert_eq!(set_dirty, status_with_unsaved(&set, true));
    assert!(set_dirty.contains("[未保存の設定変更があります]"));

    let unset = favorite_toggle_status(false, true, false);
    assert_eq!(unset, "お気に入りを解除にしました");
    let unset_dirty = favorite_toggle_status(false, true, true);
    assert_eq!(unset_dirty, status_with_unsaved(&unset, true));
    assert!(unset_dirty.contains("[未保存の設定変更があります]"));

    // The no-selection branch uses the same composition.
    assert!(
        status_with_unsaved(crate::ui::logic::no_selection_status(), true)
            .contains("[未保存の設定変更があります]")
    );
}

#[::core::prelude::v1::test]
fn favorite_toggle_status_explains_a_selection_dropped_by_the_filter() {
    // Unfavoriting under the Favorites filter removes the row from the view;
    // `revalidate_selection` returns false and the status must say why the
    // selected detail vanished.
    let dropped = favorite_toggle_status(false, false, false);
    assert_eq!(
        dropped,
        "お気に入りを解除にしました（お気に入り一覧から外れたため選択を解除しました）"
    );

    // A selection that is still visible keeps the original short wording.
    let kept = favorite_toggle_status(false, true, false);
    assert_eq!(kept, "お気に入りを解除にしました");
    assert!(!kept.contains("お気に入り一覧から外れた"), "{kept}");

    // The explanation composes with the persistent unsaved marker too.
    let dirty = favorite_toggle_status(false, false, true);
    assert_eq!(dirty, status_with_unsaved(&dropped, true));
    assert!(dirty.contains("[未保存の設定変更があります]"));
    assert!(dirty.contains("お気に入り一覧から外れた"), "{dirty}");
}

#[::core::prelude::v1::test]
fn cycle_statuses_report_the_current_filter_and_sort() {
    use crate::model::{Folder, ItemKind};

    let folders = [Folder {
        id: "f1".into(),
        name: "仕事".into(),
    }];
    let all = filter_cycle_status(&Filter::All, &folders, false);
    assert_eq!(all, "フィルターを切り替えました: すべてのアイテム");
    let favorites = filter_cycle_status(&Filter::Favorites, &folders, false);
    assert_eq!(favorites, "フィルターを切り替えました: お気に入り");
    assert_ne!(all, favorites);
    assert_eq!(
        filter_cycle_status(&Filter::Kind(ItemKind::Login), &folders, false),
        "フィルターを切り替えました: ログイン"
    );
    assert_eq!(
        filter_cycle_status(&Filter::Folder("f1".into()), &folders, false),
        "フィルターを切り替えました: 仕事"
    );
    assert!(
        filter_cycle_status(&Filter::Folder("missing".into()), &folders, false)
            .contains("不明なフォルダ")
    );

    // After a real cycle the status follows the filter now in effect.
    let mut view = VaultViewState::new();
    let before = filter_cycle_status(&view.filter, &folders, false);
    view.cycle_filter();
    let after = filter_cycle_status(&view.filter, &folders, false);
    assert_ne!(before, after);
    assert_eq!(after, favorites);

    let dirty = filter_cycle_status(&Filter::Favorites, &folders, true);
    assert_eq!(dirty, status_with_unsaved(&favorites, true));
    assert!(dirty.contains("[未保存の設定変更があります]"));

    let asc = sort_cycle_status(SortKey::NameAsc, false);
    assert_eq!(asc, "並び順を切り替えました: 名前 ↑");
    assert_eq!(
        sort_cycle_status(SortKey::NameDesc, false),
        "並び順を切り替えました: 名前 ↓"
    );
    assert_eq!(
        sort_cycle_status(SortKey::RecentlyModified, false),
        "並び順を切り替えました: 更新が新しい順"
    );
    assert_eq!(
        sort_cycle_status(SortKey::Kind, false),
        "並び順を切り替えました: 種類"
    );
    assert_eq!(
        sort_cycle_status(SortKey::NameAsc, true),
        status_with_unsaved(&asc, true)
    );
    assert!(sort_cycle_status(SortKey::NameAsc, true).contains("[未保存の設定変更があります]"));
}

#[::core::prelude::v1::test]
fn auto_lock_status_keeps_the_unsaved_marker_and_lock_guidance() {
    let guidance = lock_guidance();
    let clean = auto_lock_status(300, false);
    assert_eq!(
        clean,
        format!("無操作のため自動ロックしました（5分）{guidance}")
    );
    assert!(!clean.contains("[未保存"));

    let dirty = auto_lock_status(300, true);
    assert!(dirty.starts_with(
        "無操作のため自動ロックしました（5分）（未保存の設定変更があります / 再ログイン後に保存してください）"
    ));
    assert!(dirty.contains("[未保存の設定変更があります]"));
    assert!(
        dirty.contains("再ログイン後に保存してください"),
        "the auto-lock status must keep the recovery guidance too: {dirty}"
    );
    assert_eq!(
        dirty,
        status_with_unsaved(
            &format!(
                "無操作のため自動ロックしました（5分）（未保存の設定変更があります / 再ログイン後に保存してください）{guidance}"
            ),
            true
        )
    );
}

#[::core::prelude::v1::test]
fn auto_lock_status_advertises_the_same_keys_as_a_manual_lock() {
    // The idle ticker overwrites `lock()`'s status. Losing "m: モック"
    // there left no visible way to reopen the demo vault after an idle
    // lock, so the guidance must be byte-identical to the manual lock.
    let manual_guidance = lock_guidance();
    for dirty in [false, true] {
        let status = auto_lock_status(60, dirty);
        assert!(
            status.starts_with("無操作のため自動ロックしました（1分）"),
            "the timeout must be shown in minutes, like the settings panel: {status}"
        );
        assert!(
            status.contains(&manual_guidance),
            "idle lock must reuse the manual lock guidance: {status}"
        );
        for key in ["Enter: ログイン", "m: モック", FOCUS_RECOVERY_HINT] {
            assert!(status.contains(key), "missing {key} in {status}");
        }
    }
}

#[::core::prelude::v1::test]
fn auto_lock_timeout_is_shown_in_minutes_without_dropping_the_remainder() {
    assert_eq!(idle_lock_minutes_text(0), "0分");
    assert_eq!(idle_lock_minutes_text(30), "0分30秒");
    assert_eq!(idle_lock_minutes_text(60), "1分");
    assert_eq!(idle_lock_minutes_text(61), "1分1秒");
    assert_eq!(idle_lock_minutes_text(90), "1分30秒");
    assert_eq!(idle_lock_minutes_text(300), "5分");
    assert_eq!(idle_lock_minutes_text(3600), "60分");

    // The status uses the same wording; a fractional minute keeps its
    // leftover seconds instead of being silently rounded down.
    assert_eq!(
        auto_lock_status(90, false),
        format!(
            "無操作のため自動ロックしました（1分30秒）{}",
            lock_guidance()
        )
    );
    assert_eq!(
        auto_lock_status(300, false),
        format!("無操作のため自動ロックしました（5分）{}", lock_guidance())
    );
    assert!(
        auto_lock_status(90, true).contains("[未保存の設定変更があります]"),
        "switching to minutes must not drop the unsaved marker"
    );
}

#[::core::prelude::v1::test]
fn empty_vault_move_announces_the_blocked_key() {
    use crate::model::{ItemData, VaultItem};
    use crate::ui::vault_view::VaultViewState;

    // The branch that installs the status is reachable exactly when the
    // visible list has no rows, for every relative key and direction.
    let mut view = VaultViewState::new();
    for delta in [1, -1, 10, -10] {
        assert_eq!(view.next_index(delta), None, "delta {delta}");
    }
    view.vault.items.push(VaultItem::new(
        "a",
        "Alpha",
        ItemData::SecureNote {
            text: String::new().into(),
        },
    ));
    assert_eq!(view.next_index(1), Some(0), "a row makes moves possible");

    for dirty in [false, true] {
        let status = BitwardenApp::empty_vault_move_status(dirty);
        assert_eq!(status, crate::ui::input::no_rows_status(dirty));
        assert!(status.contains("行がありません"), "{status}");
        assert_eq!(
            status.contains("[未保存の設定変更があります]"),
            dirty,
            "{status}"
        );
    }
}

#[::core::prelude::v1::test]
fn selected_detail_uses_the_formatted_revision_date() {
    use crate::ui::logic::format_revision_date;

    assert_eq!(format_revision_date(crate::model::UNKNOWN_REVISION), "不明");
    assert_eq!(
        format_revision_date(1_700_000_000),
        "2023-11-14 22:13:20 UTC"
    );
    // The detail line now carries a readable label instead of raw seconds.
    let label = format!("更新: {}", format_revision_date(1_700_000_000));
    assert!(label.contains("更新: "));
    assert!(!label.contains("更新: 1700000000"));
}

#[::core::prelude::v1::test]
fn password_detail_label_agrees_with_the_copy_rule_on_absent_values() {
    use crate::model::ItemData;
    use crate::ui::logic::select_copy_value;
    use crate::vault_sync::UNDECRYPTABLE_PASSWORD;
    use zeroize::Zeroizing;

    let login = |password: &str| ItemData::Login {
        username: "alice@example.com".to_string(),
        password: Zeroizing::new(password.to_string()),
        totp: Zeroizing::new(String::new()),
        uris: Vec::new(),
    };

    // Whitespace and invisible-only (Cf) values look empty and are refused
    // by the copy path; the detail row must not advertise a character count.
    for blank in ["", "   \t ", "\u{200b}", "\u{200b}\u{feff}\u{202e}"] {
        assert_eq!(password_detail_label(blank), "なし", "{blank:?}");
        assert_eq!(select_copy_value(&login(blank), true), None, "{blank:?}");
    }

    // A visible secret keeps its label based on visible characters only;
    // surrounding whitespace and embedded invisible characters do not
    // inflate the count.
    assert_eq!(password_detail_label("s3cret"), "6文字");
    assert_eq!(password_detail_label(" alice "), "5文字");
    assert_eq!(password_detail_label("a\u{200b}b"), "2文字");
    assert_eq!(password_detail_label("a\u{0}b\u{feff}"), "2文字");
    assert_eq!(password_detail_label("\u{202e}abc\u{200b}"), "3文字");
    assert_eq!(password_detail_label("日本語"), "3文字");
    assert_eq!(
        select_copy_value(&login("s3cret"), true).as_deref(),
        Some("s3cret")
    );

    // The decryption marker keeps its dedicated label and is not copied.
    assert_eq!(password_detail_label(UNDECRYPTABLE_PASSWORD), "復号不可");
    assert_eq!(
        select_copy_value(&login(UNDECRYPTABLE_PASSWORD), true),
        None
    );
}

#[::core::prelude::v1::test]
fn credential_blank_and_identifier_placeholder_rules_are_distinct() {
    // Characterization of the two rules that used to share one name:
    // `is_visually_empty` (strict, identifiers) also treats mark-only text
    // as absent, while `credential_is_blank` (password/TOTP) mirrors
    // `auth::credential_is_blank` and keeps it present.
    const MARKS: &str = "\u{0301}\u{093e}\u{20dd}";

    assert!(is_visually_empty(MARKS));
    assert!(crate::model::has_no_visible_identity(MARKS));
    assert!(!credential_is_blank(MARKS));
    assert!(!crate::model::credential_is_blank(MARKS));
    assert!(!crate::auth::credential_is_blank(MARKS));

    // Identifier placeholder: a mark-only name is "(名称未設定)".
    assert_eq!(item_name_text(MARKS), ITEM_NAME_PLACEHOLDER);

    // Password detail + copy gate: the same value is present, so the
    // detail row no longer says "なし" and the copy gate copies it.
    // `visible_char_count` keeps marks out of the glyph count, so a
    // mark-only *present* password reads "0文字" rather than "なし".
    assert_eq!(password_detail_label(MARKS), "0文字");
    let marks_password = ItemData::Login {
        username: "alice".to_string(),
        password: Zeroizing::new(MARKS.to_string()),
        totp: Zeroizing::new(String::new()),
        uris: Vec::new(),
    };
    assert_eq!(
        crate::ui::logic::select_copy_value(&marks_password, true).as_deref(),
        Some(MARKS)
    );
    // The username stays an identifier: strict rule, no hidden copy.
    assert_eq!(
        crate::ui::logic::select_copy_value(&marks_password, false).as_deref(),
        Some("alice")
    );
    let marks_username = ItemData::Login {
        username: MARKS.to_string(),
        password: Zeroizing::new("p".to_string()),
        totp: Zeroizing::new(String::new()),
        uris: Vec::new(),
    };
    assert_eq!(
        crate::ui::logic::select_copy_value(&marks_username, false),
        None,
        "a mark-only username is an absent identifier on the copy path too"
    );

    // TOTP detail + copy gate: the mark-only secret reaches generation and
    // is not refused as absent.
    let mut called = false;
    let code = totp_code_text(MARKS, |_| {
        called = true;
        ("123456".to_string(), None)
    });
    assert!(called, "a present credential must reach the generator");
    assert_eq!(code, "123456");
    for dirty in [false, true] {
        assert_eq!(totp_copy_absent_status_for(MARKS, dirty), None);
    }

    // Whitespace / Cc / Cf are absent under *both* rules: the distinction
    // is exclusively the mark arm.
    for blank in ["", " \t ", "\u{0}", "\u{200b}", "\u{200b}\u{feff}\u{202e}"] {
        assert!(is_visually_empty(blank), "{blank:?}");
        assert!(credential_is_blank(blank), "{blank:?}");
        assert_eq!(password_detail_label(blank), "なし", "{blank:?}");
        for dirty in [false, true] {
            assert_eq!(
                totp_copy_absent_status_for(blank, dirty),
                Some(totp_copy_absent_status(dirty)),
                "{blank:?}"
            );
        }
    }
}

#[::core::prelude::v1::test]
fn join_detail_fields_drops_empty_fields_and_their_separators() {
    let base = "ログイン | example | 更新: 不明";

    // With no empty fields the join is unchanged.
    assert_eq!(
        join_detail_fields(base, &["alice".into(), "パスワード: 12文字".into()]),
        format!("{base} | alice | パスワード: 12文字")
    );

    // An empty middle field must not leave a double separator behind.
    assert_eq!(
        join_detail_fields(base, &["".into(), "パスワード: 12文字".into()]),
        format!("{base} | パスワード: 12文字")
    );
    assert!(!join_detail_fields(base, &["".into(), "x".into()]).contains(" |  | "));

    // An empty trailing field must not leave a dangling separator.
    assert_eq!(
        join_detail_fields(base, &["alice".into(), "".into()]),
        format!("{base} | alice")
    );
    assert!(!join_detail_fields(base, &["alice".into(), "".into()]).ends_with(" | "));

    // All fields empty: only the base remains.
    assert_eq!(join_detail_fields(base, &["".into(), "".into()]), base);

    // Whitespace-only and Unicode Cf-only fields are invisible as well.
    let joined = join_detail_fields(
        base,
        &[
            "   ".into(),
            "\u{200b}\u{feff}\u{202e}".into(),
            "末尾: 1234".into(),
        ],
    );
    assert_eq!(joined, format!("{base} | 末尾: 1234"));
    assert!(!joined.contains(" |  | "));
}

#[::core::prelude::v1::test]
fn is_visually_empty_treats_blank_and_cf_only_text_as_empty() {
    assert!(is_visually_empty(""));
    assert!(is_visually_empty("  \t "));
    // Zero-width space, BOM and bidi override are all Unicode Cf.
    assert!(is_visually_empty("\u{200b}\u{feff}\u{202e}"));
    assert!(!is_visually_empty("alice"));
    assert!(!is_visually_empty(" alice "));
    // A visible character next to a Cf is still real content.
    assert!(!is_visually_empty("alice\u{200b}"));
}

#[::core::prelude::v1::test]
fn is_visually_empty_treats_cc_controls_as_empty_like_the_model() {
    // NUL, DEL and the C1 controls are Unicode Cc, not whitespace. The UI
    // rule must keep `char::is_control`, like
    // `auth::credential_is_blank` and the model's blank rule that
    // `has_no_visible_identity` starts from; otherwise a Cc-only name /
    // TOTP value counts as present in the UI alone.
    for control in ['\u{0}', '\u{1}', '\u{1f}', '\u{7f}', '\u{80}', '\u{9f}'] {
        let value = control.to_string();
        assert!(
            is_visually_empty(&value),
            "Cc U+{:04X} must be invisible",
            control as u32
        );
        // Cc mixed with whitespace and Cf is still invisible on the rule.
        let mixed = format!(" \u{200b}{control}\t");
        assert!(
            is_visually_empty(&mixed),
            "mixed Cc U+{:04X} must be invisible",
            control as u32
        );
        // One visible character makes the value present again.
        assert!(!is_visually_empty(&format!("{control}GitHub")));
    }
    // The pre-existing halves of the rule still hold.
    assert!(is_visually_empty(" \t\n \u{200b}"));
    assert!(!is_visually_empty("GitHub"));
}

#[::core::prelude::v1::test]
fn is_visually_empty_treats_mark_only_text_as_empty_like_the_model() {
    // R2-UI-148: a value made only of Unicode marks has no standalone
    // glyph. Search and duplicate detection already use the model's strict
    // rule; the list-rendering rule must agree, or the cell looks blank
    // while the rest of the app sees an identity.
    for marks in [
        "\u{0301}",                 // Mn: COMBINING ACUTE ACCENT
        "\u{093e}",                 // Mc: DEVANAGARI VOWEL SIGN AA
        "\u{20dd}",                 // Me: COMBINING ENCLOSING CIRCLE
        "\u{0301}\u{200b}\u{093e}", // marks separated by Cf
        " \u{0301}\t\u{20dd} ",     // marks separated by whitespace
    ] {
        assert!(
            is_visually_empty(marks),
            "mark-only {marks:?} must be empty"
        );
        assert_eq!(
            crate::model::has_no_visible_identity(marks),
            is_visually_empty(marks),
            "must delegate to the model rule: {marks:?}"
        );
        assert_eq!(visible_char_count(marks), 0, "{marks:?}");
    }

    // A mark attached to a base character is a real identity: it is not
    // empty, and only the base counts toward the visible length.
    let decorated = "Caf\u{0301}";
    assert!(!is_visually_empty(decorated));
    assert_eq!(visible_char_count(decorated), 3, "{decorated:?}");
    // The narrower blank rules keep their previous behaviour.
    assert!(is_visually_empty("\u{200b}"));
    assert!(!is_visually_empty("GitHub"));
}

#[::core::prelude::v1::test]
fn mark_only_name_and_username_no_longer_leave_a_blank_cell() {
    // R2-UI-148: list item names use `item_name_text`; list usernames use
    // `is_visually_empty` directly (ui::render::vault_row_username). Both
    // now resolve a mark-only value to a placeholder.
    let marks = "\u{0301}\u{093e}\u{20dd}";
    assert_eq!(item_name_text(marks), ITEM_NAME_PLACEHOLDER);
    assert_eq!(item_name_text(marks), item_name_text(""));
    assert!(!item_name_text(marks).contains(marks));
    assert!(is_visually_empty(marks));
    assert!(
        audit_row_status(0, 1, marks, false).contains(ITEM_NAME_PLACEHOLDER),
        "audit rows share the same display-name helper"
    );

    // The detail row drops visually empty fields, so a mark-only username
    // cannot leave a dangling `" | "` separator behind either.
    let base = "ログイン | Bank | 更新: 不明";
    let detail = join_detail_fields(base, &[marks.into(), "パスワード: 6文字".into()]);
    assert_eq!(detail, format!("{base} | パスワード: 6文字"));
    assert!(!detail.contains(marks));

    // A base character plus a mark stays visible and unchanged.
    let decorated = "Caf\u{0301}";
    assert_eq!(item_name_text(decorated), decorated);
    let detail = join_detail_fields(base, &[decorated.into()]);
    assert_eq!(detail, format!("{base} | {decorated}"));
}

#[::core::prelude::v1::test]
fn visible_char_count_uses_the_same_invisibility_rule_as_is_visually_empty() {
    assert_eq!(visible_char_count(""), 0);
    assert_eq!(visible_char_count("   \t "), 0);
    assert_eq!(visible_char_count("\u{200b}\u{feff}\u{202e}"), 0);
    assert_eq!(visible_char_count("\u{0}\u{1f}"), 0);
    // Invisible characters between / around visible ones are not counted.
    assert_eq!(visible_char_count("a\u{200b}b"), 2);
    assert_eq!(visible_char_count(" \u{202e}abc\u{feff} "), 3);
    assert_eq!(visible_char_count(" alice "), 5);
    // Every counted character is visible, so the label agrees with the
    // emptiness check: zero visible characters means "なし".
    for value in ["", " \t ", "\u{200b}", "a\u{200b}"] {
        assert_eq!(
            visible_char_count(value) == 0,
            is_visually_empty(value),
            "{value:?}"
        );
    }
}

#[::core::prelude::v1::test]
fn secure_note_detail_label_counts_only_visible_characters() {
    // Regression: the old `text.chars().count()` counted invisible
    // whitespace and Unicode Cc/Cf, so these labels were too large.
    assert_eq!(secure_note_detail_label(""), "メモ: 0文字");
    assert_eq!(secure_note_detail_label("   \t "), "メモ: 0文字");
    assert_eq!(
        secure_note_detail_label("\u{200b}\u{feff}\u{202e}"),
        "メモ: 0文字"
    );
    assert_eq!(secure_note_detail_label("\u{0}\u{1f}"), "メモ: 0文字");
    assert_eq!(secure_note_detail_label("a\u{200b}b"), "メモ: 2文字");
    assert_eq!(
        secure_note_detail_label(" \u{202e}abc\u{feff} "),
        "メモ: 3文字"
    );
    assert_eq!(secure_note_detail_label(" alice "), "メモ: 5文字");
    assert_eq!(secure_note_detail_label("日本語"), "メモ: 3文字");
    // The note cell must agree with the password cell on the same input.
    for text in ["a\u{200b}b", " alice ", "\u{202e}abc\u{feff} ", "日本語"] {
        assert_eq!(
            secure_note_detail_label(text),
            format!("メモ: {}", password_detail_label(text)),
            "note and password counts must agree for {text:?}"
        );
    }
}

#[::core::prelude::v1::test]
fn item_name_text_uses_a_placeholder_for_invisible_names() {
    for invisible in [
        "",
        "  \t\u{3000}",
        "\u{200b}",
        "\u{feff}\u{202e}",
        " \u{00ad} ",
    ] {
        assert_eq!(
            item_name_text(invisible),
            ITEM_NAME_PLACEHOLDER,
            "invisible name {invisible:?} must not leave a blank cell"
        );
    }
    assert_eq!(item_name_text("Bank"), "Bank");
    assert_eq!(item_name_text(" alice "), " alice ");
    // A visible character next to a Cf is a real name and is kept as-is.
    let mixed = "Bank\u{200b}";
    assert_eq!(item_name_text(mixed), mixed);

    // The detail base interpolates the name between two separators. The
    // placeholder must keep the line from collapsing into " |  | ".
    let base = format!("ログイン | {} | 更新: 不明", item_name_text("\u{200b}"));
    assert!(base.contains(ITEM_NAME_PLACEHOLDER), "{base}");
    assert!(!base.contains(" |  | "), "{base}");
    assert!(base.starts_with("ログイン | "), "{base}");
}

#[::core::prelude::v1::test]
fn totp_code_text_treats_cf_only_secret_as_absent() {
    fn generated(_secret: &str) -> (String, Option<String>) {
        ("123456".to_string(), None)
    }

    // A blank secret used to be caught by `trim()`; a Cf-only one was not
    // and reached code generation. Both must now render the placeholder.
    // The generator must not even be called, so a failure reason cannot
    // leak into the placeholder.
    for absent in ["", "  \t ", "\u{200b}\u{feff}\u{202e}"] {
        let mut called = false;
        let text = totp_code_text(absent, |secret| {
            called = true;
            generated(secret)
        });
        assert_eq!(text, "なし", "secret {absent:?}");
        assert!(!called, "no generation for an absent secret {absent:?}");
    }

    // A real secret still generates a code and still reports failures.
    assert_eq!(totp_code_text("JBSWY3DPEHPK3PXP", generated), "123456");
    assert_eq!(
        totp_code_text("JBSWY3DPEHPK3PXP", |_| {
            ("コード生成失敗".to_string(), Some("理由".into()))
        }),
        "コード生成失敗（不正な TOTP secret: 理由）"
    );
}

#[::core::prelude::v1::test]
fn totp_code_text_uses_the_error_sampled_after_generation() {
    // The detail row used to read `error_message()` before calling
    // `totp_text`, which re-samples the cached tick. A direct switch from
    // a valid code to a malformed secret therefore showed the previous
    // selection's (empty) reason for one frame.
    let valid = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
    let mut state = TotpState::new();
    assert!(state.display(valid, 40).starts_with("287 082"));
    let stale = state.error_message();
    assert_eq!(stale, None, "precondition: no cached failure yet");

    let broken = "not base32!";
    let text = totp_code_text(broken, |secret| {
        let generated = state.display(secret, 40);
        let error = state.error_message();
        assert_ne!(error, stale, "the re-sample must replace the old reason");
        (generated, error)
    });
    assert!(
        text.contains("コード生成失敗（不正な TOTP secret"),
        "{text}"
    );
    assert!(
        text.contains("解釈できません"),
        "the new sample's reason must be shown: {text}"
    );
}

#[::core::prelude::v1::test]
fn focus_recovery_status_announces_recovery_and_preserves_unsaved_marker() {
    let clean = BitwardenApp::focus_recovery_status(false);
    assert_eq!(
        clean,
        format!("フォーカスを復帰しました / {FOCUS_RECOVERY_HINT}")
    );
    assert!(clean.contains(FOCUS_RECOVERY_HINT), "{clean}");
    assert!(!clean.contains("[未保存の設定変更があります]"), "{clean}");

    let dirty = BitwardenApp::focus_recovery_status(true);
    assert_eq!(dirty, status_with_unsaved(&clean, true));
    assert!(dirty.ends_with(unsaved_status_suffix(true)), "{dirty}");
    assert!(dirty.contains("[未保存の設定変更があります]"), "{dirty}");
}
