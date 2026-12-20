#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use super::*;

fn channel_luminance(rgb: u32, shift: u32) -> f64 {
    let value = ((rgb >> shift) & 0xff) as f64 / 255.0;
    if value <= 0.03928 {
        value / 12.92
    } else {
        ((value + 0.055) / 1.055).powf(2.4)
    }
}

fn relative_luminance(rgb: u32) -> f64 {
    0.2126 * channel_luminance(rgb, 16)
        + 0.7152 * channel_luminance(rgb, 8)
        + 0.0722 * channel_luminance(rgb, 0)
}

fn contrast_ratio(foreground: u32, background: u32) -> f64 {
    let fg = relative_luminance(foreground);
    let bg = relative_luminance(background);
    let (light, dark) = if fg > bg { (fg, bg) } else { (bg, fg) };
    (light + 0.05) / (dark + 0.05)
}

#[::core::prelude::v1::test]
fn generator_length_labels_state_both_values_change_together() {
    let (password, passphrase) = generator_length_labels(20, 4, 100.0, 40.0, "-");
    assert!(
        password.contains("パスフレーズ語数も同時に変更"),
        "{password}"
    );
    assert!(
        passphrase.contains("パスワード長も同時に変更"),
        "{passphrase}"
    );
    assert!(password.contains("長さ: 20"), "{password}");
    assert!(passphrase.contains("単語数: 4"), "{passphrase}");
}

#[::core::prelude::v1::test]
fn settings_timeout_summary_uses_the_shared_idle_lock_wording() {
    // A whole minute keeps the compact spelling, with no doubled "分".
    assert_eq!(
        settings_timeout_summary_line(300, 45, 60),
        "自動ロック: 5分（i/u） / ログインタイムアウト: 45 秒（3/4） / 復元: 60 秒（5/6）"
    );
    // A fractional minute keeps its leftover seconds instead of being
    // truncated by integer division, matching `idle_lock_minutes_text`.
    let line = settings_timeout_summary_line(90, 45, 60);
    assert_eq!(
        line,
        format!(
            "自動ロック: {}（i/u） / ログインタイムアウト: 45 秒（3/4） / 復元: 60 秒（5/6）",
            crate::ui::app::idle_lock_minutes_text(90)
        )
    );
    assert!(line.contains("1分30秒"), "{line}");
    assert!(!line.contains("1 分"), "{line}");
    assert_eq!(
        settings_timeout_summary_line(0, 1, 2),
        "自動ロック: 0分（i/u） / ログインタイムアウト: 1 秒（3/4） / 復元: 2 秒（5/6）"
    );
}

#[::core::prelude::v1::test]
fn login_timeout_label_is_shared_by_the_panel_and_the_key_guide() {
    assert_eq!(LOGIN_TIMEOUT_LABEL, "ログインタイムアウト");
    let line = settings_timeout_summary_line(300, 45, 60);
    assert!(line.contains(LOGIN_TIMEOUT_LABEL), "{line}");
    assert!(!line.contains("ログイン制限"), "{line}");
    // The 3/4 binding stays with the timeout; 5/6 stays with restore.
    assert!(line.contains("45 秒（3/4）"), "{line}");
    assert!(line.contains("60 秒（5/6）"), "{line}");

    let hint = settings_panel_key_hint(false);
    assert!(hint.contains("3,4: ログインタイムアウト"), "{hint}");
    assert!(!hint.contains("ログイン制限"), "{hint}");
    assert!(hint.contains("5,6: 復元"), "{hint}");
}

#[::core::prelude::v1::test]
fn settings_generator_summary_line_points_to_the_direct_generator_jump() {
    let line = settings_generator_summary_line(24, 6, false);
    assert_eq!(
        line,
        "生成設定: パスワード 24 文字 / パスフレーズ 6 語（n: 生成へ）"
    );
    // In `Panel::Settings`, `n` jumps straight to `Panel::Generator`
    // (`ui::keys::classify_key`); the old "go to the list first" wording is
    // stale and must not come back.
    assert!(line.contains("n: 生成へ"), "{line}");
    assert!(!line.contains("一覧"), "{line}");
}

#[::core::prelude::v1::test]
fn settings_generator_summary_line_hides_jump_hint_while_editing() {
    let line = settings_generator_summary_line(24, 6, true);
    assert_eq!(line, "生成設定: パスワード 24 文字 / パスフレーズ 6 語");
    // While a settings field is focused, `n` is inserted as text rather
    // than switching to `Panel::Generator`, so advertising the jump here
    // would promise a command that cannot fire.
    assert!(!line.contains("n: 生成へ"), "{line}");
    assert!(!line.contains("n:"), "{line}");
    assert!(line.starts_with("生成設定: パスワード 24 文字"), "{line}");
}

#[::core::prelude::v1::test]
fn scrollable_panels_advertise_the_keyboard_scroll_path() {
    let generator = generator_panel_key_hint(30);
    assert!(generator.contains(PANEL_SCROLL_KEYS_HINT), "{generator}");
    assert!(
        !generator.contains(MOUSE_WHEEL_SCROLL_ONLY_HINT),
        "a tracked scroll handle makes the wheel-only note false: {generator}"
    );
    assert!(generator.contains("30秒で復元"), "{generator}");
    assert!(generator.contains("p/h: 生成"), "{generator}");

    let idle = settings_panel_key_hint(false);
    assert!(idle.contains(PANEL_SCROLL_KEYS_HINT), "{idle}");
    assert!(!idle.contains(MOUSE_WHEEL_SCROLL_ONLY_HINT), "{idle}");
    assert!(idle.contains(&settings_hint_for_panel(false)), "{idle}");

    // Editing is the one state where the scroll keys are text/no-ops, so
    // the verbatim wheel-only note must stay there and nowhere else.
    let editing = settings_panel_key_hint(true);
    assert!(editing.contains(MOUSE_WHEEL_SCROLL_ONLY_HINT), "{editing}");
    assert!(!editing.contains(PANEL_SCROLL_KEYS_HINT), "{editing}");
    assert!(
        editing.contains(&settings_hint_for_panel(true)),
        "{editing}"
    );
    assert!(
        !editing.starts_with("入力中:"),
        "the inline hint must not repeat the status-bar prefix: {editing}"
    );
}

#[::core::prelude::v1::test]
fn panel_scroll_hint_names_every_key_bound_by_the_classifier() {
    for token in ["↑↓", "PageUp/PageDown", "Home/End"] {
        assert!(
            PANEL_SCROLL_KEYS_HINT.contains(token),
            "missing {token} in {PANEL_SCROLL_KEYS_HINT}"
        );
    }
    for hint in [generator_panel_key_hint(30), settings_panel_key_hint(false)] {
        for token in ["↑↓", "PageUp/PageDown", "Home/End"] {
            assert!(hint.contains(token), "{hint}");
        }
    }
}

#[::core::prelude::v1::test]
fn panel_scroll_hint_describes_the_fixed_ten_row_page_step() {
    // `ui::input::PAGE_MOVE_ROWS` is 10 and one row is 24px, so the hint
    // must promise a fixed 240px move rather than a viewport-sized page.
    for token in [
        "↑↓: 1行ずつスクロール",
        "固定10行分（240px）ずつスクロール",
        "Home/End: 先頭/末尾へスクロール",
    ] {
        assert!(
            PANEL_SCROLL_KEYS_HINT.contains(token),
            "missing {token} in {PANEL_SCROLL_KEYS_HINT}"
        );
    }
    assert!(
        !PANEL_SCROLL_KEYS_HINT.contains("1ページずつ"),
        "a page-sized move is not available here: {PANEL_SCROLL_KEYS_HINT}"
    );
    for hint in [generator_panel_key_hint(30), settings_panel_key_hint(false)] {
        assert!(hint.contains("固定10行分（240px）ずつスクロール"), "{hint}");
        assert!(!hint.contains("1ページずつ"), "{hint}");
    }
}

#[::core::prelude::v1::test]
fn generator_key_hint_names_the_two_copy_targets() {
    // The hint must mirror the key bindings in `ui::keys`: y copies the
    // generated password, Y copies the generated passphrase.
    let hint = generator_panel_key_hint(30);
    assert!(hint.contains("y: パスワードをコピー"), "{hint}");
    assert!(hint.contains("Y: パスフレーズをコピー"), "{hint}");
    assert!(!hint.contains("y/Y: コピー"), "{hint}");
    assert!(hint.contains("30秒で復元"), "{hint}");
}

#[::core::prelude::v1::test]
fn generator_key_hint_advertises_the_direct_settings_jump() {
    // `ui::keys::classify_key` binds `c` to `Panel::Settings` in the
    // generator panel, so the on-screen hint must mirror it.
    let hint = generator_panel_key_hint(30);
    assert!(hint.contains("c: 設定"), "{hint}");
    // `n` keeps its generator-local meaning and must stay discoverable.
    assert!(hint.contains("n: 一覧に戻る"), "{hint}");
}

#[::core::prelude::v1::test]
fn generator_key_hint_advertises_the_focus_recovery_key_once() {
    let hint = generator_panel_key_hint(30);
    assert!(
        hint.contains(FOCUS_RECOVERY_HINT),
        "the generator hint must advertise F1: {hint}"
    );
    assert_eq!(
        hint.matches(FOCUS_RECOVERY_HINT).count(),
        1,
        "the hint must not repeat the recovery key: {hint}"
    );
    assert!(hint.contains(PANEL_SCROLL_KEYS_HINT), "{hint}");
    assert!(hint.contains("30秒で復元"), "{hint}");
}

#[::core::prelude::v1::test]
fn panel_key_hint_footer_keeps_focus_recovery_visible_without_scrolling() {
    // Settings and generator scroll their body; the key guidance now lives
    // in a fixed footer outside `.overflow_y_scroll()`. The footer must
    // carry F1 exactly once for every hint variant, otherwise a lost focus
    // would again be discoverable only at the end of the scroll.
    for (hint, scroll_note) in [
        (generator_panel_key_hint(30), PANEL_SCROLL_KEYS_HINT),
        (settings_panel_key_hint(false), PANEL_SCROLL_KEYS_HINT),
        (settings_panel_key_hint(true), MOUSE_WHEEL_SCROLL_ONLY_HINT),
    ] {
        let footer = panel_key_hint_footer(&hint);
        assert!(footer.starts_with("操作: "), "{footer}");
        assert!(
            footer.contains(FOCUS_RECOVERY_HINT),
            "the fixed footer must advertise F1: {footer}"
        );
        assert_eq!(
            footer.matches(FOCUS_RECOVERY_HINT).count(),
            1,
            "F1 must appear once in the fixed footer: {footer}"
        );
        // The scroll guidance is part of the always-visible footer, and it
        // matches the panel's actual handle/editing state.
        assert!(footer.contains(scroll_note), "{footer}");
        assert!(!footer.contains("入力中:"), "{footer}");
    }
}

#[::core::prelude::v1::test]
fn settings_key_hint_advertises_the_focus_recovery_key_once() {
    // Mirrors the generator hint contract: the settings footer must be the
    // single, always-visible home of F1 in the editing and idle variants.
    for editing in [false, true] {
        let hint = settings_panel_key_hint(editing);
        assert_eq!(
            hint.matches(FOCUS_RECOVERY_HINT).count(),
            1,
            "the settings hint must advertise F1 exactly once: {hint}"
        );
    }
}

#[::core::prelude::v1::test]
fn severity_colours_are_distinct() {
    assert_eq!(severity_color(Severity::High), 0xf38ba8);
    assert_eq!(severity_color(Severity::Medium), 0xf9e2af);
    assert_eq!(severity_color(Severity::Low), 0xa6adc8);
    assert_ne!(
        severity_color(Severity::High),
        severity_color(Severity::Medium)
    );
}

#[::core::prelude::v1::test]
fn selected_audit_row_severity_colours_meet_text_contrast() {
    const SELECTED_BG: u32 = 0x45475a;
    const UNSELECTED_BG: u32 = 0x1e1e2e;

    for severity in [Severity::High, Severity::Medium, Severity::Low] {
        // Unselected rows keep the established palette.
        assert_eq!(
            severity_color_for_row(severity, false),
            severity_color(severity)
        );

        // The original high/low tints are the regression: below 4.5:1 on
        // the lighter selected background. Medium already clears it.
        if severity != Severity::Medium {
            assert!(
                contrast_ratio(severity_color(severity), SELECTED_BG) < 4.5,
                "the unselected {severity:?} tint should be the low-contrast case"
            );
        }

        let selected = severity_color_for_row(severity, true);
        assert!(
            contrast_ratio(selected, SELECTED_BG) >= 4.5,
            "{severity:?} must reach WCAG 1.4.3 text contrast on the selected row"
        );
        // Moving the highlight must not make the bright tint unreadable.
        assert!(
            contrast_ratio(selected, UNSELECTED_BG) >= 4.5,
            "{severity:?} selected tint must stay readable after the highlight moves"
        );
    }

    // Pin the exact tints so a future palette tweak cannot silently undo
    // the fix while still passing the ratio assertions above.
    assert_eq!(severity_color_for_row(Severity::High, true), 0xffb3c8);
    assert_eq!(severity_color_for_row(Severity::Medium, true), 0xf9e2af);
    assert_eq!(severity_color_for_row(Severity::Low, true), 0xcdd6f4);
}

fn login_with_totp(secret: &str) -> crate::model::VaultItem {
    use crate::model::ItemData;
    use zeroize::Zeroizing;

    crate::model::VaultItem::new(
        "id",
        "name",
        ItemData::Login {
            username: String::new(),
            password: Zeroizing::new(String::new()),
            totp: Zeroizing::new(secret.to_string()),
            uris: Vec::new(),
        },
    )
}

#[::core::prelude::v1::test]
fn totp_badge_distinguishes_valid_invalid_undecryptable_and_absent_secrets() {
    use crate::model::ItemData;

    let valid = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
    assert_eq!(totp_badge(&login_with_totp(valid)).label, "TOTP");
    assert_eq!(totp_badge(&login_with_totp("not base32!")).label, "不正");
    assert_eq!(
        totp_badge(&login_with_totp(crate::vault_sync::UNDECRYPTABLE_TOTP)).label,
        "不可"
    );
    assert_ne!(
        totp_badge(&login_with_totp(valid)).color,
        totp_badge(&login_with_totp("not base32!")).color
    );

    let note = crate::model::VaultItem::new(
        "note",
        "note",
        ItemData::SecureNote {
            text: String::new().into(),
        },
    );
    assert_eq!(totp_badge(&note).label, "");
    assert_eq!(totp_badge(&login_with_totp("")).label, "");
}

#[::core::prelude::v1::test]
fn selected_row_invalid_totp_badge_meets_text_contrast() {
    const SELECTED_BG: u32 = 0x45475a;
    let invalid = totp_badge(&login_with_totp("not base32!"));
    let undecryptable = totp_badge(&login_with_totp(crate::vault_sync::UNDECRYPTABLE_TOTP));

    // The original colour is the bug: below 4.5:1 on the selected row.
    assert!(contrast_ratio(invalid.color, SELECTED_BG) < 4.5);
    assert!(contrast_ratio(undecryptable.color, SELECTED_BG) < 4.5);

    for badge in [&invalid, &undecryptable] {
        assert_eq!(badge.color_for_row(false), badge.color);
        assert!(
            contrast_ratio(badge.color_for_row(true), SELECTED_BG) >= 4.5,
            "badge {:?} must stay readable on the selected row",
            badge.label
        );
    }

    // Healthy and absent badges keep their existing colours on both rows.
    let valid = totp_badge(&login_with_totp("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"));
    assert_eq!(valid.color_for_row(true), valid.color);
    let note = crate::model::VaultItem::new(
        "note",
        "note",
        crate::model::ItemData::SecureNote {
            text: String::new().into(),
        },
    );
    let absent = totp_badge(&note);
    assert_eq!(absent.color_for_row(true), absent.color);
}

#[::core::prelude::v1::test]
fn separator_label_is_readable_without_debug_quotes() {
    assert_eq!(separator_label("-"), "-");
    assert_eq!(separator_label("."), ".");
    assert_eq!(separator_label("_"), "_");
    assert_eq!(separator_label(""), "(なし)");
    assert_ne!(separator_label("-"), "\"-\"");
}

#[::core::prelude::v1::test]
fn separator_label_hides_cf_and_whitespace_only_separators() {
    // An invisible separator renders as a blank after "区切り:"; use the
    // same `is_visually_empty` rule as every other empty-value label.
    // The literals cover whitespace, ZERO WIDTH SPACE, ZERO WIDTH
    // NO-BREAK SPACE, RIGHT-TO-LEFT OVERRIDE, and a mix of them (all Cf).
    for separator in [
        "",
        " ",
        " \t\n ",
        "\u{200b}",
        "\u{feff}",
        "\u{202e}",
        "\u{200b}\u{feff}\u{202e}",
    ] {
        assert_eq!(separator_label(separator), "(なし)", "{separator:?}");
    }
    // Visible separators keep their exact glyph, including surrounding
    // whitespace and a leading invisible character.
    for separator in ["-", ".", "_", " - ", "\u{200b}-"] {
        assert_eq!(separator_label(separator), separator, "{separator:?}");
    }
}

#[::core::prelude::v1::test]
fn active_header_tab_has_a_non_colour_marker() {
    assert_eq!(panel_button_label("[一覧]", true), "▶ [一覧]");
    assert_eq!(panel_button_label("[一覧]", false), "[一覧]");
    assert_ne!(
        panel_button_label("[一覧]", true),
        panel_button_label("[一覧]", false)
    );
    // Every tab label gets the same cue, including the audit placeholder.
    assert!(panel_button_label("[監査 (未生成)]", true).starts_with("▶ "));
}

#[::core::prelude::v1::test]
fn auth_row_shown_text_keeps_the_editing_marker_on_an_empty_value() {
    // The regression: an empty credential field lost the `_` marker while
    // focused, so editing had no non-colour indication at all.
    assert_eq!(auth_row_shown_text("", true, false), "(未入力) _");
    assert_eq!(auth_row_shown_text("", true, true), "(未入力) _");
    // Idle empty fields keep the original wording.
    assert_eq!(auth_row_shown_text("", false, false), "(未入力)");
    assert_eq!(auth_row_shown_text("", false, true), "(未入力)");
    // Non-empty branches are unchanged by the fix.
    assert_eq!(auth_row_shown_text("user", true, false), "user _");
    assert_eq!(auth_row_shown_text("user", false, false), "user");
    assert_eq!(auth_row_shown_text("pw", true, true), "•• _");
    assert_eq!(auth_row_shown_text("pw", false, true), "••");
}

#[::core::prelude::v1::test]
fn auth_row_shown_text_uses_the_shared_visible_content_rules() {
    // A value that renders nothing must read as "(未入力)" even though its
    // raw string is not `is_empty()`. This covers whitespace, Unicode Cc,
    // Cf (zero-width space / bidi override) and a bare combining mark.
    for invisible in ["\u{200b}", " \t\n", "\u{200e}", "\u{0301}"] {
        assert!(is_visually_empty(invisible), "{invisible:?}");
        assert_eq!(
            auth_row_shown_text(invisible, true, false),
            "(未入力) _",
            "{invisible:?}/plain/editing"
        );
        assert_eq!(
            auth_row_shown_text(invisible, false, true),
            "(未入力)",
            "{invisible:?}/secret/idle"
        );
    }

    // The mask counts only rendering characters: an embedded zero-width
    // format character and a combining mark must not add phantom dots.
    let secret = "a\u{200b}b\u{0301}";
    assert_eq!(crate::ui::app::visible_char_count(secret), 2);
    assert_eq!(auth_row_shown_text(secret, true, true), "•• _");
    assert_eq!(auth_row_shown_text(secret, false, true), "••");
    // A non-secret field keeps its literal value when it has visible content.
    assert_eq!(auth_row_shown_text(secret, false, false), secret);
}

#[::core::prelude::v1::test]
fn audit_panel_detail_line_hides_row_keys_on_an_empty_report() {
    let empty = audit_panel_detail_line(&Report::default(), false);
    assert!(empty.contains("監査する問題はありません"), "{empty}");
    assert!(!empty.contains("↑↓"), "{empty}");
    assert!(!empty.contains("Enter: 対象を選択"), "{empty}");
    assert!(!empty.contains("行クリックでも選択"), "{empty}");
    assert!(empty.contains("TOTP 設定済み"), "{empty}");
    assert!(
        empty.contains("g: 一覧 / n: 生成 / c: 設定 / l: ロック / Esc: 終了"),
        "{empty}"
    );

    let with_rows = Report {
        items: vec![crate::health::ItemReport {
            id: "item-1".into(),
            name: "Example".into(),
            kind: crate::model::ItemKind::Login,
            findings: Vec::new(),
        }],
        examined: 1,
        with_totp: 1,
        logins: 1,
    };
    let line = audit_panel_detail_line(&with_rows, true);
    assert!(line.contains("↑↓: 行を選択"), "{line}");
    assert!(line.contains("Enter: 対象を選択"), "{line}");
    assert!(line.contains("行クリックでも選択"), "{line}");
    assert!(!line.contains("監査する問題はありません"), "{line}");
    assert!(line.contains(unsaved_marker(true)), "{line}");
    assert!(line.contains("TOTP 設定済み: 1/1 (100%)"), "{line}");
}

#[::core::prelude::v1::test]
fn audit_detail_line_advertises_page_and_edge_keys_when_rows_exist() {
    for key in ["PageUp", "PageDown", "Home", "End"] {
        assert!(LIST_PAGE_AND_EDGE_HINT.contains(key), "missing {key}");
    }
    let report = Report {
        items: vec![crate::health::ItemReport {
            id: "item-1".into(),
            name: "Example".into(),
            kind: crate::model::ItemKind::Login,
            findings: Vec::new(),
        }],
        examined: 1,
        with_totp: 1,
        logins: 1,
    };
    let line = audit_panel_detail_line(&report, false);
    assert!(line.contains(LIST_PAGE_AND_EDGE_HINT), "{line}");
    assert!(line.contains("↑↓: 行を選択"), "{line}");

    // With no rows there is nothing to page through or jump to.
    let empty = audit_panel_detail_line(&Report::default(), false);
    assert!(!empty.contains(LIST_PAGE_AND_EDGE_HINT), "{empty}");
}

#[::core::prelude::v1::test]
fn audit_detail_line_advertises_focus_recovery_once_in_both_states() {
    let with_rows = Report {
        items: vec![crate::health::ItemReport {
            id: "item-1".into(),
            name: "Example".into(),
            kind: crate::model::ItemKind::Login,
            findings: Vec::new(),
        }],
        examined: 1,
        with_totp: 1,
        logins: 1,
    };
    for (label, line) in [
        ("empty", audit_panel_detail_line(&Report::default(), false)),
        ("with rows", audit_panel_detail_line(&with_rows, true)),
    ] {
        assert!(
            line.contains(FOCUS_RECOVERY_HINT),
            "the persistent audit hint must advertise F1 ({label}): {line}"
        );
        assert_eq!(
            line.matches(FOCUS_RECOVERY_HINT).count(),
            1,
            "the recovery key must appear exactly once ({label}): {line}"
        );
        assert!(
            line.contains("g: 一覧 / n: 生成 / c: 設定 / l: ロック / Esc: 終了"),
            "{line}"
        );
    }
}

#[::core::prelude::v1::test]
fn audit_fixed_footer_keeps_focus_recovery_visible_without_scrolling() {
    // The audit key hint used to be the last child of `.overflow_y_scroll()`,
    // so a long report pushed F1 out of view. The body row and the fixed
    // footer must split cleanly: F1 lives only in the footer, once, for
    // both empty and populated reports.
    let with_rows = Report {
        items: vec![crate::health::ItemReport {
            id: "item-1".into(),
            name: "Example".into(),
            kind: crate::model::ItemKind::Login,
            findings: Vec::new(),
        }],
        examined: 1,
        with_totp: 1,
        logins: 1,
    };
    for (label, report) in [("empty", Report::default()), ("with rows", with_rows)] {
        let body = audit_scroll_summary_line(&report, true);
        let hint = audit_panel_key_hint(&report);
        let footer = panel_key_hint_footer(&hint);

        assert_eq!(
            body,
            audit_summary_base(&report, true),
            "the scroll row must keep only the coverage stats ({label})"
        );
        assert!(footer.starts_with("操作: "), "{label}: {footer}");
        assert_eq!(
            footer.matches(FOCUS_RECOVERY_HINT).count(),
            1,
            "the fixed footer must be the single home of F1 ({label}): {footer}"
        );
        assert!(
            !body.contains(FOCUS_RECOVERY_HINT),
            "the scroll body must not carry F1 ({label}): {body}"
        );
        for key_hint in ["↑↓", "g: 一覧", "Esc: 終了"] {
            assert!(
                !body.contains(key_hint),
                "key guidance must stay in the footer, not the scroll body ({label}): {body}"
            );
        }
        // The audit panel keeps its row-navigation wording: neither the
        // editing-only wheel note nor the settings/generator viewport hint
        // may leak into it. Up/Down still select findings there.
        assert!(
            !footer.contains(MOUSE_WHEEL_SCROLL_ONLY_HINT),
            "{label}: {footer}"
        );
        assert!(
            !footer.contains(PANEL_SCROLL_KEYS_HINT),
            "{label}: {footer}"
        );
        // The pure detail line keeps its prior wording for status/tests.
        assert_eq!(
            audit_panel_detail_line(&report, true),
            format!("{body} / {hint}"),
            "{label}"
        );
        assert!(
            body.contains(unsaved_marker(true)),
            "the coverage row still shows the dirty marker ({label}): {body}"
        );
    }
}

#[::core::prelude::v1::test]
fn audit_panel_key_hint_tracks_the_report_row_state() {
    let empty_hint = audit_panel_key_hint(&Report::default());
    assert!(
        empty_hint.contains("監査する問題はありません"),
        "{empty_hint}"
    );
    assert!(!empty_hint.contains("↑↓"), "{empty_hint}");
    assert!(!empty_hint.contains("Enter: 対象を選択"), "{empty_hint}");
    assert!(!empty_hint.contains("行クリックでも選択"), "{empty_hint}");
    assert!(
        !empty_hint.contains(LIST_PAGE_AND_EDGE_HINT),
        "{empty_hint}"
    );

    let with_rows = Report {
        items: vec![crate::health::ItemReport {
            id: "item-1".into(),
            name: "Example".into(),
            kind: crate::model::ItemKind::Login,
            findings: Vec::new(),
        }],
        examined: 1,
        with_totp: 1,
        logins: 1,
    };
    let hint = audit_panel_key_hint(&with_rows);
    assert!(hint.contains("↑↓: 行を選択"), "{hint}");
    assert!(hint.contains("Enter: 対象を選択"), "{hint}");
    assert!(hint.contains(LIST_PAGE_AND_EDGE_HINT), "{hint}");
    assert!(hint.contains("行クリックでも選択"), "{hint}");
    assert!(!hint.contains("監査する問題はありません"), "{hint}");
    assert!(
        hint.contains("g: 一覧 / n: 生成 / c: 設定 / l: ロック / Esc: 終了"),
        "{hint}"
    );
}

#[::core::prelude::v1::test]
fn row_selection_keys_hint_hides_all_row_keys_when_the_list_is_empty() {
    let empty = row_selection_keys_hint(0);
    assert!(empty.is_empty(), "{empty}");
    assert!(!empty.contains("↑↓"), "{empty}");
    assert!(!empty.contains(LIST_PAGE_AND_EDGE_HINT), "{empty}");
    assert!(!empty.contains("Enter"), "{empty}");
    for key in ["PageUp", "PageDown", "Home", "End"] {
        assert!(!empty.contains(key), "unexpected {key} in {empty}");
    }
}

#[::core::prelude::v1::test]
fn row_selection_keys_hint_advertises_row_keys_when_rows_exist() {
    let hint = row_selection_keys_hint(2);
    assert!(hint.contains("↑↓: 行を選択"), "{hint}");
    assert!(hint.contains(LIST_PAGE_AND_EDGE_HINT), "{hint}");
    assert!(hint.contains("Enter: 対象を選択"), "{hint}");
    for key in ["PageUp", "PageDown", "Home", "End"] {
        assert!(hint.contains(key), "missing {key} in {hint}");
    }
    // The bundled hint must stay a strict superset of the shared constant.
    let expected_prefix = format!("↑↓: 行を選択 / {LIST_PAGE_AND_EDGE_HINT}");
    assert!(hint.starts_with(expected_prefix.as_str()), "{hint}");
}

#[::core::prelude::v1::test]
fn vault_row_keys_hint_omits_the_audit_only_enter_binding() {
    // An empty vault still shows the row-independent commands, but no row
    // keys, no selection-dependent commands and no audit-only `Enter`.
    let empty = vault_row_keys_hint(0, false, false);
    assert_eq!(empty, VAULT_SELECTION_FREE_KEYS_HINT, "{empty}");
    assert!(!empty.contains("Enter"), "{empty}");
    assert!(!empty.contains("↑↓"), "{empty}");
    assert!(!empty.contains(LIST_PAGE_AND_EDGE_HINT), "{empty}");
    for token in [
        "f: お気に入り",
        "y: TOTP をコピー",
        "p: パスワードをコピー",
        "u: ユーザー名をコピー",
    ] {
        assert!(!empty.contains(token), "unexpected {token} in {empty}");
    }
    for key in ["PageUp", "PageDown", "Home", "End"] {
        assert!(!empty.contains(key), "unexpected {key} in {empty}");
    }

    let hint = vault_row_keys_hint(2, false, false);
    assert!(hint.contains("↑↓: 行を選択"), "{hint}");
    assert!(hint.contains(LIST_PAGE_AND_EDGE_HINT), "{hint}");
    assert!(!hint.contains("Enter"), "{hint}");
    assert!(!hint.contains("対象を選択"), "{hint}");
    for key in ["PageUp", "PageDown", "Home", "End"] {
        assert!(hint.contains(key), "missing {key} in {hint}");
    }

    // The audit variant keeps the legacy navigation wording and its own
    // `Enter` segment; it must not inherit vault-only command keys such as
    // `t`/`y`/`p`, which are inert on that panel.
    let audit = row_selection_keys_hint(2);
    assert!(audit.contains("Enter: 対象を選択"), "{audit}");
    assert!(!audit.contains(VAULT_MAIN_KEYS_HINT), "{audit}");
}

#[::core::prelude::v1::test]
fn vault_row_keys_hint_hides_all_row_keys_while_searching() {
    for rows in [0, 2] {
        let searching = vault_row_keys_hint(rows, true, false);
        assert!(searching.is_empty(), "rows={rows}: {searching}");
        assert!(!searching.contains("↑↓"), "{searching}");
        assert!(!searching.contains(LIST_PAGE_AND_EDGE_HINT), "{searching}");
        for key in ["PageUp", "PageDown", "Home", "End"] {
            assert!(!searching.contains(key), "rows={rows}: {searching}");
        }
    }

    // Outside the search field the very same rows still advertise the
    // navigation keys, including the shared page/edge wording.
    let idle = vault_row_keys_hint(2, false, false);
    assert_eq!(
        idle,
        format!("{} / {VAULT_MAIN_KEYS_HINT}", row_navigation_keys_hint(2))
    );
    assert!(idle.contains("↑↓: 行を選択"), "{idle}");
    assert!(idle.contains(LIST_PAGE_AND_EDGE_HINT), "{idle}");
}

#[::core::prelude::v1::test]
fn vault_row_keys_hint_advertises_the_main_command_keys() {
    let hint = vault_row_keys_hint(2, false, false);
    for token in [
        "/: 検索",
        "t: フィルタ",
        "s: 並び替え",
        "f: お気に入り",
        "y: TOTP をコピー",
        "p: パスワードをコピー",
        "u: ユーザー名をコピー",
        "g: 監査",
        "n: 生成",
        "c: 設定",
        "l: ロック",
        "Esc: 終了",
    ] {
        assert!(hint.contains(token), "missing {token} in {hint}");
    }
    assert!(!hint.contains("Enter"), "{hint}");

    // Search mode still hides every key hint because command letters
    // become search text. With an empty list the row keys and the
    // selection-dependent commands are dropped; the rest stay visible.
    assert_eq!(vault_row_keys_hint(2, true, false), "");
    assert_eq!(
        vault_row_keys_hint(0, false, false),
        VAULT_SELECTION_FREE_KEYS_HINT
    );
}

#[::core::prelude::v1::test]
fn vault_row_keys_hint_keeps_selection_free_commands_when_the_vault_is_empty() {
    let empty = vault_row_keys_hint(0, false, false);
    assert_eq!(empty, VAULT_SELECTION_FREE_KEYS_HINT, "{empty}");

    // Row-independent commands stay discoverable with no row to select.
    for token in [
        "/: 検索",
        "t: フィルタ",
        "s: 並び替え",
        "g: 監査",
        "n: 生成",
        "c: 設定",
        "l: ロック",
        "Esc: 終了",
    ] {
        assert!(empty.contains(token), "missing {token} in {empty}");
    }

    // Selection-dependent commands need a highlighted row and must go.
    for token in [
        "f: お気に入り",
        "y: TOTP をコピー",
        "p: パスワードをコピー",
        "u: ユーザー名をコピー",
    ] {
        assert!(!empty.contains(token), "unexpected {token} in {empty}");
    }

    // Nothing may promise a selectable row or the audit-only `Enter`.
    assert!(!empty.contains("↑↓"), "{empty}");
    assert!(!empty.contains(LIST_PAGE_AND_EDGE_HINT), "{empty}");
    assert!(!empty.contains("行を選択"), "{empty}");
    for key in ["PageUp", "PageDown", "Home", "End", "Enter"] {
        assert!(!empty.contains(key), "unexpected {key} in {empty}");
    }
    assert!(!empty.contains(" / / "), "{empty}");

    // Search mode remains fully silent: the letters become search text.
    assert_eq!(vault_row_keys_hint(0, true, false), "");

    // The non-empty branch keeps its established navigation prefix.
    let with_rows = vault_row_keys_hint(2, false, false);
    assert_eq!(
        with_rows,
        format!("{} / {VAULT_MAIN_KEYS_HINT}", row_navigation_keys_hint(2))
    );
}

#[::core::prelude::v1::test]
fn vault_row_keys_hint_drops_selection_dependent_keys_only_when_empty() {
    let selection_keys = [
        "f: お気に入り",
        "y: TOTP をコピー",
        "p: パスワードをコピー",
        "u: ユーザー名をコピー",
    ];

    let empty = vault_row_keys_hint(0, false, false);
    assert_eq!(empty, VAULT_SELECTION_FREE_KEYS_HINT, "{empty}");
    for token in selection_keys {
        assert!(!empty.contains(token), "unexpected {token} in {empty}");
    }

    let with_rows = vault_row_keys_hint(1, false, false);
    assert_eq!(
        with_rows,
        format!("{} / {VAULT_MAIN_KEYS_HINT}", row_navigation_keys_hint(1)),
        "{with_rows}"
    );
    for token in selection_keys {
        assert!(with_rows.contains(token), "missing {token} in {with_rows}");
    }

    // Both constants keep the same command order around the dropped keys.
    assert!(VAULT_MAIN_KEYS_HINT.starts_with("/: 検索 / t: フィルタ / s: 並び替え"));
    assert!(VAULT_MAIN_KEYS_HINT.ends_with("g: 監査 / n: 生成 / c: 設定 / l: ロック / Esc: 終了"));
}

#[::core::prelude::v1::test]
fn vault_row_keys_hint_appends_reedit_hint_for_a_confirmed_query() {
    // R2-UI-141: the re-edit keys used to appear only in the temporary
    // status installed after confirming a search. The persistent vault
    // header must name them too, without changing the established keys.
    let hint = crate::ui::keys::CONFIRMED_QUERY_REEDIT_HINT;
    for rows in [0, 2] {
        let base = vault_row_keys_hint(rows, false, false);
        let confirmed = vault_row_keys_hint(rows, false, true);
        assert_eq!(confirmed, format!("{base} / {hint}"), "rows={rows}");
        assert!(confirmed.ends_with(hint), "rows={rows}: {confirmed}");
        assert_eq!(confirmed.matches(hint).count(), 1, "{confirmed}");
        assert!(confirmed.contains("Esc: 終了"), "{confirmed}");
    }
    // A confirmed query needs no selected row: even an empty vault tells
    // the user how to refine the query that produced zero matches.
    let empty = vault_row_keys_hint(0, false, true);
    assert!(empty.contains(VAULT_SELECTION_FREE_KEYS_HINT), "{empty}");
    assert!(empty.contains(hint), "{empty}");
    assert!(!empty.contains("↑↓"), "{empty}");
}

#[::core::prelude::v1::test]
fn vault_row_keys_hint_hides_reedit_hint_until_a_query_is_confirmed() {
    let hint = crate::ui::keys::CONFIRMED_QUERY_REEDIT_HINT;
    for rows in [0, 2] {
        // Without a confirmed query the established key lists are intact.
        let idle = vault_row_keys_hint(rows, false, false);
        assert!(!idle.contains(hint), "rows={rows}: {idle}");
        let expected = if rows == 0 {
            VAULT_SELECTION_FREE_KEYS_HINT.to_string()
        } else {
            format!(
                "{} / {VAULT_MAIN_KEYS_HINT}",
                row_navigation_keys_hint(rows)
            )
        };
        assert_eq!(idle, expected, "rows={rows}");

        // While the search field owns the keyboard every hint is hidden:
        // typed characters start a fresh query, not a confirmed one.
        for query_nonempty in [false, true] {
            let searching = vault_row_keys_hint(rows, true, query_nonempty);
            assert_eq!(searching, "", "rows={rows}, query={query_nonempty}");
            assert!(!searching.contains(hint), "{searching}");
        }
    }
}

#[::core::prelude::v1::test]
fn audit_detail_line_uses_the_shared_row_keys_helper() {
    let report = Report {
        items: vec![crate::health::ItemReport {
            id: "item-1".into(),
            name: "Example".into(),
            kind: crate::model::ItemKind::Login,
            findings: Vec::new(),
        }],
        examined: 1,
        with_totp: 1,
        logins: 1,
    };
    let row_keys = row_selection_keys_hint(1);
    let line = audit_panel_detail_line(&report, false);
    assert!(line.contains(row_keys.as_str()), "{line}");

    let empty_line = audit_panel_detail_line(&Report::default(), false);
    assert!(!empty_line.contains(row_keys.as_str()), "{empty_line}");
    assert!(!empty_line.contains("Enter"), "{empty_line}");
}

#[::core::prelude::v1::test]
fn selected_audit_row_has_a_non_colour_marker() {
    let base = "[高] Example (Login)";
    assert_eq!(audit_row_label(base, false), base);
    assert_eq!(audit_row_label(base, true), format!("▶ {base}"));
    assert!(audit_row_label(base, true).starts_with("▶ "));
    assert_ne!(audit_row_label(base, true), audit_row_label(base, false));
}

#[::core::prelude::v1::test]
fn audit_row_text_replaces_visually_empty_names_with_placeholder() {
    let placeholder = crate::ui::app::ITEM_NAME_PLACEHOLDER;
    // Whitespace-only and Cf-only names both render as blank. The report
    // may arrive with such a name directly, so the label must not expose it.
    for raw in ["", " \t ", "\u{200b}", "\u{feff}\u{202e}", " \u{200b} "] {
        let item = ItemReport {
            id: "item-cf".into(),
            name: raw.into(),
            kind: crate::model::ItemKind::Login,
            findings: Vec::new(),
        };
        let text = audit_row_text(&item);
        assert!(
            text.contains(placeholder),
            "expected placeholder for {raw:?}, got {text:?}"
        );
        if !raw.is_empty() {
            assert!(!text.contains(raw), "raw name leaked into {text:?}");
        }
        assert!(text.starts_with("[?] "), "{text}");
        assert!(text.ends_with(" (ログイン)"), "{text}");
        // The marker is applied on top of the resolved text in both states.
        assert_eq!(audit_row_label(&text, false), text);
        assert_eq!(audit_row_label(&text, true), format!("▶ {text}"));
    }
}

#[::core::prelude::v1::test]
fn audit_row_text_keeps_visible_names_and_report_severity() {
    let item = ItemReport {
        id: "item-visible".into(),
        name: " alice ".into(),
        kind: crate::model::ItemKind::Login,
        findings: vec![crate::health::Finding::ReusedPassword { count: 2 }],
    };
    let text = audit_row_text(&item);
    assert_eq!(text, "[高]  alice  (ログイン)");
    assert!(!text.contains(crate::ui::app::ITEM_NAME_PLACEHOLDER));
}

#[::core::prelude::v1::test]
fn settings_editing_hint_names_every_literal_text_key() {
    // While editing, `+`/`-`, `1`-`6`, `i`/`u` and `n` (the generator-panel
    // jump key) look like settings commands but are inserted as characters
    // (`ui::keys` editing branch).
    let editing = settings_panel_key_hint(true);
    for token in [
        "+/-",
        "1-6",
        "i/u",
        "n（生成パネルへ）",
        "文字として入力",
        "設定値は変更しません",
    ] {
        assert!(editing.contains(token), "missing {token} in {editing}");
    }
    // The original hint and the editing-state scroll note must survive
    // the addition; the keyboard-scroll note belongs to the idle state.
    assert!(
        editing.contains(&settings_hint_for_panel(true)),
        "{editing}"
    );
    assert!(editing.contains(MOUSE_WHEEL_SCROLL_ONLY_HINT), "{editing}");
    assert!(!editing.contains(PANEL_SCROLL_KEYS_HINT), "{editing}");
    assert!(!editing.starts_with("入力中:"), "{editing}");

    // Outside editing those keys scroll the tracked body instead of being
    // literal text, so the extra note belongs only to the editing variant.
    let idle = settings_panel_key_hint(false);
    assert!(!idle.contains("設定値は変更しません"), "{idle}");
    assert_eq!(
        idle,
        format!(
            "{} / {}",
            settings_hint_for_panel(false),
            PANEL_SCROLL_KEYS_HINT
        )
    );
}

#[::core::prelude::v1::test]
fn settings_editing_hint_explains_the_generator_key_without_promising_a_jump() {
    let editing = settings_panel_key_hint(true);
    assert!(editing.contains("n（生成パネルへ）"), "{editing}");
    assert!(editing.contains("n: 生成へ は確定後に有効"), "{editing}");
    // The direct jump works only after Enter/Escape confirms the field, so
    // the summary line keeps hiding its own jump hint while editing: one
    // accurate explanation in the key guide, no duplicate promise.
    let editing_summary = settings_generator_summary_line(24, 6, true);
    assert!(!editing_summary.contains("n:"), "{editing_summary}");
    let idle_summary = settings_generator_summary_line(24, 6, false);
    assert!(idle_summary.contains("n: 生成へ"), "{idle_summary}");
    assert!(!settings_panel_key_hint(false).contains("n（生成パネルへ）"));
}
