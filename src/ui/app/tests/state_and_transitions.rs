use super::*;

#[::core::prelude::v1::test]
fn quit_gate_warns_only_when_settings_are_dirty() {
    assert_eq!(quit_gate_warning(true), Some(unsaved_quit_warning_status()));
    assert_eq!(quit_gate_warning(false), None);
    assert!(quit_gate_warning(true).is_some_and(|text| text.contains("w: 保存 / d: 破棄")));
}

#[::core::prelude::v1::test]
fn offline_restore_latch_follows_login_statuses_only() {
    let restored = crate::ui::logic::login_success_status(2, true);
    let fresh = crate::ui::logic::login_success_status(2, false);

    let (offline, reason) = next_offline_restore(false, None, &restored);
    assert!(offline, "a cache restore must latch the marker");
    assert_eq!(
        reason, None,
        "auth.rs drops sync_cause, so no reason exists"
    );

    // Any later transient status leaves the restored-data notice in place.
    let (still, _) = next_offline_restore(offline, reason, "項目を選択してください");
    assert!(still);
    let (still, _) = next_offline_restore(still, None, "ログイン失敗: 同期（r で再試行）");
    assert!(still, "a failed re-login keeps showing the cached vault");

    // Only a fresh sync clears it, along with any diagnostic reason.
    let (cleared, cleared_reason) =
        next_offline_restore(still, Some("sync_cause".to_string()), &fresh);
    assert!(!cleared);
    assert_eq!(cleared_reason, None);

    // Lock/unlock clearing is unconditional (reset_input_state), so an
    // unrelated first status must never set the marker on its own.
    assert!(!next_offline_restore(false, None, "ログイン中…").0);
}

#[::core::prelude::v1::test]
fn login_remaining_seconds_rounds_up_and_saturates() {
    use std::time::{Duration, Instant};

    let start = Instant::now();
    let timeout = Duration::from_secs(5);
    // The ticker fires on its own grid, so a partial second must still show
    // the full configured timeout instead of skipping a number.
    assert_eq!(login_remaining_seconds(start, timeout, start), 5);
    assert_eq!(
        login_remaining_seconds(start, timeout, start + Duration::from_millis(1)),
        5
    );
    assert_eq!(
        login_remaining_seconds(start, timeout, start + Duration::from_secs(1)),
        4
    );
    assert_eq!(
        login_remaining_seconds(start, timeout, start + Duration::from_millis(4_999)),
        1
    );
    assert_eq!(login_remaining_seconds(start, timeout, start + timeout), 0);
    // A slow attempt past its budget, or a clock that moved backwards,
    // never wraps into a huge remaining count.
    assert_eq!(
        login_remaining_seconds(start, timeout, start + Duration::from_secs(30)),
        0
    );
    assert_eq!(
        login_remaining_seconds(start + Duration::from_secs(2), timeout, start),
        5
    );
    // The one-second minimum still reads "残り 1 秒" right after start.
    assert_eq!(
        login_remaining_seconds(start, Duration::from_secs(1), start),
        1
    );
}

#[::core::prelude::v1::test]
fn login_progress_status_keeps_the_login_prefix_and_unsaved_marker() {
    let clean = login_progress_status(7, false);
    assert_eq!(clean, "ログイン中…（残り 7 秒）");
    assert_eq!(LOGIN_IN_PROGRESS_STATUS, "ログイン中…");
    assert!(clean.starts_with(LOGIN_IN_PROGRESS_STATUS));
    assert!(!clean.contains("[未保存"));
    let dirty = login_progress_status(7, true);
    assert_eq!(dirty, status_with_unsaved(&clean, true));
    assert!(dirty.contains("[未保存の設定変更があります]"));
    // The number-free start status never leaks a timeout/elapsed figure.
    for digit in '0'..='9' {
        assert!(!LOGIN_IN_PROGRESS_STATUS.contains(digit));
    }
}

#[::core::prelude::v1::test]
fn live_login_started_at_uses_state_not_status_text() {
    use crate::ui::login_generation::LoginGeneration;
    use std::time::Instant;

    let now = Instant::now();
    let mut generation = LoginGeneration::default();

    // No attempt has begun: nothing for the ticker to refresh.
    assert_eq!(live_login_started_at(None, None, generation), None);
    assert_eq!(live_login_started_at(Some(now), None, generation), None);
    assert_eq!(
        live_login_started_at(None, Some(LoginGeneration::default()), generation),
        None
    );

    let token = generation.begin();
    assert_eq!(
        live_login_started_at(Some(now), Some(token), generation),
        Some(now)
    );

    // Editing credentials or locking advances the generation through
    // `cancel_login`. A stale timestamp must not revive the countdown.
    generation.invalidate();
    assert_eq!(
        live_login_started_at(Some(now), Some(token), generation),
        None
    );
    // A token from an attempt that never started is never live either.
    assert_eq!(
        live_login_started_at(Some(now), Some(LoginGeneration::default()), generation),
        None
    );

    // A second attempt installs a new pair; the old token stays dead.
    let second = generation.begin();
    assert_eq!(
        live_login_started_at(Some(now), Some(second), generation),
        Some(now)
    );
    assert_eq!(
        live_login_started_at(Some(now), Some(token), generation),
        None
    );
}

#[::core::prelude::v1::test]
fn state_reset_clears_every_transient_input_mode() {
    let now = Instant::now();
    let mut state = dirty_state(now);
    assert!(state.auth.field().is_some());
    assert!(state.auth.login_failed());

    reset(&mut state, now);

    assert_eq!(state.editing, None);
    assert_eq!(state.auth.field(), None);
    assert!(!state.auth.login_failed());
    assert!(state.auth.client_secret().is_empty());
    assert!(state.auth.master_password().is_empty());
    assert_eq!(state.view.query, "");
    assert_eq!(state.view.filter, Filter::All);
    assert_eq!(state.view.sort, SortKey::NameAsc);
    assert!(!state.view.searching);
    assert_eq!(state.view.selected_id, None);
    assert!(state.generator.last_password.is_none());
    assert!(state.generator.last_passphrase.is_none());
    assert!(!state.totp.has_secret());
    assert_eq!(state.last_activity, now);
}

#[::core::prelude::v1::test]
fn state_reset_leaves_transition_owned_state_alone() {
    let now = Instant::now();
    let mut state = dirty_state(now);
    state.view.audit_report = Some(Report {
        items: Vec::new(),
        examined: 3,
        with_totp: 1,
        logins: 2,
    });
    let mut clipboard = ClipboardState::new();
    clipboard.begin_copy(Some("original".into()), now, 30);

    reset(&mut state, now);

    assert_eq!(
        state
            .view
            .audit_report
            .as_ref()
            .map(|report| report.examined),
        Some(3),
        "the unlock path recomputes the audit report after the reset"
    );
    assert!(
        clipboard.is_pending(),
        "clipboard restore must survive the reset"
    );
    assert_eq!(
        clipboard.take_restore().as_deref(),
        Some(&"original".to_string())
    );
}

#[::core::prelude::v1::test]
fn state_reset_is_idempotent() {
    let now = Instant::now();
    let mut state = dirty_state(now);
    reset(&mut state, now);
    reset(&mut state, now);

    assert_eq!(state.editing, None);
    assert_eq!(state.auth.field(), None);
    assert!(!state.view.searching);
    assert!(state.generator.last_password.is_none());
    assert!(!state.totp.has_secret());
    assert_eq!(state.last_activity, now);
}

#[::core::prelude::v1::test]
fn panel_exit_warning_points_back_to_the_panels_with_w_and_d() {
    let status = unsaved_panel_exit_status();
    assert!(status.contains("未保存"));
    assert!(status.contains("設定/生成パネルに戻り"));
    assert!(status.contains("w: 保存 / d: 破棄"));
}

#[::core::prelude::v1::test]
fn panel_return_guidance_only_appears_when_settings_panels_are_left() {
    // Settings -> Generator (and the reverse) keeps the user on a panel
    // with `w`/`d`, so the old "go back" text must not be emitted.
    for (from, to) in [
        (Panel::Settings, Panel::Generator),
        (Panel::Generator, Panel::Settings),
    ] {
        assert_eq!(
            unsaved_panel_exit_status_for(from, to, true),
            None,
            "{from:?} -> {to:?} stays inside the settings-owning panels"
        );
    }

    // Leaving for a panel without `w`/`d` still needs the pointer back.
    for from in [Panel::Settings, Panel::Generator] {
        for to in [Panel::Vault, Panel::Audit] {
            assert_eq!(
                unsaved_panel_exit_status_for(from, to, true),
                Some(unsaved_panel_exit_status()),
                "{from:?} -> {to:?} must point back to the save/discard keys"
            );
        }
    }

    // Clean state, no-op transitions and non-settings origins stay silent.
    assert_eq!(
        unsaved_panel_exit_status_for(Panel::Settings, Panel::Vault, false),
        None
    );
    assert_eq!(
        unsaved_panel_exit_status_for(Panel::Settings, Panel::Settings, true),
        None
    );
    assert_eq!(
        unsaved_panel_exit_status_for(Panel::Generator, Panel::Generator, true),
        None
    );
    assert_eq!(
        unsaved_panel_exit_status_for(Panel::Vault, Panel::Settings, true),
        None
    );
    assert_eq!(
        unsaved_panel_exit_status_for(Panel::Audit, Panel::Vault, true),
        None
    );
}

#[::core::prelude::v1::test]
fn collect_settings_notices_ignores_the_expected_first_run_case() {
    use crate::settings::SettingsLoadError;

    assert!(collect_settings_notices(None, None).is_empty());
    assert!(collect_settings_notices(None, Some(&SettingsLoadError::NotFound)).is_empty());
    let notices = collect_settings_notices(None, Some(&SettingsLoadError::ParseFailed));
    assert_eq!(notices, vec![SettingsLoadError::ParseFailed.message()]);
}

#[::core::prelude::v1::test]
fn panel_transition_only_finishes_an_active_search() {
    let mut view = VaultViewState::new();
    view.vault.items.push(crate::model::VaultItem::new(
        "a",
        "Alpha",
        ItemData::SecureNote {
            text: String::new().into(),
        },
    ));
    view.selected_id = Some("a".into());
    let rewinds = view.rewind_calls;
    let mut totp = TotpState::new();

    // An ordinary panel change with no search must preserve the selected
    // row and its scroll target: the raw `finish_search` rewinds
    // unconditionally, so the single API must guard it.
    finish_search_and_sync(&mut view, &mut totp);
    assert_eq!(view.selected_id.as_deref(), Some("a"));
    assert_eq!(view.rewind_calls, rewinds);

    // Leaving an actual search still drops the now-meaningless selection.
    view.searching = true;
    finish_search_and_sync(&mut view, &mut totp);
    assert!(!view.searching);
    assert_eq!(view.selected_id, None);
    assert_eq!(view.rewind_calls, rewinds + 1);
}

#[::core::prelude::v1::test]
fn finish_search_and_sync_consumes_a_stale_signal_without_a_search() {
    // Input handlers outside this write scope can deselect through the raw
    // view method and leave the stale-TOTP signal behind. The single finish
    // API must consume it even when no search is active, without rewinding.
    let mut view = VaultViewState::new();
    view.vault.items.push(crate::model::VaultItem::new(
        "a",
        "Alpha",
        ItemData::SecureNote {
            text: String::new().into(),
        },
    ));
    view.selected_id = Some("a".into());
    view.totp_stale_after_deselect = true;
    let rewinds = view.rewind_calls;
    let mut totp = TotpState::new();

    finish_search_and_sync(&mut view, &mut totp);

    assert!(!view.totp_stale_after_deselect);
    assert_eq!(view.selected_id.as_deref(), Some("a"));
    assert_eq!(view.rewind_calls, rewinds);
}

#[::core::prelude::v1::test]
fn finish_search_wires_deselection_to_totp_clear() {
    let mut view = VaultViewState::new();
    view.vault.items.push(crate::model::VaultItem::new(
        "a",
        "Alpha",
        ItemData::Login {
            username: "u".into(),
            password: Zeroizing::new("p".into()),
            totp: Zeroizing::new(TOTP_SECRET.into()),
            uris: Vec::new(),
        },
    ));
    view.selected_id = Some("a".into());

    let mut totp = TotpState::new();
    let _ = totp.display(TOTP_SECRET, 40);
    assert!(totp.has_secret(), "precondition: a secret is cached");

    // An ordinary sync with a still-matching selection keeps the secret.
    sync_totp_to_selection_state(&mut view, &mut totp);
    assert!(totp.has_secret(), "a matching selection must not be wiped");

    // Confirming the search drops the selection and, in one step, the
    // cached secret from the row that was just deselected. The new single
    // API guards the finish, so the test must actually be in search mode.
    view.searching = true;
    finish_search_and_sync(&mut view, &mut totp);
    assert_eq!(view.selected_id, None);
    assert!(
        !view.totp_stale_after_deselect,
        "the signal must be consumed"
    );
    assert!(
        !totp.has_secret(),
        "finish_search must not leave a stale TOTP secret behind"
    );

    // The view-only path used by callers that cannot see `TotpState`:
    // deselecting and then syncing must clear the cached secret too.
    let _ = totp.display(TOTP_SECRET, 40);
    assert!(totp.has_secret());
    view.selected_id = Some("a".into());
    view.deselect_and_rewind();
    sync_totp_to_selection_state(&mut view, &mut totp);
    assert!(
        !totp.has_secret(),
        "a plain sync must consume the stale signal raised by deselection"
    );
}

#[::core::prelude::v1::test]
fn panel_transition_restores_a_normal_status_after_an_edit_mode() {
    // The modes cleared by `set_panel` all install the "入力中:" prefix;
    // without this assertion the test would pass without exercising the
    // stale-status bug.
    assert!(crate::ui::input::text_edit_start_status(false).contains("入力中"));

    // With no edit mode active the caller keeps its existing status.
    for panel in [
        Panel::Vault,
        Panel::Audit,
        Panel::Generator,
        Panel::Settings,
    ] {
        assert_eq!(
            panel_transition_status_after_edit(
                panel,
                ExitedEditMode::None,
                &view_with_query(3, ""),
                false,
                None,
                None,
            ),
            None,
            "{panel:?} without an edit mode must not overwrite the status"
        );
    }

    for dirty in [false, true] {
        // Leaving a search keeps the count-aware vault message (or the
        // audit message when the audit panel is the destination).
        let vault = panel_transition_status_after_edit(
            Panel::Vault,
            ExitedEditMode::Search,
            &view_with_query(3, ""),
            dirty,
            None,
            None,
        )
        .unwrap();
        assert_eq!(vault, crate::ui::input::search_finished_status(3, dirty));
        assert!(!vault.contains("入力中"), "{vault}");

        let audit = panel_transition_status_after_edit(
            Panel::Audit,
            ExitedEditMode::Search,
            &view_with_query(3, ""),
            dirty,
            None,
            None,
        )
        .unwrap();
        assert_eq!(audit, audit_no_selection_status(dirty));
        assert!(!audit.contains("入力中"), "{audit}");

        // A confirmed search with no visible row gets the dedicated
        // message, not a prompt to select a non-existent row.
        let empty = panel_transition_status_after_edit(
            Panel::Vault,
            ExitedEditMode::Search,
            &view_with_query(0, ""),
            dirty,
            None,
            None,
        )
        .unwrap();
        assert_eq!(empty, crate::ui::input::search_finished_status(0, dirty));
        assert!(empty.contains("0件"), "{empty}");

        // A search left for a settings-owning panel keeps the settings
        // feedback (the destination still owns `w`/`d`).
        for panel in [Panel::Settings, Panel::Generator] {
            let status = panel_transition_status_after_edit(
                panel,
                ExitedEditMode::Search,
                &view_with_query(3, ""),
                dirty,
                None,
                None,
            )
            .unwrap();
            assert_eq!(
                status,
                crate::ui::input::settings_edit_finished_status(dirty),
                "{panel:?}"
            );
        }

        // Leaving a settings field keeps its save/discard guidance,
        // whichever panel is the destination.
        for panel in [
            Panel::Vault,
            Panel::Audit,
            Panel::Settings,
            Panel::Generator,
        ] {
            let status = panel_transition_status_after_edit(
                panel,
                ExitedEditMode::SettingsField,
                &view_with_query(3, ""),
                dirty,
                None,
                None,
            )
            .unwrap();
            assert_eq!(
                status,
                crate::ui::input::settings_edit_finished_status(dirty),
                "{panel:?}"
            );
            assert!(!status.contains("入力中"), "{status}");
        }

        // Leaving an auth field restores the lock-screen hint.
        let auth = panel_transition_status_after_edit(
            Panel::Vault,
            ExitedEditMode::AuthField,
            &view_with_query(3, ""),
            dirty,
            None,
            None,
        )
        .unwrap();
        assert_eq!(auth, crate::ui::input::auth_edit_finished_status(dirty));
        assert!(!auth.contains("入力中"), "{auth}");
    }
}

#[::core::prelude::v1::test]
fn panel_transition_status_distinguishes_the_exited_edit_mode() {
    // The old `was_editing: bool` made every edit mode landing on the
    // vault panel report a finished search, hiding the settings save
    // hint. The three modes must now produce three different statuses.
    let search = panel_transition_status_after_edit(
        Panel::Vault,
        ExitedEditMode::Search,
        &view_with_query(3, ""),
        false,
        None,
        None,
    )
    .unwrap();
    let settings = panel_transition_status_after_edit(
        Panel::Vault,
        ExitedEditMode::SettingsField,
        &view_with_query(3, ""),
        false,
        None,
        None,
    )
    .unwrap();
    let auth = panel_transition_status_after_edit(
        Panel::Vault,
        ExitedEditMode::AuthField,
        &view_with_query(3, ""),
        false,
        None,
        None,
    )
    .unwrap();
    assert_ne!(search, settings);
    assert_ne!(search, auth);
    assert_ne!(settings, auth);
    assert_eq!(search, crate::ui::input::search_finished_status(3, false));
    assert_eq!(
        settings,
        crate::ui::input::settings_edit_finished_status(false)
    );
    assert_eq!(auth, crate::ui::input::auth_edit_finished_status(false));
    assert!(settings.contains("w: 保存 / d: 破棄"), "{settings}");
    assert!(!settings.contains("項目を選択してください"), "{settings}");
    assert!(auth.contains("F1: フォーカス復帰"), "{auth}");

    // The unsaved marker survives every mode's restored status.
    for mode in [
        ExitedEditMode::Search,
        ExitedEditMode::SettingsField,
        ExitedEditMode::AuthField,
    ] {
        let clean = panel_transition_status_after_edit(
            Panel::Vault,
            mode,
            &view_with_query(3, ""),
            false,
            None,
            None,
        )
        .unwrap();
        let dirty = panel_transition_status_after_edit(
            Panel::Vault,
            mode,
            &view_with_query(3, ""),
            true,
            None,
            None,
        )
        .unwrap();
        assert_eq!(dirty, status_with_unsaved(&clean, true), "{mode:?}");
        assert!(dirty.contains("[未保存の設定変更があります]"), "{mode:?}");
    }
}

#[::core::prelude::v1::test]
fn panel_transition_keeps_the_search_reedit_guidance_for_a_live_query() {
    // R2-UI-152: leaving a confirmed search by switching panels used the
    // count-only composer, which never advertises the re-edit keys even
    // though `finish_search` keeps the query and the vault panel rebinds
    // Backspace/typed text to it. The view-derived composer must restore
    // that guidance for every panel transition that lands on the vault
    // panel, and drop it once the query is gone.
    let hint = crate::ui::keys::CONFIRMED_QUERY_REEDIT_HINT;
    assert!(hint.contains("Backspace"), "precondition: {hint}");

    for dirty in [false, true] {
        let mut view = view_with_query(3, "item-1");
        assert_eq!(view.visible_items().len(), 1, "precondition");

        let status = panel_transition_status_after_edit(
            Panel::Vault,
            ExitedEditMode::Search,
            &view,
            dirty,
            None,
            None,
        )
        .unwrap();
        assert_eq!(
            status,
            crate::ui::input::search_finished_status_for_view(&view, dirty)
        );
        assert!(status.contains(hint), "dirty {dirty}: {status}");
        assert!(
            status.contains(crate::ui::logic::no_selection_status()),
            "{status}"
        );
        assert!(!status.contains("入力中"), "{status}");
        assert_eq!(
            status.contains("[未保存の設定変更があります]"),
            dirty,
            "{status}"
        );

        // The old count-only path proves the bug: same count, no guidance.
        let count_only = crate::ui::input::search_finished_status(1, dirty);
        assert!(!count_only.contains(hint), "{count_only}");
        assert_ne!(status, count_only);

        // Emptying the query (Backspace to the last character) unbinds the
        // re-edit keys, so the status must stop advertising them.
        view.query.clear();
        let emptied = panel_transition_status_after_edit(
            Panel::Vault,
            ExitedEditMode::Search,
            &view,
            dirty,
            None,
            None,
        )
        .unwrap();
        assert!(!emptied.contains(hint), "dirty {dirty}: {emptied}");
        assert_eq!(
            emptied,
            crate::ui::input::search_finished_status_for_view(&view, dirty)
        );
        assert_eq!(
            emptied.contains("[未保存の設定変更があります]"),
            dirty,
            "{emptied}"
        );

        // An invisible-only query renders as "(なし)" and must not claim
        // the re-edit keys either (shared `is_visually_empty` rule).
        view.query = "\u{200b}".to_string();
        let invisible = panel_transition_status_after_edit(
            Panel::Vault,
            ExitedEditMode::Search,
            &view,
            dirty,
            None,
            None,
        )
        .unwrap();
        assert!(!invisible.contains(hint), "dirty {dirty}: {invisible}");
    }
}

#[::core::prelude::v1::test]
fn unsaved_marker_is_only_added_while_dirty() {
    assert_eq!(unsaved_status_suffix(false), "");
    assert_eq!(status_with_unsaved("ログイン成功", false), "ログイン成功");
    let dirty = status_with_unsaved("ログイン成功", true);
    assert!(dirty.starts_with("ログイン成功"));
    assert!(dirty.contains("[未保存の設定変更があります]"));
    assert_eq!(
        dirty,
        format!("ログイン成功{}", unsaved_status_suffix(true))
    );
    assert!(unsaved_quit_warning_status().contains("未保存の設定変更があります"));
    assert!(unsaved_quit_warning_status().contains("w: 保存 / d: 破棄"));
}

#[::core::prelude::v1::test]
fn login_uri_text_shows_none_for_absent_uris() {
    use crate::model::LoginUri;

    // No URI at all.
    assert_eq!(login_uri_text(&[]), "なし");
    // Empty, whitespace-only and invisible-only values are absent, not
    // invalid: `mask_uri` would otherwise report `(不正な URI)` for them.
    assert_eq!(login_uri_text(&[LoginUri::new("")]), "なし");
    assert_eq!(login_uri_text(&[LoginUri::new("  \t ")]), "なし");
    assert_eq!(
        login_uri_text(&[LoginUri::new("\u{200b}\u{feff}\u{202e}")]),
        "なし"
    );
    // A real URI is still masked to scheme + host.
    assert_eq!(
        login_uri_text(&[LoginUri::new("https://user:token@example.com/secret")]),
        "https://example.com"
    );
}

#[::core::prelude::v1::test]
fn login_uri_text_skips_absent_leading_uris() {
    use crate::model::LoginUri;

    let uris = [
        LoginUri::new(""),
        LoginUri::new("  \t "),
        LoginUri::new("\u{200b}\u{feff}"),
        LoginUri::new("https://user:token@example.com/secret"),
        LoginUri::new("https://other.example.org/path"),
    ];
    let shown = login_uri_text(&uris);
    assert_eq!(
        shown, "https://example.com",
        "the first visible URI must win even behind blank entries"
    );
    assert!(
        !shown.contains("user:token"),
        "the chosen URI must be masked: {shown}"
    );

    // All entries absent: still the "なし" placeholder, never "(不正な URI)".
    let absent = [
        LoginUri::new(""),
        LoginUri::new(" \u{202e} "),
        LoginUri::new("   "),
    ];
    assert_eq!(login_uri_text(&absent), "なし");
    assert_eq!(login_uri_text(&[]), "なし");

    // A single blank entry followed by a valid one must not hide it.
    assert_eq!(
        login_uri_text(&[
            LoginUri::new("\u{00ad}"),
            LoginUri::new("https://a.example.com")
        ]),
        "https://a.example.com"
    );
}
