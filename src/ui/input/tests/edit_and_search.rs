use super::*;

#[::core::prelude::v1::test]
fn text_edit_start_status_explains_arrow_key_ownership() {
    let status = text_edit_start_status(false);
    assert!(status.contains("矢印キー"), "{status}");
    assert!(status.contains("GPUI"), "{status}");
    assert_eq!(
        status,
        format!(
            "{TEXT_EDIT_ARROW_KEYS_HINT} / {TEXT_EDIT_BACKSPACE_HINT} / Enter: 確定 / Esc: 取り消し"
        )
    );
}

#[::core::prelude::v1::test]
fn text_edit_start_status_guides_backspace_in_every_editing_mode() {
    // R2-UI-140: search has no inline editing hint, so the status bar is
    // the only place that can advertise `UiAction::BackspaceSearch`
    // (keys.rs). The same status is installed by EditAuthField,
    // EditSettingsField and StartSearch; pin the phrase and verify it is
    // identical to the auth/settings inline wording rather than a new copy.
    let status = text_edit_start_status(false);
    assert_eq!(TEXT_EDIT_BACKSPACE_HINT, "Backspace: 削除");
    assert!(
        status.contains(TEXT_EDIT_BACKSPACE_HINT),
        "search editing must advertise Backspace: {status}"
    );
    assert!(
        crate::ui::logic::auth_hint(true).contains(TEXT_EDIT_BACKSPACE_HINT),
        "auth and search editing must use the same Backspace wording"
    );
    assert!(
        crate::ui::logic::settings_hint(true).contains(TEXT_EDIT_BACKSPACE_HINT),
        "settings and search editing must use the same Backspace wording"
    );

    // The extra guidance is still a transient edit, not a save.
    assert_eq!(
        text_edit_start_status(true),
        crate::ui::app::status_with_unsaved(&status, true)
    );
}

#[::core::prelude::v1::test]
fn text_edit_start_status_keeps_the_unsaved_marker() {
    let clean = text_edit_start_status(false);
    assert_eq!(
        clean,
        format!(
            "{TEXT_EDIT_ARROW_KEYS_HINT} / {TEXT_EDIT_BACKSPACE_HINT} / Enter: 確定 / Esc: 取り消し"
        )
    );
    assert!(!clean.contains("[未保存"), "{clean}");

    // All three callers (EditAuthField, EditSettingsField, StartSearch)
    // install this status while editing. Entering a mode is not a save, so
    // the persistent warning must survive just like on any other transient
    // status.
    let dirty = text_edit_start_status(true);
    assert_eq!(dirty, crate::ui::app::status_with_unsaved(&clean, true));
    assert!(dirty.contains("[未保存の設定変更があります]"), "{dirty}");
    assert!(dirty.contains("入力中"), "{dirty}");
}

#[::core::prelude::v1::test]
fn settings_edit_finished_status_keeps_the_unsaved_marker() {
    let clean = settings_edit_finished_status(false);
    assert_eq!(clean, "入力を確定しました（w: 保存 / d: 破棄）");
    let dirty = settings_edit_finished_status(true);
    assert_eq!(
        dirty,
        crate::ui::app::status_with_unsaved(clean.as_str(), true)
    );
    assert!(
        dirty.contains("[未保存の設定変更があります]"),
        "confirming a field is not a save: {dirty}"
    );
}

#[::core::prelude::v1::test]
fn settings_digit_keys_insert_text_while_editing() {
    // While a settings field is being edited, `1`/`2` must stay literal
    // text: the non-editing bindings open ServerUrl/Email fields
    // (`ui::keys::classify_key`), which would clobber the field being typed
    // into. This pins the contract at the classifier boundary.
    let mut value = context(Screen::Unlocked, Panel::Settings, "1");
    value.editing_settings = true;
    assert_eq!(
        classify_key(&value),
        UiAction::InsertSettingsText("1".into()),
        "settings/1 while editing"
    );

    value.key = "2";
    assert_eq!(
        classify_key(&value),
        UiAction::InsertSettingsText("2".into()),
        "settings/2 while editing"
    );

    // The echoed-glyph path (layout/IME) keeps the same contract.
    value.key = "1";
    value.key_char = Some("1");
    assert_eq!(
        classify_key(&value),
        UiAction::InsertSettingsText("1".into()),
        "settings/1 with an explicit key_char"
    );

    // Outside editing mode the same keys retain their field-opening
    // bindings, so the mode boundary is the only difference.
    value.key_char = None;
    value.editing_settings = false;
    value.key = "1";
    assert_eq!(
        classify_key(&value),
        UiAction::EditSettingsField(crate::ui::state::SettingsField::ServerUrl)
    );
    value.key = "2";
    assert_eq!(
        classify_key(&value),
        UiAction::EditSettingsField(crate::ui::state::SettingsField::Email)
    );
}

#[::core::prelude::v1::test]
fn confirming_auth_or_search_clears_the_editing_status() {
    // The installed status really does carry the "入力中" prefix;
    // otherwise this test would pass without exercising the stale-status
    // bug. The inline lock-screen hint deliberately omits that prefix so
    // it is not drawn twice (see `logic::auth_hint`).
    assert!(text_edit_start_status(false).contains("入力中"));
    assert!(!crate::ui::logic::auth_hint(true).contains("入力中"));

    for dirty in [false, true] {
        let auth = auth_edit_finished_status(dirty);
        assert_eq!(
            auth,
            crate::ui::app::status_with_unsaved(crate::ui::logic::auth_hint(false), dirty)
        );
        assert!(!auth.contains("入力中"), "{auth}");
        assert!(auth.contains("F1: フォーカス復帰"), "{auth}");

        let search = search_finished_status_with_query(true, 3, dirty);
        assert_eq!(
            search,
            crate::ui::app::status_with_unsaved(
                &format!(
                    "{} / {}",
                    crate::ui::logic::no_selection_status_for_count(3),
                    crate::ui::keys::CONFIRMED_QUERY_REEDIT_HINT
                ),
                dirty
            )
        );
        assert!(!search.contains("入力中"), "{search}");
        assert_eq!(
            search.contains("[未保存の設定変更があります]"),
            dirty,
            "{search}"
        );

        // A confirmed search with no matches must not ask the user to
        // select a row: the dedicated message keeps the unsaved marker.
        let empty = search_finished_status_with_query(true, 0, dirty);
        assert_eq!(
            empty,
            crate::ui::app::status_with_unsaved(
                &format!(
                    "{} / {}",
                    crate::ui::logic::NO_SEARCH_RESULTS_STATUS,
                    crate::ui::keys::CONFIRMED_QUERY_REEDIT_HINT
                ),
                dirty
            )
        );
        assert!(!empty.contains("項目を選択してください"), "{empty}");
    }
}

#[::core::prelude::v1::test]
fn confirmed_search_status_guides_the_requery_keys() {
    // Enter/Escape keep the query, and the vault panel rebinds Backspace
    // and typed text to edit it. The restored status must say so for both
    // the "select a row" and the "no matches" cases, clean or dirty.
    let hint = crate::ui::keys::CONFIRMED_QUERY_REEDIT_HINT;
    assert!(hint.contains("Backspace"));
    assert!(hint.contains("文字入力"));

    for count in [0, 1, 7] {
        for dirty in [false, true] {
            let status = search_finished_status_with_query(true, count, dirty);
            assert!(
                status.contains(hint),
                "count {count}, dirty {dirty}: {status}"
            );
            assert!(
                status.contains(crate::ui::logic::no_selection_status_for_count(count).as_str()),
                "count {count}, dirty {dirty}: {status}"
            );
            assert_eq!(
                status.contains("[未保存の設定変更があります]"),
                dirty,
                "{status}"
            );
        }
    }
}

#[::core::prelude::v1::test]
fn confirmed_status_hints_only_while_a_query_exists() {
    let hint = crate::ui::keys::CONFIRMED_QUERY_REEDIT_HINT;
    for count in [0, 2] {
        for dirty in [false, true] {
            let base = crate::ui::logic::no_selection_status_for_count(count);
            let with_query = search_finished_status_with_query(true, count, dirty);
            assert_eq!(
                with_query,
                crate::ui::app::status_with_unsaved(&format!("{base} / {hint}"), dirty)
            );

            let without_query = search_finished_status_with_query(false, count, dirty);
            assert_eq!(
                without_query,
                crate::ui::app::status_with_unsaved(&base, dirty)
            );
            assert!(!without_query.contains(hint), "{without_query}");
            assert_eq!(
                without_query.contains("[未保存の設定変更があります]"),
                dirty,
                "{without_query}"
            );
        }
    }
}

#[::core::prelude::v1::test]
fn confirmed_search_with_an_invisible_query_drops_the_reedit_hint() {
    // R2-UI-122: `vault_search_query_text` in render.rs shows "(なし)" for a
    // visually empty query, while this status used a raw `is_empty()` check
    // and still advertised the re-edit keys. Both now share the same rule.
    use crate::model::{ItemData, VaultItem};
    use crate::ui::vault_view::VaultViewState;

    let mut view = VaultViewState::new();
    view.vault.items.push(VaultItem::new(
        "a",
        "Alpha",
        ItemData::SecureNote {
            text: String::new().into(),
        },
    ));
    let hint = crate::ui::keys::CONFIRMED_QUERY_REEDIT_HINT;

    for query in ["", "  \t", "\u{200b}", "\u{202e}"] {
        assert!(
            crate::ui::app::is_visually_empty(query),
            "precondition: {query:?}"
        );
        view.query = query.to_string();
        for dirty in [false, true] {
            let status = search_finished_status_for_view(&view, dirty);
            assert!(!status.contains(hint), "{query:?}, dirty {dirty}: {status}");
            let base = crate::ui::logic::no_selection_status_for_count(view.visible_items().len());
            assert_eq!(status, crate::ui::app::status_with_unsaved(&base, dirty));
            assert_eq!(
                status.contains("[未保存の設定変更があります]"),
                dirty,
                "{status}"
            );
        }
    }

    // A query with visible content keeps the re-edit hint as before.
    view.query = "Alpha".to_string();
    for dirty in [false, true] {
        let status = search_finished_status_for_view(&view, dirty);
        assert!(status.contains(hint), "dirty {dirty}: {status}");
        assert_eq!(
            status,
            search_finished_status_with_query(true, view.visible_items().len(), dirty)
        );
    }
}

#[::core::prelude::v1::test]
fn confirmed_query_nonempty_unifies_status_and_key_classification() {
    // R2-UI-127: an invisible-only query is rendered as "(なし)" and the
    // status drops the re-edit hint, but `key_down` used a raw `is_empty()`
    // check. That kept Backspace and typed text bound to query editing in
    // key classification alone. Both paths now share this one helper.
    use crate::model::{ItemData, VaultItem};
    use crate::ui::vault_view::VaultViewState;

    let mut view = VaultViewState::new();
    view.vault.items.push(VaultItem::new(
        "a",
        "Alpha",
        ItemData::SecureNote {
            text: String::new().into(),
        },
    ));
    let hint = crate::ui::keys::CONFIRMED_QUERY_REEDIT_HINT;

    for query in ["", "  \t", "\u{200b}", "\u{202e}", "\u{feff}"] {
        assert!(crate::ui::app::is_visually_empty(query), "{query:?}");
        view.query = query.to_string();
        assert!(!confirmed_query_nonempty(&view.query), "{query:?}");

        // Status path: no re-edit hint for a visually empty query.
        let status = search_finished_status_for_view(&view, false);
        assert!(!status.contains(hint), "{query:?}: {status}");

        // Classification path: the `KeyContext` `key_down` now builds with
        // the same flag must not enter the editing branches either.
        let mut ctx = context(Screen::Unlocked, Panel::Vault, "backspace");
        ctx.query_nonempty = confirmed_query_nonempty(&view.query);
        assert_eq!(classify_key(&ctx), UiAction::None, "{query:?}");
        ctx.key = "a";
        assert_eq!(classify_key(&ctx), UiAction::None, "{query:?}");
    }

    for query in ["Alpha", " a ", "a\u{200b}"] {
        view.query = query.to_string();
        assert!(confirmed_query_nonempty(&view.query), "{query:?}");

        let status = search_finished_status_for_view(&view, false);
        assert!(status.contains(hint), "{query:?}: {status}");

        let mut ctx = context(Screen::Unlocked, Panel::Vault, "backspace");
        ctx.query_nonempty = confirmed_query_nonempty(&view.query);
        assert_eq!(classify_key(&ctx), UiAction::BackspaceQuery, "{query:?}");
        ctx.key = "a";
        assert_eq!(
            classify_key(&ctx),
            UiAction::InsertQueryText("a".into()),
            "{query:?}"
        );
    }
}

#[::core::prelude::v1::test]
fn count_only_search_status_never_claims_a_reedit_query() {
    // A count-only caller cannot tell whether a confirmed query still
    // exists, so this wrapper must not hard-code "a query exists": an
    // emptied query no longer binds Backspace/typed text to re-editing.
    // `panel_transition_status_after_edit` now uses the view-derived
    // composer; this pins the remaining count-only contract.
    let hint = crate::ui::keys::CONFIRMED_QUERY_REEDIT_HINT;
    for count in [0, 2] {
        for dirty in [false, true] {
            let status = search_finished_status(count, dirty);
            assert_eq!(
                status,
                crate::ui::app::status_with_unsaved(
                    &crate::ui::logic::no_selection_status_for_count(count),
                    dirty
                ),
                "count {count}, dirty {dirty}"
            );
            assert!(
                !status.contains(hint),
                "a count-only caller cannot promise re-edit keys: {status}"
            );
        }
    }
}

#[::core::prelude::v1::test]
fn reedit_hint_follows_the_confirmed_query_through_edits() {
    use crate::model::{ItemData, VaultItem};
    use crate::ui::vault_view::VaultViewState;

    let mut view = VaultViewState::new();
    for id in ["a", "b"] {
        view.vault.items.push(VaultItem::new(
            id,
            id,
            ItemData::SecureNote {
                text: String::new().into(),
            },
        ));
    }
    view.start_search();
    view.push_query("Zq");
    assert_eq!(view.visible_items().len(), 0, "precondition: no match");

    let confirmed = finish_search_from_row_click(&mut view, false);
    assert!(
        confirmed.contains(crate::ui::keys::CONFIRMED_QUERY_REEDIT_HINT),
        "{confirmed}"
    );

    // One character left: still a query, so the hint stays.
    let one_left = backspace_confirmed_query(&mut view, false);
    assert_eq!(view.query, "Z");
    assert!(
        one_left.contains(crate::ui::keys::CONFIRMED_QUERY_REEDIT_HINT),
        "{one_left}"
    );

    // Removing the last character must drop the hint with the query.
    let empty = backspace_confirmed_query(&mut view, false);
    assert_eq!(view.query, "");
    assert_eq!(view.visible_items().len(), 2);
    assert_eq!(
        empty,
        crate::ui::app::status_with_unsaved(crate::ui::logic::no_selection_status(), false)
    );
    assert!(
        !empty.contains(crate::ui::keys::CONFIRMED_QUERY_REEDIT_HINT),
        "{empty}"
    );

    // Confirming the now-empty query, and a missed click that falls back
    // to the same view-derived status, must not resurrect the hint.
    let reconfirmed = finish_search_from_row_click(&mut view, false);
    assert!(
        !reconfirmed.contains(crate::ui::keys::CONFIRMED_QUERY_REEDIT_HINT),
        "{reconfirmed}"
    );
    let click_fallback = selected_row_click_status(&view, false);
    assert!(
        !click_fallback.contains(crate::ui::keys::CONFIRMED_QUERY_REEDIT_HINT),
        "{click_fallback}"
    );

    // Adding a character again restores the hint and keeps the marker.
    let refined = insert_confirmed_query(&mut view, "A", true);
    assert_eq!(view.query, "A");
    assert!(
        refined.contains(crate::ui::keys::CONFIRMED_QUERY_REEDIT_HINT),
        "{refined}"
    );
    assert!(refined.contains("[未保存の設定変更があります]"));
}

#[::core::prelude::v1::test]
fn row_click_during_search_confirms_search_and_restores_status() {
    use crate::model::{ItemData, VaultItem};
    use crate::ui::vault_view::VaultViewState;

    fn item(id: &str, name: &str) -> VaultItem {
        VaultItem::new(
            id,
            name,
            ItemData::SecureNote {
                text: String::new().into(),
            },
        )
    }

    let mut view = VaultViewState::new();
    view.vault.items.push(item("a", "Alpha"));
    view.vault.items.push(item("b", "Beta"));
    view.start_search();
    view.push_query("Beta");
    assert!(view.searching);
    assert_eq!(view.visible_items().len(), 1, "precondition: query matches");
    let before = view.rewind_calls;

    // This is the status the render.rs click handler installs via
    // `apply_action(UiAction::SelectRow(..))`.
    let status = finish_search_from_row_click(&mut view, false);

    assert!(!view.searching, "a row click confirms the search");
    assert_eq!(view.query, "Beta", "confirming keeps the query");
    assert_eq!(view.rewind_calls, before + 1);
    assert_eq!(status, search_finished_status_for_view(&view, false));
    assert!(!status.contains("入力中"), "{status}");

    // A click that leaves zero matches must show the dedicated message.
    let mut empty = VaultViewState::new();
    empty.start_search();
    empty.push_query("missing");
    let empty_status = finish_search_from_row_click(&mut empty, false);
    assert_eq!(empty_status, search_finished_status_for_view(&empty, false));
    assert!(empty_status.contains("0件"), "{empty_status}");
    assert!(!empty_status.contains("入力中"), "{empty_status}");

    // The unsaved marker survives the confirmation.
    let dirty_status = finish_search_from_row_click(&mut view, true);
    assert_eq!(dirty_status, search_finished_status_for_view(&view, true));
    assert!(dirty_status.contains("[未保存の設定変更があります]"));
}

#[::core::prelude::v1::test]
fn row_click_during_search_replaces_the_no_selection_status_after_selecting() {
    use crate::model::{ItemData, VaultItem};
    use crate::ui::vault_view::VaultViewState;

    fn item(id: &str, name: &str) -> VaultItem {
        VaultItem::new(
            id,
            name,
            ItemData::SecureNote {
                text: String::new().into(),
            },
        )
    }

    let mut view = VaultViewState::new();
    view.vault.items.push(item("a", "Alpha"));
    view.vault.items.push(item("b", "Beta"));
    view.start_search();
    view.push_query("Beta");
    assert!(view.searching);
    assert_eq!(view.visible_items().len(), 1, "precondition: one match");

    // This is the ordering of `UiAction::SelectRow`: confirm the search,
    // then select the clicked row, then compose the status from the view.
    let stale = finish_search_from_row_click(&mut view, false);
    assert_eq!(
        stale,
        crate::ui::app::status_with_unsaved(
            &format!(
                "{} / {}",
                crate::ui::logic::no_selection_status(),
                crate::ui::keys::CONFIRMED_QUERY_REEDIT_HINT
            ),
            false
        )
    );
    assert!(view.select_index(0));
    let status = selected_row_click_status(&view, false);

    assert_eq!(status, "項目を選択しました: Beta", "{status}");
    assert_ne!(status, crate::ui::logic::no_selection_status());
    assert!(!status.contains("入力中"), "{status}");
    assert_eq!(view.selected_id.as_deref(), Some("b"));

    // The unsaved marker survives the replacement just like the stale
    // search-confirmation status did.
    let dirty = selected_row_click_status(&view, true);
    assert_eq!(dirty, crate::ui::app::status_with_unsaved(&status, true));
    assert!(dirty.contains("[未保存の設定変更があります]"), "{dirty}");

    // A click that misses selects nothing, so it must not claim a
    // selection either: the count-based status stays in place.
    let mut out = VaultViewState::new();
    out.vault.items.push(item("a", "Alpha"));
    out.start_search();
    out.push_query("Alpha");
    let confirmation = finish_search_from_row_click(&mut out, false);
    assert!(!out.select_index(3), "precondition: out of range");
    assert_eq!(out.selected_id, None);
    assert_eq!(selected_row_click_status(&out, false), confirmation);
}

#[::core::prelude::v1::test]
fn backspace_after_confirmed_search_updates_the_count_status() {
    use crate::model::{ItemData, VaultItem};
    use crate::ui::vault_view::VaultViewState;

    let mut view = VaultViewState::new();
    view.vault.items.push(VaultItem::new(
        "a",
        "Alpha",
        ItemData::SecureNote {
            text: String::new().into(),
        },
    ));
    view.vault.items.push(VaultItem::new(
        "b",
        "Beta",
        ItemData::SecureNote {
            text: String::new().into(),
        },
    ));
    view.start_search();
    // Two characters that match nothing, so one backspace still leaves an
    // empty result set and only the second restores the full list.
    view.push_query("Zq");
    assert_eq!(view.visible_items().len(), 0, "precondition: no matches");
    let confirmed = finish_search_from_row_click(&mut view, false);
    assert!(!view.searching);
    assert_eq!(
        confirmed,
        crate::ui::app::status_with_unsaved(
            &format!(
                "{} / {}",
                crate::ui::logic::NO_SEARCH_RESULTS_STATUS,
                crate::ui::keys::CONFIRMED_QUERY_REEDIT_HINT
            ),
            false
        )
    );

    // One backspace leaves "Z": still zero matches, so the "0件" text is
    // recomputed rather than left stale from the confirmation.
    let before = view.rewind_calls;
    let still_empty = backspace_confirmed_query(&mut view, false);
    assert_eq!(view.query, "Z");
    assert_eq!(view.visible_items().len(), 0);
    assert_eq!(still_empty, search_finished_status_for_view(&view, false));
    assert_eq!(
        still_empty,
        crate::ui::app::status_with_unsaved(
            &format!(
                "{} / {}",
                crate::ui::logic::NO_SEARCH_RESULTS_STATUS,
                crate::ui::keys::CONFIRMED_QUERY_REEDIT_HINT
            ),
            false
        )
    );
    assert_eq!(view.rewind_calls, before + 1, "each backspace rewinds");

    // The next backspace empties the query: the generic selection prompt
    // replaces the zero-match message, and the re-edit hint goes away with
    // the query it described.
    let status = backspace_confirmed_query(&mut view, false);
    assert_eq!(view.query, "");
    assert_eq!(view.visible_items().len(), 2);
    assert_eq!(status, search_finished_status_with_query(false, 2, false));
    assert_eq!(
        status,
        crate::ui::app::status_with_unsaved(crate::ui::logic::no_selection_status(), false)
    );
    assert!(!status.contains("0件"), "{status}");
    assert!(
        !status.contains(crate::ui::keys::CONFIRMED_QUERY_REEDIT_HINT),
        "an empty query must not advertise re-edit keys: {status}"
    );

    // The unsaved marker is preserved in both count branches.
    view.push_query("Zq");
    let dirty_empty = backspace_confirmed_query(&mut view, true);
    assert_eq!(dirty_empty, search_finished_status_for_view(&view, true));
    assert!(dirty_empty.contains("[未保存の設定変更があります]"));
    let dirty_found = backspace_confirmed_query(&mut view, true);
    assert_eq!(
        dirty_found,
        search_finished_status_with_query(false, 2, true)
    );
    assert!(dirty_found.contains("[未保存の設定変更があります]"));
    assert!(!dirty_found.contains(crate::ui::keys::CONFIRMED_QUERY_REEDIT_HINT));
}

#[::core::prelude::v1::test]
fn insert_after_confirmed_search_updates_the_count_status() {
    use crate::model::{ItemData, VaultItem};
    use crate::ui::vault_view::VaultViewState;

    fn item(id: &str) -> VaultItem {
        VaultItem::new(
            id,
            id,
            ItemData::SecureNote {
                text: String::new().into(),
            },
        )
    }

    let mut view = VaultViewState::new();
    view.vault.items.push(item("Alpha"));
    view.vault.items.push(item("Beta"));
    view.start_search();
    view.push_query("Zq");
    let confirmed = finish_search_from_row_click(&mut view, false);
    assert!(!view.searching);
    assert_eq!(
        confirmed,
        crate::ui::app::status_with_unsaved(
            &format!(
                "{} / {}",
                crate::ui::logic::NO_SEARCH_RESULTS_STATUS,
                crate::ui::keys::CONFIRMED_QUERY_REEDIT_HINT
            ),
            false
        )
    );

    // Appending text refines the confirmed query without re-entering
    // search mode (so `/` can still start a fresh search later).
    let before = view.rewind_calls;
    let still_empty = insert_confirmed_query(&mut view, "x", false);
    assert_eq!(view.query, "Zqx");
    assert!(!view.searching);
    assert_eq!(view.visible_items().len(), 0);
    assert_eq!(still_empty, search_finished_status_for_view(&view, false));
    assert_eq!(
        still_empty,
        crate::ui::app::status_with_unsaved(
            &format!(
                "{} / {}",
                crate::ui::logic::NO_SEARCH_RESULTS_STATUS,
                crate::ui::keys::CONFIRMED_QUERY_REEDIT_HINT
            ),
            false
        )
    );
    assert_eq!(view.rewind_calls, before + 1, "each query edit rewinds");

    // Once the refined query matches, the "0件" message is replaced and
    // the unsaved marker survives both count branches.
    let mut found = VaultViewState::new();
    found.vault.items.push(item("Alpha"));
    found.vault.items.push(item("Beta"));
    found.start_search();
    found.push_query("Bet");
    finish_search_from_row_click(&mut found, false);
    let status = insert_confirmed_query(&mut found, "a", false);
    assert_eq!(found.query, "Beta");
    assert_eq!(found.visible_items().len(), 1);
    assert_eq!(status, search_finished_status_for_view(&found, false));
    assert!(!status.contains("0件"), "{status}");

    let dirty_empty = insert_confirmed_query(&mut view, "y", true);
    assert_eq!(dirty_empty, search_finished_status_for_view(&view, true));
    assert!(dirty_empty.contains("[未保存の設定変更があります]"));
}

#[::core::prelude::v1::test]
fn discard_owned_auth_field_clears_only_the_active_field() {
    let mut auth = crate::ui::auth_state::AuthState::new();
    auth.set_field(Some(AuthField::ClientId));
    auth.push_text("client");
    auth.set_field(Some(AuthField::ClientSecret));
    auth.push_text("secret");
    auth.set_field(Some(AuthField::MasterPassword));
    auth.push_text("master");

    // Cancelling the password edit drains only that field; the other
    // credentials and the active-field marker are left intact.
    discard_owned_auth_field(&mut auth, AuthField::MasterPassword);
    assert_eq!(auth.master_password(), "");
    assert_eq!(auth.client_id(), "client");
    assert_eq!(auth.client_secret(), "secret");
    assert_eq!(auth.field(), Some(AuthField::MasterPassword));

    // A shared field has no buffer in AuthState, so the helper is inert.
    discard_owned_auth_field(&mut auth, AuthField::ServerUrl);
    assert_eq!(auth.client_id(), "client");
    assert_eq!(auth.client_secret(), "secret");
}

#[::core::prelude::v1::test]
fn cancel_after_confirm_restores_the_confirmed_value_not_the_disk_value() {
    // Regression: Enter confirms a value in memory but does not save it.
    // Escape of a later re-edit used to fall back to the disk/default
    // value (or an empty field), silently losing that confirmed value.
    let mut auth = crate::ui::auth_state::AuthState::new();
    let mut settings = crate::settings::Settings::default();
    let mut view = crate::ui::vault_view::VaultViewState::new();

    // Shared auth field.
    let target = EditTarget::Auth(AuthField::ServerUrl);
    settings.server_url = "https://confirmed.example".into();
    let snapshot = edit_snapshot(target, &auth, &settings, &view);
    settings.server_url.push_str("/edited");
    restore_edit_value(target, &snapshot.value, &mut auth, &mut settings, &mut view);
    assert_eq!(settings.server_url, "https://confirmed.example");

    // Owned secret field: the legacy fallback drained it to empty.
    let target = EditTarget::Auth(AuthField::ClientSecret);
    auth.set_field(Some(AuthField::ClientSecret));
    auth.push_text("confirmed-secret");
    let snapshot = edit_snapshot(target, &auth, &settings, &view);
    auth.push_text("!");
    assert_eq!(auth.client_secret(), "confirmed-secret!");
    restore_edit_value(target, &snapshot.value, &mut auth, &mut settings, &mut view);
    assert_eq!(auth.client_secret(), "confirmed-secret");

    // Settings panel field.
    let target = EditTarget::Settings(crate::ui::state::SettingsField::Email);
    settings.email = "confirmed@example.com".into();
    let snapshot = edit_snapshot(target, &auth, &settings, &view);
    settings.email = "edited@example.com".into();
    restore_edit_value(target, &snapshot.value, &mut auth, &mut settings, &mut view);
    assert_eq!(settings.email, "confirmed@example.com");

    // Search: confirm a query, re-edit with `/`, then cancel.
    let target = EditTarget::Search;
    view.query = "confirmed".into();
    view.finish_search();
    let snapshot = edit_snapshot(target, &auth, &settings, &view);
    view.start_search();
    view.push_query("edited");
    assert_eq!(view.query, "edited");
    restore_edit_value(target, &snapshot.value, &mut auth, &mut settings, &mut view);
    assert_eq!(view.query, "confirmed");
}

#[::core::prelude::v1::test]
fn cancelled_search_status_drops_the_reedit_hint() {
    let hint = crate::ui::keys::CONFIRMED_QUERY_REEDIT_HINT;
    for count in [0, 2] {
        for dirty in [false, true] {
            let status = cancelled_search_status(count, dirty);
            assert!(!status.contains(hint), "{status}");
            assert_eq!(
                status,
                crate::ui::app::status_with_unsaved(
                    &crate::ui::logic::no_selection_status_for_count(count),
                    dirty
                )
            );
        }
    }
    let clean = cancelled_search_status(2, false);
    assert_eq!(
        cancelled_search_status(2, true),
        crate::ui::app::status_with_unsaved(&clean, true)
    );
}

#[::core::prelude::v1::test]
fn cancelled_edit_statuses_report_discard_and_keep_the_unsaved_marker() {
    for (clean, dirty) in [
        (
            auth_edit_cancelled_status(false),
            auth_edit_cancelled_status(true),
        ),
        (
            settings_edit_cancelled_status(false),
            settings_edit_cancelled_status(true),
        ),
    ] {
        assert!(clean.contains("取り消し"), "{clean}");
        assert!(!clean.contains("[未保存"), "{clean}");
        assert_eq!(dirty, crate::ui::app::status_with_unsaved(&clean, true));
        assert!(dirty.contains("[未保存の設定変更があります]"), "{dirty}");
    }
    assert_ne!(
        auth_edit_cancelled_status(false),
        auth_edit_finished_status(false)
    );
    assert_ne!(
        settings_edit_cancelled_status(false),
        settings_edit_finished_status(false)
    );
}
