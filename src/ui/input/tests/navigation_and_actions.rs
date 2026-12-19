use super::*;

#[::core::prelude::v1::test]
fn cycle_sort_deselects_and_rewinds() {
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
    view.selected_id = Some("a".into());
    let before_sort = view.sort;
    let before_rewind = view.rewind_calls;

    cycle_sort(&mut view);

    assert_ne!(
        view.sort, before_sort,
        "CycleSort must advance the sort key"
    );
    assert_eq!(
        view.selected_id, None,
        "the stale selection must be dropped"
    );
    assert_eq!(
        view.rewind_calls,
        before_rewind + 1,
        "a sort change rewinds like filter and search changes"
    );
}

#[::core::prelude::v1::test]
fn cycle_sort_status_follows_the_new_sort_key() {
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
    let before_sort = view.sort;
    let before = crate::ui::app::sort_cycle_status(before_sort, false);
    cycle_sort(&mut view);
    let after = crate::ui::app::sort_cycle_status(view.sort, false);

    assert_ne!(before, after, "a sort change must produce a new status");
    assert_eq!(
        after,
        crate::ui::app::sort_cycle_status(before_sort.next(), false),
        "the status must describe the sort now in effect"
    );
    assert_eq!(view.sort, before_sort.next());
    assert!(after.contains("並び順を切り替えました"), "{after}");
    assert!(after.contains(view.sort.label()), "{after}");
}

#[::core::prelude::v1::test]
fn audit_unavailable_status_matches_the_mouse_audit_tab_wording() {
    // The base text is the single shared constant also used by the mouse
    // audit tab in `ui::render::audit_unavailable_status`.
    let base = AUDIT_UNAVAILABLE_MESSAGE;
    assert_eq!(base, crate::ui::app::AUDIT_UNAVAILABLE_MESSAGE);
    assert_eq!(base, "監査レポートがありません（ログイン後に生成されます）");

    let clean = audit_unavailable_status(false);
    assert_eq!(clean, base);
    assert!(!clean.contains("[未保存"), "{clean}");

    // A keyboard request must not drop the persistent warning either.
    let dirty = audit_unavailable_status(true);
    assert_eq!(dirty, crate::ui::app::status_with_unsaved(base, true));
    assert!(dirty.contains("[未保存の設定変更があります]"), "{dirty}");
}

#[::core::prelude::v1::test]
fn mouse_only_click_stamps_idle_activity_like_apply_action() {
    // Regression for R2-UI-136: the report-absent audit-tab branch in
    // `ui::render` bypasses `apply_action`, so it must call
    // `stamp_activity` explicitly. Every input path now shares this single
    // timestamp mutation.
    let old = std::time::Instant::now()
        .checked_sub(std::time::Duration::from_secs(600))
        .unwrap_or_else(std::time::Instant::now);
    let mut last_activity = old;
    let now = std::time::Instant::now();
    let timeout = std::time::Duration::from_secs(300);

    // The precondition is not vacuous: a stale timestamp is idle-locked.
    assert!(crate::ui::timing::idle_lock_due(old, now, timeout));

    stamp_last_activity(&mut last_activity, now);

    assert_eq!(
        last_activity, now,
        "the click must stamp the idle timestamp"
    );
    assert_ne!(last_activity, old, "the stale timestamp must be replaced");
    assert!(
        !crate::ui::timing::idle_lock_due(last_activity, now, timeout),
        "a just-clicked user must not be idle-locked"
    );

    // The audit-tab click still keeps the unsaved marker in its status.
    let status = audit_unavailable_status(true);
    assert!(status.contains("[未保存の設定変更があります]"), "{status}");
}

#[::core::prelude::v1::test]
fn vault_g_without_report_routes_to_the_unavailable_status() {
    let mut value = context(Screen::Unlocked, Panel::Vault, "g");
    value.has_audit_report = false;
    let action = classify_key(&value);

    assert_eq!(action, UiAction::AuditUnavailable);
    assert_ne!(action, UiAction::None, "a bare `g` must never be inert");
    assert_eq!(audit_unavailable_status(false), AUDIT_UNAVAILABLE_MESSAGE);
}

#[::core::prelude::v1::test]
fn plain_row_click_reports_the_selected_row() {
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
    assert!(!view.searching, "precondition: a plain, non-search click");

    // A normal click has no search-confirmation status, yet a successful
    // selection must still install the selected-row status.
    let selected = view.select_index(1);
    assert!(selected);
    let status = row_click_status(&view, false, None, selected);
    assert_eq!(status.as_deref(), Some("項目を選択しました: Beta"));
    assert_eq!(view.selected_id.as_deref(), Some("b"));

    // The unsaved marker survives on this path too.
    let dirty = row_click_status(&view, true, None, true);
    let expected = crate::ui::app::status_with_unsaved("項目を選択しました: Beta", true);
    assert_eq!(dirty.as_deref(), Some(expected.as_str()));

    // A plain click that misses changes nothing, so no status is installed.
    assert_eq!(row_click_status(&view, false, None, false), None);
    // While searching, a missed click still keeps the count-based status.
    // The real panel path derives the status from the view, not from a
    // count-only wrapper that would advertise re-edit keys for no query.
    let confirmed = Some(search_finished_status_for_view(&view, false));
    assert_eq!(
        row_click_status(&view, false, confirmed.clone(), false),
        confirmed
    );
}

#[::core::prelude::v1::test]
fn keyboard_row_selection_reports_the_selected_name() {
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

    // An empty selection has no row to name, so the caller keeps its
    // existing status instead of inventing one.
    assert_eq!(selected_row_status(&view, false), None);

    // With no selection, a positive delta starts at the first visible row
    // (the same rule the real `move_selection` path uses), then a second
    // positive step reaches the second row.
    let next = {
        let visible = view.visible_items();
        view.next_index_in(&visible, 1)
    }
    .expect("precondition: two visible rows");
    view.selected_id = Some(view.visible_items()[next].id.clone());
    assert_eq!(view.selected_id.as_deref(), Some("a"));
    let second = {
        let visible = view.visible_items();
        view.next_index_in(&visible, 1)
    }
    .expect("second row");
    view.selected_id = Some(view.visible_items()[second].id.clone());
    let status = selected_row_status(&view, false);
    assert_eq!(status.as_deref(), Some("項目を選択しました: Beta"));
    assert_eq!(view.selected_id.as_deref(), Some("b"));

    // The unsaved marker survives on the keyboard path too, and the
    // wording matches the mouse click path exactly.
    let dirty = selected_row_status(&view, true);
    let click = selected_row_click_status(&view, true);
    assert_eq!(dirty.as_deref(), Some(click.as_str()));
    assert!(dirty.is_some_and(|text| text.contains("[未保存の設定変更があります]")));
}

#[::core::prelude::v1::test]
fn keyboard_row_selection_uses_the_empty_name_placeholder() {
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

    let placeholder = crate::ui::app::ITEM_NAME_PLACEHOLDER;
    let mut view = VaultViewState::new();
    // The same three name shapes the list row and detail row already cover:
    // empty, invisible-only (`Cf`) and visible.
    view.vault.items.push(item("empty", ""));
    view.vault.items.push(item("invisible", "\u{200b}"));
    view.vault.items.push(item("named", "Alpha"));

    let expected = format!("項目を選択しました: {placeholder}");
    for id in ["empty", "invisible"] {
        view.selected_id = Some(id.into());
        let status = selected_row_status(&view, false);
        assert_eq!(status.as_deref(), Some(expected.as_str()), "{id}");
        // The invisible character must not leak into the status either.
        assert!(!status.is_some_and(|text| text.contains('\u{200b}')));
    }

    // A visible name is still rendered verbatim.
    view.selected_id = Some("named".into());
    assert_eq!(
        selected_row_status(&view, false).as_deref(),
        Some("項目を選択しました: Alpha")
    );

    // The placeholder path keeps the persistent unsaved marker, just like
    // the ordinary-name path does.
    view.selected_id = Some("empty".into());
    let dirty = selected_row_status(&view, true).unwrap();
    assert_eq!(dirty, crate::ui::app::status_with_unsaved(&expected, true));
    assert!(dirty.contains("[未保存の設定変更があります]"));
}

#[::core::prelude::v1::test]
fn select_row_index_is_the_visible_render_position() {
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
    // Insertion order deliberately differs from the visible (sorted) order:
    // a click index is a position in `visible_items()`, not an item id and
    // not the order the items were added.
    view.vault.items.push(item("zeta", "Zulu"));
    view.vault.items.push(item("alpha", "Alpha"));
    view.vault.items.push(item("mid", "Mid"));

    let visible = view.visible_items();
    assert_eq!(
        visible
            .iter()
            .map(|row| row.id.as_str())
            .collect::<Vec<_>>(),
        vec!["alpha", "mid", "zeta"],
        "precondition: index 1 is the sorted middle row"
    );

    // The `ui::render` -> `UiAction::SelectRow` -> `select_index` contract:
    // the drawn index selects the item drawn at that index.
    let visible_len = visible.len();
    let clicked = 1usize;
    let expected_id = visible[clicked].id.clone();
    assert!(view.select_index(clicked));
    assert_eq!(view.selected_id.as_deref(), Some(expected_id.as_str()));
    assert_eq!(view.selected_id.as_deref(), Some("mid"));

    // A repeated click on the same index is not a change: the click path
    // uses this flag to decide whether to scroll.
    let before = view.rewind_calls;
    assert!(!view.select_index(clicked));
    assert_eq!(view.rewind_calls, before, "selection-only must not rewind");

    // An out-of-range draw index is rejected rather than clamped.
    assert!(!view.select_index(visible_len));
    assert_eq!(view.selected_id.as_deref(), Some("mid"));

    // Known limitation (documented in render.rs and keys.rs): the index is
    // not stable across a list snapshot change. Once "alpha" is gone the
    // same numeric index names a different item.
    view.vault.items.remove(1);
    let shifted = view.visible_items();
    assert_eq!(shifted.len(), 2);
    assert_eq!(shifted[clicked].id, "zeta");
    assert!(view.select_index(clicked));
    assert_eq!(view.selected_id.as_deref(), Some("zeta"));
}

#[::core::prelude::v1::test]
fn page_move_rows_is_a_multi_row_step() {
    const { assert!(PAGE_MOVE_ROWS > 1, "a page key must move more than one row") };
    assert_eq!(PAGE_MOVE_ROWS, 10);

    for (key, direction) in [("pageup", -1), ("pagedown", 1)] {
        for panel in [Panel::Vault, Panel::Audit] {
            assert_eq!(
                classify_key(&context(Screen::Unlocked, panel, key)),
                UiAction::MoveSelectionPage(direction),
                "{panel:?}/{key}"
            );
        }
    }
}

#[::core::prelude::v1::test]
fn page_move_hint_documents_the_fixed_row_count() {
    // GPUI does not expose the live visible-row count here, so the wording
    // must promise a fixed step rather than a viewport-sized page.
    assert_eq!(PAGE_MOVE_ROWS, 10);
    assert!(
        PAGE_MOVE_FIXED_ROWS_HINT.contains("固定10行"),
        "{PAGE_MOVE_FIXED_ROWS_HINT}"
    );
    assert!(
        PAGE_MOVE_FIXED_ROWS_HINT.contains("表示行数"),
        "{PAGE_MOVE_FIXED_ROWS_HINT}"
    );
}

#[::core::prelude::v1::test]
fn edge_move_delta_handles_empty_and_missing_selections() {
    assert_eq!(edge_move_delta(None, 0, SelectionEdge::First), None);
    assert_eq!(edge_move_delta(None, 0, SelectionEdge::Last), None);
    assert_eq!(edge_move_delta(Some(0), 0, SelectionEdge::Last), None);

    // With no selection the shared move helpers use the delta's sign only.
    assert_eq!(edge_move_delta(None, 5, SelectionEdge::First), Some(0));
    assert_eq!(edge_move_delta(None, 5, SelectionEdge::Last), Some(-1));

    // With a selection, the delta is the exact distance to the edge and a
    // stale out-of-range index is clamped before the distance is computed.
    assert_eq!(edge_move_delta(Some(3), 5, SelectionEdge::First), Some(-3));
    assert_eq!(edge_move_delta(Some(1), 5, SelectionEdge::Last), Some(3));
    assert_eq!(edge_move_delta(Some(3), 5, SelectionEdge::Last), Some(1));
    assert_eq!(edge_move_delta(Some(99), 5, SelectionEdge::Last), Some(0));
}

#[::core::prelude::v1::test]
fn empty_list_edge_keys_report_no_rows_instead_of_doing_nothing() {
    // `edge_move_delta` is the whole input to the dispatcher's empty
    // branch: every zero-length list (vault or audit, selected or not)
    // yields `None`, which is exactly the case that used to be silent.
    for edge in [SelectionEdge::First, SelectionEdge::Last] {
        for current in [None, Some(0), Some(9)] {
            assert_eq!(
                edge_move_delta(current, 0, edge),
                None,
                "no edge can be reached in an empty list: {edge:?}/{current:?}"
            );
        }
    }

    // The status installed by that branch names the missing rows instead
    // of claiming a move, and behaves like every other transient status.
    let clean = no_rows_status(false);
    assert_eq!(clean, NO_ROWS_MESSAGE);
    assert!(clean.contains("行がありません"), "{clean}");
    assert!(!clean.contains("[未保存"), "{clean}");

    for dirty in [false, true] {
        let status = no_rows_status(dirty);
        assert_eq!(
            status,
            crate::ui::app::status_with_unsaved(NO_ROWS_MESSAGE, dirty)
        );
        assert_eq!(
            status.contains("[未保存の設定変更があります]"),
            dirty,
            "{status}"
        );
    }
}

#[::core::prelude::v1::test]
fn edge_delta_selects_the_expected_row_through_the_shared_move_path() {
    use crate::model::{ItemData, VaultItem};
    use crate::ui::vault_view::VaultViewState;

    let mut view = VaultViewState::new();
    for id in ["a", "b", "c", "d"] {
        view.vault.items.push(VaultItem::new(
            id,
            id,
            ItemData::SecureNote {
                text: String::new().into(),
            },
        ));
    }
    let visible = view.visible_items();
    assert_eq!(visible.len(), 4, "precondition: four visible rows");

    // No selection: the sign-only branch still reaches the chosen edge.
    let delta = edge_move_delta(None, visible.len(), SelectionEdge::Last)
        .expect("four rows are selectable");
    assert_eq!(view.next_index_in(&visible, delta), Some(3));
    let delta = edge_move_delta(None, visible.len(), SelectionEdge::First)
        .expect("four rows are selectable");
    assert_eq!(view.next_index_in(&visible, delta), Some(0));

    // With a selection in the middle the exact distance lands on the edge
    // in one step, not one row away.
    view.select_index(1);
    let visible = view.visible_items();
    let delta = edge_move_delta(Some(1), visible.len(), SelectionEdge::Last)
        .expect("four rows are selectable");
    assert_eq!(delta, 2);
    assert_eq!(view.next_index_in(&visible, delta), Some(3));
    let delta = edge_move_delta(Some(1), visible.len(), SelectionEdge::First)
        .expect("four rows are selectable");
    assert_eq!(delta, -1);
    assert_eq!(view.next_index_in(&visible, delta), Some(0));
}

#[::core::prelude::v1::test]
fn focus_recovery_key_is_recognised() {
    assert!(is_focus_recovery_key(FOCUS_RECOVERY_KEY));
    assert!(is_focus_recovery_key("f1"));
    // Function-key names arrive in either ASCII case from different
    // backends; both must reach the observer's recovery branch.
    assert!(is_focus_recovery_key("F1"));
    assert!(!is_focus_recovery_key("f2"));
    assert!(!is_focus_recovery_key("F2"));
    assert!(!is_focus_recovery_key(""));
    // ASCII-only normalisation: a fullwidth lookalike is not the key.
    assert!(!is_focus_recovery_key("Ｆ１"));
}

#[::core::prelude::v1::test]
fn focus_recovery_key_never_changes_normal_classification() {
    // Every screen and panel must keep mapping the dedicated recovery key
    // to `None`, so the global observer cannot trigger a UI action.
    let mut contexts = vec![
        context(Screen::Locked, Panel::Vault, FOCUS_RECOVERY_KEY),
        context(Screen::Unlocked, Panel::Vault, FOCUS_RECOVERY_KEY),
        context(Screen::Unlocked, Panel::Audit, FOCUS_RECOVERY_KEY),
        context(Screen::Unlocked, Panel::Generator, FOCUS_RECOVERY_KEY),
        context(Screen::Unlocked, Panel::Settings, FOCUS_RECOVERY_KEY),
    ];
    // Editing modes (search, auth field, settings field) as well.
    let mut searching = context(Screen::Unlocked, Panel::Vault, FOCUS_RECOVERY_KEY);
    searching.searching = true;
    contexts.push(searching);
    let mut editing_auth = context(Screen::Locked, Panel::Vault, FOCUS_RECOVERY_KEY);
    editing_auth.editing_auth = true;
    contexts.push(editing_auth);
    let mut editing_settings = context(Screen::Unlocked, Panel::Settings, FOCUS_RECOVERY_KEY);
    editing_settings.editing_settings = true;
    contexts.push(editing_settings);

    for ctx in &contexts {
        assert_eq!(
            classify_key(ctx),
            UiAction::None,
            "the recovery key must stay inert in {ctx:?}"
        );
    }

    // A stray `key_char` must not turn F1 into inserted text either.
    let mut with_char = context(Screen::Unlocked, Panel::Vault, FOCUS_RECOVERY_KEY);
    with_char.key_char = Some("\u{f1}");
    assert_eq!(classify_key(&with_char), UiAction::None);

    // Recognising uppercase ASCII case in the observer must not change
    // classification: the echoed name stays inert in every mode.
    let mut upper = context(Screen::Unlocked, Panel::Vault, "F1");
    upper.key_char = Some("F1");
    assert_eq!(classify_key(&upper), UiAction::None);

    // Sanity check: the helper only fires for the dedicated key, and a
    // normal command key stays classified as before.
    assert!(!is_focus_recovery_key("l"));
    assert_eq!(
        classify_key(&context(Screen::Unlocked, Panel::Vault, "l")),
        UiAction::Lock
    );
}

#[::core::prelude::v1::test]
fn action_status_with_unsaved_keeps_the_marker_without_doubling_it() {
    let base = "クリップボードにコピーしました（30秒後に復元）";
    assert_eq!(action_status_with_unsaved(base, false), base);
    let dirty = action_status_with_unsaved(base, true);
    assert_eq!(dirty, crate::ui::app::status_with_unsaved(base, true));
    assert_eq!(
        action_status_with_unsaved(&dirty, true),
        dirty,
        "an already composed marker must not be appended twice"
    );
}
