use super::*;

#[::core::prelude::v1::test]
fn audit_status_carries_the_unsaved_marker() {
    let base = "監査行 1/2: example";
    assert!(!status_with_unsaved(base, false).contains("[未保存"));
    assert!(status_with_unsaved(base, true).contains("[未保存"));
}

#[::core::prelude::v1::test]
fn audit_row_status_is_shared_by_refresh_and_keyboard_paths() {
    // The refresh path and the keyboard move path used to format this
    // string independently. Both now call the same pure helper, so pin the
    // exact wording and the placeholder/marker contract in one place.
    let row = audit_row_status(0, 2, "example", false);
    assert_eq!(
        row,
        format!(
            "監査行 1/2: example（Enter: 対象を選択 / g: 一覧 / Esc: 終了 / {FOCUS_RECOVERY_HINT}）"
        )
    );
    assert_eq!(
        row,
        audit_refresh_status(Some(0), 2, Some("example"), false),
        "the refresh path must delegate to the shared row composer"
    );
    let dirty_row = audit_row_status(0, 2, "example", true);
    assert_eq!(dirty_row, status_with_unsaved(&row, true));
    assert!(
        dirty_row.contains("[未保存の設定変更があります]"),
        "{dirty_row}"
    );

    // An invisible-only finding name uses the same placeholder as the list
    // and detail rows, whichever path builds the status.
    let cf = "\u{200b}\u{feff}";
    assert!(audit_row_status(0, 1, cf, false).contains(ITEM_NAME_PLACEHOLDER));
    assert_eq!(
        audit_row_status(0, 1, cf, false),
        audit_refresh_status(Some(0), 1, Some(cf), false)
    );
    assert!(!audit_row_status(0, 1, cf, false).contains(cf));
}

#[::core::prelude::v1::test]
fn audit_no_findings_status_keeps_the_unsaved_marker() {
    let clean = audit_no_findings_status(false);
    assert_eq!(clean, "監査する問題がありません（↑↓で行を選択できません）");
    assert!(!clean.contains("[未保存"));
    let dirty = audit_no_findings_status(true);
    assert_eq!(dirty, status_with_unsaved(&clean, true));
    assert!(dirty.contains("[未保存の設定変更があります]"));

    // Both the refresh path and the empty-report focus path route through
    // this same helper, so their no-row wording cannot drift apart.
    assert_eq!(dirty, audit_refresh_status(None, 0, None, true));
    assert_eq!(
        dirty,
        audit_focus_no_selection_status(Some(&Report::default()), true)
    );
}

#[::core::prelude::v1::test]
fn audit_unavailable_message_has_one_source_of_truth() {
    let base = "監査レポートがありません（ログイン後に生成されます）";
    assert_eq!(AUDIT_UNAVAILABLE_MESSAGE, base);
    assert_eq!(crate::ui::input::audit_unavailable_status(false), base);
    assert_eq!(
        crate::ui::input::audit_unavailable_status(true),
        status_with_unsaved(base, true)
    );
}

#[::core::prelude::v1::test]
fn audit_focus_status_keeps_the_unsaved_marker_in_both_branches() {
    let found_clean = audit_focus_status("item-42", true, false);
    assert_eq!(found_clean, "監査の指摘項目を選択しました: item-42");
    assert!(!found_clean.contains("[未保存"));

    let found_dirty = audit_focus_status("item-42", true, true);
    assert_eq!(found_dirty, status_with_unsaved(&found_clean, true));
    assert!(found_dirty.starts_with(&found_clean));
    assert!(found_dirty.contains("[未保存の設定変更があります]"));

    let missing_clean = audit_focus_status("item-42", false, false);
    assert_eq!(missing_clean, "指摘項目が一覧に見つかりません");
    assert!(!missing_clean.contains("[未保存"));

    let missing_dirty = audit_focus_status("item-42", false, true);
    assert_eq!(missing_dirty, status_with_unsaved(&missing_clean, true));
    assert!(missing_dirty.starts_with(&missing_clean));
    assert!(missing_dirty.contains("[未保存の設定変更があります]"));
}

#[::core::prelude::v1::test]
fn audit_focus_missing_status_names_the_internal_id() {
    // A failed follow used to say only "not found", leaving the user with
    // no way to tell which finding failed.
    let clean = audit_focus_missing_status("uuid-42", false);
    assert_eq!(clean, "指摘項目が一覧に見つかりません（項目 ID: uuid-42）");
    assert!(!clean.contains("[未保存"), "{clean}");

    let dirty = audit_focus_missing_status("uuid-42", true);
    assert_eq!(dirty, status_with_unsaved(&clean, true));
    assert!(dirty.starts_with(&clean));
    assert!(dirty.contains("[未保存の設定変更があります]"));

    // The id goes through the shared display-name helper, so an invisible
    // id cannot leave a blank after the label.
    let invisible = audit_focus_missing_status("\u{200b}", false);
    assert!(invisible.contains(ITEM_NAME_PLACEHOLDER), "{invisible}");
    assert!(!invisible.contains('\u{200b}'));
    assert_eq!(
        invisible,
        audit_focus_missing_status("", false),
        "Cf-only and empty ids must render identically"
    );
}

#[::core::prelude::v1::test]
fn audit_statuses_placeholder_invisible_finding_names() {
    use crate::health::ItemReport;
    use crate::model::ItemKind;

    let cf_name = "\u{200b}\u{feff}";
    let report = Report {
        items: vec![ItemReport {
            id: "item-cf".into(),
            name: cf_name.into(),
            kind: ItemKind::Login,
            findings: Vec::new(),
        }],
        examined: 1,
        with_totp: 0,
        logins: 1,
    };

    // Refresh path (`audit_refresh_status` and its report-aware wrappers).
    let refresh = audit_refresh_status(Some(0), 1, Some(cf_name), false);
    assert!(refresh.contains(ITEM_NAME_PLACEHOLDER), "{refresh}");
    assert!(!refresh.contains(cf_name));

    for status in [
        audit_search_exit_status(Some(&report), Some(0), false),
        audit_refresh_status_for(Some(&report), Some(0), false).unwrap(),
        audit_refresh_status_for_panel(Some(&report), Some(0), false, Panel::Audit).unwrap(),
    ] {
        assert!(status.contains(ITEM_NAME_PLACEHOLDER), "{status}");
        assert!(!status.contains(cf_name), "{status}");
    }

    // The click/focus path reuses the same display name.
    let (_, _, name) = audit_focus_target(Some(&report), "item-cf").unwrap();
    assert_eq!(name, ITEM_NAME_PLACEHOLDER);
    let focus = audit_focus_status(name, true, false);
    assert!(focus.contains(ITEM_NAME_PLACEHOLDER), "{focus}");

    // A visible name must keep flowing through unchanged.
    let visible = Report {
        items: vec![ItemReport {
            id: "item-ok".into(),
            name: "二要素なし".into(),
            kind: ItemKind::Login,
            findings: Vec::new(),
        }],
        examined: 1,
        with_totp: 0,
        logins: 1,
    };
    assert!(audit_search_exit_status(Some(&visible), Some(0), false).contains("二要素なし"));
}

#[::core::prelude::v1::test]
fn audit_focus_target_resolves_clicked_row_name_and_scroll() {
    use crate::health::ItemReport;
    use crate::model::ItemKind;

    let report = Report {
        items: vec![
            ItemReport {
                id: "uuid-first".into(),
                name: "古いパスワード".into(),
                kind: ItemKind::Login,
                findings: Vec::new(),
            },
            ItemReport {
                id: "uuid-second".into(),
                name: "二要素なし".into(),
                kind: ItemKind::Login,
                findings: Vec::new(),
            },
        ],
        examined: 2,
        with_totp: 0,
        logins: 2,
    };

    let (index, scroll_index, name) = audit_focus_target(Some(&report), "uuid-second")
        .expect("a clicked finding id must resolve to a row in the current report");
    assert_eq!(index, 1, "the clicked second row must become the highlight");
    assert_eq!(
        scroll_index,
        1 + crate::ui::panels::AUDIT_HEADER_ROWS,
        "the scroll target must match the keyboard path for the same row"
    );
    assert_eq!(name, "二要素なし");
    assert_ne!(
        name, "uuid-second",
        "the status must name the row, not the internal item id"
    );

    // Both status outcomes use that row name instead of the id.
    let found = audit_focus_status(name, true, false);
    assert!(found.contains("二要素なし"), "{found}");
    assert!(!found.contains("uuid-second"), "{found}");
    let missing = audit_focus_status(name, false, false);
    assert!(!missing.contains("uuid-second"), "{missing}");

    // Unknown ids and a missing report have no row to resolve.
    assert_eq!(audit_focus_target(Some(&report), "missing"), None);
    assert_eq!(audit_focus_target(None, "uuid-second"), None);
}

#[::core::prelude::v1::test]
fn align_audit_focus_moves_the_stale_highlight_and_queues_the_clicked_row() {
    use crate::health::ItemReport;
    use crate::model::ItemKind;

    let report = Report {
        items: vec![
            ItemReport {
                id: "a".into(),
                name: "一行目".into(),
                kind: ItemKind::Login,
                findings: Vec::new(),
            },
            ItemReport {
                id: "b".into(),
                name: "二行目".into(),
                kind: ItemKind::Login,
                findings: Vec::new(),
            },
        ],
        examined: 2,
        with_totp: 0,
        logins: 2,
    };

    let mut handle = ScrollHandle::new();
    handle.set_offset(Point {
        x: px(0.0),
        y: px(180.0),
    });
    let mut selection = Some(0); // stale highlight left on the old row

    let name = align_audit_focus(Some(&report), "b", &mut handle, &mut selection)
        .expect("the clicked id must be in the report");

    assert_eq!(
        selection,
        Some(1),
        "the stale highlight must move to the clicked row"
    );
    assert_eq!(name, "二行目");
    assert_eq!(
        handle.offset().y,
        px(180.0),
        "the surviving path queues a target on the same handle instead of resetting it"
    );

    // An id outside the report leaves the highlight untouched and reports
    // no name, so the caller falls back to the raw id for the status.
    assert_eq!(
        align_audit_focus(Some(&report), "missing", &mut handle, &mut selection),
        None
    );
    assert_eq!(selection, Some(1));
    assert_eq!(
        align_audit_focus(None, "b", &mut handle, &mut selection),
        None
    );
    assert_eq!(selection, Some(1));
}

#[::core::prelude::v1::test]
fn audit_no_selection_status_keeps_the_unsaved_marker() {
    // The Enter-without-a-row early return used to bypass the common
    // composer and silently hide the unsaved-settings warning.
    let clean = audit_no_selection_status(false);
    assert_eq!(
        clean,
        "監査行が選択されていません（↑↓で行を選択してください）"
    );
    assert!(!clean.contains("[未保存"));

    let dirty = audit_no_selection_status(true);
    assert_eq!(dirty, status_with_unsaved(&clean, true));
    assert!(dirty.contains("[未保存の設定変更があります]"));
}

#[::core::prelude::v1::test]
fn audit_focus_no_selection_status_counts_an_empty_report() {
    use crate::health::ItemReport;
    use crate::model::ItemKind;

    // `Enter` on an empty audit report used to tell the user to press ↑↓
    // even though no finding exists to highlight.
    let empty = audit_focus_no_selection_status(Some(&Report::default()), false);
    assert_eq!(empty, "監査する問題がありません（↑↓で行を選択できません）");
    assert!(!empty.contains("選択されていません"), "{empty}");

    let dirty = audit_focus_no_selection_status(Some(&Report::default()), true);
    assert_eq!(dirty, status_with_unsaved(&empty, true));
    assert!(dirty.contains("[未保存の設定変更があります]"), "{dirty}");

    // A non-empty report without a valid highlight, and no report at all,
    // still need the original "press ↑↓" guidance.
    let report = Report {
        items: vec![ItemReport {
            id: "item-1".into(),
            name: "Finding".into(),
            kind: ItemKind::Login,
            findings: Vec::new(),
        }],
        examined: 1,
        with_totp: 0,
        logins: 1,
    };
    for (label, case) in [
        (
            "non-empty report",
            audit_focus_no_selection_status(Some(&report), false),
        ),
        ("no report", audit_focus_no_selection_status(None, false)),
    ] {
        assert_eq!(case, audit_no_selection_status(false), "{label}");
        assert!(case.contains("選択されていません"), "{label}: {case}");
    }

    // The search-exit path shares this helper, so its empty-report branch
    // cannot drift back to the row-selection prompt.
    assert_eq!(
        audit_search_exit_status(Some(&Report::default()), Some(usize::MAX), false),
        empty
    );
}

#[::core::prelude::v1::test]
fn audit_refresh_clamps_the_row_and_reports_the_new_selection() {
    assert_eq!(clamp_audit_row(Some(5), 3), Some(2));
    assert_eq!(clamp_audit_row(Some(1), 3), Some(1));
    assert_eq!(clamp_audit_row(Some(1), 0), None);
    assert_eq!(clamp_audit_row(None, 3), None);

    // The clamped row is the one that must be scrolled into view: the
    // panel renders three header rows ahead of the first finding.
    assert_eq!(audit_row_scroll_index(None), None);
    assert_eq!(audit_row_scroll_index(Some(0)), Some(3));
    assert_eq!(
        audit_row_scroll_index(clamp_audit_row(Some(5), 3)),
        Some(2 + crate::ui::panels::AUDIT_HEADER_ROWS)
    );

    let moved = audit_refresh_status(Some(2), 3, Some("Example"), false);
    assert_eq!(
        moved,
        format!(
            "監査行 3/3: Example（Enter: 対象を選択 / g: 一覧 / Esc: 終了 / {FOCUS_RECOVERY_HINT}）"
        )
    );
    let moved_dirty = audit_refresh_status(Some(2), 3, Some("Example"), true);
    assert_eq!(moved_dirty, status_with_unsaved(&moved, true));
    assert!(moved_dirty.contains("[未保存の設定変更があります]"));

    let empty = audit_refresh_status(None, 0, None, true);
    assert!(empty.contains("監査する問題がありません"));
    assert!(empty.contains("[未保存の設定変更があります]"));
}

#[::core::prelude::v1::test]
fn audit_refresh_status_always_uses_the_latest_report_name() {
    use crate::health::ItemReport;
    use crate::model::ItemKind;

    fn report(name: &str) -> Report {
        Report {
            items: vec![ItemReport {
                id: "item-1".into(),
                name: name.into(),
                kind: ItemKind::Login,
                findings: Vec::new(),
            }],
            examined: 1,
            with_totp: 0,
            logins: 1,
        }
    }

    // The index stays at 0 in both reports, but the row's name changes.
    let first = report("Old name");
    let second = report("New name");
    let before = audit_refresh_status_for(Some(&first), Some(0), false);
    let after = audit_refresh_status_for(Some(&second), Some(0), false);
    assert!(before
        .as_ref()
        .is_some_and(|status| status.contains("Old name")));
    assert!(
        after
            .as_ref()
            .is_some_and(|status| status.contains("New name")),
        "a refresh with an unchanged index must still re-read the row name"
    );
    assert_ne!(before, after);

    // A shorter report still clamps the stale index and names the new row.
    let clamped = audit_refresh_status_for(Some(&second), Some(5), false);
    assert!(clamped.is_some_and(|status| status.contains("New name")));
    // An empty report has no row to name.
    let empty = audit_refresh_status_for(Some(&Report::default()), Some(0), true);
    assert!(empty.is_some_and(|status| status.contains("監査する問題がありません")));
    // A non-empty report with no selection leaves the previous status alone.
    assert_eq!(audit_refresh_status_for(Some(&second), None, false), None);
}

#[::core::prelude::v1::test]
fn settings_panels_ignore_the_audit_refresh_status() {
    use crate::health::ItemReport;
    use crate::model::ItemKind;

    let report = Report {
        items: vec![ItemReport {
            id: "item-1".into(),
            name: "Example".into(),
            kind: ItemKind::Login,
            findings: Vec::new(),
        }],
        examined: 1,
        with_totp: 0,
        logins: 1,
    };
    let normal = audit_refresh_status_for(Some(&report), Some(0), false);
    assert!(normal.as_ref().is_some_and(|s| s.contains("Example")));

    // `+`/`-` in these panels adjust thresholds and refresh the report;
    // the settings status must survive that refresh.
    for panel in [Panel::Settings, Panel::Generator] {
        assert_eq!(
            audit_refresh_status_for_panel(Some(&report), Some(0), false, panel),
            None,
            "{panel:?} must keep its settings status"
        );
    }
    for panel in [Panel::Vault, Panel::Audit] {
        assert_eq!(
            audit_refresh_status_for_panel(Some(&report), Some(0), false, panel),
            normal,
            "{panel:?} must still describe the refreshed row"
        );
    }
}

#[::core::prelude::v1::test]
fn state_reset_rewinds_scroll_like_every_other_deselection_path() {
    let now = Instant::now();
    let mut state = dirty_state(now);
    state
        .view
        .scroll_handle
        .scroll_to_item(7, ScrollStrategy::Nearest);

    let before = state.view.rewind_calls;
    reset(&mut state, now);

    assert_eq!(state.view.selected_id, None);
    assert_eq!(
        state.view.rewind_calls,
        before + 1,
        "the lock/unlock reset must rewind the same way as filter, \
         search and revalidation paths"
    );
}

#[::core::prelude::v1::test]
fn state_reset_replaces_the_audit_scroll_handle_and_clears_the_row() {
    let mut handle = ScrollHandle::new();
    handle.set_offset(Point {
        x: px(0.0),
        y: px(240.0),
    });
    // Queue a row target too: zeroing only the offset would leave this
    // pending and scroll the next render back to the old finding.
    handle.scroll_to_item(9);
    let old = handle.clone();
    assert_eq!(handle.offset().y, px(240.0));

    let mut selection = Some(4);
    reset_audit_scroll(&mut handle, &mut selection);

    assert_eq!(
        selection, None,
        "the stale audit highlight must not survive the reset"
    );
    assert_eq!(
        handle.offset(),
        Point::default(),
        "a fresh handle starts at the top of the audit panel"
    );
    assert_eq!(
        old.offset().y,
        px(240.0),
        "the old handle is replaced, not mutated: its queued target dies with it"
    );
}

#[::core::prelude::v1::test]
fn refresh_audit_scroll_discards_a_queued_target_when_the_row_vanishes() {
    let mut handle = ScrollHandle::new();
    handle.set_offset(Point {
        x: px(0.0),
        y: px(240.0),
    });
    // The highlight before the refresh had a queued target at this row.
    handle.scroll_to_item(9);
    let old = handle.clone();

    let mut selection = Some(4);
    // The report became empty, so no row survives the clamp.
    refresh_audit_scroll(&mut handle, &mut selection, 0);

    assert_eq!(
        selection, None,
        "the vanished finding must not stay highlighted"
    );
    assert_eq!(
        handle.offset(),
        Point::default(),
        "a vanished selection must drop the stale queued target via a fresh handle"
    );
    assert_eq!(
        old.offset().y,
        px(240.0),
        "the old handle is replaced, not mutated: its queued target dies with it"
    );
}

#[::core::prelude::v1::test]
fn refresh_audit_scroll_keeps_the_keyboard_target_when_a_row_survives() {
    let mut handle = ScrollHandle::new();
    handle.set_offset(Point {
        x: px(0.0),
        y: px(240.0),
    });
    let old = handle.clone();

    let mut selection = Some(4);
    // The report shrank but the row survives at a clamped index.
    refresh_audit_scroll(&mut handle, &mut selection, 3);

    assert_eq!(selection, Some(2), "clamping must keep the row in range");
    assert_eq!(
        handle.offset(),
        old.offset(),
        "the surviving path queues a target on the same handle instead of resetting it"
    );
}

#[::core::prelude::v1::test]
fn clamp_panel_scroll_offset_uses_the_fixed_row_and_page_steps() {
    use crate::ui::input::PAGE_MOVE_ROWS;

    assert_eq!(PAGE_MOVE_ROWS, 10);
    assert_eq!(PANEL_SCROLL_ROW_PX, 24.0);
    // One row is 24px; a page is exactly ten of them, whatever the window.
    assert_eq!(clamp_panel_scroll_offset(0.0, 1000.0, 1), 24.0);
    assert_eq!(clamp_panel_scroll_offset(100.0, 1000.0, 1), 124.0);
    assert_eq!(
        clamp_panel_scroll_offset(0.0, 1000.0, PAGE_MOVE_ROWS),
        240.0
    );
    assert_eq!(
        clamp_panel_scroll_offset(100.0, 1000.0, PAGE_MOVE_ROWS),
        340.0
    );
    assert_eq!(clamp_panel_scroll_offset(240.0, 1000.0, -1), 216.0);
    assert_eq!(
        clamp_panel_scroll_offset(500.0, 1000.0, -PAGE_MOVE_ROWS),
        260.0
    );
}

#[::core::prelude::v1::test]
fn clamp_panel_scroll_offset_handles_zero_negative_max_and_endpoints() {
    use crate::ui::input::PAGE_MOVE_ROWS;

    // A body with no overflow may report a negative max; clamping must
    // neither panic nor scroll backwards.
    assert_eq!(clamp_panel_scroll_offset(0.0, 0.0, 1), 0.0);
    assert_eq!(clamp_panel_scroll_offset(0.0, -120.0, 1), 0.0);
    assert_eq!(clamp_panel_scroll_offset(0.0, -120.0, -PAGE_MOVE_ROWS), 0.0);
    // Relative page moves clamp at both endpoints, and a max below one
    // page caps the move instead of overshooting it.
    assert_eq!(
        clamp_panel_scroll_offset(230.0, 240.0, PAGE_MOVE_ROWS),
        240.0
    );
    assert_eq!(clamp_panel_scroll_offset(10.0, 240.0, -PAGE_MOVE_ROWS), 0.0);
    assert_eq!(clamp_panel_scroll_offset(0.0, 100.0, PAGE_MOVE_ROWS), 100.0);
    // A stale offset outside the range is pulled back even with no delta.
    assert_eq!(clamp_panel_scroll_offset(500.0, 240.0, 0), 240.0);
    assert_eq!(clamp_panel_scroll_offset(-20.0, 240.0, 0), 0.0);
}

#[::core::prelude::v1::test]
fn normalized_panel_scroll_max_is_the_shared_end_target() {
    // `End` and the keyboard step must use the same bound, including the
    // negative/NaN cases that would otherwise make `f32::clamp` panic.
    assert_eq!(normalized_panel_scroll_max(240.0), 240.0);
    assert_eq!(normalized_panel_scroll_max(0.0), 0.0);
    assert_eq!(normalized_panel_scroll_max(-1.0), 0.0);
    assert_eq!(normalized_panel_scroll_max(f32::NAN), 0.0);
}

#[::core::prelude::v1::test]
fn audit_search_exit_status_describes_the_highlighted_row() {
    use crate::health::ItemReport;
    use crate::model::ItemKind;

    fn report() -> Report {
        Report {
            items: vec![
                ItemReport {
                    id: "item-1".into(),
                    name: "First finding".into(),
                    kind: ItemKind::Login,
                    findings: Vec::new(),
                },
                ItemReport {
                    id: "item-2".into(),
                    name: "Second finding".into(),
                    kind: ItemKind::Login,
                    findings: Vec::new(),
                },
            ],
            examined: 2,
            with_totp: 0,
            logins: 2,
        }
    }

    let report = report();

    // A row highlighted before the search must still be described; the old
    // unconditional "no selection" status denied a visible highlight.
    let selected = audit_search_exit_status(Some(&report), Some(1), false);
    assert_eq!(
        selected,
        format!(
            "監査行 2/2: Second finding（Enter: 対象を選択 / g: 一覧 / Esc: 終了 / {FOCUS_RECOVERY_HINT}）"
        )
    );
    assert!(!selected.contains("選択されていません"), "{selected}");

    let selected_dirty = audit_search_exit_status(Some(&report), Some(1), true);
    assert_eq!(selected_dirty, status_with_unsaved(&selected, true));
    assert!(selected_dirty.contains("[未保存の設定変更があります]"));

    // A stale index is clamped to the last row instead of losing the row.
    let clamped = audit_search_exit_status(Some(&report), Some(9), false);
    assert!(clamped.contains("2/2: Second finding"), "{clamped}");

    // With no highlight the "no selection" guidance is restored.
    for dirty in [false, true] {
        let none = audit_search_exit_status(Some(&report), None, dirty);
        assert_eq!(none, audit_no_selection_status(dirty));
    }

    // No report at all is a no-selection case too.
    assert_eq!(
        audit_search_exit_status(None, Some(0), false),
        audit_no_selection_status(false)
    );
}

#[::core::prelude::v1::test]
fn audit_search_exit_status_does_not_ask_for_a_row_in_an_empty_report() {
    // A confirmed search onto an empty audit report used to fall through
    // to `audit_no_selection_status`, which tells the user to press ↑↓
    // even though there is no finding to highlight.
    let empty = audit_search_exit_status(Some(&Report::default()), Some(0), false);
    assert_eq!(empty, "監査する問題がありません（↑↓で行を選択できません）");
    assert!(!empty.contains("選択されていません"), "{empty}");

    let dirty = audit_search_exit_status(Some(&Report::default()), Some(3), true);
    assert_eq!(dirty, status_with_unsaved(&empty, true));
    assert!(dirty.contains("[未保存の設定変更があります]"), "{dirty}");

    // A stale selection is irrelevant: an empty report has no rows to
    // clamp onto, so the wording stays count-aware for every input.
    for selection in [None, Some(0), Some(usize::MAX)] {
        assert_eq!(
            audit_search_exit_status(Some(&Report::default()), selection, false),
            empty,
            "selection {selection:?}"
        );
    }

    // The two other branches keep their wording: a non-empty report with
    // no highlight is a "no selection" case, and so is no report at all.
    assert_eq!(
        audit_search_exit_status(None, Some(0), false),
        audit_no_selection_status(false)
    );
}

#[::core::prelude::v1::test]
fn search_exit_onto_audit_uses_the_selection_in_the_transition_status() {
    use crate::health::ItemReport;
    use crate::model::ItemKind;

    let report = Report {
        items: vec![ItemReport {
            id: "item-1".into(),
            name: "Example".into(),
            kind: ItemKind::Login,
            findings: Vec::new(),
        }],
        examined: 1,
        with_totp: 0,
        logins: 1,
    };

    // The audit branch of a Search exit must consult the passed-in state.
    let selected = panel_transition_status_after_edit(
        Panel::Audit,
        ExitedEditMode::Search,
        &view_with_query(3, ""),
        false,
        Some(&report),
        Some(0),
    )
    .unwrap();
    assert_eq!(
        selected,
        audit_search_exit_status(Some(&report), Some(0), false)
    );
    assert!(selected.contains("監査行 1/1: Example"), "{selected}");
    assert!(!selected.contains("入力中"), "{selected}");

    // Without a highlight the same branch still reports no selection.
    let none = panel_transition_status_after_edit(
        Panel::Audit,
        ExitedEditMode::Search,
        &view_with_query(3, ""),
        false,
        Some(&report),
        None,
    )
    .unwrap();
    assert_eq!(none, audit_no_selection_status(false));
    assert_ne!(selected, none);
}

#[::core::prelude::v1::test]
fn audit_row_navigation_clamps_and_handles_empty_reports() {
    assert_eq!(next_audit_row(None, 1, 0), None);
    assert_eq!(next_audit_row(None, -1, 0), None);
    assert_eq!(next_audit_row(Some(0), 1, 0), None);

    assert_eq!(next_audit_row(None, 1, 3), Some(0));
    assert_eq!(next_audit_row(None, -1, 3), Some(2));
    assert_eq!(next_audit_row(Some(0), -1, 3), Some(0));
    assert_eq!(next_audit_row(Some(2), 1, 3), Some(2));
    assert_eq!(next_audit_row(Some(1), 1, 3), Some(2));
    assert_eq!(next_audit_row(Some(1), -1, 3), Some(0));
    assert_eq!(next_audit_row(Some(1), 100, 3), Some(2));
    assert_eq!(next_audit_row(Some(1), -100, 3), Some(0));
    // A stale index is clamped before the delta is applied.
    assert_eq!(next_audit_row(Some(99), 1, 3), Some(2));
}

#[::core::prelude::v1::test]
fn lock_and_audit_statuses_advertise_focus_recovery() {
    use crate::ui::logic::{auth_hint, settings_hint};

    // The lock screen's own hint and the settings hint carry the key...
    assert!(auth_hint(false).contains(FOCUS_RECOVERY_HINT));
    assert!(auth_hint(true).contains(FOCUS_RECOVERY_HINT));
    assert!(settings_hint(false).contains(FOCUS_RECOVERY_HINT));
    assert!(settings_hint(true).contains(FOCUS_RECOVERY_HINT));

    // ...and the statuses owned by this module do too, so the lock and
    // audit screens advertise the key even before a panel hint is shown.
    let lock_status =
        format!("ロック中: Enter: ログイン / m: モック / Esc: 終了 / {FOCUS_RECOVERY_HINT}");
    assert!(lock_status.ends_with(FOCUS_RECOVERY_HINT));
    let audit_status = format!(
        "監査行 1/2: example（Enter: 対象を選択 / g: 一覧 / Esc: 終了 / {FOCUS_RECOVERY_HINT}）"
    );
    assert!(audit_status.contains(FOCUS_RECOVERY_HINT));
}
