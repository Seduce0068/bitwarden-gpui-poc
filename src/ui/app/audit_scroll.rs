//! Audit row selection, focus alignment, and panel scroll helpers.

use crate::ui::logic::FOCUS_RECOVERY_HINT;
use crate::ui::state::Panel;
use crate::ui::text::status_with_unsaved;
use gpui_kit::ScrollHandle;

use super::formatting::item_name_text;

/// Clamp a relative audit-row move into a report of `len` rows.
///
/// With no selection, Down starts at the first row and Up at the last one;
/// an empty report has no valid row. Out-of-range moves clamp instead of
/// wrapping so a long key repeat cannot jump unexpectedly.
pub(in crate::ui) fn next_audit_row(
    current: Option<usize>,
    delta: isize,
    len: usize,
) -> Option<usize> {
    if len == 0 {
        return None;
    }
    let last = len - 1;
    let Some(index) = current else {
        return Some(if delta < 0 { last } else { 0 });
    };
    let next = (index.min(last) as isize).saturating_add(delta);
    if next < 0 {
        Some(0)
    } else if next > last as isize {
        Some(last)
    } else {
        // `next` is now within 0..=last, which is at most `usize::MAX`.
        Some(next as usize)
    }
}

/// Clamp an audit-row highlight after the report length changes.
///
/// A shorter report cannot keep a row past its end; an empty report has no
/// valid row at all. Kept separate from the refresh method so the rule can
/// be exercised without a GPUI window.
pub(in crate::ui) fn clamp_audit_row(selection: Option<usize>, len: usize) -> Option<usize> {
    if len == 0 {
        None
    } else {
        selection.map(|index| index.min(len - 1))
    }
}

/// Scroll-handle index for a highlighted audit row.
///
/// The audit panel draws [`crate::ui::panels::AUDIT_HEADER_ROWS`] rows before
/// the first finding, so a report index must be offset before it is handed to
/// `ScrollHandle::scroll_to_item`. Kept as a pure helper so the offset rule can
/// be exercised without a GPUI window (this crate does not enable gpui's
/// `test-support` feature).
pub(in crate::ui) fn audit_row_scroll_index(selection: Option<usize>) -> Option<usize> {
    selection.map(|index| index + crate::ui::panels::AUDIT_HEADER_ROWS)
}

/// Return the audit panel's scroll handle to its initial state.
///
/// `ScrollHandle::set_offset` clears the pixel offset but leaves a queued
/// `scroll_to_item` target in place: the next prepaint would scroll the freshly
/// unlocked panel straight back to the old row. Replacing the handle drops the
/// offset, the queued target and the stale item bounds together. The highlight
/// is cleared in the same step so no selection can point into the old report.
/// Kept as a free function so this can be tested without a GPUI window (this
/// crate does not enable gpui's `test-support` feature).
pub(in crate::ui) fn reset_audit_scroll(handle: &mut ScrollHandle, selection: &mut Option<usize>) {
    *handle = ScrollHandle::new();
    *selection = None;
}

/// Re-anchor the audit scroll after a refresh that changed the report.
///
/// When a highlight survives the clamp, this queues the same target as the
/// keyboard path (`move_audit_selection`). When no row is left highlighted,
/// there is no target to queue, so the previously queued `scroll_to_item`
/// would survive and drag the refreshed panel back to a vanished finding.
/// That branch performs the exact handle exchange of `reset_audit_scroll`
/// (fresh `ScrollHandle`) without touching the already-cleared selection, so
/// the lock/unlock reset keeps its own contract. Kept as a free function so
/// both branches can be tested without a GPUI window.
pub(in crate::ui) fn refresh_audit_scroll(
    handle: &mut ScrollHandle,
    selection: &mut Option<usize>,
    len: usize,
) {
    *selection = clamp_audit_row(*selection, len);
    if let Some(scroll_index) = audit_row_scroll_index(*selection) {
        handle.scroll_to_item(scroll_index);
    } else {
        *handle = ScrollHandle::new();
    }
}

/// Resolve the audit row, scroll target and display name for a followed id.
///
/// A mouse click on an audit row carries the item id rather than a row index.
/// Translating it back against the current report is what moves the keyboard
/// highlight off the previously selected row. The name is the same one the
/// keyboard path (`move_audit_selection`) reports, so the status never shows
/// the internal id. Pure so the mapping can be tested without a GPUI window
/// (this crate does not enable gpui's `test-support` feature).
pub(in crate::ui) fn audit_focus_target<'a>(
    report: Option<&'a crate::health::Report>,
    id: &str,
) -> Option<(usize, usize, &'a str)> {
    let report = report?;
    let index = report.items.iter().position(|item| item.id == id)?;
    let scroll_index = audit_row_scroll_index(Some(index))?;
    Some((
        index,
        scroll_index,
        item_name_text(&report.items[index].name),
    ))
}

/// Align the audit highlight and scroll to the row identified by `id`.
///
/// Applies the same row-and-scroll update as the keyboard path after a click.
/// Returns the row name for the status bar, or `None` when the id is not in the
/// current report (the highlight is left untouched in that case). Free so the
/// alignment can be tested without a GPUI window.
pub(in crate::ui) fn align_audit_focus(
    report: Option<&crate::health::Report>,
    id: &str,
    handle: &mut ScrollHandle,
    selection: &mut Option<usize>,
) -> Option<String> {
    let (index, scroll_index, name) = audit_focus_target(report, id)?;
    *selection = Some(index);
    handle.scroll_to_item(scroll_index);
    Some(name.to_string())
}

/// Status describing a highlighted audit row.
///
/// Shared by the refresh path ([`audit_refresh_status`]) and the keyboard move
/// path (`BitwardenApp::move_audit_selection`), which used to build the same
/// format string independently. The name goes through [`item_name_text`],
/// matching the vault list/detail rows: an invisible-only (`Cf`) finding name
/// must show the shared placeholder rather than leaving a blank after
/// "監査行 n/m: ". Kept pure so both callers' wording can be tested without a
/// GPUI window (this crate does not enable gpui's `test-support` feature).
pub(in crate::ui) fn audit_row_status(index: usize, len: usize, name: &str, dirty: bool) -> String {
    status_with_unsaved(
        &format!(
            "監査行 {}/{}: {}（Enter: 対象を選択 / g: 一覧 / Esc: 終了 / {FOCUS_RECOVERY_HINT}）",
            index + 1,
            len,
            item_name_text(name)
        ),
        dirty,
    )
}

/// Status when an audit report has no finding to highlight.
///
/// Shared by the refresh path ([`audit_refresh_status`]) and the keyboard move
/// path (`BitwardenApp::move_audit_selection`), which used to repeat this
/// literal. The "press ↑↓" guidance is only used when there is no row at all;
/// a non-empty report without a highlight keeps
/// [`audit_no_selection_status`] instead. Kept pure so the contract can be
/// tested without a GPUI window.
pub(in crate::ui) fn audit_no_findings_status(dirty: bool) -> String {
    status_with_unsaved("監査する問題がありません（↑↓で行を選択できません）", dirty)
}

/// Status describing the audit row left highlighted after a refresh.
///
/// Uses the same wording as the keyboard move status through
/// [`audit_row_status`] and [`audit_no_findings_status`], so a threshold edit
/// cannot leave the status bar naming a row that is no longer highlighted.
pub(in crate::ui) fn audit_refresh_status(
    index: Option<usize>,
    len: usize,
    name: Option<&str>,
    dirty: bool,
) -> String {
    match (index, name) {
        (Some(index), Some(name)) => audit_row_status(index, len, name, dirty),
        _ => audit_no_findings_status(dirty),
    }
}

/// Status for the highlighted audit row after a report refresh.
///
/// The selected *index* can survive a refresh while the row at that index is
/// replaced by a different finding (for example a threshold change reorders
/// the report). Callers must therefore derive the row name from the **new**
/// report every time, not only when the index itself was clamped. Returns
/// `None` when there is no row to describe (a non-empty report without a
/// selection keeps whatever status the user was reading).
pub(in crate::ui) fn audit_refresh_status_for(
    report: Option<&crate::health::Report>,
    selection: Option<usize>,
    dirty: bool,
) -> Option<String> {
    let len = report.map_or(0, |report| report.items.len());
    let clamped = clamp_audit_row(selection, len);
    if clamped.is_none() && len > 0 {
        return None;
    }
    let name = clamped.and_then(|index| {
        report
            .and_then(|report| report.items.get(index))
            .map(|item| item_name_text(&item.name).to_string())
    });
    Some(audit_refresh_status(clamped, len, name.as_deref(), dirty))
}

/// Status a report refresh is allowed to publish on the current panel.
///
/// The threshold keys are bound only in settings-owning panels (see the
/// `AdjustThreshold` branches in `crate::ui::keys::classify_key`). Changing a
/// threshold recomputes the report, but the audit-row description must not
/// replace the settings feedback on those panels. `None` means "keep the
/// current status"; the report itself is still refreshed in every panel.
/// Kept pure so the contract can be tested without a GPUI window.
pub(in crate::ui) fn audit_refresh_status_for_panel(
    report: Option<&crate::health::Report>,
    selection: Option<usize>,
    dirty: bool,
    panel: Panel,
) -> Option<String> {
    if matches!(panel, Panel::Settings | Panel::Generator) {
        return None;
    }
    audit_refresh_status_for(report, selection, dirty)
}

/// Pixel height of one row in the generator/settings scroll bodies.
pub(in crate::ui) const PANEL_SCROLL_ROW_PX: f32 = 24.0;

/// Normalize a scroll handle's max offset before using it as a clamp bound.
///
/// A body whose content fits the viewport can report a negative `max_offset`
/// (scroll extent smaller than the view). Passing that straight to
/// `f32::clamp(0.0, max)` panics because the lower bound exceeds the upper one.
/// Both the keyboard step and the `End` jump go through this normalization so
/// they agree on the same upper bound; `NaN` also resolves to `0.0`.
pub(in crate::ui) fn normalized_panel_scroll_max(max: f32) -> f32 {
    max.max(0.0)
}

/// Clamp a generator/settings keyboard scroll step into `0..=max`.
///
/// `delta` is a row count: ±1 for Up/Down and ±`crate::ui::input::PAGE_MOVE_ROWS`
/// for PageUp/PageDown. One row is [`PANEL_SCROLL_ROW_PX`], so a page step is
/// exactly 240px regardless of the window height. A stale `current` above the
/// upper bound is pulled back in, and a negative `max` is normalized first so
/// this cannot panic. Kept pure so the step and edge cases can be pinned
/// without a GPUI window.
pub(in crate::ui) fn clamp_panel_scroll_offset(current: f32, max: f32, delta: isize) -> f32 {
    (current + PANEL_SCROLL_ROW_PX * delta as f32).clamp(0.0, normalized_panel_scroll_max(max))
}
