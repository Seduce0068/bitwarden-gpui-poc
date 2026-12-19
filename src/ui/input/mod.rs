//! Keyboard input handling for the app.
//!
//! Key classification lives in the pure [`crate::ui::keys`] module; this file
//! only applies the resulting action to the app state.

use crate::settings::SharedSettingsField;
use crate::ui::app::{EditSnapshot, EditTarget};
use crate::ui::keys::{SelectionEdge, TEXT_EDIT_ARROW_KEYS_HINT};
use crate::ui::state::AuthField;
use gpui_kit::*;
use zeroize::Zeroizing;

/// The dedicated key that re-acquires the view's focus handle after focus has
/// moved elsewhere (for example via Tab).
///
/// `F1` is chosen deliberately: [`crate::ui::keys::classify_key`] maps it to
/// [`UiAction::None`] on every screen and in every editing mode, and the
/// default keymaps do not bind it. The global observer that watches this key
/// therefore cannot change normal key classification or editing behaviour.
pub(super) const FOCUS_RECOVERY_KEY: &str = "f1";

/// Whether `key` is the dedicated focus-recovery key.
///
/// Backends report function keys with differing ASCII case (`"f1"` or `"F1"`),
/// so the comparison normalises ASCII case while staying deliberately narrow:
/// non-ASCII lookalikes and other key names never recover focus. The global
/// observer in `install_focus_recovery` passes `event.keystroke.key` straight
/// through, so an exact comparison silently disabled recovery on uppercase
/// backends. Kept as a pure helper so the invariant that this key is inert in
/// the normal key classification can be exercised without a GPUI window.
pub(super) fn is_focus_recovery_key(key: &str) -> bool {
    key.eq_ignore_ascii_case(FOCUS_RECOVERY_KEY)
}

/// Number of rows a single `PageUp`/`PageDown` press moves.
///
/// This is a **fixed** step, not a viewport-sized page: GPUI does not expose
/// the live visible-row count here, so the step cannot follow the window
/// height. User-facing guidance must therefore say "固定10行" rather than
/// "ページ移動" (see the test-only `PAGE_MOVE_FIXED_ROWS_HINT` below); a hint
/// promising a visible page would not match this behaviour.
pub(super) const PAGE_MOVE_ROWS: isize = 10;

/// Guidance wording that matches the fixed [`PAGE_MOVE_ROWS`] step.
///
/// Mirrors the intent of `ui::panels::LIST_PAGE_AND_EDGE_HINT` without
/// promising a viewport-sized page. Test-only: kept beside the code that
/// implements the step and pinned by a test so the "dynamic row count is not
/// available from GPUI" limitation is documented where it matters. That
/// panel's hint itself lives outside this task's edit scope.
#[cfg(test)]
pub(super) const PAGE_MOVE_FIXED_ROWS_HINT: &str =
    "PageUp/PageDown: 固定10行ずつ移動（表示行数に合わせた移動ではありません）";

/// Delta for a `Home`/`End` jump accepted by the shared `move_selection` path.
///
/// `next_index_in` (vault) and `next_audit_row` (audit) both interpret a
/// *missing* selection from the sign of the delta alone, so an extreme delta
/// cannot express `End`. With a real selection the exact distance to the
/// target is returned; the shared path still owns clamping, scrolling, TOTP
/// sync and the status text. `None` means the list has no selectable row.
pub(super) fn edge_move_delta(
    current: Option<usize>,
    len: usize,
    edge: SelectionEdge,
) -> Option<isize> {
    if len == 0 {
        return None;
    }
    let last = len - 1;
    let Some(index) = current else {
        return Some(match edge {
            SelectionEdge::First => 0, // non-negative: start at the first row
            SelectionEdge::Last => -1, // negative: start at the last row
        });
    };
    let target = match edge {
        SelectionEdge::First => 0,
        SelectionEdge::Last => last,
    };
    Some(target as isize - index.min(last) as isize)
}

/// Base text of the status written when an edge key is pressed on an empty list.
///
/// [`edge_move_delta`] returns `None` for a zero-length list, so the dispatcher
/// has no selection to move. Without an explicit status the whole keypress was
/// silently dropped and looked dead to keyboard users. The wording names the
/// missing rows rather than pretending a move happened, and mirrors the other
/// transient statuses by preserving the persistent unsaved marker.
pub(super) const NO_ROWS_MESSAGE: &str = "行がありません（移動できません）";

/// Status for a `Home`/`End` press on an empty list.
///
/// Kept pure so the wording and the unsaved-marker contract can be tested
/// without a GPUI window. Both the vault and the audit branch of
/// `move_selection_to_edge` use it whenever [`edge_move_delta`] yields `None`.
pub(super) fn no_rows_status(dirty: bool) -> String {
    crate::ui::app::status_with_unsaved(NO_ROWS_MESSAGE, dirty)
}

/// View-level effect of the `CycleSort` action.
///
/// Factored out of `apply_action` so the selection-drop and scroll-rewind
/// contract can be exercised with a plain `VaultViewState` (this crate does
/// not enable gpui's `test-support` feature).
pub(super) fn cycle_sort(view: &mut crate::ui::vault_view::VaultViewState) {
    view.sort = view.sort.next();
    view.deselect_and_rewind();
}

/// Backspace guidance shared by every text-editing mode.
///
/// The lock-screen and settings inline hints already spell this phrase as
/// "Backspace: 削除" (`ui::logic::auth_hint(true)` / `settings_hint(true)`).
/// Search has no inline editing hint, so the status bar is the only place that
/// can advertise `UiAction::BackspaceSearch` (keys.rs) while searching. One
/// literal here, pinned against those hints by a test, keeps all three modes
/// in sync. (R2-UI-140)
pub(super) const TEXT_EDIT_BACKSPACE_HINT: &str = "Backspace: 削除";

/// Status shown when a text-editing mode begins.
///
/// This status owns the shared "入力中:" arrow-key guidance for all three
/// editing modes (auth, search, settings); the settings panel deliberately
/// draws only its settings-specific inline hint so the prefix appears once.
/// It also carries [`TEXT_EDIT_BACKSPACE_HINT`]: without it, search editing had
/// no Backspace guidance anywhere, because the vault panel draws no inline
/// editing hint (unlike the lock screen and settings panel). Entering a mode
/// is a transient edit, not a save, so `dirty` must keep the persistent unsaved
/// marker visible. Keeping it in one pure helper makes both the wording and
/// the marker contract testable without a GPUI window.
pub(super) fn text_edit_start_status(dirty: bool) -> String {
    crate::ui::app::status_with_unsaved(
        &format!(
            "{TEXT_EDIT_ARROW_KEYS_HINT} / {TEXT_EDIT_BACKSPACE_HINT} / Enter: 確定 / Esc: 取り消し"
        ),
        dirty,
    )
}

/// Status after confirming a settings field with Enter.
///
/// Confirming a field is not a save, so any unsaved marker must survive just
/// like it does on every other transient status. Kept as a pure helper so the
/// contract can be exercised without a GPUI window.
pub(super) fn settings_edit_finished_status(dirty: bool) -> String {
    crate::ui::app::status_with_unsaved("入力を確定しました（w: 保存 / d: 破棄）", dirty)
}

/// Status written when an auth field edit is cancelled with Escape.
///
/// The normal lock-screen guidance is restored just like on confirmation, but
/// the transient wording says the edit was discarded so Enter/Esc are no
/// longer indistinguishable to the user. Cancelling is not a save, so the
/// persistent unsaved marker follows the same contract.
pub(super) fn auth_edit_cancelled_status(dirty: bool) -> String {
    text_edit_finished_status("入力を取り消しました（編集内容を破棄）", dirty)
}

/// Status written when a settings field edit is cancelled with Escape.
///
/// The field has already been rolled back, so the wording must not claim a
/// save; the usual `w`/`d` hint remains the correct next step.
pub(super) fn settings_edit_cancelled_status(dirty: bool) -> String {
    text_edit_finished_status("入力を取り消しました（w: 保存 / d: 破棄）", dirty)
}

/// Status written when a search is cancelled with Escape.
///
/// Cancelling clears the query, so unlike a confirmed search there is no
/// re-edit hint to advertise. The count-dependent base text and the unsaved
/// marker are otherwise unchanged.
pub(super) fn cancelled_search_status(result_count: usize, dirty: bool) -> String {
    search_finished_status_with_query(false, result_count, dirty)
}

/// Last persisted value of a settings field shared with the lock screen.
///
/// This is the *fallback* for a cancel that has no edit snapshot (for example
/// an older state restored without one). A missing or unreadable file falls
/// back to defaults, matching the existing discard-settings path. When a
/// snapshot exists, [`restore_edit_value`] is used instead: the disk value
/// would silently discard a value the user already confirmed with Enter.
pub(super) fn restored_shared_value(field: SharedSettingsField) -> String {
    let settings = match crate::settings::Settings::default_path() {
        Some(path) => crate::settings::Settings::load_detailed(&path).unwrap_or_default(),
        None => crate::settings::Settings::default(),
    };
    match field {
        SharedSettingsField::ServerUrl => settings.server_url,
        SharedSettingsField::Email => settings.email,
    }
}

/// Discard the in-progress text of one owned credential field.
pub(super) fn discard_owned_auth_field(
    auth: &mut crate::ui::auth_state::AuthState,
    field: AuthField,
) {
    auth.clear_field(field);
}

/// Value a text edit starts from, captured before the first keystroke.
///
/// Shared fields read from the in-memory `Settings` (which may hold a
/// confirmed-but-unsaved edit), owned credentials from `AuthState`, and a
/// search from the live view query. The returned buffer is zeroizing because
/// secret credentials can be among the captured values. Kept as a free
/// function over plain state so the confirm → re-edit → Escape sequence is
/// testable without a GPUI window.
pub(super) fn capture_edit_value(
    target: EditTarget,
    auth: &crate::ui::auth_state::AuthState,
    settings: &crate::settings::Settings,
    view: &crate::ui::vault_view::VaultViewState,
) -> Zeroizing<String> {
    let value = match target {
        EditTarget::Auth(field) => match field.shared() {
            Some(shared) => match shared {
                SharedSettingsField::ServerUrl => settings.server_url.clone(),
                SharedSettingsField::Email => settings.email.clone(),
            },
            None => match field {
                AuthField::ClientId => auth.client_id().to_string(),
                AuthField::ClientSecret => auth.client_secret().to_string(),
                AuthField::MasterPassword => auth.master_password().to_string(),
                AuthField::ServerUrl | AuthField::Email => unreachable!("shared field above"),
            },
        },
        EditTarget::Settings(field) => match SharedSettingsField::from(field) {
            SharedSettingsField::ServerUrl => settings.server_url.clone(),
            SharedSettingsField::Email => settings.email.clone(),
        },
        EditTarget::Search => view.query.clone(),
    };
    Zeroizing::new(value)
}

/// Put a captured value back into the field `target` names.
///
/// Owned credentials are restored through the same active-field buffer the
/// user edited: clear it with [`discard_owned_auth_field`] and push the
/// snapshot back, leaving the field active so the caller's `take_field`
/// still ends the edit. Shared fields and the search query are assigned
/// directly. Pure over plain state for the same reason as the capture.
pub(super) fn restore_edit_value(
    target: EditTarget,
    value: &str,
    auth: &mut crate::ui::auth_state::AuthState,
    settings: &mut crate::settings::Settings,
    view: &mut crate::ui::vault_view::VaultViewState,
) {
    match target {
        EditTarget::Auth(field) => match field.shared() {
            Some(shared) => match shared {
                SharedSettingsField::ServerUrl => settings.server_url = value.to_string(),
                SharedSettingsField::Email => settings.email = value.to_string(),
            },
            None => {
                auth.set_field(Some(field));
                discard_owned_auth_field(auth, field);
                auth.push_text(value);
            }
        },
        EditTarget::Settings(field) => match SharedSettingsField::from(field) {
            SharedSettingsField::ServerUrl => settings.server_url = value.to_string(),
            SharedSettingsField::Email => settings.email = value.to_string(),
        },
        EditTarget::Search => view.query = value.to_string(),
    }
}

/// Base text of the status shown when the audit panel is requested before a
/// report exists.
///
/// The wording lives in `crate::ui::app::AUDIT_UNAVAILABLE_MESSAGE` so the
/// keyboard `g` path and the mouse audit tab in `ui::render` share one literal.
/// This alias keeps the existing `ui::input` name without a second copy.
pub(super) const AUDIT_UNAVAILABLE_MESSAGE: &str = crate::ui::app::AUDIT_UNAVAILABLE_MESSAGE;

/// Status for [`UiAction::AuditUnavailable`], preserving the unsaved marker.
///
/// Mirrors the mouse tab's status composition, including the persistent
/// unsaved-settings warning. Kept pure so the contract can be tested without
/// a GPUI window.
pub(super) fn audit_unavailable_status(dirty: bool) -> String {
    crate::ui::app::status_with_unsaved(AUDIT_UNAVAILABLE_MESSAGE, dirty)
}

/// Refresh the idle-activity timestamp to `now`.
///
/// Every user-input path must stamp this value. Keyboard input and scrolling
/// do it directly in `key_down`/`scrolled`, `apply_action` does it before
/// dispatching any action, and a mouse click with no matching `UiAction`
/// (currently the report-absent audit tab, R2-UI-136) reaches it through
/// [`BitwardenApp::stamp_activity`]. Keeping the mutation in one free function
/// over the plain timestamp lets the contract be tested without a GPUI window
/// (this crate does not enable gpui's `test-support` feature).
pub(super) fn stamp_last_activity(last_activity: &mut std::time::Instant, now: std::time::Instant) {
    *last_activity = now;
}

/// Shared composer for the status restored when a text-editing mode ends.
///
/// `EditAuthField`, `EditSettingsField` and `StartSearch` all replace the
/// status with [`text_edit_start_status`], whose text begins with "入力中:".
/// Leaving the mode without restoring a normal status leaves that stale
/// guidance on screen after Enter/Escape. This helper overwrites it with the
/// caller's normal status while preserving the persistent unsaved marker.
/// Kept pure so the contract can be tested without a GPUI window.
pub(super) fn text_edit_finished_status(normal_status: &str, dirty: bool) -> String {
    crate::ui::app::status_with_unsaved(normal_status, dirty)
}

/// Normal lock-screen status restored by `FinishAuthEdit`.
pub(super) fn auth_edit_finished_status(dirty: bool) -> String {
    text_edit_finished_status(crate::ui::logic::auth_hint(false), dirty)
}

/// Count-only vault status restored after a confirmed search.
///
/// Confirming a search clears the selection and rewinds the list (see
/// `VaultViewState::finish_search`), so the restored status matches the detail
/// line's "nothing selected" state instead of claiming a selection survives.
/// With zero matches that generic prompt would point at a row that does not
/// exist, so the confirmed result count selects a dedicated message instead.
///
/// This form is for callers that only know the result count. The count alone
/// cannot tell whether a confirmed query still exists: once Backspace removes
/// its last character the re-edit keys are no longer bound, so a count-only
/// caller must not advertise [`crate::ui::keys::CONFIRMED_QUERY_REEDIT_HINT`].
/// Callers that own a `VaultViewState` use [`search_finished_status_for_view`],
/// the single view-derived composer that adds the hint only while the query is
/// non-empty. `ui::app::panel_transition_status_after_edit` now takes that
/// view-derived path, so this wrapper is only a pinned count-only entry point.
///
/// Test-only: retained solely to pin the count-only contract; production
/// search status already flows through [`search_finished_status_for_view`].
#[cfg(test)]
pub(super) fn search_finished_status(result_count: usize, dirty: bool) -> String {
    search_finished_status_with_query(false, result_count, dirty)
}

/// Compose the confirmed-search status from explicit query/count inputs.
///
/// The re-edit hint is only meaningful while a confirmed query exists. Once
/// Backspace removes its last character, typed characters return to their
/// normal vault commands and there is nothing left to re-edit; keeping the
/// hint on screen would name keys that no longer edit a query. The
/// count-dependent base message and the unsaved marker are unchanged in both
/// branches.
pub(super) fn search_finished_status_with_query(
    query_nonempty: bool,
    result_count: usize,
    dirty: bool,
) -> String {
    let base = crate::ui::logic::no_selection_status_for_count(result_count);
    let text = if query_nonempty {
        format!("{base} / {}", crate::ui::keys::CONFIRMED_QUERY_REEDIT_HINT)
    } else {
        base
    };
    text_edit_finished_status(&text, dirty)
}

/// Whether a query still carries visible content.
///
/// Shared by the confirmed-search status and by [`BitwardenApp::key_down`]'s
/// `KeyContext`: both must use the same `crate::ui::app::is_visually_empty`
/// rule as the header placeholder in `ui::render`. A query made only of
/// whitespace and invisible `Cf` characters renders as "(なし)", so it must
/// neither advertise the re-edit keys nor keep Backspace/typed text bound to
/// query editing. `key_down` used a raw `is_empty()` check, which made such a
/// query look like an active editing session in classification alone
/// (R2-UI-127).
pub(super) fn confirmed_query_nonempty(query: &str) -> bool {
    !crate::ui::app::is_visually_empty(query)
}

/// Compose the confirmed-search status from a view's live query and result set.
///
/// Every query edit goes through a `VaultViewState`, so deriving both inputs
/// here prevents one path from forgetting to re-check whether the query is
/// still non-empty. Emptiness goes through [`confirmed_query_nonempty`], the
/// same rule [`BitwardenApp::key_down`] uses to classify the re-edit keys: an
/// invisible-only query is shown as "(なし)" in the header and must not
/// advertise those keys here either.
pub(super) fn search_finished_status_for_view(
    view: &crate::ui::vault_view::VaultViewState,
    dirty: bool,
) -> String {
    search_finished_status_with_query(
        confirmed_query_nonempty(&view.query),
        view.visible_items().len(),
        dirty,
    )
}

/// Confirm an active search because a row was clicked, and return its status.
///
/// The mouse path in `render.rs` sends `SelectRow`, which is the click
/// equivalent of Enter/Escape: it leaves search mode, keeps the query and must
/// replace the "入力中:" status installed by `StartSearch`. Factored over the
/// `VaultViewState` so both the mode change and the count-dependent status can
/// be tested without a GPUI window.
pub(super) fn finish_search_from_row_click(
    view: &mut crate::ui::vault_view::VaultViewState,
    dirty: bool,
) -> String {
    view.finish_search();
    search_finished_status_for_view(view, dirty)
}

/// Status naming the vault row that is currently selected.
///
/// Both the mouse click path and the keyboard move path must report the same
/// row name; keeping the lookup in one pure helper prevents them from drifting.
/// Returns `None` when nothing is selected (for example an empty list), so the
/// caller keeps its current status instead of claiming a selection that did
/// not happen.
///
/// The name goes through [`crate::ui::app::item_name_text`], the same helper
/// the list row and detail row use, so an empty or invisible-only (`Cf`) name
/// shows the placeholder instead of leaving a blank after "選択しました: ".
pub(super) fn selected_row_status(
    view: &crate::ui::vault_view::VaultViewState,
    dirty: bool,
) -> Option<String> {
    let visible = view.visible_items();
    view.selected_id
        .as_deref()
        .and_then(|id| visible.iter().find(|item| item.id == id))
        .map(|item| {
            crate::ui::app::status_with_unsaved(
                &format!(
                    "項目を選択しました: {}",
                    crate::ui::app::item_name_text(&item.name)
                ),
                dirty,
            )
        })
}

/// Status for a row click that actually selected a row while confirming search.
///
/// [`finish_search_from_row_click`] runs before `select_index`, so its
/// count-based text still says "項目を選択してください" even though the click
/// has just chosen that row. Callers must replace it once the selection is in
/// place. No selected row falls back to the count-based text, so an
/// out-of-range click cannot claim a selection that did not happen. Kept pure
/// so the contract can be tested without a GPUI window.
pub(super) fn selected_row_click_status(
    view: &crate::ui::vault_view::VaultViewState,
    dirty: bool,
) -> String {
    selected_row_status(view, dirty).unwrap_or_else(|| search_finished_status_for_view(view, dirty))
}

/// Status the `SelectRow` action leaves on screen.
///
/// A click that selected a row always reports that row, whether or not it also
/// confirmed a search: a plain click used to leave the previous status in
/// place. `confirmation` is the status computed while leaving search mode
/// (before the selection existed); it is reused when the click missed, and
/// `None` on a plain click means the existing status stays untouched. Kept
/// pure so the wiring can be asserted without a GPUI window.
pub(super) fn row_click_status(
    view: &crate::ui::vault_view::VaultViewState,
    dirty: bool,
    confirmation: Option<String>,
    selected: bool,
) -> Option<String> {
    if selected {
        Some(selected_row_click_status(view, dirty))
    } else {
        confirmation
    }
}

/// Remove the last character of a confirmed query and return the new status.
///
/// `BackspaceQuery` (vault-panel Backspace while a query is present) edits the
/// query after search confirmation. `pop_query` drops the selection and can
/// change the match count, so leaving the previous "検索結果が0件です" text on
/// screen would be misleading. Factored out so the count-dependent wording and
/// the rewind contract are testable without a GPUI window.
pub(super) fn backspace_confirmed_query(
    view: &mut crate::ui::vault_view::VaultViewState,
    dirty: bool,
) -> String {
    view.pop_query();
    // After the last character is removed there is no confirmed query left to
    // re-edit, so the re-edit keys must disappear from the status as well.
    search_finished_status_for_view(view, dirty)
}

/// Append text to an already-confirmed query and return the new status.
///
/// `InsertQueryText` refines the query after Enter/Escape without re-entering
/// search mode, so `/` remains free to start a fresh search. Like
/// [`backspace_confirmed_query`], a query edit drops the selection and can
/// change the match count, so the status must be recomputed from the visible
/// items instead of leaving the confirmation text on screen.
pub(super) fn insert_confirmed_query(
    view: &mut crate::ui::vault_view::VaultViewState,
    text: &str,
    dirty: bool,
) -> String {
    view.push_query(text);
    search_finished_status_for_view(view, dirty)
}

mod adjustments;
mod handlers;
#[cfg(test)]
mod tests;

pub(super) use adjustments::{
    action_status_with_unsaved, clamp_boundary_status, generator_adjust_status,
    generator_clamp_edge, generator_key_changes, generator_value_text, idle_lock_adjust_status,
    idle_lock_boundary_status, no_generated_copy_status, seconds_adjust_status,
    seconds_boundary_status, threshold_adjust_status, threshold_boundary_status, Adjustment,
};
