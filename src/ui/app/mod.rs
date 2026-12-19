//! The main application state and GPUI wiring.

use crate::model::{Filter, SortKey};
use crate::settings::Settings;
use crate::ui::auth_state::AuthState;
use crate::ui::logic::FOCUS_RECOVERY_HINT;
use crate::ui::state::{GeneratorState, Panel, Screen, SettingsField};
use crate::ui::totp_state::TotpState;
use crate::ui::vault_view::VaultViewState;
use gpui_kit::prelude::*;
use gpui_kit::*;

// Re-exported so existing `ui::app::*` callers (input/render/panels/login_flow)
// keep working; the definitions now live in the GPUI-free `ui::text` leaf.
#[cfg(test)]
use crate::ui::text::credential_is_blank;
pub(super) use crate::ui::text::{
    idle_lock_minutes_text, is_visually_empty, status_with_unsaved, unsaved_status_suffix,
    visible_char_count,
};

/// Number-free status installed when a real login starts.
///
/// `login_flow` writes exactly this text at the start of an attempt; the 1s
/// ticker later replaces it with [`login_progress_status`]. The ticker no
/// longer sniffs this prefix to decide whether a login is live (a transient
/// status from another key path could freeze the countdown): it uses the
/// state-based [`live_login_started_at`] instead. The constant stays to keep
/// the start and countdown wording in one place.
pub(super) const LOGIN_IN_PROGRESS_STATUS: &str = "ログイン中…";

/// Whole seconds left in an in-flight login, rounded up.
///
/// The ticker fires on a fixed one-second grid independent of when the login
/// began, so a tick at `start + 0.3s` must still read the full configured
/// timeout instead of skipping a number. `saturating_duration_since` and
/// `saturating_sub` keep the value at zero when the clock moves backwards or
/// the budget is already spent, instead of panicking or wrapping to a huge
/// number. Pure so the rounding and saturation are pinned by tests.
pub(super) fn login_remaining_seconds(
    started_at: std::time::Instant,
    timeout: std::time::Duration,
    now: std::time::Instant,
) -> u64 {
    let left = timeout.saturating_sub(now.saturating_duration_since(started_at));
    left.as_secs() + u64::from(left.subsec_nanos() > 0)
}

/// Countdown status for a live login, keeping the unsaved-settings marker.
pub(super) fn login_progress_status(remaining_seconds: u64, dirty: bool) -> String {
    status_with_unsaved(
        &format!("{LOGIN_IN_PROGRESS_STATUS}（残り {remaining_seconds} 秒）"),
        dirty,
    )
}

/// Start time of the live login, decided from state alone.
///
/// A login is in progress only when its start timestamp and the generation
/// token captured at that moment are both present *and* the token is still
/// current. Cancelling advances the generation, which invalidates the token
/// even if a caller forgot to clear the timestamp, so a stale countdown can
/// never resume. Status text is deliberately not consulted: another key path
/// may overwrite it, and the remaining seconds must restart on the next tick.
/// Pure so the state contract is testable without a GPUI window.
pub(super) fn live_login_started_at(
    started_at: Option<std::time::Instant>,
    started_generation: Option<crate::ui::login_generation::LoginGeneration>,
    generation: crate::ui::login_generation::LoginGeneration,
) -> Option<std::time::Instant> {
    match (started_at, started_generation) {
        (Some(at), Some(token)) if generation.is_current(token) => Some(at),
        _ => None,
    }
}

/// Field whose value was captured when an edit session started.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum EditTarget {
    /// A credential field on the lock screen.
    Auth(crate::ui::state::AuthField),
    /// A persistent settings text field.
    Settings(SettingsField),
    /// The vault search query.
    Search,
}

/// Value an edit started from, restored verbatim when Escape cancels it.
///
/// Both UI paths write into their backing state directly, so confirming with
/// Enter leaves the value in memory but unsaved. A later Escape must roll
/// back only to *that* value, not past it to the disk/default value. The
/// payload is zeroizing because auth fields may hold secrets.
#[derive(Clone)]
pub(super) struct EditSnapshot {
    pub(super) target: EditTarget,
    pub(super) value: zeroize::Zeroizing<String>,
}

pub struct BitwardenApp {
    pub(super) screen: Screen,
    pub(super) status: String,
    pub(super) view: crate::ui::vault_view::VaultViewState,
    pub(super) totp: crate::ui::totp_state::TotpState,
    pub(super) panel: Panel,
    pub(super) generator: GeneratorState,
    pub(super) settings: Settings,
    /// In-memory setting edits that have not been persisted yet.
    ///
    /// Leaving the settings panel, locking or quitting never saves silently;
    /// the flag keeps that visible until `w` saves or `d` discards.
    pub(super) settings_dirty: bool,
    /// Highlighted audit row, as an index into `Report::items`.
    ///
    /// Kept on the app rather than the (out-of-scope) panel renderer so the
    /// keyboard path can remember the row between keystrokes.
    pub(super) audit_row_selection: Option<usize>,
    /// Scroll handle for the audit panel, kept so keyboard row selection can
    /// bring the highlighted row into view.
    pub(super) audit_scroll_handle: ScrollHandle,
    /// Scroll handles owned here so the keyboard path can move the generator
    /// and settings panels, whose bodies are scrollable but not uniform lists.
    pub(super) generator_scroll_handle: ScrollHandle,
    pub(super) settings_scroll_handle: ScrollHandle,
    pub(super) editing: Option<SettingsField>,
    pub(super) auth: crate::ui::auth_state::AuthState,
    pub(super) login_generation: crate::ui::login_generation::LoginGeneration,
    /// Start of the in-flight real login, consumed by the 1s ticker to refresh
    /// the remaining-seconds countdown. `None` whenever no login is running.
    pub(super) login_started_at: Option<std::time::Instant>,
    /// Generation token paired with [`Self::login_started_at`]. The ticker
    /// checks it against `login_generation` so a cancelled attempt can never
    /// keep a stale countdown alive (see [`live_login_started_at`]).
    pub(super) login_started_generation: Option<crate::ui::login_generation::LoginGeneration>,
    /// Value captured when the active text edit (auth, settings or search)
    /// began. Escape restores it; Enter consumes it so a later edit snapshots
    /// the confirmed in-memory value instead of the disk value.
    pub(super) edit_snapshot: Option<EditSnapshot>,
    /// Whether the unlocked vault was restored from the encrypted offline cache.
    ///
    /// `login_flow.rs` (outside this task's write scope) is the only place that
    /// sees `AuthenticatedVault::from_cache`; this flag is latched from the
    /// post-login status in `sync_offline_restore_from_status` and cleared by
    /// `reset_input_state` on lock / unlock.
    pub(super) offline_restore: bool,
    /// Failed live-sync cause, when one is available.
    ///
    /// Always `None` today: `auth.rs` drops `sync_cause` on a successful cache
    /// restore. Kept so an auth-side change can fill it without touching the
    /// renderer.
    pub(super) offline_restore_reason: Option<String>,
    /// Persistent settings-load warning: a failed `load_detailed`, a future
    /// schema marker, or unknown keys. Unlike `status` this survives the next
    /// key press, so the settings panel can draw it through
    /// [`crate::ui::logic::settings_warning_label`] and a dedicated key can
    /// re-display it through [`Self::recheck_settings_warning`]. Key wiring and
    /// panel drawing live in `keys.rs` / `render.rs` (outside this write scope).
    pub(super) settings_warning: Option<String>,
    pub(super) clipboard: crate::ui::clipboard::ClipboardState,
    pub(super) last_activity: std::time::Instant,
    pub focus_handle: FocusHandle,
}

/// Clear every transient input mode that must not survive a screen change.
///
/// This is shared by `lock`, `unlock_mock` and `finish_login` so the same
/// reset is applied on every transition. It is a free function over the plain
/// state pieces so it can be tested without a GPUI window (this crate does not
/// enable gpui's `test-support` feature). Clipboard restoration, vault data
/// and the audit report belong to the individual transitions and are left
/// untouched here.
fn apply_state_reset(
    editing: &mut Option<SettingsField>,
    auth: &mut AuthState,
    view: &mut VaultViewState,
    generator: &mut GeneratorState,
    totp: &mut TotpState,
    last_activity: &mut std::time::Instant,
    now: std::time::Instant,
) {
    *editing = None;
    // clear_secrets() also drops the active auth field and the failure flag,
    // and wipes the client secret / master password buffers.
    auth.clear_secrets();
    *generator = GeneratorState::default();
    totp.clear();
    view.query.clear();
    view.filter = Filter::All;
    view.sort = SortKey::NameAsc;
    view.searching = false;
    view.deselect_and_rewind();
    // Both lock and unlock count as activity: an idle lock must not fire
    // immediately after a successful transition.
    *last_activity = now;
}

/// Status shown when leaving a settings-owning panel with unsaved edits.
///
/// The destination panel (vault list or audit) has no `w`/`d` binding, so the
/// guidance explicitly points back to the panels where those keys work.
pub(super) fn unsaved_panel_exit_status() -> &'static str {
    "未保存の設定変更があります（設定/生成パネルに戻り w: 保存 / d: 破棄）"
}

/// Decide whether a panel transition needs the "return to the settings panels"
/// guidance.
///
/// Both `Settings` and `Generator` own the `w`/`d` bindings (see
/// `crate::ui::keys::classify_key`), so switching between them leaves the user
/// on a panel where saving/discarding still works. Only a transition that
/// actually leaves those panels (to `Vault` or `Audit`) should point back;
/// telling someone who just opened the generator to return to the
/// settings/generator panel is misleading. Kept pure so the contract can be
/// tested without a GPUI window (this crate does not enable gpui's
/// `test-support` feature).
pub(super) fn unsaved_panel_exit_status_for(
    from: Panel,
    to: Panel,
    dirty: bool,
) -> Option<&'static str> {
    let from_owns_settings = matches!(from, Panel::Settings | Panel::Generator);
    let to_owns_settings = matches!(to, Panel::Settings | Panel::Generator);
    if from_owns_settings && from != to && dirty && !to_owns_settings {
        Some(unsaved_panel_exit_status())
    } else {
        None
    }
}

/// Which text-edit mode, if any, a panel transition just left.
///
/// `set_panel` clears all three modes before switching panels. Passing the
/// actual mode (instead of a single `was_editing` flag) lets the status bar
/// restore the guidance belonging to the mode the user just finished: leaving
/// a settings field must not be reported as a finished search.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ExitedEditMode {
    /// No mode was active; the caller keeps its current status.
    None,
    /// A lock-screen auth field was being edited.
    AuthField,
    /// A settings field was being edited.
    SettingsField,
    /// A vault search was active.
    Search,
}

/// Status installed by `set_panel` when it drops an active text-edit mode.
///
/// Each cleared mode installs the "入力中:" guidance via
/// [`crate::ui::input::text_edit_start_status`], so leaving one without
/// replacing that text leaves stale guidance on screen. The status is chosen
/// from the mode that was actually exited: leaving a settings/auth field keeps
/// *its* confirmation guidance even when the destination is the vault panel.
/// The destination panel only refines the search case (audit row state on the
/// audit panel, settings feedback on a settings-owning panel). For that audit
/// case the report and the still-highlighted row are passed in so the status
/// describes the actual selection instead of always claiming none.
///
/// A search exiting onto the vault panel is derived from the live
/// [`VaultViewState`] via [`crate::ui::input::search_finished_status_for_view`]
/// instead of a bare result count. `finish_search` keeps the confirmed query,
/// so the re-edit hint must follow that query: it is advertised while the query
/// still has visible content and dropped once Backspace empties it. The old
/// count-only call could not tell the two apart and silently dropped the
/// guidance on every panel transition.
///
/// [`ExitedEditMode::None`] means the caller must keep its current status (a
/// login notice, an audit-focus message, ...). Kept pure so the contract can
/// be tested without a GPUI window (this crate does not enable gpui's
/// `test-support` feature).
pub(super) fn panel_transition_status_after_edit(
    panel: Panel,
    exited: ExitedEditMode,
    view: &VaultViewState,
    dirty: bool,
    audit_report: Option<&crate::health::Report>,
    audit_selection: Option<usize>,
) -> Option<String> {
    match exited {
        ExitedEditMode::None => None,
        ExitedEditMode::AuthField => Some(crate::ui::input::auth_edit_finished_status(dirty)),
        ExitedEditMode::SettingsField => {
            Some(crate::ui::input::settings_edit_finished_status(dirty))
        }
        ExitedEditMode::Search => Some(match panel {
            Panel::Audit => audit_search_exit_status(audit_report, audit_selection, dirty),
            Panel::Settings | Panel::Generator => {
                crate::ui::input::settings_edit_finished_status(dirty)
            }
            Panel::Vault => crate::ui::input::search_finished_status_for_view(view, dirty),
        }),
    }
}

/// Pure form of the TOTP-to-selection sync over the two state pieces it needs.
///
/// `deselect_and_rewind` raises `VaultViewState::totp_stale_after_deselect`
/// even when the deselection happens below the app layer (for example in
/// `VaultViewState::finish_search`, called from the input handlers). Consuming
/// that signal here wipes the cached secret unconditionally, so a code from
/// the dropped row can never be copied or redrawn afterwards. The ordinary
/// secret comparison is kept for selection changes that do not deselect.
/// Kept as a free function over plain state so the contract can be tested
/// without a GPUI window (this crate does not enable gpui's `test-support`).
pub(super) fn sync_totp_to_selection_state(view: &mut VaultViewState, totp: &mut TotpState) {
    let stale_after_deselect = view.take_totp_stale();
    let visible = view.visible_items();
    let secret = crate::ui::logic::required_item_index(view.selected_id.as_deref(), &visible)
        .and_then(|index| visible[index].totp_secret())
        .unwrap_or("");
    if stale_after_deselect || !totp.matches_secret(secret) {
        totp.clear();
    }
}

/// Finish an active search and sync TOTP in one inseparable step.
///
/// This is the only in-scope entry point for ending a search. Two half-finished
/// APIs used to exist: a panel-transition helper that guarded `searching` but
/// forgot the TOTP wipe (its callers had to remember a second sync call), and
/// an always-on variant that wiped TOTP but rewind unconditionally, dropping
/// the selected row and its scroll target even when no search was active. A
/// caller that picked the wrong one lost selection, scroll or the cached code.
///
/// Here the guard and the sync always move together. The guard is the view's
/// [`VaultViewState::finish_search_if_active`] alias, so the raw unconditional
/// [`VaultViewState::finish_search`] is never used by an in-scope caller. The
/// sync still runs when no search was active: input handlers outside this
/// write scope call the raw method directly and raise the stale-TOTP signal,
/// which must be consumed here as well. Kept as a free function over plain
/// state so the contract can be tested without a GPUI window.
pub(super) fn finish_search_and_sync(view: &mut VaultViewState, totp: &mut TotpState) {
    view.finish_search_if_active();
    sync_totp_to_selection_state(view, totp);
}

/// Pure transition for the persistent offline-restore latch.
///
/// Only a login completion status changes the flag: a cache restore turns it
/// on, a fresh-sync login turns it off (and drops any diagnostic reason). All
/// other statuses — including failed logins — leave the restored-data notice
/// in place, because the unlocked vault is still the cached one. Kept pure so
/// the contract can be tested without a GPUI window.
fn next_offline_restore(
    offline: bool,
    reason: Option<String>,
    status: &str,
) -> (bool, Option<String>) {
    match crate::ui::logic::offline_restore_from_login_status(status) {
        Some(true) => (true, reason),
        Some(false) => (false, None),
        None => (offline, reason),
    }
}

/// Collect the settings-load notices shared by startup and re-check.
///
/// `load_detailed` failures (other than the expected first-run `NotFound`) and
/// `load_advisories` (future schema / unknown keys) are the two warning sources.
/// Keeping the collection in one place makes the persistent warning and the
/// re-display path agree on exactly the same text as the original startup
/// status, so no established wording changes.
fn collect_settings_notices(
    path: Option<&std::path::Path>,
    load_error: Option<&crate::settings::SettingsLoadError>,
) -> Vec<String> {
    let mut notices = Vec::new();
    if let Some(error) = load_error {
        // No config directory / no file yet is a supported first-run case.
        if !matches!(error, crate::settings::SettingsLoadError::NotFound) {
            notices.push(error.message().to_string());
        }
    }
    if let Some(path) = path {
        notices.extend(crate::settings::load_advisories(path));
    }
    notices
}

mod audit_scroll;
mod formatting;
mod methods;
#[cfg(test)]
mod tests;

pub(super) use audit_scroll::{
    align_audit_focus, audit_no_findings_status, audit_refresh_status_for_panel,
    audit_row_scroll_index, audit_row_status, clamp_panel_scroll_offset, next_audit_row,
    normalized_panel_scroll_max, refresh_audit_scroll, reset_audit_scroll,
};
#[cfg(test)]
pub(super) use formatting::ITEM_NAME_PLACEHOLDER;
pub(super) use formatting::{
    audit_focus_missing_status, audit_focus_no_selection_status, audit_focus_status,
    audit_search_exit_status, auto_lock_status, favorite_toggle_status, filter_cycle_status,
    item_name_text, login_uri_text, password_detail_label, quit_gate_warning,
    secure_note_detail_label, sort_cycle_status, totp_code_text, totp_copy_absent_status_for,
    AUDIT_UNAVAILABLE_MESSAGE,
};
use formatting::{join_detail_fields, lock_guidance};
