//! `BitwardenApp` GPUI lifecycle, navigation, and vault detail methods.

use crate::model::{ItemData, Vault};
use crate::settings::Settings;
use crate::totp;
use crate::ui::state::{Panel, Screen};

use super::*;

impl BitwardenApp {
    pub fn new(cx: &mut Context<Self>) -> Self {
        let path = Settings::default_path();
        // No platform config directory is a supported first-run case, not a
        // failed read; fall back to defaults without a misleading notice.
        let loaded = match path.as_ref() {
            Some(path) => Settings::load_detailed(path),
            None => Ok(Settings::default()),
        };
        let notices = collect_settings_notices(path.as_deref(), loaded.as_ref().err());
        // The warning is stored as well as shown once, so it survives the next
        // key press (which replaces `status`) and can be re-displayed.
        let load_notice = crate::ui::logic::settings_warning_text(&notices);
        let settings = loaded.unwrap_or_default();
        let mut this = Self {
            screen: Screen::Locked,
            status: load_notice
                .clone()
                .map(|notice| {
                    format!("{notice} / Enter: ログイン / m: モック / Esc: 終了 / {FOCUS_RECOVERY_HINT}")
                })
                .unwrap_or_else(|| {
                    format!("ロック中: Enter: ログイン / m: モック / Esc: 終了 / {FOCUS_RECOVERY_HINT}")
                }),
            view: crate::ui::vault_view::VaultViewState::new(),
            totp: crate::ui::totp_state::TotpState::new(),
            panel: Panel::Vault,
            generator: GeneratorState::default(),
            settings,
            settings_dirty: false,
            audit_row_selection: None,
            audit_scroll_handle: ScrollHandle::new(),
            generator_scroll_handle: ScrollHandle::new(),
            settings_scroll_handle: ScrollHandle::new(),
            editing: None,
            auth: crate::ui::auth_state::AuthState::new(),
            login_generation: crate::ui::login_generation::LoginGeneration::default(),
            login_started_at: None,
            login_started_generation: None,
            edit_snapshot: None,
            offline_restore: false,
            offline_restore_reason: None,
            settings_warning: load_notice,
            clipboard: crate::ui::clipboard::ClipboardState::new(),
            last_activity: std::time::Instant::now(),
            focus_handle: cx.focus_handle(),
        };
        this.install_focus_recovery(cx);
        this.start_totp_ticker(cx);
        this
    }

    /// Status written when the global F1 observer re-acquires focus.
    ///
    /// Recovery used to be silent: the root handle was re-focused and the
    /// activity clock reset, but the status bar kept showing the previous
    /// message. Writing a transient status and notifying the view makes the
    /// recovery visible. The shared F1 hint is part of the text so the vault
    /// status bar does not append it a second time, while panels with their own
    /// inline hint strip it. The unsaved marker survives the transient message.
    /// Kept pure so the wording can be pinned without a GPUI window.
    pub(in crate::ui) fn focus_recovery_status(dirty: bool) -> String {
        status_with_unsaved(
            &format!("フォーカスを復帰しました / {FOCUS_RECOVERY_HINT}"),
            dirty,
        )
    }

    /// Install a global keystroke observer that re-acquires this view's focus
    /// handle after focus has left it (for example via Tab).
    ///
    /// The root element owns the `on_key_down` listener (see `render.rs`), so
    /// when focus moves to another element the normal key path no longer sees
    /// key presses. A keystroke observer fires regardless of which element is
    /// focused. It watches only `FOCUS_RECOVERY_KEY`, which `classify_key`
    /// maps to `UiAction::None` in every screen and editing mode, so key
    /// classification and editing behaviour are left completely untouched.
    pub(in crate::ui) fn install_focus_recovery(&mut self, cx: &mut Context<Self>) {
        cx.observe_keystrokes(|view: &mut Self, event, window, cx| {
            if !crate::ui::input::is_focus_recovery_key(&event.keystroke.key) {
                return;
            }
            // A focused descendant already bubbles keys to the root's handler;
            // only reclaim focus when it is outside this view.
            if view.focus_handle.contains_focused(window, cx) {
                return;
            }
            view.focus_handle.focus(window, cx);
            // Regaining focus is user activity, just like `key_down`.
            view.last_activity = std::time::Instant::now();
            // Confirm the otherwise silent recovery on screen and redraw.
            let status = Self::focus_recovery_status(view.settings_dirty);
            view.status = status;
            cx.notify();
        })
        .detach();
    }

    /// Invalidate the cached TOTP snapshot once a second so the countdown
    /// advances. The task ends when the view is dropped.
    ///
    /// The loop waits on absolute deadlines rather than `Timer::after(1s)`,
    /// so processing time does not accumulate into every subsequent tick.
    /// If a tick overruns its slot, the next deadline is recomputed from the
    /// current time instead of replaying missed ticks (catch-up limit).
    pub(in crate::ui) fn start_totp_ticker(&mut self, cx: &mut Context<Self>) {
        cx.spawn(
            |this: gpui_kit::WeakEntity<Self>, cx: &mut gpui_kit::AsyncApp| {
                let cx = cx.clone();
                async move {
                    let interval = std::time::Duration::from_secs(1);
                    let mut deadline = std::time::Instant::now()
                        .checked_add(interval)
                        .unwrap_or_else(std::time::Instant::now);
                    loop {
                        smol::Timer::at(deadline).await;
                        let tick = cx.update(|cx| {
                            this.update(cx, |view, cx| {
                                let instant = std::time::Instant::now();
                                let unlocked = view.screen == Screen::Unlocked;
                                let effects = crate::ui::timing::evaluate_tick(
                                    view.clipboard.due(instant),
                                    unlocked
                                        && crate::ui::timing::idle_lock_due(
                                            view.last_activity,
                                            instant,
                                            std::time::Duration::from_secs(
                                                view.settings.idle_lock_seconds,
                                            ),
                                        ),
                                    unlocked && view.totp.has_secret(),
                                );
                                for effect in effects {
                                    match effect {
                                        crate::ui::timing::TickEffect::RestoreClipboard => {
                                            if view.restore_clipboard(cx) {
                                                cx.notify();
                                            }
                                        }
                                        crate::ui::timing::TickEffect::InvalidateTotp => {
                                            view.totp.invalidate();
                                            cx.notify();
                                        }
                                        crate::ui::timing::TickEffect::AutoLock => {
                                            view.lock(cx);
                                            // `lock()` already warned about unsaved
                                            // settings; keep that marker instead of
                                            // replacing the whole status with a bare
                                            // auto-lock reason.
                                            view.status = auto_lock_status(
                                                view.settings.idle_lock_seconds,
                                                view.settings_dirty,
                                            );
                                        }
                                    }
                                }
                                // A real login is in flight on the lock screen:
                                // refresh its remaining-seconds label on this same
                                // tick. Liveness comes from state (start time +
                                // still-current generation), not from the status
                                // text: a transient message from another key path
                                // used to freeze the countdown forever. The
                                // remaining seconds now resume on the next tick;
                                // `status_with_unsaved` is applied by the composer,
                                // so the unsaved marker survives each tick.
                                if let Some(started_at) = live_login_started_at(
                                    view.login_started_at,
                                    view.login_started_generation,
                                    view.login_generation,
                                ) {
                                    let remaining = login_remaining_seconds(
                                        started_at,
                                        std::time::Duration::from_secs(
                                            view.settings.login_timeout_seconds,
                                        ),
                                        instant,
                                    );
                                    view.status =
                                        login_progress_status(remaining, view.settings_dirty);
                                    cx.notify();
                                }
                            })
                        });
                        // A silent loop exit used to hide both a released view
                        // and a failed context update. Keep the reason so a
                        // dead ticker is observable in the host log.
                        if let Err(error) = tick {
                            eprintln!("[totp-ticker] ティッカーを終了しました: {error}");
                            break;
                        }
                        deadline = crate::ui::timing::next_tick_deadline(
                            deadline,
                            std::time::Instant::now(),
                            interval,
                        );
                    }
                }
            },
        )
        .detach();
    }

    /// Re-evaluate the settings file and re-display its load warning.
    ///
    /// The startup warning used to live only in `status`, so the first key press
    /// erased it with no way to see it again. This is the app-side half of the
    /// fix: it refreshes [`Self::settings_warning`] (which the settings panel
    /// can draw persistently) and publishes it back to `status` on demand.
    /// Wiring a dedicated key belongs to `keys.rs`, which is outside this write
    /// scope; the status wording is shared with startup through
    /// [`crate::ui::logic::settings_warning_text`]. In-memory edits are left
    /// untouched and the unsaved marker is kept.
    pub(in crate::ui) fn recheck_settings_warning(&mut self, cx: &mut Context<Self>) {
        let path = Settings::default_path();
        let load_error = path
            .as_ref()
            .and_then(|path| Settings::load_detailed(path).err());
        let notices = collect_settings_notices(path.as_deref(), load_error.as_ref());
        self.settings_warning = crate::ui::logic::settings_warning_text(&notices);
        self.status = match self.settings_warning.as_deref() {
            Some(warning) => {
                crate::ui::logic::settings_warning_status(warning, self.settings_dirty)
            }
            None => status_with_unsaved("設定ファイルに警告はありません", self.settings_dirty),
        };
        cx.notify();
    }

    /// Latch the persistent offline-restore state from the login status.
    ///
    /// Called once per render: `finish_login` writes the temporary warning
    /// through `login_success_status`, and a later key action may replace that
    /// status while the vault is still the restored one. Lock/unlock clearing
    /// lives in `reset_input_state`; only a fresh-sync login status clears it
    /// here (see [`next_offline_restore`]).
    pub(in crate::ui) fn sync_offline_restore_from_status(&mut self) {
        let offline = self.offline_restore;
        let reason = self.offline_restore_reason.take();
        let (offline, reason) = next_offline_restore(offline, reason, &self.status);
        self.offline_restore = offline;
        self.offline_restore_reason = reason;
    }

    /// Cancel an in-flight real login and stop its countdown in one step.
    ///
    /// Generation invalidation and the start timestamp/token must always move
    /// together: invalidating only the generation left the ticker able to
    /// resume a stale countdown, while clearing only the timestamp let a
    /// superseded task's result still be accepted. Every competing action
    /// (new login, auth edit, lock, mock unlock, failure) goes through here.
    pub(in crate::ui) fn cancel_login(&mut self) {
        self.login_generation.invalidate();
        self.login_started_at = None;
        self.login_started_generation = None;
    }

    /// Apply the input-mode reset shared by all lock/unlock transitions.
    ///
    /// Also stamps `last_activity`; the caller keeps ownership of the vault,
    /// audit report, clipboard, screen, panel and status message.
    pub(in crate::ui) fn reset_input_state(&mut self) {
        // No login is in flight after a lock/unlock transition, so the ticker
        // must stop refreshing the previous attempt's countdown. Clear the
        // paired token as well, and any edit snapshot tied to the old screen.
        self.login_started_at = None;
        self.login_started_generation = None;
        self.edit_snapshot = None;
        apply_state_reset(
            &mut self.editing,
            &mut self.auth,
            &mut self.view,
            &mut self.generator,
            &mut self.totp,
            &mut self.last_activity,
            std::time::Instant::now(),
        );
        // A highlight into the old report, and the scroll position that
        // followed it, have no meaning after a lock/unlock or a re-login.
        // Replacing the handle (instead of only zeroing its offset) also drops
        // any queued `scroll_to_item` target before the next audit render.
        reset_audit_scroll(&mut self.audit_scroll_handle, &mut self.audit_row_selection);
        // Panel scroll positions belong to the vault being left as well;
        // fresh handles avoid carrying a stale offset into a new unlock.
        self.generator_scroll_handle = ScrollHandle::new();
        self.settings_scroll_handle = ScrollHandle::new();
        // The offline-restore notice belongs to the vault being left: lock and
        // every new unlock start without it. A cache-restore login re-latches
        // it from the status on the next render; a real sync stays cleared.
        self.offline_restore = false;
        self.offline_restore_reason = None;
    }

    /// Lock the vault: discard the data and clear every transient input mode.
    pub(in crate::ui) fn lock(&mut self, cx: &mut Context<Self>) {
        // A login finishing after this point must not unlock the vault again,
        // and its countdown must not keep running into the locked screen.
        self.cancel_login();
        // One service handles the clipboard I/O; the lock status below
        // intentionally takes precedence over the restore notice.
        self.restore_clipboard(cx);
        self.reset_input_state();
        self.view.vault = Vault::new();
        self.view.audit_report = None;
        self.panel = Panel::Vault;
        self.screen = Screen::Locked;
        let unsaved = if self.settings_dirty {
            "（未保存の設定変更があります / 再ログイン後に保存してください）"
        } else {
            ""
        };
        self.status = format!("ロックしました{unsaved}{}", lock_guidance());
        cx.notify();
    }

    /// Switch panels through one path so no input mode survives the change.
    ///
    /// Leaving a settings field, auth field or search active would swallow
    /// every key in the destination panel ("dead keys").
    pub(in crate::ui) fn set_panel(&mut self, panel: Panel, cx: &mut Context<Self>) {
        let exit_warning = unsaved_panel_exit_status_for(self.panel, panel, self.settings_dirty);
        // Capture the mode *before* clearing it: each one installed the
        // "入力中:" status, so leaving one must restore that mode's status,
        // not a status guessed from the destination panel alone.
        // (The modes are mutually exclusive in practice; the order below just
        // makes the capture deterministic if a stale state holds more than one.)
        let exited_edit_mode = if self.editing.is_some() {
            ExitedEditMode::SettingsField
        } else if self.auth.field().is_some() {
            ExitedEditMode::AuthField
        } else if self.view.searching {
            ExitedEditMode::Search
        } else {
            ExitedEditMode::None
        };
        self.editing = None;
        self.auth.take_field();
        // No Cancel* action runs on a panel switch, so the captured value has
        // no owner: dropping it prevents a later Escape from restoring a
        // field that is no longer being edited.
        self.edit_snapshot = None;
        // One call owns both halves: a plain panel change keeps the selection
        // and scroll target, while leaving an active search drops the row and
        // any cached secret belonging to it.
        finish_search_and_sync(&mut self.view, &mut self.totp);
        self.panel = crate::ui::logic::effective_panel(panel, self.view.audit_report.is_some());
        if let Some(status) = exit_warning {
            // Leaving the settings-owning panels does not persist anything.
            // Say so before the destination panel overwrites the status.
            // Settings <-> Generator are excluded: `w`/`d` still work there.
            self.status = status.to_string();
        } else if let Some(status) = panel_transition_status_after_edit(
            self.panel,
            exited_edit_mode,
            &self.view,
            self.settings_dirty,
            self.view.audit_report.as_ref(),
            self.audit_row_selection,
        ) {
            self.status = status;
        }
        cx.notify();
    }

    /// Mark the current in-memory settings as not persisted yet.
    pub(in crate::ui) fn mark_settings_dirty(&mut self) {
        self.settings_dirty = true;
    }

    /// Drop the cached TOTP secret when the selection no longer supplies one.
    ///
    /// Without this the ticker keeps invalidating a stale code every second,
    /// and a later copy could use the previous item's secret.
    pub(in crate::ui) fn sync_totp_to_selection(&mut self) {
        sync_totp_to_selection_state(&mut self.view, &mut self.totp);
    }

    /// Decide whether a platform window close may proceed.
    ///
    /// `App::on_window_closed` runs only after the window is gone, so the dirty
    /// flag cannot be consulted there. The window's public
    /// `on_window_should_close` callback calls this instead: unsaved settings
    /// keep the window open and surface the same warning Esc would show.
    pub fn allow_window_close(&mut self, cx: &mut Context<Self>) -> bool {
        if let Some(warning) = quit_gate_warning(self.settings_dirty) {
            self.status = warning.to_string();
            cx.notify();
            false
        } else {
            self.restore_clipboard(cx);
            true
        }
    }

    /// Follow an audit finding, or resolve a reserved command sentinel.
    ///
    /// Mouse clicks pass a real item id; `Enter` in the audit panel passes the
    /// "selected row" sentinel, and `Esc` passes the "quit or warn" sentinel.
    /// Both are resolved here because this is where the dirty flag and the
    /// current report live.
    pub(in crate::ui) fn focus_audit_item(&mut self, id: &str, cx: &mut Context<Self>) {
        if id == crate::ui::keys::QUIT_OR_WARN_SENTINEL {
            if let Some(warning) = quit_gate_warning(self.settings_dirty) {
                // A confirmation dialog needs window APIs outside this change;
                // keep the user in the app and explain what to do instead.
                self.status = warning.to_string();
                cx.notify();
            } else {
                self.apply_action(crate::ui::keys::UiAction::Quit, cx);
            }
            return;
        }
        let resolved = if id == crate::ui::keys::AUDIT_SELECTED_ROW_SENTINEL {
            self.view
                .audit_report
                .as_ref()
                .and_then(|report| {
                    self.audit_row_selection
                        .and_then(|index| report.items.get(index))
                })
                .map(|item| item.id.clone())
        } else {
            Some(id.to_string())
        };
        let Some(id) = resolved else {
            // `Enter` with no resolvable row must not ask for a ↑↓ selection
            // when the report is empty: there is no row to highlight.
            self.status = audit_focus_no_selection_status(
                self.view.audit_report.as_ref(),
                self.settings_dirty,
            );
            cx.notify();
            return;
        };
        self.set_panel(Panel::Vault, cx);
        self.view.filter = Filter::All;
        self.view.query.clear();
        // Same single entry point as panel transitions. `set_panel` has already
        // finished any active search, so this is now a no-op for selection and
        // only consumes any stale-TOTP signal; it can no longer rewind twice.
        finish_search_and_sync(&mut self.view, &mut self.totp);
        // A click carries an item id, not a row index. Move the audit highlight
        // to the clicked row (and queue its scroll) so the old row does not stay
        // highlighted, and name that row in the status as the keyboard path does.
        let focus_name = align_audit_focus(
            self.view.audit_report.as_ref(),
            &id,
            &mut self.audit_scroll_handle,
            &mut self.audit_row_selection,
        )
        .unwrap_or_else(|| item_name_text(&id).to_string());
        if let Some(index) = self.view.select_id(&id) {
            self.view
                .scroll_handle
                .scroll_to_item(index, ScrollStrategy::Nearest);
            self.status = audit_focus_status(&focus_name, true, self.settings_dirty);
        } else {
            self.view.deselect_and_rewind();
            // The followed row is not in the list: name the internal id so the
            // user knows which finding could not be selected.
            self.status = audit_focus_missing_status(&id, self.settings_dirty);
        }
        self.sync_totp_to_selection();
        cx.notify();
    }

    /// Announce an Up/Down/PageUp/PageDown press that has no row to move to.
    ///
    /// `next_index_in` returns `None` only for an empty visible vault list —
    /// the same dead-key case that `move_selection_to_edge` already reports for
    /// Home/End. Reusing [`crate::ui::input::no_rows_status`] keeps one wording
    /// and one unsaved-marker contract for every list key. The decision is a
    /// pure helper because `move_selection` itself needs a GPUI `Context`,
    /// which these unit tests cannot construct.
    pub(super) fn empty_vault_move_status(dirty: bool) -> String {
        crate::ui::input::no_rows_status(dirty)
    }

    /// Move the vault selection, or the audit highlight while that panel is up.
    ///
    /// Both key paths dispatch `MoveSelection`; routing by the effective panel
    /// keeps the keyboard intent aligned with what is actually drawn.
    /// Move a non-list panel's scroll offset by whole lines.
    ///
    /// Generator and settings bodies are scrollable divs, not uniform lists,
    /// so there is no row to highlight. `delta` arrives as ±1 for Up/Down and
    /// ±`PAGE_MOVE_ROWS` for Page keys; one line is a fixed
    /// [`PANEL_SCROLL_ROW_PX`] step. [`clamp_panel_scroll_offset`] owns the step
    /// and the 0/max clamp so a panel with no overflow simply stays put.
    fn move_panel_scroll(&mut self, delta: isize, cx: &mut Context<Self>) {
        let handle =
            match crate::ui::logic::effective_panel(self.panel, self.view.audit_report.is_some()) {
                Panel::Generator => &self.generator_scroll_handle,
                _ => &self.settings_scroll_handle,
            };
        let current: f32 = handle.offset().y.into();
        let max: f32 = handle.max_offset().y.into();
        let next = clamp_panel_scroll_offset(current, max, delta);
        handle.set_offset(Point {
            x: px(0.0),
            y: px(next),
        });
        cx.notify();
    }

    /// Jump a scrollable panel to the first or last visible position.
    pub(in crate::ui) fn move_panel_scroll_to_edge(
        &mut self,
        edge: crate::ui::keys::SelectionEdge,
        cx: &mut Context<Self>,
    ) {
        let handle =
            match crate::ui::logic::effective_panel(self.panel, self.view.audit_report.is_some()) {
                Panel::Generator => &self.generator_scroll_handle,
                _ => &self.settings_scroll_handle,
            };
        let target = match edge {
            crate::ui::keys::SelectionEdge::First => px(0.0),
            crate::ui::keys::SelectionEdge::Last => {
                // Same normalization as the clamped keyboard step: a handle
                // with no overflow may report a negative max, which must not
                // scroll the panel backwards.
                let max: f32 = handle.max_offset().y.into();
                px(normalized_panel_scroll_max(max))
            }
        };
        handle.set_offset(Point {
            x: px(0.0),
            y: target,
        });
        cx.notify();
    }

    pub(in crate::ui) fn move_selection(&mut self, delta: isize, cx: &mut Context<Self>) {
        let panel = crate::ui::logic::effective_panel(self.panel, self.view.audit_report.is_some());
        match panel {
            Panel::Audit => {
                self.move_audit_selection(delta, cx);
                return;
            }
            Panel::Generator | Panel::Settings => {
                self.move_panel_scroll(delta, cx);
                return;
            }
            _ => {}
        }
        let visible = self.view.visible_items();
        let Some(next) = self.view.next_index_in(&visible, delta) else {
            // An empty list has no next index for any relative key. Without an
            // explicit status the whole keypress was silently dropped and
            // looked dead to keyboard users; `report_keyboard_selection` finds
            // no selected row here, so this announcement is not overwritten.
            self.status = Self::empty_vault_move_status(self.settings_dirty);
            cx.notify();
            return;
        };
        let id = visible[next].id.clone();
        if self.view.selected_id.as_deref() != Some(id.as_str()) {
            self.view.selected_id = Some(id);
            self.view
                .scroll_handle
                .scroll_to_item(next, ScrollStrategy::Nearest);
            self.sync_totp_to_selection();
            cx.notify();
        }
    }

    /// Highlight the next audit row and describe it in the status bar.
    fn move_audit_selection(&mut self, delta: isize, cx: &mut Context<Self>) {
        let len = self
            .view
            .audit_report
            .as_ref()
            .map_or(0, |report| report.items.len());
        let next = next_audit_row(self.audit_row_selection, delta, len);
        self.audit_row_selection = next;
        if let Some(scroll_index) = audit_row_scroll_index(next) {
            self.audit_scroll_handle.scroll_to_item(scroll_index);
        }
        let Some(index) = next else {
            self.status = audit_no_findings_status(self.settings_dirty);
            cx.notify();
            return;
        };
        if let Some(item) = self
            .view
            .audit_report
            .as_ref()
            .and_then(|report| report.items.get(index))
        {
            // Same composer as the refresh path: the status must describe the
            // row that is actually highlighted after this key press.
            self.status = audit_row_status(index, len, &item.name, self.settings_dirty);
        }
        cx.notify();
    }

    pub(in crate::ui) fn cycle_filter(&mut self, cx: &mut Context<Self>) {
        self.view.cycle_filter();
        self.sync_totp_to_selection();
        // Report the filter that is now active, not whatever the previous
        // action happened to write into the status bar.
        self.status = filter_cycle_status(
            &self.view.filter,
            &self.view.vault.folders,
            self.settings_dirty,
        );
        cx.notify();
    }

    pub(in crate::ui) fn toggle_favorite(&mut self, cx: &mut Context<Self>) {
        let id = {
            let visible = self.view.visible_items();
            crate::ui::logic::required_item_index(self.view.selected_id.as_deref(), &visible)
                .map(|index| visible[index].id.clone())
        };
        let Some(id) = id else {
            self.status =
                status_with_unsaved(crate::ui::logic::no_selection_status(), self.settings_dirty);
            cx.notify();
            return;
        };
        if let Some(favorite) = self.view.vault.toggle_favorite(&id) {
            // Under the Favorites filter the item may have just left the view.
            // Feed the revalidation result back into the status so the vanished
            // row is explained instead of silently dropping the selection.
            let selection_valid = self.view.revalidate_selection();
            self.status = favorite_toggle_status(favorite, selection_valid, self.settings_dirty);
            self.sync_totp_to_selection();
            cx.notify();
        }
    }

    /// The current TOTP code for `secret`, cached within its validity period.
    pub(in crate::ui) fn totp_text(&mut self, secret: &str) -> String {
        self.totp.display(secret, totp::now_unix())
    }

    pub(in crate::ui) fn selected_detail(&mut self) -> String {
        // Rendering is the last place a stale TOTP secret can linger: clear it
        // before deciding what the current selection shows.
        self.sync_totp_to_selection();
        let selected = {
            let visible = self.view.visible_items();
            crate::ui::logic::required_item_index(self.view.selected_id.as_deref(), &visible).map(
                |index| {
                    let item = visible[index];
                    (
                        format!(
                            "{} | {} | 更新: {}",
                            item.kind().label(),
                            item_name_text(&item.name),
                            crate::ui::logic::format_revision_date(item.revision_date)
                        ),
                        item.data.clone(),
                    )
                },
            )
        };
        let Some((base, data)) = selected else {
            return status_with_unsaved(
                crate::ui::logic::no_selection_status(),
                self.settings_dirty,
            );
        };
        let detail = match data {
            ItemData::Login {
                username,
                password,
                totp: secret,
                uris,
            } => {
                // `totp_text` re-samples `TotpState` when the secret or the
                // period changed, so the cached reason must be read *after*
                // it. Reading it first made the detail line lag one sample
                // behind the code when the selection moved to a bad secret.
                let code = totp_code_text(&secret, |secret| {
                    let generated = self.totp_text(secret);
                    let error = self.totp.error_message();
                    (generated, error)
                });
                let password_label = password_detail_label(&password);
                let uri = login_uri_text(&uris);
                join_detail_fields(
                    &base,
                    &[
                        username.clone(),
                        format!("パスワード: {password_label}"),
                        format!("TOTP: {code}"),
                        format!("URI: {uri}"),
                    ],
                )
            }
            ItemData::SecureNote { text } => {
                join_detail_fields(&base, &[secure_note_detail_label(text.as_str())])
            }
            ItemData::Card(card) => join_detail_fields(
                &base,
                &[
                    card.brand.clone(),
                    format!("末尾: {}", crate::ui::logic::card_last_four(&card.number)),
                ],
            ),
            ItemData::Identity(identity) => {
                join_detail_fields(&base, std::slice::from_ref(&identity.email))
            }
            ItemData::SshKey(key) => {
                join_detail_fields(&base, std::slice::from_ref(&key.fingerprint))
            }
        };
        status_with_unsaved(&detail, self.settings_dirty)
    }

    /// Recompute the health report with the current thresholds.
    pub(in crate::ui) fn refresh_audit(&mut self) {
        self.view.audit_report = Some(crate::ui::logic::compute_audit(
            &self.view.vault,
            self.settings.thresholds,
            i64::try_from(totp::now_unix()).unwrap_or(i64::MAX),
        ));
        // Findings can disappear when a threshold changes; do not leave the
        // keyboard highlight pointing past the end of the new report.
        let len = self
            .view
            .audit_report
            .as_ref()
            .map_or(0, |report| report.items.len());
        // A threshold change can shorten the report and clamp the highlight
        // to a different row. Mirror the keyboard path (`move_audit_selection`)
        // so the scroll position follows the row actually left highlighted.
        // When no row survives, the helper swaps in a fresh handle so the old
        // queued `scroll_to_item` target cannot outlive its finding.
        refresh_audit_scroll(
            &mut self.audit_scroll_handle,
            &mut self.audit_row_selection,
            len,
        );
        // Always re-read the row name from the freshly computed report: the
        // index can stay the same while a different finding occupies it. A
        // threshold change from a settings panel keeps its own status even
        // though the report (and its row selection) is refreshed here.
        // `enter_unlocked` assigns the post-login status after this call, so
        // an empty report here is always overwritten. The persistent
        // offline-restore latch is re-derived from that status during render;
        // do not gate this on the status text (R4 found that guard unreachable).
        if let Some(status) = audit_refresh_status_for_panel(
            self.view.audit_report.as_ref(),
            self.audit_row_selection,
            self.settings_dirty,
            self.panel,
        ) {
            self.status = status;
        }
    }
}
