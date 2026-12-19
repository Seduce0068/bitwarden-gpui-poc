//! `BitwardenApp` keyboard, scroll, and `UiAction` dispatch handlers.

use crate::ui::app::{BitwardenApp, EditTarget};
use crate::ui::keys::{classify_key, KeyContext, KeyModifiers, SelectionEdge, UiAction};
use crate::ui::state::Panel;

use super::*;

impl BitwardenApp {
    /// Apply `Home`/`End` through the same dispatcher as Up/Down/Page keys.
    ///
    /// Only the delta computation is panel-specific; the actual selection,
    /// scroll adjustment and status update stay in `BitwardenApp::move_selection`.
    fn move_selection_to_edge(&mut self, edge: SelectionEdge, cx: &mut Context<Self>) {
        let panel = crate::ui::logic::effective_panel(self.panel, self.view.audit_report.is_some());
        if matches!(panel, Panel::Generator | Panel::Settings) {
            self.move_panel_scroll_to_edge(edge, cx);
            return;
        }
        let delta = if panel == Panel::Audit {
            let len = self
                .view
                .audit_report
                .as_ref()
                .map_or(0, |report| report.items.len());
            edge_move_delta(self.audit_row_selection, len, edge)
        } else {
            let visible = self.view.visible_items();
            let current = self
                .view
                .selected_id
                .as_deref()
                .and_then(|id| visible.iter().position(|item| item.id == id));
            edge_move_delta(current, visible.len(), edge)
        };
        if let Some(delta) = delta {
            self.move_selection(delta, cx);
            self.report_keyboard_selection(cx);
        } else {
            // `edge_move_delta` only returns `None` for a zero-length list.
            // Moving is impossible there, but a keypress must still produce
            // feedback; otherwise Home/End are the only silent list keys.
            self.status = no_rows_status(self.settings_dirty);
            cx.notify();
        }
    }

    /// Announce the row chosen by an Up/Down/Page/Home/End key.
    ///
    /// `BitwardenApp::move_selection` owns the selection and the scroll, but
    /// the vault branch never wrote to the status bar, so keyboard users had
    /// no on-screen confirmation of which row was highlighted while a mouse
    /// click already reported its name. Only the vault branch is handled here:
    /// on the audit panel `move_selection` delegates to `move_audit_selection`,
    /// which installs its own row description and must not be overwritten.
    /// Generator and settings have no row selection at all — Up/Down/Page/Home/
    /// End only move the tracked scroll viewport — so there is no row name to
    /// announce and their current status must not be overwritten here either.
    fn report_keyboard_selection(&mut self, cx: &mut Context<Self>) {
        let panel = crate::ui::logic::effective_panel(self.panel, self.view.audit_report.is_some());
        if matches!(panel, Panel::Audit | Panel::Generator | Panel::Settings) {
            return;
        }
        if let Some(status) = selected_row_status(&self.view, self.settings_dirty) {
            self.status = status;
            cx.notify();
        }
    }

    /// Run a copy/generation helper from `ui::actions`, then keep the unsaved
    /// marker on the status it wrote. The helper owns the clipboard and
    /// generator work; this dispatcher owns marker composition.
    fn run_status_action<F>(&mut self, cx: &mut Context<Self>, action: F)
    where
        F: FnOnce(&mut Self, &mut Context<Self>),
    {
        let dirty = self.settings_dirty;
        action(self, &mut *cx);
        self.status = action_status_with_unsaved(&self.status, dirty);
        cx.notify();
    }

    /// Copy the selected TOTP code with the detail row's "なし" rule.
    ///
    /// A blank or Unicode `Cf`-only secret has no visible content, so copying
    /// must not send it to generation and report a parse failure. No selection
    /// keeps its own status, exactly like `ui::actions::copy_totp`.
    fn copy_totp_with_status(&mut self, cx: &mut Context<Self>) {
        let secret = {
            let visible = self.view.visible_items();
            crate::ui::logic::required_item_index(self.view.selected_id.as_deref(), &visible).map(
                |index| {
                    // Owned so the borrow of `self.view` ends before the
                    // dispatcher mutates `self`; zeroized on drop like every
                    // displayed TOTP secret (README.md:42).
                    Zeroizing::new(visible[index].totp_secret().unwrap_or("").to_string())
                },
            )
        };
        let Some(secret) = secret else {
            self.status = crate::ui::app::status_with_unsaved(
                crate::ui::logic::no_selection_status(),
                self.settings_dirty,
            );
            cx.notify();
            return;
        };
        if let Some(status) =
            crate::ui::app::totp_copy_absent_status_for(&secret, self.settings_dirty)
        {
            self.status = status;
            cx.notify();
            return;
        }
        self.run_status_action(cx, Self::copy_totp);
    }

    pub(in crate::ui) fn key_down(
        &mut self,
        event: &KeyDownEvent,
        _window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        stamp_last_activity(&mut self.last_activity, std::time::Instant::now());
        let ctx = KeyContext {
            screen: self.screen,
            panel: crate::ui::logic::effective_panel(self.panel, self.view.audit_report.is_some()),
            key: &event.keystroke.key,
            key_char: event.keystroke.key_char.as_deref(),
            modifiers: KeyModifiers {
                control: event.keystroke.modifiers.control,
                platform: event.keystroke.modifiers.platform,
                alt: event.keystroke.modifiers.alt,
                function: event.keystroke.modifiers.function,
            },
            editing_auth: self.auth.field().is_some(),
            searching: self.view.searching,
            editing_settings: self.editing.is_some(),
            login_failed: self.auth.login_failed(),
            has_audit_report: self.view.audit_report.is_some(),
            // Same visual rule as the confirmed-search status and the header
            // placeholder: an invisible-only query is not an active re-edit
            // session, so Backspace and typed text stay vault commands.
            query_nonempty: confirmed_query_nonempty(&self.view.query),
        };
        self.apply_action(classify_key(&ctx), cx);
    }

    /// Stamp activity for wheel/trackpad scrolls.
    ///
    /// `key_down` and `apply_action` already refresh `last_activity`, but a
    /// user who only scrolls (for example through the audit report) would
    /// otherwise hit the idle-lock timer. GPUI exposes a public bubble-phase
    /// `on_scroll` handler, so the root element in `render.rs` forwards
    /// scrolls here without touching gpui-kit internals.
    pub(in crate::ui) fn scrolled(
        &mut self,
        _event: &ScrollEvent,
        _window: &mut Window,
        _cx: &mut Context<Self>,
    ) {
        stamp_last_activity(&mut self.last_activity, std::time::Instant::now());
    }

    /// Stamp activity for a mouse click with no matching `UiAction`.
    ///
    /// The report-absent audit-tab click in `render.rs` cannot call
    /// `apply_action(SetPanel(Audit))`, but it is still user input: writing only
    /// the status let the idle lock fire under an active user (R2-UI-136). This
    /// applies the same timestamp update as every other input path.
    pub(in crate::ui) fn stamp_activity(&mut self) {
        stamp_last_activity(&mut self.last_activity, std::time::Instant::now());
    }

    /// Apply a UI action to the app state. Both keyboard and mouse input go
    /// through this single path so state transitions stay consistent.
    pub(in crate::ui) fn apply_action(&mut self, action: UiAction, cx: &mut Context<Self>) {
        stamp_last_activity(&mut self.last_activity, std::time::Instant::now());
        match action {
            UiAction::Quit => {
                self.restore_clipboard(cx);
                cx.quit();
            }
            UiAction::Authenticate | UiAction::RetryLogin => self.unlock_with_auth(cx),
            UiAction::OpenDemoVault => self.unlock_mock(cx),
            UiAction::EditAuthField(field) => {
                // Capture the value before the first keystroke so Escape
                // restores a previously confirmed (but unsaved) value instead
                // of the disk/default one.
                let target = EditTarget::Auth(field);
                let value = capture_edit_value(target, &self.auth, &self.settings, &self.view);
                self.edit_snapshot = Some(EditSnapshot { target, value });
                // Changing credentials invalidates any in-flight attempt and
                // stops its countdown in one step.
                self.cancel_login();
                self.auth.set_field(Some(field));
                self.status = text_edit_start_status(self.settings_dirty);
                cx.notify();
            }
            UiAction::EditSettingsField(field) => {
                let target = EditTarget::Settings(field);
                let value = capture_edit_value(target, &self.auth, &self.settings, &self.view);
                self.edit_snapshot = Some(EditSnapshot { target, value });
                self.editing = Some(field);
                self.status = text_edit_start_status(self.settings_dirty);
                cx.notify();
            }
            UiAction::FinishAuthEdit => {
                self.cancel_login();
                // Enter confirms the snapshot: consume it so a later Escape
                // restores the confirmed value captured at the *next* edit.
                self.edit_snapshot = None;
                self.auth.take_field();
                // Enter only confirms the field (Escape now cancels it); drop
                // the "入力中" guidance installed by EditAuthField.
                self.status = auth_edit_finished_status(self.settings_dirty);
                cx.notify();
            }
            UiAction::FinishSearch => {
                self.view.finish_search();
                self.edit_snapshot = None;
                // Same contract as the auth field: confirmation is not still
                // an editing session, so restore the normal vault status. The
                // view still owns the query, so derive both the "no matches"
                // wording and the re-edit hint from it (no hint when empty).
                self.status = search_finished_status_for_view(&self.view, self.settings_dirty);
                cx.notify();
            }
            UiAction::FinishSettingsEdit => {
                self.editing = None;
                self.edit_snapshot = None;
                // Enter only confirms the field (Escape now cancels it); point
                // at the explicit save/discard keys and keep the marker visible.
                self.status = settings_edit_finished_status(self.settings_dirty);
                cx.notify();
            }
            UiAction::CancelAuthEdit => {
                // Editing a credential invalidates an in-flight login just as
                // confirmation does; only the text typed in this session is
                // discarded, not a value confirmed by an earlier Enter.
                self.cancel_login();
                let snapshot = self.edit_snapshot.take();
                if let Some(field) = self.auth.field() {
                    let target = EditTarget::Auth(field);
                    if let Some(snapshot) = snapshot.filter(|s| s.target == target) {
                        restore_edit_value(
                            target,
                            &snapshot.value,
                            &mut self.auth,
                            &mut self.settings,
                            &mut self.view,
                        );
                    } else {
                        // No snapshot (or a stale one): keep the legacy
                        // disk/default fallback for this field.
                        match field.shared() {
                            Some(shared) => {
                                let original = restored_shared_value(shared);
                                match shared {
                                    SharedSettingsField::ServerUrl => {
                                        self.settings.server_url = original;
                                    }
                                    SharedSettingsField::Email => self.settings.email = original,
                                }
                            }
                            None => discard_owned_auth_field(&mut self.auth, field),
                        }
                    }
                }
                self.auth.take_field();
                self.status = auth_edit_cancelled_status(self.settings_dirty);
                cx.notify();
            }
            UiAction::CancelSearch => {
                // Restore the query this edit session started from. Without a
                // snapshot, keep the old behaviour and drop the whole query so
                // no confirmed value leaks back into search mode.
                let snapshot = self.edit_snapshot.take();
                if let Some(snapshot) = snapshot.filter(|s| s.target == EditTarget::Search) {
                    restore_edit_value(
                        EditTarget::Search,
                        &snapshot.value,
                        &mut self.auth,
                        &mut self.settings,
                        &mut self.view,
                    );
                } else {
                    self.view.query.clear();
                }
                self.view.finish_search();
                self.status =
                    cancelled_search_status(self.view.visible_items().len(), self.settings_dirty);
                cx.notify();
            }
            UiAction::CancelSettingsEdit => {
                let snapshot = self.edit_snapshot.take();
                if let Some(field) = self.editing {
                    let target = EditTarget::Settings(field);
                    if let Some(snapshot) = snapshot.filter(|s| s.target == target) {
                        restore_edit_value(
                            target,
                            &snapshot.value,
                            &mut self.auth,
                            &mut self.settings,
                            &mut self.view,
                        );
                    } else {
                        // No snapshot: keep the legacy disk/default fallback.
                        let shared = SharedSettingsField::from(field);
                        let original = restored_shared_value(shared);
                        match shared {
                            SharedSettingsField::ServerUrl => self.settings.server_url = original,
                            SharedSettingsField::Email => self.settings.email = original,
                        }
                    }
                }
                self.editing = None;
                self.status = settings_edit_cancelled_status(self.settings_dirty);
                cx.notify();
            }
            UiAction::InsertAuthText(text) => {
                self.cancel_login();
                self.edit_auth_field(&text);
                cx.notify();
            }
            UiAction::InsertSearchText(text) => {
                self.view.push_query(&text);
                cx.notify();
            }
            UiAction::InsertSettingsText(text) => {
                self.push_editing(&text);
                cx.notify();
            }
            UiAction::BackspaceAuth => {
                self.cancel_login();
                self.backspace_auth_field();
                cx.notify();
            }
            UiAction::BackspaceSearch => {
                self.view.pop_query();
                cx.notify();
            }
            UiAction::BackspaceSettings => {
                self.pop_editing();
                cx.notify();
            }
            UiAction::BackspaceQuery => {
                // The previous status may still announce a zero-match
                // confirmed search; report the count after this edit instead.
                let status = backspace_confirmed_query(&mut self.view, self.settings_dirty);
                self.status = status;
                cx.notify();
            }
            UiAction::InsertQueryText(text) => {
                // Symmetric to BackspaceQuery: refine the confirmed query and
                // recompute the count-dependent status. Search mode is left
                // untouched so a later `/` still starts a fresh search.
                let status = insert_confirmed_query(&mut self.view, &text, self.settings_dirty);
                self.status = status;
                cx.notify();
            }
            UiAction::SetPanel(panel) => self.set_panel(panel, cx),
            UiAction::Lock => self.lock(cx),
            UiAction::MoveSelection(delta) => {
                self.move_selection(delta, cx);
                self.report_keyboard_selection(cx);
            }
            UiAction::MoveSelectionPage(direction) => {
                // Direction comes from the classifier as -1/+1; saturating
                // multiplication keeps an extreme value from overflowing.
                self.move_selection(direction.saturating_mul(PAGE_MOVE_ROWS), cx);
                self.report_keyboard_selection(cx);
            }
            UiAction::MoveSelectionToEdge(edge) => self.move_selection_to_edge(edge, cx),
            UiAction::ToggleFavorite => self.toggle_favorite(cx),
            UiAction::OpenAudit => self.set_panel(Panel::Audit, cx),
            UiAction::AuditUnavailable => {
                // No report to show: explain why instead of silently doing
                // nothing. Same text and unsaved-marker handling as a click
                // on the mouse audit tab (see `audit_unavailable_status`).
                self.status = audit_unavailable_status(self.settings_dirty);
                cx.notify();
            }
            UiAction::GeneratePassword => self.run_status_action(cx, Self::generate_password),
            UiAction::GeneratePassphrase => self.run_status_action(cx, Self::generate_passphrase),
            UiAction::CopyPassword => {
                if let Some(value) = self.generator.last_password.clone() {
                    self.run_status_action(cx, |this, cx| this.copy_to_clipboard(&value, cx));
                } else {
                    self.status = no_generated_copy_status("パスワード", self.settings_dirty);
                    cx.notify();
                }
            }
            UiAction::CopyPassphrase => {
                if let Some(value) = self.generator.last_passphrase.clone() {
                    self.run_status_action(cx, |this, cx| this.copy_to_clipboard(&value, cx));
                } else {
                    self.status = no_generated_copy_status("パスフレーズ", self.settings_dirty);
                    cx.notify();
                }
            }
            UiAction::CopyTotp => self.copy_totp_with_status(cx),
            UiAction::CopySelectedPassword => {
                self.run_status_action(cx, |this, cx| this.copy_selected_field(true, cx))
            }
            UiAction::CopySelectedUsername => {
                self.run_status_action(cx, |this, cx| this.copy_selected_field(false, cx))
            }
            UiAction::CycleFilter => self.cycle_filter(cx),
            UiAction::CycleSort => {
                cycle_sort(&mut self.view);
                self.sync_totp_to_selection();
                // The sort changed but no status was written, leaving the
                // previous action's text on screen. Report the active sort.
                self.status =
                    crate::ui::app::sort_cycle_status(self.view.sort, self.settings_dirty);
                cx.notify();
            }
            UiAction::StartSearch => {
                // Snapshot the current query before `start_search` clears it,
                // so Escape restores a previously confirmed query instead of
                // an empty string.
                let target = EditTarget::Search;
                let value = capture_edit_value(target, &self.auth, &self.settings, &self.view);
                self.edit_snapshot = Some(EditSnapshot { target, value });
                // Delegate to the shared helper instead of duplicating its
                // query reset here: its query-clearing contract is covered by
                // `vault_view::tests::start_search_discards_a_previous_query_and_its_selection`.
                self.view.start_search();
                self.sync_totp_to_selection();
                self.status = text_edit_start_status(self.settings_dirty);
                cx.notify();
            }
            UiAction::SaveSettings => self.save_settings(cx),
            UiAction::DiscardSettings => self.discard_settings(cx),
            UiAction::RecheckSettingsWarning => self.recheck_settings_warning(cx),
            UiAction::FocusAuditItem(id) => self.focus_audit_item(&id, cx),
            UiAction::AdjustThreshold(delta) => {
                let before = self.settings.thresholds;
                let adjustment =
                    Adjustment::new(before, crate::ui::logic::adjust_thresholds(before, delta));
                self.settings.thresholds = adjustment.value;
                if adjustment.changed {
                    self.mark_settings_dirty();
                    self.refresh_audit();
                    // Set the status *after* the refresh: on settings panels
                    // the refresh keeps the previous status, and on other
                    // panels this feedback must win over an audit-row
                    // description.
                    self.status =
                        threshold_adjust_status(self.settings.thresholds, self.settings_dirty);
                    cx.notify();
                } else {
                    // A clamped step changes nothing: do not mark the settings
                    // dirty and skip `refresh_audit`, which could overwrite
                    // the status with an audit-row description on other
                    // panels. Still explain why the key did nothing.
                    self.status = threshold_boundary_status(delta, self.settings_dirty);
                    cx.notify();
                }
            }
            UiAction::AdjustIdleLock(delta) => {
                let before = self.settings.idle_lock_seconds;
                let adjustment =
                    Adjustment::new(before, crate::ui::logic::adjust_idle_lock(before, delta));
                self.settings.idle_lock_seconds = adjustment.value;
                if adjustment.changed {
                    self.mark_settings_dirty();
                    // `i`/`u` move in minutes, not seconds: report the right unit.
                    self.status = idle_lock_adjust_status(
                        self.settings.idle_lock_seconds,
                        self.settings_dirty,
                    );
                    cx.notify();
                } else {
                    self.status = idle_lock_boundary_status(delta, self.settings_dirty);
                    cx.notify();
                }
            }
            UiAction::AdjustLoginTimeout(delta) => {
                let before = self.settings.login_timeout_seconds;
                let adjustment =
                    Adjustment::new(before, crate::ui::logic::adjust_seconds(before, delta));
                self.settings.login_timeout_seconds = adjustment.value;
                if adjustment.changed {
                    self.mark_settings_dirty();
                    self.status = seconds_adjust_status(
                        crate::ui::panels::LOGIN_TIMEOUT_LABEL,
                        self.settings.login_timeout_seconds,
                        self.settings_dirty,
                    );
                    cx.notify();
                } else {
                    self.status = seconds_boundary_status(
                        crate::ui::panels::LOGIN_TIMEOUT_LABEL,
                        delta,
                        self.settings_dirty,
                    );
                    cx.notify();
                }
            }
            UiAction::AdjustClipboardRestore(delta) => {
                let before = self.settings.clipboard_restore_seconds;
                let adjustment =
                    Adjustment::new(before, crate::ui::logic::adjust_seconds(before, delta));
                self.settings.clipboard_restore_seconds = adjustment.value;
                if adjustment.changed {
                    self.mark_settings_dirty();
                    self.status = seconds_adjust_status(
                        "クリップボード保持",
                        self.settings.clipboard_restore_seconds,
                        self.settings_dirty,
                    );
                    cx.notify();
                } else {
                    self.status = seconds_boundary_status("復元", delta, self.settings_dirty);
                    cx.notify();
                }
            }
            UiAction::Generator(option) => {
                if generator_key_changes(&self.settings, option) {
                    self.toggle_generator(option, cx);
                    self.status = generator_adjust_status(
                        &generator_value_text(&self.settings, option),
                        self.settings_dirty,
                    );
                    cx.notify();
                } else if let Some(edge) = generator_clamp_edge(option) {
                    self.status = clamp_boundary_status("生成設定", edge, self.settings_dirty);
                    cx.notify();
                }
            }
            // `index` is the render-position index emitted by `ui::render`'s
            // row click, NOT a stable item id. `select_index` resolves it
            // against the current `visible_items()` snapshot and the same
            // index is reused for scrolling, so both must name the same row.
            // A snapshot change between draw and click can therefore select a
            // different row; a stable id is deliberately out of scope (R2-UI-94).
            UiAction::SelectRow(index) => {
                // A mouse click is an explicit selection: leaving search mode
                // here keeps the row click and the keyboard path consistent.
                // It must also replace the "入力中:" status from StartSearch.
                // On a plain click there is no confirmation status, but a
                // successful selection still has to be reported on screen.
                let confirmation = if self.view.searching {
                    Some(finish_search_from_row_click(
                        &mut self.view,
                        self.settings_dirty,
                    ))
                } else {
                    None
                };
                let selected = self.view.select_index(index);
                if selected {
                    self.view
                        .scroll_handle
                        .scroll_to_item(index, gpui_kit::ScrollStrategy::Nearest);
                }
                if let Some(status) =
                    row_click_status(&self.view, self.settings_dirty, confirmation, selected)
                {
                    self.status = status;
                }
                self.sync_totp_to_selection();
                cx.notify();
            }
            UiAction::None => {}
        }
    }
}
