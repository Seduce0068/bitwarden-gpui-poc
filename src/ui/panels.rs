//! Panel renderers and small row helpers used by the GPUI window.

use gpui_kit::prelude::*;
use gpui_kit::StatefulInteractiveElement;
use gpui_kit::*;

use crate::generator::{passphrase_entropy, password_entropy, Strength};
use crate::health::{has_totp_field, has_usable_totp, ItemReport, Report, Severity};
use crate::settings::Settings;
use crate::ui::app::{is_visually_empty, visible_char_count};
use crate::ui::keys::CONFIRMED_QUERY_REEDIT_HINT;
use crate::ui::logic::{settings_hint, unsaved_marker, FOCUS_RECOVERY_HINT};
use crate::ui::state::{GeneratorState, Panel, SettingsField};
use crate::vault_sync::is_undecryptable_totp;

/// Number of header rows rendered before the first audit item.
pub(super) const AUDIT_HEADER_ROWS: usize = 3;

/// Scroll guidance for the one state where no keyboard scroll path exists.
///
/// The generator and settings bodies now receive a `ScrollHandle` just like
/// `audit_panel`, and `ui::keys::panel_scroll_action` maps Up/Down,
/// PageUp/PageDown and Home/End to the shared list-movement intents while those
/// panels are idle. While a settings field is focused, however, those keys are
/// literal text or inert no-ops, so the only remaining scroll route is the
/// wheel. The note is kept verbatim for that editing state (and still absent
/// from the audit hint, which owns a handle) rather than promising a keyboard
/// path that editing mode cannot honour.
pub(super) const MOUSE_WHEEL_SCROLL_ONLY_HINT: &str = "スクロールはマウス／ホイールのみ";

/// Keyboard scrolling keys for the generator and settings scroll bodies.
///
/// Their bodies call `.track_scroll(...)` on a `ScrollHandle`, so these keys
/// reach that handle through `ui::input`'s existing `MoveSelection*` dispatcher
/// (`ui::keys::panel_scroll_action`). The wording differs from
/// [`LIST_PAGE_AND_EDGE_HINT`] on purpose: these panels have no selectable
/// rows, so the keys move the viewport rather than a highlight. Up/Down move
/// one fixed 24px row; `ui::input::PAGE_MOVE_ROWS` is 10, so PageUp/PageDown
/// move a fixed 240px — not a viewport-sized page, which GPUI cannot report
/// here. The wording must match that step instead of promising "1ページ".
pub(super) const PANEL_SCROLL_KEYS_HINT: &str =
    "↑↓: 1行ずつスクロール / PageUp/PageDown: 固定10行分（240px）ずつスクロール / Home/End: 先頭/末尾へスクロール";

/// Navigation keys for the vault list and the audit rows.
///
/// `ui::keys::classify_key` binds `PageUp`/`PageDown` to `MoveSelectionPage`
/// and `Home`/`End` to `MoveSelectionToEdge` in both panels, so their inline
/// hints must advertise those keys alongside Up/Down instead of promising only
/// single-row moves. Kept as one shared constant so the two hints cannot drift
/// apart.
pub(super) const LIST_PAGE_AND_EDGE_HINT: &str =
    "PageUp/PageDown: 固定10行ずつ移動 / Home/End: 先頭/末尾へ移動";

/// Shared label for `login_timeout_seconds`, adjusted by `3`/`4`.
///
/// The settings summary row used to call this field "ログイン制限" while the
/// key guide and README called the same `3`/`4` setting "ログインタイムアウト".
/// One constant keeps the field name identical wherever it is drawn; the key
/// bindings themselves are unchanged. `pub(super)` lets sibling `ui` modules
/// render the same wording from this single source.
pub(super) const LOGIN_TIMEOUT_LABEL: &str = "ログインタイムアウト";

/// Row-navigation keys shared by every panel that renders a selectable list.
///
/// This bundles Up/Down and the shared page/edge keys, but deliberately not
/// `Enter`: the audit panel binds `Enter` to focus a finding while the vault
/// panel has no `enter` binding at all (`ui::keys::classify_key`). Keeping the
/// navigation portion in one helper lets both panels advertise the same keys
/// without either promising a selection path it does not implement.
/// `selectable_rows` is the number of rows the user can actually select. With
/// zero rows these keys would promise a selection path that does not exist, so
/// the empty case returns `""`; callers then drop only the navigation portion
/// (including its leading separator) and keep their panel-specific commands.
/// Pure, so the wording can be pinned by tests without rendering a GPUI window.
fn row_navigation_keys_hint(selectable_rows: usize) -> String {
    if selectable_rows == 0 {
        String::new()
    } else {
        format!("↑↓: 行を選択 / {LIST_PAGE_AND_EDGE_HINT}")
    }
}

/// Main vault commands shown in the list header after the row keys.
///
/// `ui::keys::classify_key` binds all of these in `Panel::Vault`: `/` starts a
/// search, `t`/`s` cycle filter and sort, `f` toggles a favorite, `y`/`p`/`u`
/// copy the TOTP code, password and username, `g` opens the audit report,
/// `n`/`c` switch panels, `l` locks the vault and `Esc` quits. The header used
/// to advertise row movement only, leaving none of these discoverable on the
/// vault screen. Kept as a constant so the wording can be pinned by tests
/// without rendering a GPUI window.
///
/// `f`/`y`/`p`/`u` act on the highlighted row, so an empty list uses
/// [`VAULT_SELECTION_FREE_KEYS_HINT`] instead of this constant. Both strings
/// are pinned by tests so the selection-dependent subset cannot drift.
pub(super) const VAULT_MAIN_KEYS_HINT: &str = "/: 検索 / t: フィルタ / s: 並び替え / f: お気に入り / y: TOTP をコピー / p: パスワードをコピー / u: ユーザー名をコピー / g: 監査 / n: 生成 / c: 設定 / l: ロック / Esc: 終了";

/// Vault commands that need no selected row.
///
/// `/` opens search, `t`/`s` change the list view and `g`/`n`/`c`/`l`/`Esc`
/// switch panels, lock or quit. None of them reads a highlighted item, so they
/// stay discoverable when the vault has zero rows; `f`/`y`/`p`/`u` do not.
pub(super) const VAULT_SELECTION_FREE_KEYS_HINT: &str =
    "/: 検索 / t: フィルタ / s: 並び替え / g: 監査 / n: 生成 / c: 設定 / l: ロック / Esc: 終了";

/// Row and command keys for the vault list, with no `Enter` promise.
///
/// `Enter` is bound only in the audit panel, so the vault header must not
/// advertise it. The navigation portion is byte-for-byte the audit variant's
/// prefix; the vault-only command list is appended after it. `searching` is
/// the vault's text-edit mode: while it is active `ui::keys::classify_key`
/// routes Up/Down/PageUp/PageDown/Home/End nowhere (or inserts them as text)
/// and the command letters become search text, so the header must not promise
/// either path.
///
/// With zero selectable rows the navigation helper returns `""` because there
/// is nothing to move to. Selection-dependent commands (`f` favorite, `y`/`p`/`u`
/// copy) are dropped too, since there is no highlighted row for them to act on;
/// returning [`VAULT_SELECTION_FREE_KEYS_HINT`] keeps the row-independent
/// commands discoverable on an empty vault without advertising row movement or
/// the audit-only `Enter`. Kept pure so the wording can be pinned by tests
/// without a GPUI window.
///
/// `query_nonempty` is the confirmed-query flag used by
/// [`crate::ui::input::confirmed_query_nonempty`] and the `KeyContext` in
/// `ui::keys`. When it is set, Backspace and non-command characters still edit
/// the query after Enter/Escape confirmed it, so the header must advertise
/// [`CONFIRMED_QUERY_REEDIT_HINT`] rather than leaving those keys discoverable
/// only through the temporary status. Search mode stays silent: there the
/// characters are a fresh query, not a confirmed one being re-edited.
pub(super) fn vault_row_keys_hint(
    selectable_rows: usize,
    searching: bool,
    query_nonempty: bool,
) -> String {
    if searching {
        String::new()
    } else {
        let navigation = row_navigation_keys_hint(selectable_rows);
        let keys = if navigation.is_empty() {
            VAULT_SELECTION_FREE_KEYS_HINT.to_string()
        } else {
            format!("{navigation} / {VAULT_MAIN_KEYS_HINT}")
        };
        if query_nonempty {
            format!("{keys} / {CONFIRMED_QUERY_REEDIT_HINT}")
        } else {
            keys
        }
    }
}

/// Row-selection keys for the audit panel, including `Enter`.
///
/// The audit detail line uses this variant because `enter` focuses the
/// highlighted finding there. It reuses the private `row_navigation_keys_hint`
/// so its navigation portion cannot drift from the vault header's. Pure, so the
/// wording can be pinned by tests without rendering a GPUI window.
pub(super) fn row_selection_keys_hint(selectable_rows: usize) -> String {
    let navigation = row_navigation_keys_hint(selectable_rows);
    if navigation.is_empty() {
        navigation
    } else {
        format!("{navigation} / Enter: 対象を選択")
    }
}

/// Labels for the two `+/-` rows in the generator panel.
///
/// Both labels explicitly say that the same key changes the *other* generator
/// setting too; `apply_generator_key` truly mutates both values at once.
pub(super) fn generator_length_labels(
    password_len: usize,
    words: usize,
    pw_bits: f64,
    pp_bits: f64,
    separator: &str,
) -> (String, String) {
    let password_label = format!(
        "+/-  長さ: {password_len}（パスフレーズ語数も同時に変更）  |  強度: {} ({pw_bits:.0} bit)",
        Strength::from_bits(pw_bits).label()
    );
    let passphrase_label = format!(
        "+/-  単語数: {words}（パスワード長も同時に変更）  |  ,  区切り: {}  |  強度: {} ({pp_bits:.0} bit)",
        separator_label(separator),
        Strength::from_bits(pp_bits).label()
    );
    (password_label, passphrase_label)
}

/// Inline key hint for the generator panel, including its scroll keys.
///
/// `F1` is the global focus-recovery key and belongs in every persistent hint
/// just as it does in `settings_hint`; without it a generator user who loses
/// focus has no on-screen way to find the way back. `c` is the direct jump to
/// `Panel::Settings` (`ui::keys::classify_key`), matching the other panels'
/// hints, while `n` keeps its generator-local "back to vault" meaning. The
/// panel body tracks a `ScrollHandle`, so the hint advertises
/// [`PANEL_SCROLL_KEYS_HINT`] instead of the old wheel-only note. Pure so the
/// wording can be pinned by tests without rendering a GPUI window.
pub(super) fn generator_panel_key_hint(clipboard_restore_seconds: u64) -> String {
    format!(
        "p/h: 生成 / y: パスワードをコピー / Y: パスフレーズをコピー（{clipboard_restore_seconds}秒で復元） / w: 設定を保存 / d: 破棄 / c: 設定 / n: 一覧に戻る / l: ロック / Esc: 終了 / {FOCUS_RECOVERY_HINT} / {PANEL_SCROLL_KEYS_HINT}"
    )
}

/// Apply the shared field labels to `ui::logic::settings_hint`.
///
/// The source hint still spells the `3`/`4` field "ログイン制限"; applying
/// [`LOGIN_TIMEOUT_LABEL`] at this panel boundary keeps the drawn key guide
/// identical to the summary row and README. It becomes a no-op once the source
/// hint also uses the shared constant.
fn settings_hint_for_panel(editing: bool) -> String {
    settings_hint(editing).replace("ログイン制限", LOGIN_TIMEOUT_LABEL)
}

/// Inline key hint for the settings panel, including its scroll state.
///
/// `settings_hint` already carries the settings-specific keys and avoids the
/// status bar's "入力中:" prefix; appending the scroll note must not reintroduce
/// that prefix here. While a field is focused, the keys that look like settings
/// commands but are actually inserted as text (`+`/`-`, `1`-`6`, `i`/`u`, and
/// `n`, which otherwise jumps to the generator panel) are spelled out here,
/// because `settings_hint(true)` only lists the letter keys. Naming `n` here is
/// what makes the generator-panel key discoverable during editing: the jump
/// itself cannot fire until Enter/Escape confirms the field
/// (`ui::keys::classify_key`), so the wording says so instead of promising it.
/// Editing is also the only state that keeps [`MOUSE_WHEEL_SCROLL_ONLY_HINT`]:
/// scroll keys are inert as text, while the idle state advertises
/// [`PANEL_SCROLL_KEYS_HINT`] for its tracked `ScrollHandle`.
pub(super) fn settings_panel_key_hint(editing: bool) -> String {
    let hint = settings_hint_for_panel(editing);
    if editing {
        format!(
            "{} / +/-, 1-6（1〜6）, i/u, n（生成パネルへ）も文字として入力（設定値は変更しません / n: 生成へ は確定後に有効） / {}",
            hint,
            MOUSE_WHEEL_SCROLL_ONLY_HINT
        )
    } else {
        format!("{hint} / {}", PANEL_SCROLL_KEYS_HINT)
    }
}

/// Compose the key guidance drawn in a panel's fixed footer.
///
/// The settings and generator panels scroll their body with
/// `.overflow_y_scroll()`. Their key hint used to be the last child of that
/// scrollable div, so [`FOCUS_RECOVERY_HINT`] was invisible until the user
/// scrolled to the end — exactly when a lost focus is hardest to recover from.
/// Both panels now render the hint through this helper in a footer *outside*
/// the scroll container, so F1 is always on screen. Keeping the composition
/// pure lets the "always visible" contract be pinned without a GPUI window.
pub(super) fn panel_key_hint_footer(hint: &str) -> String {
    format!("操作: {hint}")
}

/// Generator-settings summary line shown in the settings panel.
///
/// `ui::keys::classify_key` binds `n` directly to `Panel::Generator` in
/// `Panel::Settings`, so the guidance must not send the user back to the vault
/// list first (the old wording did). While a settings field is focused, `n` is
/// inserted as text instead of jumping to the generator, so this jump hint is
/// suppressed rather than advertising a command that cannot fire; the editing
/// key guide (`settings_panel_key_hint(true)`) names the same `n` key with the
/// "文字として入力" wording instead. Pure so the rendered text can be pinned
/// without a GPUI window.
pub(super) fn settings_generator_summary_line(
    password_length: usize,
    passphrase_words: usize,
    editing: bool,
) -> String {
    // Editing: `settings_panel_key_hint(true)` already carries the n key, so
    // keep this line free of a jump promise that `classify_key` cannot honour.
    let jump_hint = if editing { "" } else { "（n: 生成へ）" };
    format!(
        "生成設定: パスワード {password_length} 文字 / パスフレーズ {passphrase_words} 語{jump_hint}"
    )
}

/// Timeout summary line shown in the settings panel.
///
/// The auto-lock value must use exactly the wording of the idle-lock status in
/// `app.rs`: a plain `idle_lock_seconds / 60` silently dropped the leftover
/// seconds, so 90 s was shown as "1 分" even though the lock fires at 1分30秒.
/// Pure so the rendered text can be pinned without a GPUI window.
pub(super) fn settings_timeout_summary_line(
    idle_lock_seconds: u64,
    login_timeout_seconds: u64,
    clipboard_restore_seconds: u64,
) -> String {
    format!(
        "自動ロック: {}（i/u） / {LOGIN_TIMEOUT_LABEL}: {} 秒（3/4） / 復元: {} 秒（5/6）",
        crate::ui::app::idle_lock_minutes_text(idle_lock_seconds),
        login_timeout_seconds,
        clipboard_restore_seconds
    )
}

/// Colour for a finding's severity on an unselected audit row.
fn severity_color(severity: Severity) -> u32 {
    match severity {
        Severity::High => 0xf38ba8,
        Severity::Medium => 0xf9e2af,
        Severity::Low => 0xa6adc8,
    }
}

/// Brighter severity tints for the selected audit row.
///
/// Selecting a row swaps its background from `0x1e1e2e` to `0x45475a`. The
/// normal high (`~3.9:1`) and low (`~4.1:1`) tints then fall below WCAG 1.4.3's
/// 4.5:1 minimum for small text. These variants keep the same hues while
/// clearing that threshold; medium already clears it and keeps its colour.
const SELECTED_HIGH_SEVERITY_COLOR: u32 = 0xffb3c8;
const SELECTED_LOW_SEVERITY_COLOR: u32 = 0xcdd6f4;

fn severity_color_for_row(severity: Severity, selected: bool) -> u32 {
    if selected {
        match severity {
            Severity::High => SELECTED_HIGH_SEVERITY_COLOR,
            Severity::Medium => severity_color(Severity::Medium),
            Severity::Low => SELECTED_LOW_SEVERITY_COLOR,
        }
    } else {
        severity_color(severity)
    }
}

/// Audit row text with a non-colour marker for the highlighted row.
///
/// The selection background alone cannot be distinguished by colour-blind
/// users. A leading triangle mirrors the header tabs' `panel_button_label`
/// cue, so selection stays readable without colour perception.
pub(super) fn audit_row_label(text: &str, selected: bool) -> String {
    if selected {
        format!("▶ {text}")
    } else {
        text.to_string()
    }
}

/// Compose the text drawn for one audit row, before the selection marker.
///
/// `health::audit` normally replaces a blank `ItemReport.name` with the shared
/// placeholder, but a report can also be assembled directly (tests, other
/// callers) with a visually empty name. Routing the name through
/// `item_name_text` here applies the same `is_visually_empty` rule as the vault
/// list and detail rows, so a Cf-only name cannot render as `"[高]  (Login)"`.
/// Pure so the contract can be tested without a GPUI window.
fn audit_row_text(item: &ItemReport) -> String {
    format!(
        "[{}] {} ({})",
        item.worst().map_or("?", Severity::label),
        crate::ui::app::item_name_text(&item.name),
        item.kind.label()
    )
}

/// The status of a TOTP badge in the vault list.
///
/// Uses the public health predicates added for this purpose so the list, the
/// audit counter and the `NoTotp` finding share one definition of "usable".
/// A field that exists but is malformed or undecryptable is shown as `不正`
/// / `不可`, never as a healthy `TOTP` badge.
pub(super) struct TotpBadge {
    pub(super) label: &'static str,
    pub(super) color: u32,
}

/// Brighter `不正`/`不可` badge colour for a selected row.
///
/// The normal rose `0xf38ba8` is only ~3.9:1 against the selected row
/// background `0x45475a`, below WCAG 1.4.3 for small text. This tint is
/// ~5.4:1 while still reading as the same warning.
const SELECTED_INVALID_TOTP_COLOR: u32 = 0xffb3c8;

impl TotpBadge {
    /// Foreground colour for this badge on the row it is drawn in.
    pub(super) fn color_for_row(&self, selected: bool) -> u32 {
        if selected && matches!(self.label, "不正" | "不可") {
            SELECTED_INVALID_TOTP_COLOR
        } else {
            self.color
        }
    }
}

pub(super) fn totp_badge(item: &crate::model::VaultItem) -> TotpBadge {
    if has_usable_totp(item) {
        TotpBadge {
            label: "TOTP",
            color: 0xa6e3a1,
        }
    } else if has_totp_field(item) {
        TotpBadge {
            label: if item.totp_secret().is_some_and(is_undecryptable_totp) {
                "不可"
            } else {
                "不正"
            },
            color: 0xf38ba8,
        }
    } else {
        TotpBadge {
            label: "",
            color: 0xa6adc8,
        }
    }
}

/// Detail line below the audit summary.
///
/// The row-selection keys only describe a real path when the report has rows.
/// On an empty report they promised keys that select nothing, so that case now
/// shows an explicit empty state instead. The non-empty branch uses
/// [`row_selection_keys_hint`], which keeps `Enter` because the audit panel
/// binds it; the vault header uses [`vault_row_keys_hint`] instead because
/// `Enter` is inert there. Both share the navigation wording.
///
/// This line is the audit panel's persistent hint, so it also carries
/// [`FOCUS_RECOVERY_HINT`] in both branches — just like `settings_hint` and
/// `generator_panel_key_hint`. Without it a user whose focus moved away from
/// the view (for example via Tab) has no on-screen way back. Kept pure so the
/// wording can be tested without rendering a GPUI window.
///
/// The rendered panel splits this line: [`audit_summary_base`] stays in the
/// scrollable body while [`audit_panel_key_hint`] is drawn in a fixed footer,
/// so a long report cannot push F1 out of view.
pub(super) fn audit_panel_detail_line(report: &Report, dirty: bool) -> String {
    let base = audit_summary_base(report, dirty);
    let hint = audit_panel_key_hint(report);
    format!("{base} / {hint}")
}

/// Coverage statistics rendered as the third header row of the audit body.
///
/// Split out of [`audit_panel_detail_line`] so the key guidance (and F1 with
/// it) can live in a fixed footer. This row carries no key hints, so keeping
/// it in the scroll container does not hide F1. Pure for testability.
pub(super) fn audit_summary_base(report: &Report, dirty: bool) -> String {
    format!(
        "{} TOTP 設定済み: {}/{} ({:.0}%)",
        unsaved_marker(dirty),
        report.with_totp,
        report.logins,
        report.totp_coverage() * 100.0
    )
}

/// Key guidance for the audit panel, rendered in a fixed footer.
///
/// This used to be the last part of [`audit_panel_detail_line`] inside
/// `.overflow_y_scroll()`, so a long report scrolled [`FOCUS_RECOVERY_HINT`]
/// off screen. It now mirrors the generator and settings panels: only the
/// footer carries F1, exactly once, independent of the scroll offset. The
/// wheel-only and panel-scroll notes are both absent here: the audit panel
/// keeps its own row-navigation wording because Up/Down select findings, not
/// viewport pixels, and that behaviour must stay unchanged.
/// Pure so the "always visible" contract can be pinned without a GPUI window.
pub(super) fn audit_panel_key_hint(report: &Report) -> String {
    let row_keys = row_selection_keys_hint(report.items.len());
    if row_keys.is_empty() {
        format!(
            "監査する問題はありません / g: 一覧 / n: 生成 / c: 設定 / l: ロック / Esc: 終了 / {FOCUS_RECOVERY_HINT}"
        )
    } else {
        format!(
            "{row_keys} / 行クリックでも選択 / g: 一覧 / n: 生成 / c: 設定 / l: ロック / Esc: 終了 / {FOCUS_RECOVERY_HINT}"
        )
    }
}

/// Coverage row rendered inside the scrollable body.
///
/// Derived from [`audit_panel_detail_line`] so the two renderings cannot
/// drift: only the footer hint is removed. The third header row stays in the
/// body, keeping `AUDIT_HEADER_ROWS` and `audit_row_scroll_index` unchanged.
pub(super) fn audit_scroll_summary_line(report: &Report, dirty: bool) -> String {
    let detail = audit_panel_detail_line(report, dirty);
    let hint = audit_panel_key_hint(report);
    let suffix = format!(" / {hint}");
    detail.strip_suffix(&suffix).unwrap_or(&detail).to_string()
}

// The scrollable body keeps the stable id, min_h_0 and overflow_y_scroll that
// preserve the offset and reach every row when the window is short. Its three
// header rows (title, summary, coverage) are still the first children, so
// `AUDIT_HEADER_ROWS` and `audit_row_scroll_index` remain correct. Unlike the
// other scrollable panels, the key guidance is *not* the last body child: a
// long report used to push `FOCUS_RECOVERY_HINT` out of view, so F1 now lives
// in a fixed footer outside the scroll container.
pub(super) fn audit_panel<'a, V: 'static>(
    report: &'a Report,
    selected: Option<usize>,
    dirty: bool,
    scroll_handle: &'a ScrollHandle,
    on_focus: impl Fn(&mut V, &str, &mut Context<V>) + 'static,
    cx: &mut Context<V>,
) -> impl IntoElement + 'a {
    let focus = std::rc::Rc::new(on_focus);
    let mut body = div()
        .id("audit-panel-scroll")
        .flex()
        .flex_col()
        .gap_2()
        .p_4()
        .flex_1()
        .min_h_0()
        .overflow_y_scroll()
        .track_scroll(scroll_handle)
        .child(
            div()
                .text_lg()
                .font_weight(FontWeight::BOLD)
                .child("Vault 健全性レポート"),
        )
        .child(
            div()
                .text_sm()
                .text_color(rgb(0xa6adc8))
                .child(report.summary()),
        )
        .child(
            div()
                .text_xs()
                .text_color(rgb(0xa6adc8))
                .child(audit_scroll_summary_line(report, dirty)),
        );
    for (index, item) in report.items.iter().enumerate() {
        let is_selected = selected == Some(index);
        let color = rgb(match item.worst() {
            Some(severity) => severity_color_for_row(severity, is_selected),
            // An item in the report has findings; keep the fallback readable
            // on the lighter selected background if that ever changes.
            None if is_selected => SELECTED_LOW_SEVERITY_COLOR,
            None => 0xa6adc8,
        });
        let id = item.id.clone();
        let focus = focus.clone();
        body = body.child(
            div()
                .id(SharedString::from(format!("audit-row-{id}")))
                .mt_2()
                .bg(if is_selected {
                    rgb(0x45475a)
                } else {
                    rgb(0x1e1e2e)
                })
                .on_click(cx.listener(move |this, _event, _window, cx| {
                    focus(this, &id, cx);
                }))
                .child(
                    div()
                        .text_sm()
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(color)
                        .child(audit_row_label(&audit_row_text(item), is_selected)),
                )
                .children(item.findings.iter().map(|finding| {
                    let severity = finding.severity();
                    div()
                        .text_xs()
                        .pl_4()
                        .text_color(rgb(severity_color_for_row(severity, is_selected)))
                        .child(format!("- [{}] {}", severity.label(), finding.message()))
                })),
        );
    }
    // Fixed footer: F1 survives any scroll offset and any report length.
    div()
        .flex()
        .flex_col()
        .flex_1()
        .min_h_0()
        .child(body)
        .child(
            div()
                .px_4()
                .py_2()
                .text_xs()
                .text_color(rgb(0xa6adc8))
                .child(panel_key_hint_footer(&audit_panel_key_hint(report))),
        )
}

pub(super) fn setting_row<'a>(label: &'a str, enabled: bool) -> impl IntoElement + 'a {
    div()
        .flex()
        .gap_3()
        .text_sm()
        .child(div().w(px(170.0)).child(label.to_string()))
        .child(
            div()
                .text_color(if enabled {
                    rgb(0xa6e3a1)
                } else {
                    rgb(0xa6adc8)
                })
                .child(if enabled { "ON" } else { "OFF" }),
        )
}

pub(super) fn result_row<'a>(label: &'a str, value: Option<&'a str>) -> impl IntoElement + 'a {
    div()
        .flex()
        .gap_3()
        .text_sm()
        .child(
            div()
                .w(px(170.0))
                .text_color(rgb(0x89b4fa))
                .child(label.to_string()),
        )
        .child(
            div()
                .flex_1()
                .font_weight(FontWeight::BOLD)
                .child(value.unwrap_or("(未生成)").to_string()),
        )
}

/// Human-readable label for the passphrase separator.
///
/// `{:?}` on the `String` adds quotes (`"-"`), which reads like a literal
/// token instead of the character actually placed between words. A visually
/// empty separator is named explicitly so a concatenated passphrase is not
/// mistaken for a missing value. The blank check goes through the shared
/// `ui::app::is_visually_empty` rule (whitespace and Unicode `Cc`/`Cf`/
/// marks), so a zero-width space or bidi override cannot leave a blank after
/// the "区切り:" label (R2-UI-150).
pub(super) fn separator_label(separator: &str) -> &str {
    if is_visually_empty(separator) {
        "(なし)"
    } else {
        separator
    }
}

pub(super) fn generator_panel<'a>(
    settings: &'a Settings,
    state: &'a GeneratorState,
    dirty: bool,
    scroll_handle: &'a ScrollHandle,
) -> impl IntoElement + 'a {
    let password = &settings.password_generator;
    let passphrase = &settings.passphrase_generator;
    let pw_bits = password_entropy(password);
    let pp_bits = passphrase_entropy(passphrase);
    let (password_label, passphrase_label) = generator_length_labels(
        password.length,
        passphrase.words,
        pw_bits,
        pp_bits,
        &passphrase.separator,
    );
    // The body scrolls through its own `ScrollHandle`, but F1 must not: a hint
    // hidden at the bottom of the scroll is useless precisely when focus has
    // been lost. Keep the body in its own tracked scroll container and draw the
    // key guidance in a fixed footer.
    div()
        .flex()
        .flex_col()
        .flex_1()
        .min_h_0()
        .child(
            div()
                .id("generator-panel-scroll")
                .flex()
                .flex_col()
                .gap_2()
                .p_4()
                .flex_1()
                .min_h_0()
                .overflow_y_scroll()
                .track_scroll(scroll_handle)
                .child(
                    div()
                        .text_lg()
                        .font_weight(FontWeight::BOLD)
                        .child("パスワード生成"),
                )
                .child(setting_row("1  小文字 a-z", password.lowercase))
                .child(setting_row("2  大文字 A-Z", password.uppercase))
                .child(setting_row("3  数字 0-9", password.digits))
                .child(setting_row("4  記号 !@#$%^&*", password.symbols))
                .child(setting_row("5  曖昧文字を除外", password.avoid_ambiguous))
                .child(
                    div()
                        .text_sm()
                        .text_color(rgb(0xa6adc8))
                        .child(password_label),
                )
                .child(result_row(
                    "p  生成",
                    state.last_password.as_ref().map(|value| value.as_str()),
                ))
                .child(
                    div()
                        .mt_4()
                        .text_lg()
                        .font_weight(FontWeight::BOLD)
                        .child("パスフレーズ生成"),
                )
                .child(setting_row("6  先頭を大文字に", passphrase.capitalize))
                .child(setting_row("7  数字を追加", passphrase.include_number))
                .child(
                    div()
                        .text_sm()
                        .text_color(rgb(0xa6adc8))
                        .child(passphrase_label),
                )
                .child(result_row(
                    "h  生成",
                    state.last_passphrase.as_ref().map(|value| value.as_str()),
                ))
                .child(
                    div()
                        .text_sm()
                        .text_color(if dirty { rgb(0xf9e2af) } else { rgb(0xa6adc8) })
                        .child(format!(
                            "{} {}",
                            unsaved_marker(dirty),
                            if dirty {
                                "生成設定は未保存です（w: 保存 / d: 破棄）"
                            } else {
                                "未保存の設定変更はありません"
                            }
                        )),
                ),
        )
        .child(
            div()
                .px_4()
                .py_2()
                .text_xs()
                .text_color(rgb(0xa6adc8))
                .child(panel_key_hint_footer(&generator_panel_key_hint(
                    settings.clipboard_restore_seconds,
                ))),
        )
}

pub(super) fn field_row<'a>(
    label: &'a str,
    value: &'a str,
    editing: bool,
) -> impl IntoElement + 'a {
    div()
        .flex()
        .gap_3()
        .text_sm()
        .child(
            div()
                .w(px(170.0))
                .text_color(if editing {
                    rgb(0x89b4fa)
                } else {
                    rgb(0xa6adc8)
                })
                .child(label.to_string()),
        )
        .child(
            div()
                .flex_1()
                .font_weight(if editing {
                    FontWeight::BOLD
                } else {
                    FontWeight::NORMAL
                })
                .text_color(if editing {
                    rgb(0xf9e2af)
                } else {
                    rgb(0xcdd6f4)
                })
                .child(format!("{value}{}", if editing { " _" } else { "" })),
        )
}

pub(super) fn settings_panel<'a>(
    settings: &'a Settings,
    editing: Option<SettingsField>,
    dirty: bool,
    scroll_handle: &'a ScrollHandle,
    warning: Option<&str>,
) -> impl IntoElement + 'a {
    let server_url = settings.server_url.as_str();
    let email = settings.email.as_str();
    let path = Settings::default_path()
        .map(|path| path.display().to_string())
        .unwrap_or_else(|| "(設定ディレクトリを特定できません)".to_string());
    // As in the generator panel, F1 must not be hidden at the bottom of the
    // scrollable body. The settings rows scroll through their own
    // `ScrollHandle`; the key guidance is a fixed footer so the recovery key is
    // always on screen.
    div()
        .flex()
        .flex_col()
        .flex_1()
        .min_h_0()
        .child(
            div()
                .id("settings-panel-scroll")
                .flex()
                .flex_col()
                .gap_2()
                .p_4()
                .flex_1()
                .min_h_0()
                .overflow_y_scroll()
                .track_scroll(scroll_handle)
                .child(div().text_lg().font_weight(FontWeight::BOLD).child("設定"))
                .child(
                    div()
                        .text_sm()
                        .text_color(if dirty { rgb(0xf9e2af) } else { rgb(0xa6adc8) })
                        .child(format!(
                            "{} {}",
                            unsaved_marker(dirty),
                            if dirty {
                                "未保存の変更があります（w: 保存 / d: 破棄）"
                            } else {
                                "未保存の変更はありません"
                            }
                        )),
                )
                .child(
                    div()
                        .text_sm()
                        .text_color(rgb(0xf9e2af))
                        .child(crate::ui::logic::settings_warning_label(warning)),
                )
                .child(field_row(
                    "1  サーバー URL",
                    server_url,
                    editing == Some(SettingsField::ServerUrl),
                ))
                .child(field_row(
                    "2  メール",
                    email,
                    editing == Some(SettingsField::Email),
                ))
                .child(div().text_sm().text_color(rgb(0xa6adc8)).child(
                    settings_generator_summary_line(
                        settings.password_generator.length,
                        settings.passphrase_generator.words,
                        editing.is_some(),
                    ),
                ))
                .child(div().text_sm().text_color(rgb(0xa6adc8)).child(format!(
                    "監査閾値: 弱パスワード < {} bit / 更新が古い: {} 日以上",
                    settings.thresholds.weak_bits, settings.thresholds.stale_days
                )))
                .child(div().text_sm().text_color(rgb(0xa6adc8)).child(
                    settings_timeout_summary_line(
                        settings.idle_lock_seconds,
                        settings.login_timeout_seconds,
                        settings.clipboard_restore_seconds,
                    ),
                ))
                .child(
                    div()
                        .text_xs()
                        .text_color(rgb(0xa6adc8))
                        .child(format!("保存先: {path}")),
                ),
        )
        .child(
            div()
                .px_4()
                .py_2()
                .text_xs()
                .text_color(rgb(0xa6adc8))
                // The editing state and arrow-key ownership are announced
                // once by the status bar (`text_edit_start_status`). The
                // helper appends only the scroll note to the settings-specific
                // hint, so no second "入力中:" line is drawn here.
                .child(panel_key_hint_footer(&settings_panel_key_hint(
                    editing.is_some(),
                ))),
        )
}

/// Label shown on a header tab, with a non-colour marker when it is active.
///
/// Colour alone cannot convey the active tab. A leading triangle (together
/// with the bold weight applied in `panel_button`) keeps the state readable
/// without relying on colour perception.
pub(super) fn panel_button_label(label: &str, active: bool) -> String {
    if active {
        format!("▶ {label}")
    } else {
        label.to_string()
    }
}

pub(super) fn panel_button<V: 'static>(
    label: &str,
    panel: Panel,
    current: Panel,
    on_select: impl Fn(&mut V, &mut Context<V>) + 'static,
    cx: &mut Context<V>,
) -> AnyElement {
    let active = panel == current;
    let select = std::rc::Rc::new(on_select);
    // Derive the identity from the original label so switching tabs does not
    // recreate the element: only the drawn text gets the active marker.
    let id = SharedString::from(format!("panel-button-{label}"));
    div()
        .id(id)
        .px_2()
        .py_1()
        .rounded_md()
        .bg(if active { rgb(0x45475a) } else { rgb(0x313244) })
        .text_color(if active { rgb(0xcdd6f4) } else { rgb(0xa6adc8) })
        .font_weight(if active {
            FontWeight::BOLD
        } else {
            FontWeight::NORMAL
        })
        .text_xs()
        .on_click(cx.listener(move |this, _event, _window, cx| {
            select(this, cx);
        }))
        .child(panel_button_label(label, active))
        .into_any_element()
}

/// Text drawn in the value column of [`auth_row`].
///
/// The trailing `_` is the non-colour marker that a field is being edited. It
/// must survive an empty value too: otherwise focusing an unset credential
/// gives no visual feedback that the field is editable.
fn auth_row_shown_text(value: &str, editing: bool, secret: bool) -> String {
    if is_visually_empty(value) {
        format!("(未入力){}", if editing { " _" } else { "" })
    } else if secret {
        // Never render secret values in plain text, not even while editing.
        // Count only rendering characters so a zero-width `Cf`, a control
        // character or a bare combining mark neither adds a phantom dot nor
        // makes a value that looks empty show a mask. Shares the rule with the
        // placeholder above and the rest of the UI.
        let masked = "•".repeat(visible_char_count(value));
        format!("{masked}{}", if editing { " _" } else { "" })
    } else {
        format!("{value}{}", if editing { " _" } else { "" })
    }
}

pub(super) fn auth_row<'a>(
    label: &'a str,
    value: &'a str,
    editing: bool,
    secret: bool,
) -> impl IntoElement + 'a {
    let shown = auth_row_shown_text(value, editing, secret);
    div()
        .flex()
        .gap_3()
        .text_sm()
        .child(
            div()
                .w(px(150.0))
                .text_color(if editing {
                    rgb(0x89b4fa)
                } else {
                    rgb(0xa6adc8)
                })
                .child(label.to_string()),
        )
        .child(
            div()
                .flex_1()
                .text_color(if editing {
                    rgb(0xf9e2af)
                } else {
                    rgb(0xcdd6f4)
                })
                .child(shown),
        )
}

#[cfg(test)]
#[path = "panels_tests.rs"]
mod tests;
