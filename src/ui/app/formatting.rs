//! Status message and item detail formatting helpers for [`super::BitwardenApp`].

use crate::model::{Filter, SortKey};
use crate::ui::logic::FOCUS_RECOVERY_HINT;
use crate::ui::text::{
    credential_is_blank, idle_lock_minutes_text, is_visually_empty, status_with_unsaved,
    visible_char_count,
};

use super::audit_scroll::{audit_refresh_status, clamp_audit_row};

/// Placeholder drawn for a vault item whose name has no visible content.
pub(in crate::ui) const ITEM_NAME_PLACEHOLDER: &str = "(名称未設定)";

/// Display name shared by the vault list row and the detail row.
///
/// `ui::render` used to draw the raw `item.name` in the list column, while
/// `selected_detail` interpolated it between two `" | "` separators. An empty,
/// invisible-only (`Cf`) or mark-only (`Mn`/`Mc`/`Me`) name therefore left a
/// blank column in the list and a double separator in the detail line. Both
/// call sites now use this helper, so the same placeholder appears and the
/// separator count stays stable. Kept pure so the contract can be tested
/// without a GPUI window.
pub(in crate::ui) fn item_name_text(name: &str) -> &str {
    if is_visually_empty(name) {
        ITEM_NAME_PLACEHOLDER
    } else {
        name
    }
}

/// Join the vault detail fields with `" | "`, skipping empty ones.
///
/// A plain `format!("{base} | {a} | {b}")` leaves a double separator (`" |  | "`)
/// when a middle field is empty and a dangling one (`" | "`) when the last one
/// is. Filtering fields with no visible content before joining keeps the
/// detail row readable. `base` is always kept so the row never disappears.
pub(super) fn join_detail_fields(base: &str, fields: &[String]) -> String {
    let mut parts = Vec::with_capacity(fields.len() + 1);
    parts.push(base.to_string());
    parts.extend(
        fields
            .iter()
            .filter(|field| !is_visually_empty(field))
            .cloned(),
    );
    parts.join(" | ")
}

/// Base text of the status shown when the audit panel is requested before a
/// report exists.
///
/// The mouse audit tab (`ui::render::audit_unavailable_status`) and the
/// keyboard `g` path (`ui::input::audit_unavailable_status`) used to carry this
/// literal twice. Keeping the wording here gives both entry points one source
/// of truth; their local helpers still compose the unsaved marker.
pub(in crate::ui) const AUDIT_UNAVAILABLE_MESSAGE: &str =
    "監査レポートがありません（ログイン後に生成されます）";

/// Status shown after successfully following an audit finding.
///
/// `name` is the finding's display name from the current report (the same text
/// the keyboard path shows), never the internal item id. Routing every branch
/// through `status_with_unsaved` keeps the persistent "unsaved settings"
/// warning visible when the user leaves the audit panel. The pure form lets the
/// contract be tested without a GPUI window (this crate does not enable gpui's
/// `test-support` feature). A *failed* follow uses
/// [`audit_focus_missing_status`] instead, which names the internal id.
pub(in crate::ui) fn audit_focus_status(name: &str, found: bool, dirty: bool) -> String {
    let base = if found {
        format!("監査の指摘項目を選択しました: {name}")
    } else {
        "指摘項目が一覧に見つかりません".to_string()
    };
    status_with_unsaved(&base, dirty)
}

/// Status shown when a followed audit finding is absent from the vault list.
///
/// The generic missing branch of [`audit_focus_status`] leaves the user unable
/// to tell *which* finding failed. This variant carries the internal item id
/// so the failed row is identifiable. The id goes through [`item_name_text`]:
/// an id made only of invisible `Cf` characters must not leave a blank after
/// the label. Composed through [`crate::ui::text::status_with_unsaved`] so the unsaved-settings
/// warning survives leaving the audit panel. Pure so the contract can be
/// tested without a GPUI window.
pub(in crate::ui) fn audit_focus_missing_status(id: &str, dirty: bool) -> String {
    status_with_unsaved(
        &format!(
            "指摘項目が一覧に見つかりません（項目 ID: {}）",
            item_name_text(id)
        ),
        dirty,
    )
}

/// Status when `Enter` is pressed in the audit panel with no row highlighted.
///
/// This early-return branch bypasses `audit_focus_status`, so it must compose
/// through `status_with_unsaved` itself; otherwise the persistent unsaved
/// warning disappears the moment the user tries to follow a finding.
pub(in crate::ui) fn audit_no_selection_status(dirty: bool) -> String {
    status_with_unsaved(
        "監査行が選択されていません（↑↓で行を選択してください）",
        dirty,
    )
}

/// Status when `Enter` in the audit panel cannot resolve a finding.
///
/// [`audit_no_selection_status`] tells the user to press ↑↓, which is
/// impossible when the report has no findings at all. That case shares the
/// count-aware "監査する問題がありません" wording from [`audit_refresh_status`]
/// with the search-exit path. A non-empty report without a valid highlight,
/// and a missing report, keep the original guidance. Kept pure so the contract
/// can be tested without a GPUI window (this crate does not enable gpui's
/// `test-support` feature).
pub(in crate::ui) fn audit_focus_no_selection_status(
    report: Option<&crate::health::Report>,
    dirty: bool,
) -> String {
    if report.is_some_and(|report| report.items.is_empty()) {
        audit_refresh_status(None, 0, None, dirty)
    } else {
        audit_no_selection_status(dirty)
    }
}

/// Status shown when a search is finished onto the audit panel.
///
/// Finishing a search does **not** clear [`BitwardenApp::audit_row_selection`]:
/// the user may already have highlighted a finding before starting the search.
/// Reporting "no row selected" unconditionally therefore contradicted the
/// highlight still drawn on screen. A highlighted row is described with the
/// same wording as the keyboard move and refresh paths (and its name is always
/// re-read from the current report). An *empty* report has no row at all, so it
/// goes through [`audit_focus_no_selection_status`] and uses the count-aware
/// "監査する問題がありません" wording instead of asking the user to select a
/// non-existent row with ↑↓. The remaining no-selection cases (a non-empty
/// report with no highlight, or no report at all) keep
/// [`audit_no_selection_status`] through that same helper. Kept pure so the
/// contract can be tested without a GPUI window (this crate does not enable
/// gpui's `test-support` feature).
pub(in crate::ui) fn audit_search_exit_status(
    report: Option<&crate::health::Report>,
    selection: Option<usize>,
    dirty: bool,
) -> String {
    let len = report.map_or(0, |report| report.items.len());
    match clamp_audit_row(selection, len) {
        Some(index) => {
            let name = report
                .and_then(|report| report.items.get(index))
                .map(|item| item_name_text(&item.name).to_string());
            audit_refresh_status(Some(index), len, name.as_deref(), dirty)
        }
        None => audit_focus_no_selection_status(report, dirty),
    }
}

/// Detail-line text for a login's TOTP field, keeping the failure reason.
///
/// `TotpState::display` collapses every sampling failure into the same
/// `コード生成失敗`, so an undecryptable field (the ciphertext could not be
/// opened) would look identical to a malformed secret. `totp_state.rs` is
/// outside this task's write scope, so the marker check lives here and the
/// cached generation reason covers the remaining failure. `generated` is
/// returned untouched when a code was produced.
pub(in crate::ui) fn totp_detail_text(
    secret: &str,
    generated: String,
    error: Option<String>,
) -> String {
    if crate::vault_sync::is_undecryptable_totp(secret) {
        "復号不可（TOTP フィールドを復号できませんでした）".to_string()
    } else if let Some(reason) = error {
        format!("コード生成失敗（不正な TOTP secret: {reason}）")
    } else {
        generated
    }
}

/// Password cell of a login detail row.
///
/// The copy path (`ui::logic::select_copy_value`) refuses a password with no
/// visible content, but the detail row used to count every `char` and render
/// e.g. "3文字" for a whitespace/Unicode `Cf`-only value. Both now go through
/// [`crate::ui::text::credential_is_blank`], so an absent password reads "なし"
/// on both sides. The narrow credential rule (whitespace / `Cc` / `Cf` only)
/// matches `crate::auth::credential_is_blank`: a mark-only password is present
/// (never "なし"), not shown as absent the way a mark-only *name* is by the
/// stricter [`is_visually_empty`] placeholder rule. For a present password the
/// count uses [`crate::ui::text::visible_char_count`], so invisible characters
/// *between* visible ones do not inflate the label either; bare marks have no
/// glyph of their own and contribute zero to that count. The undecryptable
/// sentinel keeps its own label and is checked first because it carries visible
/// text. Pure so the wording can be pinned without a GPUI window.
pub(in crate::ui) fn password_detail_label(password: &str) -> String {
    if crate::vault_sync::is_undecryptable_password(password) {
        "復号不可".to_string()
    } else if credential_is_blank(password) {
        "なし".to_string()
    } else {
        format!("{}文字", visible_char_count(password))
    }
}

/// SecureNote cell of a detail row.
///
/// The old label used `text.chars().count()`, so invisible whitespace and
/// Unicode `Cc`/`Cf` characters (zero-width spaces, bidi overrides, controls)
/// inflated the displayed length: `a\u{200b}b` read "3文字". Reuse
/// [`crate::ui::text::visible_char_count`], the same rule as the password cell, so both counts
/// agree. Kept pure so the wording can be pinned without a GPUI window.
pub(in crate::ui) fn secure_note_detail_label(text: &str) -> String {
    format!("メモ: {}文字", visible_char_count(text))
}

/// TOTP cell of a login detail row.
///
/// A blank or invisible-only (`Cf`) secret is *absent*, not malformed: sending
/// it to code generation would show `コード生成失敗` instead of the "なし"
/// placeholder. The check uses [`crate::ui::text::credential_is_blank`], the
/// same narrow rule as `crate::auth::credential_is_blank`, so a mark-only field
/// is a generation target instead of being shown as "なし" the way a mark-only
/// item name is by [`is_visually_empty`]. `generate` stays lazy so generation
/// is skipped for absent secrets and the branch can be tested without a
/// GPUI-backed `TotpState`.
///
/// `generate` returns both the display code and the cached failure reason,
/// read *after* the re-sample. Reading the reason before calling `generate`
/// showed the previous selection's reason for one frame: `TotpState::display`
/// replaces the cached tick inside the closure, so a pre-read `error_message`
/// was always one sample behind the code on screen.
pub(in crate::ui) fn totp_code_text(
    secret: &str,
    generate: impl FnOnce(&str) -> (String, Option<String>),
) -> String {
    if credential_is_blank(secret) {
        "なし".to_string()
    } else {
        let (generated, error) = generate(secret);
        totp_detail_text(secret, generated, error)
    }
}

/// Status when the selected TOTP value is visually absent on the copy path.
///
/// The detail row already renders a blank or Unicode `Cf`-only secret as
/// "なし" through [`totp_code_text`]. Feeding that same value to code
/// generation reports a parse failure instead, so copying must short-circuit
/// on the same [`crate::ui::text::credential_is_blank`] rule (whitespace / `Cc`
/// / `Cf` only, matching `crate::auth::credential_is_blank`); a mark-only
/// secret is not absent and reaches generation. Composing here also keeps the
/// persistent unsaved marker on the resulting status.
pub(in crate::ui) fn totp_copy_absent_status(dirty: bool) -> String {
    status_with_unsaved(
        "コピーできる TOTP がありません（一覧では「なし」と表示されます）",
        dirty,
    )
}

/// Status when the selected TOTP field carries the undecryptable sentinel.
///
/// The sentinel marks ciphertext that could not be opened, not a malformed
/// secret. Sending it to generation reports `不正な TOTP secret`, so the copy
/// path keeps the same "復号不可" wording as [`totp_detail_text`] along with
/// the persistent unsaved marker.
pub(in crate::ui) fn totp_copy_undecryptable_status(dirty: bool) -> String {
    status_with_unsaved(
        "TOTP をコピーできません（復号不可: TOTP フィールドを復号できませんでした）",
        dirty,
    )
}

/// Copy-side counterpart of [`totp_code_text`]'s absent/undecryptable checks.
///
/// `Some` is the status to show when the secret has no visible content or is
/// the undecryptable sentinel; `None` means it is a real generation target.
/// The sentinel check comes first: it contains visible text, so the visual
/// emptiness rule alone would let it reach generation and be reported as an
/// invalid secret. Pure so the copy rule can be tested without a GPUI-backed
/// `TotpState`.
pub(in crate::ui) fn totp_copy_absent_status_for(secret: &str, dirty: bool) -> Option<String> {
    if crate::vault_sync::is_undecryptable_totp(secret) {
        Some(totp_copy_undecryptable_status(dirty))
    } else if credential_is_blank(secret) {
        Some(totp_copy_absent_status(dirty))
    } else {
        None
    }
}

/// URI cell of a login detail row.
///
/// `mask_uri` reports `(不正な URI)` when its input cannot be parsed, which is
/// also what an empty string produces. An absent URI is not an invalid one, so
/// blank and invisible-only entries are skipped: the first entry with visible
/// content is shown even when earlier entries are empty. Only when every entry
/// is absent does this keep the "なし" placeholder. Pure, so the selection rule
/// can be tested without a GPUI window.
pub(in crate::ui) fn login_uri_text(uris: &[crate::model::LoginUri]) -> String {
    let Some(uri) = uris.iter().find(|uri| !is_visually_empty(&uri.uri)) else {
        return "なし".to_string();
    };
    crate::model::mask_uri(&uri.uri)
}

/// Key guidance shared by every transition into the locked screen.
///
/// `lock()` and the idle ticker both leave the user on the same lock screen,
/// so both statuses must advertise the same recovery keys. Building the tail
/// in one place prevents the ticker from dropping `m: モック` when it replaces
/// the manual lock's status.
pub(super) fn lock_guidance() -> String {
    format!("（Enter: ログイン / m: モック / {FOCUS_RECOVERY_HINT}）")
}

/// Status the ticker leaves on screen after an idle auto-lock.
///
/// `lock()` composes its own status (including the unsaved-settings warning),
/// but the ticker then replaces it to explain *why* the vault locked. Without
/// re-applying the marker here an idle lock silently drops that warning; the
/// same applies to the lock screen's key guidance. The timeout is shown in
/// minutes, like the settings panel (see [`crate::ui::text::idle_lock_minutes_text`]).
pub(in crate::ui) fn auto_lock_status(idle_lock_seconds: u64, dirty: bool) -> String {
    let timeout = idle_lock_minutes_text(idle_lock_seconds);
    // Keep both pieces of information: the persistent unsaved marker *and*
    // the concrete recovery guidance that `lock()` showed before the ticker
    // replaced its status. Without the guidance the user only sees a marker
    // and has no way to learn that a re-login is required to save, or that a
    // demo vault can be reopened with `m`.
    let unsaved_guidance = if dirty {
        "（未保存の設定変更があります / 再ログイン後に保存してください）"
    } else {
        ""
    };
    status_with_unsaved(
        &format!(
            "無操作のため自動ロックしました（{timeout}）{unsaved_guidance}{}",
            lock_guidance()
        ),
        dirty,
    )
}

/// Status after toggling a favorite, keeping the unsaved marker visible.
///
/// Both branches of `toggle_favorite` (success and no selection) compose
/// their status through `status_with_unsaved`. `selection_valid` is the result
/// of `VaultViewState::revalidate_selection`: under the Favorites filter an
/// unfavorite drops the selected row from the view, so a bare
/// "お気に入りを解除にしました" left the disappearance unexplained. When the
/// selection was dropped, the status now says so. The pure form lets both
/// contracts be tested without a GPUI window.
pub(in crate::ui) fn favorite_toggle_status(
    favorite: bool,
    selection_valid: bool,
    dirty: bool,
) -> String {
    let base = if favorite {
        "お気に入りを設定にしました".to_string()
    } else {
        "お気に入りを解除にしました".to_string()
    };
    let base = if selection_valid {
        base
    } else {
        format!("{base}（お気に入り一覧から外れたため選択を解除しました）")
    };
    status_with_unsaved(&base, dirty)
}

/// Status after cycling the sidebar filter, keeping the unsaved marker.
///
/// `CycleFilter` used to leave the previous status on screen. Building the
/// text from the filter that is now active (and its folder names) makes the
/// change observable and keeps the contract testable without a GPUI window.
pub(in crate::ui) fn filter_cycle_status(
    filter: &Filter,
    folders: &[crate::model::Folder],
    dirty: bool,
) -> String {
    status_with_unsaved(
        &format!("フィルターを切り替えました: {}", filter.label(folders)),
        dirty,
    )
}

/// Status after cycling the sort key, keeping the unsaved marker.
pub(in crate::ui) fn sort_cycle_status(sort: SortKey, dirty: bool) -> String {
    status_with_unsaved(&format!("並び順を切り替えました: {}", sort.label()), dirty)
}

/// Warning shown when Esc is pressed while settings are still unsaved.
pub(in crate::ui) fn unsaved_quit_warning_status() -> &'static str {
    "警告: 未保存の設定変更があります（設定/生成パネルに戻り w: 保存 / d: 破棄）"
}

/// Pure gate for the Esc warning: `Some` keeps the user in the app, `None`
/// allows the existing Quit action to run.
pub(in crate::ui) fn quit_gate_warning(dirty: bool) -> Option<&'static str> {
    dirty.then_some(unsaved_quit_warning_status())
}
