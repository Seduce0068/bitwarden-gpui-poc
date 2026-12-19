//! Pure UI predicates that can be tested without a GPUI window.
//!
//! Display-text helpers used by these predicates live in the GPUI-free leaf
//! module [`crate::ui::text`], so this module never reaches into `ui::app`.

use crate::health::{audit, Report, Thresholds};
use crate::model::Vault;
use crate::ui::state::Panel;

/// Whether any credential field is non-empty (test helper only).
///
/// `Enter` always attempts a real login and the demo vault requires the
/// explicit `m` key, so this predicate is not a login gate; it only describes
/// the state of the credential fields in tests.
#[cfg(test)]
pub(super) fn has_credentials(client_id: &str, client_secret: &str, master_password: &str) -> bool {
    !client_id.is_empty() || !client_secret.is_empty() || !master_password.is_empty()
}

/// Whether `selected_id` still names an item in the current view.
///
/// `None` means "there is nothing to validate" and is left untouched. The
/// actions that *require* a selection use [`required_item_index`] instead;
/// they never fall back to the first visible row.
pub(super) fn selection_in_view<'a>(
    selected_id: Option<&str>,
    ids: impl IntoIterator<Item = &'a str>,
) -> bool {
    match selected_id {
        None => true,
        Some(id) => ids.into_iter().any(|candidate| candidate == id),
    }
}

/// Index of the explicitly selected item, or `None` when nothing is selected.
///
/// Actions that act on "the current item" must go through this predicate so a
/// stale or absent selection can never silently target `visible[0]`.
pub(super) fn required_item_index(
    selected_id: Option<&str>,
    visible: &[&crate::model::VaultItem],
) -> Option<usize> {
    let id = selected_id?;
    visible.iter().position(|item| item.id == id)
}

/// Status shown when an action needs a selection but none is active.
pub(super) fn no_selection_status() -> &'static str {
    "項目を選択してください"
}

/// Status when a confirmed search matched no item at all.
pub(super) const NO_SEARCH_RESULTS_STATUS: &str = "検索結果が0件です（一致する項目がありません）";

/// Status for a "nothing selected" state that knows the visible item count.
///
/// [`no_selection_status`] asks the user to choose a row. After confirming a
/// search with zero matches there is no row to choose, so callers pass the
/// result count here and get a dedicated message instead. The generic helper
/// is kept unchanged for the callers that have no count to report.
pub(super) fn no_selection_status_for_count(count: usize) -> String {
    if count == 0 {
        NO_SEARCH_RESULTS_STATUS.to_string()
    } else {
        no_selection_status().to_string()
    }
}

/// Run the vault health audit with an explicit clock value.
///
/// Keeping the clock as a parameter makes the audit reproducible in tests.
pub(super) fn compute_audit(vault: &Vault, thresholds: Thresholds, now: i64) -> Report {
    audit(vault, thresholds, now)
}

/// Resolve a requested panel to one that can actually be rendered.
///
/// The audit panel needs a generated report; falling back to the vault list
/// here keeps `KeyContext.panel` in sync with what is drawn.
pub(super) fn effective_panel(requested: Panel, has_audit_report: bool) -> Panel {
    if requested == Panel::Audit && !has_audit_report {
        Panel::Vault
    } else {
        requested
    }
}

/// Reduce a card number to its last four ASCII digits for display.
///
/// As in the search haystack of [`crate::model::Vault::view`], every non-digit
/// grouping character is ignored, so a number without spaces is masked just as
/// strictly as one that uses them. At most the last four digits are shown;
/// shorter numbers are shown as-is and a number with no digits at all is
/// reported explicitly instead of rendering an empty "末尾:" label.
pub(super) fn card_last_four(number: &str) -> String {
    let mut tail = [0u8; 4];
    let mut count = 0usize;
    for byte in number.bytes().rev().filter(u8::is_ascii_digit).take(4) {
        tail[count] = byte;
        count += 1;
    }
    if count == 0 {
        return "なし".to_string();
    }
    tail[..count].reverse();
    String::from_utf8(tail[..count].to_vec()).unwrap_or_else(|_| "なし".to_string())
}

/// Value to copy from a login item, or `None` when nothing may be copied.
///
/// Values with no visible content and the undecryptable marker are refused so
/// no placeholder or blank string is written into the user's clipboard. The
/// rule is chosen per field, matching the corresponding display cell:
///
/// * a password is a credential, so [`crate::ui::text::credential_is_blank`]
///   (whitespace / `Cc` / `Cf` only, like `crate::auth::credential_is_blank`)
///   decides. A mark-only password is present on the auth side, in the detail
///   row and on the copy path alike.
/// * a username is an identifier, so the stricter
///   [`crate::ui::text::is_visually_empty`] decides, matching the "なし"
///   placeholder drawn in the list row for a mark-only username.
pub(super) fn select_copy_value(data: &crate::model::ItemData, password: bool) -> Option<String> {
    match data {
        crate::model::ItemData::Login {
            username,
            password: secret,
            ..
        } => {
            let raw = if password {
                secret.as_str()
            } else {
                username.as_str()
            };
            let blank = if password {
                crate::ui::text::credential_is_blank(raw)
            } else {
                crate::ui::text::is_visually_empty(raw)
            };
            if blank || (password && crate::vault_sync::is_undecryptable_password(raw)) {
                None
            } else {
                Some(raw.to_string())
            }
        }
        _ => None,
    }
}

/// Status text when no generated value exists yet (never a decryption issue).
pub(super) fn no_generated_status(kind: &str) -> String {
    format!("生成済み{kind}がありません（生成パネルで生成してください）")
}

/// Status text when the selected item has no copyable value for `field`.
pub(super) fn no_field_status(field: &str) -> String {
    format!("コピーできる {field} がありません（復号できない場合も同様です）")
}

/// Status when a pending clipboard restore could not be confirmed.
///
/// The write API returns no result, so the caller verifies it by reading the
/// clipboard back. A mismatch must be visible instead of claiming success.
pub(super) fn clipboard_restore_failure_status() -> &'static str {
    "クリップボードの復元を確認できませんでした（コピーした内容を手動で消去してください）"
}

/// Label appended to settings panels while in-memory changes are not saved.
pub(super) fn unsaved_marker(dirty: bool) -> &'static str {
    if dirty {
        "[未保存]"
    } else {
        ""
    }
}

/// Define the shared inline-hint wording and every hint that embeds it.
///
/// Both literals are written exactly once here and substituted into each
/// `concat!` expansion. `concat!` receives literal tokens (not `const` names,
/// which it rejects), so the generated hints keep their original
/// `&'static str` signature: no `format!`, no allocation on the lock/settings
/// render path, and no chance of the four F1 copies or the twice-repeated
/// settings warning drifting apart.
macro_rules! define_inline_hints {
    ($focus:literal, $no_save:literal) => {
        /// Guidance for the dedicated focus-recovery key.
        ///
        /// `F1` is watched by the global keystroke observer installed in `app.rs`.
        /// Listing it in the UI hints makes the way back from a lost focus discoverable
        /// instead of leaving it documented only in the source.
        pub(super) const FOCUS_RECOVERY_HINT: &str = $focus;

        /// Warning carried by the settings editing hint: typed characters do
        /// not change a stored setting until `w` confirms the save.
        ///
        /// The editing hint needs it twice (on the key list and again after
        /// `Enter`), so naming it prevents the two copies from diverging.
        #[cfg(test)]
        pub(super) const EDITING_NO_SAVE_HINT: &str = $no_save;

        /// Hint for the lock screen. While a field is active `1`-`5` insert text and
        /// `Enter` only confirms that field; it never starts authentication.
        ///
        /// The status bar already announces the editing state through
        /// `ui::input::text_edit_start_status`, whose text begins with the shared
        /// "入力中:" prefix from `TEXT_EDIT_ARROW_KEYS_HINT`. This inline hint
        /// deliberately starts with the field-specific keys instead, mirroring
        /// `settings_hint`, so the prefix is drawn only once on the lock screen.
        pub(super) fn auth_hint(editing: bool) -> &'static str {
            if editing {
                concat!(
                    "1-5 も文字として入力 / Backspace: 削除 / Enter: 確定のみ（認証はしません） / Esc: 取り消し / ",
                    $focus
                )
            } else {
                // After Enter/Escape confirms a field this text replaces the "入力中:"
                // status, so it must keep advertising the lock-screen shortcuts that
                // are otherwise only shown by the initial lock status.
                concat!(
                    "1-5: 欄を選択 / Enter: 検証して開く / m: デモボルト / r: ログイン失敗時の再試行 / Esc: 終了 / ",
                    $focus
                )
            }
        }

        /// Hint for the settings panel, switched while a field is being edited.
        ///
        /// The status bar already announces the editing state through
        /// `ui::input::text_edit_start_status` (which starts with the shared
        /// "入力中:" prefix from `TEXT_EDIT_ARROW_KEYS_HINT`), and the panel no
        /// longer draws that shared constant itself. Mirroring the status bar's F1
        /// de-duplication policy, the inline hint drops the prefix too so the two
        /// lines do not both open with "入力中:" while a field is active.
        pub(super) fn settings_hint(editing: bool) -> &'static str {
            if editing {
                concat!(
                    "w/c/l/d も文字として入力（",
                    $no_save,
                    "） / Backspace: 削除 / Enter: 確定（",
                    $no_save,
                    "） / Esc: 取り消し / ",
                    $focus
                )
            } else {
                concat!(
                    "1,2: 編集 / +/-: 閾値 / i/u: 自動ロック / 3,4: ログインタイムアウト / 5,6: 復元 / w: 保存 / d: 破棄 / c: 戻る / l: ロック / Esc: 終了 / ",
                    $focus
                )
            }
        }
    };
}

define_inline_hints!("F1: フォーカス復帰", "保存はしません");

/// Convert a day count since 1970-01-01 to a proleptic-Gregorian calendar date.
///
/// This is the inverse of the standard `days_from_civil` calculation (Howard
/// Hinnant's public-domain algorithm). It is integer-only, so it needs no date
/// crate, no system clock and no `unsafe`, and is fully deterministic in tests.
fn civil_from_days(days_since_epoch: i64) -> (i64, u32, u32) {
    let z = days_since_epoch + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64; // [0, 146_096]
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365; // [0, 399]
    let mut year = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let day = (doy - (153 * mp + 2) / 5 + 1) as u32; // [1, 31]
    let month = (if mp < 10 { mp + 3 } else { mp - 9 }) as u32; // [1, 12]
    if month <= 2 {
        year += 1;
    }
    (year, month, day)
}

/// Format a revision timestamp as a wall-clock date-time with an explicit
/// UTC offset.
///
/// `UNKNOWN_REVISION` (0) means "never recorded" and is rendered as `不明`
/// instead of the misleading 1970-01-01. `offset_secs` shifts the instant into
/// the caller's local zone; pass 0 for UTC. The zone is always named in the
/// output so a UTC-rendered value can never be mistaken for local time.
///
/// `std` has no local-timezone API and adding a date crate would require a
/// `Cargo.toml` change outside this task's scope, so the production caller uses
/// the UTC form via [`REVISION_DATE_UTC_OFFSET_SECS`]. The offset parameter
/// keeps the conversion pure and testable, and is the extension point for a
/// future caller that has a real local offset to supply.
pub(super) fn format_revision_date_at(revision: i64, offset_secs: i64) -> String {
    if revision == crate::model::UNKNOWN_REVISION {
        return "不明".to_string();
    }
    let local = revision.saturating_add(offset_secs);
    let days = local.div_euclid(86_400);
    let seconds_in_day = local.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    let hour = seconds_in_day / 3600;
    let minute = (seconds_in_day % 3600) / 60;
    let second = seconds_in_day % 60;
    let zone = if offset_secs == 0 {
        "UTC".to_string()
    } else {
        let sign = if offset_secs > 0 { '+' } else { '-' };
        let magnitude = offset_secs.unsigned_abs();
        format!(
            "UTC{sign}{:02}:{:02}",
            magnitude / 3600,
            (magnitude % 3600) / 60
        )
    };
    format!("{year:04}-{month:02}-{day:02} {hour:02}:{minute:02}:{second:02} {zone}")
}

/// Explicit zero offset used by the detail-line revision formatter.
///
/// The detail line renders every revision in UTC because `std` offers no
/// local-timezone offset and adding a date/time crate would need a `Cargo.toml`
/// change outside this module's scope. Naming the offset makes that deliberate
/// choice greppable instead of hiding a bare `0` at the call, and
/// [`format_revision_date_at`] still prints the `UTC` zone so the value can
/// never be mistaken for local time.
pub(super) const REVISION_DATE_UTC_OFFSET_SECS: i64 = 0;

/// Revision formatter used by the detail line (UTC until a timezone source is
/// wired in; see [`REVISION_DATE_UTC_OFFSET_SECS`]).
///
/// The signature is deliberately kept as `fn(i64) -> String` because the
/// production caller lives in `ui::app`, outside this module's write scope.
/// When a timezone source becomes available, that caller can switch to
/// [`format_revision_date_at`] with a real offset without changing this
/// helper's remaining callers. That is a proposal only: no signature and no
/// out-of-scope caller is changed here, and the existing format tests are kept.
pub(super) fn format_revision_date(revision: i64) -> String {
    format_revision_date_at(revision, REVISION_DATE_UTC_OFFSET_SECS)
}

/// Marker embedded in the post-login status when the vault came from cache.
///
/// One shared constant keeps the transient warning and the persistent header
/// latch from drifting apart.
pub(super) const OFFLINE_CACHE_RESTORE_MARKER: &str = "オフラインキャッシュから復元";

/// Prefix that only the real-login completion status uses.
pub(super) const LOGIN_SUCCESS_STATUS_PREFIX: &str = "ログイン成功: ";

/// Status text after a successful login.
///
/// A vault restored from the encrypted offline cache may be stale (the sync
/// call failed), so the status says so instead of implying fresh data.
pub(super) fn login_success_status(count: usize, from_cache: bool) -> String {
    let base = format!(
        "{}{} 件の項目を読み込みました",
        LOGIN_SUCCESS_STATUS_PREFIX, count
    );
    if from_cache {
        format!(
            "{base}（{}。最新でない可能性があります）",
            OFFLINE_CACHE_RESTORE_MARKER
        )
    } else {
        base
    }
}

/// Latch source for the persistent offline-restore marker.
///
/// `Some(true)` is the cache-restore login status, `Some(false)` a fresh-sync
/// login status, and `None` every other status (a transient action message,
/// the lock screen, ...). `login_flow.rs` is the only place that sees the
/// `AuthenticatedVault::from_cache` flag and is outside this task's write
/// scope, so the app latches the state from this status instead. The unsaved
/// suffix is appended after the login status, so `strip_prefix` still works.
pub(super) fn offline_restore_from_login_status(status: &str) -> Option<bool> {
    let rest = status.strip_prefix(LOGIN_SUCCESS_STATUS_PREFIX)?;
    Some(rest.contains(OFFLINE_CACHE_RESTORE_MARKER))
}

/// Persistent label appended to the vault list header after a cache restore.
///
/// `reason` would carry the failed live sync's cause, but `auth.rs` drops
/// `sync_cause` on a successful cache restore, so callers pass `None` today.
/// Unlike the status bar this label survives later key actions while the
/// unlocked vault is still the restored one.
pub(super) fn offline_restore_header_label(offline: bool, reason: Option<&str>) -> String {
    if !offline {
        return String::new();
    }
    match reason.filter(|reason| !crate::ui::text::is_visually_empty(reason)) {
        Some(reason) => format!(" | [オフライン復元: {reason}]"),
        None => " | [オフライン復元]".to_string(),
    }
}

/// Prefix used when a settings-load warning is re-displayed in the status bar.
pub(super) const SETTINGS_WARNING_STATUS_PREFIX: &str = "設定警告: ";

/// Join settings-load notices into the one persistent warning string.
///
/// Startup and `discard_settings` collect the same two kinds of notice: a
/// `Settings::load_detailed` failure and the `load_advisories` for a future
/// schema marker or unknown keys. Routing both through this pure joiner keeps
/// the wording identical and lets callers *store* the result instead of only
/// writing a transient status. `None` means there is nothing to warn about.
/// Kept pure so the contract can be tested without a GPUI window.
pub(super) fn settings_warning_text(notices: &[String]) -> Option<String> {
    let joined = notices.join(" / ");
    if crate::ui::text::is_visually_empty(&joined) {
        None
    } else {
        Some(joined)
    }
}

/// Persistent label for the settings warning, for a settings-panel row.
///
/// Mirrors [`offline_restore_header_label`]: unlike `status`, this stays on
/// screen after the first key press, so an unreadable config file, a future
/// schema or an unknown key is not silently lost. The drawing call site lives
/// in `render.rs` (outside the current write scope); this is the pure composer
/// it consumes. `None` or an invisible-only notice yields an empty label, so a
/// caller can append it unconditionally without leaving a dangling separator.
pub(super) fn settings_warning_label(notice: Option<&str>) -> String {
    match notice.filter(|text| !crate::ui::text::is_visually_empty(text)) {
        Some(notice) => format!("[設定警告: {notice}]"),
        None => String::new(),
    }
}

/// Status used when the persistent warning is re-displayed on demand.
///
/// The unsaved marker is composed in the same way as every other status, so an
/// in-memory edit is never hidden by a warning re-check.
pub(super) fn settings_warning_status(notice: &str, dirty: bool) -> String {
    crate::ui::text::status_with_unsaved(
        &format!("{SETTINGS_WARNING_STATUS_PREFIX}{notice}"),
        dirty,
    )
}

/// Status text for a clipboard copy.
///
/// Restoration is only promised when the pre-copy contents were readable:
/// `ClipboardState` skips creating a pending restore for `None`, so announcing
/// one would mislead the user about what will happen.
pub(super) fn clipboard_copy_status(seconds: u64, has_original: bool) -> String {
    if has_original {
        format!("クリップボードにコピーしました（{seconds}秒後に復元）")
    } else {
        "クリップボードにコピーしました（元の内容を読めないため復元しません。コピーした内容はそのまま残ります）".to_string()
    }
}

/// Adjust the idle auto-lock timeout in one-minute steps, clamped to 1..=60
/// minutes.
///
/// The setting is stored in seconds but displayed with leftover seconds (see
/// [`crate::ui::text::idle_lock_minutes_text`]), so the step must be added in
/// seconds: truncating to whole minutes first made 90 s ("1分30秒") jump to
/// 120 s instead of 150 s on `i`, disagreeing with the displayed value.
/// Out-of-range values are still clamped before the step, and the result is
/// clamped again in seconds. `try_from` plus `saturating_add` keep a
/// hand-edited `u64::MAX` sentinel from wrapping into the minimum on `+`.
pub(super) fn adjust_idle_lock(current_seconds: u64, delta_minutes: i32) -> u64 {
    let min = crate::limits::MIN_IDLE_LOCK_SECONDS as i64;
    let max = crate::limits::MAX_IDLE_LOCK_SECONDS as i64;
    let current = i64::try_from(current_seconds)
        .unwrap_or(i64::MAX)
        .clamp(min, max);
    let step = i64::from(delta_minutes).saturating_mul(60);
    current.saturating_add(step).clamp(min, max) as u64
}

/// Adjust a seconds-based setting by one UI step, clamped to the shared
/// 1..=3600 second bounds declared in [`crate::limits`].
///
/// Both seconds-based settings use the same range, and the login-timeout
/// constants are its canonical pair (`MIN/MAX_CLIPBOARD_RESTORE_SECONDS` have
/// the same values), so the clamp no longer duplicates the magic numbers.
pub(super) fn adjust_seconds(current: u64, delta_seconds: i32) -> u64 {
    // A stored value larger than `i64::MAX` saturates at `i64::MAX`; adding a
    // positive step to that sentinel would overflow in a debug build and wrap
    // in release, jumping a huge value to the *minimum* after the clamp below.
    let next = i64::try_from(current)
        .unwrap_or(i64::MAX)
        .saturating_add(i64::from(delta_seconds));
    next.clamp(
        crate::limits::MIN_LOGIN_TIMEOUT_SECONDS as i64,
        crate::limits::MAX_LOGIN_TIMEOUT_SECONDS as i64,
    ) as u64
}

/// Adjust audit thresholds by one UI step, clamped to the shared bounds in
/// [`crate::limits`]: `MIN_WEAK_BITS..=MAX_WEAK_BITS` and
/// `MIN_STALE_DAYS..=MAX_STALE_DAYS`.
///
/// `delta` is +1 for `+`/`=` and -1 for `-`/`_`.
pub(super) fn adjust_thresholds(current: Thresholds, delta: i32) -> Thresholds {
    let weak_step = delta.saturating_mul(5);
    let day_step = delta.saturating_mul(30);
    Thresholds {
        weak_bits: if weak_step > 0 {
            current
                .weak_bits
                .saturating_add(weak_step as u32)
                .min(crate::limits::MAX_WEAK_BITS)
        } else {
            current
                .weak_bits
                .saturating_sub(weak_step.unsigned_abs())
                .max(crate::limits::MIN_WEAK_BITS)
        },
        stale_days: if day_step > 0 {
            current
                .stale_days
                .saturating_add(day_step as i64)
                .min(crate::limits::MAX_STALE_DAYS)
        } else {
            current
                .stale_days
                .saturating_sub(day_step.unsigned_abs() as i64)
                .max(crate::limits::MIN_STALE_DAYS)
        },
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn credentials_need_at_least_one_field() {
        assert!(!has_credentials("", "", ""));
        assert!(has_credentials("user.1234", "", ""));
        assert!(has_credentials("", "secret", ""));
        assert!(has_credentials("", "", "master"));
    }

    #[test]
    fn selection_in_view_checks_ids() {
        let ids = ["1", "2", "3"];
        assert!(selection_in_view(None, ids));
        assert!(selection_in_view(Some("2"), ids));
        assert!(!selection_in_view(Some("4"), ids));
        assert!(!selection_in_view(Some("1"), []));
    }

    #[test]
    fn required_item_index_never_falls_back_to_the_first_row() {
        use crate::model::{ItemData, VaultItem};

        let first = VaultItem::new(
            "a",
            "Alpha",
            ItemData::SecureNote {
                text: String::new().into(),
            },
        );
        let second = VaultItem::new(
            "b",
            "Beta",
            ItemData::SecureNote {
                text: String::new().into(),
            },
        );
        let visible = [&first, &second];
        assert_eq!(required_item_index(Some("b"), &visible), Some(1));
        assert_eq!(required_item_index(Some("a"), &visible), Some(0));
        // No selection and a stale id are both refused instead of hitting the
        // first row.
        assert_eq!(required_item_index(None, &visible), None);
        assert_eq!(required_item_index(Some("missing"), &visible), None);
        assert_eq!(required_item_index(Some("a"), &[]), None);
    }

    #[test]
    fn selection_related_status_texts_are_explicit() {
        assert_eq!(no_selection_status(), "項目を選択してください");
        assert!(clipboard_restore_failure_status().contains("手動で消去"));
        assert_eq!(unsaved_marker(true), "[未保存]");
        assert_eq!(unsaved_marker(false), "");
    }

    #[test]
    fn no_selection_status_for_count_explains_an_empty_result() {
        assert_eq!(
            no_selection_status_for_count(0),
            "検索結果が0件です（一致する項目がありません）"
        );
        assert_eq!(no_selection_status_for_count(1), no_selection_status());
        assert_eq!(no_selection_status_for_count(7), no_selection_status());
        // The shared helper is still the generic prompt for callers without a
        // result count (render.rs / actions.rs).
        assert_eq!(no_selection_status(), "項目を選択してください");
    }

    #[test]
    fn editing_hints_never_promise_a_save_or_an_authentication() {
        let locked = auth_hint(true);
        assert!(locked.contains("1-5 も文字として入力"));
        assert!(locked.contains("認証はしません"));
        assert!(auth_hint(false).contains("Enter: 検証して開く"));

        let settings = settings_hint(true);
        assert!(settings.contains("保存はしません"));
        assert!(settings.contains("w/c/l/d も文字として入力"));
        assert!(settings_hint(false).contains("w: 保存 / d: 破棄"));
    }

    #[test]
    fn idle_lock_hint_keeps_demo_and_retry_keys_after_a_field_is_confirmed() {
        // `FinishAuthEdit` restores `auth_hint(false)` into the status bar;
        // losing `m`/`r` there hid the only shortcuts left on the lock screen.
        let idle = auth_hint(false);
        assert!(idle.contains("Enter: 検証して開く"));
        assert!(idle.contains("m: デモボルト"), "{idle}");
        assert!(idle.contains("r: ログイン失敗時の再試行"), "{idle}");
        assert!(idle.contains(FOCUS_RECOVERY_HINT));

        // While editing, those letters are literal text, not commands.
        let editing = auth_hint(true);
        assert!(!editing.contains("m: デモボルト"));
        assert!(!editing.contains("r: ログイン失敗時の再試行"));
        assert!(editing.contains("1-5 も文字として入力"));
    }

    #[test]
    fn settings_inline_hint_does_not_repeat_the_status_bar_editing_prefix() {
        // The status bar's editing status starts with the shared arrow-key
        // hint, which itself begins with "入力中:". The inline settings hint
        // must therefore carry only settings-specific keys, mirroring the
        // status bar's F1 de-duplication policy.
        assert!(crate::ui::keys::TEXT_EDIT_ARROW_KEYS_HINT.starts_with("入力中:"));
        let editing = settings_hint(true);
        assert!(
            !editing.starts_with("入力中:"),
            "the inline hint must not repeat the status-bar prefix: {editing}"
        );
        assert!(!editing.contains("矢印キー"), "{editing}");
        assert!(!settings_hint(false).starts_with("入力中:"));
    }

    #[test]
    fn auth_inline_hint_does_not_repeat_the_status_bar_editing_prefix() {
        // `EditAuthField` installs `text_edit_start_status` into the status
        // bar, while `render.rs` draws this hint inline on the lock screen.
        // Only the status bar may open with the shared "入力中:" prefix.
        assert!(crate::ui::keys::TEXT_EDIT_ARROW_KEYS_HINT.starts_with("入力中:"));
        assert!(crate::ui::input::text_edit_start_status(false).starts_with("入力中:"));
        let editing = auth_hint(true);
        assert!(
            !editing.starts_with("入力中:"),
            "the inline hint must not repeat the status-bar prefix: {editing}"
        );
        assert!(!editing.contains("矢印キー"), "{editing}");
        assert!(editing.starts_with("1-5 も文字として入力"), "{editing}");
        assert!(editing.contains("認証はしません"), "{editing}");
        assert!(editing.contains(FOCUS_RECOVERY_HINT), "{editing}");

        // Restoring the confirmed-field hint is unchanged: it still advertises
        // the lock-screen commands after Enter/Escape.
        assert!(auth_hint(false).contains("Enter: 検証して開く"));
    }

    #[test]
    fn every_hint_advertises_the_focus_recovery_key() {
        assert!(auth_hint(true).contains(FOCUS_RECOVERY_HINT));
        assert!(auth_hint(false).contains(FOCUS_RECOVERY_HINT));
        assert!(settings_hint(true).contains(FOCUS_RECOVERY_HINT));
        assert!(settings_hint(false).contains(FOCUS_RECOVERY_HINT));
    }

    #[test]
    fn inline_hints_match_the_shared_wording_byte_for_byte() {
        // Exact-match pinning: every hint is its key list plus the single
        // shared F1 text, and the settings warning comes from its own constant
        // (used twice) instead of two hand-written copies.
        let focus = FOCUS_RECOVERY_HINT;
        let no_save = EDITING_NO_SAVE_HINT;

        assert_eq!(
            auth_hint(true).to_string(),
            format!("1-5 も文字として入力 / Backspace: 削除 / Enter: 確定のみ（認証はしません） / Esc: 取り消し / {focus}")
        );
        assert_eq!(
            auth_hint(false).to_string(),
            format!("1-5: 欄を選択 / Enter: 検証して開く / m: デモボルト / r: ログイン失敗時の再試行 / Esc: 終了 / {focus}")
        );
        assert_eq!(
            settings_hint(true).to_string(),
            format!("w/c/l/d も文字として入力（{no_save}） / Backspace: 削除 / Enter: 確定（{no_save}） / Esc: 取り消し / {focus}")
        );
        assert_eq!(
            settings_hint(false).to_string(),
            format!("1,2: 編集 / +/-: 閾値 / i/u: 自動ロック / 3,4: ログインタイムアウト / 5,6: 復元 / w: 保存 / d: 破棄 / c: 戻る / l: ロック / Esc: 終了 / {focus}")
        );

        // The constants are pinned too, so a typo cannot silently rewrite all
        // four hints at once, and neither literal may be repeated by a hint.
        assert_eq!(focus, "F1: フォーカス復帰");
        assert_eq!(no_save, "保存はしません");
        for hint in [
            auth_hint(true),
            auth_hint(false),
            settings_hint(true),
            settings_hint(false),
        ] {
            assert_eq!(hint.matches(focus).count(), 1, "{hint}");
            assert!(hint.ends_with(focus), "{hint}");
        }
        assert_eq!(settings_hint(true).matches(no_save).count(), 2);
        assert!(!auth_hint(true).contains(no_save));
    }

    #[test]
    fn revision_dates_format_to_a_calendar_date_and_name_unknown() {
        assert_eq!(
            format_revision_date(crate::model::UNKNOWN_REVISION),
            "不明",
            "0 must never be shown as a 1970 timestamp"
        );
        assert_eq!(
            format_revision_date(1_700_000_000),
            "2023-11-14 22:13:20 UTC"
        );
        // Same instant, different wall clock and an explicit zone label.
        assert_eq!(
            format_revision_date_at(1_700_000_000, 9 * 3600),
            "2023-11-15 07:13:20 UTC+09:00"
        );
        assert_eq!(
            format_revision_date_at(1_700_000_000, -5 * 3600),
            "2023-11-14 17:13:20 UTC-05:00"
        );
        // Deterministic: no system clock or timezone lookup is involved.
        assert_eq!(
            format_revision_date(1_700_000_000),
            format_revision_date(1_700_000_000)
        );
    }

    #[test]
    fn detail_line_revision_uses_the_named_utc_offset() {
        // Exact match: the detail-line helper is the UTC form of the
        // offset-aware formatter, with the offset supplied by the shared
        // constant rather than a bare literal at the call site. The existing
        // calendar/zone assertions above are kept unchanged.
        assert_eq!(REVISION_DATE_UTC_OFFSET_SECS, 0);
        for revision in [crate::model::UNKNOWN_REVISION, 1_700_000_000, -1] {
            assert_eq!(
                format_revision_date(revision),
                format_revision_date_at(revision, REVISION_DATE_UTC_OFFSET_SECS),
                "revision {revision} must use the named UTC offset"
            );
        }
        let utc = format_revision_date(1_700_000_000);
        assert!(utc.ends_with(" UTC"), "{utc}");
    }

    #[test]
    fn audit_is_deterministic_for_a_given_clock() {
        let vault = Vault::new();
        let thresholds = Thresholds::default();
        let first = compute_audit(&vault, thresholds, 1_700_000_000);
        let second = compute_audit(&vault, thresholds, 1_700_000_000);
        assert_eq!(first, second);
        assert_eq!(first.examined, 0);
        assert!(first.items.is_empty());
    }

    #[test]
    fn audit_panel_falls_back_without_a_report() {
        assert_eq!(
            effective_panel(Panel::Audit, false),
            Panel::Vault,
            "the key context must match the rendered panel"
        );
        assert_eq!(effective_panel(Panel::Audit, true), Panel::Audit);
        assert_eq!(effective_panel(Panel::Settings, false), Panel::Settings);
        assert_eq!(effective_panel(Panel::Generator, false), Panel::Generator);
    }

    #[test]
    fn card_last_four_ignores_group_separators_and_never_leaks_the_prefix() {
        assert_eq!(card_last_four("4111 1111 1111 1234"), "1234");
        assert_eq!(card_last_four("4111111111111234"), "1234");
        assert_eq!(card_last_four("4111-1111-1111-1234"), "1234");
        assert_eq!(card_last_four("１２３４ 4111 1111 1111 1234"), "1234");
        assert_eq!(card_last_four("1234"), "1234");
        assert_eq!(card_last_four("12 34"), "1234");
        assert_eq!(card_last_four("123"), "123");
        assert_eq!(card_last_four(""), "なし");
        assert_eq!(card_last_four("   "), "なし");
        assert_eq!(card_last_four("abcd"), "なし");
    }

    #[test]
    fn select_copy_value_refuses_empty_and_undecryptable_secrets() {
        use crate::model::ItemData;
        use crate::vault_sync::UNDECRYPTABLE_PASSWORD;
        use zeroize::Zeroizing;

        let data = ItemData::Login {
            username: "alice@example.com".to_string(),
            password: Zeroizing::new("s3cret".to_string()),
            totp: Zeroizing::new(String::new()),
            uris: Vec::new(),
        };
        assert_eq!(select_copy_value(&data, true).as_deref(), Some("s3cret"));
        assert_eq!(
            select_copy_value(&data, false).as_deref(),
            Some("alice@example.com")
        );

        let broken = ItemData::Login {
            username: "alice@example.com".to_string(),
            password: Zeroizing::new(UNDECRYPTABLE_PASSWORD.to_string()),
            totp: Zeroizing::new(String::new()),
            uris: Vec::new(),
        };
        assert_eq!(select_copy_value(&broken, true), None);
        assert!(select_copy_value(&broken, false).is_some());

        let empty = ItemData::Login {
            username: String::new(),
            password: Zeroizing::new(String::new()),
            totp: Zeroizing::new(String::new()),
            uris: Vec::new(),
        };
        assert_eq!(select_copy_value(&empty, true), None);
        assert_eq!(select_copy_value(&empty, false), None);

        // A username (or password) made only of whitespace and invisible
        // Unicode Cf characters looks empty on screen and must not be copied.
        let blank = ItemData::Login {
            username: " \t\u{200b}\u{feff}\u{202e} ".to_string(),
            password: Zeroizing::new(" \u{200b}\t ".to_string()),
            totp: Zeroizing::new(String::new()),
            uris: Vec::new(),
        };
        assert_eq!(select_copy_value(&blank, false), None);
        assert_eq!(select_copy_value(&blank, true), None);

        // Visible content around the same format characters is still real
        // data: the helper must not trim or silently rewrite the copied value.
        let visible = ItemData::Login {
            username: " alice \u{200b}".to_string(),
            password: Zeroizing::new(" s3cret ".to_string()),
            totp: Zeroizing::new(String::new()),
            uris: Vec::new(),
        };
        assert_eq!(
            select_copy_value(&visible, false).as_deref(),
            Some(" alice \u{200b}")
        );
        assert_eq!(
            select_copy_value(&visible, true).as_deref(),
            Some(" s3cret ")
        );

        let note = ItemData::SecureNote {
            text: "body".to_string().into(),
        };
        assert_eq!(select_copy_value(&note, true), None);
    }

    #[test]
    fn select_copy_value_splits_the_credential_and_identifier_blank_rules() {
        use crate::model::ItemData;
        use zeroize::Zeroizing;

        const MARKS: &str = "\u{0301}\u{093e}";

        // A mark-only password is a present credential (the auth side accepts
        // it) and must reach the clipboard instead of being refused as blank.
        let password = ItemData::Login {
            username: "alice".to_string(),
            password: Zeroizing::new(MARKS.to_string()),
            totp: Zeroizing::new(String::new()),
            uris: Vec::new(),
        };
        assert!(!crate::ui::text::credential_is_blank(MARKS));
        assert!(crate::ui::text::is_visually_empty(MARKS));
        assert_eq!(select_copy_value(&password, true).as_deref(), Some(MARKS));

        // The same string as a username is an absent identifier, matching the
        // placeholder the list row draws for it.
        let username = ItemData::Login {
            username: MARKS.to_string(),
            password: Zeroizing::new("p".to_string()),
            totp: Zeroizing::new(String::new()),
            uris: Vec::new(),
        };
        assert_eq!(select_copy_value(&username, false), None);

        // Whitespace / Cf remain absent for both fields.
        let blank = ItemData::Login {
            username: "\u{200b}".to_string(),
            password: Zeroizing::new(" \t ".to_string()),
            totp: Zeroizing::new(String::new()),
            uris: Vec::new(),
        };
        assert_eq!(select_copy_value(&blank, false), None);
        assert_eq!(select_copy_value(&blank, true), None);
    }

    #[test]
    fn generated_value_status_does_not_mention_decryption() {
        let status = no_generated_status("パスワード");
        assert_eq!(
            status,
            "生成済みパスワードがありません（生成パネルで生成してください）"
        );
        assert!(!status.contains("復号"));
    }

    #[test]
    fn missing_field_status_names_the_field() {
        assert_eq!(
            no_field_status("パスワード"),
            "コピーできる パスワード がありません（復号できない場合も同様です）"
        );
        assert!(no_field_status("ユーザー名").contains("ユーザー名"));
    }

    #[test]
    fn login_status_warns_only_for_cache_restores() {
        let fresh = login_success_status(3, false);
        assert_eq!(fresh, "ログイン成功: 3 件の項目を読み込みました");

        let restored = login_success_status(3, true);
        assert!(restored.starts_with(&fresh), "{restored}");
        assert!(
            restored.contains("オフラインキャッシュから復元"),
            "{restored}"
        );
        assert!(
            restored.contains("最新でない可能性があります"),
            "{restored}"
        );
    }

    #[test]
    fn offline_restore_header_label_is_opt_in_and_names_an_optional_reason() {
        assert_eq!(OFFLINE_CACHE_RESTORE_MARKER, "オフラインキャッシュから復元");
        assert_eq!(offline_restore_header_label(false, None), "");
        assert_eq!(offline_restore_header_label(false, Some("同期失敗")), "");
        assert_eq!(
            offline_restore_header_label(true, None),
            " | [オフライン復元]"
        );
        // An invisible-only reason must not leave a dangling colon.
        assert_eq!(
            offline_restore_header_label(true, Some("  \u{200b} ")),
            " | [オフライン復元]"
        );
        assert_eq!(
            offline_restore_header_label(true, Some("同期失敗")),
            " | [オフライン復元: 同期失敗]"
        );
    }

    #[test]
    fn offline_restore_is_latched_only_from_login_statuses() {
        let restored = login_success_status(3, true);
        assert_eq!(offline_restore_from_login_status(&restored), Some(true));
        let fresh = login_success_status(3, false);
        assert_eq!(offline_restore_from_login_status(&fresh), Some(false));
        // The temporary warning still carries the exact established wording.
        assert!(
            restored.contains("最新でない可能性があります"),
            "{restored}"
        );

        // The unsaved-settings suffix is appended after the login status and
        // must not hide the latch source.
        let dirty = crate::ui::text::status_with_unsaved(&restored, true);
        assert_eq!(offline_restore_from_login_status(&dirty), Some(true));

        for other in [
            "ログイン中…",
            "ロックしました（Enter: ログイン / m: モック）",
            "項目を選択してください",
            "ログイン失敗: 同期（r で再試行）",
        ] {
            assert_eq!(offline_restore_from_login_status(other), None, "{other}");
        }
    }

    #[test]
    fn settings_warning_text_joins_notices_and_drops_invisible_only_input() {
        assert_eq!(settings_warning_text(&[]), None);
        assert_eq!(
            settings_warning_text(&["設定ファイルが破損しています".into()]).as_deref(),
            Some("設定ファイルが破損しています")
        );
        assert_eq!(
            settings_warning_text(&[
                "未来のバージョン".into(),
                "未知の設定キーは無視されます: x".into(),
            ])
            .as_deref(),
            Some("未来のバージョン / 未知の設定キーは無視されます: x")
        );
        // A value that renders no glyph must not produce a warning label.
        assert_eq!(settings_warning_text(&["  \u{200b} ".into()]), None);
    }

    #[test]
    fn settings_warning_label_and_status_keep_the_established_wording() {
        assert_eq!(SETTINGS_WARNING_STATUS_PREFIX, "設定警告: ");
        assert_eq!(settings_warning_label(None), "");
        assert_eq!(settings_warning_label(Some("  \u{200b} ")), "");
        assert_eq!(
            settings_warning_label(Some("設定ファイルが破損しています")),
            "[設定警告: 設定ファイルが破損しています]"
        );
        assert_eq!(
            settings_warning_status("設定ファイルが破損しています", false),
            "設定警告: 設定ファイルが破損しています"
        );
        assert_eq!(
            settings_warning_status("設定ファイルが破損しています", true),
            "設定警告: 設定ファイルが破損しています | [未保存の設定変更があります]"
        );
    }

    #[test]
    fn clipboard_status_promises_restore_only_when_it_can_happen() {
        assert_eq!(
            clipboard_copy_status(30, true),
            "クリップボードにコピーしました（30秒後に復元）"
        );
        assert_eq!(
            clipboard_copy_status(30, false),
            "クリップボードにコピーしました（元の内容を読めないため復元しません。コピーした内容はそのまま残ります）"
        );
    }

    #[test]
    fn idle_lock_adjustment_clamps_to_one_and_sixty_minutes() {
        assert_eq!(adjust_idle_lock(300, 1), 360);
        assert_eq!(adjust_idle_lock(300, -1), 240);
        assert_eq!(adjust_idle_lock(60, -1), 60);
        assert_eq!(adjust_idle_lock(3600, 1), 3600);
        // Hand-edited / stale values are clamped back into the valid range.
        assert_eq!(adjust_idle_lock(0, 0), 60);
        assert_eq!(adjust_idle_lock(10_000, 0), 3600);
    }

    #[test]
    fn idle_lock_adjustment_keeps_sub_minute_remainders() {
        // The panel renders 90 s as "1分30秒", so a one-minute step must add
        // 60 seconds to the stored value instead of truncating it to minutes
        // first (the old code produced 120 s here).
        assert_eq!(adjust_idle_lock(90, 1), 150);
        assert_eq!(adjust_idle_lock(150, 1), 210);
        assert_eq!(adjust_idle_lock(150, -1), 90);
        assert_eq!(adjust_idle_lock(90, 0), 90);
        assert_eq!(
            crate::ui::text::idle_lock_minutes_text(adjust_idle_lock(90, 1)),
            "2分30秒"
        );

        // Remainders near either bound are clamped in seconds, and the step
        // still moves a non-whole-minute value by exactly one minute.
        assert_eq!(adjust_idle_lock(59, 0), 60);
        assert_eq!(adjust_idle_lock(3599, 0), 3599);
        assert_eq!(adjust_idle_lock(3599, 1), 3600);
        assert_eq!(adjust_idle_lock(60, -1), 60);
        assert_eq!(adjust_idle_lock(3600, 1), 3600);
        assert_eq!(adjust_idle_lock(0, -1), 60);

        // A `u64::MAX` sentinel saturates to i64::MAX and is clamped before the
        // step, so it cannot wrap into the minimum on a positive delta.
        assert_eq!(adjust_idle_lock(u64::MAX, 1), 3600);
        assert_eq!(adjust_idle_lock(u64::MAX, -1), 3540);
        assert_eq!(adjust_idle_lock(i64::MAX as u64, 1), 3600);
    }

    #[test]
    fn threshold_adjustment_steps_and_clamps() {
        let base = Thresholds::default();
        let up = adjust_thresholds(base, 1);
        assert_eq!(up.weak_bits, base.weak_bits + 5);
        assert_eq!(up.stale_days, base.stale_days + 30);

        let down = adjust_thresholds(base, -1);
        assert_eq!(down.weak_bits, base.weak_bits - 5);
        assert_eq!(down.stale_days, base.stale_days - 30);

        let at_max = Thresholds {
            weak_bits: 199,
            stale_days: 3640,
        };
        let clamped = adjust_thresholds(at_max, 1);
        assert_eq!(clamped.weak_bits, 200);
        assert_eq!(clamped.stale_days, 3650);

        let at_min = Thresholds {
            weak_bits: 2,
            stale_days: 10,
        };
        let clamped = adjust_thresholds(at_min, -1);
        assert_eq!(clamped.weak_bits, 1);
        assert_eq!(clamped.stale_days, 1);
    }
}

#[cfg(test)]
mod seconds_tests {
    use super::*;

    #[test]
    fn seconds_adjustments_clamp_to_one_and_3600() {
        assert_eq!(adjust_seconds(30, 1), 31);
        assert_eq!(adjust_seconds(30, -1), 29);
        assert_eq!(adjust_seconds(1, -1), 1);
        assert_eq!(adjust_seconds(3600, 1), 3600);
        assert_eq!(adjust_seconds(0, 0), 1);
        assert_eq!(adjust_seconds(u64::MAX, -1), 3600);
    }

    #[test]
    fn adjust_seconds_saturates_large_values_before_clamping() {
        let max = crate::limits::MAX_LOGIN_TIMEOUT_SECONDS;
        // Overflow cases: the `u64::MAX` sentinel and the largest valid `i64`
        // both overflow on `+ 1`, which used to panic in debug builds.
        assert_eq!(adjust_seconds(u64::MAX, 1), max);
        assert_eq!(adjust_seconds(u64::MAX, i32::MAX), max);
        assert_eq!(adjust_seconds(i64::MAX as u64, 1), max);
        // Normal steps are unchanged.
        assert_eq!(adjust_seconds(30, 1), 31);
    }
}
