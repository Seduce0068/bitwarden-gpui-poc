//! Cache error reason strings and failure classification.

use super::{SyncCacheError, EXPECTED_CACHE_MODE, INSECURE_MODE_CAUSE_PREFIX};

/// Reason strings shared by the cache layer and the auth status mapper.
pub(crate) const REASON_CORRUPT: &str = "キャッシュが破損しています";
pub(crate) const REASON_UNREADABLE: &str = "キャッシュを読み込めません";
pub(crate) const REASON_MISSING: &str = "キャッシュがありません";
pub(crate) const REASON_OUTDATED: &str = "キャッシュのバージョンに互換性がありません";
pub(crate) const REASON_EXPIRED: &str = "キャッシュが有効期限を過ぎています";
pub(crate) const REASON_USER_MISMATCH: &str = "キャッシュが別のアカウントのものです";
pub(crate) const REASON_SERVER_MISMATCH: &str = "キャッシュが別のサーバーのものです";
pub(crate) const REASON_TOO_LARGE: &str = "キャッシュがサイズ上限を超えています";

/// Family heading shared by every [`cache_restore_status`] branch and the
/// owned-detail path in [`cache_error_status_with_detail`]. The former returns
/// `&'static str` literals, so the heading is repeated there; the latter uses
/// this constant to build the same family wording at runtime.
const SYNC_FAILURE_HEADING: &str = "同期に失敗しました";

/// Full status text for a failed cache fallback, or `None` when the missing
/// cache is the normal first-launch case. Keeping these strings next to the
/// reason constants prevents the auth layer from duplicating them.
pub(crate) fn cache_restore_status(error: crate::error::AppError) -> Option<&'static str> {
    match cache_error_message(error) {
        REASON_MISSING => None,
        REASON_CORRUPT => Some("同期に失敗しました（キャッシュが破損しています）"),
        REASON_UNREADABLE => Some("同期に失敗しました（キャッシュを読み込めません）"),
        REASON_OUTDATED => Some("同期に失敗しました（キャッシュのバージョンに互換性がありません）"),
        REASON_EXPIRED => Some("同期に失敗しました（キャッシュが有効期限を過ぎています）"),
        REASON_USER_MISMATCH => Some("同期に失敗しました（キャッシュが別のアカウントのものです）"),
        REASON_SERVER_MISMATCH => Some("同期に失敗しました（キャッシュが別のサーバーのものです）"),
        REASON_TOO_LARGE => Some("同期に失敗しました（キャッシュがサイズ上限を超えています）"),
        _ => Some("同期に失敗しました（キャッシュを復元できませんでした）"),
    }
}

/// Map a cache error to a short reason for a status-bar message.
pub fn cache_error_message(error: SyncCacheError) -> &'static str {
    match error {
        SyncCacheError::InvalidCache
        | SyncCacheError::CacheParse(_)
        | SyncCacheError::CacheRedact(_)
        | SyncCacheError::CacheSerialize(_)
        | SyncCacheError::ParseFailed
        | SyncCacheError::ParseFailedCause(_) => REASON_CORRUPT,
        SyncCacheError::UserMismatch => REASON_USER_MISMATCH,
        SyncCacheError::ServerMismatch => REASON_SERVER_MISMATCH,
        SyncCacheError::NotFound => REASON_MISSING,
        // Same unreadable family as a plain I/O failure: the observed mode is
        // added only by `cache_error_status_with_detail`, never to this static
        // reason, so callers limited to `&'static str` see unchanged wording.
        SyncCacheError::ReadFailed
        | SyncCacheError::ReadFailedCause(_)
        | SyncCacheError::CacheInsecureMode { .. } => REASON_UNREADABLE,
        SyncCacheError::VersionMismatch => REASON_OUTDATED,
        SyncCacheError::CacheExpired => REASON_EXPIRED,
        SyncCacheError::CacheTooLarge => REASON_TOO_LARGE,
        SyncCacheError::Other(_) => crate::error::OTHER_ERROR_MESSAGE,
        // A future variant must never be reported as proven corruption.
        _ => crate::error::OTHER_ERROR_MESSAGE,
    }
}

/// Refined classification of a cache read failure.
///
/// The typed [`crate::error::AppError::CacheInsecureMode`] variant is the
/// primary source: its mode fields survive `AppError::clone()` and cannot be
/// changed by reworded status text. The string fallback only handles legacy
/// [`crate::error::AppError::ReadFailedCause`] values whose cause text still
/// carries the old marker. Only octal mode digits are inspected there: no path,
/// URL or secret is carried.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CacheReadFailureKind {
    /// Group/other permission bits were set on the cache file.
    InsecurePermissions { actual_mode: u32 },
    /// Any other failure, including a plain I/O error.
    Other,
}

impl CacheReadFailureKind {
    /// Classify a cache error by variant first, falling back to legacy text.
    ///
    /// A structured permission failure is recognised by its discriminant and
    /// mode fields, so rewording a Japanese status string cannot silently
    /// downgrade it to [`Self::Other`]. The text path is retained only for
    /// legacy `ReadFailedCause` values; an unrelated I/O cause still stays
    /// [`Self::Other`] instead of being guessed at.
    pub fn classify(error: &SyncCacheError) -> Self {
        if let SyncCacheError::CacheInsecureMode { actual_mode, .. } = error {
            return Self::InsecurePermissions {
                actual_mode: *actual_mode,
            };
        }
        let SyncCacheError::ReadFailedCause(cause) = error else {
            return Self::Other;
        };
        let text = cause.as_error().to_string();
        let Some(remainder) = text.strip_prefix(INSECURE_MODE_CAUSE_PREFIX) else {
            return Self::Other;
        };
        let Some(octal) = remainder
            .strip_prefix("（mode ")
            .and_then(|tail| tail.split_once('、'))
            .map(|(digits, _)| digits)
        else {
            return Self::Other;
        };
        match u32::from_str_radix(octal, 8) {
            // Older cause text may include the file-type bits; keep only the
            // permission bits so `0644` and `100644` classify identically.
            Ok(actual_mode) => Self::InsecurePermissions {
                actual_mode: actual_mode & 0o7777,
            },
            Err(_) => Self::Other,
        }
    }

    /// Detail fragment for the status line, without the fixed status text.
    ///
    /// Contains only the observed and expected octal modes, so it is safe to
    /// show in the UI and to log: no local path or credential is included.
    pub fn detail(&self) -> Option<String> {
        match self {
            Self::InsecurePermissions { actual_mode } => Some(format!(
                "mode {actual_mode:04o}、期待 {EXPECTED_CACHE_MODE:04o}"
            )),
            Self::Other => None,
        }
    }
}

/// Full `cache_restore_status`-style text with the permission detail attached.
///
/// The static-text API stays unchanged for callers that can only show a
/// `&'static str`. Callers able to carry an owned `String` should use this
/// function: a permission violation renders
/// `同期に失敗しました（キャッシュを読み込めません（mode 0644、期待 0600））`
/// instead of hiding the observed mode behind the generic "unreadable"
/// wording. The sync-family heading keeps this branch consistent with every
/// other cache fallback status; the detail stays in the owned text because
/// `AuthError::message()` can only return a `&'static str`. With no classified
/// detail the bare [`cache_error_message`] reason is returned unchanged.
pub fn cache_error_status_with_detail(error: &SyncCacheError) -> String {
    let status = cache_error_message(error.clone());
    match CacheReadFailureKind::classify(error).detail() {
        Some(detail) => format!("{SYNC_FAILURE_HEADING}（{status}（{detail}））"),
        None => status.to_owned(),
    }
}
