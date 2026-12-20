//! Error types and conversions for authentication and vault unlock.

use crate::error::{AppError, BoxedCause};

/// Payload of the `Detail` [`AuthError`] variants.
///
/// It looks like a `String` to every caller — `From<&str>` / `From<String>`
/// build a text-only value, `Deref<Target = str>` exposes all `str` methods,
/// and `PartialEq<str>` compares the rendered text — so the exhaustive matches
/// in `src/ui/login_flow.rs` and every existing status string stay unchanged.
/// Unlike a bare `String`, it can also carry the original [`BoxedCause`], which
/// lets the two `From` conversions move a typed error chain across the UI
/// boundary instead of flattening it to text. The cause is diagnostic context:
/// it never changes the family message, the status text or equality.
#[derive(Debug)]
pub struct AuthDetail {
    text: String,
    cause: Option<BoxedCause>,
}

impl AuthDetail {
    /// Keep both the rendering and the typed cause of an `AppError` cause.
    pub(super) fn from_cause(cause: BoxedCause) -> Self {
        Self {
            text: cause.to_string(),
            cause: Some(cause),
        }
    }

    /// Keep an explicitly composed status text together with a typed cause.
    ///
    /// Used when the text is assembled from several failures (a failed cache
    /// fallback plus the discarded live-sync cause): the UI keeps seeing the
    /// exact same string while the original cause stays reachable.
    pub(super) fn with_cause(text: impl Into<String>, cause: BoxedCause) -> Self {
        Self {
            text: text.into(),
            cause: Some(cause),
        }
    }

    /// The exact text shown in the status bar.
    pub fn as_str(&self) -> &str {
        &self.text
    }

    /// Recover the cause for the reverse conversion. Text-only details become
    /// a `BoxedCause::text`, so the family still has a reachable `source()`.
    pub(super) fn into_cause(self) -> BoxedCause {
        let Self { text, cause } = self;
        cause.unwrap_or_else(|| BoxedCause::text(text))
    }

    /// The retained cause, exposed through `AuthError::source()`.
    pub(super) fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.cause.as_ref().map(BoxedCause::as_error)
    }
}

impl Clone for AuthDetail {
    fn clone(&self) -> Self {
        // `BoxedCause::clone` preserves the chain's text but not its concrete
        // type, so cloning a typed detail matches the old text-only payload.
        Self {
            text: self.text.clone(),
            cause: self.cause.clone(),
        }
    }
}

impl From<String> for AuthDetail {
    fn from(text: String) -> Self {
        Self { text, cause: None }
    }
}

impl From<&str> for AuthDetail {
    fn from(text: &str) -> Self {
        Self {
            text: text.to_string(),
            cause: None,
        }
    }
}

impl From<BoxedCause> for AuthDetail {
    fn from(cause: BoxedCause) -> Self {
        Self::from_cause(cause)
    }
}

impl core::ops::Deref for AuthDetail {
    type Target = str;

    fn deref(&self) -> &str {
        &self.text
    }
}

impl core::fmt::Display for AuthDetail {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(&self.text)
    }
}

impl PartialEq<str> for AuthDetail {
    fn eq(&self, other: &str) -> bool {
        self.text == other
    }
}

/// Errors the authentication layer can report.
///
/// Most variants stay cheap to copy so the UI can match and format them
/// directly. Six variants (the `Detail` ones) plus [`Self::OtherDetail`] own an
/// owned payload: a cause-carrying `AppError` cannot stay `Copy` while its
/// rendered detail is surfaced in the status bar. The `Detail` payload is an
/// [`AuthDetail`], which retains both the text for the status bar and the
/// original typed [`BoxedCause`], so a round trip through
/// [`From<AuthError> for AppError`] no longer drops the cause chain.
/// [`Self::OtherDetail`] still owns a plain `String` because
/// `AppError::CacheInsecureMode` has structured modes, not a cause chain.
#[derive(Clone, Debug)]
pub enum AuthError {
    /// A required field was empty.
    MissingField(&'static str),
    /// The server URL is not a valid HTTPS base URL.
    InvalidServerUrl,
    /// The URL was rejected with a cause; keeps its detail and typed cause.
    InvalidServerUrlDetail(AuthDetail),
    /// The server URL points at a blocked metadata service: a link-local
    /// address, a known metadata host, or a metadata address embedded in a
    /// wildcard-DNS name (including non-link-local endpoints such as
    /// `100.100.100.200`). See `is_blocked_server_url_with`.
    BlockedServerUrl,
    /// The email address is malformed.
    InvalidEmail,
    /// The client could not be built.
    ClientSetup,
    /// The client setup failed with a cause; keeps its detail and typed cause.
    ClientSetupDetail(AuthDetail),
    /// The prelogin call failed.
    Prelogin,
    /// The prelogin call failed; keeps its detail and typed cause.
    PreloginDetail(AuthDetail),
    /// The API-key login failed.
    Login,
    /// The API-key login failed; keeps the detail and typed cause.
    LoginDetail(AuthDetail),
    /// The sync call failed.
    Sync,
    /// Sync failed and the offline cache could not be restored; keeps a
    /// composed detail so the original failure is not silently discarded.
    SyncDetail(AuthDetail),
    /// The KDF policy rejected the account's settings.
    KdfRejected,
    /// The KDF policy rejected the settings; keeps its detail and typed cause.
    KdfRejectedDetail(AuthDetail),
    /// The login sequence did not finish within the allotted time.
    Timeout,
    /// A failure from another layer that this small enum cannot describe.
    Other(&'static str),
    /// A cache restore refused solely because the file's Unix mode was too
    /// wide. Keeps the composed status (`mode 0644、期待 0600`) in an owned
    /// `String`, since [`Self::Other`] can only hold a `&'static str` and would
    /// drop the observed mode. The text is produced by the cache layer and
    /// contains no path, URL or secret.
    OtherDetail(String),
}

/// Family message for a rejected server URL, including its hint.
///
/// The hint is already parenthesized. `status_message()` therefore drops it
/// when it appends a retained cause, otherwise the status bar showed two
/// adjacent parenthetical groups. The full message is kept as one constant so
/// the plain and detail variants cannot drift apart.
const INVALID_SERVER_URL_MESSAGE: &str = "サーバー URL が不正です（HTTPS または loopback の HTTP）";
/// The parenthesized hint at the end of [`INVALID_SERVER_URL_MESSAGE`].
const INVALID_SERVER_URL_HINT: &str = "（HTTPS または loopback の HTTP）";

/// Metadata-aware status text for [`AuthError::BlockedServerUrl`].
///
/// The guard rejects more than link-local addresses: known metadata hosts,
/// wildcard-DNS names with an embedded metadata literal and non-link-local
/// metadata IPs such as `100.100.100.200`.
/// `message()` deliberately keeps the shorter family wording shared with
/// `AppError::BlockedServerUrl`; only the status bar uses this broader text.
const BLOCKED_SERVER_URL_STATUS: &str =
    "サーバー URL が link-local またはメタデータアドレスを指しています";

/// Compose a status message from a family message and a retained cause.
///
/// Used by the five non-URL detail families. An empty cause is diagnostic
/// noise, so it contributes no `（…）` suffix: the family message stays
/// verbatim. The URL family needs a separate arm because its family message
/// already ends in a parenthetical hint (see [`INVALID_SERVER_URL_MESSAGE`]).
fn cause_status(family: &'static str, detail: &str) -> String {
    if detail.is_empty() {
        family.to_string()
    } else {
        format!("{family}（{detail}）")
    }
}

impl PartialEq for AuthError {
    /// A `Detail` variant is the same failure as its plain sibling: the cause
    /// is diagnostic context, not identity. This mirrors [`AppError`]'s rule,
    /// so adding a cause does not change how callers match or compare errors.
    /// [`Self::OtherDetail`] is the deliberate exception: it owns the only
    /// runtime text in this enum, so equality compares that text verbatim and
    /// it is never equal to [`Self::Other`] even when both render alike. Two
    /// different observed modes are therefore two different failures.
    fn eq(&self, other: &Self) -> bool {
        use self::AuthError::*;
        match (self, other) {
            (
                InvalidServerUrl | InvalidServerUrlDetail(_),
                InvalidServerUrl | InvalidServerUrlDetail(_),
            )
            | (ClientSetup | ClientSetupDetail(_), ClientSetup | ClientSetupDetail(_))
            | (Prelogin | PreloginDetail(_), Prelogin | PreloginDetail(_))
            | (Login | LoginDetail(_), Login | LoginDetail(_))
            | (Sync | SyncDetail(_), Sync | SyncDetail(_))
            | (KdfRejected | KdfRejectedDetail(_), KdfRejected | KdfRejectedDetail(_)) => true,
            (MissingField(left), MissingField(right)) => left == right,
            (Other(left), Other(right)) => left == right,
            // The owned status is the identity of a permission-detail failure:
            // a different observed mode is a different failure. It is not the
            // same as a generic `Other`, whose text has no runtime detail.
            (OtherDetail(left), OtherDetail(right)) => left == right,
            (BlockedServerUrl, BlockedServerUrl)
            | (InvalidEmail, InvalidEmail)
            | (Timeout, Timeout) => true,
            _ => false,
        }
    }
}

impl Eq for AuthError {}

impl AuthError {
    /// The cheap family label shared by every variant.
    ///
    /// This is the text used for matching, comparison and the short headline.
    /// It never carries runtime detail: the observed cache mode held by
    /// [`Self::OtherDetail`] lives only in [`Self::status_message`] and in the
    /// [`core::fmt::Display`] rendering, so the family label cannot disagree
    /// with the full status text.
    pub const fn family_message(&self) -> &'static str {
        match self {
            Self::MissingField(_) => "認証情報が未入力です",
            Self::InvalidServerUrl | Self::InvalidServerUrlDetail(_) => INVALID_SERVER_URL_MESSAGE,
            Self::BlockedServerUrl => "サーバー URL が link-local アドレスを指しています",
            Self::InvalidEmail => "メールアドレスの形式が不正です",
            Self::ClientSetup | Self::ClientSetupDetail(_) => {
                "クライアントを初期化できませんでした"
            }
            Self::Prelogin | Self::PreloginDetail(_) => "サーバー情報の取得に失敗しました",
            Self::Login | Self::LoginDetail(_) => "ログインに失敗しました",
            Self::Sync | Self::SyncDetail(_) => "同期に失敗しました",
            Self::KdfRejected | Self::KdfRejectedDetail(_) => "KDF 設定がポリシーで拒否されました",
            Self::Timeout => "ログインがタイムアウトしました",
            Self::Other(text) => text,
            // The permission detail is runtime text and cannot satisfy this
            // `&'static str` contract. Keep the sync family headline here;
            // `status_message()` is the accessor that carries the mode.
            Self::OtherDetail(_) => Self::Sync.family_message(),
        }
    }

    /// A short family message for the status bar.
    ///
    /// Kept as an alias of [`Self::family_message`] for existing callers that
    /// only need the cheap, static family label.
    pub const fn message(&self) -> &'static str {
        self.family_message()
    }

    /// A status-bar message that keeps the distinguishing detail.
    ///
    /// [`Self::family_message`] (and its alias [`Self::message`]) stay a cheap
    /// `&'static str` for callers that only need the family; this method appends
    /// the field name for [`Self::MissingField`]
    /// and the retained cause text for the `Detail` variants, so a user can see
    /// *which* credential is missing, why the API-key login failed, or which
    /// URL/client setup error the server reported. An empty cause adds no
    /// decoration, and the URL family drops its own hint when a cause is
    /// present so only one parenthesized group is shown.
    pub fn status_message(&self) -> String {
        match self {
            Self::MissingField(field) => format!("{}（{field}）", self.message()),
            // Drop the URL family's own parenthesized hint before appending a
            // cause. The hint is guidance for a bare InvalidServerUrl status;
            // repeating it next to the parser's reason produced a doubled
            // `）（）`. With no detail the full family message stays intact.
            Self::InvalidServerUrlDetail(detail) if !detail.is_empty() => {
                let family = INVALID_SERVER_URL_MESSAGE
                    .strip_suffix(INVALID_SERVER_URL_HINT)
                    .unwrap_or(INVALID_SERVER_URL_MESSAGE);
                cause_status(family, detail)
            }
            // The other five detail families have no parenthesized hint; the
            // shared helper also pins their empty-cause behaviour (no suffix).
            Self::PreloginDetail(detail)
            | Self::KdfRejectedDetail(detail)
            | Self::LoginDetail(detail)
            | Self::SyncDetail(detail)
            | Self::ClientSetupDetail(detail) => cause_status(self.message(), detail),
            // The blocked-URL guard also rejects non-link-local metadata IPs
            // and known metadata hosts, so the status bar says so even though
            // the shared family message keeps its older, narrower wording.
            Self::BlockedServerUrl => BLOCKED_SERVER_URL_STATUS.to_string(),
            // This is the only accessor that can carry the observed mode: the
            // owned text comes verbatim from `cache_error_status_with_detail`.
            Self::OtherDetail(detail) if !detail.is_empty() => detail.clone(),
            _ => self.message().to_string(),
        }
    }
}

impl core::fmt::Display for AuthError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            // `OtherDetail` has no static family text of its own: the observed
            // mode exists only in the owned detail. Delegate to
            // `status_message()` so Display and the status bar cannot disagree
            // about that mode. Every other variant keeps its family label here;
            // the six `Detail` siblings deliberately share it with their plain
            // counterparts (see `family_message`).
            Self::OtherDetail(_) => f.write_str(&self.status_message()),
            _ => f.write_str(self.family_message()),
        }
    }
}

impl std::error::Error for AuthError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        // A detail that crossed the UI boundary still exposes its typed cause.
        // Text-only details have no `source()` until they are converted back to
        // `AppError`, where `AuthDetail::into_cause` supplies a text cause.
        match self {
            Self::InvalidServerUrlDetail(detail)
            | Self::ClientSetupDetail(detail)
            | Self::PreloginDetail(detail)
            | Self::LoginDetail(detail)
            | Self::SyncDetail(detail)
            | Self::KdfRejectedDetail(detail) => detail.source(),
            _ => None,
        }
    }
}

/// Rebuild a cause-carrying `AppError` from the small UI enum.
///
/// The `Detail` variants hold an [`AuthDetail`], so a typed cause that crossed
/// `From<AppError> for AuthError` is moved back into the matching `*Cause`
/// variant instead of being rebuilt as `BoxedCause::text()`. Text-only details
/// (constructed from a `String` in the UI layer) still produce a text cause,
/// so the family and its reachable `Error::source()` are preserved either way.
/// The round trip is pinned by
/// `typed_cause_survives_the_auth_ui_boundary_round_trip`.
impl From<AuthError> for AppError {
    fn from(error: AuthError) -> Self {
        match error {
            AuthError::MissingField(field) => Self::MissingField(field),
            AuthError::InvalidServerUrl => Self::InvalidServerUrl,
            AuthError::InvalidServerUrlDetail(detail) => {
                Self::InvalidServerUrlCause(detail.into_cause())
            }
            AuthError::BlockedServerUrl => Self::BlockedServerUrl,
            AuthError::InvalidEmail => Self::InvalidEmail,
            AuthError::ClientSetup => Self::ClientSetup,
            AuthError::ClientSetupDetail(detail) => Self::ClientSetupCause(detail.into_cause()),
            AuthError::Prelogin => Self::Prelogin,
            AuthError::PreloginDetail(detail) => Self::PreloginCause(detail.into_cause()),
            AuthError::Login => Self::Login,
            AuthError::LoginDetail(detail) => Self::LoginCause(detail.into_cause()),
            AuthError::Sync => Self::Sync,
            AuthError::SyncDetail(detail) => Self::SyncCause(detail.into_cause()),
            AuthError::KdfRejected => Self::KdfRejected,
            AuthError::KdfRejectedDetail(detail) => Self::KdfRejectedCause(detail.into_cause()),
            AuthError::Timeout => Self::Timeout,
            AuthError::Other(text) => Self::Other(text.to_string()),
            AuthError::OtherDetail(detail) => Self::Other(detail.clone()),
        }
    }
}

impl From<AppError> for AuthError {
    fn from(error: AppError) -> Self {
        // The `Detail` variants keep both the rendered cause text for the
        // status bar and the typed `BoxedCause` for `Error::source()`. Other
        // families still map to their plain sibling, matching the
        // `AppError::PartialEq` rule that a cause is diagnostic context only.
        match error {
            AppError::MissingField(field) => AuthError::MissingField(field),
            AppError::InvalidServerUrl => AuthError::InvalidServerUrl,
            // The URL parser's message used to vanish here: keep it in a detail
            // variant so `status_message()` can show why the URL was rejected.
            AppError::InvalidServerUrlCause(cause) => {
                AuthError::InvalidServerUrlDetail(AuthDetail::from(cause))
            }
            AppError::BlockedServerUrl => AuthError::BlockedServerUrl,
            AppError::InvalidEmail => AuthError::InvalidEmail,
            AppError::ClientSetup => AuthError::ClientSetup,
            AppError::ClientSetupCause(cause) => {
                AuthError::ClientSetupDetail(AuthDetail::from(cause))
            }
            AppError::Prelogin => AuthError::Prelogin,
            AppError::PreloginCause(cause) => AuthError::PreloginDetail(AuthDetail::from(cause)),
            AppError::Login => AuthError::Login,
            // Keep the rendered detail of a cause-carrying login failure: the
            // `Copy`-era conversion used to drop it and show only a generic
            // status. The typed reason now survives as well.
            AppError::LoginCause(cause) => AuthError::LoginDetail(AuthDetail::from(cause)),
            // A malformed sync body (e.g. unexpected key casing) is a sync
            // failure, not an unexpected error, and must be retryable with `r`.
            AppError::Sync => AuthError::Sync,
            AppError::SyncCause(cause) => AuthError::SyncDetail(AuthDetail::from(cause)),
            // The raw detail is what the status bar has always shown; keep it
            // as the rendering and retain the parse cause alongside it.
            AppError::InvalidLogin(text) => AuthError::SyncDetail(AuthDetail::from(text)),
            AppError::InvalidLoginCause(text, cause) => {
                AuthError::SyncDetail(AuthDetail::with_cause(text, cause))
            }
            AppError::KdfRejected => AuthError::KdfRejected,
            AppError::KdfRejectedCause(cause) => {
                AuthError::KdfRejectedDetail(AuthDetail::from(cause))
            }
            AppError::Timeout => AuthError::Timeout,
            // A structured permission failure can reach this boundary without
            // going through `cache_restore_failure`. Keep the observed mode by
            // rendering the same detail text the normal restore path uses;
            // the generic catch-all below would flatten it to a fixed string.
            AppError::CacheInsecureMode {
                actual_mode,
                expected_mode,
            } => AuthError::OtherDetail(crate::cache::cache_error_status_with_detail(
                &AppError::CacheInsecureMode {
                    actual_mode,
                    expected_mode,
                },
            )),
            // `AuthError::Other` holds a `&'static str`, so an owned
            // `AppError::Other(String)` cannot survive this boundary. The
            // generic message is used instead of mislabelling it as a known
            // family; the original text remains in `AppError` before the
            // conversion.
            _ => AuthError::Other(crate::error::OTHER_ERROR_MESSAGE),
        }
    }
}

/// Errors the unlock/import step can report after authentication succeeds.
///
/// `AppError` holds the original cause and `From` converts between the two.
/// The `*Cause` variants keep that cause reachable through `Error::source()`
/// instead of discarding it at the UI boundary. Equality follows [`AppError`]'s
/// rule: a cause-carrying variant equals its plain sibling because the cause is
/// diagnostic context, not part of the failure's identity.
#[derive(Clone, Debug)]
pub enum UnlockError {
    /// The token response contained no protected key.
    MissingProtectedKey,
    /// The master key could not decrypt the protected key.
    UnlockFailed(String),
    /// The master key could not decrypt the protected key; retains the cause.
    UnlockFailedCause(String, BoxedCause),
    /// The sync payload could not be applied to the decrypted vault.
    ApplySyncFailed(String),
    /// The sync payload could not be applied; retains the cause.
    ApplySyncFailedCause(String, BoxedCause),
    /// The decrypted vault could not be converted into the local model.
    ImportFailed(String),
    /// The vault conversion failed; retains the cause.
    ImportFailedCause(String, BoxedCause),
    /// An unexpected failure, keeping the original message for the status bar.
    Other(String),
}

impl UnlockError {
    /// A message for the UI status bar.
    pub fn message(&self) -> String {
        match self {
            Self::MissingProtectedKey => "復号キーが応答にありません".to_string(),
            Self::UnlockFailed(detail) | Self::UnlockFailedCause(detail, _) => {
                format!("復号キーを取得できません（{detail}）")
            }
            Self::ApplySyncFailed(detail) | Self::ApplySyncFailedCause(detail, _) => {
                format!("同期データを取り込めません（{detail}）")
            }
            Self::ImportFailed(detail) | Self::ImportFailedCause(detail, _) => {
                format!("vault 変換に失敗しました（{detail}）")
            }
            Self::Other(detail) => detail.clone(),
        }
    }
}

impl PartialEq for UnlockError {
    /// Compare rendered messages only, mirroring `AppError`'s `PartialEq`: a
    /// retained cause must not change whether two failures count as the same.
    fn eq(&self, other: &Self) -> bool {
        self.message() == other.message()
    }
}

impl Eq for UnlockError {}

impl std::fmt::Display for UnlockError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message())
    }
}

impl std::error::Error for UnlockError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::UnlockFailedCause(_, cause)
            | Self::ApplySyncFailedCause(_, cause)
            | Self::ImportFailedCause(_, cause) => Some(cause.as_error()),
            _ => None,
        }
    }
}

/// Strip the status prefix/suffix from legacy formatted errors.
///
/// Current `unlock_failed` values use structured variants that carry the raw
/// detail directly; this helper is only needed for older `UnlockFailed` /
/// `UnlockFailedCause` values (and the apply-sync/import families) that still
/// store a fully formatted message.
fn unlock_detail(text: &str, prefix: &str) -> String {
    text.strip_prefix(prefix)
        .and_then(|rest| rest.strip_suffix('）'))
        .unwrap_or(text)
        .to_string()
}

impl From<UnlockError> for AppError {
    fn from(error: UnlockError) -> Self {
        match error {
            UnlockError::MissingProtectedKey => Self::MissingProtectedKey,
            UnlockError::UnlockFailed(detail) => Self::unlock_failed(detail),
            UnlockError::UnlockFailedCause(detail, cause) => {
                Self::unlock_failed_cause(detail, cause)
            }
            UnlockError::ApplySyncFailed(detail) => Self::apply_sync_failed(detail),
            UnlockError::ApplySyncFailedCause(detail, cause) => {
                Self::apply_sync_failed_cause(detail, cause)
            }
            UnlockError::ImportFailed(detail) => Self::import_failed(detail),
            UnlockError::ImportFailedCause(detail, cause) => {
                Self::import_failed_cause(detail, cause)
            }
            UnlockError::Other(detail) => Self::Other(detail),
        }
    }
}

impl From<AppError> for UnlockError {
    fn from(error: AppError) -> Self {
        match error {
            AppError::MissingProtectedKey => UnlockError::MissingProtectedKey,
            AppError::UnlockFailedStructured(_, detail) => {
                UnlockError::UnlockFailed(detail.clone())
            }
            AppError::UnlockFailedStructuredCause(_, detail, cause) => {
                UnlockError::UnlockFailedCause(detail.clone(), cause)
            }
            // Legacy variants still carry a formatted message; keep the strip
            // fallback for values constructed before the structured variants.
            AppError::UnlockFailed(text) => {
                UnlockError::UnlockFailed(unlock_detail(&text, "復号キーを取得できません（"))
            }
            AppError::UnlockFailedCause(text, cause) => UnlockError::UnlockFailedCause(
                unlock_detail(&text, "復号キーを取得できません（"),
                cause,
            ),
            AppError::ApplySyncFailed(text) => {
                UnlockError::ApplySyncFailed(unlock_detail(&text, "同期データを取り込めません（"))
            }
            AppError::ApplySyncFailedCause(text, cause) => UnlockError::ApplySyncFailedCause(
                unlock_detail(&text, "同期データを取り込めません（"),
                cause,
            ),
            AppError::ImportFailed(text) => {
                UnlockError::ImportFailed(unlock_detail(&text, "vault 変換に失敗しました（"))
            }
            AppError::ImportFailedCause(text, cause) => UnlockError::ImportFailedCause(
                unlock_detail(&text, "vault 変換に失敗しました（"),
                cause,
            ),
            // Keep the real message here: this type owns its detail, so no
            // status text is lost when an unrelated failure crosses layers.
            unexpected => UnlockError::Other(unexpected.message().to_string()),
        }
    }
}
