//! Authentication and sync orchestration built on `openwarden`.
//!
//! Network calls are isolated in [`authenticate`]. Everything that can be
//! checked without a server lives in [`validate_config`], so the important
//! input rules are covered by deterministic tests.
//!
//! When `Client::sync_body()` fails or the body cannot be parsed after a
//! successful login, the internal
//! authentication routine falls back to the encrypted offline cache
//! ([`crate::cache::cached_sync_for_detailed`])
//! and unlocks with the protected key from the live `Session`. The cache is
//! accepted only when both the server URL and the account id from the personal
//! API key's `client_id` match. The result is tagged with
//! [`AuthenticatedVault::from_cache`] so callers know the data may be stale.
//! See the ADR for why the cache has no production writer yet.

mod error;
mod validation;

pub use error::{AuthDetail, AuthError, UnlockError};
use validation::api_key_from;
#[cfg(test)]
pub(crate) use validation::credential_is_blank;
pub use validation::{clamp_auth_config, is_blocked_server_url, valid_email, validate_config};
#[cfg(test)]
use validation::{
    hostname_embeds_link_local, is_blocked_metadata_host, is_blocked_metadata_ip,
    is_blocked_server_url_with, is_blocked_server_url_without_dns, is_link_local_ip, resolve_host,
    truncate_secret_to_limit,
};

use zeroize::{Zeroize as _, Zeroizing};

#[cfg(test)]
use openwarden::ExposeSecret as _;
use openwarden::{
    Client, Device, Kdf, KdfPolicy, MasterKey, SecretString, ServerUrls, Session, SyncData,
};

use crate::error::{AppError, BoxedCause};

/// Credentials supplied by the user at unlock time.
#[derive(Clone)]
pub struct AuthConfig {
    /// Base URL of the Bitwarden or Vaultwarden server.
    pub server_url: String,
    /// Personal API key `client_id`.
    pub client_id: String,
    /// Personal API key `client_secret`.
    pub client_secret: SecretString,
    /// Account email, used by prelogin and KDF derivation.
    pub email: String,
    /// Master password, used only to derive the decryption key.
    pub master_password: SecretString,
}

impl AuthConfig {
    /// Build a config from plain-text inputs, wrapping the two secrets here in
    /// the lib layer.
    ///
    /// ADR `docs/adr/adr-20261116-openwarden-integration.md` requires the UI to
    /// avoid touching `openwarden` directly. This constructor is the single
    /// place where user-supplied credentials become `SecretString` values, so
    /// `ui::login_flow` can build an [`AuthConfig`] without importing that
    /// crate. The wrapping is identical to the previous UI-side expression
    /// (`SecretString::from(text.to_string())`), so clamping, validation,
    /// zeroization and the redacted `Debug` rendering are unchanged.
    pub fn from_credentials(
        server_url: &str,
        client_id: &str,
        client_secret: &str,
        email: &str,
        master_password: &str,
    ) -> Self {
        Self {
            server_url: server_url.to_string(),
            client_id: client_id.to_string(),
            client_secret: SecretString::from(client_secret.to_string()),
            email: email.to_string(),
            master_password: SecretString::from(master_password.to_string()),
        }
    }
}

impl Drop for AuthConfig {
    fn drop(&mut self) {
        self.server_url.zeroize();
        self.client_id.zeroize();
        self.email.zeroize();
    }
}

impl core::fmt::Debug for AuthConfig {
    /// Keep every field name in the rendering but never print credential text.
    ///
    /// The derived `Debug` printed `server_url`, `client_id` and `email`
    /// verbatim. A server URL may embed `user:password@` userinfo or secret
    /// query/fragment parameters, and a personal-API-key client id or an email
    /// is identifying data, so none of the three may reach a log line. They are
    /// rendered as `[REDACTED]` while the field names remain for diagnostics.
    ///
    /// The two `SecretString` fields are delegated to the container's own
    /// `Debug`, preserving the existing `[REDACTED]` rendering verbatim.
    ///
    /// Follow-up proposed to the owner, not implemented here:
    /// `crate::cache::mask_url_secrets` already masks exactly this kind of URL
    /// while keeping its structure, but the function (and its helpers) is
    /// private to `cache.rs`. Making it `pub(crate)` would let this impl render
    /// a more useful masked URL instead of a blanket `[REDACTED]`. That file is
    /// outside this change's scope, so the masker is neither called nor
    /// duplicated here.
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("AuthConfig")
            .field("server_url", &"[REDACTED]")
            .field("client_id", &"[REDACTED]")
            .field("client_secret", &self.client_secret)
            .field("email", &"[REDACTED]")
            .field("master_password", &self.master_password)
            .finish()
    }
}

// All auth text/length caps live in `crate::limits` so the input layer, the
// login path and the settings layer cannot drift apart. Re-export them here to
// keep the existing `crate::auth::MAX_*` call sites (including the lock-screen
// input state) source-compatible.
pub(crate) use crate::limits::{truncate_to_limit, DEFAULT_LOGIN_TIMEOUT};
pub use crate::limits::{MAX_CLIENT_ID_LEN, MAX_CLIENT_SECRET_LEN, MAX_MASTER_PASSWORD_LEN};
#[cfg(test)]
pub(crate) use crate::limits::{MAX_EMAIL_LEN, MAX_SERVER_URL_LEN};

/// A stable device identity keeps the server's device list tidy.
pub fn device_for_installation(identifier: &str) -> Device {
    Device {
        identifier: identifier.to_string(),
        name: "Bitwarden GPUI PoC".to_string(),
        device_type: Device::LINUX_CLI,
    }
}

/// A logged-in session with its decrypted-key material still sealed.
pub struct AuthenticatedVault {
    /// The bearer token returned by the API-key login.
    pub session: Session,
    /// The raw sync response, ready for `Vault::apply_sync`.
    pub sync: SyncData,
    /// The master key derived from the password and the account's KDF.
    pub master_key: MasterKey,
    /// Whether `sync` came from the offline cache instead of a fresh response.
    ///
    /// The login flow copies this flag before the vault is consumed and
    /// surfaces it in the success status, warning that the data may be stale.
    ///
    /// The restore is account-scoped: [`crate::cache::cached_sync_for_detailed`]
    /// receives both the server URL and the user id encoded in the personal
    /// API key's `client_id` (see `user_id_from_client_id`), and refuses a
    /// cache whose stored `profile.id` differs. The failed `/api/sync` itself
    /// supplies no fresh id and `openwarden::Session` has no accessor, so the
    /// API key is the trusted source. A non-`user.` client id fails closed: no
    /// cache is restored, rather than risking another account's vault.
    pub from_cache: bool,
}

/// Decrypt a freshly authenticated vault and convert it into the local model.
///
/// This keeps openwarden's unlock/apply_sync/import sequence in the domain
/// layer; the UI only applies the resulting vault.
///
/// # Errors
///
/// [`UnlockError`] at whichever step fails.
pub fn unlock_and_import(
    authenticated: AuthenticatedVault,
) -> Result<crate::model::Vault, UnlockError> {
    // `Session::protected_key()` already returns a secret-bearing `&str`. Keep
    // the one-off owned copy in `Zeroizing<String>` so the buffer is wiped on
    // every exit path (including the early `MissingProtectedKey` return in the
    // helper) instead of leaving an un-zeroized `String` copy behind.
    let protected_key = Zeroizing::new(
        authenticated
            .session
            .protected_key()
            .unwrap_or("")
            .to_string(),
    );
    let kdf = authenticated.session.kdf();
    unlock_and_import_with(
        protected_key.as_str(),
        kdf,
        &authenticated.master_key,
        authenticated.sync,
        crate::vault_sync::import_logins,
    )
}

/// The four failure branches of [`unlock_and_import`] with the session-derived
/// inputs and the final import step passed in explicitly.
///
/// `openwarden::Session` has no public setter for `protected_key`/`kdf` (they
/// only come from a real login response), and a vault that was just unlocked
/// cannot be locked before the import step. The seam therefore lets a test
/// supply a locally generated protected key and an import stub, covering all
/// four branches with no network and no dependency changes. Production still
/// calls the same openwarden sequence and the real importer; behaviour is
/// unchanged.
fn unlock_and_import_with(
    protected_key: &str,
    kdf: Option<Kdf>,
    master_key: &MasterKey,
    sync: SyncData,
    import: fn(&openwarden::Vault) -> Result<crate::model::Vault, crate::vault_sync::SyncError>,
) -> Result<crate::model::Vault, UnlockError> {
    if protected_key.is_empty() {
        return Err(UnlockError::MissingProtectedKey);
    }
    // Keep the typed errors as causes (`BoxedCause::new`) instead of flattening
    // them into text: the source chain stays reachable through `Error::source()`
    // on the returned `UnlockError` and on the `AppError` it converts to.
    let mut open_vault =
        openwarden::Vault::unlock(master_key, protected_key, kdf).map_err(|error| {
            let detail = error.to_string();
            UnlockError::from(AppError::unlock_failed_cause(
                detail,
                BoxedCause::new(error),
            ))
        })?;
    open_vault.apply_sync(sync).map_err(|error| {
        let detail = error.to_string();
        UnlockError::from(AppError::apply_sync_failed_cause(
            detail,
            BoxedCause::new(error),
        ))
    })?;
    import(&open_vault).map_err(|error| {
        let detail = error.to_string();
        UnlockError::from(AppError::import_failed_cause(
            detail,
            BoxedCause::new(error),
        ))
    })
}

/// Which timer arms the login watchdog.
///
/// Split out from [`authenticate_with_timeout`] so the `checked_add` overflow
/// fallback is directly testable without a network call or a 584-year wait.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LoginDeadline {
    /// A representable absolute deadline (`Instant::now() + timeout`).
    At(std::time::Instant),
    /// The absolute deadline overflowed; use smol's relative timer instead.
    Relative(std::time::Duration),
}

/// Decide the watchdog timer while the race is still being set up.
///
/// Keeping this outside the async block preserves the absolute-deadline
/// anchoring described in [`authenticate_with_timeout`]: a slow first poll of
/// the login future cannot delay the start of the timeout.
fn login_deadline(now: std::time::Instant, timeout: std::time::Duration) -> LoginDeadline {
    match now.checked_add(timeout) {
        Some(at) => LoginDeadline::At(at),
        None => LoginDeadline::Relative(timeout),
    }
}

/// The timeout half of the login race.
///
/// Both arms report the same [`AuthError::Timeout`]; the relative form is the
/// fallback chosen by `login_deadline` for an unrepresentable absolute deadline
/// (auth.rs:969-974).
async fn login_watchdog(deadline: LoginDeadline) -> Result<AuthenticatedVault, AuthError> {
    match deadline {
        LoginDeadline::At(at) => {
            smol::Timer::at(at).await;
        }
        LoginDeadline::Relative(duration) => {
            smol::Timer::after(duration).await;
        }
    }
    Err(AuthError::Timeout)
}

/// Log in and fetch the vault data with a timeout.
///
/// The KDF derivation is CPU- and memory-heavy; callers should run this
/// future on a background task so the UI stays responsive.
///
/// # Errors
///
/// The corresponding [`AuthError`] variant when validation, login, sync or
/// key derivation fails, or [`AuthError::Timeout`] when the budget expires.
pub async fn authenticate_with_timeout(
    config: &AuthConfig,
    device_identifier: &str,
    timeout: std::time::Duration,
) -> Result<AuthenticatedVault, AuthError> {
    // Callers may pass text from Settings or a persisted config that was never
    // capped at the input source. Clamp a private copy so every network path
    // sees bounded fields without mutating the caller's value or erroring on
    // length alone.
    let mut bounded = config.clone();
    clamp_auth_config(&mut bounded);
    let config = &bounded;
    // Validate before starting the race so bad input fails deterministically
    // without touching the network or the timeout.
    validate_config(config)?;
    let login = authenticate_inner(config, device_identifier);
    // Anchor the watchdog to the moment the race starts, not to the moment the
    // timer future is first polled. `smol::future::race` polls `login` first;
    // any synchronous work before its first `.await` (config clamping, DNS
    // snapshot, client setup) used to delay the timer's own start and stretch
    // the caller's budget. With an absolute deadline an already-elapsed budget
    // fires on the first poll, which the zero-duration test seam relies on.
    // An unrepresentable deadline is not a reason to skip the watchdog:
    // `login_deadline` selects smol's relative timer with the original
    // duration in that case (auth.rs:969-974).
    let deadline = login_deadline(std::time::Instant::now(), timeout);
    let timer = login_watchdog(deadline);
    smol::future::race(login, timer).await
}

/// Log in using the default login timeout.
pub async fn authenticate(
    config: &AuthConfig,
    device_identifier: &str,
) -> Result<AuthenticatedVault, AuthError> {
    authenticate_with_timeout(config, device_identifier, DEFAULT_LOGIN_TIMEOUT).await
}

/// Report why an offline restore failed, while keeping the sync failure as the
/// headline. A missing cache is the normal first-launch case, so it keeps the
/// original `Sync` status rather than adding noise.
pub(crate) fn cache_restore_failure(error: AppError) -> AuthError {
    if matches!(error, AppError::NotFound) {
        return AuthError::Sync;
    }
    // Only a Unix permission violation has runtime text worth showing: the
    // observed mode and the expected 0600. An owned variant is required because
    // `AuthError::Other` can only hold a `&'static str`. Every other cause keeps
    // its existing `Other(status)` / `Sync` wording unchanged.
    if matches!(
        crate::cache::CacheReadFailureKind::classify(&error),
        crate::cache::CacheReadFailureKind::InsecurePermissions { .. }
    ) {
        return AuthError::OtherDetail(crate::cache::cache_error_status_with_detail(&error));
    }
    // The classification itself lives in the cache layer; this function only
    // wraps the reason in a status message so the two cannot drift apart.
    match crate::cache::cache_restore_status(error) {
        Some(status) => AuthError::Other(status),
        None => AuthError::Sync,
    }
}

/// The account id encoded in a personal API key's `client_id` (`user.<uuid>`).
///
/// A failed `/api/sync` yields no fresh `profile.id` and the public
/// `openwarden::Session` has no user-id accessor, but the API-key login itself
/// authenticates a specific account: Bitwarden personal client ids carry that
/// account's id after the `user.` prefix. The offline cache is therefore
/// matched by both server URL and this derived id. A client id without the
/// prefix, or with nothing after it, yields an empty id instead: the cache
/// layer rejects empty ids on both sides with `UserMismatch`, so a malformed
/// key cannot restore another account's vault. Returning the raw client id
/// would only *look* fail-closed - it could still equal a hand-edited cache's
/// envelope id - and must not be used as an account id.
fn user_id_from_client_id(client_id: &str) -> &str {
    let trimmed = client_id.trim();
    trimmed
        .strip_prefix("user.")
        .filter(|id| !id.is_empty())
        .unwrap_or("")
}

/// Compose the status when both the live sync and its cache fallback fail.
///
/// `cause` is the discarded sync/parse failure. Folding its detail into a
/// [`AuthError::SyncDetail`] keeps the sync classification and stops the
/// original reason from vanishing when the cache also fails. The cache reason
/// supplied as `fallback` stays first so an existing, tested status string is
/// preserved verbatim when there is no sync cause.
///
/// Current constraint: only the *first* [`std::error::Error::source()`] level
/// of `cause` is rendered in the status text. A nested inner cause is not
/// flattened further there, although the whole typed chain is now retained in
/// the [`AuthDetail`] payload and restored on conversion back to `AppError`.
/// A cause that yields no text at all leaves the fallback message unchanged.
///
/// Scope: this function is the **only** consumer of the discarded sync cause,
/// and it runs only when the cache restore also fails. On a *successful*
/// restore `sync_cause` is dropped: [`AuthenticatedVault`] has no field for it,
/// so the success status can only be guided by the `from_cache` flag (stale
/// data warning). The original live-sync failure is not surfaced in that case;
/// this is the current behaviour, recorded explicitly instead of implying a
/// status message that is not produced.
fn sync_fallback_failure(fallback: AuthError, cause: Option<AppError>) -> AuthError {
    let Some(cause) = cause else {
        return fallback;
    };
    let detail = std::error::Error::source(&cause)
        .map(|source| source.to_string())
        .filter(|text| !text.is_empty())
        .unwrap_or_else(|| cause.message().to_string());
    if detail.is_empty() {
        return fallback;
    }
    // `status_message()` adds the family prefix for `SyncDetail`, so the
    // composed detail must not repeat it. The cache fallback may itself be an
    // `Other` whose message already starts with that prefix and a parenthesized
    // reason; strip both before composing the final detail.
    // `status_message()` (not `message()`) is required here: the runtime
    // permission detail lives only in `OtherDetail`'s owned text, while its
    // cheap `message()` returns the generic sync family for the `&'static str`
    // contract. Other variants render identically through either accessor.
    let fallback_text = fallback.status_message();
    let mut reason = fallback_text
        .strip_prefix(AuthError::Sync.message())
        .unwrap_or(fallback_text.as_str());
    reason = reason
        .strip_prefix('（')
        .and_then(|text| text.strip_suffix('）'))
        .unwrap_or(reason);
    let detail = if reason.is_empty() {
        detail
    } else {
        format!("{reason}（{detail}）")
    };
    // Keep the discarded `AppError` itself, not only its rendered text: the
    // composed status stays byte-for-byte identical while the typed cause is
    // restored by `AppError::from` later on.
    AuthError::SyncDetail(AuthDetail::with_cause(
        detail,
        crate::error::BoxedCause::new(cause),
    ))
}

async fn authenticate_inner(
    config: &AuthConfig,
    device_identifier: &str,
) -> Result<AuthenticatedVault, AuthError> {
    validate_config(config)?;
    // DNS names can resolve to a link-local address even when the URL string
    // looks harmless. Re-check with resolution immediately before the client
    // is built. `smol::unblock` keeps the blocking standard-library resolver
    // off the async executor; the call still runs inside the login timeout.
    // This is a snapshot only - see the scope comment above for TOCTOU /
    // redirect limitations that the public openwarden API cannot close.
    let server_url = config.server_url.trim().to_string();
    if smol::unblock(move || is_blocked_server_url(&server_url)).await {
        return Err(AuthError::BlockedServerUrl);
    }
    // Box the concrete errors with `new()` so the `AppError` created here keeps
    // their typed source chain. `AuthError::from` moves that cause into an
    // `InvalidServerUrlDetail` / `ClientSetupDetail` (`AuthDetail`) for the
    // status bar, so neither the rendered detail nor the typed chain is lost
    // at the UI boundary.
    let urls = ServerUrls::self_hosted(config.server_url.trim()).map_err(|error| {
        AuthError::from(AppError::InvalidServerUrlCause(BoxedCause::new(error)))
    })?;
    let client = Client::new(urls, device_for_installation(device_identifier))
        .map_err(|error| AuthError::from(AppError::ClientSetupCause(BoxedCause::new(error))))?;
    let kdf = client
        .prelogin(config.email.trim())
        .await
        .map_err(|error| AuthError::from(AppError::PreloginCause(BoxedCause::new(error))))?;
    let api_key = api_key_from(config);
    let session = client
        .login_api_key(&api_key)
        .await
        .map_err(|error| AuthError::from(AppError::LoginCause(BoxedCause::new(error))))?;
    // The API secret is no longer needed after login. Drop the clone so it
    // does not survive through sync, cache restore and KDF derivation.
    drop(api_key);
    // Fetch the raw body so our normalizer can accept Vaultwarden's
    // PascalCase keys (openwarden 0.1.0's `Client::sync` rejected them).
    // openwarden 0.1.1 exposes `sync_body` without requiring our own HTTP
    // client or token handling. On failure fall back to the encrypted cache.
    //
    // Keep the failure instead of calling `.ok()` twice: a transport error
    // becomes a `SyncCause` and a malformed body keeps `parse_sync`'s
    // `InvalidLoginCause`, so the offline cache can still restore the vault
    // while a *failed* fallback reports why the live sync was unusable.
    let (parsed, sync_cause) = match client.sync_body(&session).await {
        Ok(body) => match crate::vault_sync::parse_sync(&body) {
            Ok(sync) => (Some(sync), None),
            Err(error) => (None, Some(error)),
        },
        Err(error) => (None, Some(AppError::SyncCause(BoxedCause::new(error)))),
    };
    let (sync, from_cache) = match parsed {
        Some(sync) => (sync, false),
        // A transport failure or an unparsable (e.g. PascalCase) body both
        // leave us without a fresh vault; try the encrypted cache in either
        // case, as the pre-0.1.1 path did. The account id comes from the
        // personal API key's `client_id`, so the cache is matched by server URL
        // *and* account (see the `from_cache` field docs).
        None => {
            let user_id = user_id_from_client_id(&config.client_id).to_string();
            let server_url = config.server_url.trim().to_string();
            // The cache restore reads and parses a file synchronously. Move it
            // off the executor with `smol::unblock` so the login watchdog in
            // `authenticate_with_timeout` keeps being polled while the file is
            // read. Owned strings are moved in because the closure must be
            // `'static`; the timeout budget and the restore result are
            // otherwise unchanged.
            let restored = smol::unblock(move || {
                crate::cache::cached_sync_for_detailed(&server_url, &user_id)
            })
            .await;
            match restored {
                Ok(sync) => (sync, true),
                Err(cache_error) => {
                    return Err(sync_fallback_failure(
                        cache_restore_failure(cache_error),
                        sync_cause,
                    ));
                }
            }
        }
    };
    // KDF derivation is CPU- and memory-heavy; move it off the UI thread.
    //
    // This layer trims the email but does not fold its case before calling
    // `MasterKey::derive`. The dependency does fold it: openwarden 0.1.1's
    // `normalize_email` applies `trim().to_lowercase()` inside `derive`
    // (openwarden-0.1.1/src/kdf.rs:168-189), so a mixed-case address yields the
    // same master key as its lowercase spelling. Adding our own folding here
    // would be redundant; the earlier claim that a case mismatch changed the
    // derived key was incorrect. The regression test
    // `email_case_is_folded_by_openwarden_derive_not_by_our_config_layer`
    // pins both halves: our config/clamp keeps the original case while the
    // real derive is case-insensitive.
    let password = config.master_password.clone();
    let email = config.email.trim().to_string();
    let policy = KdfPolicy::default();
    let master_key = smol::unblock(move || MasterKey::derive(&password, &email, &kdf, &policy))
        .await
        .map_err(|error| AuthError::from(AppError::KdfRejectedCause(BoxedCause::new(error))))?;
    Ok(AuthenticatedVault {
        session,
        sync,
        master_key,
        from_cache,
    })
}

#[cfg(test)]
#[path = "auth_tests/mod.rs"]
mod tests;
