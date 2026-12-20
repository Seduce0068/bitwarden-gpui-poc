//! Offline cache of the *encrypted* sync response.
//!
//! Only the raw `/api/sync` JSON and the user id are stored. Decryption keys,
//! master passwords and API secrets are never written to disk: keeping the
//! protected key alone would allow an offline master-password guess.
//!
//! Wiring (see [`cached_sync_for`]): the auth layer reads this cache when
//! `/api/sync` fails *after* a successful login, then unlocks with the
//! protected key from the live `Session`. This is a read-only, best-effort
//! restore. Both the server URL and the account id (derived from the personal
//! API key's `client_id`) must match before a cached body is accepted, so a
//! cache left by another account on the same server is refused. There is
//! currently no production writer: `openwarden` 0.1.0's
//! `Client::sync()` returns a parsed `SyncData` without the raw body and keeps
//! `Session::access_token` private, so `from_body`/`save_default` cannot be
//! fed from the login flow. A cache file therefore exists only if a legacy
//! release wrote one or it was provisioned out of band. A missing cache keeps
//! the original `AuthError::Sync` status; a present but unusable cache reports
//! the classified reason (corrupt / unreadable / outdated / mismatched).
//!
//! Known constraint (Windows): [`load_detailed`] only checks Unix mode bits,
//! behind `#[cfg(unix)]`. `crate::private_file::write_private`, the only
//! writer, likewise has no Windows-specific code: it grants no restrictive
//! ACL there. A cache file on Windows is therefore accepted as-is regardless
//! of its ACL. Do not treat the read-side permission check as a cross-platform
//! guarantee.
//!
//! Known constraint (special files): [`load_detailed`] performs blocking
//! filesystem I/O without a file-type check or a timeout. `File::open` on a
//! FIFO waits until another process opens the write end, and the bounded read
//! waits until EOF (or until its byte cap is reached), so a cache path that is
//! a FIFO/pipe (or another non-regular file) can hang the calling thread
//! instead of returning `ReadFailedCause`. A FIFO also reports `metadata.len() == 0`, so the
//! file-size gate cannot protect this case. No file-type rejection or
//! `O_NONBLOCK` handling is added in this PoC; every caller of
//! [`load_detailed`] — including [`load`], [`load_with_fallback`],
//! [`load_default`], `cached_sync_for` and `cached_sync_for_detailed` —
//! inherits the constraint and must ensure the cache path is a regular file
//! it controls.
//!
//! Known constraint (credential persistence): [`SyncCache::server_url`] is
//! stored verbatim. [`save`] redacts key material in the body but serializes
//! the URL as-is, so URL-embedded userinfo (`https://user:pass@host`) and
//! secret-bearing query parameters are written to the cache file in
//! cleartext. The manual `Debug` implementation masks them for diagnostics
//! only; it never rewrites the stored field. See the field and [`save`]
//! documentation, plus the tests
//! `server_url_credentials_are_persisted_verbatim_in_the_cache_envelope` and
//! `hand_built_cache_server_url_credentials_are_plaintext_on_disk`.

use serde::{Deserialize, Serialize};
use std::io::Read;
use std::path::PathBuf;

use crate::vault_sync;

/// Errors produced while reading an offline sync cache.
///
/// Alias of [`AppError`](crate::error::AppError). Parsing, redaction and
/// serialization have separate `CacheParse` / `CacheRedact` / `CacheSerialize`
/// variants, each retaining the underlying error through `Error::source()`.
pub type SyncCacheError = crate::error::AppError;

/// Maximum age of a cached sync response before it is refused.
///
/// Seven days balances offline availability with the risk of acting on stale
/// vault data (for example after a key rotation on the server).
pub const MAX_CACHE_AGE_SECS: i64 = 7 * 24 * 60 * 60;

/// Maximum raw `/api/sync` body accepted from a cache.
///
/// openwarden caps a live sync response at 32 MiB; a PoC vault needs far less.
/// The value is an alias of `crate::limits::MAX_SYNC_BODY_BYTES`, the neutral
/// single source of truth also used by the live path. Keeping the reference on
/// `crate::limits` (instead of defining a second cap here or reading it from
/// `vault_sync`) removes the constant-level `cache` <-> `vault_sync` cycle; the
/// remaining dependency is one-way, from this module to `vault_sync::parse_sync`.
pub const MAX_CACHE_BODY_BYTES: usize = crate::limits::MAX_SYNC_BODY_BYTES;

/// Maximum on-disk cache file size accepted before parsing.
///
/// `body: Vec<u8>` is serialized as a JSON number per byte, so a corrupt or
/// hostile file must not exhaust memory before the parser runs.
///
/// Known constraint (size-limit consistency): the compact form expands only
/// about fourfold, which was the original headroom estimate, but [`save`]
/// writes the envelope with `serde_json::to_vec_pretty`. The pretty formatter
/// puts every byte of the array on its own indented line (about 8 bytes per
/// byte), so a body at [`MAX_CACHE_BODY_BYTES`] expands to roughly the same
/// size as this cap and, once the envelope is added, exceeds it. `save`
/// accepts that body, but [`load_detailed`] then rejects the written file with
/// `CacheTooLarge`: the write-side and read-side caps are not round-trip
/// compatible at the very top of the range. This is recorded rather than
/// fixed in this PoC (raising this cap or switching to a compact writer would
/// change the accepted-file contract). The regression test
/// `save_at_max_body_size_documents_the_pretty_expansion_limit` pins it.
pub const MAX_CACHE_BYTES: u64 = 64 * 1024 * 1024;

/// Mode a cache file must have: owner read/write only, matching
/// [`crate::private_file::write_private`]. Reported in the detail text when a
/// wider mode is refused, so the user sees both values without any path or
/// secret being copied into the message.
const EXPECTED_CACHE_MODE: u32 = 0o600;

/// Prefix of the *legacy* cause text for a Unix permission violation.
///
/// Current `load_detailed` failures carry the modes as
/// [`crate::error::AppError::CacheInsecureMode`], so classification no longer
/// depends on this wording. The prefix is kept only so errors produced or
/// cloned by older builds can still be classified by
/// [`CacheReadFailureKind::classify`]; a wording change here cannot downgrade
/// a typed failure. Only octal mode digits follow it, never a path or a URL.
const INSECURE_MODE_CAUSE_PREFIX: &str = "キャッシュファイルの権限が安全ではありません";

/// A cached sync response, still encrypted.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncCache {
    /// Schema version, so a future format change can be detected.
    /// Missing in pre-versioning files: defaults to 0 (a version mismatch).
    #[serde(default)]
    pub version: u32,
    /// The account the response belongs to.
    pub user_id: String,
    /// Server URL the response came from.
    ///
    /// Known constraint (embedded-credential persistence): this value is stored
    /// **verbatim** and may contain URL-embedded credentials (for example
    /// `https://user:pass@host`). [`SyncCache::from_body`] does not strip
    /// userinfo from the URL because the offline-mismatch check keeps userinfo
    /// significant: only host casing, a scheme-default port and a trailing
    /// slash are normalized by `server_urls_match`. No production writer
    /// currently feeds this path. [`save`] serializes the
    /// envelope as-is, so any userinfo or query credentials present in this
    /// string are **persisted to disk in cleartext** inside the JSON cache
    /// file (envelopes written by earlier builds and provisioned files keep
    /// whatever they already contain). The cache file is owner-only on Unix,
    /// but that is filesystem protection, not redaction of the field: callers
    /// must treat the on-disk URL as sensitive whenever a credential-bearing
    /// URL can reach [`SyncCache::from_body`] or a hand-built `SyncCache`.
    /// `Debug` masks the value via `mask_url_secrets`, but masking is a
    /// presentation-only concern and never rewrites the stored string. Raw,
    /// unescaped control characters (for example a newline or NUL inside a
    /// password) are likewise persisted: serde encodes them as JSON escapes so
    /// the file stays one parseable value, but the credential text is still on
    /// disk. The `Debug` masker removes the whole userinfo, so such characters
    /// cannot split a log line and expose the tail of the secret. Restore
    /// also compares [`Self::user_id`] with the account id derived from the API
    /// key's `client_id`, so a cache from another account on the same server is
    /// no longer accepted. Callers must not log or persist the URL via another
    /// route.
    pub server_url: String,
    /// Raw `/api/sync` JSON body.
    pub body: Vec<u8>,
    /// When the body was captured, in Unix seconds.
    ///
    /// Absent in caches written by earlier builds; those remain usable as a
    /// best-effort fallback because the writer is not connected in this PoC.
    #[serde(default)]
    pub created_at: Option<i64>,
}

mod errors;
mod url_masking;

pub(crate) use errors::cache_restore_status;
pub use errors::{cache_error_message, cache_error_status_with_detail, CacheReadFailureKind};
#[cfg(test)]
use errors::{
    REASON_CORRUPT, REASON_EXPIRED, REASON_MISSING, REASON_SERVER_MISMATCH, REASON_TOO_LARGE,
    REASON_UNREADABLE, REASON_USER_MISMATCH,
};
use url_masking::mask_url_secrets;
#[cfg(test)]
use url_masking::*;

impl core::fmt::Debug for SyncCache {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SyncCache")
            .field("version", &self.version)
            .field("user_id", &self.user_id)
            // The URL may carry userinfo or query credentials; never render it
            // verbatim.
            .field("server_url", &mask_url_secrets(&self.server_url))
            .field("body", &format!("<{} bytes redacted>", self.body.len()))
            .finish()
    }
}

impl SyncCache {
    /// The current schema version.
    pub const VERSION: u32 = 1;

    /// Build a cache entry from a sync response body.
    ///
    /// All `key` / `private_key` fields are stripped before storage, including
    /// nested per-item keys on ciphers and folders: keeping any protected key
    /// on disk would allow an offline master-password guess. `apply_sync`
    /// tolerates the absence of profile keys because the live `Session`
    /// supplies the protected key at unlock time; a cipher whose own key was
    /// stripped cannot be decrypted offline and is reported as uninspectable.
    /// Both camelCase (`privateKey`) and PascalCase / snake_case spellings are
    /// removed, since this runs on the *raw* body before normalization (see
    /// `redact_profile_keys`).
    ///
    /// # Errors
    ///
    /// [`SyncCacheError::CacheTooLarge`] when `body` exceeds
    /// [`MAX_CACHE_BODY_BYTES`], [`SyncCacheError::CacheParse`] when it is not a
    /// valid sync response, and [`SyncCacheError::CacheRedact`] /
    /// [`SyncCacheError::CacheSerialize`] when the redaction pass cannot parse
    /// or re-serialize the JSON. These are [`crate::error::AppError`] variants;
    /// this function never returns `InvalidCache`.
    pub fn from_body(body: Vec<u8>, server_url: &str) -> Result<Self, SyncCacheError> {
        if body.len() > MAX_CACHE_BODY_BYTES {
            return Err(SyncCacheError::CacheTooLarge);
        }
        let sync = vault_sync::parse_sync(&body)
            .map_err(|error| SyncCacheError::CacheParse(crate::error::BoxedCause::new(error)))?;
        let user_id = sync.user_id().to_string();
        let sanitized = redact_profile_keys(&body)?;
        Ok(Self {
            version: Self::VERSION,
            user_id,
            server_url: server_url.to_string(),
            body: sanitized,
            created_at: Some(i64::try_from(crate::totp::now_unix()).unwrap_or(i64::MAX)),
        })
    }

    /// Parse the cached body back into an `openwarden::SyncData`.
    ///
    /// # Errors
    ///
    /// [`SyncCacheError::CacheParse`] when the cached body no longer parses.
    /// The size check and the redaction/serialization variants belong to
    /// [`Self::from_body`]; this reader produces no other variant.
    pub fn sync(&self) -> Result<openwarden::SyncData, SyncCacheError> {
        vault_sync::parse_sync(&self.body)
            .map_err(|error| SyncCacheError::CacheParse(crate::error::BoxedCause::new(error)))
    }
}

/// Whether a captured-at timestamp is outside the accepted offline window.
///
/// `None` means a cache written before timestamps existed; it stays usable as
/// a best-effort fallback rather than silently disabling offline restore. A
/// timestamp in the future is treated as expired: it can only come from clock
/// skew or a forged/stale file, and trusting it would extend the offline
/// window indefinitely. `i64::MAX` is the sentinel used when a clock value
/// cannot be represented, so it is expired even if the reader's clock is
/// broken in the same way.
pub(crate) fn is_cache_expired(created_at: Option<i64>, now: i64) -> bool {
    match created_at {
        None => false,
        Some(i64::MAX) => true,
        Some(captured) if captured > now => true,
        Some(captured) => now.saturating_sub(captured) > MAX_CACHE_AGE_SECS,
    }
}

/// Whether `ch` is a separator the key-name fold may ignore.
///
/// Removing only ASCII `-` and `_` let a field such as `k\u{200b}ey` or
/// `private\u{ff0d}key` keep its separator and survive redaction, so the fold
/// covers the separator families that can plausibly decorate a field name:
/// ASCII `-`/`_`, Unicode `Cf` format characters (reusing the Unicode 16.0 list
/// in [`crate::limits::is_format_character`]), Unicode whitespace, and the
/// common dash/connector punctuation, including the full-width spellings.
fn is_key_separator(ch: char) -> bool {
    ch.is_whitespace()
        || crate::limits::is_format_character(ch)
        || matches!(
            ch,
            '-'
                | '_'
                | '\u{2010}'..='\u{2015}'
                | '\u{2212}'
                | '\u{2e17}'
                | '\u{2e3a}'..='\u{2e3b}'
                | '\u{301c}'
                | '\u{30a0}'
                | '\u{fe31}'..='\u{fe34}'
                | '\u{fe4d}'..='\u{fe4f}'
                | '\u{fe58}'
                | '\u{fe63}'
                | '\u{ff0d}'
                | '\u{ff3f}'
        )
}

/// Whether a field name denotes protected or private key material, regardless
/// of the casing/separator convention the server used.
///
/// `normalize_sync_keys` (in [`crate::vault_sync`]) only lowercases the first
/// character, so a raw PascalCase `Key` / `PrivateKey` would survive a literal
/// `remove("key")`/`remove("privateKey")` pair. Comparing a separator-free,
/// lowercased form closes that gap without touching fields such as `keyId` that
/// are not themselves secrets. The same fold is used for nested per-item keys
/// (`ciphers[].key`, `attachments[].key`, …).
///
/// Known constraint (explicit separator list): [`is_key_separator`] is a
/// hand-maintained list, not a Unicode general-category lookup. Other symbols
/// (`.`, `!`, `/`, …), combining marks and non-ASCII letters are **not**
/// removed, and there is no NFKC normalization or full case folding: a field
/// named `k.e.y` or `Ｋｅｙ` is not recognized as a key. A key hidden behind one
/// of those spellings can still be persisted, so this pass is best-effort
/// redaction of server-supplied field names, never a cryptographic guarantee.
fn is_secret_profile_key(key: &str) -> bool {
    let folded: String = key
        .chars()
        .filter(|character| !is_key_separator(*character))
        .flat_map(char::to_lowercase)
        .collect();
    matches!(folded.as_str(), "key" | "privatekey")
}

/// Recursively remove secret key fields from a JSON value.
///
/// Only object members are removed; arrays and all other structure stay
/// intact, so the cached body remains a valid sync response. Traversing every
/// object covers profile keys, per-item keys (`ciphers[].key`), attachment keys
/// and any other nested container without maintaining a list of container
/// names (which a server-side rename could bypass).
fn redact_secret_keys(value: &mut serde_json::Value) {
    match value {
        serde_json::Value::Object(object) => {
            object.retain(|key, _| !is_secret_profile_key(key));
            for child in object.values_mut() {
                redact_secret_keys(child);
            }
        }
        serde_json::Value::Array(items) => {
            for item in items {
                redact_secret_keys(item);
            }
        }
        _ => {}
    }
}

/// Remove key material from a raw sync body, keeping the rest of the
/// encrypted ciphers and folders intact.
///
/// The walk is recursive and case-insensitive: a Vaultwarden body that uses
/// `Profile` / `Key`, a second crafted `profile` object, and per-item keys on
/// ciphers or folders must not smuggle key material past the redactor and onto
/// disk. Once an item's key is gone, offline decryption of that specific item
/// fails (the health layer reports it as uninspectable), which is the intended
/// trade-off: the live `Session` supplies the protected key at unlock time.
fn redact_profile_keys(body: &[u8]) -> Result<Vec<u8>, SyncCacheError> {
    let mut value: serde_json::Value = serde_json::from_slice(body)
        .map_err(|error| SyncCacheError::CacheRedact(crate::error::BoxedCause::new(error)))?;
    redact_secret_keys(&mut value);
    serde_json::to_vec(&value)
        .map_err(|error| SyncCacheError::CacheSerialize(crate::error::BoxedCause::new(error)))
}

/// The default cache file path.
///
/// The sync cache is disposable (it can be rebuilt from the server), so it
/// belongs under the platform cache directory rather than the config
/// directory. On Linux this is
/// `$XDG_CACHE_HOME/bitwarden-gpui-poc/sync-cache.json`, falling back to
/// `$HOME/.cache/bitwarden-gpui-poc/sync-cache.json` when `XDG_CACHE_HOME`
/// is unset. All new writes must use this path (see [`save_default`]).
pub fn default_path() -> Option<PathBuf> {
    dirs::cache_dir().map(|dir| dir.join("bitwarden-gpui-poc").join("sync-cache.json"))
}

/// The legacy cache path under the config directory, kept **read-only**.
///
/// Older releases stored the sync cache in `dirs::config_dir()`. A file left
/// there by such a release is still readable through [`load_default`] and
/// [`load_with_fallback`], so upgrading does not lose the offline cache. It
/// is never written to again: the legacy file is left untouched, and the next
/// write goes to [`default_path`] (see [`save_default`]), which then takes
/// precedence on subsequent reads. No automatic copy/move is performed on
/// read, so loading a cache has no filesystem side effects.
pub fn legacy_path() -> Option<PathBuf> {
    dirs::config_dir().map(|dir| dir.join("bitwarden-gpui-poc").join("sync-cache.json"))
}

/// Read a cache from `primary`, falling back to `fallback` only when the
/// primary file does not exist.
///
/// This is the read side of the cache-directory migration: the fallback is
/// purely for backward compatibility and is never copied, moved or rewritten.
/// A primary file that exists but is unreadable, malformed or outdated is
/// reported as-is instead of silently falling back to potentially stale
/// legacy data.
///
/// # Errors
///
/// [`CacheLoadError`] when neither location holds a usable cache.
pub fn load_with_fallback(
    primary: impl AsRef<std::path::Path>,
    fallback: impl AsRef<std::path::Path>,
) -> Result<SyncCache, CacheLoadError> {
    match load_detailed(primary) {
        Ok(cache) => Ok(cache),
        Err(CacheLoadError::NotFound) => load_detailed(fallback),
        Err(error) => Err(error),
    }
}

/// Read the cache from [`default_path`], falling back to the read-only
/// [`legacy_path`] when no cache-dir file exists yet.
///
/// This is the loader used by [`cached_sync_for_detailed`], so the offline
/// restore path also accepts a cache left in the legacy config directory.
/// The fallback is a pure read: no copy, move or rewrite is performed, and a
/// primary file that exists but is unreadable/stale never falls back.
///
/// # Errors
///
/// [`CacheLoadError`] when no usable cache exists, or when no platform
/// cache/config directory is available at all.
pub fn load_default() -> Result<SyncCache, CacheLoadError> {
    load_from_paths(default_path(), legacy_path())
}

/// Resolve the four location combinations of [`load_default`] without touching
/// the process-global XDG/HOME environment.
///
/// `dirs` falls back to the passwd database when `HOME` is unset, so a test
/// cannot reliably force `default_path()` / `legacy_path()` to return `None`
/// by editing environment variables. Keeping the branch on plain `Option`s
/// makes every combination directly testable.
fn load_from_paths(
    primary: Option<PathBuf>,
    fallback: Option<PathBuf>,
) -> Result<SyncCache, CacheLoadError> {
    match (primary, fallback) {
        (Some(primary), Some(fallback)) => load_with_fallback(primary, fallback),
        (Some(primary), None) => load_detailed(primary),
        (None, Some(fallback)) => load_detailed(fallback),
        (None, None) => Err(CacheLoadError::NotFound),
    }
}

/// Why a cache entry could not be loaded.
///
/// Alias of [`AppError`](crate::error::AppError); read and parse failures keep
/// the original `std::io::Error` / `serde_json::Error` in `Error::source()`.
pub type CacheLoadError = crate::error::AppError;

/// Read at most `limit + 1` bytes, rejecting anything larger.
///
/// The extra byte is what makes the post-`metadata` check effective against a
/// file that grows between the two reads (TOCTOU): the caller's earlier
/// `metadata.len()` check is only an optimization, not the security boundary.
fn read_bounded<R: Read>(reader: &mut R, limit: u64) -> Result<Vec<u8>, CacheLoadError> {
    let mut contents = Vec::new();
    reader
        .take(limit.saturating_add(1))
        .read_to_end(&mut contents)
        .map_err(|error| CacheLoadError::ReadFailedCause(crate::error::BoxedCause::new(error)))?;
    if contents.len() as u64 > limit {
        return Err(CacheLoadError::CacheTooLarge);
    }
    Ok(contents)
}

/// Read a cache entry, distinguishing missing, unreadable, malformed and
/// outdated files.
///
/// On Unix a file with group/other read or write bits is refused as unreadable:
/// the encrypted body must stay owner-only, matching the `private_file` policy
/// that every write applies. The size cap is checked first so an oversized
/// file keeps its `CacheTooLarge` classification. Known constraint: this
/// permission gate is `#[cfg(unix)]`; Windows has no equivalent read-side
/// check, and the writer grants no restrictive Windows ACL either (see the
/// module docs).
///
/// Special files are rejected before opening: `path` must name a regular
/// file (checked via `symlink_metadata`), so a FIFO cannot block the open.
/// A race that swaps the path after this check remains possible.
///
/// # Errors
///
/// [`CacheLoadError`] when the file cannot be used as a cache.
pub fn load_detailed(path: impl AsRef<std::path::Path>) -> Result<SyncCache, CacheLoadError> {
    match std::fs::symlink_metadata(path.as_ref()) {
        Ok(md) if md.is_file() => {}
        Ok(_) => {
            return Err(CacheLoadError::ReadFailedCause(
                crate::error::BoxedCause::new(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "cache path is not a regular file",
                )),
            ));
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Err(CacheLoadError::NotFound);
        }
        Err(error) => {
            return Err(CacheLoadError::ReadFailedCause(
                crate::error::BoxedCause::new(error),
            ));
        }
    }
    let mut file = std::fs::File::open(path).map_err(|error| {
        if error.kind() == std::io::ErrorKind::NotFound {
            CacheLoadError::NotFound
        } else {
            CacheLoadError::ReadFailedCause(crate::error::BoxedCause::new(error))
        }
    })?;
    let metadata = file
        .metadata()
        .map_err(|error| CacheLoadError::ReadFailedCause(crate::error::BoxedCause::new(error)))?;
    if !metadata.is_file() {
        return Err(CacheLoadError::ReadFailedCause(
            crate::error::BoxedCause::new(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "cache path is not a regular file",
            )),
        ));
    }
    if metadata.len() > MAX_CACHE_BYTES {
        return Err(CacheLoadError::CacheTooLarge);
    }
    // `write_private` creates cache files with 0600. A wider mode means the
    // file was written by an older build or provisioned out of band, so it is
    // not trusted with the encrypted body. `#[cfg(unix)]` keeps the check
    // portable: platforms without Unix permission bits skip it entirely.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = metadata.permissions().mode();
        if mode & 0o066 != 0 {
            // `PermissionsExt::mode()` includes the file-type bits (0o100000
            // for a regular file). Keep only the permission bits so the detail
            // text shows the familiar `0644` form. Both values are structured
            // fields now: no Japanese wording has to be parsed to classify the
            // failure, and `AppError::clone()` cannot flatten them into text.
            let permission_bits = mode & 0o7777;
            return Err(CacheLoadError::CacheInsecureMode {
                actual_mode: permission_bits,
                expected_mode: EXPECTED_CACHE_MODE,
            });
        }
    }
    // Read one byte past the limit so a file that grew after `metadata` is
    // still rejected without loading an unbounded body.
    let contents = read_bounded(&mut file, MAX_CACHE_BYTES)?;
    let cache: SyncCache = serde_json::from_slice(&contents)
        .map_err(|error| CacheLoadError::ParseFailedCause(crate::error::BoxedCause::new(error)))?;
    if cache.body.len() > MAX_CACHE_BODY_BYTES {
        return Err(CacheLoadError::CacheTooLarge);
    }
    if cache.version != SyncCache::VERSION {
        return Err(CacheLoadError::VersionMismatch);
    }
    Ok(cache)
}

/// Read a cache entry, returning `None` when missing or unreadable.
pub fn load(path: impl AsRef<std::path::Path>) -> Option<SyncCache> {
    load_detailed(path).ok()
}

/// Write a cache entry to an explicit path.
///
/// Callers should pass [`default_path`] (or use [`save_default`]) so that new
/// data is written under the cache directory. [`legacy_path`] must never be
/// used for writes: an old config-dir file is left in place and simply stops
/// being read once a cache-dir file exists.
///
/// A body larger than [`MAX_CACHE_BODY_BYTES`] is refused before any file is
/// touched, mirroring the read-side check in [`load_detailed`]: writing a body
/// this build would immediately reject on load can only waste disk space and
/// hide a runaway sync response. `save_default` inherits the same guard via
/// `save_to_path`.
///
/// Known constraint: the pretty-printed byte array expands far more than the
/// compact estimate at [`MAX_CACHE_BYTES`]. A body at [`MAX_CACHE_BODY_BYTES`]
/// passes this write-side guard, yet the resulting file can be refused by
/// [`load_detailed`] with `CacheTooLarge`: see the note on [`MAX_CACHE_BYTES`].
///
/// The write boundary also applies the same `redact_profile_keys` pass as
/// [`SyncCache::from_body`]. Callers may build a [`SyncCache`] by hand (there is
/// no production writer yet), so a key-bearing body would otherwise reach the
/// disk even though the constructor would have stripped it. `save` takes
/// `&SyncCache`: the caller's in-memory value is left untouched and only the
/// serialized copy is sanitized. A body that cannot be redacted (not valid
/// JSON) is refused instead of being written with unknown contents.
///
/// `created_at` contract: `save` **preserves** the value on `cache`; it does
/// not refresh the capture time. The sanitized copy is built with
/// `..cache.clone()`, so re-writing an old body keeps its old timestamp and
/// [`cached_sync_for_detailed`] still applies the original expiry window. Only
/// [`SyncCache::from_body`] stamps a fresh capture time; callers that need one
/// must rebuild the cache from a fresh body first. This avoids silently
/// extending the offline window on every write.
///
/// Credential contract: `save` redacts key material in the *body*, but it
/// serializes [`SyncCache::server_url`] verbatim. If that URL carries userinfo
/// (`https://user:pass@host`) or a secret query parameter, those credentials
/// are written to the cache file in cleartext. The owner-only file mode limits
/// readers but does not remove the secret from the file; callers must not pass
/// credential-bearing URLs to [`SyncCache::from_body`] or a hand-built cache.
///
/// # Errors
///
/// Returns `std::io::Error` on filesystem or serialization failure, with
/// [`std::io::ErrorKind::InvalidInput`] when the body exceeds
/// [`MAX_CACHE_BODY_BYTES`] and [`std::io::ErrorKind::InvalidData`] when the
/// body cannot be redacted.
pub fn save(path: impl AsRef<std::path::Path>, cache: &SyncCache) -> Result<(), std::io::Error> {
    if cache.body.len() > MAX_CACHE_BODY_BYTES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!(
                "cache body of {} bytes exceeds MAX_CACHE_BODY_BYTES ({})",
                cache.body.len(),
                MAX_CACHE_BODY_BYTES
            ),
        ));
    }
    let body = redact_profile_keys(&cache.body)
        .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidData, error))?;
    let sanitized = SyncCache {
        body,
        ..cache.clone()
    };
    let path = path.as_ref();
    let contents = serde_json::to_vec(&sanitized)?;
    crate::private_file::write_private(path, &contents)
}

/// Write a cache entry to [`default_path`] only.
///
/// This never creates or updates [`legacy_path`], enforcing the migration
/// policy: existing config-dir caches remain readable, but all new writes go
/// exclusively under the cache directory.
///
/// # Errors
///
/// Returns `std::io::Error` when no platform cache directory is available,
/// or on a filesystem/serialization failure.
pub fn save_default(cache: &SyncCache) -> Result<(), std::io::Error> {
    save_to_path(default_path(), cache)
}

/// Write through a resolved optional default path.
///
/// Keeping the "no platform cache directory" branch on a plain `Option`
/// mirrors `load_from_paths`: the real XDG/HOME environment cannot reliably be
/// changed inside a test, but the branch can be exercised directly with
/// `None`. Every filesystem failure still propagates through [`save`].
fn save_to_path(path: Option<PathBuf>, cache: &SyncCache) -> Result<(), std::io::Error> {
    let path = path.ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "no platform cache directory available",
        )
    })?;
    save(path, cache)
}

/// Compare two stored/supplied server URLs after authority-only normalization.
///
/// [`url::Url`] already lowercases the host, drops a port equal to the
/// scheme's default, and canonicalizes an empty path to the root `/`, so
/// `https://HOST:443/` and `https://host` name one server. Everything else is
/// significant and compared byte-for-byte: scheme, userinfo, path, query and
/// fragment must match exactly. In particular a trailing slash inside a path
/// (`/path/` vs `/path`) or a query (`?next=/` vs `?next=`) is **not** ignored,
/// so a cache carrying credentials or a query secret is never accepted for a
/// different URL. Unparseable input falls back to an exact byte comparison — a
/// hand-built cache cannot gain a looser match by failing to parse.
///
/// This is a comparison-only normalization: [`SyncCache::server_url`] is kept
/// verbatim on disk, preserving the credential-persistence contract.
fn server_urls_match(cached: &str, supplied: &str) -> bool {
    match (url::Url::parse(cached), url::Url::parse(supplied)) {
        (Ok(left), Ok(right)) => normalized_server_url(&left) == normalized_server_url(&right),
        _ => cached == supplied,
    }
}

/// Serialized URL used as the comparison key for [`server_urls_match`].
///
/// The parser has already normalized the authority (lowercase host, default
/// port removed, empty path canonicalized to `/`). Returning `as_str()`
/// unchanged keeps the path, query and fragment — including their trailing
/// slashes — significant. Trimming the whole serialized string used to make
/// distinct endpoints (`?next=/` vs `?next=`) compare equal.
fn normalized_server_url(url: &url::Url) -> &str {
    url.as_str()
}

/// Load the encrypted cache for a best-effort offline restore.
///
/// The auth layer calls this when `/api/sync` fails but the API-key login has
/// already succeeded. Both the server URL and the caller's `user_id` must
/// match: a cache left by a different account on the same server is rejected
/// with [`SyncCacheError::UserMismatch`] instead of being restored. The id is
/// derived from the personal API key's `client_id` (`user.<uuid>`), which is
/// the trusted account identifier available on a failed-sync path; a plain
/// `client_id` without that prefix fails closed. An empty id on either side is
/// likewise rejected. [`validate`] applies the same comparisons to a held cache.
///
/// After parsing, the body's `Profile.Id` is compared with the envelope
/// `user_id` as well: a hand-edited cache whose envelope claims one account
/// while its body belongs to another is refused with
/// [`SyncCacheError::UserMismatch`]. The envelope alone is not proof of
/// ownership. A body without that field fails closed too — either its parse
/// fails or the resulting id cannot match a non-empty envelope.
///
/// Key material is never taken from the cache — its
/// `profile.key` / `privateKey` are stripped by [`SyncCache::from_body`] and
/// the live `Session` supplies the protected key at unlock time. A key change
/// since the cache was written can therefore leave cached items undecryptable.
///
/// The server comparison uses `server_urls_match`, so equivalent spellings
/// of one server (host casing, an explicit scheme-default port, a root-only
/// trailing slash) restore the same entry while a different scheme, userinfo,
/// path or query — including its trailing slash — is still refused.
///
/// Returns the classified failure so the caller can tell a missing cache from
/// a corrupt or outdated one instead of collapsing every case into `None`.
///
/// # Errors
///
/// [`SyncCacheError::NotFound`] when no cache file exists,
/// [`SyncCacheError::ReadFailedCause`] when it cannot be read,
/// [`SyncCacheError::ParseFailedCause`] / [`SyncCacheError::CacheParse`] when
/// the stored body is invalid, [`SyncCacheError::VersionMismatch`] when the
/// format changed, [`SyncCacheError::ServerMismatch`] when it belongs to
/// another server, [`SyncCacheError::UserMismatch`] when it belongs to another
/// account, and [`SyncCacheError::CacheRedact`] /
/// [`SyncCacheError::CacheSerialize`] when sanitizing the body fails.
pub fn cached_sync_for_detailed(
    server_url: &str,
    user_id: &str,
) -> Result<openwarden::SyncData, SyncCacheError> {
    let cache = load_default()?;
    if !server_urls_match(&cache.server_url, server_url) {
        return Err(SyncCacheError::ServerMismatch);
    }
    if !account_ids_match(&cache.user_id, user_id) {
        return Err(SyncCacheError::UserMismatch);
    }
    let now = i64::try_from(crate::totp::now_unix()).unwrap_or(i64::MAX);
    if is_cache_expired(cache.created_at, now) {
        return Err(SyncCacheError::CacheExpired);
    }
    let sync = cache.sync()?;
    if !account_ids_match(&cache.user_id, sync.user_id()) {
        return Err(SyncCacheError::UserMismatch);
    }
    Ok(sync)
}

/// Best-effort wrapper around [`cached_sync_for_detailed`] for callers that
/// only need to know whether a usable cache was found. Both the server URL and
/// the account id are checked by the detailed entry point.
pub fn cached_sync_for(server_url: &str, user_id: &str) -> Option<openwarden::SyncData> {
    cached_sync_for_detailed(server_url, user_id).ok()
}

/// Validate the parts of a cache that do not need a filesystem read.
///
/// Both the server URL (via `server_urls_match`) and `user_id` are compared
/// with the stored values, and the parsed body's `Profile.Id` is checked
/// against the envelope `user_id`, matching [`cached_sync_for_detailed`] so a
/// caller that already holds a cache cannot accept another account's entry by
/// skipping the restore path.
/// The auth layer supplies the id derived from the personal API key's
/// `client_id`; callers without a trusted id must not use this helper. Empty
/// ids are rejected on both sides, so two blanks never match.
///
/// Unlike [`cached_sync_for_detailed`], this helper deliberately does **not**
/// apply the [`MAX_CACHE_AGE_SECS`] expiry window: it checks an object the
/// caller already holds and never consults the clock. An outdated cache can
/// therefore pass `validate` while the restore path rejects it with
/// [`SyncCacheError::CacheExpired`] (see
/// `validate_does_not_apply_the_restore_expiry_window`). Callers that need
/// the restore's freshness guarantee must check `is_cache_expired` on
/// `cache.created_at` themselves.
///
/// # Errors
///
/// [`SyncCacheError::ServerMismatch`] when the server differs,
/// [`SyncCacheError::UserMismatch`] when the account differs, or a parse error
/// when the body cannot be read back.
pub fn validate(cache: &SyncCache, user_id: &str, server_url: &str) -> Result<(), SyncCacheError> {
    if !server_urls_match(&cache.server_url, server_url) {
        return Err(SyncCacheError::ServerMismatch);
    }
    if !account_ids_match(&cache.user_id, user_id) {
        return Err(SyncCacheError::UserMismatch);
    }
    let sync = cache.sync()?;
    if !account_ids_match(&cache.user_id, sync.user_id()) {
        return Err(SyncCacheError::UserMismatch);
    }
    Ok(())
}

/// Whether `cached` and `supplied` name the same, real account.
///
/// An empty id is never a valid account id: two empty strings compare equal,
/// so a cache whose envelope and body both carry an empty id would otherwise
/// pass the account checks on both the restore and the validate paths
/// (fail-open). Requiring both sides to be non-empty makes those paths fail
/// closed when the caller has no trusted account id.
fn account_ids_match(cached: &str, supplied: &str) -> bool {
    !cached.is_empty() && !supplied.is_empty() && cached == supplied
}

#[cfg(test)]
#[path = "cache_tests/mod.rs"]
mod tests;
