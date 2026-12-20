//! Persistent settings: server URL, email, generator defaults, thresholds and
//! the installation's stable device identifier.
//!
//! The PoC stores settings in JSON under the user's config directory. No
//! secrets are persisted here: master passwords and keys live only in memory.
//!
//! The file carries a [`CURRENT_SCHEMA_VERSION`] marker. Files that predate
//! the marker (missing field) are kept as [`LEGACY_SCHEMA_VERSION`] and never
//! silently promoted to the current version: they remain compatible field by
//! field, but the loaded struct reports the legacy marker until it is written
//! back. An explicit `0` — including the integral float spelling `0.0` — is
//! the legacy marker, not a claim to be current. A *newer* version is never
//! trusted: the whole file is discarded in
//! favour of defaults because its field meanings may differ. The only field
//! rescued from such a file is a valid `device_id`, which is an opaque local
//! identifier whose meaning cannot change with the schema.
//!
//! # Known constraints (test seams)
//!
//! Neither the file I/O nor the OS random source has an injected seam on any
//! public path here. `read_bounded_settings_text` opens the path through
//! `std::fs` directly, and [`generate_device_id`] calls `getrandom`
//! directly. Tests therefore exercise the classification through real
//! temporary files and assert the structural shape of generated identifiers;
//! they cannot inject a failing reader or a failing RNG.
//!
//! This is a scope choice, not an API constraint: a private helper can be
//! extracted for each source (for example `read_bounded_settings_text_with`
//! taking a reader factory, or `generate_device_id_with` taking a fill
//! closure) while [`Settings::load_detailed`], [`load_advisories`],
//! `file_schema_version` and [`Settings::ensure_device_id`] keep their
//! public signatures. No test-only feature in `Cargo.toml` is needed either,
//! because the seam can stay private to this module's test harness. That
//! refactor is outside this module's change scope; the two limits are recorded
//! here so a reader does not mistake the test coverage for a proof of those
//! failure branches.
//!
//! # Known constraint: direct dependency on `health::Thresholds`
//!
//! [`Settings`] stores `thresholds: Thresholds` by value,
//! [`Settings::sanitized`] clamps `weak_bits` / `stale_days`, and
//! `Settings::parse_settings` repairs the nested object through
//! `tolerant_struct::<Thresholds>`. That is a direct dependency from the
//! persistence layer on the audit layer: the opposite direction from
//! dependency inversion, where settings would own a neutral DTO/port and
//! `health` would depend on it.
//!
//! This inversion is a known, accepted PoC constraint rather than an
//! overlooked boundary. The persisted JSON shape *is* the audit's `Thresholds`
//! shape, the clamp bounds come from the shared `crate::limits` constants,
//! and introducing a DTO/trait seam would change the serde contract and every
//! call site that reads `settings.thresholds`. There is no injected seam for
//! the type here, so this note records the constraint instead of implying a
//! layer boundary that does not exist.
//!
//! # Known constraint: direct dependency on the generator types
//!
//! [`Settings`] also stores `password_generator: PasswordSettings` and
//! `passphrase_generator: PassphraseSettings` by value. The persistence layer
//! repairs both nested objects through `tolerant_struct::<PasswordSettings>`
//! and `tolerant_struct::<PassphraseSettings>`, and [`Settings::sanitized`]
//! clamps `password_generator.length` and `passphrase_generator.words` against
//! the shared `crate::limits` constants. That is a second direct dependency
//! from persistence toward the generator layer, mirroring the `Thresholds`
//! inversion recorded above: the opposite direction from dependency inversion,
//! where settings would own neutral DTOs/ports and `generator` would depend on
//! them.
//!
//! This is an accepted PoC constraint too. The persisted JSON shape *is* the
//! generators' settings shape, and introducing DTO/trait seams would change the
//! serde contract and every call site that reads `settings.password_generator`
//! or `settings.passphrase_generator`. No seam is injected for either type; the
//! per-field fallback tests in `settings_tests.rs` pin the current shape rather
//! than implying a layer boundary that does not exist.
//!
//! # Known constraint: two independent reads on the load/advisory path
//!
//! [`Settings::load_detailed`] reads and parses the file once, while
//! `load_advisories` (and `file_schema_version`) re-open and re-read the same
//! path through `read_settings_json`. Both go through the bounded reader, but
//! there is no shared snapshot, generation counter or file handle: a writer
//! that replaces the file in between can make the advisories describe a
//! different generation than the struct that was loaded. This is accepted in
//! this single-process PoC, where the UI loads and asks for advisories in the
//! same user action and no concurrent writer is expected. A caller must not
//! treat an advisory as a guarantee about its in-memory [`Settings`] instance.
//!
//! # Known constraint: check-then-act in the schema guard
//!
//! [`Settings::save`] and [`Settings::save_device_id_only`] first call
//! `file_schema_version` and abort when the file on disk carries a future
//! marker, then later call `crate::private_file::write_private`. The guard and
//! the write are separate filesystem operations with no lock or compare-and-
//! swap, so a concurrent writer can replace the file (even with a future-
//! schema file) between them and the write uses the stale verdict. No atomic
//! replacement protocol is in place. This is recorded rather than fixed: the
//! PoC has one writer process, and the guard protects an unsuspecting file
//! from this build rather than arbitrating between concurrent writers.

mod persistence;

#[cfg(test)]
pub(crate) use persistence::KNOWN;
#[cfg(test)]
use persistence::{
    file_schema_version, same_json_type, schema_version_of, tolerant_struct, version_from_float,
};
pub use persistence::{generate_device_id, is_valid_device_id, load_advisories};

use serde::{Deserialize, Serialize};

use crate::error::AppError;
use crate::generator::{PassphraseSettings, PasswordSettings};
use crate::health::Thresholds;
use crate::limits::{
    has_format_character, truncate_to_limit, DEFAULT_CLIPBOARD_RESTORE_SECONDS,
    DEFAULT_IDLE_LOCK_SECONDS, MAX_CLIPBOARD_RESTORE_SECONDS, MAX_EMAIL_LEN, MAX_IDLE_LOCK_SECONDS,
    MAX_LOGIN_TIMEOUT_SECONDS, MAX_PASSPHRASE_SEPARATOR_LEN, MAX_PASSPHRASE_WORDS,
    MAX_PASSWORD_LENGTH, MAX_SERVER_URL_LEN, MAX_STALE_DAYS, MAX_WEAK_BITS,
    MIN_CLIPBOARD_RESTORE_SECONDS, MIN_IDLE_LOCK_SECONDS, MIN_LOGIN_TIMEOUT_SECONDS,
    MIN_PASSPHRASE_WORDS, MIN_PASSWORD_LENGTH, MIN_STALE_DAYS, MIN_WEAK_BITS,
};

/// Leading zero-width code points that may be stripped from a pasted email.
///
/// The generic Unicode `Cf` set lives in `crate::limits`; only this narrow
/// `U+200B..=U+200F` run is treated as a removable prefix. Keeping the two
/// bounds together means the UI input path and `Settings::sanitized()` cannot
/// drift apart when the policy is revised.
const LEADING_ZERO_WIDTH_FIRST: char = '\u{200b}';
const LEADING_ZERO_WIDTH_LAST: char = '\u{200f}';

/// Whether `ch` belongs to the removable leading zero-width run.
fn is_leading_zero_width(ch: char) -> bool {
    (LEADING_ZERO_WIDTH_FIRST..=LEADING_ZERO_WIDTH_LAST).contains(&ch)
}

/// Maximum accepted size of `settings.json` (1 MiB). Anything larger is
/// rejected before parsing so a truncated/garbled file cannot consume memory
/// or hide a single bad field behind a flood of data.
pub const MAX_SETTINGS_BYTES: u64 = 1024 * 1024;

/// Schema version written to every settings file produced by this build.
///
/// Bump this when the meaning or shape of a field changes incompatibly.
/// Values `0..=CURRENT_SCHEMA_VERSION` are accepted (0 covers legacy files
/// that used 0 explicitly); anything larger is rejected as unknown, regardless
/// of the JSON type used to encode it.
pub const CURRENT_SCHEMA_VERSION: u32 = 1;

/// Marker for files written before `schema_version` existed, for files whose
/// marker has the wrong type, and for an explicit `0` (including `0.0`).
/// Their known fields stay usable, but the value is not promoted to
/// [`CURRENT_SCHEMA_VERSION`] until the next save.
pub const LEGACY_SCHEMA_VERSION: u32 = 0;

/// Top-level settings object.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    /// Schema version of the file this struct came from.
    ///
    /// Missing or wrongly typed in legacy files: serde's container-level
    /// `#[serde(default)]` first fills it with [`CURRENT_SCHEMA_VERSION`], and
    /// `parse_settings` then explicitly rewrites it to
    /// [`LEGACY_SCHEMA_VERSION`] so a legacy file is not reported as current.
    pub schema_version: u32,
    /// Server URL (Bitwarden or Vaultwarden).
    pub server_url: String,
    /// Last-used email address.
    pub email: String,
    /// Stable per-installation device identifier sent on login and resync.
    ///
    /// A pristine in-memory `Settings` has an empty value; [`Self::ensure_device_id`]
    /// fills it from the OS CSPRNG on first use and persists it so later
    /// launches and resync attempts reuse the same identifier.
    pub device_id: String,
    /// Default password generator settings.
    pub password_generator: PasswordSettings,
    /// Default passphrase generator settings.
    pub passphrase_generator: PassphraseSettings,
    /// Vault-health thresholds.
    pub thresholds: Thresholds,
    /// Seconds of inactivity before the vault auto-locks.
    pub idle_lock_seconds: u64,
    /// Time budget for a real login attempt.
    pub login_timeout_seconds: u64,
    /// Seconds before a copied secret is restored to the clipboard.
    pub clipboard_restore_seconds: u64,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            schema_version: CURRENT_SCHEMA_VERSION,
            server_url: "https://vault.bitwarden.com".to_string(),
            email: String::new(),
            // Deliberately empty: generation is an explicit, fallible step so
            // `Default` stays deterministic for the tolerance pass and tests.
            device_id: String::new(),
            password_generator: PasswordSettings::default(),
            passphrase_generator: PassphraseSettings::default(),
            thresholds: Thresholds::default(),
            idle_lock_seconds: DEFAULT_IDLE_LOCK_SECONDS,
            login_timeout_seconds: crate::limits::DEFAULT_LOGIN_TIMEOUT.as_secs(),
            clipboard_restore_seconds: DEFAULT_CLIPBOARD_RESTORE_SECONDS,
        }
    }
}

/// A settings field that is also editable from the lock screen.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SharedSettingsField {
    /// Server URL.
    ServerUrl,
    /// Account email.
    Email,
}

/// Apply the email `Cf` policy shared by the UI input path and `sanitized()`.
///
/// A leading run of zero-width characters (U+200B..U+200F) is common when
/// pasting from a web form: strip it and keep the rest of the address. Every
/// code point in that range is accepted as the first character, including
/// U+200C (ZWNJ) and U+200D (ZWJ); any other format character (a bidi
/// override, a soft hyphen anywhere, a zero-width character after the first
/// non-zero-width character) rejects the whole value. `None` therefore means
/// "reject wholesale", and the caller either drops the pasted chunk or clears
/// the stored email.
fn normalize_email_text(text: &str) -> Option<String> {
    let only_leading_zero_width = text.chars().next().is_some_and(is_leading_zero_width)
        && text
            .chars()
            .skip_while(|ch| is_leading_zero_width(*ch))
            .all(|ch| !crate::limits::is_format_character(ch));
    if !has_format_character(text) || only_leading_zero_width {
        Some(
            text.chars()
                .filter(|ch| !crate::limits::is_format_character(*ch))
                .collect(),
        )
    } else {
        None
    }
}

impl Settings {
    /// Append text to a field owned by `Settings`, from either UI path.
    ///
    /// The same caps used for the network config and for `sanitized()` apply
    /// here, so a large paste cannot grow a stored field past its limit. Like
    /// `AuthState::push_text`, excess input is dropped rather than reported as
    /// an error, and truncation happens on a UTF-8 character boundary.
    ///
    /// Email input additionally drops Unicode `Cf` (format) characters from the
    /// appended text. `valid_email` rejects them at login time, so accepting
    /// them here would persist an address that can never pass validation — a
    /// silent mismatch between the stored settings and the login form. Keeping
    /// the filter at the input source (rather than only in `valid_email`) also
    /// covers IME/paste paths that type invisible zero-width or bidi controls.
    /// Other fields are unaffected: format characters in a server URL are not
    /// subject to the email structural check.
    pub fn push_shared_text(&mut self, field: SharedSettingsField, text: &str) {
        match field {
            SharedSettingsField::ServerUrl => {
                self.server_url.push_str(text);
                truncate_to_limit(&mut self.server_url, MAX_SERVER_URL_LEN);
            }
            SharedSettingsField::Email => {
                // Share the exact normalization policy with `sanitized()` so a
                // hand-edited settings file cannot reintroduce `Cf` characters
                // that the UI input path would have rejected or stripped.
                if let Some(filtered) = normalize_email_text(text) {
                    self.email.push_str(&filtered);
                }
                truncate_to_limit(&mut self.email, MAX_EMAIL_LEN);
            }
        }
    }

    /// Remove the last character from a field owned by `Settings`.
    pub fn pop_shared_char(&mut self, field: SharedSettingsField) {
        match field {
            SharedSettingsField::ServerUrl => {
                self.server_url.pop();
            }
            SharedSettingsField::Email => {
                self.email.pop();
            }
        }
    }
}

/// Why settings could not be loaded.
///
/// Kept as its own type so the UI's `&'static str` status messages stay valid.
/// Read and parse failures originate as [`AppError`] with a retained cause, but
/// converting them to `SettingsLoadError` drops that cause: this type has no
/// `source()` chain. Diagnostics beyond the status text are only available
/// while the failure is still an `AppError`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SettingsLoadError {
    /// The file does not exist yet; defaults are expected on first launch.
    NotFound,
    /// The file exists but could not be read.
    ReadFailed,
    /// The file exists but is not valid settings JSON.
    ParseFailed,
    /// The file is larger than [`MAX_SETTINGS_BYTES`].
    TooLarge,
    /// A failure from another layer that this small enum cannot describe.
    Other(&'static str),
}

impl SettingsLoadError {
    /// A message for the UI status bar.
    pub const fn message(&self) -> &'static str {
        match self {
            Self::NotFound => "設定ファイルが未作成です（既定値を使用）",
            Self::ReadFailed => "設定ファイルを読み込めません（既定値を使用）",
            Self::ParseFailed => "設定ファイルが破損しています（既定値を使用）",
            Self::TooLarge => "設定ファイルがサイズ上限（1 MiB）を超えています（既定値を使用）",
            Self::Other(text) => text,
        }
    }
}

impl core::fmt::Display for SettingsLoadError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.message())
    }
}

impl std::error::Error for SettingsLoadError {}

impl From<SettingsLoadError> for AppError {
    fn from(error: SettingsLoadError) -> Self {
        match error {
            SettingsLoadError::NotFound => Self::NotFound,
            SettingsLoadError::ReadFailed => Self::ReadFailed,
            SettingsLoadError::ParseFailed => Self::ParseFailed,
            SettingsLoadError::TooLarge => Self::TooLarge,
            SettingsLoadError::Other(text) => Self::Other(text.to_string()),
        }
    }
}

impl From<AppError> for SettingsLoadError {
    fn from(error: AppError) -> Self {
        match error {
            AppError::NotFound => SettingsLoadError::NotFound,
            AppError::ReadFailed | AppError::ReadFailedCause(_) => SettingsLoadError::ReadFailed,
            AppError::ParseFailed | AppError::ParseFailedCause(_) => SettingsLoadError::ParseFailed,
            AppError::TooLarge => SettingsLoadError::TooLarge,
            _ => SettingsLoadError::Other(crate::error::OTHER_ERROR_MESSAGE),
        }
    }
}

impl core::fmt::Debug for Settings {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Settings")
            .field("schema_version", &self.schema_version)
            // A server URL is credential-bearing: `https://user:pass@host` and
            // `...?token=...` are both valid inputs. The cache layer's
            // `mask_url_secrets` establishes the policy that embedded
            // credentials never reach a log line; here the whole value is
            // replaced so even a plain default URL is not rendered verbatim.
            // The empty case stays empty, matching the email field below.
            .field(
                "server_url",
                &if self.server_url.is_empty() {
                    ""
                } else {
                    "[redacted]"
                },
            )
            .field(
                "email",
                &if self.email.is_empty() {
                    ""
                } else {
                    "[redacted]"
                },
            )
            .field("device_id", &self.device_id)
            .field("password_generator", &self.password_generator)
            .field("passphrase_generator", &self.passphrase_generator)
            .field("thresholds", &self.thresholds)
            .field("idle_lock_seconds", &self.idle_lock_seconds)
            .field("login_timeout_seconds", &self.login_timeout_seconds)
            .field("clipboard_restore_seconds", &self.clipboard_restore_seconds)
            .finish()
    }
}

impl Settings {
    /// Clamp editable fields to safe ranges before persisting or applying
    /// them. Bounds match the UI adjusters: 1..=60 minutes for idle lock,
    /// 1..=3600 seconds for login/clipboard delays, 4..=128 characters and
    /// 2..=20 words for the generators, 1..=200 bits / 1..=3650 days for the
    /// audit thresholds. The same auth caps apply to `server_url` and `email`,
    /// reusing the constants from `crate::limits` so the stored value and the
    /// effective (clamped) login config cannot diverge.
    ///
    /// `passphrase_generator.separator` is a free-form string but is capped at
    /// `MAX_PASSPHRASE_SEPARATOR_LEN` characters. The cap is applied here, so
    /// both `load_detailed` and `save` persist the clamped value; the original
    /// struct is never mutated.
    ///
    /// Known constraint: within that cap the separator is still free-form, so
    /// a single alphanumeric character (e.g. `x`) is accepted here
    /// and by the generator (`generator.rs:129,169`). The health audit's
    /// passphrase recognizer only handles a repeated *non*-alphanumeric
    /// separator or no separator at all, so such a passphrase falls back to
    /// the character-pool estimate and can be scored far above its real
    /// word-list entropy. This carries the same regression risk as the
    /// multiple-character-separator case and is deliberately left unchanged:
    /// rejecting or rewriting the separator would be a behaviour change
    /// outside this module's scope. Callers that must avoid the overestimate
    /// should keep the separator non-alphanumeric (the default `-`) or empty.
    pub fn sanitized(&self) -> Self {
        let mut result = self.clone();
        // A hand-edited, malformed identifier must not be sent to the server,
        // so clear it and let `ensure_device_id` supply a valid one. As the
        // "# Contract change for `None`" section of `ensure_device_id`
        // documents, a supplied path generates and persists a new id, while
        // `None` reuses the process-wide `NO_PATH_DEVICE_ID` cache value.
        if !is_valid_device_id(&result.device_id) {
            result.device_id.clear();
        }
        truncate_to_limit(&mut result.server_url, MAX_SERVER_URL_LEN);
        // A hand-edited settings file can carry Unicode `Cf` characters that
        // the UI input path never accepts. Apply the same policy as
        // `push_shared_text`: strip a leading zero-width run, reject (clear)
        // any value containing other format characters. Without this, load()
        // could persist an address that `auth::valid_email` always rejects.
        if let Some(normalized) = normalize_email_text(&result.email) {
            result.email = normalized;
        } else {
            result.email.clear();
        }
        truncate_to_limit(&mut result.email, MAX_EMAIL_LEN);
        result.idle_lock_seconds = result
            .idle_lock_seconds
            .clamp(MIN_IDLE_LOCK_SECONDS, MAX_IDLE_LOCK_SECONDS);
        result.login_timeout_seconds = result
            .login_timeout_seconds
            .clamp(MIN_LOGIN_TIMEOUT_SECONDS, MAX_LOGIN_TIMEOUT_SECONDS);
        result.clipboard_restore_seconds = result
            .clipboard_restore_seconds
            .clamp(MIN_CLIPBOARD_RESTORE_SECONDS, MAX_CLIPBOARD_RESTORE_SECONDS);
        result.password_generator.length = result
            .password_generator
            .length
            .clamp(MIN_PASSWORD_LENGTH, MAX_PASSWORD_LENGTH);
        result.passphrase_generator.words = result
            .passphrase_generator
            .words
            .clamp(MIN_PASSPHRASE_WORDS, MAX_PASSPHRASE_WORDS);
        // A hand-edited file may carry an arbitrarily long separator. Truncate
        // on a character boundary so every persisted passphrase stays bounded
        // and the audit's separator scan cannot be inflated by junk.
        truncate_to_limit(
            &mut result.passphrase_generator.separator,
            MAX_PASSPHRASE_SEPARATOR_LEN,
        );
        result.thresholds.weak_bits = result
            .thresholds
            .weak_bits
            .clamp(MIN_WEAK_BITS, MAX_WEAK_BITS);
        result.thresholds.stale_days = result
            .thresholds
            .stale_days
            .clamp(MIN_STALE_DAYS, MAX_STALE_DAYS);
        result
    }
}

#[cfg(test)]
#[path = "settings_tests/mod.rs"]
mod tests;
