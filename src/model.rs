//! Vault data model: item kinds, folders, filtering, search and URI matching.
//!
//! This mirrors the shape of a Bitwarden personal vault without any network
//! access, so the UI (and the tests) can work on real data structures while
//! login/sync stay out of scope.

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

mod ssh_fingerprint;
mod unicode_normalize;
mod vault;

pub(crate) use unicode_normalize::comparison_key;
#[cfg(test)]
use vault::compare;
pub use vault::{Filter, Folder, SortKey, Vault};

/// One code point that renders nothing by itself: whitespace, Unicode `Cc`
/// (control) or `Cf` (format).
///
/// `Cc` is not whitespace (`str::trim()` alone keeps NUL and C1 controls), so
/// it is listed explicitly. This is the per-character rule behind
/// [`credential_is_blank`], which mirrors `crate::auth::credential_is_blank`.
pub(crate) fn is_non_rendering_char(ch: char) -> bool {
    ch.is_whitespace() || ch.is_control() || crate::limits::is_format_character(ch)
}

/// One code point with no standalone identity under the strict UI rule.
///
/// Besides the non-rendering characters above, a bare Unicode mark (`Mn`/`Mc`/
/// `Me`) draws only together with a base character. This is the shared
/// per-character predicate behind [`has_no_visible_identity`] and the UI's
/// `visible_char_count`, so the item-name placeholder and the "n文字" label
/// cannot disagree about which code points contribute a visible glyph. It is
/// deliberately *not* the credential rule: a mark-only password or TOTP is
/// still a present credential (see [`credential_is_blank`] and
/// `crate::auth::credential_is_blank`).
pub(crate) fn is_invisible_identity_char(ch: char) -> bool {
    is_non_rendering_char(ch) || unicode_normalize::is_mark(ch)
}

/// Whether `value` carries no visible content: the credential blank rule.
///
/// Whitespace, Unicode `Cc` (control) characters and `Cf` (format) characters
/// render nothing, whether they sit at the edges or between visible letters.
/// This mirrors `crate::auth::credential_is_blank` exactly, including the fact
/// that a value made only of combining marks is **present** here. Password /
/// TOTP presence in the detail row and on the copy path uses this rule, so a
/// mark-only secret accepted by the auth side is not reported as "なし".
/// Search, duplicate detection and the item-name placeholder use the stricter
/// [`has_no_visible_identity`], which adds the mark-only case.
pub(crate) fn credential_is_blank(value: &str) -> bool {
    value.chars().all(is_non_rendering_char)
}

/// Whether `value` carries no visible identifier at all: the strict rule.
///
/// This is the rule already used by [`Vault::duplicate_names`], lifted here so
/// search cannot disagree with it: besides whitespace, `Cc` and `Cf`, a value
/// made only of Unicode marks (`Mn`/`Mc`/`Me`, optionally separated by
/// whitespace) has no base character to decorate and therefore renders as bare
/// decoration. A mark-only query must not widen the result set the way a blank
/// query does, and two mark-only names must not form a duplicate group. The
/// UI's identifier placeholder relies on the same rule; credentials must use
/// [`credential_is_blank`] instead.
pub(crate) fn has_no_visible_identity(value: &str) -> bool {
    if credential_is_blank(value) {
        return true;
    }
    // NFKD keeps combining marks; `comparison_key` drops whitespace, `Cc` and
    // `Cf` only, so a non-blank key left with nothing but marks is decoration.
    let key = comparison_key(value);
    key.chars().all(is_invisible_identity_char)
}

/// Sentinel for a missing or unparsable revision date.
///
/// Kept as a named constant so callers outside this module do not depend on
/// the literal `0`; the value's definition is gathered here, while callers
/// that compare or store it still assume `i64` (a future Option-based
/// representation would need those sites updated too). Revision 0 itself
/// (1970-01-01T00:00:00Z) is indistinguishable from this sentinel in v1.
pub const UNKNOWN_REVISION: i64 = 0;

/// Reduce a URI to scheme, host and port so embedded credentials or tokens in
/// the path/query are never shown in the UI or copied into reports.
///
/// An explicitly non-default port is kept (for example
/// `https://example.com:8443`); `url::Url::port()` drops a scheme-default port,
/// so `https://example.com:443` renders as `https://example.com`. A host-less
/// URL keeps only its scheme.
///
/// Falls back to `"(不正な URI)"` when the value cannot be parsed.
pub fn mask_uri(value: &str) -> String {
    // Status markers use a leading NUL so they cannot collide with real URIs.
    // The URL parser drops that control character, which would render a marker
    // as a plausible-looking scheme; show the status instead.
    if value.starts_with('\0') {
        return "（復号できませんでした）".to_string();
    }
    // Already-masked values and status markers must survive another pass
    // unchanged: findings may be constructed with a raw URI or with the
    // output of this function, and both paths share `Finding::message()`.
    if value == "（復号できませんでした）" || value == "(不正な URI)" {
        return value.to_string();
    }
    match url::Url::parse(value) {
        Ok(url) => {
            let scheme = url.scheme();
            match url.host_str() {
                Some(host) => match url.port() {
                    Some(port) => format!("{scheme}://{host}:{port}"),
                    None => format!("{scheme}://{host}"),
                },
                None => format!("{scheme}://"),
            }
        }
        Err(_) => "(不正な URI)".to_string(),
    }
}

/// The kind of a vault item, matching Bitwarden's `type` numbers.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ItemKind {
    /// `type: 1`
    Login,
    /// `type: 2`
    SecureNote,
    /// `type: 3`
    Card,
    /// `type: 4`
    Identity,
    /// `type: 5` (SSH key)
    SshKey,
}

impl ItemKind {
    /// The wire number.
    pub const fn to_wire(self) -> u8 {
        match self {
            Self::Login => 1,
            Self::SecureNote => 2,
            Self::Card => 3,
            Self::Identity => 4,
            Self::SshKey => 5,
        }
    }

    /// From the wire number; `None` for an unknown one.
    pub const fn from_wire(n: u8) -> Option<Self> {
        Some(match n {
            1 => Self::Login,
            2 => Self::SecureNote,
            3 => Self::Card,
            4 => Self::Identity,
            5 => Self::SshKey,
            _ => return None,
        })
    }

    /// Short label for the UI.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Login => "ログイン",
            Self::SecureNote => "メモ",
            Self::Card => "カード",
            Self::Identity => "ID",
            Self::SshKey => "SSH鍵",
        }
    }
}

/// One login URI and its Bitwarden match type (`None` = default: domain).
///
/// `Debug` masks the URI to scheme + host.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoginUri {
    /// The URI as stored.
    pub uri: String,
    /// 0 = domain, 1 = host, 2 = starts with, 3 = exact, 4 = regex, 5 = never.
    pub match_type: Option<u8>,
}

impl LoginUri {
    /// A URI with no explicit match type (Bitwarden's default).
    pub fn new(uri: impl Into<String>) -> Self {
        Self {
            uri: uri.into(),
            match_type: None,
        }
    }

    /// The match type as [`openwarden::UriMatch`], if it is a valid number.
    pub fn match_enum(&self) -> Option<openwarden::UriMatch> {
        self.match_type.and_then(openwarden::UriMatch::from_wire)
    }

    /// Whether this URI matches `page`, using Bitwarden's rules.
    pub fn matches(&self, page: &str, opts: &openwarden::MatchOptions) -> bool {
        openwarden::uri_matches(&self.uri, self.match_enum(), page, opts)
    }
}

/// A text secret held in a [`Zeroizing<String>`] buffer.
///
/// The newtype exists only for construction ergonomics: `zeroize` cannot
/// implement `From<&str>` for `Zeroizing<String>` itself, so literal fixtures
/// and mock data would stop compiling if the field were the bare wrapper. The
/// buffer is still a `Zeroizing<String>`, wiped on drop and on replacement,
/// and the wire format stays a plain string via `zeroizing_text_serde`.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct ZeroizingText(Zeroizing<String>);

impl ZeroizingText {
    /// Wrap `value`, taking ownership of its buffer.
    pub fn new(value: impl Into<String>) -> Self {
        Self(Zeroizing::new(value.into()))
    }

    /// The plain text for search, rendering and serialization.
    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }
}

impl From<&str> for ZeroizingText {
    fn from(value: &str) -> Self {
        Self::new(value)
    }
}

impl From<String> for ZeroizingText {
    fn from(value: String) -> Self {
        Self::new(value)
    }
}

impl core::ops::Deref for ZeroizingText {
    type Target = str;

    fn deref(&self) -> &Self::Target {
        self.0.as_str()
    }
}

impl AsRef<str> for ZeroizingText {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl core::fmt::Display for ZeroizingText {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl core::fmt::Debug for ZeroizingText {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("[redacted]")
    }
}

/// Card details.
///
/// `Debug` masks the cardholder name, number and security code. The brand and
/// expiry stay visible as harmless metadata. The number and code are wiped on
/// drop; their serde shape is still a plain string.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CardData {
    /// Name on the card.
    pub cardholder_name: String,
    /// Brand (Visa, Mastercard, …).
    pub brand: String,
    /// Card number.
    #[serde(with = "zeroizing_text_serde")]
    pub number: ZeroizingText,
    /// Expiry month, 1-12.
    pub exp_month: String,
    /// Expiry year.
    pub exp_year: String,
    /// Security code.
    #[serde(with = "zeroizing_text_serde")]
    pub code: ZeroizingText,
}

/// Identity details.
///
/// `Debug` masks every personal field, including the company name.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdentityData {
    /// Given name.
    pub first_name: String,
    /// Family name.
    pub last_name: String,
    /// Email address.
    pub email: String,
    /// Phone number.
    pub phone: String,
    /// Street address.
    pub address: String,
    /// Company name.
    pub company: String,
}

/// SSH key details.
///
/// `Debug` masks the private key, which is also held in a [`ZeroizingText`]
/// buffer and wiped on drop. Its serde shape stays a plain string so existing
/// saves and fixtures keep loading unchanged.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SshKeyData {
    /// Public key line.
    pub public_key: String,
    /// Private key. Wiped on drop and replacement; serialized as a plain string.
    #[serde(with = "zeroizing_text_serde")]
    pub private_key: ZeroizingText,
    /// Key fingerprint.
    pub fingerprint: String,
}

/// Result of comparing a stored SSH fingerprint with the one recomputed from
/// the public key line.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FingerprintVerify {
    /// The stored fingerprint matches the public key.
    Match,
    /// The stored fingerprint differs from the public key.
    Mismatch {
        /// The fingerprint recomputed from the public key line.
        computed: String,
    },
    /// The public key line could not be parsed, so no comparison was possible.
    InvalidPublicKey,
}

impl SshKeyData {
    /// Compare the stored fingerprint with the one recomputed from
    /// [`Self::public_key`].
    ///
    /// OpenSSH fingerprints the decoded key blob (the second whitespace-
    /// separated field), so a changed key or a stale stored value is detected.
    ///
    /// Current contract: only the public key's *parsability* has a third
    /// outcome ([`FingerprintVerify::InvalidPublicKey`]). An unset fingerprint
    /// or one in a different format (for example an MD5-style fingerprint) is
    /// simply a different string and is reported as
    /// [`FingerprintVerify::Mismatch`] with the computed SHA256 value, not as
    /// "unset" or "unverifiable". There is deliberately no separate variant:
    /// adding one would change the audit's public `Finding` set outside this
    /// change's scope. Callers that need to distinguish the two can compare
    /// the stored `fingerprint` field with the computed value themselves.
    pub fn verify_fingerprint(&self) -> FingerprintVerify {
        let Some(computed) = ssh_fingerprint::sha256_fingerprint(&self.public_key) else {
            return FingerprintVerify::InvalidPublicKey;
        };
        if self.fingerprint.trim() == computed {
            FingerprintVerify::Match
        } else {
            FingerprintVerify::Mismatch { computed }
        }
    }

    /// Convenience wrapper: whether the stored fingerprint is valid.
    ///
    /// An unparsable public key is not a match, so callers that must tell
    /// "invalid" from "mismatch" should use [`Self::verify_fingerprint`].
    pub fn fingerprint_matches(&self) -> bool {
        matches!(self.verify_fingerprint(), FingerprintVerify::Match)
    }
}

impl core::fmt::Debug for LoginUri {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("LoginUri")
            .field("uri", &mask_uri(&self.uri))
            .field("match_type", &self.match_type)
            .finish()
    }
}

impl core::fmt::Debug for IdentityData {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("IdentityData")
            .field("first_name", &"[redacted]")
            .field("last_name", &"[redacted]")
            .field("email", &"[redacted]")
            .field("phone", &"[redacted]")
            .field("address", &"[redacted]")
            .field("company", &"[redacted]")
            .finish()
    }
}

impl core::fmt::Debug for CardData {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("CardData")
            .field("cardholder_name", &"[redacted]")
            .field("brand", &self.brand)
            .field("number", &"[redacted]")
            .field("exp_month", &self.exp_month)
            .field("exp_year", &self.exp_year)
            .field("code", &"[redacted]")
            .finish()
    }
}

impl core::fmt::Debug for SshKeyData {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SshKeyData")
            .field("public_key", &self.public_key)
            .field("private_key", &"[redacted]")
            .field("fingerprint", &self.fingerprint)
            .finish()
    }
}

/// serde adapter for secret fields stored as [`Zeroizing<String>`].
///
/// The `zeroize` crate's optional `serde` feature is not enabled here, so the
/// conversion is implemented locally: the wire format stays a plain string
/// and deserialization immediately wraps it so it is wiped on drop.
mod zeroizing_string_serde {
    use serde::{Deserialize, Deserializer, Serializer};
    use zeroize::Zeroizing;

    pub fn serialize<S>(value: &Zeroizing<String>, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(value.as_str())
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<Zeroizing<String>, D::Error>
    where
        D: Deserializer<'de>,
    {
        String::deserialize(deserializer).map(Zeroizing::new)
    }
}

/// serde adapter for the card fields stored as [`ZeroizingText`].
///
/// Same wire contract as [`zeroizing_string_serde`]: a plain JSON string in,
/// a wiped buffer out. Keeping both adapters next to each other means a schema
/// change has to be made in one place to affect every secret field.
mod zeroizing_text_serde {
    use serde::{Deserialize, Deserializer, Serializer};

    use super::ZeroizingText;

    pub fn serialize<S>(value: &ZeroizingText, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(value.as_str())
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<ZeroizingText, D::Error>
    where
        D: Deserializer<'de>,
    {
        String::deserialize(deserializer).map(ZeroizingText::from)
    }
}

/// Kind-specific payload.
///
/// `Debug` is implemented manually so login secrets are never printed.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ItemData {
    /// A login.
    Login {
        /// Username or email.
        username: String,
        /// Password. The final buffer is wiped on drop or replacement.
        #[serde(with = "zeroizing_string_serde")]
        password: Zeroizing<String>,
        /// TOTP field (`otpauth://` URI, `steam://`, or bare base32).
        /// The final buffer is wiped on drop or replacement.
        #[serde(with = "zeroizing_string_serde")]
        totp: Zeroizing<String>,
        /// Site URIs.
        uris: Vec<LoginUri>,
    },
    /// A secure note.
    SecureNote {
        /// Note text. Held in a [`ZeroizingText`] buffer and wiped on drop;
        /// serde still sees a plain string and `Debug` still masks it.
        #[serde(with = "zeroizing_text_serde")]
        text: ZeroizingText,
    },
    /// A payment card.
    Card(CardData),
    /// An identity.
    Identity(IdentityData),
    /// An SSH key.
    SshKey(SshKeyData),
}

impl core::fmt::Debug for ItemData {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Login {
                username: _,
                password: _,
                totp,
                uris,
            } => f
                .debug_struct("Login")
                .field("username", &"[redacted]")
                .field("password", &"[redacted]")
                .field("totp", &if totp.is_empty() { "" } else { "[redacted]" })
                .field("uris", uris)
                .finish(),
            Self::SecureNote { text: _ } => f
                .debug_struct("SecureNote")
                .field("text", &"[redacted]")
                .finish(),
            Self::Card(card) => f.debug_tuple("Card").field(card).finish(),
            Self::Identity(identity) => f.debug_tuple("Identity").field(identity).finish(),
            Self::SshKey(key) => f.debug_tuple("SshKey").field(key).finish(),
        }
    }
}

impl ItemData {
    /// The kind this payload belongs to.
    pub const fn kind(&self) -> ItemKind {
        match self {
            Self::Login { .. } => ItemKind::Login,
            Self::SecureNote { .. } => ItemKind::SecureNote,
            Self::Card(_) => ItemKind::Card,
            Self::Identity(_) => ItemKind::Identity,
            Self::SshKey(_) => ItemKind::SshKey,
        }
    }
}

/// One item in the vault.
///
/// `Debug` is implemented manually because free-form notes are a secret-bearing
/// field: they may hold recovery codes, PINs or other text that must never reach
/// a log line. Every other field stays visible, and the kind-specific payload
/// applies its own redaction rules (see [`ItemData`]).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultItem {
    /// Stable id (a UUID in a real vault).
    pub id: String,
    /// Display name.
    pub name: String,
    /// Owning folder id, if any.
    pub folder_id: Option<String>,
    /// Whether the item is starred.
    pub favorite: bool,
    /// Free-form notes. Wiped on drop; serde still sees a plain string.
    #[serde(with = "zeroizing_string_serde")]
    pub notes: Zeroizing<String>,
    /// Last modified, in Unix seconds.
    pub revision_date: i64,
    /// The kind-specific payload.
    pub data: ItemData,
}

impl core::fmt::Debug for VaultItem {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("VaultItem")
            .field("id", &self.id)
            .field("name", &self.name)
            .field("folder_id", &self.folder_id)
            .field("favorite", &self.favorite)
            // A placeholder replaces the whole value: even a single character
            // of a recovery code must not survive in a diagnostic rendering.
            .field("notes", &"[redacted]")
            .field("revision_date", &self.revision_date)
            .field("data", &self.data)
            .finish()
    }
}

impl VaultItem {
    /// Build an item from the caller-supplied id, name and payload.
    pub fn new(id: impl Into<String>, name: impl Into<String>, data: ItemData) -> Self {
        Self {
            id: id.into(),
            name: name.into(),
            folder_id: None,
            favorite: false,
            notes: Zeroizing::new(String::new()),
            revision_date: UNKNOWN_REVISION,
            data,
        }
    }

    /// The item's kind.
    pub const fn kind(&self) -> ItemKind {
        self.data.kind()
    }

    /// The login payload, if this is a login.
    pub fn login(&self) -> Option<(&str, &str, &str, &[LoginUri])> {
        match &self.data {
            ItemData::Login {
                username,
                password,
                totp,
                uris,
            } => Some((username, password, totp, uris)),
            _ => None,
        }
    }

    /// The password, if this is a login.
    pub fn password(&self) -> Option<&str> {
        match &self.data {
            ItemData::Login { password, .. } => Some(password),
            _ => None,
        }
    }

    /// The TOTP field, if this is a login.
    pub fn totp_secret(&self) -> Option<&str> {
        match &self.data {
            ItemData::Login { totp, .. } => Some(totp),
            _ => None,
        }
    }

    /// The URIs, if this is a login.
    pub fn uris(&self) -> &[LoginUri] {
        match &self.data {
            ItemData::Login { uris, .. } => uris,
            _ => &[],
        }
    }

    /// Whether any of this item's URIs matches `page`.
    pub fn matches_page(&self, page: &str, opts: &openwarden::MatchOptions) -> bool {
        self.uris().iter().any(|uri| uri.matches(page, opts))
    }

    /// Every searchable text field, NFKD-normalized lazily by the caller.
    ///
    /// Known constraint: login URIs are included **verbatim**, so a token or
    /// password embedded in a URI query can still be found through search
    /// hints. [`mask_uri`] protects `Debug` and reports, not this index.
    fn haystacks(&self) -> Vec<std::borrow::Cow<'_, str>> {
        use std::borrow::Cow;
        let mut out: Vec<Cow<'_, str>> = vec![
            Cow::Borrowed(self.name.as_str()),
            Cow::Borrowed(self.notes.as_str()),
        ];
        match &self.data {
            // Password and TOTP secret are deliberately not searchable: a
            // leaked secret must not be recoverable through search hints.
            ItemData::Login { username, uris, .. } => {
                out.push(Cow::Borrowed(username));
                out.extend(uris.iter().map(|u| Cow::Borrowed(u.uri.as_str())));
            }
            ItemData::SecureNote { text } => out.push(Cow::Borrowed(text.as_str())),
            ItemData::Card(card) => {
                out.push(Cow::Borrowed(&card.cardholder_name));
                out.push(Cow::Borrowed(&card.brand));
                // INVARIANT: Only the last four digits are collected from the end so
                // leading PAN digits are never copied out of `ZeroizingText`.
                let mut tail = [0u8; 4];
                let mut count = 0usize;
                for byte in card.number.bytes().rev().filter(u8::is_ascii_digit).take(4) {
                    tail[count] = byte;
                    count += 1;
                }
                if count == 4 {
                    tail.reverse();
                    if let Ok(last4) = std::str::from_utf8(&tail) {
                        out.push(Cow::Owned(last4.to_string()));
                    }
                }
            }
            ItemData::Identity(identity) => {
                out.push(Cow::Borrowed(&identity.first_name));
                out.push(Cow::Borrowed(&identity.last_name));
                out.push(Cow::Borrowed(&identity.email));
                out.push(Cow::Borrowed(&identity.phone));
                // The street address is a normal search field, like the other
                // identity metadata. `Debug` still redacts it (see the manual
                // `IdentityData` Debug implementation), so search hints do not
                // leak it into logs.
                out.push(Cow::Borrowed(&identity.address));
                out.push(Cow::Borrowed(&identity.company));
            }
            ItemData::SshKey(key) => {
                out.push(Cow::Borrowed(&key.public_key));
                out.push(Cow::Borrowed(&key.fingerprint));
            }
        }
        out
    }

    /// Whether any searchable field contains `needle`.
    ///
    /// `Vault::view` already trims and normalizes the query, but this is a
    /// public method and callers may pass raw user input, so `needle` is
    /// checked with the same `has_no_visible_identity` rule as `view` and
    /// `duplicate_names`. A blank needle matches every item; one made only of
    /// whitespace, invisible `Cf`/`Cc` characters or bare combining marks
    /// matches none, so an invisible paste cannot silently widen the result to
    /// the whole vault. `comparison_key` is idempotent, so the double
    /// normalization on the `view()` path cannot change the result.
    pub fn matches_query(&self, needle: &str) -> bool {
        let trimmed = needle.trim();
        // Share the "no visible identifier" test with `view` and duplicate
        // detection: a mark-only needle keeps its mark, so checking only
        // `comparison_key().is_empty()` would let it match more than it
        // should; a Cf/Cc-only needle is blank here as well.
        if has_no_visible_identity(needle) {
            return trimmed.is_empty();
        }
        let key = comparison_key(trimmed);
        if key.is_empty() {
            // Defensive: a non-blank needle with no visible key must not widen
            // the result set either.
            return false;
        }
        self.haystacks()
            .iter()
            .any(|field| comparison_key(field.as_ref()).contains(key.as_str()))
    }
}

#[cfg(test)]
#[path = "model_tests/mod.rs"]
mod tests;

/// Tests for the invisible-name arm of [`Vault::duplicate_names`].
///
/// Kept inline here instead of in `model_tests.rs` so the fix and its
/// regression guard stay together in this change's write scope.
#[cfg(test)]
mod duplicate_name_cf_tests {
    use super::*;

    fn note(id: &str, name: &str) -> VaultItem {
        VaultItem::new(id, name, ItemData::SecureNote { text: "x".into() })
    }

    #[test]
    fn cf_only_names_are_blank_for_duplicate_detection() {
        let mut vault = Vault::new();
        // Names made only of Unicode Cf code points look non-empty to `trim`,
        // but have no visible identity: they must not form a duplicate group.
        vault.items.push(note("cf-1", "\u{200b}"));
        vault.items.push(note("cf-2", "\u{200d}\u{200b}"));
        vault.items.push(note("cf-3", " \u{200b}\u{200f} "));
        // Ordinary blank names stay skipped as before.
        vault.items.push(note("blank-1", ""));
        vault.items.push(note("blank-2", "   "));
        // A real duplicate pair must still be reported.
        vault.items.push(note("name-1", "Alpha"));
        vault.items.push(note("name-2", "alpha"));

        let groups = vault.duplicate_names();
        assert_eq!(groups.len(), 1, "{groups:?}");
        assert_eq!(groups[0].0, "alpha");
        assert_eq!(
            groups[0].1,
            vec!["name-1".to_string(), "name-2".to_string()]
        );
        for id in ["cf-1", "cf-2", "cf-3", "blank-1", "blank-2"] {
            assert!(
                !groups
                    .iter()
                    .any(|(_, ids)| ids.iter().any(|entry| entry.as_str() == id)),
                "{id} must not be a duplicate: {groups:?}"
            );
        }
    }

    #[test]
    fn two_cf_only_names_alone_produce_no_duplicates() {
        let mut vault = Vault::new();
        vault.items.push(note("a", "\u{200b}"));
        vault.items.push(note("b", "\u{200b}"));
        assert!(vault.duplicate_names().is_empty());
    }
}
