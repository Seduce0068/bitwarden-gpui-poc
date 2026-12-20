//! Auth configuration clamping, email validation, and SSRF/metadata URL guards.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, ToSocketAddrs};

use openwarden::{ApiKey, ExposeSecret as _, SecretString, ServerUrls};
use zeroize::Zeroizing;

use crate::error::{AppError, BoxedCause};
use crate::limits::{
    has_format_character, is_format_character, truncate_to_limit, MAX_CLIENT_ID_LEN,
    MAX_CLIENT_SECRET_LEN, MAX_EMAIL_LEN, MAX_MASTER_PASSWORD_LEN, MAX_SERVER_URL_LEN,
};

use super::{AuthConfig, AuthError};

/// Secret counterpart of [`truncate_to_limit`]. Replacing the value drops and
/// zeroizes the previous secret buffer.
pub(super) fn truncate_secret_to_limit(value: &mut SecretString, limit: usize) {
    let Some(index) = crate::limits::char_boundary_at(value.expose_secret(), limit) else {
        return;
    };
    let prefix = value.expose_secret()[..index].to_string();
    *value = SecretString::from(prefix);
}

/// Apply every auth-field cap to a config built from untrusted text.
///
/// The caller keeps ownership; only over-long fields are shortened. Server URL
/// and email live in `Settings`, so their caps are enforced here rather than in
/// `AuthState`, which owns only the three credential fields.
pub fn clamp_auth_config(config: &mut AuthConfig) {
    // `validate_config` and `authenticate_inner` both trim the server URL
    // before parsing it. Apply the same normalization before capping: counting
    // surrounding padding used to cut the tail off an otherwise valid at-limit
    // URL, silently turning it into a different endpoint. Trimming first keeps
    // the URL intact.
    config.server_url = config.server_url.trim().to_string();
    truncate_to_limit(&mut config.server_url, MAX_SERVER_URL_LEN);
    // `valid_email` trims before it counts characters. Apply the same
    // normalization before capping: counting surrounding padding used to cut
    // the tail off an otherwise valid address, silently turning it into a
    // different one (for example a long trailing pad left only "alice" of
    // "alice@example.com"). Trimming first keeps the address intact.
    config.email = config.email.trim().to_string();
    truncate_to_limit(&mut config.email, MAX_EMAIL_LEN);
    // The two credential fields used to be capped *before* trimming, unlike
    // the URL and email above. `api_key_from` and `user_id_from_client_id`
    // trim them before use, so padding was consuming part of the length budget
    // and could cut the tail off an otherwise at-limit id or secret. Trim
    // first, then cap: the retained text is the real credential and clamping
    // stays idempotent.
    config.client_id = config.client_id.trim().to_string();
    truncate_to_limit(&mut config.client_id, MAX_CLIENT_ID_LEN);
    // A plain `String` here dropped an un-zeroized copy of the secret on the
    // common no-trim path. Keep the one-off copy in a `Zeroizing<String>` so it
    // is wiped on every path; the fresh `String` passed to `SecretString` is a
    // separate buffer that the secret container zeroizes in turn.
    let trimmed_secret = Zeroizing::new(config.client_secret.expose_secret().trim().to_string());
    if trimmed_secret.len() != config.client_secret.expose_secret().len() {
        // Replace the buffer (and zeroize the padded original) only when a
        // trim is actually needed; an in-bounds secret keeps its allocation.
        config.client_secret = SecretString::from(trimmed_secret.as_str().to_string());
    }
    truncate_secret_to_limit(&mut config.client_secret, MAX_CLIENT_SECRET_LEN);
    truncate_secret_to_limit(&mut config.master_password, MAX_MASTER_PASSWORD_LEN);
}

/// Whether a credential field carries no visible content.
///
/// `str::trim()` removes Unicode whitespace but not `Cf` format characters, so
/// a value made only of a zero-width space (a common paste artifact) renders
/// blank in the UI yet passes an emptiness check. `Cc` control characters that
/// are not whitespace (NUL, DEL, C1 controls) are invisible too; `trim()` alone
/// let them through for credentials even though [`valid_email`] rejects them.
/// One visible character makes the field present. All three credential fields
/// (`client_id`, `client_secret`, `master_password`) share this rule so they
/// cannot disagree about what "missing" means. Crate-visible so the model's
/// `is_visually_empty` can be compared with it directly in a test rather than
/// only through `validate_config`.
pub(crate) fn credential_is_blank(value: &str) -> bool {
    value
        .chars()
        .all(|ch| ch.is_whitespace() || ch.is_control() || is_format_character(ch))
}

/// A minimal structural check: at most `MAX_EMAIL_LEN` characters, exactly
/// one `@`, no whitespace/control/format characters, no leading/trailing or
/// consecutive dots in either the local part or the domain, and a dotted
/// domain. Regex-level RFC 5322 validation is out of scope for the PoC.
///
/// Interaction with persisted settings: [`crate::settings::Settings::sanitized`]
/// filters only Unicode `Cf` format characters from a stored email; it does
/// not reject `Cc` controls (NUL, DEL, C1). Such an address can therefore
/// survive sanitization but is rejected here. The asymmetry is pinned by
/// `sanitized_email_cc_is_kept_but_valid_email_rejects_it` in
/// `settings_tests.rs`.
pub fn valid_email(value: &str) -> bool {
    let value = value.trim();
    if value.is_empty()
        || value.chars().count() > MAX_EMAIL_LEN
        || value.chars().any(char::is_whitespace)
        // `char::is_control` covers the Cc category (U+0000..=U+001F and
        // U+007F..=U+009F). Cc characters such as NUL and C1 controls are not
        // whitespace, so `is_whitespace` alone let them through; like the Cf
        // characters below they can hide or alter an address in the UI.
        || value.chars().any(char::is_control)
        || has_format_character(value)
    {
        return false;
    }
    if value.matches('@').count() != 1 {
        return false;
    }
    let Some((local, domain)) = value.split_once('@') else {
        return false;
    };
    !local.is_empty()
        && !local.starts_with('.')
        && !local.ends_with('.')
        && !local.contains("..")
        && !domain.is_empty()
        && domain.contains('.')
        && !domain.starts_with('.')
        && !domain.ends_with('.')
        && !domain.contains("..")
}

// ---------------------------------------------------------------------------
// URL-level SSRF guard
//
// Scope / residual risk (also reported to the reviewer):
// * `openwarden` 0.1.0 builds its `reqwest::Client` with
//   `redirect::Policy::none()` in `Client::new`, which is the constructor used
//   by `authenticate_inner`, so this code path never follows a redirect and
//   there is no redirect target to inspect. `Client::with_http` is public but
//   takes a `reqwest::Client` that is not a direct dependency here (adding one
//   is forbidden), and the crate exposes no hook for per-hop or per-address
//   inspection. This module therefore validates only the configured URL plus a
//   best-effort DNS snapshot.
// * The DNS snapshot is a TOCTOU check: a rebinding resolver can return a
//   public answer here and a link-local answer to the HTTP client later. Pinning
//   the resolved address would require replacing openwarden's transport, which
//   is not possible through its public API in this PoC.
// * Cloud metadata endpoints reachable only through a non-link-local address
//   (for example Alibaba's 100.100.100.200) are blocked explicitly by
//   [`BLOCKED_METADATA_IPS`] for URL literals, DNS answers and embedded
//   wildcard-DNS labels. Other private/LAN-style ranges stay allowed so
//   self-hosted Vaultwarden instances keep working.
// Do not treat this guard as a complete SSRF boundary.
// ---------------------------------------------------------------------------

/// Non-link-local addresses used by cloud metadata services.
///
/// `100.100.100.200` is Alibaba Cloud's metadata endpoint and `fd00:ec2::254`
/// is AWS EC2's IPv6 IMDS endpoint. Neither is in a link-local range, so the
/// address-only guard below would otherwise let them through. Keeping these
/// entries here (rather than blocking all private/ULA ranges) preserves
/// self-hosted Vaultwarden instances on ordinary LAN addresses.
const BLOCKED_METADATA_IPS: &[IpAddr] = &[
    IpAddr::V4(Ipv4Addr::new(100, 100, 100, 200)),
    IpAddr::V6(Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254)),
];

/// Extract the embedded IPv4 address from an RFC 6052 well-known NAT64
/// address (`64:ff9b::/96`), if applicable.
fn nat64_embedded_ipv4(ip: Ipv6Addr) -> Option<Ipv4Addr> {
    let segments = ip.segments();
    if segments[0] == 0x0064
        && segments[1] == 0xff9b
        && segments[2] == 0
        && segments[3] == 0
        && segments[4] == 0
        && segments[5] == 0
    {
        Some(Ipv4Addr::new(
            (segments[6] >> 8) as u8,
            (segments[6] & 0xff) as u8,
            (segments[7] >> 8) as u8,
            (segments[7] & 0xff) as u8,
        ))
    } else {
        None
    }
}

/// Whether `ip` is a link-local or a known non-link-local metadata address.
///
/// Distinct from [`is_link_local_ip`] so the existing classifier tests keep
/// pinning the link-local rule alone; this wrapper is what the URL guard uses.
pub(super) fn is_blocked_metadata_ip(ip: IpAddr) -> bool {
    // IPv4-mapped/compatible IPv6 spellings (`::ffff:a.b.c.d`, `::a.b.c.d`)
    // and RFC 6052 NAT64 well-known prefix spellings (`64:ff9b::a.b.c.d`) must
    // be checked against the same IPv4 link-local and metadata rules.
    let ip = match ip {
        IpAddr::V6(v6) => v6
            .to_ipv4()
            .or_else(|| nat64_embedded_ipv4(v6))
            .map_or(ip, IpAddr::V4),
        IpAddr::V4(_) => ip,
    };
    is_link_local_ip(ip) || BLOCKED_METADATA_IPS.contains(&ip)
}

/// Hostnames that resolve to a cloud metadata service. Listed literally so
/// they are rejected even when DNS is unavailable or returns a different
/// answer; matching is case-insensitive and tolerates a trailing dot.
const BLOCKED_METADATA_HOSTS: &[&str] = &[
    "metadata.google.internal",   // GCP
    "metadata.goog",              // GCP short alias
    "metadata",                   // GCP guest-local short name
    "instance-data",              // AWS EC2
    "instance-data.ec2.internal", // AWS EC2
];

/// Whether a single resolved address is in a link-local range.
///
/// Only `169.254.0.0/16`, `fe80::/10` and IPv4-mapped/compatible forms of the former are
/// blocked. Private LAN addresses remain allowed so self-hosted Vaultwarden
/// instances keep working.
///
/// IPv4-compatible forms (`::a.b.c.d`) are unwrapped via `Ipv6Addr::to_ipv4()`
/// and checked as IPv4 (regression tests pin both spellings).
pub(super) fn is_link_local_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => {
            let octets = ip.octets();
            octets[0] == 169 && octets[1] == 254
        }
        IpAddr::V6(ip) => {
            // IPv4-mapped/compatible addresses (::ffff:a.b.c.d / ::a.b.c.d) must be checked as IPv4,
            // otherwise they bypass the link-local filter.
            if let Some(mapped) = ip.to_ipv4() {
                return is_link_local_ip(IpAddr::V4(mapped));
            }
            // fe80::/10 link-local
            (ip.segments()[0] & 0xffc0) == 0xfe80
        }
    }
}

pub(super) fn is_blocked_metadata_host(host: &str) -> bool {
    let normalized = host.trim_end_matches('.').to_ascii_lowercase();
    BLOCKED_METADATA_HOSTS.contains(&normalized.as_str())
}

/// Wildcard DNS services encode an address in the hostname, for example
/// `169.254.169.254.nip.io`. Recognizing the embedded literal here keeps the
/// canonical bypass blocked even when resolution is offline; the general case
/// is handled by the resolver-backed check. Despite the historical name the
/// check uses [`is_blocked_metadata_ip`], so a known non-link-local metadata
/// address embedded the same way (for example `100.100.100.200.nip.io`) is
/// blocked too.
///
/// Known constraint: only decimal IPv4 spellings are recognized here. A
/// non-decimal IPv4 literal embedded in a DNS name — hexadecimal
/// (`0xa9fea9fe.nip.io`), octal (`0251.0376.0251.0376.nip.io`) or a 32-bit
/// decimal integer (`2852039166.nip.io`) — is not decoded by this
/// network-free classifier, and neither is a link-local IPv6 address encoded
/// as wildcard-DNS labels (`fe80--1.sslip.io`,
/// `fe80-0-0-0-0-0-0-1.nip.io`). A non-decimal IPv4 spelling used as the
/// *whole URL host* is still blocked: `url::Url` applies the WHATWG IPv4
/// parser before [`is_blocked_server_url_with`] sees the host. An embedded spelling is only
/// caught when the resolver returns a link-local answer; the offline path used
/// by [`validate_config`] (and therefore a configuration assembled without
/// DNS) does not. This is recorded rather than fixed in this PoC: adding a
/// WHATWG-equivalent decoder for embedded labels would enlarge the SSRF guard
/// beyond the change scope.
///
/// Known constraint (hyphenated literals with more than four parts): the
/// hyphenated-label branch below only joins **exactly four** parts
/// (`169-254-1-1.nip.io`). A link-local literal split into five or more
/// hyphen-separated components (`169-254-1-1-9.nip.io`) is therefore not
/// decoded here and the network-free classifier **fails open** for that name;
/// only a resolver answer can block it. The regression test
/// `more_than_four_hyphen_parts_fail_open_offline` pins this behaviour. Do not
/// treat this classifier as a complete boundary; see the scope comment above.
pub(super) fn hostname_embeds_link_local(host: &str) -> bool {
    let normalized = host.trim_end_matches('.').to_ascii_lowercase();
    let labels: Vec<&str> = normalized.split('.').collect();
    // Dotted quad as leading labels: 169.254.1.1.nip.io
    for window in labels.windows(4) {
        if let Ok(ip) = window.join(".").parse::<Ipv4Addr>() {
            if is_blocked_metadata_ip(IpAddr::V4(ip)) {
                return true;
            }
        }
    }
    // Hyphenated quad inside one label: 169-254-1-1.nip.io
    for label in &labels {
        let parts: Vec<&str> = label.split('-').collect();
        if parts.len() == 4 {
            if let Ok(ip) = parts.join(".").parse::<Ipv4Addr>() {
                if is_blocked_metadata_ip(IpAddr::V4(ip)) {
                    return true;
                }
            }
        }
    }
    false
}

/// Shared classifier. `resolve` is invoked only for DNS host names, so the
/// literal and known-host rules stay network-free and the DNS path can be
/// tested with an injected resolver (no real DNS, no new dependencies).
pub(super) fn is_blocked_server_url_with<F>(value: &str, resolve: F) -> bool
where
    F: Fn(&str) -> Vec<IpAddr>,
{
    let Ok(url) = url::Url::parse(value) else {
        return false;
    };
    match url.host() {
        Some(url::Host::Ipv4(ip)) => is_blocked_metadata_ip(IpAddr::V4(ip)),
        Some(url::Host::Ipv6(ip)) => is_blocked_metadata_ip(IpAddr::V6(ip)),
        Some(url::Host::Domain(_)) => {
            let Some(host) = url.host_str() else {
                return false;
            };
            if is_blocked_metadata_host(host) || hostname_embeds_link_local(host) {
                return true;
            }
            // Any link-local A/AAAA answer blocks the whole name: a rebinding
            // or split-horizon resolver may mix it with a public address.
            resolve(host).iter().copied().any(is_blocked_metadata_ip)
        }
        None => false,
    }
}

/// Resolve a DNS name with the standard library only. Resolution failures are
/// not treated as proof of safety, but openwarden will fail to connect too;
/// the deterministic rules above have already run at that point.
///
/// Testing note: this is the only network-touching branch of the SSRF guard.
/// Link-local answers are tested deterministically through the injected
/// resolver of [`is_blocked_server_url_with`]; the real resolver is exercised
/// only with `localhost`, which resolves from the local hosts file. No test
/// depends on an external DNS server.
pub(super) fn resolve_host(host: &str) -> Vec<IpAddr> {
    let Ok(addresses) = (host, 0).to_socket_addrs() else {
        return Vec::new();
    };
    addresses.into_iter().map(|socket| socket.ip()).collect()
}

/// Reject metadata servers: link-local literals, known cloud metadata
/// hostnames and IPs (including the non-link-local Alibaba endpoint),
/// wildcard-DNS aliases with an embedded metadata literal, and any DNS name
/// whose current A/AAAA answers include a blocked address.
///
/// This is the network-capable form used on the login path (off the async
/// executor). Config validation uses the DNS-free variant directly so
/// it stays deterministic and offline. See the scope comment above for the
/// DNS-rebinding and redirect limitations.
pub fn is_blocked_server_url(value: &str) -> bool {
    is_blocked_server_url_with(value, resolve_host)
}

/// Network-free subset of [`is_blocked_server_url`]: everything except the
/// live DNS lookup. Used by [`validate_config`] and deterministic tests.
pub(super) fn is_blocked_server_url_without_dns(value: &str) -> bool {
    is_blocked_server_url_with(value, |_| Vec::new())
}

/// Build the API key sent to the server from a validated config.
///
/// Both credential strings are stripped of surrounding whitespace. `client_id`
/// was already trimmed on this path; keeping `client_secret` asymmetric meant a
/// secret copied with a trailing newline (a common artifact of files and QR
/// codes) reached the server untrimmed and failed login even though
/// [`validate_config`] accepts it. That validator already rejects a
/// whitespace-only secret, so trimming here cannot turn a missing value into a
/// present one.
pub(super) fn api_key_from(config: &AuthConfig) -> ApiKey {
    ApiKey {
        client_id: config.client_id.trim().to_string(),
        client_secret: SecretString::from(config.client_secret.expose_secret().trim().to_string()),
    }
}

/// Validate everything that does not require a network round trip.
///
/// # Errors
///
/// [`AuthError::MissingField`] for an empty field,
/// [`AuthError::InvalidEmail`] for a malformed or over-long address,
/// [`AuthError::BlockedServerUrl`] for blocked metadata addresses/hosts, or
/// [`AuthError::InvalidServerUrl`] for a URL `openwarden` rejects (carrying the
/// parser's message in [`AuthError::InvalidServerUrlDetail`]).
pub fn validate_config(config: &AuthConfig) -> Result<(), AuthError> {
    if config.server_url.trim().is_empty() {
        return Err(AuthError::MissingField("server_url"));
    }
    if credential_is_blank(&config.client_id) {
        return Err(AuthError::MissingField("client_id"));
    }
    if credential_is_blank(config.client_secret.expose_secret()) {
        return Err(AuthError::MissingField("client_secret"));
    }
    if config.email.trim().is_empty() {
        return Err(AuthError::MissingField("email"));
    }
    if !valid_email(&config.email) {
        return Err(AuthError::InvalidEmail);
    }
    if credential_is_blank(config.master_password.expose_secret()) {
        return Err(AuthError::MissingField("master_password"));
    }
    if is_blocked_server_url_without_dns(config.server_url.trim()) {
        return Err(AuthError::BlockedServerUrl);
    }
    ServerUrls::self_hosted(config.server_url.trim()).map_err(|error| {
        AuthError::from(AppError::InvalidServerUrlCause(BoxedCause::new(error)))
    })?;
    Ok(())
}
