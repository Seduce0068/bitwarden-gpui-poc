#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Test-scope notes for `crate::auth`.
//!
//! Two production branches deliberately have no injection seam; these notes
//! record the limit instead of claiming coverage that the tests cannot give.
//!
//! * The DNS re-check in `authenticate_inner` (auth.rs:1120-1129) calls
//!   `is_blocked_server_url`, whose resolver is the concrete `resolve_host`.
//!   The injected resolver of `is_blocked_server_url_with` is exercised by the
//!   classifier tests below, but `authenticate_inner` does not accept that
//!   seam, so the production re-check cannot be forced to see a link-local
//!   answer without a real lookup or a production code change. `localhost` is
//!   used to touch the real resolver with only the local hosts file.
//! * The `from_cache = true` assignment (auth.rs:1190-1209) is now covered end
//!   to end by `sync_failure_restores_the_seeded_cache_and_marks_the_vault_from_cache`:
//!   a loopback server makes `Client::sync_body` fail, a cache file is seeded at
//!   the platform cache path, and the public `authenticate` entry point drives
//!   the real fallback branch. The remaining flag-only struct literals below pin
//!   just the `AuthenticatedVault` data contract.
//! * `resolve_host` (auth.rs:685-690) takes no injected resolver, so an
//!   arbitrary DNS outage cannot be forced from this test module without a
//!   production change. Its failure arm is nevertheless deterministic: a host
//!   containing an interior NUL is rejected by `ToSocketAddrs` before any
//!   resolver call, so the empty-vector fail-open can be pinned without real
//!   DNS. A genuine "server name exists but does not resolve" answer stays a
//!   known, untestable constraint here.

use super::{is_blocked_server_url_with, is_blocked_server_url_without_dns, is_link_local_ip};
use crate::auth::*;
use crate::auth::{AuthError, UnlockError};
use crate::error::OTHER_ERROR_MESSAGE;
use openwarden::{EncString, Kdf, KdfPolicy, MasterKey};
use std::cell::Cell;
use std::net::IpAddr;

/// Unique, non-production canaries so a leak of either secret can be
/// detected unambiguously in debug output. Both the fixture and the
/// non-containment assertions must derive from the same constant.
const CLIENT_SECRET_CANARY: &str = "client-secret-CANARY-7f3a9b21";

const MASTER_PASSWORD_CANARY: &str = "master-password-CANARY-4c1d9e02";

fn config() -> AuthConfig {
    AuthConfig {
        server_url: "https://vault.example.com".into(),
        client_id: "user.1234".into(),
        client_secret: SecretString::from(CLIENT_SECRET_CANARY.to_string()),
        email: "alice@example.com".into(),
        master_password: SecretString::from(MASTER_PASSWORD_CANARY.to_string()),
    }
}

/// Run a zero-budget timeout race inside a Tokio reactor.
///
/// A valid URL lets the login future reach `reqwest`, which needs a Tokio
/// reactor even when the zero-length timer is expected to win. Scheduling can
/// let the login future poll first; without a reactor that panics instead of
/// returning `Timeout`. A current-thread runtime keeps the test deterministic
/// under parallel load.
fn timeout_runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a Tokio runtime for the timeout race")
}

/// Wait for one loopback connection with a bounded deadline.
///
/// A plain `TcpListener::accept` blocks forever when the client never connects
/// (for example when authentication fails before its first request), which
/// hangs the whole test binary. Nonblocking mode plus a deadline turns that
/// into a failure carrying the request lines seen so far. Once accepted, the
/// stream goes back to blocking mode with finite read/write timeouts so a
/// half-sent request cannot pin the server thread either.
fn accept_loopback_request(
    listener: &std::net::TcpListener,
    timeout: std::time::Duration,
    seen: &[String],
) -> std::net::TcpStream {
    use std::io::ErrorKind;

    listener
        .set_nonblocking(true)
        .expect("put the loopback listener in nonblocking mode");
    let deadline = std::time::Instant::now() + timeout;
    loop {
        match listener.accept() {
            Ok((stream, _)) => {
                stream
                    .set_nonblocking(false)
                    .expect("restore blocking mode on the loopback stream");
                stream
                    .set_read_timeout(Some(timeout))
                    .expect("set a read timeout on the loopback stream");
                stream
                    .set_write_timeout(Some(timeout))
                    .expect("set a write timeout on the loopback stream");
                return stream;
            }
            Err(error) if error.kind() == ErrorKind::WouldBlock => {
                assert!(
                    std::time::Instant::now() < deadline,
                    "no loopback request within {timeout:?}; seen: {seen:?}"
                );
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            Err(error) => panic!("loopback accept failed: {error}; seen: {seen:?}"),
        }
    }
}

/// A three-request loopback login: prelogin 200, token 200, then the supplied
/// `/api/sync` response. The returned request lines prove which route the
/// production code took after the sync response. Shared by every loopback
/// login test so the bounded-accept fix applies to all of them.
fn loopback_login_server(
    sync_status: &'static str,
    sync_body: &'static str,
) -> (String, std::thread::JoinHandle<Vec<String>>) {
    use std::io::{Read, Write};

    fn response(body: &str, status_line: &str) -> String {
        format!(
            "{}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            status_line,
            body.len(),
            body
        )
    }

    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("a loopback port");
    let base = format!("http://{}", listener.local_addr().expect("a local address"));
    let server = std::thread::spawn(move || {
        let mut seen = Vec::new();
        // `Connection: close` makes reqwest open one connection per request, so
        // the three production calls arrive in prelogin/token/sync order.
        for _ in 0..3 {
            let mut stream =
                accept_loopback_request(&listener, std::time::Duration::from_secs(5), &seen);
            let mut request = Vec::new();
            let mut chunk = [0u8; 1024];
            let header_end = loop {
                let n = stream.read(&mut chunk).expect("read the request head");
                assert!(
                    n > 0,
                    "the client closed before sending a request; seen: {seen:?}"
                );
                request.extend_from_slice(&chunk[..n]);
                if let Some(pos) = request.windows(4).position(|w| w == &b"\r\n\r\n"[..]) {
                    break pos + 4;
                }
            };
            let head = String::from_utf8_lossy(&request[..header_end]);
            let first = head.lines().next().unwrap_or_default().to_owned();
            seen.push(first.clone());
            let content_length = head
                .lines()
                .find_map(|line| {
                    let (name, value) = line.split_once(':')?;
                    name.eq_ignore_ascii_case("content-length")
                        .then(|| value.trim().parse::<usize>().ok())
                        .flatten()
                })
                .unwrap_or(0);
            while request.len() < header_end + content_length {
                let n = stream.read(&mut chunk).expect("read the request body");
                assert!(
                    n > 0,
                    "the client closed before sending the full body; seen: {seen:?}"
                );
                request.extend_from_slice(&chunk[..n]);
            }
            let payload = if first.starts_with("POST /identity/accounts/prelogin") {
                response(r#"{"kdf":0,"kdfIterations":100000}"#, "HTTP/1.1 200 OK")
            } else if first.starts_with("POST /identity/connect/token") {
                response(
                    r#"{"access_token":"test-access-token","expires_in":3600}"#,
                    "HTTP/1.1 200 OK",
                )
            } else if first.starts_with("GET /api/sync") {
                response(sync_body, sync_status)
            } else {
                // Keep the server alive on an unexpected route: the request
                // line stays in `seen` and surfaces in a later accept timeout,
                // instead of the thread dying or the test hanging.
                response("{}", "HTTP/1.1 400 Bad Request")
            };
            stream
                .write_all(payload.as_bytes())
                .expect("write the loopback response");
        }
        seen
    });
    (base, server)
}

/// A locally generated protected key plus a keyless sync body. `Session` has
/// no public setter for these values, so the `unlock_and_import_with` seam
/// (auth.rs:896-941) supplies them directly to the four failure branches.
fn unlock_fixture() -> (MasterKey, String, openwarden::SyncData) {
    let master_key = MasterKey::from_bytes([0x11; 32]);
    let stretched = master_key.stretch();
    let protected = EncString::encrypt(&stretched, &[0x22; 64])
        .expect("a 64-byte user key must encrypt")
        .to_string();
    let sync =
        crate::vault_sync::parse_sync(br#"{"profile":{"id":"user-1"},"folders":[],"ciphers":[]}"#)
            .expect("sync JSON should parse");
    (master_key, protected, sync)
}

fn locked_import(
    _vault: &openwarden::Vault,
) -> Result<crate::model::Vault, crate::vault_sync::SyncError> {
    Err(crate::vault_sync::SyncError::Locked)
}

thread_local! {
    /// The exact KDF openwarden stored on the vault in [`recording_import`].
    /// `Kdf` is `Copy`, and `Option<Kdf>` keeps the `None` arm observable.
    static SEEN_KDF: std::cell::RefCell<Vec<Option<Kdf>>> =
        const { std::cell::RefCell::new(Vec::new()) };
}

fn recording_import(
    vault: &openwarden::Vault,
) -> Result<crate::model::Vault, crate::vault_sync::SyncError> {
    SEEN_KDF.with(|seen| seen.borrow_mut().push(vault.key_state().kdf));
    crate::vault_sync::import_logins(vault)
}

// Each Rust test runs on its own thread, so a thread-local flag gives the two
// KDF tests independent state. A process-global `AtomicBool` let one test's
// `store(false)` land between the other test's import and its assertion,
// making the "KDF reached openwarden" check intermittently fail.
thread_local! {
    /// Set by [`observing_import`] when the production KDF reaches openwarden.
    static SAW_KDF: Cell<bool> = const { Cell::new(false) };
}

/// A policy-valid PBKDF2 KDF, used to exercise the `Some(Kdf)` path.
const TEST_KDF: Kdf = Kdf::Pbkdf2 {
    iterations: 100_000,
};

fn observing_import(
    vault: &openwarden::Vault,
) -> Result<crate::model::Vault, crate::vault_sync::SyncError> {
    SAW_KDF.with(|flag| flag.set(vault.key_state().kdf == Some(TEST_KDF)));
    crate::vault_sync::import_logins(vault)
}

// --- AS02: /api/sync が 200 を返す 2 分岐（parse 失敗時の復元と正常系） ---

/// Isolate the process-global XDG roots so `save_default` / `load_default`
/// cannot see a cache left by another test or by the host session.
struct SyncRouteEnvGuard {
    previous: [(&'static str, Option<std::ffi::OsString>); 2],
}

impl SyncRouteEnvGuard {
    /// The caller must hold `crate::limits::env_lock()` for the entire life of
    /// the returned guard: XDG variables are process-global and the other
    /// suites swap them under that same mutex. Do NOT take the lock in here —
    /// callers already hold it while this runs, so re-locking would deadlock
    /// recursively (std::sync::Mutex is not reentrant).
    fn isolated() -> (tempfile::TempDir, Self) {
        let temp = tempfile::tempdir().expect("a temporary directory");
        let previous = [
            ("XDG_CACHE_HOME", std::env::var_os("XDG_CACHE_HOME")),
            ("XDG_CONFIG_HOME", std::env::var_os("XDG_CONFIG_HOME")),
        ];
        std::env::set_var("XDG_CACHE_HOME", temp.path().join("cache-home"));
        std::env::set_var("XDG_CONFIG_HOME", temp.path().join("config-home"));
        (temp, Self { previous })
    }
}

impl Drop for SyncRouteEnvGuard {
    fn drop(&mut self) {
        for (key, previous) in self.previous.iter_mut() {
            match previous.take() {
                Some(value) => std::env::set_var(*key, value),
                None => std::env::remove_var(*key),
            }
        }
    }
}

mod cache_fallback;
mod config_validation_1;
mod config_validation_2;
mod error_conversions;
mod error_details;
mod kdf_derivation;
mod loopback_flow;
mod secret_handling;
mod ssrf_and_hosts;
mod unlock_flow;
