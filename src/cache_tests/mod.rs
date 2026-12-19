#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use crate::cache::*;

fn body() -> Vec<u8> {
    br#"{
        "profile": {"id": "user-1"},
        "folders": [{"id": "f1", "name": "2.work"}],
        "ciphers": []
    }"#
    .to_vec()
}

/// Write a fixture with the same owner-only mode the production writer uses.
/// Raw `std::fs::write` creates group/world-readable files under a typical
/// umask, which the read-side private-file check now refuses.
fn write_fixture(path: &std::path::Path, contents: &[u8]) {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).unwrap();
    }
    std::fs::write(path, contents).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
}

// --- Cache-directory migration (default path -> XDG cache, legacy read-only) ---

// Environment variables are process-global. Use the same mutex as
// `settings_tests` so an `XDG_CONFIG_HOME` swap there cannot overlap one here.
#[cfg(target_os = "linux")]
use crate::limits::env_lock;

#[cfg(target_os = "linux")]
struct EnvGuard {
    key: &'static str,
    previous: Option<std::ffi::OsString>,
}

#[cfg(target_os = "linux")]
impl EnvGuard {
    fn set(key: &'static str, value: &std::path::Path) -> Self {
        let previous = std::env::var_os(key);
        std::env::set_var(key, value);
        Self { key, previous }
    }
}

#[cfg(target_os = "linux")]
impl Drop for EnvGuard {
    fn drop(&mut self) {
        match self.previous.take() {
            Some(value) => std::env::set_var(self.key, value),
            None => std::env::remove_var(self.key),
        }
    }
}

mod expiry;
mod io_and_errors;
mod paths_and_restore;
mod permissions;
mod url_masking_encoding;
mod url_masking_nested;
mod url_masking_numeric;
mod url_masking_params;
mod url_masking_userinfo;
mod validation_and_sanitization;
