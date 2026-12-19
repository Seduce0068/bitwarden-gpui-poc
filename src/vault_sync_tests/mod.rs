#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use crate::vault_sync::*;

const REAL_PASSWORD: &str = "vT7#kQm2!zR9wP4$xL8@";

const REAL_TOTP: &str =
    "otpauth://totp/Example:alice@example.com?secret=GEZDGNBVGY3TQOJQ&issuer=Example";

const TOTP_AT: u64 = 1_700_000_000;

/// Minimal personal login cipher: no encrypted fields, so a zero test key
/// is enough for the metadata-only import path.
fn cipher(id: &str, revision: &str) -> serde_json::Value {
    serde_json::json!({
        "id": id,
        "type": 1,
        "name": null,
        "login": { "uris": [] },
        "revisionDate": revision,
    })
}

fn unlocked_vault(ciphers: &[serde_json::Value]) -> openwarden::Vault {
    let key = openwarden::UserKey::from_bytes(&[0u8; 64]).expect("a 64-byte test key");
    let state = openwarden::KeyState {
        protected_key: String::new(),
        kdf: None,
    };
    let mut vault = openwarden::Vault::open(key, state);
    let body = serde_json::json!({
        "profile": { "id": "user-1" },
        "folders": [],
        "ciphers": ciphers,
    })
    .to_string();
    let sync = parse_sync(body.as_bytes()).expect("sync JSON should parse");
    vault.apply_sync(sync).expect("sync should apply");
    vault
}

/// Build a vault that keeps duplicate ciphers, bypassing `parse_sync`'s
/// pre-sync dedup. The import layer's `ImportAudit` contract is defined for
/// duplicates handed directly to `import_logins_with_audit`, so those tests
/// construct their vault this way instead of going through `parse_sync`.
fn unlocked_vault_raw(ciphers: &[serde_json::Value]) -> openwarden::Vault {
    let key = openwarden::UserKey::from_bytes(&[0u8; 64]).expect("a 64-byte test key");
    let state = openwarden::KeyState {
        protected_key: String::new(),
        kdf: None,
    };
    let mut vault = openwarden::Vault::open(key, state);
    let body = serde_json::json!({
        "profile": { "id": "user-1" },
        "folders": [],
        "ciphers": ciphers,
    })
    .to_string();
    let sync = openwarden::SyncData::from_json(body.as_bytes()).expect("sync JSON should parse");
    vault.apply_sync(sync).expect("sync should apply");
    vault
}

fn vault_from_body(body: &[u8]) -> openwarden::Vault {
    let key = openwarden::UserKey::from_bytes(&[0u8; 64]).expect("a 64-byte test key");
    let state = openwarden::KeyState {
        protected_key: String::new(),
        kdf: None,
    };
    let mut vault = openwarden::Vault::open(key, state);
    let sync = parse_sync(body).expect("sync JSON should parse");
    vault.apply_sync(sync).expect("sync should apply");
    vault
}

/// Uppercase the first ASCII letter of every JSON key, recursively, to mimic
/// a Vaultwarden server that returns PascalCase wire keys.
fn pascalize(value: &mut serde_json::Value) {
    match value {
        serde_json::Value::Object(map) => {
            for (key, mut child) in std::mem::take(map) {
                pascalize(&mut child);
                let mut chars = key.chars();
                let pascal = match chars.next() {
                    Some(first) => first.to_ascii_uppercase().to_string() + chars.as_str(),
                    None => String::new(),
                };
                map.insert(pascal, child);
            }
        }
        serde_json::Value::Array(items) => {
            for item in items {
                pascalize(item);
            }
        }
        _ => {}
    }
}

/// A folder whose `name` is not a valid `EncString` is stored as `None` by
/// `SyncData::from_json`, which makes `folder_name` fail at read time with
/// `MalformedEncString`.
fn vault_with_folders(
    folders: &[serde_json::Value],
    ciphers: &[serde_json::Value],
) -> openwarden::Vault {
    let key = openwarden::UserKey::from_bytes(&[0u8; 64]).expect("a 64-byte test key");
    let state = openwarden::KeyState {
        protected_key: String::new(),
        kdf: None,
    };
    let mut vault = openwarden::Vault::open(key, state);
    let body = serde_json::json!({
        "profile": { "id": "user-1" },
        "folders": folders,
        "ciphers": ciphers,
    })
    .to_string();
    let sync = parse_sync(body.as_bytes()).expect("sync JSON should parse");
    vault.apply_sync(sync).expect("sync should apply");
    vault
}

/// A personal login whose fields are real `EncString` ciphertexts, matching
/// what `/api/sync` returns after an actual unlock. The zero user key from
/// `unlocked_vault` is also the item key when the cipher has no own `key`.
fn encrypted_login(id: &str, password: &str, totp: &str) -> serde_json::Value {
    let key = openwarden::SymmetricKey::from_bytes(&[0u8; 64]).expect("a 64-byte test key");
    let enc = |plain: &[u8]| {
        serde_json::json!(openwarden::EncString::encrypt(&key, plain)
            .expect("field should encrypt")
            .to_string())
    };
    serde_json::json!({
        "id": id,
        "type": 1,
        "name": enc(b"Example Login"),
        "login": {
            "username": enc(b"alice@example.com"),
            "password": enc(password.as_bytes()),
            "totp": enc(totp.as_bytes()),
            "uris": [{ "uri": enc(b"https://example.com") }],
        },
        "revisionDate": "2024-01-01T00:00:00Z",
    })
}

mod cipher_dedup;
mod decryption_and_markers;
mod exclusions_and_folders;
mod key_normalization;
mod revision_dates;
mod sync_parsing;
