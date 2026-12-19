#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use super::unicode_normalize::{comparison_key, nfkd};
use crate::model::*;
use zeroize::Zeroizing;

fn login(id: &str, name: &str, username: &str, password: &str, uri: &str) -> VaultItem {
    VaultItem::new(
        id,
        name,
        ItemData::Login {
            username: username.to_string(),
            password: Zeroizing::new(password.to_string()),
            totp: Zeroizing::new(String::new()),
            uris: vec![LoginUri::new(uri)],
        },
    )
}

fn sample() -> Vault {
    let mut vault = Vault::new();
    vault.folders.push(Folder {
        id: "f1".into(),
        name: "仕事".into(),
    });
    let mut github = login(
        "1",
        "GitHub",
        "alice",
        "hunter2",
        "https://github.com/login",
    );
    github.folder_id = Some("f1".into());
    github.favorite = true;
    github.revision_date = 100;
    let mut mail = login(
        "2",
        "Mail",
        "alice@example.com",
        "s3cret",
        "https://mail.example.com",
    );
    mail.revision_date = 200;
    let note = VaultItem::new(
        "3",
        "Wi-Fi",
        ItemData::SecureNote {
            text: "guest / guest".into(),
        },
    );
    vault.items = vec![github, mail, note];
    vault
}

/// A vault with one Login, one Card and one Identity (no SecureNote or
/// SshKey), each carrying `alice` in a searchable field, used to pin
/// filter/query intersection and kind counts.
fn mixed_kinds() -> Vault {
    let mut vault = Vault::new();
    vault.items = vec![
        login("l", "Login", "alice", "pw", "https://example.com"),
        VaultItem::new(
            "c",
            "Card",
            ItemData::Card(CardData {
                cardholder_name: "Alice Cardholder".into(),
                number: "4111111111111234".into(),
                ..CardData::default()
            }),
        ),
        VaultItem::new(
            "i",
            "Identity",
            ItemData::Identity(IdentityData {
                first_name: "Alice".into(),
                ..IdentityData::default()
            }),
        ),
    ];
    vault
}

// Generated with `ssh-keygen -t ed25519`; the expected fingerprint was
// confirmed independently by `ssh-keygen -lf` and Python's hashlib.
const REFERENCE_PUBLIC_KEY: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMVYTn6DgHoRS29obD0RhrnbKgHhM1eqLvmbTWMGwSmR fp-test@example";

const REFERENCE_FINGERPRINT: &str = "SHA256:rU5/Ssu4iQF+Dh5DRCbEpCjexkxaSKWYzYW9pUPi7R0";

fn ssh_key(public_key: &str, fingerprint: &str) -> SshKeyData {
    SshKeyData {
        public_key: public_key.to_string(),
        private_key: String::new().into(),
        fingerprint: fingerprint.to_string(),
    }
}

mod debug_and_masking;
mod filtering;
mod search_matching;
mod sorting_and_duplicates;
mod ssh_and_serde;
mod unicode_normalization;
mod uri_matching;
