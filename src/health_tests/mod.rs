#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use crate::generator::{entropy_bits, DIGITS, LOWERCASE, SYMBOLS, UPPERCASE};
use crate::health::*;
use crate::model::{CardData, ItemData, ItemKind, LoginUri, SshKeyData, VaultItem};
use crate::vault_sync::{is_undecryptable_password, UNDECRYPTABLE_PASSWORD, UNDECRYPTABLE_TOTP};
use zeroize::Zeroizing;

const NOW: i64 = 1_700_000_000;

fn login(id: &str, name: &str, password: &str, uri: &str, totp: &str) -> VaultItem {
    VaultItem::new(
        id,
        name,
        ItemData::Login {
            username: "user".into(),
            password: Zeroizing::new(password.to_string()),
            totp: Zeroizing::new(totp.to_string()),
            uris: vec![LoginUri::new(uri)],
        },
    )
}

fn report_of(items: Vec<VaultItem>) -> Report {
    let mut vault = Vault::new();
    vault.items = items;
    audit(&vault, Thresholds::default(), NOW)
}

fn upper_first(word: &str) -> String {
    let mut chars = word.chars();
    match chars.next() {
        Some(first) => first.to_ascii_uppercase().to_string() + chars.as_str(),
        None => String::new(),
    }
}

fn upper_second(word: &str) -> String {
    let mut chars = word.chars();
    match (chars.next(), chars.next()) {
        (Some(first), Some(second)) => {
            format!("{first}{}", second.to_ascii_uppercase()) + chars.as_str()
        }
        _ => word.to_string(),
    }
}

// --- R2-CORE-147: Unicode combining marks (Mn/Mc/Me) in passwords ---
//
// Test basis: `has_wide` (health.rs:370-375) excludes only non-ASCII Cc, Cf and
// Zs, and `visible_chars` (health.rs:604-610) folds the same three classes. A
// combining mark is in none of them, so it is counted into WIDE_POOL and kept
// by the normalization used by the pattern checks. These tests characterize
// that behavior (including its overestimate) rather than asserting it is
// desirable; a future change to score marks as decoration must update them.

/// Seven distinct marks spanning Mn, Mc and Me. Distinct code points matter:
/// one repeated mark takes the 0-bit all-same branch and hides the pool.
const COMBINING_MARKS: &str = "\u{0300}\u{0301}\u{0302}\u{093e}\u{093f}\u{20dd}\u{20de}";

mod audit_names_and_stale;
mod audit_passwords;
mod audit_uris_and_totp;
mod decoration_and_pins;
mod dictionary_matching;
mod entropy_and_pools;
mod passphrase_scoring;
mod reporting_and_text;
