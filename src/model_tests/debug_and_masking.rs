use super::*;

#[test]
fn debug_never_reveals_item_secrets() {
    let item = VaultItem::new(
        "1",
        "Sample",
        ItemData::Login {
            username: "alice".into(),
            password: Zeroizing::new("super-secret-pw".into()),
            totp: Zeroizing::new("JBSWY3DPEHPK3PXP".into()),
            uris: vec![],
        },
    );
    let debug = format!("{item:?}");
    assert!(debug.contains("Sample"));
    assert!(!debug.contains("super-secret-pw"), "{debug}");
    assert!(!debug.contains("JBSWY3DPEHPK3PXP"), "{debug}");

    let card = VaultItem::new(
        "2",
        "Card",
        ItemData::Card(CardData {
            number: "4111111111111234".into(),
            code: "987".into(),
            ..CardData::default()
        }),
    );
    let debug = format!("{card:?}");
    assert!(!debug.contains("4111111111111234"), "{debug}");
    assert!(!debug.contains("987"), "{debug}");

    let ssh = VaultItem::new(
        "3",
        "Key",
        ItemData::SshKey(SshKeyData {
            private_key: "PRIVATE-KEY-MATERIAL".into(),
            ..SshKeyData::default()
        }),
    );
    let debug = format!("{ssh:?}");
    assert!(!debug.contains("PRIVATE-KEY-MATERIAL"), "{debug}");

    // Free-form notes are secret-bearing too. The manual `VaultItem` Debug
    // (model.rs:672-686) masks the whole value, including through `Vault`'s
    // derived Debug, while search and serde still see the plain text.
    const NOTES_SECRET: &str = "NOTES-SECRET-recovery-code-7X";
    let mut noted = VaultItem::new(
        "4",
        "Noted",
        ItemData::SecureNote {
            text: String::new().into(),
        },
    );
    noted.notes = Zeroizing::new(NOTES_SECRET.to_string());
    let debug = format!("{noted:?}");
    assert!(!debug.contains(NOTES_SECRET), "{debug}");
    assert!(debug.contains("notes: \"[redacted]\""), "{debug}");
    let vault_debug = format!(
        "{:?}",
        Vault {
            items: vec![noted.clone()],
            folders: Vec::new(),
        }
    );
    assert!(!vault_debug.contains(NOTES_SECRET), "{vault_debug}");
    assert!(noted.matches_query("recovery-code"), "only Debug is masked");
    assert!(serde_json::to_string(&noted)
        .unwrap()
        .contains(NOTES_SECRET));
}

#[test]
fn mask_uri_keeps_scheme_host_and_port_only() {
    assert_eq!(
        mask_uri("https://example.com/login?token=secret"),
        "https://example.com"
    );
    assert_eq!(
        mask_uri("http://user:pass@example.com:8080/a"),
        "http://example.com:8080"
    );
    assert_eq!(mask_uri("not a url"), "(不正な URI)");
}

#[test]
fn mask_uri_handles_ipv6_and_credentials() {
    assert_eq!(mask_uri("https://[::1]:8443/path"), "https://[::1]:8443");
    assert_eq!(
        mask_uri("https://user:token@[2001:db8::1]/secret"),
        "https://[2001:db8::1]"
    );
    assert_eq!(mask_uri("ftp://example.com/x"), "ftp://example.com");
}

#[test]
fn mask_uri_handles_schemes_without_a_host() {
    // `url::Url::parse` accepts opaque, non-hierarchical URLs with no host.
    // The masker must keep the scheme and return an empty authority rather
    // than fabricating a host from the path (model.rs:86-112).
    assert_eq!(mask_uri("mailto:alice@example.com"), "mailto://");
    assert_eq!(mask_uri("data:text/plain,hello"), "data://");
    assert_eq!(mask_uri("about:blank"), "about://");
    // A real host still wins when a `//` authority is present.
    assert_eq!(mask_uri("custom://host/path"), "custom://host");
}

#[test]
fn mask_uri_nul_sentinel_is_not_read_as_a_scheme() {
    use crate::vault_sync::UNDECRYPTABLE_URI;

    assert!(UNDECRYPTABLE_URI.starts_with('\0'));
    assert_eq!(mask_uri(UNDECRYPTABLE_URI), "（復号できませんでした）");
    assert_eq!(
        mask_uri("\0https://example.com/path"),
        "（復号できませんでした）"
    );
    // Already-rendered statuses survive a second pass unchanged: findings may
    // be built from either a raw URI or a previously masked one.
    assert_eq!(
        mask_uri("（復号できませんでした）"),
        "（復号できませんでした）"
    );
    assert_eq!(mask_uri("(不正な URI)"), "(不正な URI)");
}

#[test]
fn debug_masks_identity_and_uri_details() {
    let identity = VaultItem::new(
        "1",
        "Person",
        ItemData::Identity(IdentityData {
            first_name: "Alice".into(),
            last_name: "Smith".into(),
            email: "alice@example.com".into(),
            phone: "090-1234-5678".into(),
            address: "1 Main St".into(),
            company: "Acme".into(),
        }),
    );
    let debug = format!("{identity:?}");
    for secret in [
        "Alice",
        "Smith",
        "alice@example.com",
        "090-1234-5678",
        "1 Main St",
        "Acme",
    ] {
        assert!(!debug.contains(secret), "{debug}");
    }
    assert!(debug.contains("[redacted]"), "{debug}");

    let login = VaultItem::new(
        "2",
        "Site",
        ItemData::Login {
            username: "u".into(),
            password: Zeroizing::new("p".into()),
            totp: Zeroizing::new(String::new()),
            uris: vec![LoginUri::new("https://user:token@example.com/secret")],
        },
    );
    let debug = format!("{login:?}");
    assert!(debug.contains("https://example.com"), "{debug}");
    assert!(!debug.contains("token"), "{debug}");
}

#[test]
fn password_and_totp_secrets_are_not_searchable() {
    let item = login(
        "1",
        "Login",
        "alice",
        "super-secret-pw",
        "https://example.com",
    );
    let mut secret_item = item;
    let replaced = if let ItemData::Login { totp, .. } = &mut secret_item.data {
        // Reassignment drops (and zeroizes) the previous secret buffer.
        *totp = Zeroizing::new("JBSWY3DPEHPK3PXP".into());
        true
    } else {
        false
    };
    assert!(replaced, "the test item must be a login with a TOTP field");
    // matches_query is public and normalizes its needle itself, so raw input
    // works even when the caller bypasses Vault::view().
    assert!(secret_item.matches_query("alice"));
    assert!(secret_item.matches_query("ALICE"));
    assert!(!secret_item.matches_query("super-secret-pw"));
    assert!(!secret_item.matches_query("jbswy3dpehpk3pxp"));
}

#[test]
fn unspaced_card_numbers_are_also_masked_to_last_four() {
    let mut vault = Vault::new();
    vault.items.push(VaultItem::new(
        "c",
        "Visa",
        ItemData::Card(CardData {
            number: "4111111111111234".into(),
            ..CardData::default()
        }),
    ));
    assert_eq!(vault.view(&Filter::All, "1234", SortKey::NameAsc).len(), 1);
    // The full PAN must never be searchable, with or without spaces.
    assert_eq!(
        vault
            .view(&Filter::All, "411111111111", SortKey::NameAsc)
            .len(),
        0
    );
}

#[test]
fn login_secret_fields_are_zeroizing_buffers() {
    let mut item = login("1", "Site", "alice", "old-pw", "https://example.com");
    if let ItemData::Login { password, totp, .. } = &mut item.data {
        // Assigning a `Zeroizing<String>` compiles only because both fields
        // now have that exact type; the old buffer is wiped on replacement.
        *password = Zeroizing::new("replacement-pw".to_string());
        *totp = Zeroizing::new("JBSWY3DPEHPK3PXP".to_string());
    }
    assert_eq!(item.password(), Some("replacement-pw"));
    assert_eq!(item.totp_secret(), Some("JBSWY3DPEHPK3PXP"));
    let (username, password, totp, uris) = item.login().unwrap();
    assert_eq!(username, "alice");
    assert_eq!(password, "replacement-pw");
    assert_eq!(totp, "JBSWY3DPEHPK3PXP");
    assert_eq!(uris.len(), 1);
    let debug = format!("{item:?}");
    assert!(!debug.contains("old-pw"), "{debug}");
    assert!(!debug.contains("replacement-pw"), "{debug}");
    assert!(!debug.contains("JBSWY3DPEHPK3PXP"), "{debug}");
}

#[test]
fn cardholder_name_is_redacted_in_debug_but_brand_stays_visible() {
    let card = VaultItem::new(
        "c",
        "Card",
        ItemData::Card(CardData {
            cardholder_name: "Ada Lovelace".into(),
            brand: "Visa".into(),
            number: "4111111111111234".into(),
            code: "987".into(),
            ..CardData::default()
        }),
    );
    let debug = format!("{card:?}");
    assert!(!debug.contains("Ada Lovelace"), "{debug}");
    assert!(!debug.contains("Ada"), "{debug}");
    assert!(!debug.contains("4111111111111234"), "{debug}");
    assert!(!debug.contains("987"), "{debug}");
    assert!(debug.contains("Visa"), "{debug}");
    assert!(debug.contains("[redacted]"), "{debug}");
}

#[test]
fn login_username_is_redacted_in_debug() {
    // Regression for model.rs:608-632: the manual `ItemData` Debug prints a
    // placeholder for username, not the actual value.
    let item = login(
        "1",
        "Sample",
        "alice@example.com",
        "super-secret-pw",
        "https://example.com",
    );
    let debug = format!("{item:?}");
    assert!(debug.contains("Sample"), "{debug}");
    assert!(!debug.contains("alice@example.com"), "{debug}");
    assert!(!debug.contains("alice"), "{debug}");
    assert!(!debug.contains("super-secret-pw"), "{debug}");
}

#[test]
fn secure_note_debug_masks_the_note_text() {
    const SECRET: &str = "TOP SECRET NOTE TEXT";
    let item = VaultItem::new(
        "n",
        "Private note",
        ItemData::SecureNote {
            text: SECRET.into(),
        },
    );
    let data_debug = format!("{:?}", item.data);
    let item_debug = format!("{item:?}");
    let vault_debug = format!(
        "{:?}",
        Vault {
            items: vec![item],
            folders: Vec::new(),
        }
    );
    for rendered in [&data_debug, &item_debug, &vault_debug] {
        assert!(!rendered.contains(SECRET), "{rendered}");
        assert!(rendered.contains("[redacted]"), "{rendered}");
    }
    // Search and serde still see the plain text: only Debug is masked.
    let note = VaultItem::new(
        "n",
        "Private note",
        ItemData::SecureNote {
            text: SECRET.into(),
        },
    );
    assert!(note.matches_query("TOP SECRET"));
    assert!(serde_json::to_string(&note).unwrap().contains(SECRET));
}

#[test]
fn card_and_notes_secrets_keep_their_wire_and_length_shape() {
    // Both layers of redaction must survive the Zeroizing change: the manual
    // `CardData` / `VaultItem` Debug implementations mask the original text,
    // while search, character counts and serde still see it verbatim.
    let mut item = VaultItem::new(
        "zero-1",
        "Card",
        ItemData::Card(CardData {
            number: "4111 1111 1111 1234".into(),
            code: "987".into(),
            ..CardData::default()
        }),
    );
    item.notes = Zeroizing::new("recovery-code-7X".to_string());

    let debug = format!("{item:?}");
    assert!(!debug.contains("4111 1111 1111 1234"), "{debug}");
    assert!(!debug.contains("recovery-code-7X"), "{debug}");
    assert!(debug.contains("notes: \"[redacted]\""), "{debug}");

    let json = serde_json::to_value(&item).unwrap();
    assert_eq!(
        json["data"]["number"],
        serde_json::json!("4111 1111 1111 1234")
    );
    assert_eq!(json["data"]["code"], serde_json::json!("987"));
    assert_eq!(json["notes"], serde_json::json!("recovery-code-7X"));
    let restored: VaultItem = serde_json::from_value(json).unwrap();
    assert_eq!(restored, item);

    // UI consumers count characters and search the same text as before.
    let ItemData::Card(card) = &item.data else {
        panic!("fixture must be a card")
    };
    assert_eq!(card.number.len(), 19);
    assert_eq!(card.code.len(), 3);
    assert_eq!(item.notes.len(), 16);
    assert!(item.matches_query("recovery-code"));
}

#[test]
fn vault_item_debug_shows_non_secret_metadata_and_masks_notes() {
    // model.rs:672-686 prints every non-secret metadata field verbatim while
    // replacing the secret-bearing notes wholesale. Diagnostics must stay
    // useful (id / folder / favorite / revision) without revealing notes.
    let mut item = VaultItem::new(
        "item-42",
        "Visible Name",
        ItemData::Login {
            username: "alice".into(),
            password: Zeroizing::new("pw-secret".into()),
            totp: Zeroizing::new("JBSWY3DPEHPK3PXP".into()),
            uris: vec![],
        },
    );
    item.folder_id = Some("folder-7".into());
    item.favorite = true;
    item.revision_date = 1_700_000_000;
    item.notes = Zeroizing::new("RECOVERY-NOTE-SECRET".into());

    let debug = format!("{item:?}");
    for visible in [
        "VaultItem",
        "item-42",
        "Visible Name",
        "folder-7",
        "favorite: true",
        "revision_date: 1700000000",
        "notes: \"[redacted]\"",
    ] {
        assert!(debug.contains(visible), "missing {visible:?}: {debug}");
    }
    assert!(!debug.contains("RECOVERY-NOTE-SECRET"), "{debug}");
    assert!(!debug.contains("pw-secret"), "{debug}");
    assert!(!debug.contains("JBSWY3DPEHPK3PXP"), "{debug}");
}

#[test]
fn debug_distinguishes_an_empty_totp_from_a_populated_one() {
    // The manual `ItemData` Debug (model.rs:608-632) prints an empty string
    // for an unset TOTP and a redaction marker for a set one.
    let mut item = login("1", "Sample", "alice", "pw", "https://example.com");
    assert_eq!(item.totp_secret(), Some(""));
    let empty = format!("{item:?}");
    assert!(empty.contains("totp: \"\""), "{empty}");
    assert!(!empty.contains("totp: \"[redacted]\""), "{empty}");

    if let ItemData::Login { totp, .. } = &mut item.data {
        *totp = Zeroizing::new("JBSWY3DPEHPK3PXP".to_string());
    }
    let populated = format!("{item:?}");
    assert!(populated.contains("totp: \"[redacted]\""), "{populated}");
    assert!(!populated.contains("JBSWY3DPEHPK3PXP"), "{populated}");
    assert!(!populated.contains("totp: \"\""), "{populated}");
}

#[test]
fn zeroizing_text_display_prints_the_plain_text_while_debug_masks_it() {
    let secret = ZeroizingText::new("plain-text-secret");
    // Display is the rendering path and deliberately exposes the plaintext;
    // only Debug is masked (model.rs:245-255). The split is pinned so a future
    // "safety" change cannot silently break status/search text.
    assert_eq!(secret.as_str(), "plain-text-secret");
    assert_eq!(secret.to_string(), "plain-text-secret");
    assert_eq!(format!("{secret}"), "plain-text-secret");
    assert_eq!(format!("{secret:?}"), "[redacted]");
    assert_eq!(secret, ZeroizingText::from("plain-text-secret"));

    // A field using the serde adapter keeps the same split: JSON holds the
    // plain string, Debug prints only the marker.
    let note = VaultItem::new(
        "n",
        "Note",
        ItemData::SecureNote {
            text: ZeroizingText::new("NOTE-PLAINTEXT"),
        },
    );
    assert!(!format!("{note:?}").contains("NOTE-PLAINTEXT"));
    assert!(serde_json::to_string(&note)
        .unwrap()
        .contains("NOTE-PLAINTEXT"));
}

#[test]
fn mask_uri_drops_fragment_tokens() {
    // `mask_uri` (model.rs:86-112) keeps only scheme + host + port, so an
    // OAuth token in the fragment cannot reach a report or a Debug line.
    assert_eq!(
        mask_uri("https://example.com/cb#access_token=FRAGMENT_TOKEN&state=ok"),
        "https://example.com"
    );
    assert_eq!(
        mask_uri("https://example.com:8443/cb#code=FRAGMENT_CODE"),
        "https://example.com:8443"
    );
    // A '?' after '#' belongs to the fragment, not to a query.
    assert_eq!(
        mask_uri("https://user:secret@example.com/cb#next=1?token=FRAG_LATE_TOKEN"),
        "https://example.com"
    );

    // Only presentation is masked: the raw URI stays in the search haystack.
    let item = login(
        "1",
        "CB",
        "u",
        "p",
        "https://example.com/cb#token=RAW_FRAGMENT_TOKEN",
    );
    assert!(item.matches_query("RAW_FRAGMENT_TOKEN"));
    assert!(!format!("{item:?}").contains("RAW_FRAGMENT_TOKEN"));
}

#[test]
fn mask_uri_drops_scheme_default_ports() {
    // `url::Url::port()` reports None for a port equal to the scheme default
    // (model.rs:82-110), so explicitly written `:443` / `:80` must not survive
    // into a report or a Debug line. Non-default ports are kept verbatim.
    for (raw, expected) in [
        ("https://example.com:443/login", "https://example.com"),
        ("http://example.com:80/login", "http://example.com"),
        ("https://example.com:8443/login", "https://example.com:8443"),
        ("http://example.com:8080/login", "http://example.com:8080"),
    ] {
        assert_eq!(mask_uri(raw), expected, "{raw}");
    }
    // Credentials, path and query are still stripped alongside the port.
    assert_eq!(
        mask_uri("https://user:token@example.com:443/path?token=secret"),
        "https://example.com"
    );
    // Masking stays idempotent for both the default-port and explicit-port forms.
    assert_eq!(mask_uri("https://example.com"), "https://example.com");
    assert_eq!(
        mask_uri("https://example.com:8443"),
        "https://example.com:8443"
    );
}

#[test]
fn card_debug_keeps_expiry_but_masks_secrets() {
    // `CardData`'s manual Debug (model.rs:506-516) keeps the harmless brand and
    // expiry as diagnostics while masking the cardholder, number and code.
    let card = CardData {
        cardholder_name: "Ada Lovelace".into(),
        brand: "Visa".into(),
        number: "4111111111111234".into(),
        exp_month: "07".into(),
        exp_year: "2031".into(),
        code: "987".into(),
    };
    let debug = format!("{card:?}");

    assert!(debug.contains("CardData"), "{debug}");
    assert!(debug.contains("brand: \"Visa\""), "{debug}");
    assert!(debug.contains("exp_month: \"07\""), "{debug}");
    assert!(debug.contains("exp_year: \"2031\""), "{debug}");
    for secret in ["Ada Lovelace", "4111111111111234", "987"] {
        assert!(!debug.contains(secret), "leaked {secret}: {debug}");
    }
}

#[test]
fn mask_uri_embedded_nul_is_not_the_decryption_sentinel() {
    use crate::vault_sync::UNDECRYPTABLE_URI;

    // Only a LEADING NUL selects the undecryptable status branch (model.rs:106-132).
    assert_eq!(mask_uri(UNDECRYPTABLE_URI), "（復号できませんでした）");
    assert_eq!(
        mask_uri("\0https://example.com/path"),
        "（復号できませんでした）"
    );

    // An embedded NUL inside the host is a forbidden host code point for
    // `url::Url`, so parsing fails and the value takes the same invalid-URI
    // arm as any other unparsable input. It must NOT be reported as a
    // decryption failure just because it contains a NUL byte.
    for raw in [
        "https://exa\0mple.com/path",
        "https://user:pass@exa\0mple.com:8443/path",
    ] {
        assert_eq!(mask_uri(raw), "(不正な URI)", "{raw:?}");
    }

    // A NUL in the path/query does not change the host, so masking still
    // reduces the value to scheme + host + port and never leaks the tail.
    assert_eq!(
        mask_uri("https://example.com/pa\0th?token=SECRET"),
        "https://example.com"
    );
    assert_eq!(
        mask_uri("https://example.com:8443/pa\0th?token=SECRET"),
        "https://example.com:8443"
    );
    for masked in [
        mask_uri("https://exa\0mple.com/path"),
        mask_uri("https://example.com/pa\0th?token=SECRET"),
    ] {
        assert!(!masked.contains('\0'), "{masked:?}");
        assert!(!masked.contains("SECRET"), "{masked:?}");
    }
}

#[test]
fn item_data_debug_pins_the_empty_totp_branch() {
    // The manual `ItemData` Debug (model.rs:640-664) renders an unset TOTP as
    // `totp: ""` and any non-empty value as `[redacted]`. Exercise the branch
    // directly on the payload, not only through `VaultItem`'s wrapper.
    let data = ItemData::Login {
        username: "u".into(),
        password: Zeroizing::new("pw".into()),
        totp: Zeroizing::new(String::new()),
        uris: vec![],
    };
    let empty = format!("{data:?}");
    assert!(empty.contains("totp: \"\""), "{empty}");
    assert!(!empty.contains("totp: \"[redacted]\""), "{empty}");

    // Whitespace is a non-empty value: it takes the redacted branch, so no
    // part of it reaches the log line.
    let blank = ItemData::Login {
        username: "u".into(),
        password: Zeroizing::new("pw".into()),
        totp: Zeroizing::new("   ".into()),
        uris: vec![],
    };
    let blank_debug = format!("{blank:?}");
    assert!(
        blank_debug.contains("totp: \"[redacted]\""),
        "{blank_debug}"
    );
    assert!(!blank_debug.contains("   \""), "{blank_debug}");

    let set = ItemData::Login {
        username: "u".into(),
        password: Zeroizing::new("pw".into()),
        totp: Zeroizing::new("JBSWY3DPEHPK3PXP".into()),
        uris: vec![],
    };
    let populated = format!("{set:?}");
    assert!(populated.contains("totp: \"[redacted]\""), "{populated}");
    assert!(!populated.contains("JBSWY3DPEHPK3PXP"), "{populated}");
    assert!(!populated.contains("totp: \"\""), "{populated}");
}

#[test]
fn login_uri_debug_shows_the_numeric_match_type_and_masks_the_uri() {
    // The manual Debug (model.rs:562-569) masks the URI but keeps `match_type`
    // verbatim: diagnostics must be able to distinguish a Host rule from a
    // Never rule without ever showing credentials embedded in the URI.
    let uri = LoginUri {
        uri: "https://user:token@example.com/secret?key=VALUE".into(),
        match_type: Some(4),
    };
    let debug = format!("{uri:?}");
    assert!(debug.contains("LoginUri"), "{debug}");
    assert!(debug.contains("uri: \"https://example.com\""), "{debug}");
    assert!(debug.contains("match_type: Some(4)"), "{debug}");
    for leaked in ["user:token", "token", "/secret", "key=VALUE", "VALUE"] {
        assert!(!debug.contains(leaked), "leaked {leaked:?}: {debug}");
    }

    // None and every other number stay distinguishable in the same field.
    let none = format!("{:?}", LoginUri::new("https://example.com"));
    let never = format!(
        "{:?}",
        LoginUri {
            uri: "https://example.com".into(),
            match_type: Some(5),
        }
    );
    assert!(none.contains("match_type: None"), "{none}");
    assert!(never.contains("match_type: Some(5)"), "{never}");
    assert_ne!(none, never, "Debug must not collapse distinct match types");
}
