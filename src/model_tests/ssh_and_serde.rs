use super::*;

#[test]
fn kind_round_trips_through_wire_numbers() {
    for kind in [
        ItemKind::Login,
        ItemKind::SecureNote,
        ItemKind::Card,
        ItemKind::Identity,
        ItemKind::SshKey,
    ] {
        assert_eq!(ItemKind::from_wire(kind.to_wire()), Some(kind));
    }
    assert_eq!(ItemKind::from_wire(0), None);
    assert_eq!(ItemKind::from_wire(6), None);
}

#[test]
fn item_kind_wire_numbers_are_one_through_five() {
    // Bitwarden's `type` field uses 1..=5 (model.rs:198-248). Pin each exact
    // number in both directions; the sibling round-trip test only proves the
    // two functions are inverses, so a simultaneous shift of every value
    // would go unnoticed there.
    for (number, kind) in [
        (1u8, ItemKind::Login),
        (2, ItemKind::SecureNote),
        (3, ItemKind::Card),
        (4, ItemKind::Identity),
        (5, ItemKind::SshKey),
    ] {
        assert_eq!(kind.to_wire(), number, "{kind:?}");
        assert_eq!(ItemKind::from_wire(number), Some(kind), "wire {number}");
    }
}

#[test]
fn item_kind_labels_cover_all_five_variants() {
    // `ItemKind::label` (model.rs:155-163) is the sidebar's display text; every
    // wire kind needs one, so the five arms are pinned in a table.
    for (kind, label) in [
        (ItemKind::Login, "ログイン"),
        (ItemKind::SecureNote, "メモ"),
        (ItemKind::Card, "カード"),
        (ItemKind::Identity, "ID"),
        (ItemKind::SshKey, "SSH鍵"),
    ] {
        assert_eq!(kind.label(), label, "{kind:?}");
    }
}

#[test]
fn favorites_folders_and_removal_round_trip() {
    let mut vault = sample();
    assert_eq!(vault.toggle_favorite("2"), Some(true));
    assert_eq!(vault.favorite_count(), 2);
    assert_eq!(vault.toggle_favorite("nope"), None);

    assert!(vault.set_folder("3", Some("f1".into())));
    assert!(!vault.set_folder("nope", None));
    assert_eq!(vault.folder_counts(), vec![("f1".to_string(), 2)]);

    // `None` removes the folder assignment rather than being ignored, and a
    // subsequent assignment is accepted again (model.rs:1020-1028).
    assert!(vault.set_folder("3", None));
    assert_eq!(vault.item("3").unwrap().folder_id, None);
    assert_eq!(vault.folder_counts(), vec![("f1".to_string(), 1)]);
    assert!(vault.set_folder("3", Some("f1".into())));
    assert_eq!(vault.item("3").unwrap().folder_id.as_deref(), Some("f1"));

    assert!(vault.remove("3"));
    assert!(!vault.remove("3"));
    assert_eq!(vault.len(), 2);

    assert_eq!(vault.folder_name("f1"), Some("仕事"));
    assert_eq!(vault.folder_name("nope"), None);
    assert!(vault.item("1").is_some());
    assert!(vault.item("nope").is_none());
}

#[test]
fn ssh_fingerprint_matches_openssh_reference() {
    let key = ssh_key(REFERENCE_PUBLIC_KEY, REFERENCE_FINGERPRINT);
    assert_eq!(key.verify_fingerprint(), FingerprintVerify::Match);
    assert!(key.fingerprint_matches());
}

#[test]
fn ssh_fingerprint_detects_a_stored_value_mismatch() {
    let key = ssh_key(
        REFERENCE_PUBLIC_KEY,
        "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
    );
    assert_eq!(
        key.verify_fingerprint(),
        FingerprintVerify::Mismatch {
            computed: REFERENCE_FINGERPRINT.to_string(),
        }
    );
    assert!(!key.fingerprint_matches());
}

#[test]
fn ssh_fingerprint_ignores_comment_and_extra_whitespace() {
    let key = ssh_key(
        "  ssh-ed25519   AAAAC3NzaC1lZDI1NTE5AAAAIMVYTn6DgHoRS29obD0RhrnbKgHhM1eqLvmbTWMGwSmR   someone@else  ",
        REFERENCE_FINGERPRINT,
    );
    assert_eq!(key.verify_fingerprint(), FingerprintVerify::Match);
}

#[test]
fn ssh_fingerprint_works_without_an_optional_comment_field() {
    // `sha256_fingerprint` reads only the algorithm label and the base64 blob
    // (model.rs:469-476). OpenSSH's trailing comment is optional, so a
    // two-field line must yield the same fingerprint as the commented key.
    let blob = REFERENCE_PUBLIC_KEY.split_whitespace().nth(1).unwrap();
    let two_fields = format!("ssh-ed25519 {blob}");
    for line in [
        two_fields.as_str(),
        "  ssh-ed25519   AAAAC3NzaC1lZDI1NTE5AAAAIMVYTn6DgHoRS29obD0RhrnbKgHhM1eqLvmbTWMGwSmR  ",
    ] {
        assert_eq!(
            super::ssh_fingerprint::sha256_fingerprint(line).as_deref(),
            Some(REFERENCE_FINGERPRINT),
            "line {line:?}"
        );
        let key = ssh_key(line, REFERENCE_FINGERPRINT);
        assert_eq!(
            key.verify_fingerprint(),
            FingerprintVerify::Match,
            "{line:?}"
        );
    }
}

#[test]
fn ssh_fingerprint_rejects_extra_base64_padding() {
    // Padding is optional, but a surplus `=` must not decode to the same blob:
    // otherwise distinct public-key lines would share one fingerprint
    // (model.rs:456-509).
    let canonical = super::ssh_fingerprint::sha256_fingerprint("ssh-ed25519 AQ== fp");
    assert!(canonical.is_some());
    for extra in [
        "ssh-ed25519 A=== fp",
        "ssh-ed25519 AQ=== fp",
        "ssh-ed25519 AQI== fp",
        "ssh-ed25519 AQID= fp",
        "ssh-ed25519 =AQ== fp",
        "ssh-ed25519 A=Q= fp",
    ] {
        assert_eq!(
            super::ssh_fingerprint::sha256_fingerprint(extra),
            None,
            "{extra}"
        );
    }
    // Unpadded and correctly padded forms of the same blob still agree.
    assert_eq!(
        super::ssh_fingerprint::sha256_fingerprint("ssh-ed25519 AQI fp"),
        super::ssh_fingerprint::sha256_fingerprint("ssh-ed25519 AQI= fp")
    );
}

#[test]
fn ssh_fingerprint_rejects_non_canonical_base64_padding_bits() {
    // The decoder must verify the unused low bits of the final base64
    // character (model.rs:410-419). `AQ==` is canonical for byte 0x01, while
    // `AR==` decodes to the same 0x01 only if those low bits are ignored.
    // Accepting it would let two different fingerprints map to one key blob.
    let canonical = "ssh-ed25519 AQ== fp";
    let noncanonical = "ssh-ed25519 AR== fp";

    let expected = super::ssh_fingerprint::sha256_fingerprint(canonical);
    assert!(
        expected.is_some(),
        "a one-byte blob is a valid base64 string"
    );
    assert_eq!(
        super::ssh_fingerprint::sha256_fingerprint(noncanonical),
        None,
        "a nonzero unused bit must be rejected"
    );

    // Two leftover bits: `AQI=` (bytes 01 02) is canonical; the third
    // character's low two bits must be zero, so `AQJ=` is rejected.
    assert!(super::ssh_fingerprint::sha256_fingerprint("ssh-ed25519 AQI= fp").is_some());
    assert_eq!(
        super::ssh_fingerprint::sha256_fingerprint("ssh-ed25519 AQJ= fp"),
        None
    );

    // Four leftover bits with no `=` padding are impossible; the two-character
    // form above covers that case. A full three-byte group leaves zero bits and
    // must continue to decode normally.
    assert!(super::ssh_fingerprint::sha256_fingerprint("ssh-ed25519 AQID fp").is_some());
}

#[test]
fn ssh_fingerprint_rejects_unparsable_public_keys() {
    for public_key in [
        "",
        "ssh-ed25519",
        "ssh-ed25519 !!!not-base64!!! comment",
        "ssh-ed25519 A",
    ] {
        let key = ssh_key(public_key, REFERENCE_FINGERPRINT);
        assert_eq!(
            key.verify_fingerprint(),
            FingerprintVerify::InvalidPublicKey,
            "input: {public_key:?}"
        );
        assert!(!key.fingerprint_matches());
    }
}

#[test]
fn login_secret_serde_round_trip_keeps_debug_redacted() {
    let item = VaultItem::new(
        "1",
        "Site",
        ItemData::Login {
            username: "alice".into(),
            password: Zeroizing::new("super-secret-pw".into()),
            totp: Zeroizing::new("JBSWY3DPEHPK3PXP".into()),
            uris: vec![LoginUri::new("https://example.com")],
        },
    );
    let json = serde_json::to_string(&item).unwrap();
    // The wire format stays a plain string; deserialization re-wraps it.
    assert!(json.contains("super-secret-pw"), "{json}");
    let restored: VaultItem = serde_json::from_str(&json).unwrap();
    assert_eq!(restored, item);
    assert_eq!(restored.password(), Some("super-secret-pw"));
    assert_eq!(restored.totp_secret(), Some("JBSWY3DPEHPK3PXP"));
    let debug = format!("{restored:?}");
    assert!(!debug.contains("super-secret-pw"), "{debug}");
    assert!(!debug.contains("JBSWY3DPEHPK3PXP"), "{debug}");
}

#[test]
fn non_default_vault_item_metadata_survives_a_serde_round_trip() {
    let mut item = login("meta-1", "Metadata", "alice", "p", "https://example.test");
    item.folder_id = Some("folder-42".to_string());
    item.favorite = true;
    item.notes = Zeroizing::new("recovery-code-7X".to_string());
    item.revision_date = 1_700_000_123;

    let json = serde_json::to_string(&item).unwrap();
    let value: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert_eq!(value["folder_id"], serde_json::json!("folder-42"));
    assert_eq!(value["favorite"], serde_json::json!(true));
    assert_eq!(value["notes"], serde_json::json!("recovery-code-7X"));
    assert_eq!(value["revision_date"], serde_json::json!(1_700_000_123));

    let restored: VaultItem = serde_json::from_str(&json).unwrap();
    assert_eq!(restored, item);
    assert_eq!(restored.folder_id.as_deref(), Some("folder-42"));
    assert!(restored.favorite);
    assert_eq!(restored.notes.as_str(), "recovery-code-7X");
    assert_eq!(restored.revision_date, 1_700_000_123);
    // A second serialization must be byte-identical: the Zeroizing-backed
    // secret adapter neither drops nor rewrites any metadata field.
    assert_eq!(serde_json::to_string(&restored).unwrap(), json);
}

#[test]
fn search_hints_exclude_card_code_and_ssh_private_key() {
    // `haystacks` (model.rs:754-797) lists only non-secret kind-specific
    // fields. The card security code and SSH private key must not be fished
    // out through search even though they live in the same item.
    let card = VaultItem::new(
        "c",
        "Card",
        ItemData::Card(CardData {
            cardholder_name: "Holder".into(),
            number: "4111111111111234".into(),
            code: "987654".into(),
            ..CardData::default()
        }),
    );
    assert!(!card.matches_query("987654"));
    assert!(!card.matches_query("987"));
    assert!(card.matches_query("Holder"));
    assert!(card.matches_query("1234"));

    let ssh = VaultItem::new(
        "s",
        "Key",
        ItemData::SshKey(SshKeyData {
            public_key: "ssh-ed25519 AAAA".into(),
            private_key: "PRIVATE-KEY-MATERIAL".into(),
            fingerprint: "SHA256:abc".into(),
        }),
    );
    assert!(!ssh.matches_query("PRIVATE-KEY-MATERIAL"));
    assert!(!ssh.matches_query("KEY-MATERIAL"));
    assert!(ssh.matches_query("SHA256:abc"));
}

#[test]
fn unset_or_foreign_format_fingerprints_are_reported_as_mismatch() {
    // Current contract: only an unparsable *public key* has a third outcome
    // (`InvalidPublicKey`). An empty or differently formatted stored
    // fingerprint is a string mismatch, with the recomputed SHA256 value
    // returned for diagnostics (model.rs:330-355).
    let expected = FingerprintVerify::Mismatch {
        computed: REFERENCE_FINGERPRINT.to_string(),
    };
    let lowercase_prefix = REFERENCE_FINGERPRINT.replace("SHA256:", "sha256:");
    for stored in ["", "  ", "MD5:aa:bb:cc", lowercase_prefix.as_str()] {
        let key = ssh_key(REFERENCE_PUBLIC_KEY, stored);
        assert_eq!(key.verify_fingerprint(), expected, "{stored:?}");
        assert!(!key.fingerprint_matches());
    }
    // Whitespace around a correct value is tolerated by the comparison.
    let padded = ssh_key(
        REFERENCE_PUBLIC_KEY,
        &format!("  {REFERENCE_FINGERPRINT}  "),
    );
    assert_eq!(padded.verify_fingerprint(), FingerprintVerify::Match);
}

#[test]
fn saved_fingerprint_surrounding_whitespace_is_trimmed_on_comparison_only() {
    // `verify_fingerprint` compares `self.fingerprint.trim()` with the freshly
    // computed SHA256 value (model.rs:395). A saved fingerprint copied with
    // leading/trailing padding must still verify, including Unicode whitespace;
    // the stored field itself is never rewritten by verification.
    for padded in [
        format!("  {REFERENCE_FINGERPRINT}"),
        format!("{REFERENCE_FINGERPRINT}\t"),
        format!("\u{3000}{REFERENCE_FINGERPRINT}\n"),
        format!(" \t{REFERENCE_FINGERPRINT}\r\n "),
    ] {
        let key = ssh_key(REFERENCE_PUBLIC_KEY, &padded);
        assert_eq!(
            key.verify_fingerprint(),
            FingerprintVerify::Match,
            "{padded:?}"
        );
        assert!(key.fingerprint_matches(), "{padded:?}");
        assert_eq!(key.fingerprint, padded, "trim is comparison-only");
    }

    // Interior whitespace is part of the fingerprint and must not be ignored.
    let interior = format!("{REFERENCE_FINGERPRINT} trailing");
    let key = ssh_key(REFERENCE_PUBLIC_KEY, &interior);
    assert_eq!(
        key.verify_fingerprint(),
        FingerprintVerify::Mismatch {
            computed: REFERENCE_FINGERPRINT.to_string(),
        }
    );
}

#[test]
fn ssh_fingerprint_rejects_insufficient_base64_padding() {
    // Padding is optional, but when it is present the run of `=` must match
    // the encoded byte count (model.rs:420-431). A partial run must not decode
    // to the same key blob as the canonical form.
    let canonical = super::ssh_fingerprint::sha256_fingerprint("ssh-ed25519 AQ== fp");
    assert!(canonical.is_some());
    assert_eq!(
        super::ssh_fingerprint::sha256_fingerprint("ssh-ed25519 AQ= fp"),
        None,
        "one '=' for a one-byte blob is insufficient"
    );

    // Fully unpadded `AQ` is deliberately accepted and yields the same blob.
    assert_eq!(
        super::ssh_fingerprint::sha256_fingerprint("ssh-ed25519 AQ fp"),
        canonical
    );
    // A two-byte blob still needs exactly one '=' when padding is used.
    assert!(super::ssh_fingerprint::sha256_fingerprint("ssh-ed25519 AQI= fp").is_some());
    assert_eq!(
        super::ssh_fingerprint::sha256_fingerprint("ssh-ed25519 AQI== fp"),
        None
    );
}

#[test]
fn every_item_data_variant_round_trips_through_serde() {
    // Internally tagged `ItemData` must keep its `type` tag and every field —
    // especially the four non-Login payloads, whose newtype/struct variants
    // share the same wire shape (model.rs:576-606).
    let cases = [
        (
            "login",
            ItemData::Login {
                username: "alice".into(),
                password: Zeroizing::new("pw".into()),
                totp: Zeroizing::new("JBSWY3DPEHPK3PXP".into()),
                uris: vec![LoginUri::new("https://example.com")],
            },
        ),
        (
            "secure_note",
            ItemData::SecureNote {
                text: "private note".into(),
            },
        ),
        (
            "card",
            ItemData::Card(CardData {
                cardholder_name: "Alice".into(),
                brand: "Visa".into(),
                number: "4111111111111234".into(),
                exp_month: "12".into(),
                exp_year: "2030".into(),
                code: "987".into(),
            }),
        ),
        (
            "identity",
            ItemData::Identity(IdentityData {
                first_name: "Ada".into(),
                last_name: "Lovelace".into(),
                email: "ada@example.com".into(),
                phone: "090-1234".into(),
                address: "1 Maple Avenue".into(),
                company: "Analytical".into(),
            }),
        ),
        (
            "ssh_key",
            ItemData::SshKey(SshKeyData {
                public_key: "ssh-ed25519 AQ== fp".into(),
                private_key: "private-key-material".into(),
                fingerprint: "SHA256:fp".into(),
            }),
        ),
    ];

    for (expected_tag, data) in cases {
        let item = VaultItem::new("1", "Name", data);
        let json = serde_json::to_string(&item).unwrap();
        let value: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(value["data"]["type"], expected_tag, "{json}");
        let restored: VaultItem = serde_json::from_str(&json).unwrap();
        assert_eq!(restored, item, "{json}");
        assert_eq!(restored.data.kind(), item.data.kind());
        // A second serialization must be stable, not lossy.
        assert_eq!(serde_json::to_string(&restored).unwrap(), json);
    }
}

#[test]
fn ssh_fingerprint_discards_the_key_type_field() {
    // `sha256_fingerprint` hashes only the decoded blob (the second
    // whitespace-separated field); the algorithm label is read and discarded
    // (model.rs:469-476). Re-labelling the same blob must not change the
    // computed fingerprint, even though OpenSSH itself would reject such a
    // line as inconsistent.
    let blob = "AAAAC3NzaC1lZDI1NTE5AAAAIMVYTn6DgHoRS29obD0RhrnbKgHhM1eqLvmbTWMGwSmR";
    let canonical =
        super::ssh_fingerprint::sha256_fingerprint(&format!("ssh-ed25519 {blob} fp-test@example"));
    assert_eq!(canonical.as_deref(), Some(REFERENCE_FINGERPRINT));

    for key_type in ["ssh-rsa", "ecdsa-sha2-nistp256", "arbitrary-label"] {
        let relabelled =
            super::ssh_fingerprint::sha256_fingerprint(&format!("{key_type} {blob} comment"));
        assert_eq!(relabelled, canonical, "key_type {key_type:?}");
    }

    // Without a second field there is no blob to hash, regardless of label.
    assert_eq!(super::ssh_fingerprint::sha256_fingerprint(blob), None);
    assert_eq!(
        super::ssh_fingerprint::sha256_fingerprint("ssh-ed25519"),
        None
    );
}

#[test]
fn ssh_private_key_and_note_text_are_zeroized_with_unchanged_wire_and_debug() {
    const KEY_SECRET: &str = "PRIVATE-KEY-CANARY";
    const NOTE_SECRET: &str = "NOTE-TEXT-CANARY";
    let ssh = VaultItem::new(
        "ssh-zero",
        "Key",
        ItemData::SshKey(SshKeyData {
            public_key: "ssh-ed25519 AAAA".into(),
            private_key: KEY_SECRET.into(),
            fingerprint: "SHA256:abc".into(),
        }),
    );
    let note = VaultItem::new(
        "note-zero",
        "Note",
        ItemData::SecureNote {
            text: NOTE_SECRET.into(),
        },
    );

    // Manual Debug masks both fields at every level; the type's own Debug
    // masks them even when rendered outside a VaultItem.
    for (item, secret) in [(&ssh, KEY_SECRET), (&note, NOTE_SECRET)] {
        let debug = format!("{item:?}");
        assert!(!debug.contains(secret), "{debug}");
        assert!(debug.contains("[redacted]"), "{debug}");
    }
    let ssh_data_debug = format!("{:?}", ssh.data);
    let note_data_debug = format!("{:?}", note.data);
    assert!(!ssh_data_debug.contains(KEY_SECRET), "{ssh_data_debug}");
    assert!(!note_data_debug.contains(NOTE_SECRET), "{note_data_debug}");

    // serde shape remains a plain JSON string, so older saves/fixtures round
    // trip and search still sees the text (only Debug is masked).
    let ssh_json = serde_json::to_value(&ssh).unwrap();
    let note_json = serde_json::to_value(&note).unwrap();
    assert_eq!(
        ssh_json["data"]["private_key"],
        serde_json::json!(KEY_SECRET)
    );
    assert_eq!(note_json["data"]["text"], serde_json::json!(NOTE_SECRET));
    let restored_ssh: VaultItem = serde_json::from_value(ssh_json).unwrap();
    let restored_note: VaultItem = serde_json::from_value(note_json).unwrap();
    assert_eq!(restored_ssh, ssh);
    assert_eq!(restored_note, note);
    assert!(restored_ssh.matches_query("SHA256:abc"));
    assert!(restored_note.matches_query("NOTE-TEXT"));
    assert!(!restored_ssh.matches_query(KEY_SECRET));
}

#[test]
fn ssh_base64_codec_handles_plus_and_slash() {
    use super::ssh_fingerprint::{decode, encode};

    // Three bytes whose six-bit groups are 62 ('+') and 63 ('/').
    let raw = [0xfb, 0xff, 0xbf];
    assert_eq!(encode(&raw), "+/+/");
    assert_eq!(decode(b"+/+/"), Some(raw.to_vec()));

    // A padded multi-group value with both characters must round-trip.
    let digest = [0xfb, 0xff, 0xbf, 0x00, 0x10];
    let encoded = encode(&digest);
    assert!(encoded.contains('+') && encoded.contains('/'), "{encoded}");
    assert_eq!(decode(encoded.as_bytes()), Some(digest.to_vec()));

    // The URL-safe alphabet is not a substitute for standard base64.
    assert_eq!(decode(b"-__/"), None);
    assert_eq!(decode(b"+_+/"), None);
}

#[test]
fn ssh_base64_encode_one_byte_remainder_uses_two_chars_and_double_padding() {
    use super::ssh_fingerprint::{decode, encode};

    // model.rs:444-449: a single leftover byte takes the `[a]` arm, emitting
    // two alphabet characters followed by `==`. A wrapping or 3-byte-only
    // implementation would drop the byte or produce the wrong padding.
    assert_eq!(encode(&[]), "");
    assert_eq!(encode(&[0x00]), "AA==");
    assert_eq!(encode(&[0xff]), "/w==");
    for raw in [[0x00u8], [0x01], [0x7f], [0x80], [0xfe], [0xff]] {
        let encoded = encode(&raw);
        assert_eq!(encoded.len(), 4, "{encoded}");
        assert!(encoded.ends_with("=="), "{encoded}");
        assert_eq!(decode(encoded.as_bytes()), Some(raw.to_vec()), "{encoded}");
    }
    // The neighbouring remainder arms stay distinct (two bytes -> one '=',
    // three bytes -> no padding), so the one-byte arm cannot swallow them.
    assert_eq!(encode(&[0x01, 0x02]), "AQI=");
    assert_eq!(encode(&[0x01, 0x02, 0x03]), "AQID");
}

#[test]
fn item_kind_uses_snake_case_strings_on_the_wire() {
    // `ItemKind` derives `#[serde(rename_all = "snake_case")]` (model.rs:115-117):
    // its serde form is a string, not the numeric `to_wire()` value.
    for (kind, text) in [
        (ItemKind::Login, "login"),
        (ItemKind::SecureNote, "secure_note"),
        (ItemKind::Card, "card"),
        (ItemKind::Identity, "identity"),
        (ItemKind::SshKey, "ssh_key"),
    ] {
        let json = serde_json::to_string(&kind).unwrap();
        assert_eq!(json, format!("\"{text}\""), "{kind:?}");
        let restored: ItemKind = serde_json::from_str(&json).unwrap();
        assert_eq!(restored, kind);
        assert_eq!(kind.label(), restored.label());
    }
    assert!(serde_json::from_str::<ItemKind>("1").is_err());
    assert!(serde_json::from_str::<ItemKind>("\"Login\"").is_err());
    assert!(serde_json::from_str::<ItemKind>("\"unknown\"").is_err());
}

#[test]
fn ssh_key_debug_keeps_the_public_key_and_fingerprint() {
    // `SshKeyData`'s manual Debug masks only `private_key`; the two public
    // fields stay visible for diagnostics (model.rs:514-522).
    let key = SshKeyData {
        private_key: "PRIVATE-KEY-CANARY".into(),
        ..ssh_key(REFERENCE_PUBLIC_KEY, REFERENCE_FINGERPRINT)
    };
    let debug = format!("{key:?}");
    assert!(debug.contains("SshKeyData"), "{debug}");
    assert!(debug.contains("public_key"), "{debug}");
    assert!(debug.contains(REFERENCE_PUBLIC_KEY), "{debug}");
    assert!(debug.contains("fingerprint"), "{debug}");
    assert!(debug.contains(REFERENCE_FINGERPRINT), "{debug}");
    assert!(debug.contains("private_key: \"[redacted]\""), "{debug}");
    assert!(!debug.contains("PRIVATE-KEY-CANARY"), "{debug}");
}

#[test]
fn vault_item_kind_follows_the_data_payload() {
    // `VaultItem::kind` (model.rs:702-705) delegates to `ItemData::kind`
    // (model.rs:634-645); both must agree for every payload variant.
    let cases = [
        (
            login("1", "Login", "u", "p", "https://example.com"),
            ItemKind::Login,
        ),
        (
            VaultItem::new(
                "2",
                "Note",
                ItemData::SecureNote {
                    text: "body".into(),
                },
            ),
            ItemKind::SecureNote,
        ),
        (
            VaultItem::new("3", "Card", ItemData::Card(CardData::default())),
            ItemKind::Card,
        ),
        (
            VaultItem::new("4", "Id", ItemData::Identity(IdentityData::default())),
            ItemKind::Identity,
        ),
        (
            VaultItem::new("5", "SSH", ItemData::SshKey(SshKeyData::default())),
            ItemKind::SshKey,
        ),
    ];
    assert_eq!(cases.len(), 5);
    for (item, expected) in cases {
        assert_eq!(item.kind(), expected, "{}", item.id);
        assert_eq!(item.data.kind(), expected, "{}", item.id);
    }
}

#[test]
fn filter_kind_ssh_key_accepts_and_shows_only_ssh_keys() {
    // `Filter::Kind(kind)` compares the payload-derived item kind in
    // `Filter::accepts` (model.rs:843-853), and `Vault::view` applies that
    // filter before the normalized query (model.rs:976-987). SshKey is the one
    // kind the login-only sync importer cannot produce, so pin its sidebar
    // path with fixtures as the sibling SecureNote test does.
    let ssh = VaultItem::new("s", "Deploy key", ItemData::SshKey(SshKeyData::default()));
    let vault = Vault {
        items: vec![
            login("l", "Login", "alice", "pw", "https://example.com"),
            ssh.clone(),
            VaultItem::new(
                "n",
                "Note",
                ItemData::SecureNote {
                    text: "note".into(),
                },
            ),
        ],
        folders: Vec::new(),
    };
    let filter = Filter::Kind(ItemKind::SshKey);

    assert!(filter.accepts(&ssh));
    assert!(!filter.accepts(vault.item("l").unwrap()));
    assert!(!filter.accepts(vault.item("n").unwrap()));

    let ids: Vec<&str> = vault
        .view(&filter, "", SortKey::NameAsc)
        .iter()
        .map(|item| item.id.as_str())
        .collect();
    assert_eq!(ids, vec!["s"]);

    // The query is ANDed with the kind filter: a token that only exists on a
    // login must not leak into the SSH-only view, while the SSH item's name
    // keeps it visible.
    assert!(vault.view(&filter, "alice", SortKey::NameAsc).is_empty());
    let matched: Vec<&str> = vault
        .view(&filter, "deploy", SortKey::NameAsc)
        .iter()
        .map(|item| item.id.as_str())
        .collect();
    assert_eq!(matched, vec!["s"]);
    assert_eq!(filter.label(&vault.folders), "SSH鍵");
}

#[test]
fn ssh_base64_rejects_non_canonical_trailing_bits_without_padding() {
    use super::ssh_fingerprint::{decode, sha256_fingerprint};

    // Optional `=` padding must not weaken the canonical-bit check
    // (model.rs:415-424). With one leftover byte the final character has four
    // unused low bits: `AQ` decodes to 0x01, `AR` differs only in those bits.
    assert_eq!(decode(b"AQ"), Some(vec![0x01]));
    assert_eq!(decode(b"AR"), None);
    assert_eq!(
        sha256_fingerprint("ssh-ed25519 AQ fp"),
        sha256_fingerprint("ssh-ed25519 AQ== fp")
    );
    assert_eq!(sha256_fingerprint("ssh-ed25519 AR fp"), None);

    // Two leftover bytes leave two unused bits on the third character.
    assert_eq!(decode(b"AQI"), Some(vec![0x01, 0x02]));
    assert_eq!(decode(b"AQJ"), None);
    assert_eq!(
        sha256_fingerprint("ssh-ed25519 AQI fp"),
        sha256_fingerprint("ssh-ed25519 AQI= fp")
    );
    assert_eq!(sha256_fingerprint("ssh-ed25519 AQJ fp"), None);

    // The same check applies after a complete three-byte group: the final
    // byte is encoded by two more characters and a nonzero low bit is invalid.
    assert_eq!(decode(b"AQIDBA"), Some(vec![0x01, 0x02, 0x03, 0x04]));
    assert_eq!(decode(b"AQIDBB"), None);

    // A single trailing character has six leftover bits and is invalid in
    // both the padded and unpadded form.
    assert_eq!(decode(b"A"), None);
    assert_eq!(decode(b"A==="), None);
}

#[test]
fn ssh_public_key_is_in_the_search_haystack() {
    // `haystacks` pushes the public key (model.rs:796-799) as a searchable
    // field while the private key stays out. The public line is not a secret,
    // so a user can find an SSH item by its key text or comment.
    const PUBLIC: &str = "ssh-ed25519 HAYSTACK_PUBLIC_TOKEN fp@example";
    const PRIVATE: &str = "PRIVATE_HAYSTACK_SECRET";
    let item = VaultItem::new(
        "ssh-hay",
        "Key",
        ItemData::SshKey(SshKeyData {
            public_key: PUBLIC.into(),
            private_key: PRIVATE.into(),
            fingerprint: "SHA256:abc".into(),
        }),
    );

    let fields: Vec<String> = item
        .haystacks()
        .iter()
        .map(|field| field.to_string())
        .collect();
    assert!(fields.iter().any(|field| field == PUBLIC), "{fields:?}");
    assert!(item.matches_query("HAYSTACK_PUBLIC_TOKEN"));
    assert!(item.matches_query("ssh-ed25519"));
    assert!(!item.matches_query("PRIVATE_HAYSTACK_SECRET"));

    let debug = format!("{item:?}");
    assert!(debug.contains(PUBLIC));
    assert!(!debug.contains(PRIVATE));
}

#[test]
fn ssh_base64_decoder_rejects_an_empty_blob() {
    // `decode` rejects a zero-byte result (model.rs:456-509): an empty string
    // must never be hashed into a fingerprint. Padding-only input decodes to
    // zero bytes too and must fail for the same reason.
    assert_eq!(super::ssh_fingerprint::decode(b""), None);
    for input in [&b"="[..], &b"=="[..], &b"===="[..]] {
        assert_eq!(super::ssh_fingerprint::decode(input), None, "{input:?}");
    }
    // Whitespace cannot create a blob field through `split_whitespace`, so a
    // blob-less key line yields no fingerprint either.
    for line in ["", "   ", "ssh-ed25519", "ssh-ed25519   "] {
        assert_eq!(
            super::ssh_fingerprint::sha256_fingerprint(line),
            None,
            "{line:?}"
        );
    }
    // Premise: a real one-byte blob still decodes, so the rejection above is
    // specific to the empty case rather than a blanket refusal.
    assert_eq!(super::ssh_fingerprint::decode(b"AQ=="), Some(vec![0x01]));
    let key = ssh_key("", REFERENCE_FINGERPRINT);
    assert_eq!(
        key.verify_fingerprint(),
        FingerprintVerify::InvalidPublicKey
    );
}

#[test]
fn ssh_fingerprint_rejects_a_non_ascii_blob() {
    // `decode` (model.rs:456-509) matches only ASCII base64 bytes, so a blob
    // containing non-ASCII characters cannot decode and no fingerprint is
    // produced. The store audit must report that as `InvalidPublicKey`
    // instead of hashing a truncated or lossy byte sequence.
    let canonical = super::ssh_fingerprint::sha256_fingerprint("ssh-ed25519 AQ== fp");
    assert!(
        canonical.is_some(),
        "the one-byte ASCII blob is the control"
    );
    for line in [
        "ssh-ed25519 あ fp",
        "ssh-ed25519 AQIあ fp",
        "ssh-ed25519 \u{30a2}\u{30a4}\u{30a6}",
    ] {
        assert_eq!(
            super::ssh_fingerprint::sha256_fingerprint(line),
            None,
            "{line:?}"
        );
        let key = ssh_key(line, REFERENCE_FINGERPRINT);
        assert_eq!(
            key.verify_fingerprint(),
            FingerprintVerify::InvalidPublicKey,
            "{line:?}"
        );
        assert!(!key.fingerprint_matches(), "{line:?}");
    }
    // The rejection is specific to the blob field: a non-ASCII trailing
    // comment is never decoded and must leave the fingerprint unchanged.
    assert_eq!(
        super::ssh_fingerprint::sha256_fingerprint("ssh-ed25519 AQ== コメント"),
        canonical
    );
}

#[test]
fn ssh_fingerprint_rejects_five_character_base64_blob_with_nonempty_body() {
    // model.rs:493-502: five base64 characters carry 30 bits, i.e. three full
    // bytes (01 02 03 for `AQIDA`) plus six leftover bits. `leftover_bits >= 6`
    // must reject that shape even though the unused accumulator bits are zero
    // and the decoded body is non-empty. This pins the leftover-bit branch,
    // not the empty-blob guard or the non-canonical-padding-bit check.
    assert_eq!(super::ssh_fingerprint::decode(b"AQIDA"), None);
    assert_eq!(
        super::ssh_fingerprint::sha256_fingerprint("ssh-ed25519 AQIDA fp"),
        None
    );

    // Neighbouring lengths still decode: four characters give exactly three
    // bytes, six characters give four bytes with four leftover zero bits.
    assert_eq!(
        super::ssh_fingerprint::decode(b"AQID"),
        Some(vec![0x01, 0x02, 0x03])
    );
    assert_eq!(
        super::ssh_fingerprint::decode(b"AQIDAA"),
        Some(vec![0x01, 0x02, 0x03, 0x00])
    );
    // A single character leaves six bits *and* an empty body; it hits the same
    // `leftover_bits >= 6` clause but is rejected for the empty blob as well.
    assert_eq!(super::ssh_fingerprint::decode(b"A"), None);
}
