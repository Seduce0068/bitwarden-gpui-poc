use super::*;

#[test]
fn pascal_case_sync_body_is_normalized_for_openwarden() {
    let body = br#"{
        "Profile": {"Id": "user-1", "Key": "2.encrypted"},
        "Folders": [{"Id": "f1", "Name": "2.folder"}],
        "Ciphers": [],
        "Object": "sync"
    }"#;
    let data = parse_sync(body).expect("PascalCase keys must be accepted");
    assert_eq!(data.user_id(), "user-1");
    assert!(data.protected_key().is_some());

    // Values (including encrypted strings) must survive unchanged.
    assert_eq!(data.protected_key(), Some("2.encrypted"));
}

#[test]
fn camel_case_key_lowercases_only_the_leading_ascii_uppercase() {
    let key = camel_case_key("RevisionDate");
    assert_eq!(key, "revisionDate");
    assert_eq!(camel_case_key("privateKey"), "privateKey");
    assert_eq!(camel_case_key(""), "");
}

#[test]
fn pascal_case_cipher_fields_are_normalized_end_to_end() {
    // Build a real encrypted login, then rewrite every JSON key to PascalCase.
    // Unlike a duplicate `user_id` assertion, importing the result proves that
    // the nested cipher/login/URI keys were actually recognized: a missed key
    // would leave the password, TOTP, folder or revision at their defaults.
    let mut encrypted = encrypted_login("cipher-1", REAL_PASSWORD, REAL_TOTP);
    encrypted["folderId"] = serde_json::json!("f1");
    let mut body = serde_json::json!({
        "profile": { "id": "user-1" },
        "folders": [],
        "ciphers": [encrypted],
    });
    pascalize(&mut body);
    let vault = vault_from_body(body.to_string().as_bytes());
    let model = import_logins(&vault).expect("nested PascalCase keys must be normalized");

    assert_eq!(model.items.len(), 1);
    let item = &model.items[0];
    assert_eq!(item.id, "cipher-1");
    assert_eq!(item.password(), Some(REAL_PASSWORD));
    assert_eq!(item.totp_secret(), Some(REAL_TOTP));
    assert_eq!(
        item.revision_date,
        parse_revision(Some("2024-01-01T00:00:00Z")).unwrap()
    );
    assert_eq!(item.folder_id.as_deref(), Some("f1"));
    assert_eq!(item.uris().len(), 1);
    assert_eq!(item.uris()[0].uri, "https://example.com");
}

#[test]
fn pascal_case_folder_names_and_duplicate_ids_survive_end_to_end() {
    // A real Vaultwarden body can use PascalCase everywhere and repeat a
    // cipher id. Normalization must decrypt the folder names and dedup must
    // keep the newest cipher before `apply_sync` sees the rows.
    let key = openwarden::SymmetricKey::from_bytes(&[0u8; 64]).expect("a 64-byte test key");
    let enc = |plain: &[u8]| {
        openwarden::EncString::encrypt(&key, plain)
            .expect("field should encrypt")
            .to_string()
    };
    let mut old = encrypted_login("dup-folder", "OLD_PASSWORD_VALUE", REAL_TOTP);
    old["revisionDate"] = serde_json::json!("2024-01-01T00:00:00Z");
    old["folderId"] = serde_json::json!("f-work");
    let mut newer = encrypted_login("dup-folder", "NEW_PASSWORD_VALUE", REAL_TOTP);
    newer["revisionDate"] = serde_json::json!("2024-03-01T00:00:00Z");
    newer["folderId"] = serde_json::json!("f-work");
    let mut body = serde_json::json!({
        "profile": { "id": "user-1" },
        "folders": [
            { "id": "f-work", "name": enc(b"Work") },
            { "id": "f-private", "name": enc(b"Private") },
        ],
        "ciphers": [old, newer],
    });
    pascalize(&mut body);
    let vault = vault_from_body(body.to_string().as_bytes());
    let model = import_logins(&vault).expect("PascalCase folders and duplicates must import");

    assert_eq!(model.folders.len(), 2);
    assert_eq!(model.folder_name("f-work"), Some("Work"));
    assert_eq!(model.folder_name("f-private"), Some("Private"));
    assert_eq!(model.items.len(), 1, "the duplicate id must be collapsed");
    let item = model.item("dup-folder").expect("the id must survive");
    assert_eq!(item.password(), Some("NEW_PASSWORD_VALUE"));
    assert_eq!(item.totp_secret(), Some(REAL_TOTP));
    assert_eq!(item.folder_id.as_deref(), Some("f-work"));
    assert_eq!(
        item.revision_date,
        parse_revision(Some("2024-03-01T00:00:00Z")).unwrap()
    );
}

#[test]
fn pascal_case_uri_match_wire_values_survive_the_sync_to_model_round_trip() {
    // `parse_sync` folds PascalCase keys through `camel_case_key`, so `Match`
    // must reach openwarden as `match` (vault_sync.rs:201-212). The wire
    // number then travels through `login_item` into `LoginUri::match_type`
    // and back through serde unchanged; a missed key would silently drop the
    // matching rule and change autofill behaviour.
    let key = openwarden::SymmetricKey::from_bytes(&[0u8; 64]).expect("a 64-byte test key");
    let enc = |plain: &[u8]| {
        serde_json::json!(openwarden::EncString::encrypt(&key, plain)
            .expect("field should encrypt")
            .to_string())
    };
    let mut cipher = encrypted_login("pascal-uri-match", REAL_PASSWORD, REAL_TOTP);
    cipher["login"]["uris"] = serde_json::json!([
        { "uri": enc(b"https://domain.example.com"), "match": 0 },
        { "uri": enc(b"https://prefix.example.com"), "match": 2 },
        { "uri": enc(b"https://regex.example.com"), "match": 4 },
        { "uri": enc(b"https://unset.example.com"), "match": null }
    ]);
    let mut body = serde_json::json!({
        "profile": { "id": "user-1" },
        "folders": [],
        "ciphers": [cipher],
    });
    pascalize(&mut body);
    let vault = vault_from_body(body.to_string().as_bytes());
    let model = import_logins(&vault).expect("PascalCase URI match keys must normalize");
    let uris = model
        .item("pascal-uri-match")
        .expect("the login must be imported")
        .uris();
    assert_eq!(uris.len(), 4, "{uris:?}");

    let cases = [
        (
            "https://domain.example.com",
            0u8,
            openwarden::UriMatch::Domain,
        ),
        (
            "https://prefix.example.com",
            2,
            openwarden::UriMatch::StartsWith,
        ),
        (
            "https://regex.example.com",
            4,
            openwarden::UriMatch::RegularExpression,
        ),
    ];
    for (uri, (expected_uri, wire, expected_enum)) in uris[..3].iter().zip(cases.iter()) {
        assert_eq!(uri.uri, *expected_uri);
        assert_eq!(uri.match_type, Some(*wire), "wire {wire}");
        assert_eq!(uri.match_enum(), Some(*expected_enum), "wire {wire}");
        assert_eq!(expected_enum.to_wire(), *wire);
    }
    // An explicit JSON null is not a number: it must not acquire a match type.
    assert_eq!(uris[3].uri, "https://unset.example.com");
    assert_eq!(uris[3].match_type, None);
    assert_eq!(uris[3].match_enum(), None);

    // The model's serde round trip keeps the wire numbers after normalization.
    let json = serde_json::to_string(uris).unwrap();
    let restored: Vec<crate::model::LoginUri> = serde_json::from_str(&json).unwrap();
    assert_eq!(restored.as_slice(), uris);
}

#[test]
fn pascal_case_duplicate_folder_ids_are_removed_before_apply_sync() {
    // A PascalCase wire body can repeat a folder id. `parse_sync` must
    // normalize `Folders`/`Id`/`Name` first, then `dedup_folders_by_id`
    // collapses the duplicate before `apply_sync` builds the vault: a
    // leftover row would appear twice in `folders()` and shadow the first
    // name in `folder_name(id)`.
    let key = openwarden::SymmetricKey::from_bytes(&[0u8; 64]).expect("a 64-byte test key");
    let enc = |plain: &[u8]| {
        openwarden::EncString::encrypt(&key, plain)
            .expect("field should encrypt")
            .to_string()
    };
    let mut body = serde_json::json!({
        "profile": { "id": "user-1" },
        "folders": [
            { "id": "f-dup", "name": enc(b"First") },
            { "id": "f-dup", "name": enc(b"Second") },
            { "id": "f-other", "name": enc(b"Other") },
        ],
        "ciphers": [],
    });
    pascalize(&mut body);
    let sync = parse_sync(body.to_string().as_bytes())
        .expect("PascalCase duplicate folder ids must parse");
    let state = openwarden::KeyState {
        protected_key: String::new(),
        kdf: None,
    };
    let user_key = openwarden::UserKey::from_bytes(&[0u8; 64]).expect("a 64-byte test key");
    let mut vault = openwarden::Vault::open(user_key, state);
    vault.apply_sync(sync).expect("apply_sync must succeed");

    let folder_ids = vault.folders();
    let mut ids: Vec<&str> = folder_ids.iter().map(|id| id.as_str()).collect();
    ids.sort_unstable();
    assert_eq!(ids, vec!["f-dup", "f-other"], "one folder per id");

    let folders = folders_from(&vault).expect("folders must be readable");
    assert_eq!(folders.len(), 2);
    let dup = folders
        .iter()
        .find(|folder| folder.id == "f-dup")
        .expect("the first duplicate row must survive");
    assert_eq!(dup.name, "First", "the first row wins the id");
}

#[test]
fn pascal_case_body_with_excluded_newer_duplicates_keeps_eligible_rows() {
    // A Vaultwarden body can be PascalCase *and* carry excluded duplicates with
    // a newer revision. `normalize_sync_keys` must fold `OrganizationId` /
    // `DeletedDate` to camelCase before `dedup_ciphers_by_revision` checks
    // exclusions; otherwise the excluded row wins, openwarden drops it and the
    // item disappears entirely (vault_sync.rs:159-188, 252-304).
    let mut org_old = encrypted_login("pascal-org", "KEPT_ORG_PASSWORD", REAL_TOTP);
    org_old["revisionDate"] = serde_json::json!("2024-01-01T00:00:00Z");
    let mut org_new = encrypted_login("pascal-org", "ORG_PASSWORD", REAL_TOTP);
    org_new["revisionDate"] = serde_json::json!("2024-06-01T00:00:00Z");
    org_new["organizationId"] = serde_json::json!("org-1");

    let mut deleted_new = encrypted_login("pascal-deleted", "DELETED_PASSWORD", REAL_TOTP);
    deleted_new["revisionDate"] = serde_json::json!("2024-06-01T00:00:00Z");
    deleted_new["deletedDate"] = serde_json::json!("2024-07-01T00:00:00Z");
    let mut deleted_old = encrypted_login("pascal-deleted", "KEPT_DELETED_PASSWORD", REAL_TOTP);
    deleted_old["revisionDate"] = serde_json::json!("2024-01-01T00:00:00Z");

    let mut body = serde_json::json!({
        "profile": { "id": "user-1" },
        "folders": [],
        "ciphers": [org_old, org_new, deleted_new, deleted_old],
    });
    pascalize(&mut body);
    let vault = vault_from_body(body.to_string().as_bytes());
    let (model, audit) = import_logins_with_audit(&vault)
        .expect("PascalCase rows with excluded duplicates must import");

    assert_eq!(model.items.len(), 2, "one eligible row per id survives");
    let kept_revision = parse_revision(Some("2024-01-01T00:00:00Z")).unwrap();
    let org = model.item("pascal-org").expect("eligible row must survive");
    assert_eq!(org.revision_date, kept_revision);
    assert_eq!(org.password(), Some("KEPT_ORG_PASSWORD"));
    let deleted = model
        .item("pascal-deleted")
        .expect("eligible row must survive");
    assert_eq!(deleted.revision_date, kept_revision);
    assert_eq!(deleted.password(), Some("KEPT_DELETED_PASSWORD"));

    assert_eq!(audit.len(), 2, "pre-sync dedup leaves two Added decisions");
    for entry in &audit {
        assert!(matches!(entry, ImportAudit::Added { .. }), "{entry:?}");
    }
}

#[test]
fn non_string_profile_id_is_classified_as_invalid_login() {
    use std::error::Error as _;

    // `profile.id` is a string on the openwarden sync wire (`ProfileWire.id:
    // String` in openwarden 0.1.1's sync.rs). Every other JSON type -- number,
    // null, bool, array and object -- is still valid JSON and normalization
    // only rewrites keys, so these bodies reach `SyncData::from_json` and are
    // rejected there. `parse_sync` must put every such type mismatch into the
    // same `InvalidLoginCause` family as a missing or non-object profile, with
    // a typed cause -- not a success with a fabricated id, a panic, or a
    // different variant (vault_sync.rs:182-198). PascalCase `Id` is covered in
    // each family too: normalization must not change the value's type before
    // the upstream check.
    for profile in [
        // number and null (the original coverage)
        r#"{"id":42}"#,
        r#"{"id":null}"#,
        r#"{"Id":42}"#,
        r#"{"Id":null}"#,
        // bool
        r#"{"id":true}"#,
        r#"{"id":false}"#,
        r#"{"Id":true}"#,
        r#"{"Id":false}"#,
        // array
        r#"{"id":[]}"#,
        r#"{"id":["user-1"]}"#,
        r#"{"Id":[]}"#,
        r#"{"Id":["user-1",42]}"#,
        // object
        r#"{"id":{}}"#,
        r#"{"id":{"value":"user-1"}}"#,
        r#"{"Id":{}}"#,
        r#"{"Id":{"id":"user-1"}}"#,
    ] {
        let body = format!("{{\"profile\":{profile},\"folders\":[],\"ciphers\":[]}}");
        let error = parse_sync(body.as_bytes()).unwrap_err();
        assert!(
            matches!(&error, SyncError::InvalidLoginCause(_, _)),
            "profile {profile}: {error:?}"
        );
        assert_eq!(
            error.message(),
            "ログイン項目を読み取れませんでした",
            "profile {profile}"
        );
        let source = error
            .source()
            .expect("a wrong profile.id type must keep a typed cause")
            .to_string();
        assert!(!source.is_empty(), "profile {profile}");
        assert!(
            !source.contains("ログイン項目を読み取れませんでした"),
            "profile {profile}: the family message must stay in message()"
        );
    }

    // Controls: a string id in either casing survives normalization and parses.
    for body in [
        br#"{"profile":{"id":"user-1"},"folders":[],"ciphers":[]}"#.as_slice(),
        br#"{"Profile":{"Id":"user-1"},"Ciphers":[]}"#.as_slice(),
    ] {
        let sync = parse_sync(body).expect("a string profile.id must parse");
        assert_eq!(sync.user_id(), "user-1");
    }
}

#[test]
fn out_of_range_uri_match_wire_values_fall_back_to_no_explicit_match() {
    // openwarden's UriWire stores `match` as Option<u8> and maps it through
    // `UriMatch::from_wire` (openwarden vault.rs:269-276,359-362). Wire 6 and
    // 255 are valid u8 but unknown to the enum, so StoredUri.match_type becomes
    // None; the importer then emits LoginUri.match_type = None
    // (vault_sync.rs:463-469) and matching falls back to the default domain
    // rule. The valid wire 1 sibling proves the URI list itself was parsed and
    // only the two unknown numbers were discarded.
    let key = openwarden::SymmetricKey::from_bytes(&[0u8; 64]).expect("a 64-byte test key");
    let enc = |plain: &[u8]| {
        serde_json::json!(openwarden::EncString::encrypt(&key, plain)
            .expect("field should encrypt")
            .to_string())
    };
    let mut cipher = encrypted_login("uri-out-of-range", REAL_PASSWORD, REAL_TOTP);
    cipher["login"]["uris"] = serde_json::json!([
        { "uri": enc(b"https://six.example.com/login"), "match": 6 },
        { "uri": enc(b"https://max.example.com/login"), "match": 255 },
        { "uri": enc(b"https://host.example.com/login"), "match": 1 },
    ]);
    let vault = unlocked_vault(&[cipher]);
    let model = import_logins(&vault).expect("unknown match numbers must not abort the import");
    let uris = model
        .item("uri-out-of-range")
        .expect("the login must survive")
        .uris();
    assert_eq!(uris.len(), 3, "{uris:?}");
    assert_eq!(uris[0].uri, "https://six.example.com/login");
    assert_eq!(uris[0].match_type, None, "wire 6 is not a UriMatch");
    assert_eq!(uris[0].match_enum(), None);
    assert_eq!(uris[1].uri, "https://max.example.com/login");
    assert_eq!(uris[1].match_type, None, "wire 255 is not a UriMatch");
    assert_eq!(uris[1].match_enum(), None);
    // Control: the in-range sibling is preserved verbatim.
    assert_eq!(uris[2].uri, "https://host.example.com/login");
    assert_eq!(uris[2].match_type, Some(1));
    assert_eq!(uris[2].match_enum(), Some(openwarden::UriMatch::Host));

    // An unknown match number behaves like "no explicit rule": default domain
    // matching still applies to a subdomain, but not to a lookalike host.
    let opts = openwarden::MatchOptions::default();
    assert!(uris[0].matches("https://www.six.example.com/other", &opts));
    assert!(!uris[0].matches("https://six.example.com.evil.net/", &opts));
}

#[test]
fn a_negative_uri_match_wire_value_drops_the_whole_cipher() {
    // -1 cannot fit UriWire's Option<u8> (openwarden vault.rs:274-275), so
    // `StoredCipher::parse` rejects the row and `apply_sync` silently drops it
    // (openwarden vault.rs:344-347,600-604). `parse_sync` itself still succeeds:
    // this is a per-cipher skip, not a whole-body error. A clean sibling
    // survives and is the only imported login.
    let key = openwarden::SymmetricKey::from_bytes(&[0u8; 64]).expect("a 64-byte test key");
    let enc = |plain: &[u8]| {
        serde_json::json!(openwarden::EncString::encrypt(&key, plain)
            .expect("field should encrypt")
            .to_string())
    };
    let mut bad = encrypted_login("negative-match", REAL_PASSWORD, REAL_TOTP);
    bad["login"]["uris"] = serde_json::json!([
        { "uri": enc(b"https://negative.example.com/login"), "match": -1 },
    ]);
    let good = encrypted_login("valid-match", REAL_PASSWORD, REAL_TOTP);
    let vault = unlocked_vault(&[bad, good]);
    let logins = vault.logins();
    let ids: Vec<&str> = logins.iter().map(|info| info.id.as_str()).collect();
    assert_eq!(
        ids,
        vec!["valid-match"],
        "the negative wire value must drop only its own cipher"
    );
    let (model, audit) = import_logins_with_audit(&vault).expect("import should succeed");
    assert_eq!(model.items.len(), 1);
    assert!(model.item("negative-match").is_none());
    assert_eq!(
        model.item("valid-match").unwrap().password(),
        Some(REAL_PASSWORD)
    );
    let revision = parse_revision(Some("2024-01-01T00:00:00Z")).unwrap();
    assert_eq!(
        audit,
        vec![ImportAudit::Added {
            id: "valid-match".to_string(),
            revision,
        }]
    );
}

#[test]
fn non_integer_uri_match_wire_values_drop_the_whole_cipher() {
    // `UriWire.match` is `Option<u8>` (openwarden vault.rs:269-276). A JSON
    // string, boolean, fractional number, object or array cannot deserialize
    // into `u8`, so `StoredCipher::parse` rejects the row and `apply_sync`
    // drops only that cipher (openwarden vault.rs:344-347,600-604) while
    // `parse_sync` still succeeds. A clean sibling survives; `null` maps to
    // `None` and is the control for the "no explicit rule" path.
    let key = openwarden::SymmetricKey::from_bytes(&[0u8; 64]).expect("a 64-byte test key");
    let uri = openwarden::EncString::encrypt(&key, b"https://noninteger.example.com/login")
        .expect("field should encrypt")
        .to_string();
    let non_integers = [
        serde_json::json!("1"),
        serde_json::json!(true),
        serde_json::json!(1.5),
        serde_json::json!({ "wire": 1 }),
        serde_json::json!(["Host"]),
    ];
    let mut ciphers: Vec<serde_json::Value> = non_integers
        .into_iter()
        .enumerate()
        .map(|(index, bad)| {
            let mut cipher = encrypted_login(
                &format!("non-integer-match-{index}"),
                REAL_PASSWORD,
                REAL_TOTP,
            );
            cipher["login"]["uris"] = serde_json::json!([{ "uri": uri, "match": bad }]);
            cipher
        })
        .collect();
    let mut null_match = encrypted_login("null-match", REAL_PASSWORD, REAL_TOTP);
    null_match["login"]["uris"] = serde_json::json!([{ "uri": uri, "match": null }]);
    ciphers.push(null_match);
    let mut good = encrypted_login("integer-match", REAL_PASSWORD, REAL_TOTP);
    good["login"]["uris"] = serde_json::json!([{ "uri": uri, "match": 1 }]);
    ciphers.push(good);

    let vault = unlocked_vault(&ciphers);
    let logins = vault.logins();
    let ids: Vec<&str> = logins.iter().map(|info| info.id.as_str()).collect();
    assert_eq!(
        ids,
        vec!["null-match", "integer-match"],
        "only rows whose match wire value deserializes as u8 or null survive"
    );

    let (model, _) = import_logins_with_audit(&vault).expect("import should succeed");
    assert_eq!(model.items.len(), 2);
    let null_uris = model.item("null-match").unwrap().uris();
    assert_eq!(null_uris[0].match_type, None);
    let good_uris = model.item("integer-match").unwrap().uris();
    assert_eq!(good_uris[0].match_type, Some(1));
    assert_eq!(good_uris[0].match_enum(), Some(openwarden::UriMatch::Host));
}
