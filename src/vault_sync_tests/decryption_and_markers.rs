use super::*;

#[test]
fn audit_log_never_contains_secrets() {
    let id = "secret-1";
    let marker = "SHOULD_NOT_APPEAR_IN_AUDIT";
    let adopted = parse_revision(Some("2024-01-02T00:00:00Z")).unwrap();

    // Take the real `parse_sync` path instead of the raw-fixture bypass: it
    // collapses duplicate ids before `apply_sync`, so the NEWER row is the one
    // whose fields are adopted into the model. The previous version put the
    // marker only on the discarded older row, so no marked field ever reached
    // the import. Here the adopted row itself carries the plaintext marker in
    // every secret field.
    let mut adopted_row = cipher(id, "2024-01-02T00:00:00Z");
    adopted_row["name"] = serde_json::json!(marker);
    adopted_row["login"]["username"] = serde_json::json!(marker);
    adopted_row["login"]["password"] = serde_json::json!(marker);
    adopted_row["login"]["totp"] = serde_json::json!(marker);
    let discarded = cipher(id, "2024-01-01T00:00:00Z");
    let vault = unlocked_vault(&[discarded, adopted_row]);
    let (model, audit) = import_logins_with_audit(&vault).expect("import should succeed");

    // The marked row really was adopted: one item, the newer revision, and a
    // single decision from the real path.
    assert_eq!(model.items.len(), 1);
    assert_eq!(model.items[0].id, id);
    assert_eq!(model.items[0].revision_date, adopted);
    assert_eq!(
        audit,
        vec![ImportAudit::Added {
            id: id.to_string(),
            revision: adopted,
        }]
    );

    // The audit holds only ids and revisions; no field content from the
    // adopted row may leak into its diagnostic rendering. The model must not
    // retain the plaintext either (undecryptable fields use status markers).
    let rendered = format!("{audit:?}");
    assert!(
        !rendered.contains(marker),
        "audit log leaked a secret field: {rendered}"
    );
    assert!(rendered.contains(id), "{rendered}");
    let model_rendered = format!("{model:?}");
    assert!(
        !model_rendered.contains(marker),
        "model leaked a plaintext secret: {model_rendered}"
    );
}

#[test]
fn undecryptable_login_name_is_placeholdered_without_the_internal_id() {
    // G07: the login-name fallback must not expose the internal cipher id;
    // the id stays on `VaultItem::id` for lookup and filtering
    // (vault_sync.rs:426-445).
    let mut bad = cipher("login-secret-id", "2024-01-01T00:00:00Z");
    bad["name"] = serde_json::json!("not-an-enc-string");
    bad["login"]["username"] = serde_json::json!("USERNAME_SHOULD_NOT_LEAK");
    let vault = unlocked_vault(&[bad]);
    let model = import_logins(&vault).expect("a bad name must not abort the import");

    assert_eq!(model.items.len(), 1);
    let item = &model.items[0];
    assert_eq!(item.id, "login-secret-id");
    assert_eq!(item.name, "(復号できませんでした)");
    assert!(!item.name.contains("login-secret-id"), "{:?}", item.name);
    let rendered = format!("{item:?} {}", serde_json::to_string(item).unwrap());
    assert!(!rendered.contains("not-an-enc-string"), "{rendered}");
    assert!(!rendered.contains("USERNAME_SHOULD_NOT_LEAK"), "{rendered}");
}

#[test]
fn undecryptable_username_currently_folds_into_an_empty_string() {
    // Documented current behaviour (login_item docs): a broken username
    // ciphertext is folded into an empty string just like an absent field;
    // there is no `UNDECRYPTABLE_USERNAME` marker. The raw ciphertext never
    // enters the model, its Debug output or its serde form.
    let mut bad = cipher("username-bad", "2024-01-01T00:00:00Z");
    bad["login"]["username"] = serde_json::json!("NEVER_IN_THE_MODEL_USERNAME");
    let vault = unlocked_vault(&[bad]);
    let model = import_logins(&vault).expect("a bad username must not abort the import");

    let item = model.item("username-bad").unwrap();
    assert_eq!(item.login().unwrap().0, "");
    let rendered = format!("{item:?} {}", serde_json::to_string(item).unwrap());
    assert!(
        !rendered.contains("NEVER_IN_THE_MODEL_USERNAME"),
        "{rendered}"
    );
}

#[test]
fn real_login_decrypts_secrets_and_enables_totp_copy() {
    let vault = unlocked_vault(&[encrypted_login("login-real", REAL_PASSWORD, REAL_TOTP)]);
    let id = vault.logins()[0].id.clone();
    let model = import_logins(&vault).expect("import should succeed");

    assert_eq!(model.items.len(), 1);
    let item = &model.items[0];
    // The decrypted name/username from `encrypted_login` must survive the
    // openwarden -> model path, not just the password/TOTP fields
    // (vault_sync.rs:439-466).
    assert_eq!(item.name, "Example Login");
    let (username, password, totp, uris) = item.login().expect("the item is a login");
    assert_eq!(username, "alice@example.com");
    assert_eq!(password, REAL_PASSWORD);
    assert_eq!(totp, REAL_TOTP);
    assert_eq!(uris.len(), 1);
    assert_eq!(uris[0].uri, "https://example.com");
    assert_eq!(item.password(), Some(REAL_PASSWORD));
    assert_eq!(item.totp_secret(), Some(REAL_TOTP));
    assert_ne!(item.totp_secret(), Some("available"));

    // The UI's copy action calls `code_at` with the model's TOTP field. The
    // code must match the one openwarden derives from the same ciphertext.
    let copied = crate::totp::code_at(item.totp_secret().unwrap(), TOTP_AT)
        .expect("the model's real TOTP secret must generate a code");
    let direct = vault
        .totp(&id, TOTP_AT)
        .expect("vault TOTP should succeed")
        .expect("the login has a TOTP field");
    assert_eq!(copied.code(), direct.code.expose_secret());
    assert_eq!(copied.code().len(), 6);
}

#[test]
fn missing_totp_is_empty_instead_of_an_available_marker() {
    let vault = unlocked_vault(&[cipher("no-totp", "2024-01-01T00:00:00Z")]);
    let model = import_logins(&vault).expect("import should succeed");
    assert_eq!(model.items[0].totp_secret(), Some(""));
    assert!(crate::totp::code_at(model.items[0].totp_secret().unwrap(), TOTP_AT).is_err());
}

#[test]
fn undecryptable_totp_keeps_the_has_totp_information() {
    let mut bad = cipher("totp-bad", "2024-01-01T00:00:00Z");
    bad["login"]["totp"] = serde_json::json!("NEVER_IN_THE_MODEL_TOTP");
    let unset = cipher("totp-unset", "2024-01-01T00:00:00Z");
    let vault = unlocked_vault(&[bad, unset]);
    let model = import_logins(&vault).expect("import should succeed");

    let bad_item = model.item("totp-bad").unwrap();
    let unset_item = model.item("totp-unset").unwrap();
    assert_eq!(bad_item.totp_secret(), Some(UNDECRYPTABLE_TOTP));
    assert_eq!(unset_item.totp_secret(), Some(""));
    // The audit/UI can still tell that the first login is 2FA-enabled.
    assert!(crate::health::has_totp_field(bad_item));
    assert!(!crate::health::has_totp_field(unset_item));
    assert!(!crate::health::has_usable_totp(bad_item));

    let report = crate::health::audit(
        &model,
        crate::health::Thresholds::default(),
        i64::try_from(TOTP_AT).unwrap(),
    );
    let bad_report = report
        .items
        .iter()
        .find(|item| item.id == "totp-bad")
        .unwrap();
    assert!(bad_report
        .findings
        .contains(&crate::health::Finding::TotpUninspectable));
    assert!(!bad_report
        .findings
        .contains(&crate::health::Finding::NoTotp));
    let unset_report = report
        .items
        .iter()
        .find(|item| item.id == "totp-unset")
        .unwrap();
    assert!(unset_report
        .findings
        .contains(&crate::health::Finding::NoTotp));
    assert_eq!(report.with_totp, 0);
}

#[test]
fn undecryptable_uri_becomes_a_marker_and_is_audited_as_uninspectable() {
    let mut bad = cipher("login-bad-uri", "2024-01-02T00:00:00Z");
    bad["name"] = serde_json::json!("plain name");
    bad["login"]["username"] = serde_json::json!("plain-user");
    bad["login"]["password"] = serde_json::json!("NEVER_IN_THE_MODEL");
    bad["login"]["totp"] = serde_json::json!("NEVER_IN_THE_MODEL_TOTP");
    bad["login"]["uris"] = serde_json::json!([{ "uri": "NEVER_IN_THE_MODEL_URI" }]);
    let vault = unlocked_vault(&[bad]);
    let (model, _audit) = import_logins_with_audit(&vault).expect("one bad field must not abort");

    assert_eq!(model.items.len(), 1);
    let uris = model.items[0].uris();
    assert_eq!(uris.len(), 1);
    assert_eq!(uris[0].uri, UNDECRYPTABLE_URI);
    // A failed URI decryption has no wire `match` value to carry, so the
    // marker is emitted with `match_type: None` (vault_sync.rs:462-465).
    assert_eq!(uris[0].match_type, None);

    let report = crate::health::audit(
        &model,
        crate::health::Thresholds::default(),
        i64::try_from(TOTP_AT).unwrap(),
    );
    assert!(report.items[0]
        .findings
        .contains(&crate::health::Finding::UriUninspectable));

    let rendered = format!("{model:?} {}", serde_json::to_string(&model.items).unwrap());
    assert!(!rendered.contains("NEVER_IN_THE_MODEL_URI"), "{rendered}");
}

#[test]
fn undecryptable_uri_marker_and_real_match_types_are_distinguished() {
    assert!(is_undecryptable_uri(UNDECRYPTABLE_URI));
    assert!(!is_undecryptable_uri("https://example.com"));
    assert!(!is_undecryptable_uri(UNDECRYPTABLE_PASSWORD));
    assert!(!is_undecryptable_uri(""));
    // Only the exact NUL-prefixed marker counts; a lookalike does not.
    assert!(!is_undecryptable_uri("\0openwarden:uri-undecryptable-x"));
    assert_eq!(UNDECRYPTABLE_URI, "\u{0}openwarden:uri-undecryptable");

    let key = openwarden::SymmetricKey::from_bytes(&[0u8; 64]).expect("a 64-byte test key");
    let enc = |plain: &[u8]| {
        openwarden::EncString::encrypt(&key, plain)
            .expect("field should encrypt")
            .to_string()
    };
    let mut with_matches = encrypted_login("uri-matches", REAL_PASSWORD, REAL_TOTP);
    with_matches["login"]["uris"] = serde_json::json!([
        { "uri": enc(b"https://one.example.com"), "match": 1 },
        { "uri": enc(b"https://two.example.com"), "match": 3 },
        { "uri": enc(b"https://three.example.com"), "match": 5 },
        { "uri": enc(b"https://four.example.com"), "match": null }
    ]);
    let vault = unlocked_vault(&[with_matches]);
    let model = import_logins(&vault).expect("import should succeed");
    let uris = model.item("uri-matches").unwrap().uris();
    assert_eq!(uris.len(), 4);
    // `to_wire()` numbers survive the real sync -> openwarden -> model path.
    assert_eq!(uris[0].match_type, Some(1));
    assert_eq!(uris[1].match_type, Some(3));
    assert_eq!(uris[2].match_type, Some(5));
    assert_eq!(uris[3].match_type, None);
    for uri in uris {
        assert!(!is_undecryptable_uri(&uri.uri));
    }
}

#[test]
fn uri_marker_rejects_pseudo_markers() {
    // `is_undecryptable_uri` (vault_sync.rs:79-82) is exact equality, like its
    // password/TOTP siblings. A lookalike must never trigger the
    // "UriUninspectable" classification.
    assert!(is_undecryptable_uri(UNDECRYPTABLE_URI));
    for impostor in [
        "",
        "openwarden:uri-undecryptable",
        "\u{0}openwarden:uri-undecryptable ",
        "\u{0}OPENWARDEN:URI-UNDECRYPTABLE",
        "\u{0}openwarden:uri-undecryptable\u{0}",
        UNDECRYPTABLE_PASSWORD,
        UNDECRYPTABLE_TOTP,
    ] {
        assert!(
            !is_undecryptable_uri(impostor),
            "pseudo-marker accepted as a URI marker: {impostor:?}"
        );
    }
}

#[test]
fn uri_marker_with_an_appended_suffix_is_not_a_marker() {
    // `is_undecryptable_uri` is exact equality (vault_sync.rs:88-91), like its
    // password/TOTP siblings. The sibling test pins the suffix form for those
    // two markers but never calls the URI helper for it; close that gap so a
    // crafted URI that merely extends the marker is not classified as
    // undecryptable (which would suppress NoUri and mislead the audit).
    assert!(is_undecryptable_uri(UNDECRYPTABLE_URI));
    for suffix in ["-x", " ", "\u{0}", "extra", "\u{3000}"] {
        let extended = format!("{UNDECRYPTABLE_URI}{suffix}");
        assert!(
            !is_undecryptable_uri(&extended),
            "URI marker accepted with suffix: {extended:?}"
        );
        assert!(!is_undecryptable_password(&extended), "{extended:?}");
        assert!(!is_undecryptable_totp(&extended), "{extended:?}");
    }
    // A prefixed lookalike is likewise not the marker.
    let prefixed = format!("x{UNDECRYPTABLE_URI}");
    assert!(!is_undecryptable_uri(&prefixed));
}

#[test]
fn an_empty_vault_imports_as_an_empty_model_and_audit() {
    // Importing an unlocked vault with no folders and no ciphers must succeed:
    // the empty collections are a valid contract, not a lock or parse error
    // (vault_sync.rs:699-760). Both public entry points agree.
    let vault = unlocked_vault(&[]);
    let (model, audit) = import_logins_with_audit(&vault).expect("empty vault import");
    assert!(model.items.is_empty());
    assert!(model.folders.is_empty());
    assert!(model.is_empty());
    assert_eq!(model.len(), 0);
    assert!(audit.is_empty(), "no rows means no import decisions");

    let plain = import_logins(&vault).expect("plain empty vault import");
    assert!(plain.items.is_empty());
    assert!(plain.folders.is_empty());
    assert!(folders_from(&vault).expect("empty folders").is_empty());
}

#[test]
fn plain_import_discards_the_audit_the_with_audit_variant_exposes() {
    let id = "audit-discard";
    let vault = unlocked_vault_raw(&[
        cipher(id, "2024-01-01T00:00:00Z"),
        cipher(id, "2024-01-02T00:00:00Z"),
    ]);
    let from_plain = import_logins(&vault).expect("import should succeed");
    let (from_audit, audit) = import_logins_with_audit(&vault).expect("import should succeed");

    // Both entry points build the same model, but only the `*_with_audit`
    // variant returns the duplicate decision; the production path drops it.
    assert_eq!(from_plain.items, from_audit.items);
    assert_eq!(from_plain.folders, from_audit.folders);
    assert!(
        audit
            .iter()
            .any(|entry| matches!(entry, ImportAudit::Updated { .. })),
        "the change log exists but `import_logins` discards it: {audit:?}"
    );
}

#[test]
fn per_item_key_ciphers_decrypt_with_a_nonzero_user_key() {
    // Unlike the shared helpers, this fixture uses a different user key and
    // gives the cipher its own item key: fields are encrypted under the item
    // key, and that key is encrypted under the user key. A path that ignored
    // `cipher.key` or hard-coded the shared zero key would fail here.
    let user_bytes = [0x42u8; 64];
    let user_key = openwarden::UserKey::from_bytes(&user_bytes).expect("a 64-byte user key");
    let user_symmetric =
        openwarden::SymmetricKey::from_bytes(&user_bytes).expect("a 64-byte user symmetric key");
    let item_bytes = [0x43u8; 64];
    let item_symmetric =
        openwarden::SymmetricKey::from_bytes(&item_bytes).expect("a 64-byte item key");
    let encrypted_item_key = openwarden::EncString::encrypt(&user_symmetric, &item_bytes)
        .expect("the item key should encrypt under the user key")
        .to_string();
    let enc = |plain: &[u8]| {
        openwarden::EncString::encrypt(&item_symmetric, plain)
            .expect("field should encrypt under the item key")
            .to_string()
    };
    let folder_name = openwarden::EncString::encrypt(&user_symmetric, b"Work")
        .expect("folder name should encrypt under the user key")
        .to_string();
    let body = serde_json::json!({
        "profile": { "id": "user-1" },
        "folders": [{ "id": "f1", "name": folder_name }],
        "ciphers": [{
            "id": "item-key-1",
            "type": 1,
            "key": encrypted_item_key,
            "name": enc(b"Item-key Login"),
            "login": {
                "username": enc(b"alice@example.com"),
                "password": enc(REAL_PASSWORD.as_bytes()),
                "totp": enc(REAL_TOTP.as_bytes()),
                "uris": [{ "uri": enc(b"https://example.com") }],
            },
            "revisionDate": "2024-01-01T00:00:00Z",
        }],
    })
    .to_string();
    let sync = parse_sync(body.as_bytes()).expect("sync JSON should parse");
    let state = openwarden::KeyState {
        protected_key: String::new(),
        kdf: None,
    };
    let mut vault = openwarden::Vault::open(user_key, state);
    vault.apply_sync(sync).expect("sync should apply");
    let model = import_logins(&vault).expect("per-item key fields must decrypt");

    assert_eq!(model.folder_name("f1"), Some("Work"));
    assert_eq!(model.items.len(), 1);
    let item = &model.items[0];
    assert_eq!(item.name, "Item-key Login");
    let (username, password, totp, uris) = item.login().expect("the item is a login");
    assert_eq!(username, "alice@example.com");
    assert_eq!(password, REAL_PASSWORD);
    assert_eq!(totp, REAL_TOTP);
    assert_eq!(uris.len(), 1);
    assert_eq!(uris[0].uri, "https://example.com");
}

#[test]
fn absent_password_is_empty_and_markers_are_exact() {
    // `vault.password()` returns `Ok(None)` when the field is absent. The
    // importer must map that to a genuinely empty password (vault_sync.rs:
    // 467-471), not to the undecryptable marker or a pseudo-marker.
    let vault = unlocked_vault(&[cipher("no-password", "2024-01-01T00:00:00Z")]);
    let (model, _audit) = import_logins_with_audit(&vault).expect("import should succeed");
    let item = model
        .items
        .iter()
        .find(|item| item.id == "no-password")
        .unwrap();
    assert_eq!(item.password(), Some(""));
    assert!(!is_undecryptable_password(item.password().unwrap()));
    assert!(!is_undecryptable_totp(item.totp_secret().unwrap_or("")));

    // The marker helpers use exact equality (vault_sync.rs:79-98): a lookalike
    // must never be mistaken for "ciphertext could not be decrypted".
    assert!(is_undecryptable_password(UNDECRYPTABLE_PASSWORD));
    assert!(is_undecryptable_totp(UNDECRYPTABLE_TOTP));
    for impostor in [
        "",
        "openwarden:password-undecryptable",
        "\u{0}openwarden:password-undecryptable ",
        "\u{0}openwarden:totp-undecryptable ",
        "\u{0}OPENWARDEN:PASSWORD-UNDECRYPTABLE",
        "\u{0}openwarden:password-undecryptable\u{0}",
    ] {
        assert!(
            !is_undecryptable_password(impostor),
            "pseudo-marker accepted as a password marker: {impostor:?}"
        );
        assert!(
            !is_undecryptable_totp(impostor),
            "pseudo-marker accepted as a TOTP marker: {impostor:?}"
        );
    }
}

#[test]
fn absent_username_field_is_empty_without_a_marker() {
    // `cipher()` has no `login.username`, so `vault.username()` returns
    // `Ok(None)`. `login_item` folds that into an empty string with the same
    // `unwrap_or_default()` used for `Err(_)` (vault_sync.rs:446-451).
    // The existing sibling test covers the Err(_) half of the fold; this one
    // pins the Ok(None) half through the real, uninjected openwarden vault.
    let vault = unlocked_vault(&[cipher("no-username", "2024-01-01T00:00:00Z")]);
    let model = import_logins(&vault).expect("a missing username must not abort the import");
    let item = model.item("no-username").unwrap();
    assert_eq!(item.login().unwrap().0, "");
    // No sentinel is introduced for usernames: the raw JSON field never
    // enters the model, even when it is absent rather than undecryptable.
    assert!(!item.login().unwrap().0.contains("openwarden"));
}

#[test]
fn password_and_totp_markers_reject_the_other_status_markers() {
    // Each helper is an exact-equality check against its own sentinel
    // (vault_sync.rs:63-98). Treating a sibling marker as "undecryptable
    // password/TOTP" would hide the real classification in the health audit.
    assert!(is_undecryptable_password(UNDECRYPTABLE_PASSWORD));
    assert!(is_undecryptable_totp(UNDECRYPTABLE_TOTP));
    assert!(!is_undecryptable_password(UNDECRYPTABLE_TOTP));
    assert!(!is_undecryptable_totp(UNDECRYPTABLE_PASSWORD));
    assert!(!is_undecryptable_password(UNDECRYPTABLE_URI));
    assert!(!is_undecryptable_totp(UNDECRYPTABLE_URI));
    assert!(!is_undecryptable_uri(UNDECRYPTABLE_PASSWORD));
    assert!(!is_undecryptable_uri(UNDECRYPTABLE_TOTP));

    // A marker with a suffix is a different string and must not be accepted.
    for marker in [
        UNDECRYPTABLE_PASSWORD,
        UNDECRYPTABLE_TOTP,
        UNDECRYPTABLE_URI,
    ] {
        let extended = format!("{marker}-x");
        assert!(
            !is_undecryptable_password(&extended),
            "password marker accepted {extended:?}"
        );
        assert!(
            !is_undecryptable_totp(&extended),
            "TOTP marker accepted {extended:?}"
        );
    }
}

#[test]
fn undecryptable_markers_begin_with_a_nul_literal() {
    // The NUL prefix (vault_sync.rs:63-98) is what makes a marker practically
    // impossible to collide with a real password or TOTP value. Assert the
    // literal itself, not just a helper's verdict, so dropping or changing the
    // prefix is caught even if the recognisers are updated in lockstep.
    assert_eq!(UNDECRYPTABLE_PASSWORD, "\0openwarden:undecryptable");
    assert_eq!(UNDECRYPTABLE_TOTP, "\0openwarden:totp-undecryptable");
    assert_eq!(UNDECRYPTABLE_URI, "\0openwarden:uri-undecryptable");
    assert!(UNDECRYPTABLE_PASSWORD.starts_with('\0'));
    assert!(UNDECRYPTABLE_TOTP.starts_with('\0'));
    assert!(UNDECRYPTABLE_URI.starts_with('\0'));
    // A lookalike without the leading NUL is not a marker.
    assert!(!is_undecryptable_password("openwarden:undecryptable"));
    assert!(!is_undecryptable_totp("openwarden:totp-undecryptable"));
}

#[test]
fn an_empty_uri_list_imports_as_empty_without_the_undecryptable_marker() {
    // `openwarden::Vault::uris` returns `Ok(vec![])` for a login whose `uris`
    // array is empty. The Ok arm of `login_item` (vault_sync.rs:452-466) must
    // map that to an empty model list; the marker is reserved for the Err arm.
    let vault = unlocked_vault(&[cipher("empty-uris", "2024-01-01T00:00:00Z")]);
    let model = import_logins(&vault).expect("an empty URI list must not abort");
    let item = model
        .item("empty-uris")
        .expect("the login must be imported");
    assert!(item.uris().is_empty(), "{:?}", item.uris());
    assert!(
        !item.uris().iter().any(|uri| is_undecryptable_uri(&uri.uri)),
        "an empty list is not a decryption failure"
    );

    // A sibling with one real encrypted URI proves this is the empty-list
    // branch and not a fixture that drops URIs for every login.
    let with_uri = encrypted_login("one-uri", REAL_PASSWORD, REAL_TOTP);
    let vault = unlocked_vault(&[with_uri]);
    let model = import_logins(&vault).expect("import should succeed");
    let item = model.item("one-uri").unwrap();
    assert_eq!(item.uris().len(), 1);
    assert_eq!(item.uris()[0].uri, "https://example.com");
}

#[test]
fn one_undecryptable_uri_replaces_the_whole_list_with_the_marker() {
    // vault_sync.rs:452-466: `Vault::uris` decrypts the list as one operation.
    // A single bad ciphertext makes that call fail, so `login_item` substitutes
    // one marker for the *entire* list. Valid siblings are not kept.
    let key = openwarden::SymmetricKey::from_bytes(&[0u8; 64]).expect("a 64-byte test key");
    let enc = |plain: &[u8]| {
        serde_json::json!(openwarden::EncString::encrypt(&key, plain)
            .expect("field should encrypt")
            .to_string())
    };
    let mut mixed = encrypted_login("uri-mixed", REAL_PASSWORD, REAL_TOTP);
    mixed["login"]["uris"] = serde_json::json!([
        { "uri": enc(b"https://valid.example.com"), "match": 1 },
        { "uri": "NEVER_IN_THE_MODEL_URI" },
        { "uri": enc(b"https://also-valid.example.com"), "match": 3 },
    ]);
    let vault = unlocked_vault(&[mixed]);
    let model = import_logins(&vault).expect("one bad URI must not abort the import");
    let uris = model.item("uri-mixed").expect("the login survives").uris();
    assert_eq!(uris.len(), 1, "the whole list is replaced, not one field");
    assert_eq!(uris[0].uri, UNDECRYPTABLE_URI);
    assert_eq!(uris[0].match_type, None);

    let rendered = format!("{model:?} {}", serde_json::to_string(&model.items).unwrap());
    for leaked in [
        "https://valid.example.com",
        "https://also-valid.example.com",
        "NEVER_IN_THE_MODEL_URI",
    ] {
        assert!(!rendered.contains(leaked), "leaked {leaked}: {rendered}");
    }

    let report = crate::health::audit(
        &model,
        crate::health::Thresholds::default(),
        i64::try_from(TOTP_AT).unwrap(),
    );
    assert!(report.items[0]
        .findings
        .contains(&crate::health::Finding::UriUninspectable));
    assert!(!report.items[0]
        .findings
        .contains(&crate::health::Finding::NoUri));
}

#[test]
fn updated_audit_records_zero_old_revision_for_an_undated_first_row() {
    // A first row whose `revisionDate` is missing gets UNKNOWN_REVISION (0).
    // A later duplicate with a real revision must therefore emit
    // `Updated { old_revision: 0, .. }` (vault_sync.rs:699-757): the audit
    // reports the sentinel actually stored for the replaced row, not an
    // invented timestamp. The `unwrap_or(UNKNOWN_REVISION)` lookup fallback on
    // that branch stays unreachable because the Added arm always inserts the
    // id into `revisions` first; this test pins the observable zero path.
    let id = "unknown-old-revision";
    let mut undated = cipher(id, "2024-01-01T00:00:00Z");
    undated
        .as_object_mut()
        .expect("cipher fixture must be an object")
        .remove("revisionDate");
    let new_revision = parse_revision(Some("2024-02-01T00:00:00Z")).unwrap();
    let vault = unlocked_vault_raw(&[undated, cipher(id, "2024-02-01T00:00:00Z")]);

    let (model, audit) = import_logins_with_audit(&vault).expect("import should succeed");
    assert_eq!(model.items.len(), 1);
    assert_eq!(model.items[0].revision_date, new_revision);
    assert_eq!(crate::model::UNKNOWN_REVISION, 0);
    assert_eq!(
        audit,
        vec![
            ImportAudit::Added {
                id: id.to_string(),
                revision: crate::model::UNKNOWN_REVISION,
            },
            ImportAudit::Updated {
                id: id.to_string(),
                old_revision: crate::model::UNKNOWN_REVISION,
                new_revision,
            },
        ]
    );
}

#[test]
fn nonzero_user_key_sync_body_imports_decrypted_fields_without_an_item_key() {
    // The shared `unlocked_vault` helper uses an all-zero user key. This
    // fixture uses a non-zero key with no `cipher.key`, so a path that
    // hard-coded the zero key or ignored the user key would lose every field.
    let user_bytes = [0x5au8; 64];
    let user_key = openwarden::UserKey::from_bytes(&user_bytes).expect("a non-zero user key");
    let symmetric = openwarden::SymmetricKey::from_bytes(&user_bytes)
        .expect("a 64-byte symmetric key from the same bytes");
    let enc = |plain: &[u8]| {
        openwarden::EncString::encrypt(&symmetric, plain)
            .expect("a field must encrypt under the user key")
            .to_string()
    };
    let body = serde_json::json!({
        "profile": {"id": "user-1"},
        "folders": [{"id": "f1", "name": enc(b"Work")}],
        "ciphers": [{
            "id": "nonzero-user-key",
            "type": 1,
            "name": enc(b"Nonzero Key Login"),
            "login": {
                "username": enc(b"alice@example.com"),
                "password": enc(REAL_PASSWORD.as_bytes()),
                "totp": enc(REAL_TOTP.as_bytes()),
                "uris": [{"uri": enc(b"https://example.com")}],
            },
            "revisionDate": "2024-01-01T00:00:00Z",
        }],
    })
    .to_string();
    let sync = parse_sync(body.as_bytes()).expect("sync JSON should parse");
    let state = openwarden::KeyState {
        protected_key: String::new(),
        kdf: None,
    };
    let mut vault = openwarden::Vault::open(user_key, state);
    vault.apply_sync(sync).expect("sync should apply");
    let model = import_logins(&vault).expect("the non-zero user key must decrypt the login");

    assert_eq!(model.folder_name("f1"), Some("Work"));
    assert_eq!(model.items.len(), 1);
    let item = model
        .item("nonzero-user-key")
        .expect("the login must survive the sync -> import path");
    assert_eq!(item.name, "Nonzero Key Login");
    let (username, password, totp, uris) = item.login().expect("the imported item is a login");
    assert_eq!(username, "alice@example.com");
    assert_eq!(password, REAL_PASSWORD);
    assert_eq!(totp, REAL_TOTP);
    assert_eq!(uris.len(), 1);
    assert_eq!(uris[0].uri, "https://example.com");
    assert_eq!(
        item.revision_date,
        parse_revision(Some("2024-01-01T00:00:00Z")).unwrap()
    );
}

#[test]
fn updated_audit_advances_from_one_negative_revision_to_another() {
    // Revisions are signed i64 seconds (vault_sync.rs:711-757). Pre-epoch rows
    // are negative, so a newer duplicate can advance from one negative value
    // to another without crossing UNKNOWN_REVISION (0). The audit must report
    // the actual negative pair, not a clamped zero or a `Clipped` decision.
    let id = "negative-updated";
    let older_rev = parse_revision(Some("1969-12-31T00:00:00Z")).unwrap();
    let newer_rev = parse_revision(Some("1969-12-31T23:59:59Z")).unwrap();
    assert!(older_rev < 0 && newer_rev < 0 && older_rev < newer_rev);

    let vault = unlocked_vault_raw(&[
        cipher(id, "1969-12-31T00:00:00Z"),
        cipher(id, "1969-12-31T23:59:59Z"),
    ]);
    let (model, audit) = import_logins_with_audit(&vault).expect("import should succeed");
    assert_eq!(model.items.len(), 1);
    assert_eq!(model.items[0].revision_date, newer_rev);
    assert_eq!(
        audit,
        vec![
            ImportAudit::Added {
                id: id.to_string(),
                revision: older_rev,
            },
            ImportAudit::Updated {
                id: id.to_string(),
                old_revision: older_rev,
                new_revision: newer_rev,
            },
        ]
    );
}

#[test]
fn missing_password_field_imports_an_empty_password_audited_as_weak() {
    // `openwarden::Vault::password` returns `Ok(None)` for a login with no
    // password field; `login_item` maps that arm to an empty password
    // (vault_sync.rs:470-477) instead of an undecryptable marker. The health
    // audit scores the empty password with zero bits, i.e. as a weak password,
    // and must not count it as uninspectable (health.rs:810-828).
    let id = "no-password";
    let vault = unlocked_vault(&[cipher(id, "2024-01-01T00:00:00Z")]);
    let model = import_logins(&vault).expect("a login without a password must import");
    let item = model.item(id).expect("the imported login");
    assert_eq!(item.password(), Some(""));
    assert!(!is_undecryptable_password(item.password().unwrap()));

    let report = crate::health::audit(
        &model,
        crate::health::Thresholds::default(),
        i64::try_from(TOTP_AT).unwrap(),
    );
    let entry = report
        .items
        .iter()
        .find(|entry| entry.id == id)
        .expect("the login must appear in the report");
    assert!(entry
        .findings
        .contains(&crate::health::Finding::WeakPassword { bits: 0 }));
    assert!(!entry
        .findings
        .contains(&crate::health::Finding::PasswordUninspectable));
    assert_eq!(report.password_uninspectable(), 0);
}
