use super::*;

#[test]
fn sync_body_with_empty_profile_and_folders_parses() {
    let body = br#"{
        "profile": {"id": "user-1"},
        "folders": [{"id": "f1", "name": "2.work"}],
        "ciphers": []
    }"#;
    let sync = parse_sync(body).expect("sync JSON should parse");
    assert_eq!(sync.user_id(), "user-1");
}

#[test]
fn undecryptable_folder_name_is_placeholdered_without_discarding_vault() {
    let symmetric = openwarden::SymmetricKey::from_bytes(&[0u8; 64]).unwrap();
    let good_name = openwarden::EncString::encrypt(&symmetric, b"Work")
        .unwrap()
        .to_string();
    let vault = vault_with_folders(
        &[
            serde_json::json!({ "id": "f-good", "name": good_name }),
            serde_json::json!({ "id": "f-bad", "name": "not-an-enc-string" }),
        ],
        &[cipher("login-1", "2024-01-01T00:00:00Z")],
    );

    // Before the fix, the single bad name aborted the whole import.
    let model = import_logins(&vault).expect("a bad folder name must not abort the import");
    assert_eq!(model.items.len(), 1, "login items must survive");
    assert_eq!(model.folders.len(), 2, "both folders must be kept");

    let good = model
        .folders
        .iter()
        .find(|folder| folder.id == "f-good")
        .unwrap();
    assert_eq!(good.name, "Work");
    let bad = model
        .folders
        .iter()
        .find(|folder| folder.id == "f-bad")
        .unwrap();
    // The placeholder must not expose the internal folder id (vault_sync.rs:379-383).
    assert_eq!(bad.name, "(復号できませんでした)");
    assert!(!bad.name.contains("f-bad"), "{:?}", bad.name);
    // The id is still available for filtering and lookup.
    assert_eq!(bad.id, "f-bad");
}

#[test]
fn duplicate_folder_id_with_an_undecryptable_first_row_keeps_the_placeholder() {
    // `dedup_folders_by_id` (vault_sync.rs:346-367) keeps the **first** row for
    // a repeated id. When that row's name is malformed, `folder_name_text`
    // (vault_sync.rs:379-393) must still supply the id-free placeholder: the
    // later, decryptable row must not silently replace it, and the whole vault
    // must survive.
    let symmetric = openwarden::SymmetricKey::from_bytes(&[0u8; 64]).unwrap();
    let later_name = openwarden::EncString::encrypt(&symmetric, b"Later Row")
        .unwrap()
        .to_string();
    let vault = vault_with_folders(
        &[
            serde_json::json!({"id": "f-dup", "name": "not-an-enc-string"}),
            serde_json::json!({"id": "f-dup", "name": later_name}),
        ],
        &[cipher("login-1", "2024-01-01T00:00:00Z")],
    );

    let model = import_logins(&vault).expect("a bad first folder name must not abort the import");
    assert_eq!(model.items.len(), 1, "the login item must survive");
    assert_eq!(
        model.folders.len(),
        1,
        "the duplicate folder id must collapse"
    );
    assert_eq!(model.folders[0].id, "f-dup", "the first row's id is kept");
    assert_eq!(model.folders[0].name, "(復号できませんでした)");
    assert_ne!(model.folders[0].name, "Later Row");
    assert!(!model.folders[0].name.contains("f-dup"));
}

#[test]
fn folder_name_text_covers_ok_none_placeholder_and_the_reachable_branches() {
    // `folder_name_text` (vault_sync.rs:371-385) maps the otherwise unreachable
    // `Ok(None)` result to the "(名前なし)" placeholder. The helper exists so
    // this defensive arm can be pinned without a fake `openwarden::Vault`.
    let missing = super::folder_name_text(Ok(None));
    let undecryptable = super::folder_name_text(Err(openwarden::Error::MalformedEncString));
    assert_eq!(
        missing, "(名前なし)",
        "a missing folder name must not be reported as a decryption failure"
    );
    assert_eq!(undecryptable, "(復号できませんでした)");
    // `Ok(Some(""))` is a present but empty decrypted name, not an unknown id:
    // the helper returns it verbatim and invents no placeholder for it.
    let empty = super::folder_name_text(Ok(Some(openwarden::SecretString::from(String::new()))));
    assert_eq!(empty, "");
    assert_ne!(
        empty, missing,
        "an empty name must not become the unknown-id placeholder"
    );
    let decrypted = openwarden::SecretString::from("Work".to_string());
    let name = super::folder_name_text(Ok(Some(decrypted)));
    assert_eq!(name, "Work");

    // The real folder row below is the non-tautological check: it carries the
    // id "f-bad", so its placeholder not echoing that id and matching the
    // helper's decryption-failure output proves the importer applies the
    // id-free placeholder. Asserting "no f-bad" over the three hand-built
    // literals is true by construction and was removed (that was the previous
    // version's tautology).
    let vault = vault_with_folders(
        &[serde_json::json!({"id": "f-bad", "name": "not-an-enc-string"})],
        &[],
    );
    let folders = folders_from(&vault).expect("the folder list must be readable");
    assert_eq!(folders.len(), 1);
    assert_eq!(folders[0].id, "f-bad");
    assert_eq!(folders[0].name, undecryptable);
    assert!(
        !folders[0].name.contains(folders[0].id.as_str()),
        "{:?}",
        folders[0]
    );
}

#[test]
fn dedup_folders_returns_early_when_folders_are_missing_or_not_an_array() {
    // `dedup_folders_by_id` (vault_sync.rs:342-356) is a no-op when the key is
    // absent or the value is not an array; openwarden's parser, not the dedup
    // pass, is responsible for rejecting such a sync body.
    let mut missing = serde_json::json!({"ciphers": []});
    let before = missing.clone();
    super::dedup_folders_by_id(&mut missing);
    assert_eq!(missing, before);

    let mut object = serde_json::json!({"folders": {"id": "f1"}});
    let before = object.clone();
    super::dedup_folders_by_id(&mut object);
    assert_eq!(object, before);

    let mut scalar = serde_json::json!({"folders": 7});
    let before = scalar.clone();
    super::dedup_folders_by_id(&mut scalar);
    assert_eq!(scalar, before);

    // Boolean scalars are not arrays either; both spellings must be no-ops.
    for boolean in [serde_json::json!(true), serde_json::json!(false)] {
        let mut value = serde_json::json!({"folders": boolean.clone()});
        let before = value.clone();
        super::dedup_folders_by_id(&mut value);
        assert_eq!(value, before, "{boolean}");
    }

    // JSON null and a string are likewise not arrays: `as_array_mut()` fails
    // and the helper returns before inspecting any row.
    for other in [
        serde_json::json!(null),
        serde_json::json!("folders-as-string"),
    ] {
        let mut value = serde_json::json!({"folders": other.clone()});
        let before = value.clone();
        super::dedup_folders_by_id(&mut value);
        assert_eq!(value, before, "{other}");
    }

    // Control: a real array still dedups by string id (first row wins), while
    // rows without one are left for openwarden to handle as usual. Without
    // this, the three assertions above would pass for a stub that does nothing.
    let mut array = serde_json::json!({
        "folders": [
            {"id": "f1", "name": "first"},
            {"id": "f1", "name": "second"},
            {"name": "no-id"},
            {"id": 42}
        ]
    });
    super::dedup_folders_by_id(&mut array);
    let kept = array["folders"].as_array().unwrap();
    assert_eq!(kept.len(), 3);
    assert_eq!(kept[0]["name"], "first");
    assert_eq!(kept[1]["name"], "no-id");
    assert_eq!(kept[2]["id"], serde_json::json!(42));
}

#[test]
fn undecryptable_password_keeps_the_vault_and_is_excluded_from_audit() {
    let mut bad = cipher("login-bad", "2024-01-02T00:00:00Z");
    bad["name"] = serde_json::json!("plain name");
    bad["login"]["username"] = serde_json::json!("plain-user");
    bad["login"]["password"] = serde_json::json!("NEVER_IN_THE_MODEL");
    bad["login"]["totp"] = serde_json::json!("NEVER_IN_THE_MODEL_TOTP");
    let vault = unlocked_vault(&[encrypted_login("login-good", REAL_PASSWORD, REAL_TOTP), bad]);
    let (model, audit) = import_logins_with_audit(&vault).expect("one bad field must not abort");

    assert_eq!(model.items.len(), 2);
    assert_eq!(audit.len(), 2);
    let good = model
        .items
        .iter()
        .find(|item| item.id == "login-good")
        .unwrap();
    let bad = model
        .items
        .iter()
        .find(|item| item.id == "login-bad")
        .unwrap();
    assert_eq!(good.password(), Some(REAL_PASSWORD));
    assert_eq!(good.totp_secret(), Some(REAL_TOTP));
    assert!(crate::totp::code_at(good.totp_secret().unwrap(), TOTP_AT).is_ok());

    assert_eq!(bad.password(), Some(UNDECRYPTABLE_PASSWORD));
    // A broken TOTP ciphertext keeps the "2FA configured" information instead
    // of being collapsed into "no TOTP".
    assert_eq!(bad.totp_secret(), Some(UNDECRYPTABLE_TOTP));
    assert!(is_undecryptable_totp(bad.totp_secret().unwrap()));
    assert!(crate::health::has_totp_field(bad));
    assert!(!crate::health::has_usable_totp(bad));
    assert!(crate::totp::code_at(bad.totp_secret().unwrap(), TOTP_AT).is_err());

    // No ciphertext plaintext lands in the model, the audit, or their
    // debug/serde renderings.
    let rendered = format!(
        "{model:?} {audit:?} {}",
        serde_json::to_string(&model.items).unwrap()
    );
    assert!(!rendered.contains("NEVER_IN_THE_MODEL"), "{rendered}");

    // End to end: the health report names exactly the undecryptable login.
    let report = crate::health::audit(
        &model,
        crate::health::Thresholds::default(),
        i64::try_from(TOTP_AT).unwrap(),
    );
    assert_eq!(report.password_uninspectable(), 1);
    assert_eq!(report.with_totp, 1);
    assert_eq!(report.logins, 2);
    assert!(report.summary().contains("パスワード検査対象外: 1 件"));
}

#[test]
fn login_without_a_folder_id_imports_with_none() {
    // `login_item` maps an absent `folderId` to `None`; the import must not
    // fabricate a folder or discard the login (vault_sync.rs:494-497).
    let vault = unlocked_vault(&[cipher("no-folder", "2024-01-01T00:00:00Z")]);
    let model = import_logins(&vault).expect("import should succeed");
    assert_eq!(model.items.len(), 1);
    assert_eq!(model.items[0].id, "no-folder");
    assert_eq!(model.items[0].folder_id, None);
    // A sibling row with an explicit folder keeps its assignment, so the
    // assertion above is not just an all-None import.
    let mut with_folder = cipher("with-folder", "2024-01-01T00:00:00Z");
    with_folder["folderId"] = serde_json::json!("f1");
    let vault = unlocked_vault(&[with_folder]);
    let model = import_logins(&vault).expect("import should succeed");
    assert_eq!(model.items[0].folder_id.as_deref(), Some("f1"));
}

#[test]
fn non_login_ciphers_are_excluded_from_import_and_audit() {
    // `openwarden::Vault::logins()` keeps only personal, live ciphers of
    // `type: 1`. A secure note or card must not become a model login, and
    // must not produce an `ImportAudit` entry.
    let note = serde_json::json!({
        "id": "note-1",
        "type": 2,
        "name": "Recovery codes",
        "notes": "not importable",
        "revisionDate": "2024-01-01T00:00:00Z",
    });
    let card = serde_json::json!({
        "id": "card-1",
        "type": 3,
        "name": "Visa",
        "revisionDate": "2024-01-01T00:00:00Z",
    });
    // `type: 1` alone is not enough: openwarden's `StoredCipher::parse` drops
    // any cipher that is owned by an organization or soft-deleted. Both carry
    // a full login object here so only that account field can exclude them.
    let org_login = serde_json::json!({
        "id": "org-1",
        "type": 1,
        "organizationId": "org-abc",
        "name": "Org login",
        "login": { "uris": [] },
        "revisionDate": "2024-01-01T00:00:00Z",
    });
    let deleted_login = serde_json::json!({
        "id": "deleted-1",
        "type": 1,
        "deletedDate": "2024-01-02T00:00:00Z",
        "name": "Deleted login",
        "login": { "uris": [] },
        "revisionDate": "2024-01-01T00:00:00Z",
    });
    let vault = unlocked_vault(&[
        note,
        card,
        org_login,
        deleted_login,
        cipher("login-1", "2024-01-01T00:00:00Z"),
    ]);

    let (model, audit) = import_logins_with_audit(&vault).expect("import should succeed");
    assert_eq!(
        model.items.len(),
        1,
        "only the personal live login is imported"
    );
    assert_eq!(model.items[0].id, "login-1");
    for excluded in ["note-1", "card-1", "org-1", "deleted-1"] {
        assert!(
            model.item(excluded).is_none(),
            "{excluded} must be excluded"
        );
    }
    assert_eq!(
        audit,
        vec![ImportAudit::Added {
            id: "login-1".to_string(),
            revision: parse_revision(Some("2024-01-01T00:00:00Z")).unwrap(),
        }]
    );
}

#[test]
fn dedup_never_lets_an_excluded_row_win_over_an_eligible_one() {
    // openwarden's StoredCipher::parse drops organization-owned and
    // soft-deleted rows (vault.rs:344-350). If such a row wins the id dedup,
    // the older eligible row is dropped too and the item vanishes entirely.
    let mut value = serde_json::json!({
        "ciphers": [
            {"id": "org", "revisionDate": "2024-01-01T00:00:00Z", "type": 1},
            {"id": "org", "revisionDate": "2024-06-01T00:00:00Z",
             "organizationId": "org-1", "type": 1},
            {"id": "deleted", "revisionDate": "2024-06-01T00:00:00Z",
             "deletedDate": "2024-07-01T00:00:00Z", "type": 1},
            {"id": "deleted", "revisionDate": "2024-01-01T00:00:00Z", "type": 1},
            {"id": "nulls", "revisionDate": "2024-01-01T00:00:00Z",
             "organizationId": null, "deletedDate": null, "type": 1},
            {"id": "nulls", "revisionDate": "2024-06-01T00:00:00Z", "type": 1},
        ]
    });
    super::dedup_ciphers_by_revision(&mut value);
    let kept = value["ciphers"].as_array().unwrap();
    assert_eq!(kept.len(), 3, "one row per id");
    for row in kept {
        assert!(row.get("organizationId").is_none());
        assert!(row.get("deletedDate").is_none());
    }
    assert_eq!(kept[0]["id"], "org");
    assert_eq!(kept[0]["revisionDate"], "2024-01-01T00:00:00Z");
    assert_eq!(kept[1]["id"], "deleted");
    assert_eq!(kept[1]["revisionDate"], "2024-01-01T00:00:00Z");
    assert_eq!(kept[2]["id"], "nulls");
    assert_eq!(
        kept[2]["revisionDate"], "2024-06-01T00:00:00Z",
        "null organizationId/deletedDate are not exclusions"
    );

    // When every duplicate is excluded, the ordinary newest-revision rule
    // still applies (openwarden drops the single survivor as before).
    let mut all_excluded = serde_json::json!({
        "ciphers": [
            {"id": "x", "revisionDate": "2024-01-01T00:00:00Z", "organizationId": "o"},
            {"id": "x", "revisionDate": "2024-02-01T00:00:00Z", "organizationId": "o"},
        ]
    });
    super::dedup_ciphers_by_revision(&mut all_excluded);
    let kept = all_excluded["ciphers"].as_array().unwrap();
    assert_eq!(kept.len(), 1);
    assert_eq!(kept[0]["revisionDate"], "2024-02-01T00:00:00Z");
}

#[test]
fn parse_sync_keeps_an_item_when_an_excluded_duplicate_is_newer() {
    // End-to-end regression: before the fix, the organization-owned row won
    // the dedup, openwarden dropped it and `vault.logins()` was empty.
    let body = br#"{
        "profile": {"id": "user-1"},
        "folders": [],
        "ciphers": [
            {"id": "c1", "type": 1, "name": "Live", "login": {"uris": []},
             "revisionDate": "2024-01-01T00:00:00Z"},
            {"id": "c1", "type": 1, "name": "Org", "organizationId": "org-1",
             "login": {"uris": []}, "revisionDate": "2024-06-01T00:00:00Z"}
        ]
    }"#;
    let sync = parse_sync(body).expect("the sync body must parse");
    let key = openwarden::UserKey::from_bytes(&[0u8; 64]).expect("a 64-byte test key");
    let state = openwarden::KeyState {
        protected_key: String::new(),
        kdf: None,
    };
    let mut vault = openwarden::Vault::open(key, state);
    vault.apply_sync(sync).expect("apply_sync must succeed");
    let logins = vault.logins();
    let ids: Vec<&str> = logins.iter().map(|info| info.id.as_str()).collect();
    assert_eq!(ids, vec!["c1"], "the eligible row must survive");
}

#[test]
fn duplicate_folder_ids_are_collapsed_before_apply_sync() {
    let mut value = serde_json::json!({
        "folders": [
            {"id": "f1", "name": "first"},
            {"id": "f1", "name": "second"},
            {"name": "no-id"},
            {"id": 42, "name": "numeric-id"},
            {"id": "f2", "name": "other"},
            {"id": "f2", "name": "again"},
        ]
    });
    super::dedup_folders_by_id(&mut value);
    let kept = value["folders"].as_array().unwrap();
    let names: Vec<&str> = kept
        .iter()
        .map(|row| row["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, vec!["first", "no-id", "numeric-id", "other"]);
    // Compare the *value* before and after: asserting that the function's
    // `()` return equals `()` would be true for any behaviour, including one
    // that scrambled the empty list.
    let mut empty = serde_json::json!({"folders": []});
    let before = empty.clone();
    super::dedup_folders_by_id(&mut empty);
    assert_eq!(empty, before, "an empty folder list is a no-op");
    assert!(
        empty["folders"]
            .as_array()
            .expect("folders stays an array")
            .is_empty(),
        "the empty list must still be empty"
    );
}

#[test]
fn empty_string_folder_ids_are_deduped_like_any_other_id() {
    // `dedup_folders_by_id` (vault_sync.rs:353-367) keys on `id.as_str()`;
    // `""` is a real `String` id, not a missing one. Two empty-id rows must
    // collapse to the first, while a numeric id and a row without an id are
    // left untouched (same split of responsibility as the cipher dedup).
    let mut value = serde_json::json!({
        "folders": [
            {"id": "", "name": "first-empty"},
            {"id": "", "name": "second-empty"},
            {"id": 42, "name": "numeric-id"},
            {"name": "no-id"},
            {"id": "f1", "name": "normal"},
            {"id": "f1", "name": "normal-duplicate"},
        ]
    });
    super::dedup_folders_by_id(&mut value);
    let kept = value["folders"].as_array().unwrap();
    let names: Vec<&str> = kept
        .iter()
        .map(|row| row["name"].as_str().unwrap())
        .collect();
    assert_eq!(
        names,
        vec!["first-empty", "numeric-id", "no-id", "normal"],
        "the empty id must collapse just like a non-empty duplicate"
    );
}

#[test]
fn parse_sync_removes_duplicate_folder_ids_end_to_end() {
    // `Vault::folder_name(id)` reads the first matching folder, so a duplicate
    // id would otherwise shadow the later row and yield duplicate model ids.
    let body = br#"{
        "profile": {"id": "user-1"},
        "folders": [
            {"id": "f1", "name": "first"},
            {"id": "f1", "name": "second"},
            {"id": "f2", "name": "other"}
        ],
        "ciphers": []
    }"#;
    let sync = parse_sync(body).expect("the sync body must parse");
    let key = openwarden::UserKey::from_bytes(&[0u8; 64]).expect("a 64-byte test key");
    let state = openwarden::KeyState {
        protected_key: String::new(),
        kdf: None,
    };
    let mut vault = openwarden::Vault::open(key, state);
    vault.apply_sync(sync).expect("apply_sync must succeed");
    let folders = vault.folders();
    let mut ids: Vec<&str> = folders.iter().map(|id| id.as_str()).collect();
    ids.sort_unstable();
    assert_eq!(ids, vec!["f1", "f2"]);
}

#[test]
fn dedup_leaves_non_object_cipher_and_folder_rows_untouched() {
    // `Value::get("id")` returns None for a non-object, so dedup treats such
    // elements like rows without a string id and leaves them in place. This
    // pins the current split of responsibility: dedup collapses only rows
    // with a real string id; openwarden's parser decides whether the rest
    // of the body is valid.
    let mut value = serde_json::json!({
        "ciphers": [
            7,
            "cipher-as-string",
            null,
            [1, 2],
            {"id": "dup", "revisionDate": "2024-01-01T00:00:00Z"},
            {"id": "dup", "revisionDate": "2024-02-01T00:00:00Z"},
        ],
        "folders": [
            9,
            "folder-as-string",
            null,
            [3, 4],
            {"id": "f1", "name": "first"},
            {"id": "f1", "name": "second"},
        ],
    });
    super::dedup_ciphers_by_revision(&mut value);
    super::dedup_folders_by_id(&mut value);

    let ciphers = value["ciphers"].as_array().expect("ciphers is an array");
    assert_eq!(
        ciphers.len(),
        5,
        "only the older duplicate cipher is dropped"
    );
    assert_eq!(ciphers[0], serde_json::json!(7));
    assert_eq!(ciphers[1], serde_json::json!("cipher-as-string"));
    assert_eq!(ciphers[2], serde_json::json!(null));
    assert_eq!(ciphers[3], serde_json::json!([1, 2]));
    assert_eq!(ciphers[4]["id"], "dup");
    assert_eq!(ciphers[4]["revisionDate"], "2024-02-01T00:00:00Z");

    let folders = value["folders"].as_array().expect("folders is an array");
    assert_eq!(folders.len(), 5, "only the duplicate folder id is dropped");
    assert_eq!(folders[0], serde_json::json!(9));
    assert_eq!(folders[1], serde_json::json!("folder-as-string"));
    assert_eq!(folders[2], serde_json::json!(null));
    assert_eq!(folders[3], serde_json::json!([3, 4]));
    assert_eq!(folders[4]["name"], "first");
}

#[test]
fn dedup_ties_between_excluded_rows_keep_the_first_row() {
    // When both duplicates are excluded (organization-owned / soft-deleted),
    // the ordinary newest-revision rule still applies: a higher revision wins
    // and an equal revision keeps the first row (vault_sync.rs:273-294).
    // openwarden drops the single survivor either way, but the choice must
    // stay deterministic. Distinct `name` values make the winner observable.
    let mut value = serde_json::json!({
        "ciphers": [
            {"id": "org", "revisionDate": "2024-01-01T00:00:00Z",
             "organizationId": "org-1", "name": "first"},
            {"id": "org", "revisionDate": "2024-01-01T00:00:00Z",
             "organizationId": "org-2", "name": "second"},
            {"id": "deleted", "revisionDate": "2024-01-01T00:00:00Z",
             "deletedDate": "2024-02-01T00:00:00Z", "name": "first"},
            {"id": "deleted", "revisionDate": "2024-01-01T00:00:00Z",
             "deletedDate": "2024-03-01T00:00:00Z", "name": "second"},
            // Missing and unparsable dates both become UNKNOWN_REVISION (0),
            // so two excluded rows tying there must also keep the first.
            {"id": "unknown", "organizationId": "org-3", "name": "first"},
            {"id": "unknown", "revisionDate": "not-a-date",
             "organizationId": "org-4", "name": "second"},
        ]
    });
    super::dedup_ciphers_by_revision(&mut value);
    let kept = value["ciphers"].as_array().unwrap();
    assert_eq!(kept.len(), 3, "one row per id");
    for (index, id) in ["org", "deleted", "unknown"].iter().enumerate() {
        assert_eq!(kept[index]["id"], serde_json::json!(id));
        assert_eq!(kept[index]["name"], "first", "first excluded row wins {id}");
    }

    // Control: with the same excluded status but a strictly newer revision,
    // the newer excluded row still wins rather than the tie rule applying.
    let mut newer = serde_json::json!({
        "ciphers": [
            {"id": "x", "revisionDate": "2024-01-01T00:00:00Z",
             "organizationId": "a", "name": "old"},
            {"id": "x", "revisionDate": "2024-02-01T00:00:00Z",
             "organizationId": "b", "name": "new"},
        ]
    });
    super::dedup_ciphers_by_revision(&mut newer);
    let kept = newer["ciphers"].as_array().unwrap();
    assert_eq!(kept.len(), 1);
    assert_eq!(kept[0]["name"], "new");
}

#[test]
fn non_numeric_cipher_types_are_excluded_from_dedup() {
    use serde_json::json;

    // `cipher_row_is_excluded` (vault_sync.rs:325-333) recognizes a login only
    // when `type` is the integer 1 (`as_u64() == Some(1)`). openwarden's wire
    // format has no serde default for `type`, so any other JSON tag fails its
    // deserialization: a string, bool, null or fractional number is never a
    // login and must not win an id dedup over an eligible row.
    let bad_types = [
        ("string", json!("1")),
        ("bool", json!(true)),
        ("null", json!(null)),
        ("decimal", json!(1.0)),
    ];
    for (name, bad_type) in &bad_types {
        let mut row = json!({
            "id": "dup",
            "revisionDate": "2024-06-01T00:00:00Z",
        });
        row["type"] = bad_type.clone();
        assert!(
            super::cipher_row_is_excluded(&row),
            "{name} type must be excluded: {row}"
        );
    }
    assert!(!super::cipher_row_is_excluded(&json!({
        "id": "login",
        "type": 1,
    })));
    // A missing type is excluded by the same `is_some_and` guard.
    assert!(super::cipher_row_is_excluded(&json!({"id": "untyped"})));
    // Exclusion is independent of the organization/deleted-date rules.
    assert!(super::cipher_row_is_excluded(&json!({
        "id": "org",
        "type": "1",
        "organizationId": null,
    })));

    // End-to-end through the dedup: every malformed type loses to an older
    // type-1 row with the same id, so openwarden still sees a login for it.
    for (name, bad_type) in bad_types {
        let mut malformed = json!({
            "id": "dup",
            "revisionDate": "2024-06-01T00:00:00Z",
        });
        malformed["type"] = bad_type;
        let mut value = json!({
            "ciphers": [
                {"id": "dup", "type": 1, "revisionDate": "2024-01-01T00:00:00Z",
                 "name": "login-row"},
                malformed,
            ]
        });
        super::dedup_ciphers_by_revision(&mut value);
        let kept = value["ciphers"].as_array().unwrap();
        assert_eq!(kept.len(), 1, "{name}");
        assert_eq!(kept[0]["name"], "login-row", "{name}");
        assert_eq!(kept[0]["type"], json!(1), "{name}");
    }
}

#[test]
fn dangling_folder_id_is_kept_verbatim_without_creating_a_folder() {
    // openwarden's `CipherWire` stores the raw `folderId` as an opaque
    // `FolderId` (openwarden vault.rs:298, 367) and `login_item` copies it into
    // the model (vault_sync.rs, `login_item`). Neither layer checks it against the
    // folder list, so a cipher pointing at a non-existent id still imports:
    // the id remains on the item and no folder is fabricated. See the module
    // docs for the recorded constraint.
    let key = openwarden::SymmetricKey::from_bytes(&[0u8; 64]).unwrap();
    let folder_name = openwarden::EncString::encrypt(&key, b"Work")
        .unwrap()
        .to_string();
    let mut orphan = cipher("orphan", "2024-01-01T00:00:00Z");
    orphan["folderId"] = serde_json::json!("ghost-folder");
    let vault = vault_with_folders(
        &[serde_json::json!({"id": "f1", "name": folder_name})],
        &[orphan],
    );

    let model = import_logins(&vault).expect("a dangling folder id must not abort the import");
    assert_eq!(model.items.len(), 1);
    assert_eq!(model.items[0].id, "orphan");
    assert_eq!(model.items[0].folder_id.as_deref(), Some("ghost-folder"));
    assert_eq!(model.folders.len(), 1, "no folder is invented for the id");
    assert_eq!(model.folders[0].id, "f1");
    assert_eq!(model.folder_name("ghost-folder"), None);
    // The dangling id is still usable by the raw-id filter, which does not
    // consult `Vault::folders` either.
    assert!(crate::model::Filter::Folder("ghost-folder".into()).accepts(&model.items[0]));
}

#[test]
fn same_revision_tie_between_excluded_and_eligible_rows_keeps_eligible() {
    // `dedup_ciphers_by_revision` (vault_sync.rs:273-294) compares the exclusion
    // flag *before* the revision: an eligible personal login wins even when the
    // excluded row has the same revision, and regardless of row order. A tie
    // between two eligible rows still keeps the first one (see the sibling
    // `dedup_counts_missing_and_invalid_revisions_as_unknown_and_keeps_first_on_ties`).
    const REVISION: &str = "2024-01-01T00:00:00Z";
    let mut value = serde_json::json!({
        "ciphers": [
            // Excluded first, eligible second.
            {"id": "org", "revisionDate": REVISION, "type": 1,
             "organizationId": "org-1", "name": "Excluded"},
            {"id": "org", "revisionDate": REVISION, "type": 1, "name": "Eligible"},
            // Eligible first, excluded second.
            {"id": "deleted", "revisionDate": REVISION, "type": 1, "name": "Eligible"},
            {"id": "deleted", "revisionDate": REVISION, "type": 1,
             "deletedDate": "2024-02-01T00:00:00Z", "name": "Excluded"},
            // A non-login type is excluded by the same classifier.
            {"id": "note", "revisionDate": REVISION, "type": 2, "name": "Excluded"},
            {"id": "note", "revisionDate": REVISION, "type": 1, "name": "Eligible"},
            // Missing/unparsable dates both become UNKNOWN_REVISION (0): the
            // exclusion rule still decides the tie, not row order. Both rows
            // must be type 1 so only organizationId separates them.
            {"id": "unknown", "type": 1, "organizationId": "org-2", "name": "Excluded"},
            {"id": "unknown", "type": 1, "revisionDate": "not-a-date", "name": "Eligible"},
        ]
    });
    super::dedup_ciphers_by_revision(&mut value);
    let kept = value["ciphers"].as_array().unwrap();
    assert_eq!(kept.len(), 4, "one row per id");
    for (index, id) in ["org", "deleted", "note", "unknown"].iter().enumerate() {
        assert_eq!(kept[index]["id"], serde_json::json!(*id));
        assert_eq!(kept[index]["name"], "Eligible", "id {id}");
        assert!(kept[index].get("organizationId").is_none(), "id {id}");
        assert!(kept[index].get("deletedDate").is_none(), "id {id}");
        assert_eq!(kept[index]["type"], serde_json::json!(1), "id {id}");
    }
}

#[test]
fn parse_sync_keeps_the_eligible_row_when_it_ties_with_an_excluded_row() {
    // End-to-end: the excluded row is listed *first* and has the same revision,
    // so only the exclusion-aware tie-break can keep the login alive. Without
    // it openwarden would drop the organization-owned survivor and logins()
    // would be empty.
    let body = br#"{
        "profile": {"id": "user-1"},
        "folders": [],
        "ciphers": [
            {"id": "tie", "type": 1, "name": "Org", "organizationId": "org-1",
             "login": {"uris": []}, "revisionDate": "2024-01-01T00:00:00Z"},
            {"id": "tie", "type": 1, "name": "Live",
             "login": {"uris": []}, "revisionDate": "2024-01-01T00:00:00Z"}
        ]
    }"#;
    let sync = parse_sync(body).expect("the sync body must parse");
    let key = openwarden::UserKey::from_bytes(&[0u8; 64]).expect("a 64-byte test key");
    let state = openwarden::KeyState {
        protected_key: String::new(),
        kdf: None,
    };
    let mut vault = openwarden::Vault::open(key, state);
    vault.apply_sync(sync).expect("apply_sync must succeed");
    let logins = vault.logins();
    let ids: Vec<&str> = logins.iter().map(|info| info.id.as_str()).collect();
    assert_eq!(ids, vec!["tie"], "the eligible row must win the tie");
}

#[test]
fn non_array_ciphers_and_folders_are_classified_as_invalid_login_end_to_end() {
    use std::error::Error as _;

    // `dedup_ciphers_by_revision` / `dedup_folders_by_id` are no-ops for a
    // non-array value (vault_sync.rs:252-258, 342-348). The classification is
    // left to openwarden's `SyncWire` deserializer: every wrong JSON shape must
    // land in `InvalidLoginCause` with a non-empty typed source, never a panic
    // or a success with silently dropped data. A *missing* key is different:
    // serde's `#[serde(default)]` turns it into an empty vector.
    let wrong_shapes = [
        serde_json::json!({"0": {"id": "row"}}),
        serde_json::json!("text"),
        serde_json::json!(42),
        serde_json::json!(null),
    ];
    for field in ["ciphers", "folders"] {
        for wrong in wrong_shapes.iter() {
            let mut document = serde_json::json!({
                "profile": {"id": "user-1"},
                "ciphers": [],
                "folders": [],
            });
            document[field] = wrong.clone();
            let bytes = serde_json::to_vec(&document).unwrap();
            let error = parse_sync(&bytes).unwrap_err();
            assert!(
                matches!(&error, SyncError::InvalidLoginCause(_, _)),
                "{field}={wrong}: {error:?}"
            );
            assert_eq!(error.message(), "ログイン項目を読み取れませんでした");
            let source = error
                .source()
                .expect("a wrong array shape must keep a typed cause")
                .to_string();
            assert!(!source.is_empty(), "{field}={wrong}");
            assert!(
                !source.contains("ログイン項目を読み取れませんでした"),
                "{field}={wrong}: the family message must stay in message()"
            );
        }
    }

    // Controls: arrays still parse, and both omitted keys default to empty.
    let arrays = parse_sync(br#"{"profile":{"id":"user-1"},"ciphers":[],"folders":[]}"#)
        .expect("array-valued keys must parse");
    assert_eq!(arrays.user_id(), "user-1");
    let omitted = parse_sync(br#"{"profile":{"id":"user-1"}}"#)
        .expect("omitted keys are defaulted by openwarden");
    assert_eq!(omitted.user_id(), "user-1");
}

#[test]
fn falsy_non_null_organization_and_deleted_fields_still_exclude_a_cipher() {
    use serde_json::json;

    // `cipher_row_is_excluded` checks `!value.is_null()` (vault_sync.rs:325-
    // 333), not truthiness. `0`, `false` and `""` are non-null JSON values and
    // therefore mark a row as organization-owned / soft-deleted, even though
    // they are falsy in most languages.
    for value in [json!(0), json!(false), json!("")] {
        for key in ["organizationId", "deletedDate"] {
            let mut row = json!({"id": "x", "type": 1});
            row[key] = value.clone();
            assert!(
                super::cipher_row_is_excluded(&row),
                "{key}={value} must still exclude: {row}"
            );
        }
    }
    // Only JSON null (or a missing field) keeps the row eligible.
    for value in [json!(null)] {
        for key in ["organizationId", "deletedDate"] {
            let mut row = json!({"id": "x", "type": 1});
            row[key] = value.clone();
            assert!(!super::cipher_row_is_excluded(&row), "{key}={value}");
        }
    }
    assert!(!super::cipher_row_is_excluded(
        &json!({"id": "x", "type": 1})
    ));

    // End-to-end: a falsy-but-non-null exclusion row loses the id dedup to an
    // older eligible row, so openwarden still imports the live login.
    let mut value = json!({
        "ciphers": [
            {"id": "dup", "type": 1, "name": "eligible",
             "revisionDate": "2024-01-01T00:00:00Z"},
            {"id": "dup", "type": 1, "name": "falsy-org", "organizationId": 0,
             "revisionDate": "2024-06-01T00:00:00Z"},
            {"id": "dup2", "type": 1, "name": "eligible2",
             "revisionDate": "2024-01-01T00:00:00Z"},
            {"id": "dup2", "type": 1, "name": "falsy-deleted", "deletedDate": false,
             "revisionDate": "2024-06-01T00:00:00Z"},
        ]
    });
    super::dedup_ciphers_by_revision(&mut value);
    let kept = value["ciphers"].as_array().unwrap();
    assert_eq!(kept.len(), 2);
    assert_eq!(kept[0]["name"], "eligible");
    assert_eq!(kept[1]["name"], "eligible2");
}

#[test]
fn lowercase_profile_key_folders_only_vault_imports_through_both_entry_points() {
    // openwarden reads the lowercase wire spelling `profile.key` into
    // `SyncData::protected_key` (vault_sync.rs:214-244 leaves lowercase keys
    // untouched). A folders-only sync carrying that field must apply without
    // the KeyChanged lock when the session has the same protected key, and both
    // import entry points must keep the folders while returning no items and
    // no audit rows.
    let protected_key = "2.encrypted";
    let symmetric = openwarden::SymmetricKey::from_bytes(&[0u8; 64]).unwrap();
    let work = openwarden::EncString::encrypt(&symmetric, b"Work")
        .unwrap()
        .to_string();
    let personal = openwarden::EncString::encrypt(&symmetric, b"Personal")
        .unwrap()
        .to_string();
    let body = serde_json::json!({
        "profile": { "id": "user-folders", "key": protected_key },
        "folders": [
            { "id": "f-work", "name": work },
            { "id": "f-personal", "name": personal },
        ],
        "ciphers": [],
    })
    .to_string();
    let sync = parse_sync(body.as_bytes()).expect("lowercase profile.key must parse");
    assert_eq!(sync.user_id(), "user-folders");
    assert_eq!(sync.protected_key(), Some(protected_key));

    let key = openwarden::UserKey::from_bytes(&[0u8; 64]).expect("a 64-byte test key");
    let state = openwarden::KeyState {
        protected_key: protected_key.to_string(),
        kdf: None,
    };
    let mut vault = openwarden::Vault::open(key, state);
    vault
        .apply_sync(sync)
        .expect("matching lowercase profile.key must not lock");
    assert!(!vault.is_locked());

    let model = import_logins(&vault).expect("folders-only vault must import");
    assert!(model.items.is_empty());
    assert_eq!(model.len(), 0);
    assert_eq!(model.folders.len(), 2);
    for (id, name) in [("f-work", "Work"), ("f-personal", "Personal")] {
        let folder = model.folders.iter().find(|folder| folder.id == id).unwrap();
        assert_eq!(folder.name, name);
    }

    let (audited, audit) = import_logins_with_audit(&vault).expect("the audited import must agree");
    assert!(audited.items.is_empty());
    assert_eq!(audited.folders, model.folders);
    assert!(
        audit.is_empty(),
        "no ciphers means no import decisions: {audit:?}"
    );
    assert_eq!(folders_from(&vault).unwrap(), model.folders);
}
