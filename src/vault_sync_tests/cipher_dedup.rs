use super::*;

#[test]
fn duplicate_ids_are_collapsed_before_remove() {
    let id = "dup-1";
    let vault = unlocked_vault_raw(&[
        cipher(id, "2024-01-01T00:00:00Z"),
        cipher(id, "2024-01-02T00:00:00Z"),
    ]);
    let (mut model, audit) = import_logins_with_audit(&vault).expect("import should succeed");

    // Without dedup the same id would occupy two slots and a single remove
    // would wipe both at once.
    assert_eq!(model.items.len(), 1);
    assert_eq!(model.items[0].id, id);
    assert!(audit.contains(&ImportAudit::Updated {
        id: id.to_string(),
        old_revision: parse_revision(Some("2024-01-01T00:00:00Z")).unwrap(),
        new_revision: parse_revision(Some("2024-01-02T00:00:00Z")).unwrap(),
    }));

    assert!(model.remove(id));
    assert!(model.items.is_empty());
}

#[test]
fn regressed_revision_is_clipped_and_recorded() {
    let id = "rev-1";
    let kept = parse_revision(Some("2024-02-01T00:00:00Z")).unwrap();
    let dropped = parse_revision(Some("2024-01-01T00:00:00Z")).unwrap();
    let vault = unlocked_vault_raw(&[
        cipher(id, "2024-02-01T00:00:00Z"),
        cipher(id, "2024-01-01T00:00:00Z"),
    ]);
    let (model, audit) = import_logins_with_audit(&vault).expect("import should succeed");

    assert_eq!(model.items.len(), 1);
    assert_eq!(model.items[0].revision_date, kept);
    assert_eq!(
        audit,
        vec![
            ImportAudit::Added {
                id: id.to_string(),
                revision: kept,
            },
            ImportAudit::Clipped {
                id: id.to_string(),
                old_revision: kept,
                new_revision: dropped,
            },
        ]
    );
}

#[test]
fn newer_duplicate_replaces_the_older_revision() {
    let id = "rev-2";
    let old = parse_revision(Some("2024-01-01T00:00:00Z")).unwrap();
    let new = parse_revision(Some("2024-03-01T00:00:00Z")).unwrap();
    let vault = unlocked_vault_raw(&[
        cipher(id, "2024-01-01T00:00:00Z"),
        cipher(id, "2024-03-01T00:00:00Z"),
    ]);
    let (model, audit) = import_logins_with_audit(&vault).expect("import should succeed");

    assert_eq!(model.items.len(), 1);
    assert_eq!(model.items[0].revision_date, new);
    assert!(audit.contains(&ImportAudit::Updated {
        id: id.to_string(),
        old_revision: old,
        new_revision: new,
    }));
}

#[test]
fn three_duplicate_rows_chain_a_clipped_then_an_updated_decision() {
    // A clipped row must not overwrite the accepted revision in the tracking
    // map: the following newer row has to compare against the *kept* rev and
    // emit `Updated { old_revision: kept, .. }` (vault_sync.rs:716-752).
    let id = "chain-1";
    let kept = parse_revision(Some("2024-02-01T00:00:00Z")).unwrap();
    let regressed = parse_revision(Some("2024-01-01T00:00:00Z")).unwrap();
    let newest = parse_revision(Some("2024-03-01T00:00:00Z")).unwrap();
    let vault = unlocked_vault_raw(&[
        cipher(id, "2024-02-01T00:00:00Z"),
        cipher(id, "2024-01-01T00:00:00Z"),
        cipher(id, "2024-03-01T00:00:00Z"),
    ]);

    let (model, audit) = import_logins_with_audit(&vault).expect("import should succeed");
    assert_eq!(model.items.len(), 1, "all three rows collapse to one item");
    assert_eq!(model.items[0].revision_date, newest);
    assert_eq!(
        audit,
        vec![
            ImportAudit::Added {
                id: id.to_string(),
                revision: kept,
            },
            ImportAudit::Clipped {
                id: id.to_string(),
                old_revision: kept,
                new_revision: regressed,
            },
            ImportAudit::Updated {
                id: id.to_string(),
                old_revision: kept,
                new_revision: newest,
            },
        ]
    );
}

#[test]
fn updated_revisions_insert_chains_into_later_duplicate_decisions() {
    // The `Updated` arm writes the accepted revision back into `revisions`
    // (vault_sync.rs:745) so later duplicates compare against the newest
    // accepted value, not the original `Added` one. Four rows pin both
    // downstream branches: the third row is clipped against B (not A), and
    // the fourth records `Updated { old_revision: B, .. }` (not A). Dropping
    // that insert would emit a second `Updated { old_revision: A, .. }` for
    // both later rows.
    let id = "chain-updated-insert";
    let feb = parse_revision(Some("2024-02-01T00:00:00Z")).unwrap();
    let mar = parse_revision(Some("2024-03-01T00:00:00Z")).unwrap();
    let apr = parse_revision(Some("2024-04-01T00:00:00Z")).unwrap();
    let may = parse_revision(Some("2024-05-01T00:00:00Z")).unwrap();
    let vault = unlocked_vault_raw(&[
        cipher(id, "2024-02-01T00:00:00Z"),
        cipher(id, "2024-04-01T00:00:00Z"),
        cipher(id, "2024-03-01T00:00:00Z"),
        cipher(id, "2024-05-01T00:00:00Z"),
    ]);

    let (model, audit) = import_logins_with_audit(&vault).expect("import should succeed");
    assert_eq!(model.items.len(), 1, "all four rows collapse to one item");
    assert_eq!(
        model.items[0].revision_date, may,
        "the newest revision wins"
    );
    assert_eq!(
        audit,
        vec![
            ImportAudit::Added {
                id: id.to_string(),
                revision: feb,
            },
            ImportAudit::Updated {
                id: id.to_string(),
                old_revision: feb,
                new_revision: apr,
            },
            ImportAudit::Clipped {
                id: id.to_string(),
                old_revision: apr,
                new_revision: mar,
            },
            ImportAudit::Updated {
                id: id.to_string(),
                old_revision: apr,
                new_revision: may,
            },
        ]
    );
}

#[test]
fn duplicate_with_same_revision_is_ignored() {
    let id = "rev-3";
    let revision = parse_revision(Some("2024-01-01T00:00:00Z")).unwrap();
    let vault = unlocked_vault_raw(&[
        cipher(id, "2024-01-01T00:00:00Z"),
        cipher(id, "2024-01-01T00:00:00Z"),
    ]);
    let (model, audit) = import_logins_with_audit(&vault).expect("import should succeed");

    assert_eq!(model.items.len(), 1);
    assert_eq!(
        audit,
        vec![
            ImportAudit::Added {
                id: id.to_string(),
                revision,
            },
            ImportAudit::Ignored {
                id: id.to_string(),
                revision,
            },
        ]
    );
}

#[test]
fn duplicate_ciphers_use_the_latest_revisions_decrypted_content() {
    // Regression: `openwarden::Vault::cipher(id)` returns the first matching
    // row, so a newer `LoginInfo` used to be paired with the older cipher's
    // decrypted password. Pre-sync dedup keeps metadata and fields consistent.
    let id = "dup-content";
    let mut old = encrypted_login(id, "OLD_PASSWORD_VALUE", REAL_TOTP);
    old["revisionDate"] = serde_json::json!("2024-01-01T00:00:00Z");
    let mut newest = encrypted_login(id, "NEW_PASSWORD_VALUE", REAL_TOTP);
    newest["revisionDate"] = serde_json::json!("2024-03-01T00:00:00Z");
    // A unique id must survive alongside the collapsed duplicate.
    let other = encrypted_login("unique-1", "UNIQUE_PASSWORD_VALUE", REAL_TOTP);
    let vault = unlocked_vault(&[old, newest, other]);
    let model = import_logins(&vault).expect("import should succeed");

    assert_eq!(model.items.len(), 2, "duplicate collapsed, unique kept");
    let item = model.item(id).expect("the duplicate id must survive");
    assert_eq!(
        item.revision_date,
        parse_revision(Some("2024-03-01T00:00:00Z")).unwrap()
    );
    assert_eq!(item.password(), Some("NEW_PASSWORD_VALUE"));
    assert_eq!(item.totp_secret(), Some(REAL_TOTP));
    assert_eq!(
        model.item("unique-1").unwrap().password(),
        Some("UNIQUE_PASSWORD_VALUE")
    );
}

#[test]
fn plain_import_still_skips_duplicates_and_reports_locked_vault() {
    let id = "plain-1";
    let vault = unlocked_vault_raw(&[
        cipher(id, "2024-01-01T00:00:00Z"),
        cipher(id, "2024-01-02T00:00:00Z"),
    ]);
    let model = import_logins(&vault).expect("import should succeed");
    assert_eq!(model.items.len(), 1);

    let mut locked = unlocked_vault(&[]);
    locked.lock();
    assert!(matches!(
        import_logins_with_audit(&locked),
        Err(SyncError::Locked)
    ));
    assert!(matches!(folders_from(&locked), Err(SyncError::Locked)));
}

#[test]
fn dedup_counts_missing_and_invalid_revisions_as_unknown_and_keeps_first_on_ties() {
    // `dedup_ciphers_by_revision` (vault_sync.rs:252-304) must not let a
    // malformed timestamp outrank a real one, and equal revisions must keep
    // the first row so normalization stays deterministic.
    let mut value = serde_json::json!({
        "ciphers": [
            {"id": "missing", "revisionDate": null},
            {"id": "missing", "revisionDate": "2024-01-02T00:00:00Z"},
            {"id": "invalid", "revisionDate": "not-a-date"},
            {"id": "invalid", "revisionDate": null},
            {"id": "tie", "revisionDate": "2024-01-01T00:00:00Z"},
            {"id": "tie", "revisionDate": "2024-01-01T00:00:00Z"},
            {"id": "no-date"},
            {"id": "no-date", "revisionDate": 12345},
        ]
    });
    super::dedup_ciphers_by_revision(&mut value);
    let kept = value["ciphers"].as_array().unwrap();
    let ids: Vec<&str> = kept.iter().map(|row| row["id"].as_str().unwrap()).collect();
    assert_eq!(ids, vec!["missing", "invalid", "tie", "no-date"]);
    assert_eq!(
        kept[0]["revisionDate"],
        serde_json::json!("2024-01-02T00:00:00Z"),
        "a real revision beats a missing one"
    );
    assert_eq!(
        kept[1]["revisionDate"],
        serde_json::json!("not-a-date"),
        "an unparsable revision is UNKNOWN_REVISION, tying with null: first wins"
    );
    assert_eq!(
        kept[2]["revisionDate"],
        serde_json::json!("2024-01-01T00:00:00Z")
    );
    assert!(
        kept[3].get("revisionDate").is_none(),
        "a non-string revision is unknown and ties with a missing one"
    );
}

#[test]
fn dedup_skips_rows_without_a_string_id() {
    // Rows whose `id` is missing, null or a number are left untouched rather
    // than being keyed under a fabricated id or aborting the dedup pass
    // (vault_sync.rs:273-294). Valid duplicate ids still collapse normally.
    let mut value = serde_json::json!({
        "ciphers": [
            {"name": "no-id"},
            {"id": null, "name": "null-id"},
            {"id": 42, "name": "numeric-id"},
            {"id": "dup", "revisionDate": "2024-01-01T00:00:00Z"},
            {"id": "dup", "revisionDate": "2024-02-01T00:00:00Z"},
        ]
    });
    super::dedup_ciphers_by_revision(&mut value);
    let kept = value["ciphers"].as_array().unwrap();
    assert_eq!(kept.len(), 4, "only the older duplicate is dropped");
    assert_eq!(kept[0]["name"], "no-id");
    assert_eq!(kept[1]["name"], "null-id");
    assert_eq!(kept[2]["name"], "numeric-id");
    assert_eq!(kept[3]["id"], "dup");
    assert_eq!(
        kept[3]["revisionDate"], "2024-02-01T00:00:00Z",
        "the newest revision of the valid id wins"
    );
}

#[test]
fn updated_branch_keeps_first_rows_decrypted_content_for_raw_duplicates() {
    // `import_logins_with_audit` reads fields from a concrete
    // `openwarden::Vault` by id. With duplicates that bypass `parse_sync`, the
    // field readers see the first row, so the `Updated` replacement can refresh
    // revision metadata but not the decrypted password. Production avoids this
    // by deduplicating before `apply_sync` (covered by the sibling test using
    // `unlocked_vault`).
    let id = "updated-content";
    let mut old = encrypted_login(id, "OLD_UPDATED_PASSWORD", REAL_TOTP);
    old["revisionDate"] = serde_json::json!("2024-01-01T00:00:00Z");
    let mut newest = encrypted_login(id, "NEW_UPDATED_PASSWORD", REAL_TOTP);
    newest["revisionDate"] = serde_json::json!("2024-03-01T00:00:00Z");
    let vault = unlocked_vault_raw(&[old.clone(), newest.clone()]);

    let (model, audit) = import_logins_with_audit(&vault).expect("import should succeed");

    assert_eq!(model.items.len(), 1);
    assert_eq!(model.items[0].id, id);
    assert_eq!(
        model.items[0].revision_date,
        parse_revision(Some("2024-03-01T00:00:00Z")).unwrap(),
        "the newer LoginInfo's revision must win"
    );
    assert_eq!(
        model.items[0].password(),
        Some("OLD_UPDATED_PASSWORD"),
        "field decryption resolves by id to the first raw duplicate"
    );
    assert_eq!(
        audit,
        vec![
            ImportAudit::Added {
                id: id.to_string(),
                revision: parse_revision(Some("2024-01-01T00:00:00Z")).unwrap(),
            },
            ImportAudit::Updated {
                id: id.to_string(),
                old_revision: parse_revision(Some("2024-01-01T00:00:00Z")).unwrap(),
                new_revision: parse_revision(Some("2024-03-01T00:00:00Z")).unwrap(),
            },
        ]
    );

    // The production path (parse_sync pre-dedup) pairs the newer revision with
    // its own ciphertext, so the newest password really is imported there.
    let deduped = unlocked_vault(&[old, newest]);
    let (model, _) = import_logins_with_audit(&deduped).expect("import should succeed");
    assert_eq!(model.items[0].password(), Some("NEW_UPDATED_PASSWORD"));
}

#[test]
fn dedup_is_a_no_op_when_ciphers_is_missing_or_not_an_array() {
    // `dedup_ciphers_by_revision` returns early when `ciphers` is absent or
    // not an array (vault_sync.rs:252-258). It must neither panic nor rewrite
    // the remaining document; `parse_sync` may be handed such a body.
    let mut missing = serde_json::json!({"profile": {"id": "user-1"}, "folders": []});
    let before = missing.clone();
    super::dedup_ciphers_by_revision(&mut missing);
    assert_eq!(missing, before);
    assert!(missing.get("ciphers").is_none());

    for wrong in [
        serde_json::json!(null),
        serde_json::json!("ciphers"),
        serde_json::json!({"0": "row"}),
        serde_json::json!(42),
        serde_json::json!(true),
        serde_json::json!(false),
    ] {
        let mut value = serde_json::json!({"ciphers": wrong.clone()});
        super::dedup_ciphers_by_revision(&mut value);
        assert_eq!(value["ciphers"], wrong, "{wrong}");
    }
}

#[test]
fn dedup_prefers_unknown_revision_over_a_negative_one() {
    // Pre-epoch timestamps parse to negative i64 seconds, while a missing or
    // unparsable date becomes UNKNOWN_REVISION (0). The comparison at
    // vault_sync.rs:273-294 must therefore let 0 outrank a negative revision.
    let negative = "1969-12-31T23:59:59Z";
    assert!(parse_revision(Some(negative)).unwrap() < crate::model::UNKNOWN_REVISION);

    let mut value = serde_json::json!({
        "ciphers": [
            {"id": "dup", "revisionDate": negative, "name": "negative"},
            {"id": "dup", "revisionDate": null, "name": "unknown"},
            {"id": "invalid", "revisionDate": negative, "name": "negative"},
            {"id": "invalid", "revisionDate": "not-a-date", "name": "unknown"},
            {"id": "future", "revisionDate": negative, "name": "negative"},
            {"id": "future", "revisionDate": "2024-01-01T00:00:00Z", "name": "positive"},
        ]
    });
    super::dedup_ciphers_by_revision(&mut value);
    let kept = value["ciphers"].as_array().unwrap();
    let names: Vec<&str> = kept
        .iter()
        .map(|row| row["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, vec!["unknown", "unknown", "positive"]);
}

#[test]
fn same_revision_duplicate_keeps_the_first_rows_decrypted_fields() {
    // The `Ignored` audit entry alone cannot show *which* row survived: both
    // rows must carry a distinguishing field. Raw duplicates (bypassing
    // `parse_sync`) reach the `revision == old_revision` branch, which keeps
    // the already pushed item untouched (vault_sync.rs:700-703).
    let id = "rev-tie-fields";
    let revision = parse_revision(Some("2024-05-01T00:00:00Z")).unwrap();
    let mut first = encrypted_login(id, "FIRST_PASSWORD_VALUE", REAL_TOTP);
    first["revisionDate"] = serde_json::json!("2024-05-01T00:00:00Z");
    let mut second = encrypted_login(id, "SECOND_PASSWORD_VALUE", REAL_TOTP);
    second["revisionDate"] = serde_json::json!("2024-05-01T00:00:00Z");
    let vault = unlocked_vault_raw(&[first, second]);

    let (model, audit) = import_logins_with_audit(&vault).expect("import should succeed");
    assert_eq!(model.items.len(), 1);
    assert_eq!(
        audit,
        vec![
            ImportAudit::Added {
                id: id.to_string(),
                revision,
            },
            ImportAudit::Ignored {
                id: id.to_string(),
                revision,
            },
        ]
    );
    let item = model.item(id).expect("the duplicate id must survive");
    assert_eq!(item.revision_date, revision);
    assert_eq!(item.password(), Some("FIRST_PASSWORD_VALUE"));
    assert_ne!(item.password(), Some("SECOND_PASSWORD_VALUE"));
}

#[test]
fn dedup_never_lets_a_non_login_type_win_over_a_login() {
    // openwarden's `Vault::logins()` only yields `type: 1` rows. A note/card
    // sharing an id with a login must not win the dedup, otherwise openwarden
    // drops the survivor and the item disappears entirely.
    let mut value = serde_json::json!({
        "ciphers": [
            {"id": "login", "type": 1, "revisionDate": "2024-01-01T00:00:00Z", "name": "login-row"},
            {"id": "login", "type": 2, "revisionDate": "2024-06-01T00:00:00Z", "name": "note-row"},
            {"id": "card", "type": 3, "revisionDate": "2024-06-01T00:00:00Z", "name": "card-row"},
            {"id": "card", "type": 1, "revisionDate": "2024-01-01T00:00:00Z", "name": "login-row"},
            {"id": "untyped", "revisionDate": "2024-06-01T00:00:00Z", "name": "no-type-row"},
            {"id": "untyped", "type": 1, "revisionDate": "2024-01-01T00:00:00Z", "name": "login-row"},
            {"id": "all-notes", "type": 2, "revisionDate": "2024-01-01T00:00:00Z", "name": "first"},
            {"id": "all-notes", "type": 3, "revisionDate": "2024-02-01T00:00:00Z", "name": "second"},
        ]
    });
    super::dedup_ciphers_by_revision(&mut value);
    let kept = value["ciphers"].as_array().unwrap();
    assert_eq!(kept.len(), 4, "one row per id");
    for (index, id) in ["login", "card", "untyped", "all-notes"].iter().enumerate() {
        assert_eq!(kept[index]["id"], serde_json::json!(id));
    }
    // The eligible type-1 row wins regardless of its older revision, even when
    // the excluded duplicate has a newer one.
    for row in kept.iter().take(3) {
        assert_eq!(row["name"], "login-row");
        assert_eq!(row["revisionDate"], "2024-01-01T00:00:00Z");
    }
    // With every duplicate excluded the ordinary newest-revision rule applies.
    assert_eq!(kept[3]["name"], "second");
    assert_eq!(kept[3]["revisionDate"], "2024-02-01T00:00:00Z");
}

#[test]
fn parse_sync_keeps_an_item_when_a_non_login_duplicate_is_newer() {
    // End-to-end regression: a secure note with the same id and a newer
    // revision used to win the dedup, get dropped by openwarden and leave
    // `vault.logins()` empty.
    let body = br#"{
        "profile": {"id": "user-1"},
        "folders": [],
        "ciphers": [
            {"id": "c1", "type": 1, "name": "Live", "login": {"uris": []},
             "revisionDate": "2024-01-01T00:00:00Z"},
            {"id": "c1", "type": 2, "name": "Note", "notes": "x",
             "revisionDate": "2024-06-01T00:00:00Z"}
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
    assert_eq!(ids, vec!["c1"], "the type-1 row must survive");
}

#[test]
fn clipped_revision_does_not_overwrite_the_accepted_items_encrypted_fields() {
    // The `Clipped` branch only records the decision and `continue`s
    // (vault_sync.rs:683-691), so the already accepted item keeps its decrypted
    // fields. Raw duplicates (bypassing `parse_sync`) are required to reach the
    // branch; give every secret-bearing field a distinct ciphertext so a
    // stray replacement would be observable.
    let id = "clipped-fields";
    let kept = parse_revision(Some("2024-05-01T00:00:00Z")).unwrap();
    let dropped = parse_revision(Some("2024-04-01T00:00:00Z")).unwrap();
    let key = openwarden::SymmetricKey::from_bytes(&[0u8; 64]).unwrap();
    let enc = |plain: &[u8]| {
        serde_json::json!(openwarden::EncString::encrypt(&key, plain)
            .expect("field should encrypt")
            .to_string())
    };

    let mut accepted = encrypted_login(id, "KEPT_PASSWORD_VALUE", REAL_TOTP);
    accepted["revisionDate"] = serde_json::json!("2024-05-01T00:00:00Z");

    let mut regressed = encrypted_login(id, "CLIPPED_PASSWORD_VALUE", "CLIPPED_TOTP_VALUE");
    regressed["revisionDate"] = serde_json::json!("2024-04-01T00:00:00Z");
    regressed["name"] = enc(b"Clipped Name");
    regressed["login"]["username"] = enc(b"clipped@example.com");
    regressed["login"]["uris"] =
        serde_json::json!([{ "uri": enc(b"https://clipped.example.com") }]);

    let vault = unlocked_vault_raw(&[accepted, regressed]);
    let (model, audit) = import_logins_with_audit(&vault).expect("import should succeed");

    assert_eq!(model.items.len(), 1);
    assert_eq!(
        audit,
        vec![
            ImportAudit::Added {
                id: id.to_string(),
                revision: kept,
            },
            ImportAudit::Clipped {
                id: id.to_string(),
                old_revision: kept,
                new_revision: dropped,
            },
        ]
    );
    let item = model.item(id).expect("the accepted item must survive");
    assert_eq!(item.revision_date, kept);
    assert_eq!(item.name, "Example Login");
    assert_eq!(item.login().unwrap().0, "alice@example.com");
    assert_eq!(item.password(), Some("KEPT_PASSWORD_VALUE"));
    assert_eq!(item.totp_secret(), Some(REAL_TOTP));
    assert_eq!(item.uris()[0].uri, "https://example.com");
}

#[test]
fn clipped_audit_records_zero_old_revision_for_an_undated_first_row() {
    // Mirror of the `Updated` zero case: an undated first row stores
    // UNKNOWN_REVISION (0), and a pre-epoch duplicate (negative epoch) is
    // clipped against it. The audit must report old_revision: 0 rather than a
    // fabricated timestamp.
    let id = "unknown-old-revision-clipped";
    let negative = parse_revision(Some("1969-12-31T23:59:59Z")).unwrap();
    assert!(negative < crate::model::UNKNOWN_REVISION);
    let mut undated = cipher(id, "2024-01-01T00:00:00Z");
    undated
        .as_object_mut()
        .expect("cipher fixture must be an object")
        .remove("revisionDate");
    let mut regression = cipher(id, "2024-01-01T00:00:00Z");
    regression["revisionDate"] = serde_json::json!("1969-12-31T23:59:59Z");
    let vault = unlocked_vault_raw(&[undated, regression]);

    let (model, audit) = import_logins_with_audit(&vault).expect("import should succeed");
    assert_eq!(model.items.len(), 1);
    assert_eq!(model.items[0].revision_date, crate::model::UNKNOWN_REVISION);
    assert_eq!(crate::model::UNKNOWN_REVISION, 0);
    assert_eq!(
        audit,
        vec![
            ImportAudit::Added {
                id: id.to_string(),
                revision: crate::model::UNKNOWN_REVISION,
            },
            ImportAudit::Clipped {
                id: id.to_string(),
                old_revision: crate::model::UNKNOWN_REVISION,
                new_revision: negative,
            },
        ]
    );
}

#[test]
fn ignored_audit_records_zero_revision_when_both_duplicates_are_undated() {
    // `Ignored` has no separate `old_revision`: its `revision` is the accepted
    // row's revision. Two undated duplicates both map to UNKNOWN_REVISION (0),
    // so the ignored decision must pin 0 as well.
    let id = "unknown-revision-ignored";
    let mut first = cipher(id, "2024-01-01T00:00:00Z");
    first
        .as_object_mut()
        .expect("cipher fixture must be an object")
        .remove("revisionDate");
    let mut second = cipher(id, "2024-01-01T00:00:00Z");
    second
        .as_object_mut()
        .expect("cipher fixture must be an object")
        .remove("revisionDate");
    let vault = unlocked_vault_raw(&[first, second]);

    let (model, audit) = import_logins_with_audit(&vault).expect("import should succeed");
    assert_eq!(model.items.len(), 1);
    assert_eq!(model.items[0].revision_date, crate::model::UNKNOWN_REVISION);
    assert_eq!(crate::model::UNKNOWN_REVISION, 0);
    assert_eq!(
        audit,
        vec![
            ImportAudit::Added {
                id: id.to_string(),
                revision: crate::model::UNKNOWN_REVISION,
            },
            ImportAudit::Ignored {
                id: id.to_string(),
                revision: crate::model::UNKNOWN_REVISION,
            },
        ]
    );
}

#[test]
fn clipped_audit_reports_two_distinct_negative_revisions() {
    // Mirror of the negative `Updated` case: both rows are pre-epoch (negative
    // i64 seconds), but the second row regresses from a later negative value
    // to an earlier one. The decision must be `Clipped` with both signed values
    // recorded verbatim -- not clamped to UNKNOWN_REVISION (0) and not
    // misreported as an `Updated` advance (vault_sync.rs:711-757).
    let id = "negative-clipped";
    let accepted = parse_revision(Some("1969-12-31T23:59:59Z")).unwrap();
    let regressed = parse_revision(Some("1969-12-31T00:00:00Z")).unwrap();
    assert!(accepted < 0 && regressed < 0 && regressed < accepted);

    let vault = unlocked_vault_raw(&[
        cipher(id, "1969-12-31T23:59:59Z"),
        cipher(id, "1969-12-31T00:00:00Z"),
    ]);
    let (model, audit) = import_logins_with_audit(&vault).expect("import should succeed");
    assert_eq!(model.items.len(), 1);
    assert_eq!(model.items[0].revision_date, accepted);
    assert_eq!(
        audit,
        vec![
            ImportAudit::Added {
                id: id.to_string(),
                revision: accepted,
            },
            ImportAudit::Clipped {
                id: id.to_string(),
                old_revision: accepted,
                new_revision: regressed,
            },
        ]
    );
}

#[test]
fn fractional_second_revisions_tie_and_the_first_row_wins_dedup() {
    // `parse_revision` ignores the fractional second (vault_sync.rs:539-551),
    // so two wire timestamps inside the same whole second collapse to one
    // `i64`. `dedup_ciphers_by_revision` only replaces a row on a strictly
    // greater revision (vault_sync.rs:275-285), so the earlier *row* survives
    // even when its fraction is older. That is a documented tie outcome, not
    // a lost id or a crash; the importer reports the dropped row as `Ignored`.
    let revision = parse_revision(Some("2024-05-01T00:00:00Z")).unwrap();
    assert_eq!(
        parse_revision(Some("2024-05-01T00:00:00.100Z")),
        Some(revision)
    );
    assert_eq!(
        parse_revision(Some("2024-05-01T00:00:00.900Z")),
        Some(revision)
    );
    assert_ne!(
        parse_revision(Some("2024-05-01T00:00:01.000Z")),
        Some(revision)
    );

    let id = "fractional-tie";
    let mut earlier_fraction = encrypted_login(id, "EARLIER_FRACTION_PASSWORD", REAL_TOTP);
    earlier_fraction["revisionDate"] = serde_json::json!("2024-05-01T00:00:00.100Z");
    let mut later_fraction = encrypted_login(id, "LATER_FRACTION_PASSWORD", REAL_TOTP);
    later_fraction["revisionDate"] = serde_json::json!("2024-05-01T00:00:00.900Z");

    // Production path: `parse_sync` pre-dedups, so only one cipher reaches the
    // importer and the first row's decrypted fields are kept.
    let vault = unlocked_vault(&[earlier_fraction.clone(), later_fraction.clone()]);
    let model = import_logins(&vault).expect("import should succeed");
    assert_eq!(model.items.len(), 1, "the duplicate id must be collapsed");
    let item = model.item(id).expect("the id must survive");
    assert_eq!(item.revision_date, revision);
    assert_eq!(item.password(), Some("EARLIER_FRACTION_PASSWORD"));
    assert_ne!(item.password(), Some("LATER_FRACTION_PASSWORD"));

    // The raw path makes the audit classification observable: the second row
    // is `Ignored` (equal revision), not `Clipped` (regressed revision).
    let raw = unlocked_vault_raw(&[earlier_fraction, later_fraction]);
    let (model, audit) = import_logins_with_audit(&raw).expect("import should succeed");
    assert_eq!(model.items.len(), 1);
    assert_eq!(
        audit,
        vec![
            ImportAudit::Added {
                id: id.to_string(),
                revision,
            },
            ImportAudit::Ignored {
                id: id.to_string(),
                revision,
            },
        ]
    );
}

#[test]
fn empty_string_cipher_ids_are_deduped_by_revision_like_any_other_id() {
    // "" is a real String id: `dedup_ciphers_by_revision` keys on it like on
    // any other id (vault_sync.rs:273-305), and openwarden keeps CipherId("")
    // instead of filtering it out (openwarden vault.rs:340-343,366). Pin the
    // helper first (including excluded-row preference), then the end-to-end
    // import where a stale empty-id row would otherwise supply the fields.
    let mut value = serde_json::json!({
        "ciphers": [
            {"id": "", "name": "old", "type": 1, "revisionDate": "2024-01-01T00:00:00Z"},
            {"id": "", "name": "new", "type": 1, "revisionDate": "2024-03-01T00:00:00Z"},
            {"id": "", "name": "excluded", "type": 1, "revisionDate": "2024-06-01T00:00:00Z",
             "organizationId": "org-1"},
            {"id": "real", "name": "keep", "type": 1, "revisionDate": "2024-01-01T00:00:00Z"},
            {"name": "no-id", "type": 1},
        ]
    });
    super::dedup_ciphers_by_revision(&mut value);
    let kept = value["ciphers"].as_array().unwrap();
    assert_eq!(kept.len(), 3, "the three empty-id rows collapse to one");
    assert_eq!(
        kept[0]["name"], "new",
        "the eligible newest empty-id row wins over an excluded newer row"
    );
    assert_eq!(kept[1]["id"], "real");
    assert_eq!(kept[2]["name"], "no-id");

    let mut old = encrypted_login("", "OLD_EMPTY_ID_PASSWORD", REAL_TOTP);
    old["revisionDate"] = serde_json::json!("2024-01-01T00:00:00Z");
    let mut newest = encrypted_login("", "NEW_EMPTY_ID_PASSWORD", REAL_TOTP);
    newest["revisionDate"] = serde_json::json!("2024-03-01T00:00:00Z");
    let sibling = encrypted_login("non-empty", "SIBLING_PASSWORD", REAL_TOTP);
    let vault = unlocked_vault(&[old, newest, sibling]);
    let logins = vault.logins();
    let ids: Vec<&str> = logins.iter().map(|info| info.id.as_str()).collect();
    assert_eq!(ids, vec!["", "non-empty"], "the empty id survives once");

    let model = import_logins(&vault).expect("an empty id must import");
    assert_eq!(model.items.len(), 2);
    let empty = model.item("").expect("the empty id is a real model id");
    assert_eq!(empty.password(), Some("NEW_EMPTY_ID_PASSWORD"));
    assert_eq!(
        empty.revision_date,
        parse_revision(Some("2024-03-01T00:00:00Z")).unwrap()
    );
    assert_eq!(
        model.item("non-empty").unwrap().password(),
        Some("SIBLING_PASSWORD")
    );
}

#[test]
fn import_logins_with_audit_updates_duplicates_in_place_preserving_order() {
    // Bypass `parse_sync` dedup to exercise the `Updated`/`Clipped`/`Ignored`
    // branches of `import_logins_with_audit` across multiple items and verify
    // O(1) indexed replacement preserves item order and final revisions.
    let mut a_old = encrypted_login("id-a", "PASS_A", REAL_TOTP);
    a_old["revisionDate"] = serde_json::json!("2024-01-01T00:00:00Z");
    let mut b_mid = encrypted_login("id-b", "PASS_B", REAL_TOTP);
    b_mid["revisionDate"] = serde_json::json!("2024-02-01T00:00:00Z");
    let mut a_new = encrypted_login("id-a", "PASS_A", REAL_TOTP);
    a_new["revisionDate"] = serde_json::json!("2024-03-01T00:00:00Z");
    let mut a_stale = encrypted_login("id-a", "PASS_A", REAL_TOTP);
    a_stale["revisionDate"] = serde_json::json!("2024-01-15T00:00:00Z");
    let mut b_same = encrypted_login("id-b", "PASS_B", REAL_TOTP);
    b_same["revisionDate"] = serde_json::json!("2024-02-01T00:00:00Z");

    let raw = serde_json::json!({
        "profile": { "id": "user-1" },
        "folders": [],
        "ciphers": [a_old, b_mid, a_new, a_stale, b_same],
    });
    let sync = openwarden::SyncData::from_json(raw.to_string().as_bytes()).unwrap();
    let mut vault = unlocked_vault(&[]);
    vault.apply_sync(sync).unwrap();

    let (model, audit) = import_logins_with_audit(&vault).unwrap();
    let ids: Vec<&str> = model.items.iter().map(|item| item.id.as_str()).collect();
    assert_eq!(ids, vec!["id-a", "id-b"]);
    assert_eq!(
        model.item("id-a").unwrap().revision_date,
        parse_revision(Some("2024-03-01T00:00:00Z")).unwrap()
    );
    assert_eq!(
        model.item("id-b").unwrap().revision_date,
        parse_revision(Some("2024-02-01T00:00:00Z")).unwrap()
    );
    assert_eq!(audit.len(), 5);
    assert!(matches!(audit[0], ImportAudit::Added { ref id, .. } if id == "id-a"));
    assert!(matches!(audit[1], ImportAudit::Added { ref id, .. } if id == "id-b"));
    assert!(matches!(audit[2], ImportAudit::Updated { ref id, .. } if id == "id-a"));
    assert!(matches!(audit[3], ImportAudit::Clipped { ref id, .. } if id == "id-a"));
    assert!(matches!(audit[4], ImportAudit::Ignored { ref id, .. } if id == "id-b"));
}
