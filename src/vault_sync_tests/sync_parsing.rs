use super::*;

#[test]
fn malformed_sync_body_is_reported() {
    assert!(parse_sync(b"not json").is_err());
    // profile.id is required by openwarden's sync wire format.
    assert!(parse_sync(br#"{"folders": [], "ciphers": []}"#).is_err());
    assert!(parse_sync(br#"{"profile": {}}"#).is_err());
}

#[test]
fn empty_and_whitespace_only_sync_bodies_are_rejected_as_invalid_login() {
    use std::error::Error as _;

    // An empty or whitespace-only body is not valid JSON: `serde_json` fails
    // before normalization or cipher dedup can run. It must take the same
    // typed `InvalidLoginCause` path as any other malformed body instead of
    // producing an empty-but-valid sync response (vault_sync.rs:162-191).
    let bodies: Vec<Vec<u8>> = vec![
        Vec::new(),
        b" ".to_vec(),
        b"\t".to_vec(),
        b"\r\n".to_vec(),
        b" \t\r\n  ".to_vec(),
        // U+3000 (ideographic space) is not JSON whitespace either.
        b"\xe3\x80\x80 \xe3\x80\x80".to_vec(),
    ];
    for body in &bodies {
        let error = parse_sync(body).unwrap_err();
        assert!(
            matches!(error, SyncError::InvalidLoginCause(_, _)),
            "body {body:?}: {error:?}"
        );
        assert_eq!(
            error.message(),
            "ログイン項目を読み取れませんでした",
            "body {body:?}"
        );
        let source = error
            .source()
            .expect("a JSON parse failure must keep a typed cause")
            .to_string();
        assert!(!source.is_empty(), "body {body:?}");
        assert!(
            !source.contains("ログイン項目を読み取れませんでした"),
            "body {body:?}: the family message must stay in message()"
        );
    }
}

#[test]
fn non_object_sync_bodies_are_classified_as_invalid_login() {
    use std::error::Error as _;

    // A JSON scalar or array is syntactically valid, so it passes the serde
    // step; normalization and cipher dedup are no-ops for non-objects, and
    // openwarden rejects it because the required `profile` object is missing
    // (`SyncWire` in openwarden 0.1.1). Every shape must land in the same
    // `InvalidLoginCause` class as a malformed object, with a typed cause and
    // the same family message - never a different variant or a panic.
    for body in [
        &br#"[]"#[..],
        &br#"[{"profile":{"id":"u"}}]"#[..],
        &b"42"[..],
        &b"true"[..],
        &b"false"[..],
        &br#""sync""#[..],
        &b"null"[..],
    ] {
        let error = parse_sync(body).unwrap_err();
        assert!(
            matches!(error, SyncError::InvalidLoginCause(_, _)),
            "body {body:?}: {error:?}"
        );
        assert_eq!(error.message(), "ログイン項目を読み取れませんでした");
        let source = error
            .source()
            .expect("a non-object body must keep a typed cause")
            .to_string();
        assert!(!source.is_empty(), "body {body:?}");
        assert!(
            !source.contains("ログイン項目を読み取れませんでした"),
            "body {body:?}: the family message must stay in message()"
        );
    }
}

#[test]
fn pre_1970_timestamps_produce_negative_epoch_seconds() {
    // The checked day arithmetic in `days_from_civil` (vault_sync.rs:631-650)
    // must stay signed: a revision before the Unix epoch is a negative i64,
    // not UNKNOWN_REVISION (0) and not a wrapped positive value.
    assert_eq!(parse_revision(Some("1969-12-31T23:59:59Z")), Some(-1));
    assert_eq!(parse_revision(Some("1969-12-31T00:00:00Z")), Some(-86_400));
    // A positive offset subtracts from the local instant: 23:00 on the last
    // day of 1969 at +09:00 is 14:00 UTC, i.e. -36000 seconds.
    assert_eq!(
        parse_revision(Some("1969-12-31T23:00:00+09:00")),
        Some(-36_000)
    );
    // The same local clock time at UTC is also negative.
    assert_eq!(parse_revision(Some("1969-12-31T23:00:00Z")), Some(-3_600));
    let older = parse_revision(Some("1960-01-01T00:00:00Z")).unwrap();
    assert!(older < 0, "{older}");
    assert_ne!(older, crate::model::UNKNOWN_REVISION);
}

#[test]
fn error_messages_are_present() {
    assert!(!SyncError::Locked.message().is_empty());
    assert!(!SyncError::InvalidLogin("x".into()).message().is_empty());
}

#[test]
fn non_ascii_leading_keys_are_passed_through_verbatim() {
    // `camel_case_key` only folds a leading *ASCII* uppercase letter
    // (vault_sync.rs:208-233). A non-ASCII initial code point must survive
    // unchanged: applying a Unicode lowercase mapping there would invent a
    // wire key openwarden never sees, and could collide with a real field.
    for key in ["État", "Äpfel", "Ωmega", "étagère", "日本"] {
        assert_eq!(camel_case_key(key), key, "{key}");
    }
    let lower = camel_case_key("État").to_lowercase();
    assert_ne!(camel_case_key("État"), lower, "no Unicode case folding");

    // The recursive normalizer reaches the same conclusion: only the nested
    // ASCII key changes, the non-ASCII parent key keeps its spelling.
    let mut body = serde_json::json!({
        "État": {"RevisionDate": "2024-01-01T00:00:00Z"},
        "Ciphers": []
    });
    super::normalize_sync_keys(&mut body).unwrap();
    assert_eq!(body["État"]["revisionDate"], "2024-01-01T00:00:00Z");
    assert!(body.get("état").is_none());
}

#[test]
fn mixed_case_key_collision_is_rejected() {
    let body = br#"{
        "Profile": {"Id": "user-1", "Key": "2.a", "key": "2.b"},
        "Ciphers": []
    }"#;
    assert!(parse_sync(body).is_err());
}

#[test]
fn key_conflicts_inside_array_objects_are_rejected() {
    // `normalize_sync_keys` recurses into arrays (vault_sync.rs:225-229): a
    // collision between `Key` and `key` inside any array element must be
    // reported, not silently overwritten by whichever key iterates last.
    let mut value = serde_json::json!({
        "ciphers": [
            {"id": "ok", "login": {"Username": "u"}},
            {"Id": "bad", "Key": "2.a", "key": "2.b"}
        ]
    });
    let error = super::normalize_sync_keys(&mut value).unwrap_err();
    assert!(error.contains("conflicting keys"), "{error}");
    assert!(error.contains("key"), "{error}");
    // The server controls the raw key names; they must not be echoed into a
    // detail string that may reach diagnostics (vault_sync.rs:192-201).
    assert!(!error.contains("`Key`"), "{error}");
    assert!(!error.contains("`key`"), "{error}");

    // A single spelling per object remains valid.
    let mut clean = serde_json::json!({
        "ciphers": [{"Id": "ok", "Key": "2.a"}]
    });
    assert!(super::normalize_sync_keys(&mut clean).is_ok());
    assert_eq!(clean["ciphers"][0]["id"], "ok");
}

#[test]
fn parse_sync_retains_the_original_failure_as_a_source() {
    use std::error::Error as _;

    for body in [
        &b"not json"[..],
        &br#"{"profile":{"id":"u"},"Key":1,"key":2}"#[..],
        &br#"{"folders":[],"ciphers":[]}"#[..],
    ] {
        let error = parse_sync(body).unwrap_err();
        assert!(
            matches!(error, SyncError::InvalidLoginCause(_, _)),
            "{error:?}"
        );
        let source = error
            .source()
            .expect("every parse_sync failure must carry a typed cause");
        assert!(!source.to_string().is_empty(), "{error:?}");
        // AppError::InvalidLoginCause keeps the family message in `message()`
        // and the original serde/openwarden text in `source()`; the latter is
        // only available before conversion to the small UI error enum.
        assert_eq!(error.message(), "ログイン項目を読み取れませんでした");
        assert!(!source
            .to_string()
            .contains("ログイン項目を読み取れませんでした"));
    }
}

#[test]
fn login_without_a_name_keeps_an_empty_name_without_leaking_the_id() {
    // `cipher()` stores "name": null; removing the key exercises the same
    // result through serde's default. openwarden's `Vault::name` maps a
    // missing name to an empty SecretString, so `.ok().map(...)` yields
    // Some("") and the placeholder arm at vault_sync.rs:446-451 is reserved
    // for a decryption failure. Pin the real outcome: no id in the name, no
    // invented placeholder.
    let mut row = cipher("nameless-secret-id", "2024-01-01T00:00:00Z");
    row.as_object_mut()
        .expect("cipher fixture must be an object")
        .remove("name");
    let vault = unlocked_vault(&[row]);
    let model = import_logins(&vault).expect("a missing name must not abort the import");
    let item = model.item("nameless-secret-id").unwrap();
    assert_eq!(item.name, "");
    assert!(!item.name.contains("nameless-secret-id"));
}

#[test]
fn plain_import_propagates_a_locked_vault() {
    // `import_logins` is the production seam used by auth; it must forward the
    // `Locked` error from `import_logins_with_audit` instead of returning an
    // empty vault. All three public importers share the same guard.
    let mut locked = unlocked_vault(&[encrypted_login("locked-1", REAL_PASSWORD, REAL_TOTP)]);
    locked.lock();

    assert!(matches!(import_logins(&locked), Err(SyncError::Locked)));
    assert!(matches!(
        import_logins_with_audit(&locked),
        Err(SyncError::Locked)
    ));
    assert!(matches!(folders_from(&locked), Err(SyncError::Locked)));
}

#[test]
fn favorite_and_notes_keep_their_defaults_when_imported_from_sync() {
    // vault_sync.rs:431-438: openwarden 0.1.1's `LoginInfo` and `Vault` public
    // readers expose neither the favorite flag nor free-form notes, so even a
    // wire body that carries both must leave the model defaults untouched.
    // Pin that on the production importer and on the audit sibling, which
    // share the same `login_item` conversion.
    let mut wire_cipher = cipher("fav-notes-1", "2024-01-01T00:00:00Z");
    wire_cipher["favorite"] = serde_json::json!(true);
    wire_cipher["notes"] = serde_json::json!("WIRE-NOTES-MUST-NOT-BE-IMPORTED");
    let vault = unlocked_vault(&[wire_cipher]);

    let model = import_logins(&vault).expect("import should succeed");
    let item = model.item("fav-notes-1").expect("the login was imported");
    assert!(!item.favorite, "a wire favorite must not reach the model");
    assert!(
        item.notes.is_empty(),
        "wire notes must not reach the model: {:?}",
        item.notes
    );
    // The source vault did contain the login; only the importer dropped the
    // two unsupported fields.
    assert!(vault
        .logins()
        .iter()
        .any(|info| info.id.as_str() == "fav-notes-1"));

    let (audited, audit) = import_logins_with_audit(&vault).expect("import should succeed");
    let audited_item = audited
        .item("fav-notes-1")
        .expect("the login was imported with audit");
    assert!(!audited_item.favorite);
    assert!(audited_item.notes.is_empty());
    assert_eq!(audit.len(), 1);
}

#[test]
fn uri_wire_matches_zero_two_four_survive_the_sync_to_model_round_trip() {
    // The sibling test pins wire 1/3/5 and `null`. Wire 0/2/4 are the remaining
    // accepted values; `login_item` forwards openwarden's `to_wire()` verbatim
    // (vault_sync.rs:452-459), so each must reach the model unchanged and map
    // back to its own `UriMatch` through `LoginUri::match_enum()`.
    let key = openwarden::SymmetricKey::from_bytes(&[0u8; 64]).expect("a 64-byte test key");
    let enc = |plain: &[u8]| {
        openwarden::EncString::encrypt(&key, plain)
            .expect("field should encrypt")
            .to_string()
    };
    let mut cipher = encrypted_login("uri-wire-024", REAL_PASSWORD, REAL_TOTP);
    cipher["login"]["uris"] = serde_json::json!([
        { "uri": enc(b"https://domain.example.com"), "match": 0 },
        { "uri": enc(b"https://prefix.example.com"), "match": 2 },
        { "uri": enc(b"https://regex.example.com"), "match": 4 }
    ]);

    let vault = unlocked_vault(&[cipher]);
    let model = import_logins(&vault).expect("import should succeed");
    let uris = model
        .item("uri-wire-024")
        .expect("the login must be imported")
        .uris();
    assert_eq!(uris.len(), 3, "{uris:?}");

    let cases = [
        (
            0u8,
            "https://domain.example.com",
            openwarden::UriMatch::Domain,
        ),
        (
            2,
            "https://prefix.example.com",
            openwarden::UriMatch::StartsWith,
        ),
        (
            4,
            "https://regex.example.com",
            openwarden::UriMatch::RegularExpression,
        ),
    ];
    for (uri, (wire, expected_uri, expected_enum)) in uris.iter().zip(cases.iter()) {
        assert_eq!(uri.uri, *expected_uri);
        assert_eq!(uri.match_type, Some(*wire), "wire {wire}");
        assert_eq!(uri.match_enum(), Some(*expected_enum), "wire {wire}");
        assert_eq!(expected_enum.to_wire(), *wire);
        assert!(!is_undecryptable_uri(&uri.uri));
    }

    // The model's serde round trip keeps the wire number as well.
    let json = serde_json::to_string(uris).unwrap();
    let restored: Vec<crate::model::LoginUri> = serde_json::from_str(&json).unwrap();
    assert_eq!(restored.as_slice(), uris);
}

#[test]
fn oversized_live_sync_body_uses_the_cache_limit_and_a_typed_cause() {
    use std::error::Error as _;

    // One cap for both paths: `parse_sync` is used by the live login path and
    // by `SyncCache::sync`, so the cache's limit must be the live limit too.
    assert_eq!(MAX_SYNC_BODY_BYTES, crate::limits::MAX_SYNC_BODY_BYTES);

    let oversized = vec![b' '; MAX_SYNC_BODY_BYTES + 1];
    let error = parse_sync(&oversized).unwrap_err();
    assert!(
        matches!(error, SyncError::InvalidLoginCause(_, _)),
        "{error:?}"
    );
    assert_eq!(error.message(), "ログイン項目を読み取れませんでした");
    let source = error
        .source()
        .expect("an oversized body must keep a typed cause")
        .to_string();
    assert!(source.contains("MAX_SYNC_BODY_BYTES"), "{source}");
    let oversized_len = (MAX_SYNC_BODY_BYTES + 1).to_string();
    assert!(source.contains(oversized_len.as_str()), "{source}");
    // The gate runs before parsing, so the detail is about size, not JSON.
    assert!(!source.contains("expected value"), "{source}");

    // Inclusive boundary: a valid body padded to exactly the cap still parses.
    let base = br#"{"profile":{"id":"user-1"},"folders":[],"ciphers":[]}"#;
    let mut at_limit = base.to_vec();
    at_limit.resize(MAX_SYNC_BODY_BYTES, b' ');
    let sync = parse_sync(&at_limit).expect("the exact boundary must be accepted");
    assert_eq!(sync.user_id(), "user-1");
}

#[test]
fn non_object_profile_is_classified_as_invalid_login() {
    use std::error::Error as _;

    // The outer JSON value is a valid object, but `profile` is not. openwarden's
    // `SyncWire` requires `profile` to be an object with an `id`, so every
    // non-object shape is rejected at `SyncData::from_json` and `parse_sync`
    // classifies it as `InvalidLoginCause` with the family message and a typed
    // cause -- never a different variant or a panic (vault_sync.rs:195-198).
    for profile in [
        "null",
        "42",
        "true",
        "\"profile\"",
        "[]",
        "[{\"id\":\"u\"}]",
    ] {
        let body = format!("{{\"profile\":{profile},\"folders\":[],\"ciphers\":[]}}");
        let error = parse_sync(body.as_bytes()).unwrap_err();
        assert!(
            matches!(error, SyncError::InvalidLoginCause(_, _)),
            "profile {profile}: {error:?}"
        );
        assert_eq!(
            error.message(),
            "ログイン項目を読み取れませんでした",
            "profile {profile}"
        );
        let source = error
            .source()
            .expect("a non-object profile must keep a typed cause")
            .to_string();
        assert!(!source.is_empty(), "profile {profile}");
        assert!(
            !source.contains("ログイン項目を読み取れませんでした"),
            "profile {profile}: the family message must stay in message()"
        );
    }

    // Control: an object profile with an id still parses, so the assertions
    // above are about the field's shape rather than a blanket rejection.
    let ok = parse_sync(br#"{"profile":{"id":"u"},"folders":[],"ciphers":[]}"#)
        .expect("an object profile should parse");
    assert_eq!(ok.user_id(), "u");
}

#[test]
fn root_level_key_collision_is_rejected_without_echoing_the_raw_keys() {
    use std::error::Error as _;

    // `normalize_sync_keys` rebuilds every object it visits, including the
    // document root (vault_sync.rs:219-244). A PascalCase spelling and its
    // camelCase target both present at the top level must be rejected just
    // like a collision inside `profile` or inside an array element, instead of
    // letting the iteration order silently overwrite one of the two fields.
    let mut value = serde_json::json!({
        "Profile": {"Id": "user-1"},
        "profile": {"id": "user-2"},
        "Ciphers": [],
        "ciphers": [],
    });
    let error = super::normalize_sync_keys(&mut value).unwrap_err();
    assert!(error.contains("conflicting keys"), "{error}");
    assert!(!error.contains("Profile"), "{error}");
    assert!(!error.contains("Ciphers"), "{error}");

    // End-to-end: the normalizer's detail becomes the typed cause of an
    // InvalidLoginCause, and the server-controlled key names stay out of it.
    let body = br#"{
        "Profile": {"Id": "user-1"},
        "profile": {"id": "user-2"},
        "Ciphers": []
    }"#;
    let error = parse_sync(body).unwrap_err();
    assert!(
        matches!(&error, SyncError::InvalidLoginCause(_, _)),
        "{error:?}"
    );
    assert_eq!(error.message(), "ログイン項目を読み取れませんでした");
    let source = error
        .source()
        .expect("the normalizer detail must stay reachable")
        .to_string();
    assert!(source.contains("conflicting keys"), "{source}");
    assert!(!source.contains("Profile"), "{source}");
    assert!(!source.contains("profile"), "{source}");

    // Control: one spelling per root key normalizes cleanly and parses.
    let mut clean = serde_json::json!({
        "Profile": {"Id": "user-1"},
        "Ciphers": [],
    });
    assert!(super::normalize_sync_keys(&mut clean).is_ok());
    assert!(clean.get("profile").is_some());
    assert!(clean.get("Profile").is_none());
    assert!(clean.get("ciphers").is_some());
    assert!(clean.get("Ciphers").is_none());
}

#[test]
fn sync_body_size_gate_counts_multibyte_utf8_bytes_not_chars() {
    use std::error::Error as _;

    // The gate in `parse_sync` compares `body.len()` -- UTF-8 octets -- against
    // MAX_SYNC_BODY_BYTES (vault_sync.rs:171-181). A body made mostly of 3-byte
    // `あ` characters has far fewer chars than bytes, so a character-based gate
    // would wrongly accept a body one byte past the cap.
    let empty = r#"{"profile":{"id":"user-1","name":""},"folders":[],"ciphers":[]}"#;
    let repeat = (MAX_SYNC_BODY_BYTES - empty.len()) / 3;
    let name = "あ".repeat(repeat);
    let mut at_limit =
        format!(r#"{{"profile":{{"id":"user-1","name":"{name}"}},"folders":[],"ciphers":[]}}"#);
    for _ in at_limit.len()..MAX_SYNC_BODY_BYTES {
        at_limit.push(' ');
    }
    assert_eq!(at_limit.len(), MAX_SYNC_BODY_BYTES);
    assert!(
        at_limit.chars().count() < MAX_SYNC_BODY_BYTES,
        "the fixture must really contain multibyte characters"
    );
    // The padded body is still valid JSON (trailing spaces are whitespace), and
    // the exact byte boundary is accepted.
    let sync = parse_sync(at_limit.as_bytes()).expect("the exact byte boundary must be accepted");
    assert_eq!(sync.user_id(), "user-1");

    // One more byte crosses the gate even though the character count stays
    // below the cap; the typed cause reports the octet count.
    let mut over = at_limit.clone();
    over.push(' ');
    assert_eq!(over.len(), MAX_SYNC_BODY_BYTES + 1);
    let error = parse_sync(over.as_bytes()).unwrap_err();
    assert!(
        matches!(error, SyncError::InvalidLoginCause(_, _)),
        "{error:?}"
    );
    assert_eq!(error.message(), "ログイン項目を読み取れませんでした");
    let source = error
        .source()
        .expect("the size gate must keep a typed cause")
        .to_string();
    let over_len = (MAX_SYNC_BODY_BYTES + 1).to_string();
    assert!(source.contains("MAX_SYNC_BODY_BYTES"), "{source}");
    assert!(source.contains(over_len.as_str()), "{source}");
    assert!(!source.contains("expected value"), "{source}");
}
