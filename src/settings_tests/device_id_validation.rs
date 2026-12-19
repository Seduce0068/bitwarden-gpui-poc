use super::*;

#[test]
fn current_schema_drops_non_string_device_ids_per_field() {
    const A1B2C3D4: &str = "A1B2C3D4-1234-4ABC-8DEF-0123456789AB";
    // A current-schema file uses per-field tolerance instead of the future
    // rescue path: a non-string `device_id` is dropped while siblings survive.
    // Every non-string JSON tag is covered, including null: `tolerant_struct`
    // compares the input tag with the default (a String) and skips the field.
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("settings.json");
    for device_id in [
        serde_json::json!(null),
        serde_json::json!(42),
        serde_json::json!([A1B2C3D4]),
        serde_json::json!({ "uuid": A1B2C3D4 }),
        serde_json::json!(true),
    ] {
        let body = serde_json::json!({
            "schema_version": CURRENT_SCHEMA_VERSION,
            "email": "keep@example.com",
            "device_id": device_id,
        });
        std::fs::write(&path, serde_json::to_vec(&body).unwrap()).unwrap();
        let loaded = Settings::load_detailed(&path).unwrap();
        assert_eq!(loaded.device_id, "");
        assert_eq!(loaded.email, "keep@example.com");
        assert_eq!(loaded.schema_version, CURRENT_SCHEMA_VERSION);
    }
}

// --- Stable device identifier: CSPRNG generation, persistence, resync reuse ---

#[test]
fn generated_device_id_is_a_canonical_v4_uuid() {
    let first = generate_device_id().expect("CSPRNG should be available");
    let second = generate_device_id().expect("CSPRNG should be available");

    for id in [&first, &second] {
        assert!(is_valid_device_id(id), "invalid UUID: {id}");
        assert_eq!(id.len(), 36);
        for (index, ch) in id.chars().enumerate() {
            if matches!(index, 8 | 13 | 18 | 23) {
                assert_eq!(ch, '-', "bad hyphen position in {id}");
            } else {
                assert!(ch.is_ascii_hexdigit(), "bad hex digit in {id}");
                assert!(!ch.is_ascii_uppercase(), "UUID must be lowercase: {id}");
            }
        }
        // Version 4 nibble and RFC 4122 variant nibble.
        assert_eq!(id.as_bytes()[14], b'4');
        assert!(matches!(id.as_bytes()[19], b'8' | b'9' | b'a' | b'b'));
    }
    assert_ne!(first, second, "two independent draws must not collide");
}

#[test]
fn uppercase_hex_device_ids_are_accepted() {
    // `is_valid_device_id` is case-insensitive for hex digits and for the
    // RFC 4122 variant nibble (8/9/a/b), while the version nibble stays `4`.
    // A canonical lowercase id from the CSPRNG is not the only accepted form:
    // an operator-supplied uppercase UUID must be reused instead of replaced.
    let valid = generate_device_id().unwrap();
    let uppercase = valid.to_ascii_uppercase();
    assert!(is_valid_device_id(&uppercase), "{uppercase}");

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("settings.json");
    std::fs::write(
        &path,
        format!(r#"{{"device_id":"{uppercase}"}}"#).as_bytes(),
    )
    .unwrap();
    let loaded = Settings::load(&path);
    assert_eq!(
        loaded.device_id, uppercase,
        "uppercase id must survive load"
    );

    let mut wrong_version = uppercase.clone().into_bytes();
    wrong_version[14] = b'5';
    assert!(!is_valid_device_id(
        std::str::from_utf8(&wrong_version).unwrap()
    ));
}

#[test]
fn device_id_is_not_a_secret_but_is_serialized() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("settings.json");
    let mut settings = Settings::default();
    let id = settings.ensure_device_id(Some(&path)).unwrap().to_string();

    let raw: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    assert_eq!(raw["device_id"], serde_json::json!(id));
    assert!(
        format!("{settings:?}").contains(&id),
        "device id is an identifier, not a credential"
    );
}

#[test]
fn future_schema_keeps_a_valid_device_id() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("settings.json");
    let valid = generate_device_id().unwrap();
    let future = CURRENT_SCHEMA_VERSION + 1;
    std::fs::write(
        &path,
        format!(
            r#"{{"schema_version":{future},"email":"future@example.com","device_id":"{valid}"}}"#
        ),
    )
    .unwrap();
    let loaded = Settings::load_detailed(&path).unwrap();
    assert_eq!(loaded.device_id, valid, "opaque id survives a future file");
    assert_eq!(loaded.email, "", "schema-governed fields still fall back");
    assert_eq!(loaded.schema_version, CURRENT_SCHEMA_VERSION);

    // A malformed id is still discarded.
    std::fs::write(
        &path,
        format!(r#"{{"schema_version":{future},"device_id":"not-a-uuid"}}"#),
    )
    .unwrap();
    assert!(Settings::load_detailed(&path).unwrap().device_id.is_empty());
}

#[test]
fn settings_load_rescues_a_valid_device_id_from_a_future_schema_file() {
    // The sibling test exercises `load_detailed`; the public `Settings::load`
    // wrapper is what the UI actually calls. It must expose the same device-id
    // rescue: an opaque local UUID survives the wholesale future-schema
    // fallback while every schema-governed field falls back to defaults.
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("settings.json");
    let valid = generate_device_id().unwrap();
    let future = CURRENT_SCHEMA_VERSION + 1;
    std::fs::write(
        &path,
        format!(
            r#"{{"schema_version":{future},"email":"future@example.com","server_url":"https://future.example","device_id":"{valid}"}}"#
        ),
    )
    .unwrap();

    let loaded = Settings::load(&path);
    assert_eq!(loaded.device_id, valid, "opaque id must survive via load()");
    assert_eq!(loaded.email, "", "schema-governed fields still fall back");
    assert_eq!(loaded.server_url, Settings::default().server_url);
    assert_eq!(loaded.schema_version, CURRENT_SCHEMA_VERSION);

    // A malformed id is dropped on the same public path, so no invalid value
    // can be reused by `ensure_device_id` after a future-schema load.
    std::fs::write(
        &path,
        format!(r#"{{"schema_version":{future},"device_id":"not-a-uuid"}}"#),
    )
    .unwrap();
    assert!(Settings::load(&path).device_id.is_empty());
}

#[test]
fn future_schema_drops_non_string_device_ids() {
    // A future file can carry a valid `device_id` through the wholesale
    // fallback (settings.rs:860-871), but the rescue accepts only a JSON
    // string. Numbers, arrays, objects and null are not opaque UUIDs:
    // stringifying them would send a malformed identifier to the server, so
    // each must yield the empty id that triggers `ensure_device_id`'s
    // regeneration. `Value::as_str` returns None for null just as it does for
    // the other non-string tags.
    const VALID: &str = "A1B2C3D4-1234-4ABC-8DEF-0123456789AB";
    let future = CURRENT_SCHEMA_VERSION + 1;
    for device_id in [
        serde_json::json!(null),
        serde_json::json!(42),
        serde_json::json!([VALID]),
        serde_json::json!({ "uuid": VALID }),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("settings.json");
        let body = serde_json::json!({
            "schema_version": future,
            "device_id": device_id,
            "email": "future@example.com",
        });
        std::fs::write(&path, serde_json::to_vec(&body).unwrap()).unwrap();

        let loaded = Settings::load_detailed(&path).unwrap();
        assert!(
            loaded.device_id.is_empty(),
            "must drop the non-string id {device_id}: {loaded:?}"
        );
        assert_eq!(loaded.email, "", "schema-governed fields still fall back");
        assert_eq!(loaded.schema_version, CURRENT_SCHEMA_VERSION);
    }
}

#[test]
fn uppercase_variant_nibbles_a_and_b_are_accepted_deterministically() {
    // Fixed literals keep the A/B variant branch deterministic: no CSPRNG
    // draw can be relied on to produce those nibbles (settings.rs:632-648).
    const UPPER_A: &str = "A1B2C3D4-1234-4ABC-ADEF-0123456789AB";
    const UPPER_B: &str = "A1B2C3D4-1234-4ABC-BDEF-0123456789AB";
    for id in [UPPER_A, UPPER_B] {
        assert_eq!(id.len(), 36);
        assert_eq!(id.as_bytes()[14], b'4');
        assert!(matches!(id.as_bytes()[19], b'A' | b'B'), "{id}");
        assert!(is_valid_device_id(id), "{id}");
        assert!(is_valid_device_id(&id.to_ascii_lowercase()));

        // A valid uppercase id must survive both sanitizing and a load from
        // a hand-edited settings file instead of being regenerated.
        let settings = Settings {
            device_id: id.to_string(),
            ..Default::default()
        };
        assert_eq!(settings.sanitized().device_id, id);

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("settings.json");
        std::fs::write(&path, format!(r#"{{"device_id":"{id}"}}"#).as_bytes()).unwrap();
        assert_eq!(Settings::load(&path).device_id, id);
    }

    // Other variant nibbles stay invalid even when written in upper case.
    for variant in *b"CDF" {
        let mut bytes = UPPER_A.as_bytes().to_vec();
        bytes[19] = variant;
        let invalid = std::str::from_utf8(&bytes).unwrap();
        assert!(!is_valid_device_id(invalid), "{invalid}");
    }
}

#[test]
fn string_and_float_future_schemas_still_rescue_a_valid_device_id() {
    use serde_json::json;

    let valid = generate_device_id().unwrap();
    let bodies = [
        format!(
            r#"{{"schema_version":"9999","email":"future@example.com","device_id":"{valid}"}}"#
        ),
        format!(r#"{{"schema_version":2.0,"email":"future@example.com","device_id":"{valid}"}}"#),
    ];
    for body in bodies {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("settings.json");
        std::fs::write(&path, body.as_bytes()).unwrap();
        let loaded = Settings::load_detailed(&path).unwrap();
        assert_eq!(loaded.device_id, valid, "opaque id survives {body}");
        assert_eq!(loaded.email, "", "schema-governed fields fall back");
        assert_eq!(loaded.schema_version, CURRENT_SCHEMA_VERSION);
    }
    // The numeric-string spelling is also accepted by the raw helper, and a
    // malformed id is still dropped on the same future-version path.
    assert_eq!(super::schema_version_of(Some(&json!("9999"))), Some(9999));
    assert_eq!(super::schema_version_of(Some(&json!(2.0))), Some(2));
    assert_eq!(
        Settings::parse_settings(r#"{"schema_version":2.0,"device_id":"not-a-uuid"}"#)
            .unwrap()
            .device_id,
        ""
    );
}

#[test]
fn non_hex_characters_are_rejected_in_device_ids() {
    let valid = generate_device_id().unwrap();
    let mut bad_ascii = valid.clone().into_bytes();
    bad_ascii[2] = b'g'; // outside 0-9 / a-f / A-F
    let bad_ascii = std::str::from_utf8(&bad_ascii).unwrap();
    assert!(!bad_ascii.as_bytes()[2].is_ascii_hexdigit());
    assert!(!is_valid_device_id(bad_ascii), "{bad_ascii}");

    // Uppercase hex is accepted (sibling test), but a Unicode lookalike is
    // not: the byte-wise validator rejects the extra bytes and the non-ASCII
    // code point.
    let wide = valid.replacen(&valid[2..3], "ａ", 1);
    assert_eq!(wide.len(), valid.len() + 2);
    assert!(!is_valid_device_id(&wide), "{wide}");
    let emoji = valid.replacen(&valid[2..3], "🔑", 1);
    assert!(!is_valid_device_id(&emoji), "{emoji}");

    // The rejected value is cleared by sanitize(), just like any other
    // malformed identifier, so it can never reach the login request.
    let safe = Settings {
        device_id: bad_ascii.to_string(),
        ..Settings::default()
    }
    .sanitized();
    assert!(safe.device_id.is_empty());
}

#[test]
fn hyphen_positions_outside_the_uuid_template_are_rejected() {
    // `is_valid_device_id` checks bytes 8/13/18/23 (settings.rs:632-648).
    // Moving a hyphen to any other index keeps the length and the hex digits
    // intact, so only the position rule can reject the value. Every shifted
    // spelling must be cleared by `sanitized()` instead of being reused.
    const VALID: &str = "A1B2C3D4-1234-4ABC-8DEF-0123456789AB";
    const POSITIONS: [usize; 4] = [8, 13, 18, 23];
    assert!(is_valid_device_id(VALID), "fixture must be valid");

    for &source in &POSITIONS {
        for target in [0usize, 1, 7, 9, 12, 14, 19, 24, 35] {
            if POSITIONS.contains(&target) {
                continue;
            }
            let mut bytes = VALID.as_bytes().to_vec();
            bytes.swap(source, target);
            let shifted = std::str::from_utf8(&bytes).unwrap();
            assert!(
                !is_valid_device_id(shifted),
                "hyphen {source} -> {target}: {shifted}"
            );
            let safe = Settings {
                device_id: shifted.to_string(),
                ..Default::default()
            }
            .sanitized();
            assert!(safe.device_id.is_empty(), "sanitize must drop {shifted}");
        }
    }

    // Control: the untouched canonical spelling stays reusable.
    let valid = Settings {
        device_id: VALID.to_string(),
        ..Default::default()
    };
    assert_eq!(valid.sanitized().device_id, VALID);
}

// --- R2-CORE-121: variant nibbles and future-schema uppercase UUID rescue ---

#[test]
fn device_id_variant_nibbles_9_a_b_are_accepted() {
    // RFC 4122 encodes the variant as the `10xx` bit pattern, whose low nibble
    // is 8/9/a/b. `is_valid_device_id` must accept every one of those spellings
    // (settings.rs:670-671), including the uppercase form of a/b, and reject
    // every non-variant nibble. Position 14 stays the version-4 marker.
    let base = generate_device_id().unwrap();
    assert_eq!(base.as_bytes()[14], b'4');

    for variant in *b"89abAB" {
        let mut id = base.clone().into_bytes();
        id[19] = variant;
        let id = std::str::from_utf8(&id).unwrap();
        assert!(is_valid_device_id(id), "variant {variant}: {id}");
    }
    for variant in *b"07cCdfgz" {
        let mut id = base.clone().into_bytes();
        id[19] = variant;
        let id = std::str::from_utf8(&id).unwrap();
        assert!(!is_valid_device_id(id), "variant {variant}: {id}");
    }

    // Uppercase hex anywhere else is accepted too; only the version nibble and
    // the variant nibble carry semantic meaning.
    let uppercase = base.to_ascii_uppercase();
    assert!(is_valid_device_id(&uppercase), "{uppercase}");
    let mut wrong_version = uppercase.clone().into_bytes();
    wrong_version[14] = b'5';
    assert!(!is_valid_device_id(
        std::str::from_utf8(&wrong_version).unwrap()
    ));
}

#[test]
fn future_schema_rescues_uppercase_uuid_device_ids() {
    // A future writer may spell the opaque id in uppercase hex. The rescue in
    // `parse_settings` (settings.rs:884-895) calls `is_valid_device_id`, so the
    // uppercase form with each variant nibble must survive both the detailed
    // and the public loader while schema-governed fields still fall back.
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("settings.json");
    let future = CURRENT_SCHEMA_VERSION + 1;

    for variant in *b"9abAB" {
        let mut bytes = generate_device_id().unwrap().into_bytes();
        bytes[19] = variant;
        let id = std::str::from_utf8(&bytes).unwrap().to_ascii_uppercase();
        assert!(is_valid_device_id(&id), "variant {variant}: {id}");
        std::fs::write(
            &path,
            format!(
                r#"{{"schema_version":{future},"email":"future@example.com","server_url":"https://future.example","device_id":"{id}"}}"#
            ),
        )
        .unwrap();

        let detailed = Settings::load_detailed(&path).unwrap();
        assert_eq!(detailed.device_id, id, "detailed must rescue {id}");
        assert_eq!(detailed.email, "", "schema-governed fields still fall back");
        assert_eq!(detailed.server_url, Settings::default().server_url);
        assert_eq!(detailed.schema_version, CURRENT_SCHEMA_VERSION);
        assert_eq!(Settings::load(&path).device_id, id, "load must rescue {id}");
    }

    // An uppercase id with a non-variant nibble is still rejected on both paths.
    let mut bytes = generate_device_id().unwrap().into_bytes();
    bytes[19] = b'C';
    let invalid = std::str::from_utf8(&bytes).unwrap().to_ascii_uppercase();
    assert!(!is_valid_device_id(&invalid), "{invalid}");
    std::fs::write(
        &path,
        format!(r#"{{"schema_version":{future},"device_id":"{invalid}"}}"#),
    )
    .unwrap();
    assert!(Settings::load_detailed(&path).unwrap().device_id.is_empty());
    assert!(Settings::load(&path).device_id.is_empty());
}

#[test]
fn no_path_device_id_is_stable_process_wide() {
    // With no persistence target the identifier cannot survive a restart, but
    // it must not rotate between retries/resyncs inside one process: otherwise
    // the server sees a different device on every call. The process-wide
    // fallback cache makes every `None` caller observe the same value.
    let mut first = Settings::default();
    let first_id = first.ensure_device_id(None).unwrap().to_string();
    assert!(is_valid_device_id(&first_id), "{first_id}");

    // A distinct in-memory instance (e.g. after a UI reload with no config
    // directory) must reuse the same fallback rather than drawing a new UUID.
    let mut second = Settings::default();
    let second_id = second.ensure_device_id(None).unwrap().to_string();
    assert_eq!(second_id, first_id, "no-path id must be process-wide");

    // Replacing a malformed in-memory id takes the generation arm again, but
    // still lands on the cached fallback, not a fresh random value.
    let mut malformed = Settings {
        device_id: "not-a-canonical-v4-uuid".to_string(),
        ..Settings::default()
    };
    assert_eq!(malformed.ensure_device_id(None).unwrap(), first_id.as_str());
    assert!(is_valid_device_id(&malformed.device_id));
}
