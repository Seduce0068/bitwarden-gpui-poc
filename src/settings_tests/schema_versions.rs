use super::*;

// --- Schema version regressions: current marker, legacy files, future rejection ---

#[test]
fn default_carries_current_schema_version() {
    const { assert!(CURRENT_SCHEMA_VERSION > 0) };
    assert_eq!(Settings::default().schema_version, CURRENT_SCHEMA_VERSION);
}

#[test]
fn legacy_file_without_schema_version_is_compatible() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("settings.json");
    // No schema_version key: an old settings file must still load, but it is
    // reported as legacy instead of being silently promoted to the current
    // version. Every known field is still honoured.
    std::fs::write(
        &path,
        br#"{"email":"legacy@example.com","idle_lock_seconds":120}"#,
    )
    .unwrap();
    let loaded = Settings::load_detailed(&path).unwrap();
    let defaults = Settings::default();

    assert_eq!(loaded.schema_version, LEGACY_SCHEMA_VERSION);
    assert_ne!(loaded.schema_version, CURRENT_SCHEMA_VERSION);
    assert_eq!(loaded.email, "legacy@example.com");
    assert_eq!(loaded.idle_lock_seconds, 120);
    assert_eq!(loaded.server_url, defaults.server_url);
    assert_eq!(loaded.password_generator, defaults.password_generator);
    let _ = std::fs::remove_file(&path);
}

#[test]
fn current_and_older_schema_versions_are_accepted() {
    let defaults = Settings::default();
    for version in [0, CURRENT_SCHEMA_VERSION] {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("settings.json");
        std::fs::write(
            &path,
            format!(r#"{{"schema_version":{version},"email":"v{version}@example.com"}}"#),
        )
        .unwrap();
        let loaded = Settings::load_detailed(&path).unwrap();

        assert_eq!(loaded.email, format!("v{version}@example.com"));
        assert_eq!(loaded.server_url, defaults.server_url);
        assert_eq!(loaded.schema_version, version);
        let _ = std::fs::remove_file(&path);
    }
}

#[test]
fn unknown_future_schema_version_falls_back_to_defaults() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("settings.json");
    let future = CURRENT_SCHEMA_VERSION + 1;
    // A newer writer may have changed what these familiar keys mean, so none
    // of them may survive: the file is rejected wholesale, not field by field.
    std::fs::write(
        &path,
        format!(
            r#"{{"schema_version":{future},"email":"future@example.com",
                 "server_url":"https://future.example","idle_lock_seconds":42}}"#
        ),
    )
    .unwrap();

    assert_eq!(Settings::load_detailed(&path).unwrap(), Settings::default());
    assert_eq!(Settings::load(&path), Settings::default());
    let _ = std::fs::remove_file(&path);
}

#[test]
fn extremely_large_schema_version_is_rejected_too() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("settings.json");
    // u64::MAX no longer fits the u32 field: the raw JSON check must catch it
    // before the tolerance pass can silently replace it with the default.
    std::fs::write(
        &path,
        br#"{"schema_version":18446744073709551615,"email":"huge@example.com"}"#,
    )
    .unwrap();

    assert_eq!(Settings::load_detailed(&path).unwrap(), Settings::default());
    let _ = std::fs::remove_file(&path);
}

#[test]
fn wrong_typed_schema_version_cannot_claim_a_future_version() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("settings.json");
    std::fs::write(
        &path,
        br#"{"schema_version":{"major":9999},"email":"typed@example.com","idle_lock_seconds":180}"#,
    )
    .unwrap();
    let loaded = Settings::load_detailed(&path).unwrap();

    assert_eq!(loaded.schema_version, LEGACY_SCHEMA_VERSION);
    assert_eq!(loaded.email, "typed@example.com", "siblings survive");
    assert_eq!(loaded.idle_lock_seconds, 180);
    let _ = std::fs::remove_file(&path);

    // A numeric string still encodes a future version and must be rejected
    // wholesale, not downgraded to a "compatible" current file.
    std::fs::write(
        &path,
        br#"{"schema_version":"9999","email":"future@example.com"}"#,
    )
    .unwrap();
    assert_eq!(Settings::load_detailed(&path).unwrap(), Settings::default());
    let _ = std::fs::remove_file(&path);
}

#[test]
fn save_stamps_current_schema_version() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("settings.json");

    // Even an in-memory struct still carrying a legacy marker must be
    // upgraded when written; the original value is left untouched.
    let legacy = Settings {
        schema_version: 0,
        email: "save@example.com".to_string(),
        ..Default::default()
    };
    legacy.save(&path).unwrap();
    assert_eq!(legacy.schema_version, 0, "save must not mutate self");

    let raw: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    assert_eq!(
        raw["schema_version"],
        serde_json::json!(CURRENT_SCHEMA_VERSION)
    );

    let loaded = Settings::load_detailed(&path).unwrap();
    assert_eq!(loaded.schema_version, CURRENT_SCHEMA_VERSION);
    assert_eq!(loaded.email, "save@example.com");
}

#[test]
fn infinite_and_huge_schema_markers_are_future_versions() {
    // `version_from_float` maps positive infinity to u64::MAX so a crafted
    // marker cannot be mistaken for a legacy/current schema; negative
    // infinity stays on the legacy side (settings.rs:478-486).
    assert_eq!(super::version_from_float(f64::INFINITY), Some(u64::MAX));
    assert_eq!(super::version_from_float(f64::NEG_INFINITY), None);
    assert_eq!(super::version_from_float(f64::NAN), None);
    assert_eq!(super::version_from_float(2.0), Some(2));
    assert_eq!(super::version_from_float(2.5), None);

    for raw in [
        serde_json::json!(f64::INFINITY),
        serde_json::json!(f64::NEG_INFINITY),
    ] {
        // serde_json serializes non-finite floats as null, so exercise the
        // float helper directly above; numeric strings still reach it via the
        // string branch of `schema_version_of` when they parse as floats.
        assert_eq!(super::schema_version_of(Some(&raw)), None, "{raw}");
    }
    assert_eq!(
        super::schema_version_of(Some(&serde_json::json!("18446744073709551616"))),
        Some(u64::MAX)
    );
}

#[test]
fn infinity_spelled_as_a_schema_string_saturates_but_negative_is_legacy() {
    use serde_json::json;

    // `schema_version_of` (settings.rs:521-535) tries u64 first, then f64.
    // `serde_json` serializes a non-finite JSON number as null, so the sibling
    // test can only reach `version_from_float` directly; a hand-edited file
    // can still carry the literal strings "Infinity"/"-Infinity", which
    // Rust's f64 parser accepts. The positive spelling must saturate to
    // u64::MAX (a future marker), the negative one must stay legacy (None).
    for marker in ["Infinity", "infinity", "inf"] {
        assert_eq!(
            super::schema_version_of(Some(&json!(marker))),
            Some(u64::MAX),
            "{marker}"
        );
    }
    for marker in ["-Infinity", "-infinity", "-inf"] {
        assert_eq!(
            super::schema_version_of(Some(&json!(marker))),
            None,
            "{marker}"
        );
    }

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("settings.json");

    // Positive Infinity on disk: whole-file future fallback, raw marker still
    // readable for the advisory.
    let future =
        r#"{"schema_version":"Infinity","email":"future@example.com","idle_lock_seconds":123}"#;
    std::fs::write(&path, future).unwrap();
    assert_eq!(
        super::file_schema_version(&path),
        Some(u64::MAX),
        "{future}"
    );
    assert_eq!(Settings::load_detailed(&path).unwrap(), Settings::default());
    assert_eq!(Settings::load(&path), Settings::default());
    assert!(
        load_advisories(&path)
            .iter()
            .any(|notice| notice.contains("18446744073709551615")),
        "{:?}",
        load_advisories(&path)
    );

    // Negative Infinity on disk: legacy marker, so every known field survives.
    let legacy =
        r#"{"schema_version":"-Infinity","email":"legacy@example.com","idle_lock_seconds":123}"#;
    std::fs::write(&path, legacy).unwrap();
    assert_eq!(super::file_schema_version(&path), None, "{legacy}");
    let loaded = Settings::load_detailed(&path).unwrap();
    assert_eq!(loaded.schema_version, LEGACY_SCHEMA_VERSION, "{legacy}");
    assert_eq!(loaded.email, "legacy@example.com", "{legacy}");
    assert_eq!(loaded.idle_lock_seconds, 123, "{legacy}");
    assert!(load_advisories(&path).is_empty(), "{legacy}");
}

#[test]
fn numeric_string_schema_markers_are_trimmed_before_classification() {
    // `schema_version_of` (settings.rs:502-508) trims a string marker before
    // parsing it. A future version written with surrounding whitespace must
    // still be classified as future, not downgraded to a legacy/current file.
    let future = CURRENT_SCHEMA_VERSION + 1;
    for marker in [format!("  {future}  "), format!("\t{future}\n")] {
        assert_eq!(
            super::schema_version_of(Some(&serde_json::json!(marker))),
            Some(u64::from(future)),
            "{marker:?}"
        );
    }

    // Through the file loader the same padded marker reaches the future-version
    // guard: schema-governed fields are discarded, but the opaque device id is
    // rescued exactly as for an unpadded numeric marker.
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("settings.json");
    let valid = generate_device_id().unwrap();
    let padded = format!("\t{future}\n");
    let body = serde_json::json!({
        "schema_version": padded,
        "email": "padded@example.com",
        "device_id": valid,
    });
    std::fs::write(&path, serde_json::to_vec(&body).unwrap()).unwrap();

    assert_eq!(super::file_schema_version(&path), Some(u64::from(future)));
    let loaded = Settings::load_detailed(&path).unwrap();
    assert_eq!(loaded.device_id, valid);
    assert_eq!(loaded.email, "");
    assert_eq!(loaded.schema_version, CURRENT_SCHEMA_VERSION);
    // The public wrapper agrees, since it delegates to the same parser.
    assert_eq!(Settings::load(&path).device_id, valid);
}

#[test]
fn integral_float_schema_version_is_rejected_as_future() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("settings.json");
    std::fs::write(
        &path,
        br#"{"schema_version":2.0,"email":"future@example.com"}"#,
    )
    .unwrap();
    let loaded = Settings::load_detailed(&path).unwrap();
    assert_eq!(loaded.schema_version, CURRENT_SCHEMA_VERSION);
    assert_ne!(loaded.email, "future@example.com");
}

#[test]
fn save_aborts_on_a_future_schema_file() {
    // `save` must honour the same guard as `save_device_id_only`, regardless
    // of how the future writer encoded the marker.
    for body in [
        br#"{"schema_version":999,"email":"future@example.com"}"#.as_slice(),
        br#"{"schema_version":"999","email":"future@example.com"}"#.as_slice(),
        br#"{"schema_version":99.0,"email":"future@example.com"}"#.as_slice(),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("settings.json");
        let original = body.to_vec();
        std::fs::write(&path, &original).unwrap();

        let error = Settings::default().save(&path).unwrap_err();
        assert!(error.to_string().contains("未対応"), "{error}");
        assert_eq!(
            std::fs::read(&path).unwrap(),
            original,
            "a future file must never be overwritten"
        );
    }
}

#[test]
fn padded_future_schema_string_blocks_both_write_paths() {
    // `schema_version_of` trims numeric strings before classifying them, so a
    // padded future marker is still a future version. Both write guards must
    // refuse to overwrite such a file: a future writer may have changed the
    // meaning of otherwise familiar keys (settings.rs:775-782, 930-938).
    let future = CURRENT_SCHEMA_VERSION + 1;
    for marker in [format!("  {future}  "), format!("\t{future}\n")] {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("settings.json");
        let original = serde_json::json!({
            "schema_version": marker,
            "email": "future@example.com",
        })
        .to_string();
        std::fs::write(&path, &original).unwrap();

        assert_eq!(
            super::file_schema_version(&path),
            Some(u64::from(future)),
            "{marker:?}"
        );
        // The read path falls back to defaults, but neither writer may stamp
        // over the file with a schema this build claims to understand.
        assert_eq!(Settings::load(&path), Settings::default());
        let error = Settings::default().save(&path).unwrap_err();
        assert!(error.to_string().contains("未対応"), "{error}");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), original);

        let id = generate_device_id().unwrap();
        let error = Settings::save_device_id_only(&path, &id).unwrap_err();
        assert!(error.to_string().contains("未対応"), "{error}");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), original);
    }

    // Control: a padded *current* marker is a legacy/non-future file and is
    // still upgraded by `save`, so the guard above is about the version.
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("settings.json");
    let current = CURRENT_SCHEMA_VERSION;
    std::fs::write(
        &path,
        format!(r#"{{"schema_version":"  {current}  ","email":"old@example.com"}}"#),
    )
    .unwrap();
    Settings::default().save(&path).unwrap();
    assert_eq!(
        Settings::load_detailed(&path).unwrap().schema_version,
        CURRENT_SCHEMA_VERSION
    );
}

#[test]
fn save_still_replaces_current_and_legacy_schema_files() {
    // The guard only rejects future markers; a legacy file is still upgraded
    // by the normal stamped write.
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("settings.json");
    std::fs::write(&path, br#"{"schema_version":0,"email":"old@example.com"}"#).unwrap();

    Settings {
        email: "new@example.com".to_string(),
        ..Default::default()
    }
    .save(&path)
    .unwrap();

    let loaded = Settings::load_detailed(&path).unwrap();
    assert_eq!(loaded.email, "new@example.com");
    assert_eq!(loaded.schema_version, CURRENT_SCHEMA_VERSION);

    // Control: a file already stamped with the *current* schema is replaced
    // too; only a version newer than this build's marker is refused. Without
    // this case the legacy assertion above cannot tell an "accepted current
    // marker" from a "silently ignored marker" on the write path.
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("settings.json");
    std::fs::write(
        &path,
        format!(r#"{{"schema_version":{CURRENT_SCHEMA_VERSION},"email":"old@example.com"}}"#),
    )
    .unwrap();

    Settings {
        email: "new@example.com".to_string(),
        ..Default::default()
    }
    .save(&path)
    .unwrap();

    let loaded = Settings::load_detailed(&path).unwrap();
    assert_eq!(loaded.email, "new@example.com");
    assert_eq!(loaded.schema_version, CURRENT_SCHEMA_VERSION);
}

#[test]
fn schema_version_beyond_u64_is_treated_as_future() {
    const BEYOND_U64: &str = "18446744073709551616";
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("settings.json");
    // `parse::<u64>()` fails, but this is plainly a future version and must
    // not be downgraded to a compatible legacy file by any write path.
    let original = format!(r#"{{"schema_version":"{BEYOND_U64}","email":"future@example.com"}}"#);
    std::fs::write(&path, &original).unwrap();

    assert_eq!(super::file_schema_version(&path), Some(u64::MAX));
    assert_eq!(Settings::load_detailed(&path).unwrap(), Settings::default());
    assert!(Settings::default().save(&path).is_err());
    let id = generate_device_id().unwrap();
    assert!(Settings::save_device_id_only(&path, &id).is_err());
    assert_eq!(std::fs::read_to_string(&path).unwrap(), original);
}

#[test]
fn file_schema_version_reads_only_the_marker_without_fallback() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("settings.json");

    std::fs::write(&path, br#"{"schema_version":7,"email":"x@example.com"}"#).unwrap();
    assert_eq!(super::file_schema_version(&path), Some(7));
    std::fs::write(&path, br#"{"email":"x@example.com"}"#).unwrap();
    assert_eq!(super::file_schema_version(&path), None);
    std::fs::write(&path, b"not json").unwrap();
    assert_eq!(super::file_schema_version(&path), None);
}

#[test]
fn file_schema_version_ignores_oversized_files() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("settings.json");
    // The cap must be applied before parsing so a hostile file cannot force a
    // full read just to inspect one number.
    let mut body = br#"{"schema_version":999}"#.to_vec();
    body.resize(MAX_SETTINGS_BYTES as usize + 1, b' ');
    std::fs::write(&path, &body).unwrap();

    assert_eq!(super::file_schema_version(&path), None);
}

#[test]
fn negative_fractional_and_non_numeric_schema_versions_are_legacy() {
    // `version_from_float` must classify these as "not a version marker", so
    // `parse_settings` reports LEGACY instead of treating them as future (which
    // would discard every field) or silently promoting them to current.
    for body in [
        r#"{"schema_version":-1,"email":"neg@example.com","idle_lock_seconds":123}"#,
        r#"{"schema_version":-2.5,"email":"frac@example.com","idle_lock_seconds":123}"#,
        r#"{"schema_version":1.5,"email":"frac@example.com","idle_lock_seconds":123}"#,
        r#"{"schema_version":" -1 ","email":"neg@example.com","idle_lock_seconds":123}"#,
        r#"{"schema_version":"1.5","email":"frac@example.com","idle_lock_seconds":123}"#,
        r#"{"schema_version":"NaN","email":"nan@example.com","idle_lock_seconds":123}"#,
    ] {
        let loaded = Settings::parse_settings(body).unwrap();
        assert_eq!(loaded.schema_version, LEGACY_SCHEMA_VERSION, "{body}");
        assert_eq!(loaded.idle_lock_seconds, 123, "{body}");
        // A legacy marker stays compatible: known fields are still honoured.
        assert_eq!(loaded.server_url, Settings::default().server_url, "{body}");
    }

    for raw in [
        serde_json::json!(-1),
        serde_json::json!(-0.5),
        serde_json::json!(1.5),
        serde_json::json!("NaN"),
        serde_json::json!(" -1 "),
    ] {
        assert_eq!(super::schema_version_of(Some(&raw)), None, "{raw}");
    }
    // Integral floats stay on the future side of the guard (regression guard
    // for the adjacent branch).
    assert_eq!(
        super::schema_version_of(Some(&serde_json::json!(2.0))),
        Some(2)
    );
}

#[test]
fn current_version_as_a_numeric_string_is_not_legacy_or_future() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("settings.json");
    // Some writers emit the marker as a string. A non-number type is treated
    // as legacy (0) by design: the fields stay compatible and the file is not
    // rejected as a future version, but the marker itself is not trusted.
    let current = CURRENT_SCHEMA_VERSION.to_string();
    let body = format!(
        r#"{{"schema_version":"{current}","email":"string-version@example.com","idle_lock_seconds":120}}"#
    );
    std::fs::write(&path, &body).unwrap();

    let loaded = Settings::load_detailed(&path).unwrap();
    assert_eq!(loaded.schema_version, LEGACY_SCHEMA_VERSION);
    assert_eq!(loaded.email, "string-version@example.com");
    assert_eq!(loaded.idle_lock_seconds, 120);
    assert_eq!(
        super::schema_version_of(Some(&serde_json::json!(current))),
        Some(u64::from(CURRENT_SCHEMA_VERSION))
    );
    assert_eq!(
        super::file_schema_version(&path),
        Some(u64::from(CURRENT_SCHEMA_VERSION))
    );
    assert!(load_advisories(&path).is_empty());

    // Save must not treat the string marker as an unknown writer and refuse to
    // overwrite the file.
    loaded.save(&path).unwrap();
    // A legacy file is upgraded to the current marker on save.
    let saved = Settings::load_detailed(&path).unwrap();
    assert_eq!(saved.schema_version, CURRENT_SCHEMA_VERSION);
    assert_eq!(saved.email, loaded.email);
    assert_eq!(saved.idle_lock_seconds, loaded.idle_lock_seconds);
}

#[test]
fn integral_float_zero_is_the_legacy_marker_not_current() {
    use serde_json::json;

    // Decision: `0.0` is an explicit legacy marker (0), never a claim to be
    // the current schema. serde cannot coerce a JSON float into the u32
    // field, so without the raw-marker fallback `tolerant_struct` would leave
    // the default (1) and silently promote the file (settings.rs:894-905).
    assert_eq!(super::schema_version_of(Some(&json!(0.0))), Some(0));
    let loaded = Settings::parse_settings(
        r#"{"schema_version":0.0,"email":"zero@example.com","idle_lock_seconds":123}"#,
    )
    .unwrap();
    assert_eq!(loaded.schema_version, LEGACY_SCHEMA_VERSION);
    assert_ne!(loaded.schema_version, CURRENT_SCHEMA_VERSION);
    assert_eq!(loaded.email, "zero@example.com");
    assert_eq!(loaded.idle_lock_seconds, 123);
    assert_eq!(loaded.server_url, Settings::default().server_url);

    // A float marker of 1.0 stays current (it already matched the default,
    // but the raw-marker assignment must not turn it into legacy).
    assert_eq!(
        Settings::parse_settings(r#"{"schema_version":1.0,"email":"one@example.com"}"#)
            .unwrap()
            .schema_version,
        CURRENT_SCHEMA_VERSION
    );
}

#[test]
fn negative_zero_and_finite_string_schema_markers_are_classified_by_value() {
    use serde_json::json;

    // IEEE 754: `-0.0 < 0.0` is false and `-0.0.fract() == 0.0`, so the float
    // helper maps negative zero to the legacy marker 0 -- neither "no marker"
    // nor the current version (settings.rs:502-510).
    assert_eq!(super::version_from_float(-0.0), Some(0));
    assert_eq!(super::version_from_float(0.0), Some(0));
    for marker in [json!(-0.0), json!("-0.0"), json!("  -0.0  ")] {
        assert_eq!(super::schema_version_of(Some(&marker)), Some(0), "{marker}");
    }

    // Finite decimal/exponent spellings are parsed as floats after the u64
    // parse fails; in-range values keep their exact version (settings.rs:521-535).
    for (marker, expected) in [
        ("0.0", 0),
        ("0e0", 0),
        ("1.0", 1),
        ("1e0", 1),
        ("1E+0", 1),
        ("2.0", 2),
        ("2e0", 2),
        ("1e1", 10),
    ] {
        assert_eq!(
            super::schema_version_of(Some(&json!(marker))),
            Some(expected),
            "{marker}"
        );
    }

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("settings.json");
    // A JSON -0.0 or a "-0.0"/"0.0" string is a legacy marker on disk: fields
    // stay compatible and the read paths report legacy, never current.
    for body in [
        r#"{"schema_version":-0.0,"email":"negzero@example.com","idle_lock_seconds":123}"#,
        r#"{"schema_version":"-0.0","email":"negzero@example.com","idle_lock_seconds":123}"#,
        r#"{"schema_version":"0.0","email":"negzero@example.com","idle_lock_seconds":123}"#,
    ] {
        std::fs::write(&path, body).unwrap();
        let loaded = Settings::parse_settings(body).unwrap();
        assert_eq!(loaded.schema_version, LEGACY_SCHEMA_VERSION, "{body}");
        assert_eq!(loaded.email, "negzero@example.com", "{body}");
        assert_eq!(loaded.idle_lock_seconds, 123, "{body}");
        assert_eq!(super::file_schema_version(&path), Some(0), "{body}");
        assert!(load_advisories(&path).is_empty(), "{body}");
    }

    // A finite in-range marker of 1 is compatible. The string spelling is
    // reported as legacy because only a JSON number is trusted as the marker,
    // but the raw value is still 1, so no write guard refuses the file.
    for marker in ["1.0", "1e0"] {
        let body = format!(
            r#"{{"schema_version":"{marker}","email":"one@example.com","idle_lock_seconds":123}}"#
        );
        std::fs::write(&path, &body).unwrap();
        let loaded = Settings::load_detailed(&path).unwrap();
        assert_eq!(loaded.schema_version, LEGACY_SCHEMA_VERSION, "{body}");
        assert_eq!(loaded.email, "one@example.com", "{body}");
        assert_eq!(loaded.idle_lock_seconds, 123, "{body}");
        assert_eq!(super::file_schema_version(&path), Some(1), "{body}");
        assert!(load_advisories(&path).is_empty(), "{body}");
    }

    // The same finite spellings above the current version stay future markers:
    // the whole file falls back to defaults while the raw marker is still read.
    for (marker, version) in [("2.0", 2), ("2e0", 2), ("1e1", 10)] {
        let body = format!(
            r#"{{"schema_version":"{marker}","email":"future@example.com","idle_lock_seconds":123}}"#
        );
        std::fs::write(&path, &body).unwrap();
        assert_eq!(
            Settings::load_detailed(&path).unwrap(),
            Settings::default(),
            "{body}"
        );
        assert_eq!(super::file_schema_version(&path), Some(version), "{body}");
        assert_eq!(Settings::load(&path), Settings::default(), "{body}");
    }
}

#[test]
fn finite_huge_float_schema_version_saturates_to_u64_max() {
    use serde_json::json;

    // `version_from_float` casts integral finite floats with `as u64`, which
    // saturates at u64::MAX (settings.rs:478-486). A very large but finite
    // marker must therefore stay on the future side of every guard, just like
    // infinity, instead of wrapping into a "compatible" small version.
    let huge = 1e300_f64;
    assert!(huge.is_finite());
    assert_eq!(super::version_from_float(huge), Some(u64::MAX));
    assert_eq!(super::schema_version_of(Some(&json!(huge))), Some(u64::MAX));
    // The string spelling reaches the same float helper after `parse::<u64>`
    // fails (settings.rs:497-511).
    assert_eq!(
        super::schema_version_of(Some(&json!("1e300"))),
        Some(u64::MAX)
    );

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("settings.json");
    let original = br#"{"schema_version":1e300,"email":"huge@example.com"}"#.to_vec();
    std::fs::write(&path, &original).unwrap();

    assert_eq!(super::file_schema_version(&path), Some(u64::MAX));
    assert_eq!(Settings::load_detailed(&path).unwrap(), Settings::default());
    // Both write paths refuse to replace a file whose marker they cannot
    // understand, so the saturated sentinel protects the original bytes.
    assert!(Settings::default().save(&path).is_err());
    let id = generate_device_id().unwrap();
    assert!(Settings::save_device_id_only(&path, &id).is_err());
    assert_eq!(std::fs::read(&path).unwrap(), original);
}

#[test]
fn save_guard_distinguishes_oversized_files_from_future_schema_files() {
    // `Settings::save` (settings.rs:930-943) guards only on `file_schema_version`.
    // An oversized file yields no marker, so it is replaced with the sanitized
    // struct; a future marker aborts with a distinct wording and leaves the
    // file byte-for-byte intact.
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("settings.json");
    let oversized = vec![b' '; MAX_SETTINGS_BYTES as usize + 1];
    std::fs::write(&path, &oversized).unwrap();
    assert_eq!(super::file_schema_version(&path), None);

    Settings {
        email: "replace@example.com".into(),
        ..Default::default()
    }
    .save(&path)
    .expect("an oversized file has no future marker and must be replaced");
    let loaded = Settings::load_detailed(&path).unwrap();
    assert_eq!(loaded.email, "replace@example.com");
    assert_eq!(loaded.schema_version, CURRENT_SCHEMA_VERSION);

    let future = br#"{"schema_version":999,"email":"keep@example.com"}"#.to_vec();
    std::fs::write(&path, &future).unwrap();
    assert_eq!(super::file_schema_version(&path), Some(999));
    let error = Settings::default().save(&path).unwrap_err();
    assert_eq!(
        error.to_string(),
        "設定ファイルのバージョン 999 は未対応のため上書きを中止しました",
        "{error}"
    );
    assert_eq!(std::fs::read(&path).unwrap(), future);
}

#[test]
fn bool_and_null_schema_markers_are_legacy() {
    use serde_json::json;

    // `schema_version_of` (settings.rs:497-511) has no arm for JSON booleans
    // or null, so both are "not a version marker" (None), never a future one.
    for raw in [json!(true), json!(false), json!(null)] {
        assert_eq!(super::schema_version_of(Some(&raw)), None, "{raw}");
    }

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("settings.json");
    for marker in ["true", "false", "null"] {
        std::fs::write(
            &path,
            format!(r#"{{"schema_version":{marker},"email":"marker@example.com","idle_lock_seconds":123}}"#),
        )
        .unwrap();

        // `well_typed` is false for a non-Number marker, so parse_settings
        // rewrites serde's default (CURRENT) to LEGACY (settings.rs:857-905).
        let loaded = Settings::load_detailed(&path).unwrap();
        assert_eq!(loaded.schema_version, LEGACY_SCHEMA_VERSION, "{marker}");
        assert_ne!(loaded.schema_version, CURRENT_SCHEMA_VERSION, "{marker}");
        // A legacy marker stays compatible: known fields are still honoured.
        assert_eq!(loaded.email, "marker@example.com", "{marker}");
        assert_eq!(loaded.idle_lock_seconds, 123, "{marker}");

        // No future-version advisory is raised for a bool/null marker, and
        // the write paths must not treat it as an unknown writer either.
        assert!(load_advisories(&path).is_empty(), "{marker}");
        assert_eq!(super::file_schema_version(&path), None, "{marker}");
        loaded.save(&path).unwrap();
        assert_eq!(
            Settings::load_detailed(&path).unwrap().schema_version,
            CURRENT_SCHEMA_VERSION,
            "{marker}"
        );
        let id = generate_device_id().unwrap();
        Settings::save_device_id_only(&path, &id).unwrap();
    }
}

#[test]
fn positive_schema_markers_beyond_u32_width_are_future_versions() {
    // `schema_version` is a u32 (settings.rs:120), but `schema_version_of`
    // reads the raw marker as u64/f64 (settings.rs:471-511). A positive
    // integer wider than u32 must therefore be classified as a future version
    // on every path, never downgraded to a "compatible" legacy marker.
    const BEYOND_U32: &str = "4294967296"; // u32::MAX + 1
    assert_eq!(
        super::schema_version_of(Some(&serde_json::json!(4_294_967_296u64))),
        Some(4_294_967_296)
    );
    assert_eq!(
        super::schema_version_of(Some(&serde_json::json!(BEYOND_U32))),
        Some(4_294_967_296)
    );

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("settings.json");
    for marker in [BEYOND_U32, "18446744073709551615"] {
        let original = format!(
            r#"{{"schema_version":{marker},"email":"wide@example.com","idle_lock_seconds":123}}"#
        );
        std::fs::write(&path, &original).unwrap();
        assert!(super::file_schema_version(&path).is_some());
        assert_eq!(Settings::load_detailed(&path).unwrap(), Settings::default());
        assert!(load_advisories(&path)
            .iter()
            .any(|notice| notice.contains("未対応")));
        assert!(Settings::default().save(&path).is_err());
        let id = generate_device_id().unwrap();
        assert!(Settings::save_device_id_only(&path, &id).is_err());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), original);
    }

    // A float wider than u32 but finite still saturates on the same side.
    assert_eq!(
        super::version_from_float(4_294_967_296.0),
        Some(4_294_967_296)
    );
}
