use super::*;

#[test]
fn load_advisories_reports_future_version_and_unknown_keys() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("settings.json");
    std::fs::write(
        &path,
        br#"{"schema_version":99,"email":"e@example.com","mystery_key":1}"#,
    )
    .unwrap();
    let notices = load_advisories(&path);
    assert!(
        notices.iter().any(|n| n.contains("バージョン 99")),
        "{notices:?}"
    );
    assert!(
        notices.iter().any(|n| n.contains("mystery_key")),
        "{notices:?}"
    );
}

#[test]
fn every_serialized_settings_field_is_in_the_known_key_list() {
    // `KNOWN` in `load_advisories` is maintained by hand next to `Settings`'s
    // serde fields (settings.rs:129-161, 424-435). A new field missing from that list
    // would be reported as an unknown key on every load, so pin the subset
    // relation through the public advisory output.
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("settings.json");
    let value = serde_json::to_value(Settings::default()).unwrap();
    std::fs::write(&path, serde_json::to_vec(&value).unwrap()).unwrap();

    let notices = load_advisories(&path);
    assert!(notices.is_empty(), "{notices:?}");
}

#[test]
fn load_advisories_is_empty_for_valid_or_oversized_files() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("settings.json");
    std::fs::write(&path, br#"{"schema_version":1,"email":"e@example.com"}"#).unwrap();
    assert!(load_advisories(&path).is_empty());
    let oversized = usize::try_from(MAX_SETTINGS_BYTES + 2).unwrap();
    std::fs::write(&path, vec![b' '; oversized]).unwrap();
    assert!(
        load_advisories(&path).is_empty(),
        "oversized files are skipped"
    );
}

#[test]
fn load_advisories_is_empty_when_the_file_cannot_be_read() {
    let dir = tempfile::tempdir().unwrap();

    // `File::open` on a directory succeeds but `read_to_end` fails with
    // EISDIR, which `read_bounded_settings_text` classifies as ReadFailed.
    // The advisory scan shares that reader and collapses the failure to
    // "no metadata" (settings.rs:409-412).
    assert!(load_advisories(dir.path()).is_empty());
    assert_eq!(super::file_schema_version(dir.path()), None);

    // Invalid UTF-8 is a ParseFailed path (undecodable content), not an I/O
    // failure. A file that cannot be decoded cannot yield top-level keys to
    // warn about, so the advisory result stays empty for either classification.
    let path = dir.path().join("settings.json");
    std::fs::write(&path, b"{\"email\":\"\xff\"}").unwrap();
    assert_eq!(
        Settings::load_detailed(&path).err(),
        Some(SettingsLoadError::ParseFailed)
    );
    assert!(load_advisories(&path).is_empty());
    assert_eq!(super::file_schema_version(&path), None);
}

#[test]
fn load_advisories_is_empty_for_syntactically_invalid_json() {
    // Valid UTF-8 but broken JSON is a ParseFailed for the full loader. The
    // advisory reader shares `read_settings_json` (settings.rs:433-436), so the
    // parse error collapses to "no metadata": no future-version or unknown-key
    // notice may be fabricated from a file that never parsed.
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("settings.json");
    for body in [
        br#"{"schema_version":99,"mystery_key":"#.as_slice(),
        br#"{"schema_version":99,}"#.as_slice(),
        br#"{"email":"e@example.com" "#.as_slice(),
    ] {
        std::fs::write(&path, body).unwrap();
        assert_eq!(
            Settings::load_detailed(&path).err(),
            Some(SettingsLoadError::ParseFailed),
            "body {body:?} must be classified as a parse failure"
        );
        assert!(load_advisories(&path).is_empty(), "body {body:?}");
        assert_eq!(super::file_schema_version(&path), None, "body {body:?}");
    }
}

#[test]
fn wrong_typed_nested_leaf_recovers_without_a_nested_advisory() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("settings.json");
    // One bad leaf in each nested object must fall back to that field's
    // default while its correctly typed siblings survive
    // (settings.rs:547-581, 872-889). Advisory scanning only inspects
    // top-level keys, so the recovery stays silent.
    std::fs::write(
        &path,
        br#"{
            "schema_version": 1,
            "email": "nested@example.com",
            "password_generator": {"length": "long", "lowercase": false, "uppercase": true},
            "passphrase_generator": {"words": 6, "separator": 7, "capitalize": false},
            "thresholds": {"weak_bits": "oops", "stale_days": 90}
        }"#,
    )
    .unwrap();

    let defaults = Settings::default();
    let loaded = Settings::load_detailed(&path).unwrap();
    assert_eq!(loaded.schema_version, CURRENT_SCHEMA_VERSION);
    assert_eq!(loaded.email, "nested@example.com");

    assert_eq!(
        loaded.password_generator.length,
        defaults.password_generator.length
    );
    assert!(
        !loaded.password_generator.lowercase,
        "valid sibling survives"
    );
    assert!(
        loaded.password_generator.uppercase,
        "valid sibling survives"
    );

    assert_eq!(loaded.passphrase_generator.words, 6);
    assert_eq!(
        loaded.passphrase_generator.separator,
        defaults.passphrase_generator.separator
    );
    assert!(!loaded.passphrase_generator.capitalize);

    assert_eq!(loaded.thresholds.weak_bits, defaults.thresholds.weak_bits);
    assert_eq!(loaded.thresholds.stale_days, 90);
    assert!(
        load_advisories(&path).is_empty(),
        "{:?}",
        load_advisories(&path)
    );
}

#[test]
fn load_advisories_warns_about_string_and_float_future_versions() {
    for (body, expected_version) in [
        (
            br#"{"schema_version":"999","email":"e@example.com"}"#.as_slice(),
            "999",
        ),
        (
            br#"{"schema_version":99.0,"email":"e@example.com"}"#.as_slice(),
            "99",
        ),
        (
            br#"{"schema_version":2e3,"email":"e@example.com"}"#.as_slice(),
            "2000",
        ),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("settings.json");
        std::fs::write(&path, body).unwrap();

        // The advisory must agree with `load_detailed`, which discards all
        // schema-governed fields for such a file.
        assert_eq!(Settings::load_detailed(&path).unwrap(), Settings::default());
        let notices = load_advisories(&path);
        assert!(
            notices
                .iter()
                .any(|notice| notice.contains("未対応") && notice.contains(expected_version)),
            "{body:?}: {notices:?}"
        );
    }
}

#[test]
fn load_advisories_skips_an_oversized_file_even_with_a_future_marker() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("settings.json");
    // The marker is right at the start, but the file is one byte past the cap:
    // the advisory pass must not parse it (settings.rs:383-401).
    let mut body = br#"{"schema_version":999,"email":"e@example.com"}"#.to_vec();
    body.resize(MAX_SETTINGS_BYTES as usize + 1, b' ');
    std::fs::write(&path, &body).unwrap();

    assert!(load_advisories(&path).is_empty());
}

#[test]
fn load_advisories_ignores_unknown_keys_nested_in_known_objects() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("settings.json");
    // Only top-level keys are inspected (settings.rs:440-448): an
    // unknown key inside a known object is left to the per-field tolerance.
    std::fs::write(
        &path,
        br#"{
            "schema_version": 1,
            "password_generator": {"length": 20, "nested_unknown": true},
            "thresholds": {"weak_bits": 80, "mystery_nested": "x"}
        }"#,
    )
    .unwrap();
    let notices = load_advisories(&path);
    assert!(notices.is_empty(), "nested keys must not warn: {notices:?}");
    let loaded = Settings::load_detailed(&path).unwrap();
    assert_eq!(loaded.password_generator.length, 20);
    assert_eq!(loaded.thresholds.weak_bits, 80);

    // A top-level unknown key is still reported, so nested tolerance is a
    // deliberate boundary rather than a blanket silence.
    std::fs::write(
        &path,
        br#"{"thresholds": {"mystery_nested": 1}, "top_unknown": 2}"#,
    )
    .unwrap();
    let notices = load_advisories(&path);
    assert!(
        notices.iter().any(|notice| notice.contains("top_unknown")),
        "{notices:?}"
    );
    assert!(
        !notices
            .iter()
            .any(|notice| notice.contains("mystery_nested")),
        "{notices:?}"
    );
}

#[test]
fn load_advisories_is_empty_for_non_object_and_missing_files() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("settings.json");

    // A missing file has no metadata to report; `read_bounded_settings_text`
    // maps NotFound to a plain `None` for the advisory/marker readers.
    assert!(load_advisories(&path).is_empty());
    assert_eq!(super::file_schema_version(&path), None);

    // A JSON document that is not an object has no top-level keys at all, so
    // neither the version nor the unknown-key check can fire.
    for body in [
        br#"[]"#.as_slice(),
        br#""just a string""#.as_slice(),
        br#"null"#.as_slice(),
        br#"42"#.as_slice(),
        br#"true"#.as_slice(),
    ] {
        std::fs::write(&path, body).unwrap();
        assert!(load_advisories(&path).is_empty(), "body {body:?}");
        assert_eq!(super::file_schema_version(&path), None, "body {body:?}");
    }

    // An empty object parses, but with no schema_version marker it carries no
    // advisory either; the full loader still accepts it as a legacy file.
    std::fs::write(&path, br#"{}"#).unwrap();
    assert!(load_advisories(&path).is_empty());
    assert_eq!(
        Settings::load_detailed(&path).unwrap().schema_version,
        LEGACY_SCHEMA_VERSION
    );
}

#[test]
fn load_advisories_messages_match_exactly() {
    // The two advisory strings are user-facing status text (settings.rs:449-468).
    // Pin them verbatim: a `contains` check would let a wording regression or
    // a missing key list slip through unnoticed.
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("settings.json");
    std::fs::write(
        &path,
        br#"{"schema_version":99,"mystery_key":1,"another_key":2}"#,
    )
    .unwrap();

    assert_eq!(
        load_advisories(&path),
        vec![
            "設定ファイルのバージョン 99 は未対応です。既定値で起動します".to_string(),
            "未知の設定キーは無視されます: mystery_key, another_key".to_string(),
        ]
    );

    // A current file with only known keys produces no notice at all.
    std::fs::write(&path, br#"{"schema_version":1,"email":"e@example.com"}"#).unwrap();
    assert_eq!(load_advisories(&path), Vec::<String>::new());
}

#[test]
fn every_known_key_maps_to_a_real_settings_field() {
    // The reverse of `every_serialized_settings_field_is_in_the_known_key_list`:
    // KNOWN is pub(crate) (settings.rs:414-435), so read the live list instead
    // of a hand-copied mirror that could drift from the production constant.
    // Otherwise a hand-written file containing only valid fields would produce
    // a spurious "unknown key" advisory.
    let defaults = serde_json::to_value(Settings::default()).unwrap();
    let defaults = defaults
        .as_object()
        .expect("Settings serializes to a JSON object");
    let mut object = serde_json::Map::new();
    for key in KNOWN {
        let key = *key;
        assert!(
            defaults.contains_key(key),
            "KNOWN entry is not a Settings field: {key}"
        );
        object.insert(
            key.to_string(),
            defaults.get(key).expect("checked above").clone(),
        );
    }

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("settings.json");
    std::fs::write(
        &path,
        serde_json::to_vec(&serde_json::Value::Object(object)).unwrap(),
    )
    .unwrap();
    assert!(
        load_advisories(&path).is_empty(),
        "{:?}",
        load_advisories(&path)
    );

    // A key outside the list still gets the advisory, so the clean result
    // above comes from membership in KNOWN, not from a silent scanner.
    let mut with_unknown = serde_json::to_value(Settings::default()).unwrap();
    with_unknown["not_a_settings_field"] = serde_json::json!(1);
    std::fs::write(&path, serde_json::to_vec(&with_unknown).unwrap()).unwrap();
    assert!(load_advisories(&path)
        .iter()
        .any(|notice| notice.contains("not_a_settings_field")));
}

#[test]
fn load_advisories_warns_about_padded_numeric_string_future_versions() {
    // `schema_version_of` trims a string marker before parsing it
    // (settings.rs:526-534), so a future version padded with whitespace must
    // still produce the advisory -- with the trimmed number rendered -- rather
    // than being silently treated as a legacy/current file. Serialize through
    // serde_json so the tab/newline cases are valid JSON string escapes.
    let future = CURRENT_SCHEMA_VERSION + 1;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("settings.json");
    for marker in [format!("  {future}  "), format!("\t{future}\n")] {
        let body = serde_json::json!({
            "schema_version": marker,
            "email": "e@example.com",
        });
        std::fs::write(&path, serde_json::to_vec(&body).unwrap()).unwrap();
        assert_eq!(
            load_advisories(&path),
            vec![format!(
                "設定ファイルのバージョン {future} は未対応です。既定値で起動します"
            )],
            "{marker:?}"
        );
    }

    // A padded current version is not future: no advisory is emitted.
    let current = format!("  {CURRENT_SCHEMA_VERSION}  ");
    let body = serde_json::json!({
        "schema_version": current,
        "email": "e@example.com",
    });
    std::fs::write(&path, serde_json::to_vec(&body).unwrap()).unwrap();
    assert!(load_advisories(&path).is_empty(), "{current:?}");
}
