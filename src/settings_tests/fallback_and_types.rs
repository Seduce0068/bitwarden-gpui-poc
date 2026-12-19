use super::*;

// --- Robustness regressions: nested defaults, per-field fallback, size cap ---

#[test]
fn missing_nested_objects_keep_top_level_fields() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("settings.json");
    std::fs::write(
        &path,
        br#"{"email":"bob@example.com","idle_lock_seconds":120}"#,
    )
    .unwrap();
    let loaded = Settings::load_detailed(&path).unwrap();
    let defaults = Settings::default();

    assert_eq!(loaded.email, "bob@example.com");
    assert_eq!(loaded.idle_lock_seconds, 120);
    assert_eq!(loaded.server_url, defaults.server_url);
    assert_eq!(loaded.password_generator, defaults.password_generator);
    assert_eq!(loaded.passphrase_generator, defaults.passphrase_generator);
    assert_eq!(loaded.thresholds, defaults.thresholds);
    let _ = std::fs::remove_file(&path);
}

#[test]
fn partial_nested_objects_fill_only_missing_fields() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("settings.json");
    std::fs::write(
        &path,
        br#"{"server_url":"https://custom.example",
             "password_generator":{"length":32},
             "passphrase_generator":{"words":6},
             "thresholds":{"stale_days":30},
             "idle_lock_seconds":600}"#,
    )
    .unwrap();
    let loaded = Settings::load_detailed(&path).unwrap();
    let defaults = Settings::default();

    assert_eq!(loaded.server_url, "https://custom.example");
    assert_eq!(loaded.email, "");
    assert_eq!(loaded.idle_lock_seconds, 600);
    assert_eq!(loaded.password_generator.length, 32);
    assert!(
        loaded.password_generator.lowercase,
        "sibling uses its default"
    );
    assert_eq!(loaded.passphrase_generator.words, 6);
    assert_eq!(loaded.passphrase_generator.separator, "-");
    assert_eq!(loaded.thresholds.stale_days, 30);
    assert_eq!(loaded.thresholds.weak_bits, defaults.thresholds.weak_bits);
    let _ = std::fs::remove_file(&path);
}

#[test]
fn wrong_typed_fields_fall_back_without_discarding_siblings() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("settings.json");
    std::fs::write(
        &path,
        br#"{"server_url":"https://typed.example",
             "email":42,
             "password_generator":{"length":"long","lowercase":false,"symbols":true},
             "passphrase_generator":{"words":6,"separator":7},
             "thresholds":{"weak_bits":"oops","stale_days":90},
             "idle_lock_seconds":600}"#,
    )
    .unwrap();
    let loaded = Settings::load_detailed(&path).unwrap();
    let defaults = Settings::default();

    assert_eq!(loaded.server_url, "https://typed.example");
    assert_eq!(loaded.email, "", "wrong top-level type falls back");
    assert_eq!(
        loaded.password_generator.length,
        defaults.password_generator.length
    );
    assert!(
        !loaded.password_generator.lowercase,
        "valid sibling survives"
    );
    assert!(loaded.password_generator.symbols, "valid sibling survives");
    assert!(
        loaded.password_generator.uppercase,
        "missing field uses default"
    );
    assert_eq!(loaded.passphrase_generator.words, 6);
    assert_eq!(loaded.passphrase_generator.separator, "-");
    assert!(loaded.passphrase_generator.capitalize);
    assert_eq!(loaded.thresholds.weak_bits, defaults.thresholds.weak_bits);
    assert_eq!(loaded.thresholds.stale_days, 90);
    assert_eq!(loaded.idle_lock_seconds, 600);
    let _ = std::fs::remove_file(&path);
}

#[test]
fn server_url_type_mismatch_falls_back_per_field_without_discarding_siblings() {
    use serde_json::json;

    // `wrong_typed_fields_fall_back_without_discarding_siblings` pins the
    // reverse case (a bad `email` beside a good URL). Here the URL itself has
    // the wrong JSON type: `tolerant_struct` (settings.rs:564-605) must replace
    // only that field with `Settings::default().server_url` and keep every
    // correctly typed sibling. Each JSON tag is covered, including a number
    // that no serde coercion can turn into a `String`.
    let defaults = Settings::default();
    for bad in [
        json!(null),
        json!(42),
        json!(1.5),
        json!(true),
        json!(["https://array.example"]),
        json!({"url": "https://object.example"}),
    ] {
        let input = json!({
            "schema_version": CURRENT_SCHEMA_VERSION,
            "server_url": bad,
            "email": "keep@example.com",
            "idle_lock_seconds": 600,
            "login_timeout_seconds": 45,
            "password_generator": {"length": 32},
            "thresholds": {"weak_bits": 60, "stale_days": 30},
        });
        let loaded = Settings::parse_settings(&input.to_string()).unwrap();
        assert_eq!(loaded.server_url, defaults.server_url, "bad url: {bad}");
        assert_eq!(loaded.email, "keep@example.com", "bad url: {bad}");
        assert_eq!(loaded.idle_lock_seconds, 600, "bad url: {bad}");
        assert_eq!(loaded.login_timeout_seconds, 45, "bad url: {bad}");
        assert_eq!(loaded.password_generator.length, 32, "bad url: {bad}");
        assert!(loaded.password_generator.lowercase, "bad url: {bad}");
        assert_eq!(loaded.thresholds.weak_bits, 60, "bad url: {bad}");
        assert_eq!(loaded.thresholds.stale_days, 30, "bad url: {bad}");
        assert_eq!(
            loaded.schema_version, CURRENT_SCHEMA_VERSION,
            "bad url: {bad}"
        );
    }

    // The same fallback holds on the real file-load path, after `sanitized()`.
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("settings.json");
    std::fs::write(
        &path,
        br#"{"schema_version":1,"server_url":123,"email":"file@example.com","thresholds":{"stale_days":90}}"#,
    )
    .unwrap();
    let loaded = Settings::load_detailed(&path).unwrap();
    assert_eq!(loaded.server_url, defaults.server_url);
    assert_eq!(loaded.email, "file@example.com");
    assert_eq!(loaded.thresholds.stale_days, 90);
    let _ = std::fs::remove_file(&path);
}

#[test]
fn tolerant_struct_returns_defaults_for_non_object_input() {
    // The per-field fallback only makes sense for a JSON object. If the
    // initial deserialization fails because the value is a scalar or an array,
    // `tolerant_struct` returns T::default() without attempting a field walk
    // (settings.rs:547-556).
    for input in [
        serde_json::Value::Null,
        serde_json::Value::Bool(true),
        serde_json::Value::Number(serde_json::Number::from(42)),
        serde_json::Value::String("email".to_string()),
        serde_json::Value::Array(Vec::new()),
        serde_json::Value::Array(vec![serde_json::json!({"email": "a@example.com"})]),
    ] {
        let restored: Settings = super::tolerant_struct(input.clone());
        assert_eq!(restored, Settings::default(), "input {input:?}");
    }
}

#[test]
fn non_object_nested_values_fall_back_per_field_without_discarding_siblings() {
    // `parse_settings` offers each nested field to `tolerant_struct`, which
    // returns `T::default()` when the value is not a JSON object
    // (settings.rs:547-556). That repair is per field: correctly typed
    // top-level siblings must still survive alongside the three defaults.
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("settings.json");
    std::fs::write(
        &path,
        br#"{
            "schema_version": 1,
            "email": "shape@example.com",
            "server_url": "https://shape.example",
            "password_generator": 42,
            "passphrase_generator": ["not", "an", "object"],
            "thresholds": "oops",
            "idle_lock_seconds": 600
        }"#,
    )
    .unwrap();

    let loaded = Settings::load_detailed(&path).unwrap();
    let defaults = Settings::default();

    assert_eq!(loaded.schema_version, CURRENT_SCHEMA_VERSION);
    assert_eq!(loaded.email, "shape@example.com");
    assert_eq!(loaded.server_url, "https://shape.example");
    assert_eq!(loaded.idle_lock_seconds, 600);

    assert_eq!(loaded.password_generator, defaults.password_generator);
    assert_eq!(loaded.passphrase_generator, defaults.passphrase_generator);
    assert_eq!(loaded.thresholds, defaults.thresholds);

    // The sibling test on a *bad leaf inside* an object must keep working: a
    // non-object field replaces only that nested struct, not the whole file.
    std::fs::write(
        &path,
        br#"{
            "schema_version": 1,
            "email": "leaf@example.com",
            "password_generator": {"length": 24, "lowercase": false},
            "thresholds": "oops"
        }"#,
    )
    .unwrap();
    let mixed = Settings::load_detailed(&path).unwrap();
    assert_eq!(mixed.email, "leaf@example.com");
    assert_eq!(mixed.password_generator.length, 24);
    assert!(!mixed.password_generator.lowercase);
    assert_eq!(mixed.thresholds, defaults.thresholds);
    let _ = std::fs::remove_file(&path);
}

#[test]
fn same_json_type_covers_all_six_tags_and_rejects_cross_tag_pairs() {
    use serde_json::json;

    // `same_json_type` (settings.rs:528-538) guards the per-field fallback in
    // `tolerant_struct`: only a value sharing its default's JSON tag may be
    // trial-parsed. Pin all six positive arms, including two numbers of
    // different widths (they share the tag; the trial parse rejects overflow).
    let same_tag = [
        (json!(null), json!(null)),
        (json!(true), json!(false)),
        (json!(1), json!(2)),
        (json!(1.5), json!(4_000_000_000u64)),
        (json!("left"), json!("right")),
        (json!([1]), json!(["two"])),
        (json!({"a": 1}), json!({"b": "two"})),
    ];
    for (left, right) in &same_tag {
        assert!(super::same_json_type(left, right), "{left} vs {right}");
    }

    // One representative per tag: every mismatched pair must be rejected.
    // The tags are distinct, so agreement is exactly the diagonal.
    let representatives = [
        json!(null),
        json!(true),
        json!(42),
        json!("text"),
        json!([]),
        json!({}),
    ];
    for (left_index, left) in representatives.iter().enumerate() {
        for (right_index, right) in representatives.iter().enumerate() {
            assert_eq!(
                super::same_json_type(left, right),
                left_index == right_index,
                "{left} vs {right}"
            );
        }
    }
}

#[test]
fn tolerant_struct_rejects_same_type_numeric_overflow_per_field() {
    use serde_json::json;

    let defaults = Settings::default();

    // An out-of-range number still shares its default's JSON *number* tag, so
    // `same_json_type` admits it; only the trial parse inside
    // `tolerant_struct` (settings.rs:595-602) rejects it. The bad field keeps
    // its default while a correctly typed sibling survives.
    let repaired: crate::health::Thresholds = super::tolerant_struct(json!({
        "weak_bits": 4_294_967_296u64, // u32::MAX + 1
        "stale_days": 30,
    }));
    assert_eq!(repaired.weak_bits, defaults.thresholds.weak_bits);
    assert_eq!(repaired.stale_days, 30);

    let overflowing: serde_json::Value =
        serde_json::from_str(r#"{"weak_bits":60,"stale_days":9223372036854775808}"#).unwrap();
    let repaired: crate::health::Thresholds = super::tolerant_struct(overflowing);
    assert_eq!(repaired.weak_bits, 60);
    assert_eq!(repaired.stale_days, defaults.thresholds.stale_days);

    // The same rule on the real parse path: nested u32/i64 fields and two
    // top-level u64 fields overflow, but none of them discards a good sibling.
    // The `.0` spelling is deliberately a JSON number (same tag as the
    // default) whose value is past usize/u64, not a wrong-type string.
    let parsed = Settings::parse_settings(
        r#"{
            "schema_version": 1,
            "email": "overflow@example.com",
            "server_url": "https://overflow.example",
            "password_generator": {
                "length": 18446744073709551616.0,
                "lowercase": false
            },
            "passphrase_generator": {"words": 6},
            "thresholds": {"weak_bits": 4294967296, "stale_days": 90},
            "idle_lock_seconds": 18446744073709551616.0,
            "login_timeout_seconds": 45
        }"#,
    )
    .unwrap();

    assert_eq!(parsed.email, "overflow@example.com");
    assert_eq!(parsed.server_url, "https://overflow.example");
    assert_eq!(parsed.schema_version, CURRENT_SCHEMA_VERSION);
    assert_eq!(
        parsed.password_generator.length,
        defaults.password_generator.length
    );
    assert!(
        !parsed.password_generator.lowercase,
        "valid sibling survives"
    );
    assert_eq!(parsed.passphrase_generator.words, 6);
    assert_eq!(parsed.thresholds.weak_bits, defaults.thresholds.weak_bits);
    assert_eq!(parsed.thresholds.stale_days, 90);
    assert_eq!(parsed.idle_lock_seconds, defaults.idle_lock_seconds);
    assert_eq!(parsed.login_timeout_seconds, 45);
}

#[test]
fn top_level_u64_fields_fall_back_per_field_on_type_mismatch() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("settings.json");
    // `idle_lock_seconds`, `login_timeout_seconds` and
    // `clipboard_restore_seconds` are u64. One wrong JSON type used to make
    // serde reject the whole struct; `tolerant_struct` must keep each bad
    // field's default while correctly typed siblings survive
    // (settings.rs:540-581, 889-906).
    std::fs::write(
        &path,
        br#"{
            "schema_version": 1,
            "email": "u64@example.com",
            "server_url": "https://u64.example",
            "idle_lock_seconds": "600",
            "login_timeout_seconds": true,
            "clipboard_restore_seconds": null,
            "thresholds": {"weak_bits": 90, "stale_days": 30}
        }"#,
    )
    .unwrap();
    let loaded = Settings::load_detailed(&path).unwrap();
    let defaults = Settings::default();

    assert_eq!(loaded.schema_version, CURRENT_SCHEMA_VERSION);
    assert_eq!(loaded.email, "u64@example.com");
    assert_eq!(loaded.server_url, "https://u64.example");
    assert_eq!(loaded.idle_lock_seconds, defaults.idle_lock_seconds);
    assert_eq!(loaded.login_timeout_seconds, defaults.login_timeout_seconds);
    assert_eq!(
        loaded.clipboard_restore_seconds,
        defaults.clipboard_restore_seconds
    );
    // Siblings of a different type tag are kept, both nested and top level.
    assert_eq!(loaded.thresholds.weak_bits, 90);
    assert_eq!(loaded.thresholds.stale_days, 30);
}

#[test]
fn top_level_u64_fields_keep_valid_siblings_and_reject_fractional_numbers() {
    let defaults = Settings::default();

    // One valid u64, one fractional number (same JSON number tag but not a
    // u64, rejected by the trial parse) and one u64::MAX that serde accepts
    // but `sanitized()` clamps. The mismatch must not discard the good field.
    let parsed = Settings::parse_settings(
        r#"{
            "schema_version": 1,
            "email": "mixed@example.com",
            "idle_lock_seconds": 600,
            "login_timeout_seconds": 12.5,
            "clipboard_restore_seconds": 18446744073709551615
        }"#,
    )
    .unwrap();
    assert_eq!(parsed.email, "mixed@example.com");
    assert_eq!(parsed.idle_lock_seconds, 600);
    assert_eq!(parsed.login_timeout_seconds, defaults.login_timeout_seconds);
    // u64::MAX is a valid u64, so tolerance keeps it; the clamp is a later,
    // separate step that runs on load(), not inside parse_settings().
    assert_eq!(parsed.clipboard_restore_seconds, u64::MAX);
    assert_eq!(
        parsed.sanitized().clipboard_restore_seconds,
        crate::limits::MAX_CLIPBOARD_RESTORE_SECONDS
    );
}

#[test]
fn save_discards_unknown_top_level_and_nested_keys() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("settings.json");
    // The loader only warns about unknown keys (`load_advisories`); `save`
    // serializes the typed `Settings` struct, so none of them may be written
    // back -- at the top level or inside a known nested object.
    std::fs::write(
        &path,
        br#"{
            "schema_version": 1,
            "email": "keep@example.com",
            "unknown_top": "DROP_TOP_VALUE",
            "password_generator": {"length": 24, "unknown_nested": "DROP_NESTED_VALUE"},
            "thresholds": {"weak_bits": 70, "mystery_nested": "DROP_MYSTERY_VALUE"}
        }"#,
    )
    .unwrap();

    let loaded = Settings::load_detailed(&path).unwrap();
    assert_eq!(loaded.email, "keep@example.com");
    assert!(load_advisories(&path)
        .iter()
        .any(|notice| notice.contains("unknown_top")));
    loaded.save(&path).unwrap();

    let raw = std::fs::read_to_string(&path).unwrap();
    for dropped in [
        "unknown_top",
        "DROP_TOP_VALUE",
        "unknown_nested",
        "DROP_NESTED_VALUE",
        "mystery_nested",
        "DROP_MYSTERY_VALUE",
    ] {
        assert!(
            !raw.contains(dropped),
            "unknown key survived save: {dropped}: {raw}"
        );
    }
    // The advisory pass is silent after the rewrite, and known values survive.
    assert!(
        load_advisories(&path).is_empty(),
        "{:?}",
        load_advisories(&path)
    );
    let reloaded = Settings::load_detailed(&path).unwrap();
    assert_eq!(reloaded.email, "keep@example.com");
    assert_eq!(reloaded.password_generator.length, 24);
    assert_eq!(reloaded.thresholds.weak_bits, 70);
    assert_eq!(reloaded.schema_version, CURRENT_SCHEMA_VERSION);
}
