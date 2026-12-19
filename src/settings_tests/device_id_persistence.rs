use super::*;

#[test]
fn malformed_device_ids_are_not_reused() {
    let valid = generate_device_id().unwrap();
    assert!(!is_valid_device_id(""));
    assert!(!is_valid_device_id("bitwarden-gpui-poc-install"));
    assert!(!is_valid_device_id(&valid.replace('-', "")));
    assert!(!is_valid_device_id(&valid[..35]));

    let mut wrong_version = valid.clone().into_bytes();
    wrong_version[14] = b'5';
    assert!(!is_valid_device_id(
        std::str::from_utf8(&wrong_version).unwrap()
    ));

    let mut wrong_variant = valid.into_bytes();
    wrong_variant[19] = b'c';
    assert!(!is_valid_device_id(
        std::str::from_utf8(&wrong_variant).unwrap()
    ));
}

#[test]
fn device_id_is_generated_once_and_reused_on_resync() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("settings.json");
    let mut settings = Settings::default();
    assert!(settings.device_id.is_empty());

    // First sync: generate and persist.
    let first = settings.ensure_device_id(Some(&path)).unwrap().to_string();
    assert!(is_valid_device_id(&first));
    assert_eq!(Settings::load(&path).device_id, first);

    // Resync in the same session must not rotate the identifier.
    let again = settings.ensure_device_id(Some(&path)).unwrap().to_string();
    assert_eq!(again, first);

    // Resync after a restart loads the persisted value and keeps it.
    let mut restarted = Settings::load(&path);
    let after_restart = restarted.ensure_device_id(Some(&path)).unwrap().to_string();
    assert_eq!(after_restart, first);
    assert_eq!(Settings::load(&path).device_id, first);
}

#[test]
fn malformed_stored_device_id_is_replaced_on_next_sync() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("settings.json");
    // Write the legacy value as raw JSON: `Settings::save` calls `sanitized()`
    // (settings.rs:930-943) and would clear the id *before* writing, so it
    // cannot exercise the read-time sanitization under test here. Every other
    // field falls back to its serde default, which is exactly the shape of a
    // hand-edited or older settings file.
    let raw = br#"{"schema_version":1,"device_id":"bitwarden-gpui-poc-install"}"#;
    std::fs::write(&path, raw).unwrap();
    assert!(
        std::fs::read_to_string(&path)
            .unwrap()
            .contains("bitwarden-gpui-poc-install"),
        "the malformed value must really be on disk before load"
    );

    let mut loaded = Settings::load(&path);
    assert!(
        loaded.device_id.is_empty(),
        "sanitized() must clear the old hardcoded value on load"
    );
    let fresh = loaded.ensure_device_id(Some(&path)).unwrap().to_string();
    assert!(is_valid_device_id(&fresh));
    assert_ne!(fresh, "bitwarden-gpui-poc-install");
    assert_eq!(Settings::load(&path).device_id, fresh);
}

#[test]
fn device_id_save_failure_is_reported_and_retried() {
    let dir = tempfile::tempdir().unwrap();
    let mut settings = Settings::default();

    // A directory path cannot be replaced by the settings file.
    let error = settings.ensure_device_id(Some(dir.path())).unwrap_err();
    assert!(
        error
            .to_string()
            .contains("デバイス ID を保存できませんでした"),
        "{error}"
    );
    assert!(
        settings.device_id.is_empty(),
        "an identifier that was never persisted must not be reused"
    );
    assert!(
        std::error::Error::source(&error).is_some(),
        "the original io error must stay reachable through the cause chain"
    );

    // Once the target is writable the next call generates and persists a new id.
    let path = dir.path().join("settings.json");
    let id = settings.ensure_device_id(Some(&path)).unwrap().to_string();
    assert!(is_valid_device_id(&id));
    assert_eq!(Settings::load(&path).device_id, id);
}

#[test]
fn save_device_id_only_aborts_on_a_read_failed_file() {
    let dir = tempfile::tempdir().unwrap();
    // A directory cannot be read as a settings file: File::open succeeds but
    // read_to_end fails with EISDIR, which `read_bounded_settings_text`
    // classifies as ReadFailed (settings.rs:383-401). No other load failure
    // (malformed / oversized) is accepted on the id-only write path.
    let path = dir.path();
    let id = generate_device_id().unwrap();
    let error = Settings::save_device_id_only(path, &id).unwrap_err();
    let text = error.to_string();
    assert!(text.contains("中止"), "{text}");
    assert!(text.contains("ReadFailed"), "{text}");
    // The id-only path aborts instead of falling back to defaults, so the
    // promise of "default values" must not appear in its error text.
    assert!(!text.contains("既定値"), "{text}");
    assert_eq!(
        std::fs::read_dir(path).unwrap().count(),
        0,
        "nothing was written"
    );
}

#[test]
#[cfg(unix)]
fn save_device_id_only_reports_a_failed_final_write() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("settings.json");
    let original = br#"{"schema_version":1,"email":"keep@example.com"}"#;
    std::fs::write(&path, original).unwrap();

    // Reading and parsing still succeed; a read-only parent stops the final
    // `write_private` (settings.rs:798) before it can create its temporary
    // file (private_file.rs:47). This isolates the write failure from the
    // read/parse abort cases above.
    let mut perms = std::fs::metadata(dir.path()).unwrap().permissions();
    perms.set_mode(0o500);
    std::fs::set_permissions(dir.path(), perms).unwrap();

    let id = generate_device_id().unwrap();
    let error = Settings::save_device_id_only(&path, &id).unwrap_err();

    // Restore write access before asserting so TempDir can clean up.
    let mut perms = std::fs::metadata(dir.path()).unwrap().permissions();
    perms.set_mode(0o700);
    std::fs::set_permissions(dir.path(), perms).unwrap();

    assert_eq!(
        error.kind(),
        std::io::ErrorKind::PermissionDenied,
        "{error:?}"
    );
    assert_eq!(
        std::fs::read(&path).unwrap(),
        original.as_slice(),
        "a failed write must leave the existing file byte-for-byte intact"
    );
}

#[test]
fn save_device_id_only_preserves_other_on_disk_fields() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("settings.json");
    // A legacy file (no schema marker) exercises both preservation of its
    // fields and the current-version stamping done by the id-only path.
    std::fs::write(
        &path,
        br#"{"email":"keep@example.com","server_url":"https://vault.example.com"}"#,
    )
    .unwrap();

    let id = generate_device_id().unwrap();
    Settings::save_device_id_only(&path, &id).unwrap();

    let loaded = Settings::load_detailed(&path).unwrap();
    assert_eq!(loaded.device_id, id);
    assert_eq!(loaded.email, "keep@example.com");
    assert_eq!(loaded.server_url, "https://vault.example.com");
    assert_eq!(loaded.schema_version, CURRENT_SCHEMA_VERSION);
}

#[test]
fn save_device_id_only_preserves_nested_settings() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("settings.json");
    // The id-only path re-reads the file and stamps the schema before writing
    // (settings.rs:775-799). Nested objects must survive that read-modify-write
    // just like the flat fields; only `device_id` and `schema_version` change.
    std::fs::write(
        &path,
        br#"{
            "email": "keep@example.com",
            "password_generator": {
                "length": 42, "lowercase": true, "uppercase": false,
                "digits": true, "symbols": false, "avoid_ambiguous": true
            },
            "passphrase_generator": {
                "words": 6, "separator": "_", "capitalize": false, "include_number": true
            },
            "thresholds": {"weak_bits": 70, "stale_days": 30},
            "idle_lock_seconds": 123
        }"#,
    )
    .unwrap();

    let id = generate_device_id().unwrap();
    Settings::save_device_id_only(&path, &id).unwrap();

    let loaded = Settings::load_detailed(&path).unwrap();
    assert_eq!(loaded.device_id, id);
    assert_eq!(loaded.schema_version, CURRENT_SCHEMA_VERSION);
    assert_eq!(loaded.password_generator.length, 42);
    assert!(!loaded.password_generator.uppercase);
    assert!(loaded.password_generator.avoid_ambiguous);
    assert_eq!(loaded.passphrase_generator.words, 6);
    assert_eq!(loaded.passphrase_generator.separator, "_");
    assert!(!loaded.passphrase_generator.capitalize);
    assert!(loaded.passphrase_generator.include_number);
    assert_eq!(loaded.thresholds.weak_bits, 70);
    assert_eq!(loaded.thresholds.stale_days, 30);
    assert_eq!(loaded.idle_lock_seconds, 123);
}

#[test]
fn save_device_id_only_creates_a_file_when_none_exists() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("settings.json");
    let id = generate_device_id().unwrap();

    Settings::save_device_id_only(&path, &id).unwrap();

    let loaded = Settings::load_detailed(&path).unwrap();
    assert_eq!(loaded.device_id, id);
    assert_eq!(loaded.email, "");
    assert_eq!(loaded.schema_version, CURRENT_SCHEMA_VERSION);
}

#[test]
fn save_device_id_only_stores_an_invalid_id_verbatim() {
    // Known constraint pinned by this test: the id-only writer does not call
    // `is_valid_device_id` (settings.rs:775-799). Only the reuse/sanitize paths
    // reject a malformed value, so a direct caller can persist one unchanged.
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("settings.json");
    let invalid = "not-a-canonical-v4-uuid";

    assert!(!is_valid_device_id(invalid), "the fixture must be invalid");
    Settings::save_device_id_only(&path, invalid).unwrap();

    // The writer stores the id verbatim; the *reader* sanitizes it, so the
    // raw JSON is the place to observe the writer's contract.
    let raw = std::fs::read_to_string(&path).unwrap();
    assert!(raw.contains(invalid), "the raw value is persisted: {raw}");
    let loaded = Settings::load_detailed(&path).unwrap();
    assert_eq!(loaded.device_id, "", "load sanitizes invalid ids");
    assert_eq!(loaded.schema_version, CURRENT_SCHEMA_VERSION);
    // The guard still applies before the id reaches the server.
    assert!(loaded.sanitized().device_id.is_empty());
    let mut reused = loaded;
    let replacement = reused.ensure_device_id(None).unwrap();
    assert_ne!(replacement, invalid);
    assert!(is_valid_device_id(replacement));
}

#[test]
fn save_device_id_only_aborts_on_a_malformed_file() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("settings.json");
    let original = b"not json".to_vec();
    std::fs::write(&path, &original).unwrap();

    let id = generate_device_id().unwrap();
    let error = Settings::save_device_id_only(&path, &id).unwrap_err();

    assert!(
        error.to_string().contains("中止") && error.to_string().contains("ParseFailed"),
        "the abort reason must reach the caller: {error}"
    );
    assert!(!error.to_string().contains("既定値"), "{error}");
    assert_eq!(
        std::fs::read(&path).unwrap(),
        original,
        "a broken file must never be overwritten with defaults"
    );
}

#[test]
fn save_device_id_only_aborts_on_invalid_utf8_without_touching_the_file() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("settings.json");
    // A literal 0xFF byte is never valid UTF-8: the bounded reader maps it to
    // ParseFailed (undecodable content), not ReadFailed. The id-only writer
    // aborts on every load error other than NotFound, so an undecodable file
    // must keep its exact bytes just like the malformed/oversized cases above.
    let original = b"{\"email\":\"\xff\"}".to_vec();
    std::fs::write(&path, &original).unwrap();
    assert_eq!(
        Settings::load_detailed(&path).err(),
        Some(SettingsLoadError::ParseFailed)
    );

    let id = generate_device_id().unwrap();
    let error = Settings::save_device_id_only(&path, &id).unwrap_err();
    let text = error.to_string();
    assert!(text.contains("中止"), "{text}");
    assert!(text.contains("ParseFailed"), "{text}");
    assert!(!text.contains("既定値"), "{text}");
    assert_eq!(
        std::fs::read(&path).unwrap(),
        original,
        "an undecodable file must not be overwritten with defaults"
    );

    // `Settings::save` intentionally keeps the opposite contract for corrupt
    // files: only a *future* marker aborts, so a ParseFailed file is replaced
    // with the sanitized struct (see `save_replaces_an_undecodable_file`).
    // That documented default fallback is unchanged by this guard test.
    Settings {
        email: "new@example.com".to_string(),
        ..Default::default()
    }
    .save(&path)
    .expect("save must still replace an undecodable file");
    let loaded = Settings::load_detailed(&path).unwrap();
    assert_eq!(loaded.email, "new@example.com");
    assert_ne!(std::fs::read(&path).unwrap(), original);
}

#[test]
fn save_device_id_only_aborts_on_an_oversized_file() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("settings.json");
    let original = vec![b' '; MAX_SETTINGS_BYTES as usize + 1];
    std::fs::write(&path, &original).unwrap();

    let id = generate_device_id().unwrap();
    let error = Settings::save_device_id_only(&path, &id).unwrap_err();
    // The abort arm formats the SettingsLoadError with `{:?}`, so the reason
    // is the variant name -- not the load message promising default values.
    assert_eq!(
        error.to_string(),
        "保存済みの設定を読み込めないため上書きを中止しました（TooLarge）",
        "{error}"
    );
    assert!(error.to_string().contains("中止"), "{error}");
    assert!(error.to_string().contains("TooLarge"), "{error}");
    assert!(!error.to_string().contains("既定値"), "{error}");
    assert_eq!(std::fs::read(&path).unwrap(), original);
}

#[test]
fn ensure_device_id_keeps_its_save_error_classification_on_a_broken_file() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("settings.json");
    let original = b"not json".to_vec();
    std::fs::write(&path, &original).unwrap();

    let mut settings = Settings::default();
    let error = settings.ensure_device_id(Some(&path)).unwrap_err();

    // A failed pre-read is still reported through the same save variant, with
    // the io error in the cause chain, and the id is never accepted in memory.
    assert!(matches!(
        &error,
        crate::error::AppError::SettingsSaveCause(_, _)
    ));
    assert!(error
        .to_string()
        .contains("デバイス ID を保存できませんでした"));
    assert!(std::error::Error::source(&error).is_some());
    assert!(settings.device_id.is_empty());
    assert_eq!(std::fs::read(&path).unwrap(), original);
}

#[test]
fn save_device_id_only_aborts_on_future_schema() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("settings.json");
    let original = br#"{"schema_version":999,"email":"future@example.com"}"#.to_vec();
    std::fs::write(&path, &original).unwrap();
    let id = generate_device_id().unwrap();
    let error = Settings::save_device_id_only(&path, &id).unwrap_err();
    assert!(error.to_string().contains("未対応"), "{error}");
    assert_eq!(std::fs::read(&path).unwrap(), original);
}

#[test]
fn save_device_id_only_aborts_on_string_and_float_future_schema() {
    for body in [
        br#"{"schema_version":"999","email":"future@example.com"}"#.as_slice(),
        br#"{"schema_version":99.0,"email":"future@example.com"}"#.as_slice(),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("settings.json");
        let original = body.to_vec();
        std::fs::write(&path, &original).unwrap();
        let id = generate_device_id().unwrap();
        let error = Settings::save_device_id_only(&path, &id).unwrap_err();
        assert!(error.to_string().contains("未対応"), "{error}");
        assert_eq!(std::fs::read(&path).unwrap(), original);
    }
}

#[test]
fn ensure_device_id_without_a_path_only_uses_memory() {
    let mut settings = Settings::default();
    let generated = settings.ensure_device_id(None).unwrap().to_string();
    assert!(is_valid_device_id(&generated));
    assert_eq!(settings.device_id, generated);

    // A second call must reuse the in-memory value; no file is involved.
    assert_eq!(settings.ensure_device_id(None).unwrap(), generated);
}

#[test]
fn deterministic_uppercase_device_id_variant_is_accepted_and_reused() {
    // A fixed literal keeps this branch deterministic: no CSPRNG draw is
    // needed to build an uppercase variant (settings.rs:632-648).
    const UPPER: &str = "A1B2C3D4-1234-4ABC-8DEF-0123456789AB";
    assert_eq!(UPPER.len(), 36);
    assert_eq!(UPPER.as_bytes()[14], b'4');
    assert_eq!(UPPER.as_bytes()[19], b'8');
    assert!(is_valid_device_id(UPPER), "{UPPER}");
    assert!(is_valid_device_id(&UPPER.to_ascii_lowercase()));

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("settings.json");
    std::fs::write(&path, format!(r#"{{"device_id":"{UPPER}"}}"#).as_bytes()).unwrap();
    let loaded = Settings::load(&path);
    assert_eq!(
        loaded.device_id, UPPER,
        "uppercase id must be reused verbatim"
    );

    // A variant nibble outside 8/9/a/b/A/B is still rejected.
    let mut bad = UPPER.as_bytes().to_vec();
    bad[19] = b'C';
    assert!(!is_valid_device_id(std::str::from_utf8(&bad).unwrap()));
}

#[test]
fn save_writes_a_sanitized_device_id_without_mutating_self() {
    // `save` clones through `sanitized()` (settings.rs:930-943), so a malformed
    // stored id must be cleared on disk even though the in-memory value stays.
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("settings.json");
    let settings = Settings {
        device_id: "not-a-uuid".to_string(),
        ..Default::default()
    };
    settings.save(&path).unwrap();

    assert_eq!(
        settings.device_id, "not-a-uuid",
        "save must not mutate self"
    );
    let loaded = Settings::load(&path);
    assert!(loaded.device_id.is_empty(), "{loaded:?}");
    let raw: serde_json::Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    assert_eq!(raw["device_id"], serde_json::json!(""));
    assert_eq!(
        raw["schema_version"],
        serde_json::json!(CURRENT_SCHEMA_VERSION)
    );
}

#[test]
fn valid_device_id_survives_a_save_and_load_round_trip() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("settings.json");

    // Both accepted hex spellings must make the full Settings -> save -> load
    // round trip without being cleared by `sanitized()` (settings.rs:670-676).
    for id in [
        generate_device_id().unwrap(),
        generate_device_id().unwrap().to_ascii_uppercase(),
    ] {
        assert!(is_valid_device_id(&id), "fixture id: {id}");
        let settings = Settings {
            device_id: id.clone(),
            email: "alice@example.com".into(),
            ..Default::default()
        };
        settings.save(&path).unwrap();

        let loaded = Settings::load_detailed(&path).unwrap();
        assert_eq!(loaded, settings, "the whole struct must round-trip: {id}");
        assert_eq!(loaded.device_id, id);
        assert_eq!(loaded.schema_version, CURRENT_SCHEMA_VERSION);
        // A valid stored id is reused on the next sync: no regeneration, no
        // extra write, so the on-disk bytes are unchanged by ensure_device_id.
        let before = std::fs::read(&path).unwrap();
        let mut reused = loaded;
        assert_eq!(reused.ensure_device_id(Some(&path)).unwrap(), id.as_str());
        assert_eq!(std::fs::read(&path).unwrap(), before);
    }
}

#[test]
fn ensure_device_id_refuses_to_write_through_a_future_schema_file() {
    // `ensure_device_id` generates an id and immediately calls
    // `save_device_id_only`, which checks `file_schema_version` before touching
    // the file (settings.rs:735-799). A future writer may have changed the
    // meaning of otherwise familiar keys, so the id-only write must abort no
    // matter how the marker was encoded, and the rejected id must never be
    // accepted in memory.
    for original in [
        br#"{"schema_version":999,"email":"future@example.com"}"#.as_slice(),
        br#"{"schema_version":"999","email":"future@example.com"}"#.as_slice(),
        br#"{"schema_version":2.0,"email":"future@example.com"}"#.as_slice(),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("settings.json");
        std::fs::write(&path, original).unwrap();

        let mut settings = Settings::default();
        let error = settings.ensure_device_id(Some(&path)).unwrap_err();
        assert!(
            matches!(&error, crate::error::AppError::SettingsSaveCause(_, _)),
            "{error:?}"
        );
        let text = error.to_string();
        assert!(text.contains("デバイス ID を保存できませんでした"));
        assert!(text.contains("未対応"), "{text}");
        assert!(
            std::error::Error::source(&error).is_some(),
            "the underlying io error must stay reachable"
        );
        assert!(
            settings.device_id.is_empty(),
            "an id that was not persisted must not be reused"
        );
        assert_eq!(
            std::fs::read(&path).unwrap(),
            original.to_vec(),
            "a future file must never be overwritten"
        );
    }
}

#[test]
fn ensure_device_id_with_a_valid_id_and_a_path_does_not_create_a_file() {
    // `ensure_device_id` (settings.rs:759-774) only generates and persists when
    // the in-memory value fails `is_valid_device_id`. With an already valid id
    // and `Some(path)` it takes the early return: the id is reused verbatim and
    // no settings file is created. This is the "valid id + Some(path) + no
    // file" branch, distinct from the generation/persist path (which writes)
    // and from the `None` path (which only touches memory).
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("settings.json");
    const VALID: &str = "a1b2c3d4-1234-4abc-8def-0123456789ab";
    assert!(is_valid_device_id(VALID), "fixture premise: {VALID}");
    assert!(!path.exists(), "fixture premise: no file yet");

    let mut settings = Settings {
        device_id: VALID.to_string(),
        ..Default::default()
    };
    assert_eq!(settings.ensure_device_id(Some(&path)).unwrap(), VALID);
    assert!(
        !path.exists(),
        "a valid in-memory id must not trigger a write"
    );
    assert_eq!(settings.device_id, VALID);

    // Repeating the call keeps the same early-return behaviour.
    assert_eq!(settings.ensure_device_id(Some(&path)).unwrap(), VALID);
    assert!(!path.exists());
}

#[test]
fn ensure_device_id_with_an_invalid_in_memory_id_and_a_path_generates_and_persists_it() {
    // The mirror of the test above: an in-memory id that fails
    // `is_valid_device_id` takes the generation/persist arm of
    // `ensure_device_id` (settings.rs:759-774). A fresh id replaces the bad
    // value in memory and is written through `save_device_id_only`, so the
    // name's "generates and persists" matches every assertion below (a
    // "does not create a file" name/assertion pair would contradict the
    // behaviour of this branch).
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("settings.json");
    const INVALID: &str = "not-a-canonical-v4-uuid";
    assert!(!is_valid_device_id(INVALID), "fixture premise: {INVALID}");
    assert!(!path.exists(), "fixture premise: no file yet");

    let mut settings = Settings {
        device_id: INVALID.to_string(),
        ..Default::default()
    };
    let generated = settings.ensure_device_id(Some(&path)).unwrap().to_string();
    assert!(is_valid_device_id(&generated), "{generated}");
    assert_ne!(generated, INVALID, "a malformed id must never be reused");
    assert_eq!(settings.device_id, generated);
    assert!(path.exists(), "this branch must persist the generated id");
    assert_eq!(Settings::load(&path).device_id, generated);

    // Once the valid id is in memory the call rejoins the early-return path:
    // the same id is returned and the file is not rewritten.
    let before = std::fs::read(&path).unwrap();
    assert_eq!(
        settings.ensure_device_id(Some(&path)).unwrap(),
        generated.as_str()
    );
    assert_eq!(std::fs::read(&path).unwrap(), before);
}

#[test]
fn save_device_id_only_resanitizes_the_fields_it_reads_back() {
    use crate::limits::{MAX_SERVER_URL_LEN, MAX_STALE_DAYS, MIN_WEAK_BITS};

    // The id-only writer re-reads through `load_detailed`, which applies
    // `sanitized()` before `device_id` is replaced. Hand-edited values in the
    // old file are therefore clamped/cleaned on write even though this path
    // never calls `save` and never mutates a caller's struct.
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("settings.json");
    let original = serde_json::json!({
        "schema_version": CURRENT_SCHEMA_VERSION,
        "email": "\u{202e}evil@example.com",
        "server_url": "s".repeat(MAX_SERVER_URL_LEN + 5),
        "thresholds": {"weak_bits": 0, "stale_days": i64::MAX},
        "device_id": "legacy-hardcoded-value",
    });
    std::fs::write(&path, serde_json::to_vec(&original).unwrap()).unwrap();

    let id = generate_device_id().unwrap();
    Settings::save_device_id_only(&path, &id).unwrap();

    let raw: serde_json::Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    assert_eq!(raw["device_id"], serde_json::json!(id));
    assert_eq!(
        raw["schema_version"],
        serde_json::json!(CURRENT_SCHEMA_VERSION)
    );
    // A bidi override is not a leading U+200B..U+200F run, so the whole
    // hand-edited address is cleared rather than filtered in place.
    assert_eq!(raw["email"], serde_json::json!(""));
    assert_eq!(
        raw["server_url"].as_str().unwrap().chars().count(),
        MAX_SERVER_URL_LEN
    );
    assert_eq!(
        raw["thresholds"]["weak_bits"],
        serde_json::json!(MIN_WEAK_BITS)
    );
    assert_eq!(
        raw["thresholds"]["stale_days"],
        serde_json::json!(MAX_STALE_DAYS)
    );

    // The reader observes the same sanitized values, and the id is a real one
    // that survives a reload instead of being regenerated on the next sync.
    let loaded = Settings::load_detailed(&path).unwrap();
    assert_eq!(loaded.device_id, id);
    assert!(is_valid_device_id(&loaded.device_id));
    assert_eq!(loaded.email, "");
    assert_eq!(loaded.server_url.chars().count(), MAX_SERVER_URL_LEN);
    assert_eq!(loaded.thresholds.weak_bits, MIN_WEAK_BITS);
    assert_eq!(loaded.thresholds.stale_days, MAX_STALE_DAYS);
}

#[test]
fn ensure_device_id_without_a_path_replaces_an_invalid_in_memory_id() {
    // The `path: None` branch of `ensure_device_id` (settings.rs:771-785)
    // regenerates in memory only. Hold the shared env lock so no parallel test
    // can create or rewrite the cached default path while it is compared.
    let _env = env_lock();
    let default_path = Settings::default_path();
    let before = default_path
        .as_ref()
        .and_then(|path| std::fs::read(path).ok());

    let invalid = "not-a-canonical-v4-uuid";
    assert!(!is_valid_device_id(invalid), "the fixture must be invalid");
    let mut settings = Settings {
        device_id: invalid.to_string(),
        ..Settings::default()
    };

    let generated = settings.ensure_device_id(None).unwrap().to_string();
    assert!(is_valid_device_id(&generated), "{generated}");
    assert_ne!(generated, invalid, "the malformed id must be replaced");
    assert_eq!(settings.device_id, generated);
    // The in-memory replacement is reused on the next call.
    assert_eq!(settings.ensure_device_id(None).unwrap(), generated);

    // No path was supplied, so the default settings file must be neither
    // created nor modified by either call.
    let after = default_path
        .as_ref()
        .and_then(|path| std::fs::read(path).ok());
    assert_eq!(
        after, before,
        "ensure_device_id(None) must not touch the file"
    );
}
