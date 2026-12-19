use super::*;

#[test]
fn generator_boolean_fields_survive_load_sanitize_and_round_trip() {
    // `digits`, `symbols` and `avoid_ambiguous` (password) plus `include_number`
    // (passphrase) are persisted booleans. `sanitized()` only clamps numeric
    // bounds, so a hand-edited file must keep every valid boolean spelling,
    // including `false` for flags whose default is `true`.
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("settings.json");
    std::fs::write(
        &path,
        br#"{
            "password_generator": {
                "length": 16,
                "lowercase": true,
                "uppercase": true,
                "digits": false,
                "symbols": false,
                "avoid_ambiguous": true
            },
            "passphrase_generator": {
                "words": 5,
                "separator": "_",
                "capitalize": false,
                "include_number": true
            }
        }"#,
    )
    .unwrap();

    let loaded = Settings::load_detailed(&path).unwrap();
    assert!(!loaded.password_generator.digits);
    assert!(!loaded.password_generator.symbols);
    assert!(loaded.password_generator.avoid_ambiguous);
    assert!(loaded.passphrase_generator.include_number);
    // Siblings omitted from the file keep their defaults.
    assert!(loaded.password_generator.lowercase);
    assert!(loaded.password_generator.uppercase);
    // The defaults differ from the hand-edited values, so the assertions above
    // are not vacuous.
    let defaults = Settings::default();
    assert!(defaults.password_generator.digits);
    assert!(defaults.password_generator.symbols);
    assert!(!defaults.password_generator.avoid_ambiguous);
    assert!(!defaults.passphrase_generator.include_number);

    // `sanitized()` preserves booleans; it only clamps numeric fields.
    let safe = loaded.sanitized();
    assert!(!safe.password_generator.digits);
    assert!(!safe.password_generator.symbols);
    assert!(safe.password_generator.avoid_ambiguous);
    assert!(safe.passphrase_generator.include_number);

    // `save` writes the same booleans back; the round trip is lossless.
    safe.save(&path).unwrap();
    let reloaded = Settings::load_detailed(&path).unwrap();
    assert_eq!(reloaded.password_generator, safe.password_generator);
    assert_eq!(reloaded.passphrase_generator, safe.passphrase_generator);

    // A wrong JSON type falls back per field without discarding valid flags.
    std::fs::write(
        &path,
        br#"{
            "password_generator": {"digits": "no", "symbols": true, "avoid_ambiguous": 1},
            "passphrase_generator": {"include_number": "yes", "capitalize": false}
        }"#,
    )
    .unwrap();
    let tolerant = Settings::load_detailed(&path).unwrap();
    assert!(
        tolerant.password_generator.digits,
        "a wrong-typed boolean uses the default"
    );
    assert!(
        tolerant.password_generator.symbols,
        "a valid sibling survives"
    );
    assert!(
        !tolerant.password_generator.avoid_ambiguous,
        "a wrong-typed boolean uses the default"
    );
    assert!(
        !tolerant.passphrase_generator.include_number,
        "a wrong-typed boolean uses the default"
    );
    assert!(
        !tolerant.passphrase_generator.capitalize,
        "a valid sibling survives"
    );
}

#[test]
fn load_sanitizes_hand_edited_values() {
    use crate::limits::{
        MAX_CLIPBOARD_RESTORE_SECONDS, MAX_WEAK_BITS, MIN_IDLE_LOCK_SECONDS,
        MIN_LOGIN_TIMEOUT_SECONDS, MIN_STALE_DAYS,
    };

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("settings.json");
    std::fs::write(
        &path,
        br#"{"idle_lock_seconds":0,"login_timeout_seconds":0,"clipboard_restore_seconds":99999,
             "thresholds":{"weak_bits":4294967295,"stale_days":-1}}"#,
    )
    .unwrap();
    let loaded = Settings::load_detailed(&path).unwrap();
    // Expectations come from the shared `limits` module, the same source of
    // truth `Settings::sanitized()` clamps against; no duplicated magic numbers
    // that could drift when a UI bound is revised.
    assert_eq!(loaded.idle_lock_seconds, MIN_IDLE_LOCK_SECONDS);
    assert_eq!(loaded.login_timeout_seconds, MIN_LOGIN_TIMEOUT_SECONDS);
    assert_eq!(
        loaded.clipboard_restore_seconds,
        MAX_CLIPBOARD_RESTORE_SECONDS
    );
    assert_eq!(loaded.thresholds.weak_bits, MAX_WEAK_BITS);
    assert_eq!(loaded.thresholds.stale_days, MIN_STALE_DAYS);
}

#[test]
fn missing_file_falls_back_to_defaults() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("settings.json");
    let settings = Settings::load(&path);
    assert_eq!(settings, Settings::default());
}

#[test]
fn load_detailed_distinguishes_missing_and_malformed() {
    let dir = tempfile::tempdir().unwrap();
    let missing = dir.path().join("missing.json");
    assert_eq!(
        Settings::load_detailed(&missing).err(),
        Some(SettingsLoadError::NotFound)
    );

    let broken = dir.path().join("broken.json");
    std::fs::write(&broken, b"not json").unwrap();
    assert_eq!(
        Settings::load_detailed(&broken).err(),
        Some(SettingsLoadError::ParseFailed)
    );

    // Reading a directory as a file fails (EISDIR on Unix).
    let directory = dir.path().join("directory");
    std::fs::create_dir_all(&directory).unwrap();
    assert_eq!(
        Settings::load_detailed(&directory).err(),
        Some(SettingsLoadError::ReadFailed)
    );

    for error in [
        SettingsLoadError::NotFound,
        SettingsLoadError::ReadFailed,
        SettingsLoadError::ParseFailed,
        SettingsLoadError::TooLarge,
    ] {
        assert!(!error.message().is_empty());
    }
}

#[test]
fn invalid_utf8_is_a_parse_failure_not_a_read_failure() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("settings.json");
    // The bounded reader decodes with `String::from_utf8`; an invalid
    // UTF-8 sequence is reported as `ParseFailed`, not `ReadFailed`.
    // The bytes were read; only their content is undecodable as JSON text, so
    // the file is corrupt rather than unreadable. The classification must stay
    // ParseFailed all the way to the UI enum.
    std::fs::write(&path, b"{\"email\":\"\xff\"}").unwrap();
    let error = Settings::load_detailed(&path).unwrap_err();
    assert!(matches!(error, SettingsLoadError::ParseFailed), "{error:?}");
    assert_eq!(error, SettingsLoadError::ParseFailed);
    assert_eq!(Settings::load(&path), Settings::default());
}

#[test]
fn load_detailed_distinguishes_io_failure_from_content_corruption() {
    let dir = tempfile::tempdir().unwrap();

    // (1) Undecodable bytes and (2) broken JSON are both content failures.
    // They share the "corrupt file" status text, distinct from "unreadable".
    let undecodable = dir.path().join("undecodable.json");
    std::fs::write(&undecodable, [b'{', b'"', b'e', 0xff, b'"', b'}']).unwrap();
    let bad_json = dir.path().join("bad-json.json");
    std::fs::write(&bad_json, b"not json").unwrap();
    for path in [&undecodable, &bad_json] {
        assert_eq!(
            Settings::load_detailed(path).err(),
            Some(SettingsLoadError::ParseFailed),
            "{path:?}"
        );
    }
    assert_ne!(
        SettingsLoadError::ParseFailed.message(),
        SettingsLoadError::ReadFailed.message()
    );

    // (3) A genuine I/O failure (EISDIR on Unix) stays ReadFailed, so the UI
    // still says the file could not be read rather than that it is corrupted.
    let directory = dir.path().join("directory");
    std::fs::create_dir_all(&directory).unwrap();
    assert_eq!(
        Settings::load_detailed(&directory).err(),
        Some(SettingsLoadError::ReadFailed)
    );

    // Both content failures collapse to "no metadata" for the advisory and
    // marker guards — they share the same bounded reader.
    assert!(load_advisories(&undecodable).is_empty());
    assert_eq!(super::file_schema_version(&undecodable), None);
}

#[test]
fn settings_load_error_messages_are_pinned() {
    // These four strings are shown verbatim in the status bar; changing one
    // silently would break the UI wording contract (settings.rs:286-297).
    assert_eq!(
        SettingsLoadError::NotFound.message(),
        "設定ファイルが未作成です（既定値を使用）"
    );
    assert_eq!(
        SettingsLoadError::ReadFailed.message(),
        "設定ファイルを読み込めません（既定値を使用）"
    );
    assert_eq!(
        SettingsLoadError::ParseFailed.message(),
        "設定ファイルが破損しています（既定値を使用）"
    );
    assert_eq!(
        SettingsLoadError::TooLarge.message(),
        "設定ファイルがサイズ上限（1 MiB）を超えています（既定値を使用）"
    );

    for error in [
        SettingsLoadError::NotFound,
        SettingsLoadError::ReadFailed,
        SettingsLoadError::ParseFailed,
        SettingsLoadError::TooLarge,
    ] {
        let expected = error.message();
        assert_eq!(error.to_string(), expected);
        assert_eq!(AppError::from(error).message(), expected);
    }
}

#[test]
fn save_persists_the_sanitized_values_without_mutating_self() {
    // Settings must not depend on the network-oriented auth module just for
    // two neutral text caps; `limits` is the shared source of truth.
    use crate::limits::{MAX_EMAIL_LEN, MAX_SERVER_URL_LEN};

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("settings.json");
    let settings = Settings {
        server_url: "s".repeat(MAX_SERVER_URL_LEN + 5),
        email: "e".repeat(MAX_EMAIL_LEN + 5),
        ..Default::default()
    };
    settings.save(&path).unwrap();

    assert_eq!(settings.server_url.chars().count(), MAX_SERVER_URL_LEN + 5);
    let loaded = Settings::load(&path);
    assert_eq!(loaded.server_url.chars().count(), MAX_SERVER_URL_LEN);
    assert_eq!(loaded.email.chars().count(), MAX_EMAIL_LEN);
}

#[test]
fn save_replaces_a_corrupt_or_oversized_file() {
    // `save` refuses only a *future* schema. Missing, unreadable, oversized and
    // malformed files are all replaced with the sanitized struct, matching the
    // load fallbacks (settings.rs:822-827).
    for original in [
        b"not json".to_vec(),
        vec![b' '; MAX_SETTINGS_BYTES as usize + 2],
    ] {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("settings.json");
        std::fs::write(&path, &original).unwrap();

        Settings {
            email: "new@example.com".to_string(),
            ..Default::default()
        }
        .save(&path)
        .expect("a broken file must be replaced by save");

        let loaded = Settings::load_detailed(&path).unwrap();
        assert_eq!(loaded.email, "new@example.com");
        assert_eq!(loaded.schema_version, CURRENT_SCHEMA_VERSION);
    }
}

#[test]
fn settings_load_error_to_app_error_matrix() {
    let cases = [
        (SettingsLoadError::NotFound, AppError::NotFound),
        (SettingsLoadError::ReadFailed, AppError::ReadFailed),
        (SettingsLoadError::ParseFailed, AppError::ParseFailed),
        (SettingsLoadError::TooLarge, AppError::TooLarge),
        (
            SettingsLoadError::Other("固有の失敗"),
            AppError::Other("固有の失敗".to_string()),
        ),
    ];
    for (source, expected) in cases {
        let converted = AppError::from(source);
        assert_eq!(converted.message(), expected.message());
        assert_eq!(converted.to_string(), expected.to_string());
    }
}

#[test]
fn app_error_to_settings_load_error_matrix() {
    use crate::error::{BoxedCause, OTHER_ERROR_MESSAGE};

    let plain = [
        (AppError::NotFound, SettingsLoadError::NotFound),
        (AppError::ReadFailed, SettingsLoadError::ReadFailed),
        (AppError::ParseFailed, SettingsLoadError::ParseFailed),
        (AppError::TooLarge, SettingsLoadError::TooLarge),
    ];
    for (source, expected) in plain {
        assert_eq!(SettingsLoadError::from(source), expected);
    }
    // Cause-carrying variants collapse to their plain sibling.
    assert_eq!(
        SettingsLoadError::from(AppError::ReadFailedCause(BoxedCause::text("io"))),
        SettingsLoadError::ReadFailed
    );
    assert_eq!(
        SettingsLoadError::from(AppError::ParseFailedCause(BoxedCause::text("json"))),
        SettingsLoadError::ParseFailed
    );
    // Every other AppError variant lands in the catch-all; the text is
    // intentionally not preserved by this direction of the conversion.
    for source in [
        AppError::Other("custom".to_string()),
        AppError::Timeout,
        AppError::RandomUnavailable,
        AppError::InvalidLogin("bad".to_string()),
    ] {
        assert_eq!(
            SettingsLoadError::from(source),
            SettingsLoadError::Other(OTHER_ERROR_MESSAGE)
        );
    }
}

#[test]
fn default_path_is_a_stable_settings_json_under_the_config_directory() {
    // The OnceLock is initialized from the ambient XDG_CONFIG_HOME, which other
    // tests swap under the same process-global mutex. Hold it across the first
    // resolution so those swaps cannot race this test.
    let _env = env_lock();
    // `default_path` caches its result in a OnceLock (settings.rs:805-811), so
    // every UI call site in one process observes the same location.
    let first = Settings::default_path();
    assert_eq!(first, Settings::default_path(), "path must be cached");

    if let Some(path) = first {
        assert_eq!(
            path.file_name().and_then(|name| name.to_str()),
            Some("settings.json")
        );
        assert!(
            path.to_string_lossy().contains("bitwarden-gpui-poc"),
            "{path:?}"
        );
        // The file lives in the app's subdirectory, not the bare config root.
        assert_eq!(
            path.parent()
                .and_then(|dir| dir.file_name())
                .and_then(|name| name.to_str()),
            Some("bitwarden-gpui-poc")
        );
    }
    // `dirs::config_dir()` can be None on an unusual host; the stability
    // assertion above holds for both the Some and None cases.
}

#[test]
fn save_reports_an_io_failure_without_touching_the_destination() {
    // `Settings::save` delegates the final write to `write_private`, whose
    // atomic persist must fail when the destination is a directory. The error
    // has to reach the caller instead of being swallowed after serialization.
    let dir = tempfile::tempdir().unwrap();
    let error = Settings::default().save(dir.path()).unwrap_err();
    assert_ne!(error.kind(), std::io::ErrorKind::NotFound);
    assert!(!error.to_string().is_empty());
    assert!(dir.path().is_dir(), "the directory must remain intact");
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);

    // A path whose parent is a regular file fails even earlier (mkdir), and
    // still surfaces as an io error rather than a successful save.
    let file = dir.path().join("not-a-directory");
    std::fs::write(&file, b"x").unwrap();
    let nested = file.join("settings.json");
    let error = Settings::default().save(&nested).unwrap_err();
    assert_ne!(error.kind(), std::io::ErrorKind::NotFound);
    assert_eq!(std::fs::read(&file).unwrap(), b"x");
}

#[test]
fn multibyte_utf8_at_the_read_limit_is_too_large_by_byte_count() {
    // `read_bounded_settings_text` takes MAX_SETTINGS_BYTES + 1 bytes and
    // decides TooLarge from the raw byte count before decoding (size-first
    // classification). A multibyte character straddling the *take* boundary
    // must therefore still be TooLarge when the file exceeds the cap; only a
    // file at or below the cap can be ParseFailed for undecodable content.
    // Every file below is valid UTF-8 in full; only the truncation
    // distinguishes the classifications.
    const MAX: usize = MAX_SETTINGS_BYTES as usize;

    fn content(char_start: usize, total: usize) -> Vec<u8> {
        let prefix = br#"{"email":""#;
        let suffix = br#""}"#;
        assert!(char_start >= prefix.len());
        // Leading/trailing spaces stay outside the JSON string, so the field
        // itself is exactly one multibyte character in every variant.
        let mut bytes = vec![b' '; char_start - prefix.len()];
        bytes.extend_from_slice(prefix);
        bytes.extend_from_slice("あ".as_bytes()); // 3 bytes: E3 81 82
        bytes.extend_from_slice(suffix);
        bytes.resize(total, b' ');
        bytes
    }

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("settings.json");

    // (1) The character is fully inside the cap: the whole file is read and
    //     parsed, even though the final character is multibyte.
    let at_limit = content(MAX - 5, MAX);
    assert_eq!(at_limit.len(), MAX);
    assert!(std::str::from_utf8(&at_limit).is_ok());
    std::fs::write(&path, &at_limit).unwrap();
    let loaded = Settings::load_detailed(&path).unwrap();
    assert_eq!(loaded.email, "あ");
    assert_eq!(loaded.email.encode_utf16().count(), 1);

    // (2) One byte over the cap, with the whole character still inside the
    //     take window: MAX+1 decodable bytes -> TooLarge, not ReadFailed.
    let one_over = content(MAX - 4, MAX + 1);
    assert_eq!(one_over.len(), MAX + 1);
    assert!(std::str::from_utf8(&one_over).is_ok());
    std::fs::write(&path, &one_over).unwrap();
    assert_eq!(
        Settings::load_detailed(&path).err(),
        Some(SettingsLoadError::TooLarge)
    );

    // (3) Same content, but the character starts one byte later, so the
    //     take boundary cuts through its 3-byte sequence. The file itself is
    //     valid UTF-8; only its first MAX+1 bytes are not. The byte-count check
    //     wins over the mid-character decode error, so the oversized file is
    //     TooLarge rather than being reclassified as ParseFailed.
    let split = content(MAX - 1, MAX + 4);
    assert_eq!(split.len(), MAX + 4);
    assert!(
        std::str::from_utf8(&split).is_ok(),
        "file must be valid UTF-8"
    );
    assert!(
        std::str::from_utf8(&split[..MAX + 1]).is_err(),
        "take(MAX+1) must end mid-character"
    );
    std::fs::write(&path, &split).unwrap();
    assert_eq!(
        Settings::load_detailed(&path).err(),
        Some(SettingsLoadError::TooLarge)
    );
    assert_eq!(Settings::load(&path), Settings::default());
}

#[test]
fn load_detailed_ignores_unknown_top_level_keys() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("settings.json");
    // `tolerant_struct` skips keys absent from the default struct
    // (settings.rs:564-570). `load_advisories` still warns about them, but the
    // loader itself must keep the known fields and never fail on the extra key.
    std::fs::write(
        &path,
        br#"{
            "schema_version": 1,
            "email": "known@example.com",
            "future_field": {"nested": [1, 2, 3]},
            "totally_unknown": null
        }"#,
    )
    .unwrap();

    let loaded = Settings::load_detailed(&path).unwrap();
    assert_eq!(loaded.email, "known@example.com");
    assert_eq!(loaded.schema_version, CURRENT_SCHEMA_VERSION);
    assert_eq!(loaded.server_url, Settings::default().server_url);
    let notices = load_advisories(&path);
    assert!(
        notices.iter().any(|notice| notice.contains("future_field")),
        "{notices:?}"
    );
    assert!(
        notices
            .iter()
            .any(|notice| notice.contains("totally_unknown")),
        "{notices:?}"
    );

    // An unknown key with a scalar value is ignored by the same branch, not
    // mistaken for a bad value of a known field.
    std::fs::write(&path, br#"{"email":"still@example.com","future_field":42}"#).unwrap();
    let loaded = Settings::load_detailed(&path).unwrap();
    assert_eq!(loaded.email, "still@example.com");
    assert_eq!(loaded.schema_version, LEGACY_SCHEMA_VERSION);
}

#[test]
fn push_shared_text_truncates_multibyte_input_on_a_utf8_boundary() {
    use crate::limits::{MAX_EMAIL_LEN, MAX_SERVER_URL_LEN};
    use crate::settings::SharedSettingsField;

    // `truncate_to_limit` counts characters, not bytes (limits.rs:107-118).
    // A 3-byte character straddling the cap must be dropped whole, leaving a
    // valid UTF-8 string of exactly the capped character count.
    let mut settings = Settings::default();
    settings.email.clear();
    settings.push_shared_text(SharedSettingsField::Email, &"あ".repeat(MAX_EMAIL_LEN + 3));
    assert_eq!(settings.email.chars().count(), MAX_EMAIL_LEN);
    assert_eq!(settings.email, "あ".repeat(MAX_EMAIL_LEN));
    // `String::as_bytes()` is valid UTF-8 by construction, so re-decoding it
    // proves nothing. The meaningful check is that truncation dropped whole
    // characters: three bytes per 'あ' leaves no half scalar at the cap.
    assert_eq!(settings.email.len(), MAX_EMAIL_LEN * 'あ'.len_utf8());
    assert!(settings.email.chars().all(|ch| ch == 'あ'));

    settings.server_url.clear();
    settings.push_shared_text(
        SharedSettingsField::ServerUrl,
        &"あ".repeat(MAX_SERVER_URL_LEN + 3),
    );
    assert_eq!(settings.server_url.chars().count(), MAX_SERVER_URL_LEN);
    assert_eq!(settings.server_url, "あ".repeat(MAX_SERVER_URL_LEN));
    // Same whole-character check as the email field above.
    assert_eq!(
        settings.server_url.len(),
        MAX_SERVER_URL_LEN * 'あ'.len_utf8()
    );
    assert!(settings.server_url.chars().all(|ch| ch == 'あ'));

    // Crossing the boundary on a later append keeps the already-stored text
    // and admits only the characters that still fit.
    settings.email.clear();
    settings.push_shared_text(SharedSettingsField::Email, &"a".repeat(MAX_EMAIL_LEN - 1));
    settings.push_shared_text(SharedSettingsField::Email, "あい");
    assert_eq!(settings.email.chars().count(), MAX_EMAIL_LEN);
    assert!(settings.email.ends_with('あ'));
    assert!(!settings.email.ends_with('い'));
    assert_eq!(
        settings.email,
        format!("{}あ", "a".repeat(MAX_EMAIL_LEN - 1))
    );
}

#[test]
fn save_creates_missing_parent_directories() {
    // `Settings::save` documents that it creates parent directories when
    // needed (settings.rs:914). It delegates the final write to
    // `write_private`, whose recursive mkdir must let a caller save several
    // levels below an existing root without any prior setup.
    let root = tempfile::tempdir().unwrap();
    let parent = root
        .path()
        .join("config")
        .join("bitwarden-gpui-poc")
        .join("nested");
    let path = parent.join("settings.json");
    assert!(!parent.exists(), "the fixture must start without parents");

    let settings = Settings {
        email: "alice@example.com".to_string(),
        ..Default::default()
    };
    settings
        .save(&path)
        .expect("save must create the parent dirs");

    assert!(parent.is_dir(), "all intermediate dirs must exist");
    assert!(path.is_file(), "the settings file must be written");
    assert_eq!(Settings::load(&path), settings);
    assert!(
        !std::fs::read(&path).unwrap().is_empty(),
        "the file must contain the serialized settings"
    );

    // write_private creates directories with restrictive permissions, so the
    // newly created parent must not be group/world accessible on Unix.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&parent).unwrap().permissions().mode();
        assert_eq!(mode & 0o077, 0, "parent dir is not private: {mode:04o}");
    }
}

#[cfg(unix)]
#[test]
fn non_not_found_open_errors_are_classified_as_read_failed() {
    // `read_bounded_settings_text` maps only `ErrorKind::NotFound` to the
    // silent missing case; every other `File::open` error becomes
    // `ReadFailedCause` and then `SettingsLoadError::ReadFailed`
    // (settings.rs:383-401). The existing directory test exercises a failing
    // `read_to_end` *after* a successful open, so it does not cover this
    // arm. Using a regular file as an intermediate path component makes
    // `open(2)` fail with ENOTDIR, which is distinct from ENOENT/NotFound.
    let dir = tempfile::tempdir().unwrap();
    let blocker = dir.path().join("not-a-directory");
    std::fs::write(&blocker, b"x").unwrap();
    let path = blocker.join("settings.json");

    let error = Settings::load_detailed(&path).unwrap_err();
    assert_eq!(error, SettingsLoadError::ReadFailed, "{error:?}");
    assert_eq!(
        error.message(),
        "設定ファイルを読み込めません（既定値を使用）"
    );
    // Every public reader shares the bounded reader, so all three collapse
    // this open error the same way instead of reporting a parse failure.
    assert_eq!(Settings::load(&path), Settings::default());
    assert_eq!(super::file_schema_version(&path), None);
    assert!(load_advisories(&path).is_empty());

    // Control: a genuinely absent path still takes the NotFound arm of the
    // very same match, so the assertions above are about the error kind.
    let missing = dir.path().join("missing.json");
    assert_eq!(
        Settings::load_detailed(&missing).err(),
        Some(SettingsLoadError::NotFound)
    );
}

#[test]
fn save_replaces_an_undecodable_file() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("settings.json");
    // Invalid UTF-8 makes `read_bounded_settings_text` fail with `InvalidData`,
    // which is classified as ParseFailed (undecodable content). `file_schema_version`
    // deliberately collapses that to "no marker", and `save` refuses only
    // *future* markers, so a corrupt file must be replaced with the sanitized
    // struct rather than being preserved like a future-version file.
    let broken = b"{\"schema_version\":1,\"email\":\"\xff\"}".to_vec();
    std::fs::write(&path, &broken).unwrap();
    assert_eq!(
        Settings::load_detailed(&path).err(),
        Some(SettingsLoadError::ParseFailed)
    );
    assert_eq!(super::file_schema_version(&path), None);

    Settings {
        email: "new@example.com".to_string(),
        ..Default::default()
    }
    .save(&path)
    .expect("save must replace an unreadable file");

    let loaded = Settings::load_detailed(&path).unwrap();
    assert_eq!(loaded.email, "new@example.com");
    assert_eq!(loaded.schema_version, CURRENT_SCHEMA_VERSION);
    assert_ne!(std::fs::read(&path).unwrap(), broken);
}

#[test]
fn save_persists_clamped_numeric_fields_and_leaves_self_untouched() {
    use crate::limits::{
        MAX_CLIPBOARD_RESTORE_SECONDS, MAX_PASSWORD_LENGTH, MAX_WEAK_BITS, MIN_IDLE_LOCK_SECONDS,
        MIN_LOGIN_TIMEOUT_SECONDS, MIN_PASSPHRASE_WORDS, MIN_STALE_DAYS,
    };

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("settings.json");
    let settings = Settings {
        idle_lock_seconds: 0,
        login_timeout_seconds: 0,
        clipboard_restore_seconds: u64::MAX,
        password_generator: crate::generator::PasswordSettings {
            length: 10_000,
            ..Default::default()
        },
        passphrase_generator: crate::generator::PassphraseSettings {
            words: 0,
            ..Default::default()
        },
        thresholds: crate::health::Thresholds {
            weak_bits: u32::MAX,
            stale_days: -1,
        },
        ..Default::default()
    };

    settings.save(&path).unwrap();

    // `save` writes `sanitized()`, so the clamp must be visible in the raw
    // JSON on disk, not only through a later load-time clamp.
    let raw: serde_json::Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    for (key, expected) in [
        (
            "idle_lock_seconds",
            serde_json::json!(MIN_IDLE_LOCK_SECONDS),
        ),
        (
            "login_timeout_seconds",
            serde_json::json!(MIN_LOGIN_TIMEOUT_SECONDS),
        ),
        (
            "clipboard_restore_seconds",
            serde_json::json!(MAX_CLIPBOARD_RESTORE_SECONDS),
        ),
    ] {
        assert_eq!(raw[key], expected, "{key} was not clamped on disk");
    }
    assert_eq!(
        raw["password_generator"]["length"],
        serde_json::json!(MAX_PASSWORD_LENGTH)
    );
    assert_eq!(
        raw["passphrase_generator"]["words"],
        serde_json::json!(MIN_PASSPHRASE_WORDS)
    );
    assert_eq!(
        raw["thresholds"]["weak_bits"],
        serde_json::json!(MAX_WEAK_BITS)
    );
    assert_eq!(
        raw["thresholds"]["stale_days"],
        serde_json::json!(MIN_STALE_DAYS)
    );

    let loaded = Settings::load_detailed(&path).unwrap();
    assert_eq!(loaded.idle_lock_seconds, MIN_IDLE_LOCK_SECONDS);
    assert_eq!(loaded.login_timeout_seconds, MIN_LOGIN_TIMEOUT_SECONDS);
    assert_eq!(
        loaded.clipboard_restore_seconds,
        MAX_CLIPBOARD_RESTORE_SECONDS
    );
    assert_eq!(loaded.password_generator.length, MAX_PASSWORD_LENGTH);
    // The lower generator bound is pinned by the sibling sanitize tests; here
    // `words: 0` demonstrates that the persisted file carries the clamp too.
    assert_eq!(loaded.passphrase_generator.words, MIN_PASSPHRASE_WORDS);
    assert_eq!(loaded.thresholds.weak_bits, MAX_WEAK_BITS);
    assert_eq!(loaded.thresholds.stale_days, MIN_STALE_DAYS);
    assert_eq!(loaded, settings.sanitized());

    // The caller's struct is never mutated by save().
    assert_eq!(settings.idle_lock_seconds, 0);
    assert_eq!(settings.login_timeout_seconds, 0);
    assert_eq!(settings.clipboard_restore_seconds, u64::MAX);
    assert_eq!(settings.password_generator.length, 10_000);
    assert_eq!(settings.passphrase_generator.words, 0);
    assert_eq!(settings.thresholds.weak_bits, u32::MAX);
    assert_eq!(settings.thresholds.stale_days, -1);
}

#[test]
fn default_path_is_unchanged_after_the_config_environment_changes() {
    // XDG_CONFIG_HOME is process-global: hold ENV_LOCK so no other test can
    // observe or overwrite the value while this one swaps it.
    let _env = env_lock();
    // `Settings::default_path` resolves once into a OnceLock (settings.rs), so
    // every later call must return that same path even if XDG_CONFIG_HOME is
    // changed or removed. The environment is process-global; the guard below
    // restores the original value on every exit so parallel tests are not
    // left with a modified environment. The set/remove APIs are safe on this
    // crate's edition (2021).
    struct EnvGuard {
        key: &'static str,
        original: Option<std::ffi::OsString>,
    }
    impl EnvGuard {
        fn set(key: &'static str, value: &std::path::Path) -> Self {
            let original = std::env::var_os(key);
            std::env::set_var(key, value);
            Self { key, original }
        }
    }
    impl Drop for EnvGuard {
        fn drop(&mut self) {
            match &self.original {
                Some(value) => std::env::set_var(self.key, value),
                None => std::env::remove_var(self.key),
            }
        }
    }

    let root = tempfile::tempdir().unwrap();
    let first_root = root.path().join("first-config");
    // Initialize the OnceLock from the ambient environment BEFORE the first
    // swap, so the cached value is fixed independently of which test called
    // `default_path()` first; every change below must then leave it untouched.
    let before = Settings::default_path();
    let _first = EnvGuard::set("XDG_CONFIG_HOME", &first_root);
    assert_eq!(Settings::default_path(), before, "stable before the change");

    let second_root = root.path().join("second-config");
    let _second = EnvGuard::set("XDG_CONFIG_HOME", &second_root);
    assert_ne!(
        first_root, second_root,
        "the fixture really changed the env"
    );
    assert_eq!(
        Settings::default_path(),
        before,
        "a later XDG_CONFIG_HOME change must not move the cached path"
    );

    std::env::remove_var("XDG_CONFIG_HOME");
    assert_eq!(
        Settings::default_path(),
        before,
        "unsetting the variable must not move the cached path either"
    );

    if let Some(path) = before {
        assert_eq!(
            path.file_name().and_then(|name| name.to_str()),
            Some("settings.json")
        );
    }
}

#[test]
fn settings_load_error_other_carries_its_message_and_display() {
    // `message()` returns the carried `&'static str` verbatim for `Other`
    // (settings.rs:286-303), and `Display` forwards to `message()`. Unlike the
    // four fixed variants, it must not promise default values or add a prefix.
    const DETAIL: &str = "設定固有の失敗（詳細）";
    let error = SettingsLoadError::Other(DETAIL);
    assert_eq!(error.message(), DETAIL);
    assert_eq!(error.to_string(), DETAIL);
    assert_eq!(format!("{error}"), DETAIL);
    // Debug still names the variant so diagnostics can distinguish it.
    let debug = format!("{error:?}");
    assert!(debug.contains("Other"), "{debug}");
    assert!(debug.contains(DETAIL), "{debug}");

    // The catch-all conversion from an unrelated AppError goes through the
    // same message/Display pair with the shared generic text.
    let generic = SettingsLoadError::from(crate::error::AppError::RandomUnavailable);
    assert_eq!(generic.message(), crate::error::OTHER_ERROR_MESSAGE);
    assert_eq!(generic.to_string(), crate::error::OTHER_ERROR_MESSAGE);
    assert_eq!(generic.message(), generic.to_string());
    assert_ne!(generic.message(), SettingsLoadError::ReadFailed.message());
}
