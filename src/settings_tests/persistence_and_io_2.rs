use super::*;

#[test]
fn default_path_mirrors_config_dir_including_the_none_branch() {
    let _env = env_lock();
    // `default_path()` caches `dirs::config_dir().map(|dir| ...)` in a OnceLock
    // (settings.rs:805-811). The `Option` is mapped, not unwrapped: when no
    // config directory can be resolved the result stays None instead of a
    // fabricated relative path. Compare with the live resolver under the same
    // environment; the dedicated caching test pins that later env changes
    // cannot move the value once it has been resolved.
    let resolver = dirs::config_dir();
    let cached = Settings::default_path();
    assert_eq!(
        cached.is_some(),
        resolver.is_some(),
        "default_path must mirror config_dir's Option"
    );
    match (resolver, cached) {
        (None, None) => {
            // The config_dir None branch: no path is produced, and repeated
            // calls keep returning None from the same cached cell.
            assert_eq!(Settings::default_path(), None);
        }
        (Some(_), Some(path)) => {
            assert_eq!(
                path.file_name().and_then(|name| name.to_str()),
                Some("settings.json")
            );
        }
        other => unreachable!("the is_some correspondence rules this out: {other:?}"),
    }
}

#[test]
fn default_path_maps_config_dir_to_the_app_settings_json() {
    let _env = env_lock();
    // `default_path` maps `dirs::config_dir()` through
    // `.join("bitwarden-gpui-poc").join("settings.json")` and caches the
    // Option in a OnceLock (settings.rs:825-835). An env-touching test in the
    // same process may have initialized that cell under a different
    // XDG_CONFIG_HOME, so compare the mapping's shape instead of the absolute
    // value; the caching test pins stability across later env changes.
    let mapped = dirs::config_dir().map(|dir| dir.join("bitwarden-gpui-poc").join("settings.json"));
    let cached = Settings::default_path();
    assert_eq!(cached.is_some(), mapped.is_some());
    if let (Some(mapped), Some(cached)) = (mapped, cached) {
        assert_eq!(cached.file_name(), mapped.file_name());
        assert_eq!(
            cached.parent().and_then(|dir| dir.file_name()),
            mapped.parent().and_then(|dir| dir.file_name())
        );
        assert!(cached.is_absolute(), "{cached:?}");
        assert_eq!(
            cached.file_name().and_then(|name| name.to_str()),
            Some("settings.json")
        );
        assert_eq!(
            cached
                .parent()
                .and_then(|dir| dir.file_name())
                .and_then(|name| name.to_str()),
            Some("bitwarden-gpui-poc")
        );
    }
}

#[test]
fn settings_load_error_never_carries_a_source() {
    use crate::error::{AppError, BoxedCause};

    // `SettingsLoadError` has no `source()` chain at all: even `Other` renders
    // only its `&'static str` message (settings.rs:265-305).
    for error in [
        SettingsLoadError::NotFound,
        SettingsLoadError::ReadFailed,
        SettingsLoadError::ParseFailed,
        SettingsLoadError::TooLarge,
        SettingsLoadError::Other("detail"),
    ] {
        assert!(std::error::Error::source(&error).is_none(), "{error:?}");
    }

    // Cause-carrying `AppError`s do have a typed source before the boundary;
    // converting to the small UI enum drops it, keeping only the category.
    for app in [
        AppError::ReadFailedCause(BoxedCause::text("io failure")),
        AppError::ParseFailedCause(BoxedCause::text("json failure")),
        AppError::SettingsSaveCause("save detail".into(), BoxedCause::text("io failure")),
    ] {
        assert!(
            std::error::Error::source(&app).is_some(),
            "premise: typed cause"
        );
        let small = SettingsLoadError::from(app);
        assert!(std::error::Error::source(&small).is_none(), "{small:?}");
    }

    // The forward direction never invents a cause either.
    for error in [
        SettingsLoadError::NotFound,
        SettingsLoadError::ReadFailed,
        SettingsLoadError::ParseFailed,
        SettingsLoadError::TooLarge,
        SettingsLoadError::Other("固有の失敗"),
    ] {
        let app = AppError::from(error);
        assert!(std::error::Error::source(&app).is_none(), "{app:?}");
    }
}

#[cfg(unix)]
#[test]
fn save_writes_settings_json_itself_with_owner_only_permissions() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir().unwrap();

    // A brand-new file created by `save` must be 0600, not merely its parent:
    // `write_private` persists a 0600 temporary file (private_file.rs:47-56).
    let fresh = dir.path().join("fresh-settings.json");
    Settings::default().save(&fresh).unwrap();
    let fresh_mode = std::fs::metadata(&fresh).unwrap().permissions().mode() & 0o777;
    assert_eq!(fresh_mode, 0o600, "a new settings.json must be owner-only");

    // An existing world-readable file is replaced, and the replacement must
    // correct the mode instead of inheriting the old one.
    let path = dir.path().join("settings.json");
    std::fs::write(&path, br#"{"email":"old@example.com"}"#).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert_eq!(
        std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o644,
        "the fixture must really be world-readable before save"
    );

    Settings {
        email: "new@example.com".to_string(),
        ..Default::default()
    }
    .save(&path)
    .unwrap();

    let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600, "settings.json itself must be 0600 after save");
    assert_eq!(Settings::load(&path).email, "new@example.com");
}

#[test]
fn passphrase_separator_cap_is_applied_on_a_utf8_boundary_and_persisted() {
    use crate::limits::MAX_PASSPHRASE_SEPARATOR_LEN;

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("settings.json");
    // Multi-byte characters make a byte-based cut invalid; the shared
    // `truncate_to_limit` must stop on a character boundary.
    let separator = "あ".repeat(MAX_PASSPHRASE_SEPARATOR_LEN + 3);
    let settings = Settings {
        passphrase_generator: crate::generator::PassphraseSettings {
            separator: separator.clone(),
            ..Default::default()
        },
        ..Default::default()
    };
    settings.save(&path).unwrap();

    let expected = "あ".repeat(MAX_PASSPHRASE_SEPARATOR_LEN);
    let raw: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    assert_eq!(
        raw["passphrase_generator"]["separator"],
        serde_json::json!(expected)
    );
    let loaded = Settings::load_detailed(&path).unwrap();
    assert_eq!(loaded.passphrase_generator.separator, expected);
    // `save()` writes the sanitized value without mutating the caller.
    assert_eq!(settings.passphrase_generator.separator, separator);

    // The load path clamps a hand-edited file the same way.
    std::fs::write(
        &path,
        serde_json::json!({ "passphrase_generator": { "separator": separator } }).to_string(),
    )
    .unwrap();
    assert_eq!(
        Settings::load_detailed(&path)
            .unwrap()
            .passphrase_generator
            .separator,
        expected
    );
}

#[cfg(unix)]
#[test]
fn non_regular_files_including_fifos_and_devices_are_rejected_without_blocking() {
    let dir = tempfile::tempdir().unwrap();
    let fifo = dir.path().join("settings.fifo");
    let status = std::process::Command::new("mkfifo")
        .arg(&fifo)
        .status()
        .expect("mkfifo should be available on Unix");
    assert!(status.success(), "mkfifo failed: {status}");

    assert_eq!(
        Settings::load_detailed(&fifo).err(),
        Some(SettingsLoadError::ReadFailed),
        "a FIFO must be rejected before open without blocking"
    );
    assert!(load_advisories(&fifo).is_empty());
    assert_eq!(super::file_schema_version(&fifo), None);

    // A symlink pointing at a FIFO must also fail closed without blocking.
    let link = dir.path().join("settings-link.json");
    std::os::unix::fs::symlink(&fifo, &link).unwrap();
    assert_eq!(
        Settings::load_detailed(&link).err(),
        Some(SettingsLoadError::ReadFailed),
        "a symlink to a FIFO must be rejected before open"
    );

    // Character devices like /dev/null are not regular files either.
    assert_eq!(
        Settings::load_detailed("/dev/null").err(),
        Some(SettingsLoadError::ReadFailed),
        "/dev/null must be classified as ReadFailed, not ParseFailed"
    );
}
