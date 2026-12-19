use super::*;

// `ENV_LOCK` and its poison-tolerant `env_lock()` accessor live in
// `crate::limits` so the settings and cache test modules share one
// process-global mutex. The `EnvGuard` in
// `default_path_is_unchanged_after_the_config_environment_changes` restores the
// previous value on drop, but that alone does not stop two tests from changing
// `XDG_CONFIG_HOME` at the same time. Every env-touching test must hold the
// shared lock for its whole body.

#[test]
fn defaults_are_sensible() {
    let settings = Settings::default();
    assert!(settings.server_url.contains("bitwarden"));
    assert!(settings.email.is_empty());
    assert_eq!(settings.idle_lock_seconds, DEFAULT_IDLE_LOCK_SECONDS);
    assert_eq!(
        settings.login_timeout_seconds,
        crate::limits::DEFAULT_LOGIN_TIMEOUT.as_secs()
    );
    assert_eq!(
        settings.clipboard_restore_seconds,
        DEFAULT_CLIPBOARD_RESTORE_SECONDS
    );
}

#[test]
fn round_trip_through_temp_file() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("settings.json");

    let settings = Settings {
        email: "alice@example.com".to_string(),
        server_url: "https://vault.example.com".to_string(),
        thresholds: crate::health::Thresholds {
            weak_bits: 60,
            ..Default::default()
        },
        idle_lock_seconds: 600,
        login_timeout_seconds: 45,
        clipboard_restore_seconds: 60,
        ..Default::default()
    };
    settings.save(&path).expect("failed to save settings");

    let loaded = Settings::load(&path);
    assert_eq!(loaded, settings);
}

#[test]
fn debug_masks_email_and_server_url() {
    let settings = Settings {
        email: "alice@example.com".into(),
        ..Default::default()
    };
    let debug = format!("{settings:?}");
    assert!(!debug.contains("alice@example.com"), "{debug}");
    assert!(debug.contains("[redacted]"), "{debug}");
    // The default URL used to be printed verbatim; it is now masked like the
    // email, so no URL (plain or credential-bearing) reaches a log line.
    assert!(!debug.contains("vault.bitwarden.com"), "{debug}");
    assert!(debug.contains("server_url: \"[redacted]\""), "{debug}");
    // Non-secret fields stay diagnostic: the device id is an identifier.
    assert!(debug.contains("device_id:"), "{debug}");

    // An empty email is rendered as an empty string, not as the redaction
    // marker: the guard in `Settings`'s Debug is on `email.is_empty()`
    // (settings.rs:349-356), matching the empty-URL branch above.
    let empty_email = Settings {
        email: String::new(),
        ..Default::default()
    };
    let empty_debug = format!("{empty_email:?}");
    assert!(empty_debug.contains("email: \"\""), "{empty_debug}");
    assert!(
        !empty_debug.contains("email: \"[redacted]\""),
        "{empty_debug}"
    );
}

#[test]
fn debug_masks_server_url_embedded_credentials_without_mutating_settings() {
    // Same policy as the cache layer's `mask_url_secrets`: userinfo and query
    // credentials must never be rendered. Settings masks the whole value, so
    // neither the host nor the secrets survive in `Debug`.
    let url = "https://user:SECRET-PASS@vault.example.com:8443/path?token=SECRET-TOKEN";
    let settings = Settings {
        server_url: url.into(),
        ..Default::default()
    };
    let debug = format!("{settings:?}");
    for secret in ["SECRET-PASS", "SECRET-TOKEN", "vault.example.com"] {
        assert!(!debug.contains(secret), "leaked {secret}: {debug}");
    }
    assert!(debug.contains("server_url: \"[redacted]\""), "{debug}");
    // Masking is Debug-only; the stored URL stays byte-for-byte identical.
    assert_eq!(settings.server_url, url);

    // An empty URL is rendered as an empty string, never as a redaction marker.
    let empty = Settings {
        server_url: String::new(),
        ..Default::default()
    };
    assert!(format!("{empty:?}").contains("server_url: \"\""));
}

#[test]
fn sanitized_clamps_editable_fields() {
    use crate::limits::{
        MAX_CLIPBOARD_RESTORE_SECONDS, MAX_PASSPHRASE_WORDS, MAX_PASSWORD_LENGTH, MAX_WEAK_BITS,
        MIN_IDLE_LOCK_SECONDS, MIN_LOGIN_TIMEOUT_SECONDS, MIN_STALE_DAYS,
    };

    let settings = Settings {
        idle_lock_seconds: 0,
        login_timeout_seconds: 0,
        clipboard_restore_seconds: 10_000,
        password_generator: crate::generator::PasswordSettings {
            length: 5000,
            ..Default::default()
        },
        passphrase_generator: crate::generator::PassphraseSettings {
            words: 100,
            ..Default::default()
        },
        thresholds: crate::health::Thresholds {
            weak_bits: u32::MAX,
            stale_days: -1,
        },
        ..Default::default()
    };
    let safe = settings.sanitized();
    // The clamp bounds live in `crate::limits`, shared with the UI adjusters
    // and the auth layer; no duplicated magic numbers in this expectation.
    assert_eq!(safe.idle_lock_seconds, MIN_IDLE_LOCK_SECONDS);
    assert_eq!(safe.login_timeout_seconds, MIN_LOGIN_TIMEOUT_SECONDS);
    assert_eq!(
        safe.clipboard_restore_seconds,
        MAX_CLIPBOARD_RESTORE_SECONDS
    );
    assert_eq!(safe.password_generator.length, MAX_PASSWORD_LENGTH);
    assert_eq!(safe.passphrase_generator.words, MAX_PASSPHRASE_WORDS);
    assert_eq!(safe.thresholds.weak_bits, MAX_WEAK_BITS);
    assert_eq!(safe.thresholds.stale_days, MIN_STALE_DAYS);
    assert_eq!(settings.idle_lock_seconds, 0, "sanitized must not mutate");
    assert_eq!(settings.thresholds.weak_bits, u32::MAX);
}

#[test]
fn sanitized_clamps_the_remaining_threshold_bounds() {
    use crate::limits::{MAX_STALE_DAYS, MIN_WEAK_BITS};

    // The opposite ends from `sanitized_clamps_editable_fields`: a too-small
    // weak_bits and an over-large stale_days (settings.rs:706-713).
    let settings = Settings {
        thresholds: crate::health::Thresholds {
            weak_bits: 0,
            stale_days: i64::MAX,
        },
        ..Default::default()
    };
    let safe = settings.sanitized();
    assert_eq!(safe.thresholds.weak_bits, MIN_WEAK_BITS);
    assert_eq!(safe.thresholds.stale_days, MAX_STALE_DAYS);
    // sanitized() is a pure clone-based operation.
    assert_eq!(settings.thresholds.weak_bits, 0);
    assert_eq!(settings.thresholds.stale_days, i64::MAX);

    // The same bounds apply when the values come from a hand-edited file.
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("settings.json");
    std::fs::write(
        &path,
        br#"{"thresholds":{"weak_bits":0,"stale_days":9223372036854775807}}"#,
    )
    .unwrap();
    let loaded = Settings::load_detailed(&path).unwrap();
    assert_eq!(loaded.thresholds.weak_bits, MIN_WEAK_BITS);
    assert_eq!(loaded.thresholds.stale_days, MAX_STALE_DAYS);
}

#[test]
fn out_of_range_numbers_fall_back_per_field() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("settings.json");
    std::fs::write(
        &path,
        br#"{"server_url":"https://range.example",
             "password_generator":{"length":20.5,"lowercase":false},
             "thresholds":{"weak_bits":-1,"stale_days":120}}"#,
    )
    .unwrap();
    let loaded = Settings::load_detailed(&path).unwrap();
    let defaults = Settings::default();

    assert_eq!(loaded.server_url, "https://range.example");
    assert_eq!(
        loaded.password_generator.length,
        defaults.password_generator.length
    );
    assert!(!loaded.password_generator.lowercase);
    assert_eq!(loaded.thresholds.weak_bits, defaults.thresholds.weak_bits);
    assert_eq!(loaded.thresholds.stale_days, 120);
    let _ = std::fs::remove_file(&path);
}

#[test]
fn oversized_file_is_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("settings.json");
    let payload = vec![b' '; MAX_SETTINGS_BYTES as usize + 1];
    std::fs::write(&path, &payload).unwrap();

    assert_eq!(
        Settings::load_detailed(&path).err(),
        Some(SettingsLoadError::TooLarge)
    );
    assert_eq!(Settings::load(&path), Settings::default());
    let _ = std::fs::remove_file(&path);
}

#[test]
fn file_exactly_at_size_limit_is_parsed() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("settings.json");
    let mut payload = br#"{"email":"limit@example.com"}"#.to_vec();
    payload.resize(MAX_SETTINGS_BYTES as usize, b' ');
    std::fs::write(&path, &payload).unwrap();

    let loaded = Settings::load_detailed(&path).unwrap();
    assert_eq!(loaded.email, "limit@example.com");
    let _ = std::fs::remove_file(&path);
}

#[test]
fn tolerance_stops_at_syntax_and_root_shape() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("settings.json");
    // Per-field recovery only applies to object-shaped settings; an array
    // root or invalid JSON still fails the whole file.
    std::fs::write(&path, b"[]").unwrap();
    assert_eq!(
        Settings::load_detailed(&path).err(),
        Some(SettingsLoadError::ParseFailed)
    );
    std::fs::write(&path, b"not json").unwrap();
    assert_eq!(
        Settings::load_detailed(&path).err(),
        Some(SettingsLoadError::ParseFailed)
    );
    // Every scalar root fails the same shape check (not only arrays).
    for scalar in [b"42".as_slice(), b"\"settings\"", b"true", b"null"] {
        std::fs::write(&path, scalar).unwrap();
        assert!(
            matches!(
                Settings::load_detailed(&path).err(),
                Some(SettingsLoadError::ParseFailed)
            ),
            "scalar root {scalar:?} must be rejected by shape"
        );
    }
    let _ = std::fs::remove_file(&path);
}

#[test]
fn shared_field_edits_are_owned_by_settings() {
    use crate::settings::SharedSettingsField;
    let mut settings = Settings::default();
    settings.server_url.clear();
    settings.email.clear();
    settings.push_shared_text(SharedSettingsField::ServerUrl, "https://example.com");
    settings.push_shared_text(SharedSettingsField::Email, "a@b.example");
    assert_eq!(settings.server_url, "https://example.com");
    assert_eq!(settings.email, "a@b.example");

    settings.pop_shared_char(SharedSettingsField::ServerUrl);
    settings.pop_shared_char(SharedSettingsField::Email);
    assert_eq!(settings.server_url, "https://example.co");
    assert_eq!(settings.email, "a@b.exampl");
}

#[test]
fn settings_error_round_trip_keeps_status_text() {
    use crate::error::OTHER_ERROR_MESSAGE;
    let settings = SettingsLoadError::Other("設定固有の失敗");
    assert_eq!(AppError::from(settings).message(), "設定固有の失敗");
    let unexpected = AppError::RandomUnavailable;
    assert_eq!(
        SettingsLoadError::from(unexpected).message(),
        OTHER_ERROR_MESSAGE
    );
}

#[test]
fn shared_field_edits_respect_the_auth_caps() {
    use crate::limits::{MAX_EMAIL_LEN, MAX_SERVER_URL_LEN};
    use crate::settings::SharedSettingsField;

    let mut settings = Settings::default();
    settings.server_url.clear();
    settings.email.clear();
    settings.push_shared_text(
        SharedSettingsField::ServerUrl,
        &format!("https://u.example/{}", "s".repeat(MAX_SERVER_URL_LEN)),
    );
    settings.push_shared_text(
        SharedSettingsField::Email,
        &format!("{}@example.com", "a".repeat(MAX_EMAIL_LEN)),
    );
    assert_eq!(settings.server_url.chars().count(), MAX_SERVER_URL_LEN);
    assert_eq!(settings.email.chars().count(), MAX_EMAIL_LEN);

    // The caps are applied on every append, not only on save.
    settings.push_shared_text(SharedSettingsField::Email, "EXTRA");
    assert_eq!(settings.email.chars().count(), MAX_EMAIL_LEN);
    assert!(!settings.email.contains("EXTRA"));
}

#[test]
fn format_characters_are_dropped_from_pushed_email_text() {
    use crate::settings::SharedSettingsField;

    let mut settings = Settings::default();
    settings.email.clear();
    settings.push_shared_text(SharedSettingsField::Email, "alice");
    // Zero-width space (Cf) between the local part and the domain: accepting
    // it would persist an address that `valid_email` later rejects.
    settings.push_shared_text(SharedSettingsField::Email, "\u{200b}@example.com");
    assert_eq!(settings.email, "alice@example.com");
    assert!(!crate::limits::has_format_character(&settings.email));
    assert!(crate::auth::valid_email(&settings.email));

    // Bidi override and soft hyphen are Cf too; a whole pasted chunk is
    // rejected as one input, and later clean input still works.
    settings.push_shared_text(SharedSettingsField::Email, "\u{202e}evil");
    settings.push_shared_text(SharedSettingsField::Email, "\u{ad}");
    assert_eq!(settings.email, "alice@example.com");
    settings.push_shared_text(SharedSettingsField::Email, "+tag");
    assert_eq!(settings.email, "alice@example.com+tag");

    // The URL field keeps the legacy behaviour: only the length cap applies.
    settings.server_url.clear();
    settings.push_shared_text(
        SharedSettingsField::ServerUrl,
        "https://ex\u{200b}ample.com",
    );
    assert!(settings.server_url.contains('\u{200b}'));
}

#[test]
fn sanitized_clamps_length_and_words_at_both_ends() {
    use crate::limits::{MIN_PASSPHRASE_WORDS, MIN_PASSWORD_LENGTH};

    let settings = Settings {
        password_generator: crate::generator::PasswordSettings {
            length: 0,
            ..Default::default()
        },
        passphrase_generator: crate::generator::PassphraseSettings {
            words: 0,
            ..Default::default()
        },
        ..Default::default()
    };
    let safe = settings.sanitized();
    assert_eq!(safe.password_generator.length, MIN_PASSWORD_LENGTH);
    assert_eq!(safe.passphrase_generator.words, MIN_PASSPHRASE_WORDS);
    // The original remains untouched (regression guard for the clone-based
    // implementation).
    assert_eq!(settings.password_generator.length, 0);
    assert_eq!(settings.passphrase_generator.words, 0);
}

#[test]
fn sanitized_clamps_shared_text_fields() {
    use crate::limits::{MAX_EMAIL_LEN, MAX_SERVER_URL_LEN};

    let settings = Settings {
        server_url: "s".repeat(MAX_SERVER_URL_LEN + 10),
        email: "e".repeat(MAX_EMAIL_LEN + 10),
        ..Default::default()
    };
    let safe = settings.sanitized();
    assert_eq!(safe.server_url.chars().count(), MAX_SERVER_URL_LEN);
    assert_eq!(safe.email.chars().count(), MAX_EMAIL_LEN);
    // sanitized() must remain a pure clone-based operation.
    assert_eq!(settings.server_url.chars().count(), MAX_SERVER_URL_LEN + 10);
    assert_eq!(settings.email.chars().count(), MAX_EMAIL_LEN + 10);
}

#[test]
fn sanitized_uses_the_ui_email_format_policy() {
    use crate::limits::has_format_character;

    // The UI path (push_shared_text) strips a leading ZWSP run and rejects any
    // other `Cf` wholesale. sanitized() must agree, otherwise load() can store
    // an address the login form rejects forever (settings.rs:191-216, 683-687).
    let leading = Settings {
        email: "\u{200b}\u{200c}alice@example.com".into(),
        ..Default::default()
    };
    let safe = leading.sanitized();
    assert_eq!(safe.email, "alice@example.com");
    assert!(!has_format_character(&safe.email));
    assert!(crate::auth::valid_email(&safe.email));

    // Bidi override and an interior zero-width character are rejected whole.
    for raw in [
        "alice\u{202e}@example.com",
        "al\u{200b}ice@example.com",
        "\u{ad}alice@example.com",
    ] {
        let settings = Settings {
            email: raw.into(),
            ..Default::default()
        };
        let safe = settings.sanitized();
        assert!(
            safe.email.is_empty(),
            "a hand-edited address with an unexpected Cf must be cleared: {raw:?}"
        );
        // sanitized() stays a pure clone-based operation.
        assert_eq!(settings.email, raw);
    }

    // The URL field is not subject to the email structural policy.
    let urls = Settings {
        server_url: "https://ex\u{200b}ample.com".into(),
        ..Default::default()
    };
    assert_eq!(urls.sanitized().server_url, urls.server_url);
}

#[test]
fn sanitized_email_cc_is_kept_but_valid_email_rejects_it() {
    // Documented asymmetry: `normalize_email_text` (settings.rs:201-216) only
    // knows about Unicode `Cf`, so a Cc control (NUL, DEL, C1) survives
    // `sanitized()` unchanged. `auth::valid_email` rejects Cc explicitly
    // (auth.rs:449-454), so such a stored address cannot be used to log in.
    // Pin both halves; the boundary is a settings-layer constraint, not
    // evidence that Cc is an acceptable email character.
    for control in ['\u{0}', '\u{1f}', '\u{7f}', '\u{80}', '\u{9f}'] {
        let raw = format!("alice{control}@example.com");
        let settings = Settings {
            email: raw.clone(),
            ..Default::default()
        };
        let safe = settings.sanitized();
        assert_eq!(safe.email, raw, "Cc U+{:04X} is not a Cf", control as u32);
        assert_eq!(settings.email, raw, "sanitized() must stay a pure clone");
        assert!(
            !crate::auth::valid_email(&safe.email),
            "auth must reject the Cc the settings layer kept: {raw:?}"
        );
    }

    // The Cf mirror image: a leading zero-width run is stripped and the
    // remainder is accepted, while an interior Cf clears the whole address.
    let leading = Settings {
        email: "\u{200b}alice@example.com".into(),
        ..Default::default()
    };
    let safe = leading.sanitized();
    assert_eq!(safe.email, "alice@example.com");
    assert!(crate::auth::valid_email(&safe.email));
    let interior = Settings {
        email: "al\u{200b}ice@example.com".into(),
        ..Default::default()
    };
    assert!(interior.sanitized().email.is_empty());

    // Embedded credentials in the server URL are presentation-redacted, not
    // rewritten: sanitized() keeps the string (only its length is clamped).
    // A Cf/Cc inside that userinfo is preserved too, so Debug's `[redacted]`
    // must not be mistaken for a storage guarantee.
    let raw = "https://user\u{200b}:\u{0}pass@vault.example.com/p";
    let settings = Settings {
        server_url: raw.into(),
        ..Default::default()
    };
    assert_eq!(settings.sanitized().server_url, raw);
    let debug = format!("{settings:?}");
    assert!(debug.contains("server_url: \"[redacted]\""), "{debug}");
    assert!(!debug.contains("pass@vault.example.com"), "{debug}");
}

#[test]
fn normalize_email_text_treats_a_zero_width_only_input_as_empty() {
    // `normalize_email_text` (settings.rs:225-240) distinguishes a leading
    // zero-width run from other `Cf` characters: when the whole input is
    // U+200B..=U+200F, `only_leading_zero_width` is true even though the skip
    // leaves nothing, so the value is accepted and every `Cf` is filtered out
    // into `Some("")` instead of being rejected wholesale with `None`.
    for zero_width in ['\u{200b}', '\u{200c}', '\u{200d}', '\u{200e}', '\u{200f}'] {
        let single = zero_width.to_string();
        assert_eq!(
            super::normalize_email_text(&single),
            Some(String::new()),
            "U+{:04X} alone must normalize to empty: {single:?}",
            zero_width as u32
        );
        let repeated = format!("{zero_width}{zero_width}{zero_width}");
        assert_eq!(
            super::normalize_email_text(&repeated),
            Some(String::new()),
            "a run of U+{:04X} must normalize to empty",
            zero_width as u32
        );
    }
    let mixed = "\u{200b}\u{200d}\u{200f}\u{200c}\u{200e}\u{200b}";
    assert_eq!(
        super::normalize_email_text(mixed),
        Some(String::new()),
        "a mixed zero-width-only run is still one removable prefix"
    );

    // Neighbouring branches stay distinct: plain text is untouched, and a
    // bidi override or a zero-width character after visible text is rejected.
    assert_eq!(
        super::normalize_email_text("alice@example.com"),
        Some("alice@example.com".to_string())
    );
    assert_eq!(super::normalize_email_text(""), Some(String::new()));
    assert_eq!(super::normalize_email_text("\u{202e}"), None);
    assert_eq!(
        super::normalize_email_text("al\u{200b}ice@example.com"),
        None
    );

    // Both public entry points inherit the same branch.
    let stored = Settings {
        email: mixed.to_string(),
        ..Default::default()
    };
    assert_eq!(stored.sanitized().email, "");
    assert_eq!(stored.email, mixed, "sanitized() must stay a pure clone");
    let mut pushed = Settings::default();
    pushed.push_shared_text(SharedSettingsField::Email, mixed);
    assert_eq!(pushed.email, "", "a zero-width-only paste appends nothing");
}

#[test]
fn sanitized_clips_clipboard_delay_to_the_lower_bound() {
    use crate::limits::{MAX_CLIPBOARD_RESTORE_SECONDS, MIN_CLIPBOARD_RESTORE_SECONDS};

    for (input, expected) in [
        (0, MIN_CLIPBOARD_RESTORE_SECONDS),
        (10_000, MAX_CLIPBOARD_RESTORE_SECONDS),
    ] {
        let settings = Settings {
            clipboard_restore_seconds: input,
            ..Default::default()
        };
        assert_eq!(settings.sanitized().clipboard_restore_seconds, expected);
    }
}

#[test]
fn every_leading_200b_to_200f_character_is_stripped_from_email() {
    use crate::limits::has_format_character;
    use crate::settings::SharedSettingsField;

    // U+200C (ZWNJ) used to be rejected unless U+200B came first; the doc
    // promises the whole U+200B..U+200F run is tolerated at the start
    // (settings.rs:95-107, 191-200).
    for prefix in ['\u{200b}', '\u{200c}', '\u{200d}', '\u{200e}', '\u{200f}'] {
        let mut settings = Settings::default();
        settings.email.clear();
        settings.push_shared_text(
            SharedSettingsField::Email,
            &format!("{prefix}alice@example.com"),
        );
        assert_eq!(
            settings.email, "alice@example.com",
            "prefix U+{:04X}",
            prefix as u32
        );

        let from_file = Settings {
            email: format!("{prefix}alice@example.com"),
            ..Default::default()
        }
        .sanitized();
        assert_eq!(from_file.email, "alice@example.com");
        assert!(!has_format_character(&from_file.email));
        assert!(crate::auth::valid_email(&from_file.email));
    }

    // A zero-width character after the first visible character is still
    // rejected wholesale, not filtered in place.
    let interior = Settings {
        email: "al\u{200c}ice@example.com".into(),
        ..Default::default()
    };
    assert!(interior.sanitized().email.is_empty());
}

#[test]
fn sanitized_clamps_idle_and_login_timeouts_at_the_upper_bound() {
    use crate::limits::{MAX_IDLE_LOCK_SECONDS, MAX_LOGIN_TIMEOUT_SECONDS};

    // The sibling test pins the lower ends; these two `.clamp()` calls
    // (settings.rs:689-694) must also reject values above the UI maxima.
    let settings = Settings {
        idle_lock_seconds: MAX_IDLE_LOCK_SECONDS + 1,
        login_timeout_seconds: MAX_LOGIN_TIMEOUT_SECONDS + 1,
        ..Default::default()
    };
    let safe = settings.sanitized();
    assert_eq!(safe.idle_lock_seconds, MAX_IDLE_LOCK_SECONDS);
    assert_eq!(safe.login_timeout_seconds, MAX_LOGIN_TIMEOUT_SECONDS);
    // sanitized() stays a pure clone-based operation.
    assert_eq!(settings.idle_lock_seconds, MAX_IDLE_LOCK_SECONDS + 1);
    assert_eq!(
        settings.login_timeout_seconds,
        MAX_LOGIN_TIMEOUT_SECONDS + 1
    );

    // The extremes cannot overflow the clamp or wrap around.
    let extreme = Settings {
        idle_lock_seconds: u64::MAX,
        login_timeout_seconds: u64::MAX,
        ..Default::default()
    };
    let safe = extreme.sanitized();
    assert_eq!(safe.idle_lock_seconds, MAX_IDLE_LOCK_SECONDS);
    assert_eq!(safe.login_timeout_seconds, MAX_LOGIN_TIMEOUT_SECONDS);
}

#[test]
fn leading_zero_width_run_followed_by_another_cf_is_rejected_wholesale() {
    use crate::settings::SharedSettingsField;

    // Only a leading U+200B..U+200F run is tolerated (settings.rs:95-107, 201-216).
    // A different format character after that run, or a zero-width one after
    // the first visible character, rejects the whole value instead of
    // filtering characters in place — both on the UI input path and on load.
    for raw in [
        "\u{200b}\u{200c}\u{202e}alice@example.com",
        "\u{200b}\u{200f}\u{ad}alice@example.com",
        "\u{200c}\u{200d}\u{200b}al\u{200b}ice@example.com",
    ] {
        let mut pushed = Settings::default();
        pushed.push_shared_text(SharedSettingsField::Email, raw);
        assert!(pushed.email.is_empty(), "pushed {raw:?}");

        let original = Settings {
            email: raw.to_string(),
            ..Default::default()
        };
        assert!(original.sanitized().email.is_empty(), "loaded {raw:?}");
        assert_eq!(original.email, raw, "sanitized() must be a pure clone");
    }

    // A consecutive leading run with no other Cf is stripped completely.
    let clean = Settings {
        email: "\u{200b}\u{200c}\u{200d}alice@example.com".into(),
        ..Default::default()
    }
    .sanitized();
    assert_eq!(clean.email, "alice@example.com");
    assert!(crate::auth::valid_email(&clean.email));
}

#[test]
fn ui_clamp_bounds_come_from_the_shared_limits_module() {
    use crate::limits::{
        MAX_CLIPBOARD_RESTORE_SECONDS, MAX_IDLE_LOCK_MINUTES, MAX_IDLE_LOCK_SECONDS,
        MAX_LOGIN_TIMEOUT_SECONDS, MIN_CLIPBOARD_RESTORE_SECONDS, MIN_IDLE_LOCK_MINUTES,
        MIN_IDLE_LOCK_SECONDS, MIN_LOGIN_TIMEOUT_SECONDS,
    };

    // The UI adjusts idle lock in whole minutes and the other delays in
    // seconds. Both spellings are defined once, in `crate::limits`, so a UI
    // tweak and `Settings::sanitized()` cannot silently disagree.
    assert_eq!(MIN_IDLE_LOCK_MINUTES * 60, MIN_IDLE_LOCK_SECONDS);
    assert_eq!(MAX_IDLE_LOCK_MINUTES * 60, MAX_IDLE_LOCK_SECONDS);
    assert_eq!(MIN_LOGIN_TIMEOUT_SECONDS, MIN_CLIPBOARD_RESTORE_SECONDS);
    assert_eq!(MAX_LOGIN_TIMEOUT_SECONDS, MAX_CLIPBOARD_RESTORE_SECONDS);
}

#[test]
fn hand_edited_generator_bounds_are_clamped_to_the_limits_constants() {
    use crate::limits::{
        MAX_PASSPHRASE_WORDS, MAX_PASSWORD_LENGTH, MIN_PASSPHRASE_WORDS, MIN_PASSWORD_LENGTH,
    };

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("settings.json");
    // Both values are well-typed `usize` in the JSON, so per-field tolerance
    // keeps them and `sanitized()` (settings.rs:698-705) clamps them on load.
    std::fs::write(
        &path,
        br#"{
            "schema_version": 1,
            "password_generator": {"length": 100000},
            "passphrase_generator": {"words": 100000}
        }"#,
    )
    .unwrap();
    let loaded = Settings::load_detailed(&path).unwrap();
    assert_eq!(loaded.password_generator.length, MAX_PASSWORD_LENGTH);
    assert_eq!(loaded.passphrase_generator.words, MAX_PASSPHRASE_WORDS);

    // The lower ends use the same constants, again from a hand-edited file
    // rather than from an in-memory struct.
    std::fs::write(
        &path,
        br#"{
            "schema_version": 1,
            "password_generator": {"length": 0},
            "passphrase_generator": {"words": 0}
        }"#,
    )
    .unwrap();
    let loaded = Settings::load_detailed(&path).unwrap();
    assert_eq!(loaded.password_generator.length, MIN_PASSWORD_LENGTH);
    assert_eq!(loaded.passphrase_generator.words, MIN_PASSPHRASE_WORDS);
}

#[test]
fn default_server_url_is_pinned_to_the_bitwarden_cloud_endpoint() {
    // A missing or hand-edited file falls back to this exact endpoint. Pin the
    // literal rather than just `contains("bitwarden")` so a silent default
    // change is an explicit, reviewed edit (settings.rs:163-179).
    const EXPECTED: &str = "https://vault.bitwarden.com";
    assert_eq!(Settings::default().server_url, EXPECTED);

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("settings.json");
    assert_eq!(Settings::load(&path).server_url, EXPECTED);
    assert_eq!(
        Settings::parse_settings(r#"{"email":"a@example.com"}"#)
            .unwrap()
            .server_url,
        EXPECTED
    );
    // A saved-and-reloaded default stays on the same endpoint.
    Settings::default().save(&path).unwrap();
    assert_eq!(Settings::load(&path).server_url, EXPECTED);
}

#[test]
fn pop_shared_char_is_a_no_op_on_empty_and_pops_consecutive_characters() {
    use crate::settings::SharedSettingsField;

    let mut settings = Settings::default();
    settings.server_url.clear();
    settings.email.clear();

    // An empty field stays empty; `String::pop` returns None and does nothing.
    settings.pop_shared_char(SharedSettingsField::ServerUrl);
    settings.pop_shared_char(SharedSettingsField::Email);
    assert_eq!(settings.server_url, "");
    assert_eq!(settings.email, "");

    // Consecutive pops remove one scalar value each, including a multibyte
    // character (settings.rs:253-262), and never split a UTF-8 sequence.
    settings.push_shared_text(SharedSettingsField::ServerUrl, "xyz");
    settings.push_shared_text(SharedSettingsField::Email, "あい");
    settings.pop_shared_char(SharedSettingsField::ServerUrl);
    settings.pop_shared_char(SharedSettingsField::Email);
    assert_eq!(settings.server_url, "xy");
    assert_eq!(settings.email, "あ");
    settings.pop_shared_char(SharedSettingsField::ServerUrl);
    settings.pop_shared_char(SharedSettingsField::Email);
    assert_eq!(settings.server_url, "x");
    assert_eq!(settings.email, "");

    // Popping past the end is a no-op, and the two fields are independent.
    settings.pop_shared_char(SharedSettingsField::ServerUrl);
    settings.pop_shared_char(SharedSettingsField::Email);
    assert_eq!(settings.server_url, "");
    assert_eq!(settings.email, "");
    settings.push_shared_text(SharedSettingsField::ServerUrl, "keep");
    settings.pop_shared_char(SharedSettingsField::Email);
    assert_eq!(settings.server_url, "keep");
    assert_eq!(settings.email, "");
}

#[test]
fn sanitized_truncates_shared_text_fields_on_multibyte_char_boundaries() {
    use crate::limits::{MAX_EMAIL_LEN, MAX_SERVER_URL_LEN};

    // `sanitized()` applies the same `truncate_to_limit` used by
    // `push_shared_text` (settings.rs:677-688, limits.rs:107-118): the cap
    // counts characters and a 3-byte scalar straddling it is dropped whole.
    let settings = Settings {
        server_url: format!("{}{}", "a".repeat(MAX_SERVER_URL_LEN - 1), "あい"),
        email: format!("{}{}", "a".repeat(MAX_EMAIL_LEN - 1), "あい"),
        ..Default::default()
    };
    let safe = settings.sanitized();

    assert_eq!(safe.server_url.chars().count(), MAX_SERVER_URL_LEN);
    assert_eq!(
        safe.server_url,
        format!("{}あ", "a".repeat(MAX_SERVER_URL_LEN - 1))
    );
    assert_eq!(
        safe.server_url.len(),
        (MAX_SERVER_URL_LEN - 1) + 'あ'.len_utf8()
    );
    assert_eq!(safe.email.chars().count(), MAX_EMAIL_LEN);
    assert_eq!(safe.email, format!("{}あ", "a".repeat(MAX_EMAIL_LEN - 1)));
    assert_eq!(safe.email.len(), (MAX_EMAIL_LEN - 1) + 'あ'.len_utf8());
    // The last admitted scalar is complete; the following one was dropped.
    assert!(safe.email.ends_with('あ'));
    assert!(!safe.email.contains('い'));

    // The email format policy runs before the cap: a leading zero-width run
    // is stripped and may not push a multibyte tail past the boundary.
    let zero_width = Settings {
        email: format!("\u{200b}\u{200d}あ{}", "い".repeat(MAX_EMAIL_LEN)),
        ..Default::default()
    }
    .sanitized();
    assert_eq!(zero_width.email.chars().count(), MAX_EMAIL_LEN);
    assert!(zero_width.email.starts_with('あ'));
    // `s.is_char_boundary(s.len())` is true for every String, so that
    // assertion could never fail. Check the observable truncation result
    // instead: the retained tail is a complete scalar, the byte length is
    // exactly the leading 3-byte 'あ' plus the remaining full-width 'い'
    // scalars, and the stripped Cf characters are gone.
    assert!(zero_width.email.ends_with('い'));
    assert_eq!(
        zero_width.email.len(),
        'あ'.len_utf8() + (MAX_EMAIL_LEN - 1) * 'い'.len_utf8()
    );
    assert!(!zero_width.email.contains('\u{200b}'));
    assert!(!zero_width.email.contains('\u{200d}'));

    // sanitized() stays a pure clone-based operation.
    assert_eq!(settings.server_url.chars().count(), MAX_SERVER_URL_LEN + 1);
    assert_eq!(settings.email.chars().count(), MAX_EMAIL_LEN + 1);
}

#[test]
fn sanitized_truncates_an_overlong_passphrase_separator() {
    use crate::limits::MAX_PASSPHRASE_SEPARATOR_LEN;

    let separator = "x".repeat(MAX_PASSPHRASE_SEPARATOR_LEN + 10);
    let settings = Settings {
        passphrase_generator: crate::generator::PassphraseSettings {
            separator: separator.clone(),
            ..Default::default()
        },
        ..Default::default()
    };
    let safe = settings.sanitized();
    assert_eq!(
        safe.passphrase_generator.separator.chars().count(),
        MAX_PASSPHRASE_SEPARATOR_LEN
    );
    assert_eq!(
        safe.passphrase_generator.separator,
        "x".repeat(MAX_PASSPHRASE_SEPARATOR_LEN)
    );
    // `sanitized()` is a pure clone-based operation.
    assert_eq!(settings.passphrase_generator.separator, separator);

    // Separators within the cap, including the empty one, are untouched.
    for short in ["", "-", "::", "あ"] {
        let settings = Settings {
            passphrase_generator: crate::generator::PassphraseSettings {
                separator: short.to_string(),
                ..Default::default()
            },
            ..Default::default()
        };
        assert_eq!(settings.sanitized().passphrase_generator.separator, short);
    }
}
