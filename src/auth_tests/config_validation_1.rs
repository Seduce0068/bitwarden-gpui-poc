use super::*;

#[test]
fn valid_config_passes_validation() {
    assert_eq!(validate_config(&config()), Ok(()));
}

#[test]
fn every_empty_field_is_rejected() {
    let mut value = config();
    value.server_url.clear();
    assert_eq!(
        validate_config(&value),
        Err(AuthError::MissingField("server_url"))
    );

    let mut value = config();
    value.client_id = "  ".into();
    assert_eq!(
        validate_config(&value),
        Err(AuthError::MissingField("client_id"))
    );

    let mut value = config();
    value.client_secret = SecretString::from(String::new());
    assert_eq!(
        validate_config(&value),
        Err(AuthError::MissingField("client_secret"))
    );

    let mut value = config();
    value.email.clear();
    assert_eq!(
        validate_config(&value),
        Err(AuthError::MissingField("email"))
    );

    let mut value = config();
    value.master_password = SecretString::from(String::new());
    assert_eq!(
        validate_config(&value),
        Err(AuthError::MissingField("master_password"))
    );
}

#[test]
fn insecure_and_malformed_urls_are_rejected() {
    let mut value = config();
    value.server_url = "http://vault.example.com".into();
    assert_eq!(validate_config(&value), Err(AuthError::InvalidServerUrl));

    let mut value = config();
    value.server_url = "not a url".into();
    assert_eq!(validate_config(&value), Err(AuthError::InvalidServerUrl));

    // A loopback http URL is the one exception openwarden allows.
    let mut value = config();
    value.server_url = "http://127.0.0.1:8080".into();
    assert_eq!(validate_config(&value), Ok(()));
}

#[test]
fn device_is_stable_and_typed_for_linux() {
    let device = device_for_installation("install-1234");
    assert_eq!(device.identifier, "install-1234");
    assert_eq!(device.device_type, Device::LINUX_CLI);
    assert_eq!(device.name, "Bitwarden GPUI PoC");
}

#[test]
fn device_for_installation_forwards_the_identifier_verbatim() {
    // Pure constructor check: every caller builds the openwarden `Device` from
    // the same persisted string, so the identifier reaches the network layer
    // unchanged. This test deliberately does not perform a sync (no network).
    let id = crate::settings::generate_device_id().unwrap();
    let first = device_for_installation(&id);
    let resync = device_for_installation(&id);
    assert_eq!(first.identifier, id);
    assert_eq!(resync.identifier, first.identifier);
    assert_eq!(first.name, resync.name);
    assert_eq!(first.device_type, resync.device_type);

    let another_installation =
        device_for_installation(&crate::settings::generate_device_id().unwrap());
    assert_ne!(another_installation.identifier, first.identifier);
}

#[test]
fn email_validation_rejects_malformed_addresses() {
    assert!(valid_email("alice@example.com"));
    // Surrounding whitespace from copy-paste is tolerated.
    assert!(valid_email("  alice@example.com  "));
    assert!(!valid_email(""));
    assert!(!valid_email("alice"));
    assert!(!valid_email("alice@"));
    assert!(!valid_email("@example.com"));
    assert!(!valid_email("alice@example"));
    assert!(!valid_email("a b@example.com"));
    assert!(!valid_email("a@b@example.com"));
    assert!(!valid_email("alice@ex..ample.com"));
    assert!(!valid_email("alice@example."));
    assert!(!valid_email("alice@.example.com"));
    // The local part follows the same dot rules as the domain: dot-atom
    // cannot start, end, or contain consecutive dots.
    assert!(!valid_email(".alice@example.com"));
    assert!(!valid_email("alice.@example.com"));
    assert!(!valid_email("al..ice@example.com"));
    assert!(!valid_email(".alice.@example.com"));
    assert!(valid_email("al.ice@example.com"));

    let mut value = config();
    value.email = "not-an-email".into();
    assert_eq!(validate_config(&value), Err(AuthError::InvalidEmail));
}

#[test]
fn validation_fails_before_the_timeout_race() {
    let mut invalid = config();
    invalid.client_id.clear();
    let result = smol::block_on(authenticate_with_timeout(
        &invalid,
        "device",
        std::time::Duration::from_millis(0),
    ));
    assert_eq!(result.err(), Some(AuthError::MissingField("client_id")));
}

#[test]
fn invisible_only_credentials_are_rejected_symmetrically() {
    // `master_password` used to be checked with only `trim().is_empty()`, so a
    // paste artifact made of Unicode Cf characters passed validation while the
    // same value in `client_id` / `client_secret` was reported as missing. All
    // three fields now share `credential_is_blank` (auth.rs:442-446).
    for invisible in ["\u{200b}", "\u{200d}\u{2060}", "\u{ad}\u{feff}"] {
        let mut value = config();
        value.client_id = invisible.to_string();
        assert_eq!(
            validate_config(&value),
            Err(AuthError::MissingField("client_id")),
            "{invisible:?}"
        );

        let mut value = config();
        value.client_secret = SecretString::from(invisible.to_string());
        assert_eq!(
            validate_config(&value),
            Err(AuthError::MissingField("client_secret")),
            "{invisible:?}"
        );

        let mut value = config();
        value.master_password = SecretString::from(invisible.to_string());
        assert_eq!(
            validate_config(&value),
            Err(AuthError::MissingField("master_password")),
            "{invisible:?}"
        );
    }
    // A single visible character next to an invisible one makes the field
    // present on every path, so the blank rule does not reject real input.
    let mut value = config();
    value.master_password = SecretString::from("\u{200b}p".to_string());
    assert_eq!(validate_config(&value), Ok(()));
}

#[test]
fn embedded_cf_cc_in_credentials_is_present_but_rejected_in_email() {
    // `credential_is_blank` only rejects values made entirely of invisible
    // characters (auth.rs:442-446); a visible character makes the field
    // present. `valid_email` is stricter: any embedded Cf or Cc rejects the
    // whole address (auth.rs:459-488). Pin the contrast so a partial paste
    // artifact is classified consistently across the two field families.
    for invisible in ['\u{200b}', '\u{0}'] {
        let credential = format!("a{invisible}b");
        assert!(
            !super::credential_is_blank(&credential),
            "{credential:?} has visible letters"
        );
        let mut value = config();
        value.client_id = credential.clone();
        value.client_secret = SecretString::from(credential.clone());
        value.master_password = SecretString::from(credential);
        assert_eq!(validate_config(&value), Ok(()), "{invisible:?}");

        let email = format!("alice{invisible}@example.com");
        assert!(!valid_email(&email), "{email:?}");
        let mut invalid = config();
        invalid.email = email;
        assert_eq!(validate_config(&invalid), Err(AuthError::InvalidEmail));
    }
}

#[test]
fn email_validation_rejects_format_characters() {
    // Zero-width space/joiner, word joiner, BOM, bidi controls, Arabic letter
    // mark and soft hyphen are all in the Unicode Cf category.
    for invisible in [
        '\u{200b}', '\u{200d}', '\u{2060}', '\u{feff}', '\u{202a}', '\u{202e}', '\u{061c}',
        '\u{ad}',
    ] {
        let email = format!("alice{invisible}@example.com");
        assert!(
            !valid_email(&email),
            "Cf character U+{:04X} was accepted",
            invisible as u32
        );
        let mut value = config();
        value.email = email;
        assert_eq!(validate_config(&value), Err(AuthError::InvalidEmail));
    }
    // A format character in the domain is rejected as well.
    assert!(!valid_email("alice@exa\u{200d}mple.com"));
    // Ordinary non-ASCII letters are still fine.
    assert!(valid_email("\u{e4}lice@example.com"));
}

#[test]
fn every_unicode_cf_range_is_rejected_in_an_email() {
    // `crate::limits::is_format_character` lists 21 disjoint ranges/characters
    // from Unicode 16.0's Cf category (limits.rs). The older regression test
    // samples only eight of them; cover every arm here (start, middle where
    // the range has one, and end) through both the primitive and the email
    // validator, so a shortened list cannot slip through unnoticed.
    const CF_RANGES: &[(u32, u32)] = &[
        (0x00ad, 0x00ad),
        (0x0600, 0x0605),
        (0x061c, 0x061c),
        (0x06dd, 0x06dd),
        (0x070f, 0x070f),
        (0x0890, 0x0891),
        (0x08e2, 0x08e2),
        (0x180e, 0x180e),
        (0x200b, 0x200f),
        (0x202a, 0x202e),
        (0x2060, 0x2064),
        (0x2066, 0x206f),
        (0xfeff, 0xfeff),
        (0xfff9, 0xfffb),
        (0x110bd, 0x110bd),
        (0x110cd, 0x110cd),
        (0x13430, 0x1343f),
        (0x1bca0, 0x1bca3),
        (0x1d173, 0x1d17a),
        (0xe0001, 0xe0001),
        (0xe0020, 0xe007f),
    ];
    assert_eq!(CF_RANGES.len(), 21, "the Cf list has 21 arms");
    for &(start, end) in CF_RANGES {
        assert!(start <= end, "bad range U+{start:04X}..U+{end:04X}");
        let mut points = vec![start, end];
        if end > start + 1 {
            points.push(start + (end - start) / 2);
        }
        for point in points {
            let ch = char::from_u32(point)
                .unwrap_or_else(|| panic!("U+{point:04X} is not a scalar value"));
            assert!(
                crate::limits::is_format_character(ch),
                "U+{point:04X} missing from the Cf list"
            );
            let email = format!("alice{ch}@example.com");
            assert!(!valid_email(&email), "U+{point:04X} accepted: {email:?}");
            let mut value = config();
            value.email = email;
            assert_eq!(
                validate_config(&value),
                Err(AuthError::InvalidEmail),
                "U+{point:04X}"
            );
        }
    }

    // Just outside a range the character is ordinary (these neighbours are
    // unassigned or non-Cf), so the assertions above are about the Cf policy
    // rather than a blanket rejection of non-ASCII input.
    for ch in ['\u{00ae}', '\u{0606}', '\u{2065}', '\u{e001f}', '\u{e0080}'] {
        assert!(
            !crate::limits::is_format_character(ch),
            "U+{:04X} should not be Cf",
            ch as u32
        );
        assert!(valid_email(&format!("alice{ch}@example.com")));
    }
}

#[test]
fn email_case_is_folded_by_openwarden_derive_not_by_our_config_layer() {
    // Our config layer trims but preserves case (auth.rs:1189-1200). The
    // dependency is the layer that folds it: openwarden 0.1.1's
    // `MasterKey::derive` calls `normalize_email` = `trim().to_lowercase()`
    // (openwarden-0.1.1/src/kdf.rs:168-189), so the earlier claim that a
    // mixed-case address derived a different key was wrong. Pin both halves.
    const MIXED: &str = "Alice.MIXED@Example.COM";
    assert!(valid_email(MIXED));
    let mut value = config();
    value.email = format!("  {MIXED}\t");
    assert_eq!(validate_config(&value), Ok(()));
    clamp_auth_config(&mut value);
    assert_eq!(
        value.email, MIXED,
        "clamp trims padding but does not fold case"
    );
    // Re-applying the cap is a no-op and must not fold case either.
    clamp_auth_config(&mut value);
    assert_eq!(
        value.email, MIXED,
        "our config layer keeps the original case"
    );

    // The real derive is case-insensitive. Use a cheap, policy-valid PBKDF2
    // KDF so this is deterministic and needs no server or clock.
    let cheap = KdfPolicy {
        pbkdf2_min_iterations: 2,
        ..KdfPolicy::default()
    };
    let kdf = Kdf::Pbkdf2 { iterations: 2 };
    let password = SecretString::from("correct horse".to_string());
    let from_mixed = MasterKey::derive(&password, MIXED, &kdf, &cheap)
        .expect("a policy-valid KDF must derive a key");
    let from_lower = MasterKey::derive(&password, &MIXED.to_lowercase(), &kdf, &cheap)
        .expect("the lowercase spelling must derive too");
    let from_padded = MasterKey::derive(&password, &format!("  {MIXED}\t"), &kdf, &cheap)
        .expect("the padded spelling must derive too");
    assert_eq!(
        from_mixed.password_hash(&password).expose_secret(),
        from_lower.password_hash(&password).expose_secret(),
        "openwarden normalizes email case before deriving"
    );
    assert_eq!(
        from_mixed.password_hash(&password).expose_secret(),
        from_padded.password_hash(&password).expose_secret(),
        "openwarden also trims the email before deriving"
    );
}

#[test]
fn email_validation_enforces_the_254_character_ceiling() {
    let suffix = "@example.com";
    let local_len = MAX_EMAIL_LEN - suffix.len();
    let at_limit = format!("{}{suffix}", "a".repeat(local_len));
    assert_eq!(at_limit.chars().count(), MAX_EMAIL_LEN);
    assert!(valid_email(&at_limit));

    let too_long = format!("{}{suffix}", "a".repeat(local_len + 1));
    assert_eq!(too_long.chars().count(), MAX_EMAIL_LEN + 1);
    assert!(!valid_email(&too_long));

    let mut value = config();
    value.email = too_long;
    assert_eq!(validate_config(&value), Err(AuthError::InvalidEmail));

    // The ceiling counts characters, not bytes: multibyte letters stay valid.
    let multibyte = format!("{}@example.com", "あ".repeat(local_len));
    assert_eq!(multibyte.chars().count(), MAX_EMAIL_LEN);
    assert!(valid_email(&multibyte));
}

#[test]
fn email_length_ceiling_is_applied_after_trimming() {
    // `valid_email` trims before counting characters (auth.rs:459-460), and
    // `validate_config` delegates to it with the raw field (auth.rs:749).
    // Padding must therefore be ignored at the MAX_EMAIL_LEN boundary, not
    // counted as part of the address.
    let suffix = "@example.com";
    let local_len = MAX_EMAIL_LEN - suffix.len();
    let at_limit = format!("{}{suffix}", "a".repeat(local_len));

    let padded_at_limit = format!(" \t{at_limit}\n");
    assert_eq!(padded_at_limit.trim().chars().count(), MAX_EMAIL_LEN);
    assert!(valid_email(&padded_at_limit));
    let mut accepted = config();
    accepted.email = padded_at_limit;
    assert_eq!(validate_config(&accepted), Ok(()));

    // One character past the ceiling after trimming is still rejected, even
    // when the raw field is much longer because of the surrounding padding.
    let too_long = format!("{}{suffix}", "a".repeat(local_len + 1));
    let padded_too_long = format!("\u{3000}{too_long}  ");
    assert_eq!(padded_too_long.trim().chars().count(), MAX_EMAIL_LEN + 1);
    assert!(!valid_email(&padded_too_long));
    let mut rejected = config();
    rejected.email = padded_too_long;
    assert_eq!(validate_config(&rejected), Err(AuthError::InvalidEmail));
}

#[test]
fn email_cap_counts_characters_not_rfc_octets_at_the_auth_boundary() {
    // `MAX_EMAIL_LEN` is derived from RFC 5321's 254-octet path limit, but the
    // auth layer counts `str::chars()` (auth.rs:448-462) just like
    // `truncate_to_limit` (limits.rs:6-22). Pin that documented mismatch at
    // both auth entry points: an address exactly at the character cap is
    // accepted even when its UTF-8 encoding and its local part blow past every
    // RFC octet budget, and one extra character is rejected.
    const SUFFIX: &str = "@example.com";
    const RFC_LOCAL_PART_OCTETS: usize = 64;
    assert_eq!(MAX_EMAIL_LEN, 254);

    let local_len = MAX_EMAIL_LEN - SUFFIX.len();
    let multibyte = format!("{}{SUFFIX}", "あ".repeat(local_len));
    let expected_bytes = local_len * 'あ'.len_utf8() + SUFFIX.len();
    assert_eq!(multibyte.chars().count(), MAX_EMAIL_LEN);
    assert_eq!(multibyte.len(), expected_bytes);
    assert!(
        multibyte.len() > MAX_EMAIL_LEN,
        "the wire budget is exceeded"
    );
    assert!(
        local_len * 'あ'.len_utf8() > RFC_LOCAL_PART_OCTETS,
        "no local-part/domain octet split is enforced"
    );

    assert!(valid_email(&multibyte));
    let mut accepted = config();
    accepted.email = multibyte.clone();
    assert_eq!(validate_config(&accepted), Ok(()));

    // The clamp uses the same character unit: an at-cap multibyte address is
    // preserved byte-for-byte rather than truncated at an octet boundary.
    let mut clamped = config();
    clamped.email = multibyte.clone();
    clamp_auth_config(&mut clamped);
    assert_eq!(clamped.email, multibyte);

    // A single extra ASCII byte still crosses the *character* cap: validation
    // rejects it and the clamp trims it back to the same 254-character value.
    let too_long = format!("{multibyte}a");
    assert_eq!(too_long.chars().count(), MAX_EMAIL_LEN + 1);
    assert_eq!(too_long.len(), expected_bytes + 1);
    assert!(!valid_email(&too_long));
    let mut rejected = config();
    rejected.email = too_long.clone();
    assert_eq!(validate_config(&rejected), Err(AuthError::InvalidEmail));
    let mut trimmed = config();
    trimmed.email = too_long;
    clamp_auth_config(&mut trimmed);
    assert_eq!(trimmed.email, multibyte);
    assert_eq!(trimmed.email.chars().count(), MAX_EMAIL_LEN);
}

#[test]
fn server_url_length_ceiling_is_applied_after_trimming() {
    // `validate_config` / `authenticate_inner` trim the URL before parsing it,
    // but the clamp used to count characters first (auth.rs:393-428). Padding
    // must be removed before the cap, otherwise an at-limit URL with a stray
    // trailing newline loses its tail and becomes a different endpoint.
    let prefix = "https://vault.example.com/";
    let base = format!("{prefix}{}", "p".repeat(MAX_SERVER_URL_LEN - prefix.len()));
    assert_eq!(base.chars().count(), MAX_SERVER_URL_LEN);

    // A short padded URL is trimmed even when the cap is not reached.
    let mut short = config();
    short.server_url = "  https://vault.example.com\t".to_string();
    clamp_auth_config(&mut short);
    assert_eq!(short.server_url, "https://vault.example.com");
    assert_eq!(validate_config(&short), Ok(()));

    // Exactly at the ceiling after trimming: the whole URL survives, even
    // though the raw field is longer than the cap because of the padding.
    let mut at_limit = config();
    at_limit.server_url = format!(" \t{base}\n");
    assert!(at_limit.server_url.chars().count() > MAX_SERVER_URL_LEN);
    clamp_auth_config(&mut at_limit);
    assert_eq!(at_limit.server_url, base);
    assert_eq!(at_limit.server_url.chars().count(), MAX_SERVER_URL_LEN);
    assert_eq!(validate_config(&at_limit), Ok(()));

    // One character past the ceiling after trimming is still truncated, and
    // the retained text is the original prefix (Unicode padding is ignored).
    let too_long = format!("{base}x");
    let mut clamped = config();
    clamped.server_url = format!("\u{3000}{too_long}  ");
    clamp_auth_config(&mut clamped);
    assert_eq!(clamped.server_url, base);
    assert_eq!(clamped.server_url.chars().count(), MAX_SERVER_URL_LEN);
    assert_eq!(validate_config(&clamped), Ok(()));

    // Re-applying the cap is a no-op.
    let before = clamped.server_url.clone();
    clamp_auth_config(&mut clamped);
    assert_eq!(clamped.server_url, before);
}

#[test]
fn truncation_never_splits_a_utf8_character() {
    let mut value = "あいうえお".to_string();
    truncate_to_limit(&mut value, 2);
    assert_eq!(value, "あい");
    // A limit past the end is a no-op; zero clears the whole value.
    truncate_to_limit(&mut value, 10);
    assert_eq!(value, "あい");
    truncate_to_limit(&mut value, 0);
    assert!(value.is_empty());
}

#[test]
fn email_validation_rejects_cc_control_characters() {
    // Cc is not whitespace, so `is_whitespace` alone let NUL and C1 controls
    // through. They must be rejected like the Cf characters in the sibling
    // regression test.
    for control in ['\u{0}', '\u{1}', '\u{1f}', '\u{7f}', '\u{80}', '\u{9f}'] {
        let email = format!("alice{control}@example.com");
        assert!(
            !valid_email(&email),
            "Cc character U+{:04X} was accepted",
            control as u32
        );
        let mut value = config();
        value.email = email;
        assert_eq!(validate_config(&value), Err(AuthError::InvalidEmail));
    }
    assert!(!valid_email("alice@exa\u{0}mple.com"));
}

#[test]
fn hostless_urls_fail_open_in_the_classifier_but_are_rejected_by_self_hosted() {
    // The SSRF classifier has no host to inspect for cannot-be-a-base schemes
    // and deliberately returns false (auth.rs:648-674). That fail-open is only
    // safe because the *server base* parser closes the path: `self_hosted`
    // rejects every host-less URL, so `validate_config` still refuses it.
    // Pinning both halves stops either layer from silently becoming the sole
    // guard.
    use openwarden::ServerUrls;

    for value in [
        "mailto:alice@example.com",
        "data:text/plain,hello",
        "about:blank",
    ] {
        assert!(!is_blocked_server_url_without_dns(value), "{value}");
        assert!(
            ServerUrls::self_hosted(value).is_err(),
            "self_hosted must reject the host-less URL {value}"
        );
        let mut invalid = config();
        invalid.server_url = value.into();
        let error = validate_config(&invalid).unwrap_err();
        assert_eq!(error, AuthError::InvalidServerUrl, "{value}");
        assert!(
            matches!(&error, AuthError::InvalidServerUrlDetail(_)),
            "the parser reason must survive for {value}: {error:?}"
        );
    }
}

#[test]
fn timeout_wins_when_the_login_budget_expires() {
    // Loopback keeps this test free of DNS and external traffic while still
    // passing validation, so the call reaches the race. With a zero-length
    // budget the timer must win over the first network step of the login
    // future.
    let mut local = config();
    local.server_url = "http://127.0.0.1:8080".into();
    let result = timeout_runtime().block_on(authenticate_with_timeout(
        &local,
        "device",
        std::time::Duration::ZERO,
    ));
    assert_eq!(result.err(), Some(AuthError::Timeout));
    assert_eq!(
        AuthError::Timeout.status_message(),
        "ログインがタイムアウトしました"
    );
}

#[test]
fn authenticate_wrapper_matches_the_explicit_default_timeout_on_the_validation_path() {
    // Honest scope: `authenticate()` (auth.rs:1023-1029) is a thin wrapper around
    // `authenticate_with_timeout(..., DEFAULT_LOGIN_TIMEOUT)`. Its timeout
    // argument is not observable from a returned error on a config that reaches
    // the network: proving the watchdog used the default would require waiting
    // the full 30 seconds, and there is no injection seam in the public
    // signature. Validation runs *before* the race, so this test can only pin
    // delegation on the deterministic invalid-config path. The timer itself is
    // covered by `timeout_wins_when_the_login_budget_expires` (explicit zero
    // budget) and `unrepresentable_deadline_takes_the_relative_timer_fallback`;
    // the shared budget value is pinned here so a change cannot hide behind the
    // two calls using the same constant.
    let mut invalid = config();
    invalid.email.clear();
    let wrapped = smol::block_on(authenticate(&invalid, "device")).err();
    let explicit = smol::block_on(authenticate_with_timeout(
        &invalid,
        "device",
        DEFAULT_LOGIN_TIMEOUT,
    ))
    .err();
    assert_eq!(wrapped, Some(AuthError::MissingField("email")));
    assert_eq!(wrapped, explicit);
    assert_eq!(DEFAULT_LOGIN_TIMEOUT, std::time::Duration::from_secs(30));
}

#[test]
fn validate_config_reports_the_first_invalid_field_in_a_fixed_order() {
    // Actual order (auth.rs:736-762): the four MissingField checks for the
    // Settings-backed text fields run first, then the structural `valid_email`
    // check, then the master_password MissingField check, then
    // BlockedServerUrl, and finally the URL parser. In particular the
    // master-password check is *after* the email check, not part of the same
    // first pass, and both field checks precede both URL checks.
    let mut all_bad = config();
    all_bad.server_url = "  ".into();
    all_bad.client_id = "  ".into();
    all_bad.client_secret = SecretString::from("  ".to_string());
    all_bad.email = "not-an-email".into();
    all_bad.master_password = SecretString::from(String::new());
    assert_eq!(
        validate_config(&all_bad),
        Err(AuthError::MissingField("server_url"))
    );

    let mut cases = Vec::new();

    let mut without_server = all_bad.clone();
    without_server.server_url = "https://vault.example.com".into();
    cases.push((without_server.clone(), AuthError::MissingField("client_id")));

    let mut without_client = without_server.clone();
    without_client.client_id = "user.1234".into();
    cases.push((
        without_client.clone(),
        AuthError::MissingField("client_secret"),
    ));

    let mut without_secret = without_client.clone();
    without_secret.client_secret = SecretString::from(CLIENT_SECRET_CANARY.to_string());
    without_secret.email = String::new();
    cases.push((without_secret.clone(), AuthError::MissingField("email")));

    // A non-empty malformed email fires the structural check before the later
    // empty-master-password check. Keep master_password empty here so this case
    // really distinguishes the two orders instead of sidestepping the contest.
    let mut malformed_email = without_secret.clone();
    malformed_email.email = "not-an-email".into();
    cases.push((malformed_email, AuthError::InvalidEmail));

    // Once the email is valid, the empty master password is the next failure;
    // it still wins over both URL-level checks below.
    let mut valid_email = without_secret.clone();
    valid_email.email = "alice@example.com".into();
    cases.push((
        valid_email.clone(),
        AuthError::MissingField("master_password"),
    ));

    // Only after every field passes do the URL checks run, with the link-local
    // classifier ahead of the URL parser.
    let mut blocked = valid_email.clone();
    blocked.master_password = SecretString::from("pw".to_string());
    blocked.server_url = "http://169.254.169.254".into();
    cases.push((blocked, AuthError::BlockedServerUrl));

    let mut insecure = valid_email.clone();
    insecure.master_password = SecretString::from("pw".to_string());
    insecure.server_url = "http://vault.example.com".into();
    cases.push((insecure, AuthError::InvalidServerUrl));

    for (config, expected) in cases {
        assert_eq!(validate_config(&config), Err(expected), "{config:?}");
    }
}

#[test]
fn auth_length_caps_are_reexported_from_limits() {
    // The caps must have a single source of truth in `crate::limits`; the
    // `crate::auth::*` path is kept for the lock-screen input state.
    assert_eq!(MAX_CLIENT_ID_LEN, crate::limits::MAX_CLIENT_ID_LEN);
    assert_eq!(MAX_CLIENT_SECRET_LEN, crate::limits::MAX_CLIENT_SECRET_LEN);
    assert_eq!(
        MAX_MASTER_PASSWORD_LEN,
        crate::limits::MAX_MASTER_PASSWORD_LEN
    );
    assert_eq!(MAX_EMAIL_LEN, crate::limits::MAX_EMAIL_LEN);
    assert_eq!(MAX_SERVER_URL_LEN, crate::limits::MAX_SERVER_URL_LEN);
    assert_eq!(DEFAULT_LOGIN_TIMEOUT, crate::limits::DEFAULT_LOGIN_TIMEOUT);
}

#[test]
fn every_unparseable_or_unsupported_url_is_invalid_server_url() {
    // A URL `url::Url` cannot parse, a host-less URL with no authority, and a
    // scheme `self_hosted` refuses all reach the same parser error arm
    // (auth.rs:758-760). None of these inputs is link-local, so the SSRF
    // classifier must not claim them first; none is blank, so the MissingField
    // check must not fire either. Every one must surface as InvalidServerUrl
    // with the parser detail preserved in the small enum.
    for value in [
        "not a url",                // Url::parse failure: no scheme
        "vault.example.com",        // Url::parse failure: bare relative reference
        "://bad",                   // Url::parse failure: empty scheme
        "https://exa mple.com",     // Url::parse failure: whitespace in host
        "https://",                 // Url::parse failure: empty host
        "mailto:alice@example.com", // parseable, but host-less
        "data:text/plain,hello",    // parseable, but host-less
        "about:blank",              // parseable, but host-less
        "http://vault.example.com", // parseable, but not https / loopback
    ] {
        assert!(
            !is_blocked_server_url_without_dns(value),
            "fixture must not be a blocked host: {value}"
        );
        let mut invalid = config();
        invalid.server_url = value.into();
        let error = validate_config(&invalid).unwrap_err();
        assert_eq!(error, AuthError::InvalidServerUrl, "{value}");
        assert!(
            matches!(&error, AuthError::InvalidServerUrlDetail(_)),
            "the parser reason must survive for {value}: {error:?}"
        );
        // A cause replaces the parenthesised hint, so the family wording is
        // present but the plain `message()` (with its hint) is not a prefix.
        assert!(error.status_message().contains("サーバー URL が不正です"));
    }

    // The only URL-shaped inputs that are NOT InvalidServerUrl are blank ones:
    // the earlier field check reports them as missing (auth.rs:737-739).
    for blank in ["", " ", " \t\n\u{3000}"] {
        let mut missing = config();
        missing.server_url = blank.into();
        assert_eq!(
            validate_config(&missing),
            Err(AuthError::MissingField("server_url")),
            "{blank:?}"
        );
    }
}

#[test]
fn more_than_four_hyphen_parts_fail_open_offline() {
    // Documented limit of `hostname_embeds_link_local` (auth.rs): the
    // hyphenated branch only joins exactly four parts. A five-part literal is
    // not decoded by the network-free classifier, so it fails open until a
    // resolver answer blocks it. Pin the constraint so a future fix is an
    // explicit, reviewed change.
    let alias = "http://169-254-1-1-9.nip.io";
    let host = "169-254-1-1-9.nip.io";
    assert!(!super::hostname_embeds_link_local(host));
    assert!(!is_blocked_server_url_without_dns(alias));
    let metadata: IpAddr = "169.254.169.254".parse().unwrap();
    assert!(is_blocked_server_url_with(alias, |_| vec![metadata]));

    // Control: the four-part spelling of the same literal is decoded offline,
    // so the assertions above are about the part count and not a disabled
    // wildcard-alias rule.
    assert!(super::hostname_embeds_link_local("169-254-1-1.nip.io"));
    assert!(is_blocked_server_url_without_dns(
        "http://169-254-1-1.nip.io"
    ));
}

#[test]
fn padded_email_is_trimmed_before_the_length_cap() {
    // `valid_email` trims before counting characters (auth.rs:459-460), and
    // `clamp_auth_config` now applies the same normalization before truncating
    // (auth.rs:393-428). Padding must therefore never cut the domain tail and
    // silently turn a valid address into a different one.
    let suffix = "@example.com";
    let local_len = MAX_EMAIL_LEN - suffix.len();
    let address = format!("{}{suffix}", "a".repeat(local_len));
    assert_eq!(address.chars().count(), MAX_EMAIL_LEN);
    assert!(valid_email(&address));

    let padded = format!("  {address}\t");
    let mut value = config();
    value.email = padded.clone();
    clamp_auth_config(&mut value);
    assert_eq!(value.email, address, "padding must not morph the address");
    assert_eq!(validate_config(&value), Ok(()));

    // A padded over-long value is capped *after* the trim, so the retained
    // prefix is still the original address rather than leading whitespace.
    let mut over = config();
    over.email = format!(" {address}overlong ");
    clamp_auth_config(&mut over);
    assert_eq!(over.email.chars().count(), MAX_EMAIL_LEN);
    assert_eq!(
        over.email, address,
        "the excess tail is dropped, not the domain"
    );
    assert_eq!(validate_config(&over), Ok(()));
    // Clamping is idempotent: it never reintroduces the padding.
    clamp_auth_config(&mut over);
    assert_eq!(over.email, address);
}

#[test]
fn credential_length_ceiling_is_applied_after_trimming() {
    // `api_key_from`, `user_id_from_client_id` and `validate_config` all trim
    // the credentials before use, so the cap must count the trimmed text
    // (auth.rs:393+). Padding previously consumed part of the budget and cut
    // the tail off an otherwise at-limit id or secret.
    let id = format!("user.{}", "i".repeat(MAX_CLIENT_ID_LEN - "user.".len()));
    assert_eq!(id.chars().count(), MAX_CLIENT_ID_LEN);
    let secret = "s".repeat(MAX_CLIENT_SECRET_LEN);

    let mut padded = config();
    padded.client_id = format!(" \t{id}\n");
    padded.client_secret = SecretString::from(format!(" \t{secret}\n"));
    assert!(padded.client_id.chars().count() > MAX_CLIENT_ID_LEN);
    assert!(padded.client_secret.expose_secret().chars().count() > MAX_CLIENT_SECRET_LEN);
    clamp_auth_config(&mut padded);
    assert_eq!(padded.client_id, id);
    assert_eq!(padded.client_secret.expose_secret(), secret);
    assert_eq!(validate_config(&padded), Ok(()));

    // One visible character past the ceiling is still dropped from the tail,
    // and the retained prefix is the real credential rather than the padding.
    let mut over = config();
    over.client_id = format!(" {id}x  ");
    over.client_secret = SecretString::from(format!(" {secret}x  "));
    clamp_auth_config(&mut over);
    assert_eq!(over.client_id, id);
    assert_eq!(over.client_secret.expose_secret(), secret);
    assert_eq!(validate_config(&over), Ok(()));

    // Re-applying the clamp is a no-op, and the API key built from the clamped
    // config carries the same trimmed credential.
    let before_id = over.client_id.clone();
    let before_secret = over.client_secret.expose_secret().to_string();
    clamp_auth_config(&mut over);
    assert_eq!(over.client_id, before_id);
    assert_eq!(over.client_secret.expose_secret(), before_secret);
    let key = super::api_key_from(&padded);
    assert_eq!(key.client_id, id);
    assert_eq!(key.client_secret.expose_secret(), secret);
}
