use super::*;

#[test]
fn wrong_version_is_rejected() {
    let mut cache = SyncCache::from_body(body(), "https://vault.example.com").unwrap();
    cache.version += 1;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("version-cache.json");
    save(&path, &cache).unwrap();
    assert!(load(&path).is_none());
}

#[test]
fn older_versions_are_version_mismatches_not_parse_failures() {
    // `load_detailed` deserializes the envelope before it compares the version
    // (cache.rs:1145-1152). The sibling tests only pin a *newer* version. Both
    // older shapes must deserialize and then take the same VersionMismatch arm:
    // an explicit `version: 0`, and the pre-version envelope with no key at all.
    let dir = tempfile::tempdir().unwrap();

    let explicit_zero = serde_json::json!({
        "version": 0,
        "user_id": "user-1",
        "server_url": "https://vault.example.com",
        "body": body(),
        "created_at": null,
    });
    let zero_path = dir.path().join("version-zero.json");
    write_fixture(&zero_path, &serde_json::to_vec(&explicit_zero).unwrap());
    let error = load_detailed(&zero_path).unwrap_err();
    assert!(
        matches!(&error, CacheLoadError::VersionMismatch),
        "version=0 must be a version mismatch, not a parse failure: {error:?}"
    );

    let no_version_key = serde_json::json!({
        "user_id": "user-1",
        "server_url": "https://vault.example.com",
        "body": body(),
        "created_at": null,
    });
    let absent_path = dir.path().join("version-absent.json");
    write_fixture(&absent_path, &serde_json::to_vec(&no_version_key).unwrap());
    let error = load_detailed(&absent_path).unwrap_err();
    assert!(
        matches!(&error, CacheLoadError::VersionMismatch),
        "a missing version key must be a version mismatch, not a parse failure: {error:?}"
    );
}

#[test]
fn validation_checks_the_server_and_the_account() {
    let cache = SyncCache::from_body(body(), "https://vault.example.com").unwrap();
    assert!(validate(&cache, "user-1", "https://vault.example.com").is_ok());
    // The account id comes from the personal API key's `client_id`, so both
    // this helper and the restore path reject another account's cache.
    assert_eq!(
        validate(&cache, "other", "https://vault.example.com"),
        Err(SyncCacheError::UserMismatch)
    );
    assert_eq!(cache.user_id, "user-1");
    assert_eq!(
        validate(&cache, "user-1", "https://other.example.com"),
        Err(SyncCacheError::ServerMismatch)
    );
    // The server check wins when both values differ.
    assert_eq!(
        validate(&cache, "other", "https://other.example.com"),
        Err(SyncCacheError::ServerMismatch)
    );
}

#[test]
fn validate_reports_a_parse_failure_and_a_detailed_server_mismatch() {
    let cache = SyncCache::from_body(body(), "https://vault.example.com").unwrap();

    // A cache whose body no longer parses is classified as a parse failure by
    // validate(), not silently accepted because the server matched.
    let mut corrupt = cache.clone();
    corrupt.body = b"not json".to_vec();
    assert!(matches!(
        validate(&corrupt, "user-1", "https://vault.example.com"),
        Err(SyncCacheError::CacheParse(_))
    ));

    // A matching server but a different account is rejected by the account
    // check that shares the restore path's policy.
    assert_eq!(
        validate(&cache, "other", "https://vault.example.com"),
        Err(SyncCacheError::UserMismatch)
    );
    assert_eq!(
        validate(&cache, "user-1", "https://other.example.com"),
        Err(SyncCacheError::ServerMismatch)
    );
    assert_eq!(
        cache_error_message(SyncCacheError::ServerMismatch),
        "キャッシュが別のサーバーのものです"
    );
}

#[test]
fn profile_keys_are_stripped_before_storage() {
    let body = br#"{
        "profile": {
            "id": "user-1",
            "key": "TEST_KEY_PLACEHOLDER",
            "privateKey": "TEST_PRIVATE_KEY_PLACEHOLDER"
        },
        "ciphers": []
    }"#;
    let cache = SyncCache::from_body(body.to_vec(), "https://vault.example.com").unwrap();
    let stored = String::from_utf8(cache.body.clone()).unwrap();
    assert!(!stored.contains("TEST_KEY_PLACEHOLDER"), "{stored}");
    assert!(!stored.contains("TEST_PRIVATE_KEY_PLACEHOLDER"), "{stored}");
    assert!(!stored.contains("privateKey"), "{stored}");
    assert!(!stored.contains("\"key\""), "{stored}");
    assert!(stored.contains("user-1"), "{stored}");
    // A key-less sync body must still be parseable for offline display.
    assert!(cache.sync().is_ok());
}

#[test]
fn pascal_case_profile_keys_are_stripped_before_storage() {
    // A raw body may spell the profile and its key fields in PascalCase,
    // upper case or snake_case. All of them are protected key material and
    // must never reach the on-disk cache, even though `from_body` parses a
    // normalized *copy* of this body for the user id.
    let body = br#"{
        "Profile": {
            "Id": "user-1",
            "Key": "TEST_PASCAL_KEY",
            "PrivateKey": "TEST_PASCAL_PRIVATE_KEY",
            "private_key": "TEST_SNAKE_PRIVATE_KEY",
            "KEY": "TEST_UPPER_KEY",
            "KeyId": "keep-me"
        },
        "Ciphers": []
    }"#;
    let cache = SyncCache::from_body(body.to_vec(), "https://vault.example.com").unwrap();
    let stored = String::from_utf8(cache.body.clone()).unwrap();
    for secret in [
        "TEST_PASCAL_KEY",
        "TEST_PASCAL_PRIVATE_KEY",
        "TEST_SNAKE_PRIVATE_KEY",
        "TEST_UPPER_KEY",
    ] {
        assert!(!stored.contains(secret), "leaked {secret}: {stored}");
    }
    assert!(!stored.contains("\"Key\""), "{stored}");
    assert!(!stored.contains("\"PrivateKey\""), "{stored}");
    // A similarly named but non-secret field must survive the redactor.
    assert!(stored.contains("keep-me"), "{stored}");
    assert!(cache.sync().is_ok());
}

#[test]
fn every_profile_spelling_is_stripped_before_storage() {
    // A crafted body can carry several case variants of `profile`. Redacting
    // only the first one would leave protected keys on disk.
    let body = br#"{
        "PROFILE": { "Id": "user-1" },
        "profile": {
            "Id": "user-1",
            "Key": "SECOND_PROFILE_KEY",
            "PrivateKey": "SECOND_PROFILE_PRIVATE_KEY"
        },
        "Ciphers": []
    }"#;
    let cache = SyncCache::from_body(body.to_vec(), "https://vault.example.com").unwrap();
    let stored = String::from_utf8(cache.body.clone()).unwrap();
    assert!(!stored.contains("SECOND_PROFILE_KEY"), "{stored}");
    assert!(!stored.contains("SECOND_PROFILE_PRIVATE_KEY"), "{stored}");
    assert!(cache.sync().is_ok());
}

#[test]
fn size_limit_beats_version_mismatch_in_load_detailed() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("oversized-and-outdated.json");

    // A file that is both past MAX_CACHE_BYTES and stamped with an unknown
    // version must be classified by the size gate: it runs before parsing, so
    // the wrong version is never even inspected.
    let mut payload =
        br#"{"version":999,"user_id":"user-1","server_url":"https://vault.example.com","body":[],"created_at":null}"#.to_vec();
    payload.resize(MAX_CACHE_BYTES as usize + 1, b' ');
    std::fs::write(&path, &payload).unwrap();
    assert!(matches!(
        load_detailed(&path),
        Err(CacheLoadError::CacheTooLarge)
    ));

    // The same priority holds at the post-parse body-size gate: an oversized
    // body is rejected as too large even though the version also mismatches.
    // Build the envelope directly because `save` refuses an oversized body.
    let mut envelope =
        br#"{"version":999,"user_id":"user-1","server_url":"https://vault.example.com","body":["#
            .to_vec();
    for index in 0..=MAX_CACHE_BODY_BYTES {
        if index > 0 {
            envelope.push(b',');
        }
        envelope.push(b'0');
    }
    envelope.extend_from_slice(br#"],"created_at":null}"#);
    write_fixture(&path, &envelope);
    assert!(matches!(
        load_detailed(&path),
        Err(CacheLoadError::CacheTooLarge)
    ));
}

#[test]
fn secret_profile_keys_ignore_hyphen_and_underscore_separators() {
    // `is_secret_profile_key` folds every separator away before comparing, so
    // a body that spells the fields with hyphens or mixed case cannot smuggle
    // key material onto disk. See cache.rs:459-466.
    for key in [
        "key",
        "Key",
        "KEY",
        "privateKey",
        "private_key",
        "private-key",
        "PRIVATE-KEY",
        "Private-Key",
        "private--key",
        "-key-",
    ] {
        assert!(super::is_secret_profile_key(key), "must be redacted: {key}");
    }
    // Similarly named but non-secret fields must stay searchable/importable.
    for key in [
        "keyId",
        "privateKeyValue",
        "key-id-extra",
        "monkey",
        "id",
        "",
    ] {
        assert!(
            !super::is_secret_profile_key(key),
            "must not be redacted: {key}"
        );
    }
}

#[test]
fn validate_rejects_a_body_user_id_that_disagrees_with_the_envelope() {
    // cache.rs:834-846: matching the envelope is not enough; the parsed body's
    // `Profile.Id` must name the same account. A hand-edited envelope can claim
    // a different id while the encrypted body still belongs to another user.
    let body = br#"{
        "profile": {"id": "user-in-body"},
        "folders": [{"id": "f1", "name": "2.work"}],
        "ciphers": []
    }"#;
    let cache = SyncCache {
        version: SyncCache::VERSION,
        user_id: "user-in-envelope".to_string(),
        server_url: "https://vault.example.com".to_string(),
        body: body.to_vec(),
        created_at: None,
    };
    assert!(cache.sync().is_ok(), "the body itself must be parseable");

    assert_eq!(
        validate(&cache, "user-in-envelope", "https://vault.example.com"),
        Err(SyncCacheError::UserMismatch)
    );
    // Matching the body id does not help: the envelope check still wins.
    assert_eq!(
        validate(&cache, "user-in-body", "https://vault.example.com"),
        Err(SyncCacheError::UserMismatch)
    );

    // A cache whose envelope and body agree remains valid.
    let consistent = SyncCache {
        user_id: "user-in-body".to_string(),
        ..cache
    };
    assert!(validate(&consistent, "user-in-body", "https://vault.example.com").is_ok());
}

#[cfg(target_os = "linux")]
#[test]
fn body_without_profile_id_fails_closed_on_both_validation_paths() {
    let _lock = env_lock();
    let root = tempfile::tempdir().unwrap();
    let _cache_env = EnvGuard::set("XDG_CACHE_HOME", &root.path().join("xdg-cache-home"));
    let _config_env = EnvGuard::set("XDG_CONFIG_HOME", &root.path().join("xdg-config-home"));
    let url = "https://vault.example.com";

    // A syntactically valid body without `profile.id` is not a sync response:
    // `parse_sync` rejects it, so an envelope naming the right server/account
    // must still fail closed instead of being restored offline. The documented
    // second branch ("the resulting id cannot match a non-empty envelope") is
    // reachable after all: an empty-string id is a present `String` and parses,
    // but cannot match a real account (see the sibling test below).
    for raw in [
        br#"{"folders":[],"ciphers":[]}"#.as_slice(),
        br#"{"profile":{},"folders":[],"ciphers":[]}"#.as_slice(),
        br#"{"Profile":{},"Ciphers":[]}"#.as_slice(),
    ] {
        let cache = SyncCache {
            version: SyncCache::VERSION,
            user_id: "user-1".to_string(),
            server_url: url.to_string(),
            body: raw.to_vec(),
            created_at: None,
        };

        assert!(
            matches!(cache.sync(), Err(SyncCacheError::CacheParse(_))),
            "{raw:?}"
        );
        assert!(
            matches!(
                validate(&cache, "user-1", url),
                Err(SyncCacheError::CacheParse(_))
            ),
            "{raw:?}"
        );

        save_default(&cache).unwrap();
        assert!(
            matches!(
                cached_sync_for_detailed(url, "user-1"),
                Err(SyncCacheError::CacheParse(_))
            ),
            "{raw:?}"
        );
        assert!(cached_sync_for(url, "user-1").is_none(), "{raw:?}");
    }
}

#[cfg(target_os = "linux")]
#[test]
fn empty_profile_id_fails_closed_on_both_validation_paths() {
    let _lock = env_lock();
    let root = tempfile::tempdir().unwrap();
    let _cache_env = EnvGuard::set("XDG_CACHE_HOME", &root.path().join("xdg-cache-home"));
    let _config_env = EnvGuard::set("XDG_CONFIG_HOME", &root.path().join("xdg-config-home"));
    let url = "https://vault.example.com";

    // Unlike a *missing* id, an empty-string id is a present `String`: openwarden
    // accepts it and `parse_sync` succeeds. The account comparison in `validate`
    // and in `cached_sync_for_detailed` is therefore the only guard, and an
    // envelope naming a real account must fail closed on both paths.
    for raw in [
        br#"{"profile":{"id":""},"folders":[],"ciphers":[]}"#.as_slice(),
        br#"{"Profile":{"Id":""},"Ciphers":[]}"#.as_slice(),
    ] {
        let cache = SyncCache {
            version: SyncCache::VERSION,
            user_id: "user-1".to_string(),
            server_url: url.to_string(),
            body: raw.to_vec(),
            created_at: None,
        };

        // Pin the premise: parsing succeeds with an empty id, so the rejection
        // below is an account mismatch, not a parse failure.
        assert_eq!(cache.sync().unwrap().user_id(), "", "{raw:?}");
        assert_eq!(
            validate(&cache, "user-1", url),
            Err(SyncCacheError::UserMismatch),
            "{raw:?}"
        );

        save_default(&cache).unwrap();
        assert_eq!(
            cached_sync_for_detailed(url, "user-1").err(),
            Some(SyncCacheError::UserMismatch),
            "{raw:?}"
        );
        assert!(cached_sync_for(url, "user-1").is_none(), "{raw:?}");
    }
}

#[test]
fn simultaneous_server_and_user_mismatch_prefers_server_in_validate() {
    // `validate` (cache.rs:1073-1085) checks the server before the account, so
    // a cache that disagrees on both must report the server reason.
    let cache = SyncCache::from_body(body(), "https://vault.example.com").unwrap();
    let error = validate(&cache, "user-2", "https://other.example.com").unwrap_err();
    assert!(
        matches!(&error, SyncCacheError::ServerMismatch),
        "{error:?}"
    );
    assert_eq!(cache_error_message(error), REASON_SERVER_MISMATCH);

    // Even when the envelope's user id also disagrees with the parsed body,
    // the server check still wins before either account comparison runs.
    let inconsistent = SyncCache {
        user_id: "envelope-user".to_string(),
        ..cache
    };
    let error = validate(&inconsistent, "user-2", "https://other.example.com").unwrap_err();
    assert!(
        matches!(&error, SyncCacheError::ServerMismatch),
        "{error:?}"
    );
}

#[test]
fn wrong_typed_envelope_fields_are_a_parse_failed_cause() {
    // A sibling test pins the "not JSON at all" arm of `load_detailed`. This
    // one pins the same `ParseFailedCause` classification for a syntactically
    // valid envelope whose fields have the wrong JSON types: serde must reject
    // the whole value, the parser text must remain reachable through
    // `Error::source()`, and the status reason must stay "corrupt" rather than
    // being mislabelled as an outdated version or an oversized body.
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("wrong-typed-envelope.json");
    let envelope = br#"{
        "version": "1",
        "user_id": 42,
        "server_url": false,
        "body": "not-an-array",
        "created_at": "yesterday"
    }"#;
    write_fixture(&path, envelope);

    let error = load_detailed(&path).unwrap_err();
    assert!(
        matches!(&error, CacheLoadError::ParseFailedCause(_)),
        "{error:?}"
    );
    let source = std::error::Error::source(&error)
        .expect("the serde type error must stay reachable")
        .to_string();
    assert!(!source.is_empty());
    assert_ne!(source, error.message());
    assert_eq!(cache_error_message(error), REASON_CORRUPT);
}

#[test]
fn server_mismatch_is_reported_before_the_body_is_parsed() {
    let cache = SyncCache::from_body(body(), "https://vault.example.com").unwrap();
    let mut corrupt = cache.clone();
    corrupt.body = b"not json".to_vec();

    // `validate` compares the server before parsing the body (cache.rs:1167-1179),
    // so a wrong server wins even when the body is corrupt too.
    assert_eq!(
        validate(&corrupt, "user-1", "https://other.example.com"),
        Err(SyncCacheError::ServerMismatch)
    );
    // Premise: with the server matching, the same body is a parse failure.
    assert!(matches!(
        validate(&corrupt, "user-1", "https://vault.example.com"),
        Err(SyncCacheError::CacheParse(_))
    ));
}

#[test]
fn from_body_stores_empty_and_malformed_server_urls_verbatim() {
    // `SyncCache::from_body` (cache.rs:793-808) copies `server_url` verbatim: it
    // validates neither syntax nor the SSRF policy. An empty or malformed URL
    // is therefore a stored-value property, not a constructor error, and
    // `validate` keeps comparing it byte-for-byte (cache.rs:1256-1268).
    for url in [
        "",
        "   ",
        "not a url",
        "http://169.254.169.254",
        "ftp://vault.example.com",
    ] {
        let cache = SyncCache::from_body(body(), url).unwrap();
        assert_eq!(cache.server_url, url, "the URL must not be rewritten");
        assert!(cache.sync().is_ok());
        assert_eq!(validate(&cache, "user-1", url), Ok(()));
        assert_eq!(
            validate(&cache, "user-1", "https://other.example.com"),
            Err(SyncCacheError::ServerMismatch)
        );
    }
}

#[test]
fn empty_account_ids_fail_closed_on_validate() {
    let url = "https://vault.example.com";
    let cache = SyncCache {
        version: SyncCache::VERSION,
        user_id: String::new(),
        server_url: url.to_string(),
        body: br#"{"profile":{"id":""},"folders":[],"ciphers":[]}"#.to_vec(),
        created_at: None,
    };
    // Premise: an empty id is a present `String`, so parsing succeeds and the
    // only possible guard is the account comparison (not a parse failure).
    assert_eq!(cache.sync().unwrap().user_id(), "");

    // Two blanks used to compare equal and let the cache through (fail-open).
    assert_eq!(validate(&cache, "", url), Err(SyncCacheError::UserMismatch));
    // A trusted caller cannot unlock an anonymous cache either.
    assert_eq!(
        validate(&cache, "user-1", url),
        Err(SyncCacheError::UserMismatch)
    );

    // Direct helper contract: empty on either side never matches, even when
    // both sides are blank. The server is checked before this guard, so a
    // mismatch there still wins (pinned by the sibling priority tests).
    assert!(super::account_ids_match("user-1", "user-1"));
    assert!(!super::account_ids_match("", ""));
    assert!(!super::account_ids_match("", "user-1"));
    assert!(!super::account_ids_match("user-1", ""));
}

#[cfg(target_os = "linux")]
#[test]
fn non_string_profile_id_fails_closed_on_both_validation_paths() {
    let _lock = env_lock();
    let root = tempfile::tempdir().unwrap();
    let _cache_env = EnvGuard::set("XDG_CACHE_HOME", &root.path().join("xdg-cache-home"));
    let _config_env = EnvGuard::set("XDG_CONFIG_HOME", &root.path().join("xdg-config-home"));
    let url = "https://vault.example.com";

    // `profile.id` is a string on the sync wire. A hand-built envelope may carry
    // a number / bool / null there: unlike a missing or empty id, the body is
    // valid JSON but not a sync response. Both the held-object `validate` path
    // and the on-disk restore path must fail at `cache.sync()` with CacheParse,
    // even though server, account and freshness all check out.
    for raw in [
        br#"{"profile":{"id":42},"folders":[],"ciphers":[]}"#.as_slice(),
        br#"{"profile":{"id":null},"folders":[],"ciphers":[]}"#.as_slice(),
        br#"{"profile":{"id":true},"folders":[],"ciphers":[]}"#.as_slice(),
        br#"{"Profile":{"Id":42},"Ciphers":[]}"#.as_slice(),
    ] {
        let cache = SyncCache {
            version: SyncCache::VERSION,
            user_id: "user-1".to_string(),
            server_url: url.to_string(),
            body: raw.to_vec(),
            created_at: None,
        };

        assert!(
            matches!(cache.sync(), Err(SyncCacheError::CacheParse(_))),
            "{raw:?}"
        );
        assert!(
            matches!(
                validate(&cache, "user-1", url),
                Err(SyncCacheError::CacheParse(_))
            ),
            "{raw:?}"
        );

        save_default(&cache).unwrap();
        assert!(
            matches!(
                cached_sync_for_detailed(url, "user-1"),
                Err(SyncCacheError::CacheParse(_))
            ),
            "{raw:?}"
        );
        assert!(cached_sync_for(url, "user-1").is_none(), "{raw:?}");
    }

    // Control: the same hand-built envelope with a string id parses, validates
    // and restores, so the failures above are about the id's JSON type.
    let ok = SyncCache {
        version: SyncCache::VERSION,
        user_id: "user-1".to_string(),
        server_url: url.to_string(),
        body: br#"{"profile":{"id":"user-1"},"folders":[],"ciphers":[]}"#.to_vec(),
        created_at: None,
    };
    assert_eq!(ok.sync().unwrap().user_id(), "user-1");
    assert!(validate(&ok, "user-1", url).is_ok());
    save_default(&ok).unwrap();
    assert!(cached_sync_for_detailed(url, "user-1").is_ok());
}

// --- R2-CORE-149: validate's check priority ---

#[test]
fn validate_prioritizes_server_then_account_then_body_parse() {
    // `validate` checks the cheap metadata first and only then parses the held
    // body (cache.rs:1455-1467). Pin the ordering with caches where several
    // checks fail at once: the first failing gate must decide the error.
    const SERVER: &str = "https://vault.example.com";
    let original = SyncCache::from_body(body(), SERVER).unwrap();
    let corrupt = |cache: &SyncCache| SyncCache {
        body: b"not json".to_vec(),
        ..cache.clone()
    };

    // Server mismatch wins over a wrong account and an unparsable body.
    let both = corrupt(&SyncCache {
        user_id: "other".to_string(),
        ..original.clone()
    });
    assert_eq!(
        validate(&both, "user-1", "https://other.example.com"),
        Err(SyncCacheError::ServerMismatch)
    );

    // With the server matching, the envelope account check wins over parsing.
    let wrong_account = corrupt(&SyncCache {
        user_id: "other".to_string(),
        ..original.clone()
    });
    assert_eq!(
        validate(&wrong_account, "user-1", SERVER),
        Err(SyncCacheError::UserMismatch)
    );

    // Only once both metadata checks pass does the body parse failure surface.
    assert!(matches!(
        validate(&corrupt(&original), "user-1", SERVER),
        Err(SyncCacheError::CacheParse(_))
    ));

    // A parseable body whose Profile.Id differs from the envelope is a
    // UserMismatch, not a CacheParse.
    let foreign = br#"{"profile":{"id":"someone-else"},"folders":[],"ciphers":[]}"#;
    let mismatch = SyncCache {
        body: foreign.to_vec(),
        ..original.clone()
    };
    assert_eq!(
        validate(&mismatch, "user-1", SERVER),
        Err(SyncCacheError::UserMismatch)
    );

    // Two blank ids never match, even though a blank equals a blank.
    let blank = SyncCache {
        user_id: String::new(),
        ..original.clone()
    };
    assert_eq!(
        validate(&blank, "", SERVER),
        Err(SyncCacheError::UserMismatch)
    );

    // Control: the unmodified cache still validates.
    assert_eq!(validate(&original, "user-1", SERVER), Ok(()));
}

#[test]
fn server_urls_match_normalizes_only_equivalent_server_spellings() {
    let stored = "https://vault.example.com";

    // `url::Url` lowercases the host and drops a scheme-default port; a
    // trailing slash is ignored here as well (cache.rs server_urls_match).
    for equivalent in [
        "https://vault.example.com/",
        "https://VAULT.example.com",
        "https://VAULT.EXAMPLE.COM:443/",
        "https://vault.example.com:443",
    ] {
        assert!(
            super::server_urls_match(stored, equivalent),
            "{equivalent} must name the stored server"
        );
        assert!(
            super::server_urls_match(equivalent, stored),
            "the comparison must be symmetric: {equivalent}"
        );
    }

    // Everything else stays significant: a different scheme, port, path,
    // userinfo, query or an unparseable URL must not match the same server.
    for different in [
        "https://other.example.com",
        "http://vault.example.com",
        "https://vault.example.com:8443",
        "https://vault.example.com/path",
        "https://user:pass@vault.example.com",
        "https://vault.example.com/?token=SECRET",
        "",
    ] {
        assert!(
            !super::server_urls_match(stored, different),
            "{different} must be refused"
        );
    }
}

#[test]
fn server_urls_match_accepts_only_host_case_and_root_slash_differences() {
    let stored = "https://vault.example.com";

    // Host casing, an explicit scheme-default port and the root slash added
    // by the parser are the only accepted spelling differences.
    for equivalent in [
        "https://vault.example.com/",
        "https://VAULT.example.com",
        "https://VAULT.EXAMPLE.COM:443/",
        "https://vault.example.com:443",
    ] {
        assert!(
            super::server_urls_match(stored, equivalent),
            "{equivalent} must name the stored server"
        );
        assert!(
            super::server_urls_match(equivalent, stored),
            "the comparison must be symmetric: {equivalent}"
        );
    }
    assert!(super::server_urls_match(
        "https://vault.example.com/",
        "https://VAULT.EXAMPLE.COM:443"
    ));

    // An extra slash beyond the root is a path difference, not a spelling
    // difference, and must stay significant.
    assert!(!super::server_urls_match(
        "https://vault.example.com//",
        "https://vault.example.com/"
    ));
}
