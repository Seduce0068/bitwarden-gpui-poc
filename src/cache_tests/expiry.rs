use super::*;

#[test]
fn cache_expiry_uses_a_fixed_window_and_keeps_legacy_files() {
    let now = 1_800_000_000_i64;
    assert!(!is_cache_expired(None, now), "legacy caches stay usable");
    assert!(!is_cache_expired(Some(now), now));
    assert!(!is_cache_expired(Some(now - MAX_CACHE_AGE_SECS), now));
    assert!(is_cache_expired(Some(now - MAX_CACHE_AGE_SECS - 1), now));
    // A capture time in the future cannot be trusted and is expired, not
    // treated as an infinitely fresh cache.
    assert!(is_cache_expired(Some(now + 100), now));
    assert_eq!(
        cache_error_message(SyncCacheError::CacheExpired),
        REASON_EXPIRED
    );
}

#[test]
fn future_and_sentinel_capture_times_are_expired() {
    let now = 1_800_000_000_i64;
    assert!(is_cache_expired(Some(now + 1), now));
    assert!(is_cache_expired(Some(i64::MAX), now));
    // The sentinel stays expired even if the reader's clock is equally broken.
    assert!(is_cache_expired(Some(i64::MAX), i64::MAX));
    assert!(!is_cache_expired(Some(now - 1), now));
    assert!(!is_cache_expired(None, i64::MAX));
}

#[test]
fn cache_expiry_upper_saturating_sub_clamp_is_expired() {
    // cache.rs:441-447: `now.saturating_sub(captured)` overflows i64 when now
    // is i64::MAX and the capture time is i64::MIN, so it saturates at
    // i64::MAX. A wrapping subtraction would produce -1 and wrongly report a
    // freshly captured cache. Guard the premise, then pin the verdict.
    assert_eq!(i64::MAX.checked_sub(i64::MIN), None);
    assert!(is_cache_expired(Some(i64::MIN), i64::MAX));
    // Just below the overflow boundary the ordinary subtraction still runs.
    assert!(!is_cache_expired(Some(i64::MAX - 1), i64::MAX));
    assert!(is_cache_expired(
        Some(i64::MAX - MAX_CACHE_AGE_SECS - 1),
        i64::MAX
    ));
    // The *lower* saturation (captured > now) is intercepted by the explicit
    // future-time guard at cache.rs:445 rather than by the subtraction.
    assert!(is_cache_expired(Some(i64::MAX), i64::MIN));
}

#[test]
fn legacy_json_without_created_at_stays_restorable() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("cache.json");
    let legacy = serde_json::json!({
        "version": SyncCache::VERSION,
        "user_id": "user-1",
        "server_url": "https://vault.example.com",
        "body": body(),
    });
    write_fixture(&path, &serde_json::to_vec(&legacy).unwrap());

    let loaded = load_detailed(&path).unwrap();
    assert_eq!(loaded.created_at, None);
    assert!(!is_cache_expired(loaded.created_at, 1_800_000_000));
}

#[test]
fn expired_cache_survives_serde_roundtrip_as_expired() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("cache.json");
    let now = i64::try_from(crate::totp::now_unix()).unwrap();
    let stale = SyncCache {
        version: SyncCache::VERSION,
        user_id: "user-1".to_string(),
        server_url: "https://vault.example.com".to_string(),
        body: body(),
        created_at: Some(now - MAX_CACHE_AGE_SECS - 1),
    };
    save(&path, &stale).unwrap();

    let loaded = load_detailed(&path).unwrap();
    assert!(is_cache_expired(loaded.created_at, now));
}

#[test]
fn from_body_stamps_a_finite_capture_time() {
    let before = i64::try_from(crate::totp::now_unix()).unwrap();
    let cache = SyncCache::from_body(body(), "https://vault.example.com").unwrap();
    let after = i64::try_from(crate::totp::now_unix()).unwrap();

    let created = cache
        .created_at
        .expect("from_body must stamp a capture time");
    assert!(created >= before && created <= after, "{created}");
    assert_ne!(
        created,
        i64::MAX,
        "a working clock must not hit the sentinel"
    );
    assert!(!is_cache_expired(cache.created_at, after));
}

#[cfg(target_os = "linux")]
#[test]
fn expired_cache_is_rejected_by_the_restore_path() {
    let _lock = env_lock();
    let root = tempfile::tempdir().unwrap();
    let cache_home = root.path().join("xdg-cache-home");
    let config_home = root.path().join("xdg-config-home");
    let _cache_env = EnvGuard::set("XDG_CACHE_HOME", &cache_home);
    let _config_env = EnvGuard::set("XDG_CONFIG_HOME", &config_home);

    let stale = SyncCache {
        version: SyncCache::VERSION,
        user_id: "user-1".to_string(),
        server_url: "https://vault.example.com".to_string(),
        body: body(),
        created_at: Some(1),
    };
    save_default(&stale).unwrap();
    assert_eq!(
        cached_sync_for_detailed("https://vault.example.com", "user-1").err(),
        Some(SyncCacheError::CacheExpired)
    );
    assert!(cached_sync_for("https://vault.example.com", "user-1").is_none());
}

#[cfg(target_os = "linux")]
#[test]
fn expired_primary_is_not_replaced_by_a_fresh_legacy_cache() {
    // Both locations hold a usable-looking cache, but only the primary is
    // expired. `load_default` falls back solely on NotFound, so the fresh
    // legacy file must not revive the offline restore: the caller sees the
    // primary's CacheExpired and the legacy file stays untouched.
    let _lock = env_lock();
    let root = tempfile::tempdir().unwrap();
    let cache_home = root.path().join("xdg-cache-home");
    let config_home = root.path().join("xdg-config-home");
    let _cache_env = EnvGuard::set("XDG_CACHE_HOME", &cache_home);
    let _config_env = EnvGuard::set("XDG_CONFIG_HOME", &config_home);

    let stale = SyncCache {
        version: SyncCache::VERSION,
        user_id: "user-1".to_string(),
        server_url: "https://vault.example.com".to_string(),
        body: body(),
        created_at: Some(1),
    };
    save_default(&stale).unwrap();

    let fresh = SyncCache::from_body(body(), "https://vault.example.com").unwrap();
    let legacy = legacy_path().expect("a config directory from XDG_CONFIG_HOME");
    assert_ne!(default_path().unwrap(), legacy, "premise: distinct paths");
    save(&legacy, &fresh).unwrap();
    let legacy_bytes = std::fs::read(&legacy).unwrap();

    assert_eq!(
        cached_sync_for_detailed("https://vault.example.com", "user-1").err(),
        Some(SyncCacheError::CacheExpired)
    );
    assert!(cached_sync_for("https://vault.example.com", "user-1").is_none());
    // The legacy cache is still present and readable; it was merely ignored.
    assert_eq!(std::fs::read(&legacy).unwrap(), legacy_bytes);
    assert_eq!(load_detailed(&legacy).unwrap(), fresh);
}

#[cfg(target_os = "linux")]
#[test]
fn future_and_sentinel_created_at_are_expired_on_the_restore_path() {
    let _lock = env_lock();
    let root = tempfile::tempdir().unwrap();
    let _cache_env = EnvGuard::set("XDG_CACHE_HOME", &root.path().join("xdg-cache-home"));
    let _config_env = EnvGuard::set("XDG_CONFIG_HOME", &root.path().join("xdg-config-home"));

    let now = i64::try_from(crate::totp::now_unix()).unwrap();
    for created_at in [now + MAX_CACHE_AGE_SECS, i64::MAX] {
        let cache = SyncCache {
            version: SyncCache::VERSION,
            user_id: "user-1".to_string(),
            server_url: "https://vault.example.com".to_string(),
            body: body(),
            created_at: Some(created_at),
        };
        save_default(&cache).unwrap();
        assert!(
            matches!(
                cached_sync_for_detailed("https://vault.example.com", "user-1"),
                Err(SyncCacheError::CacheExpired)
            ),
            "created_at={created_at} must be rejected by the restore path"
        );
        assert!(cached_sync_for("https://vault.example.com", "user-1").is_none());
    }
}

#[test]
fn validate_does_not_apply_the_restore_expiry_window() {
    // `validate` (cache.rs:796-805) checks only the server and body. The
    // expiry window is a restore-path policy enforced by
    // `cached_sync_for_detailed` (cache.rs:760-763); an already-held object
    // therefore passes `validate` even when its timestamp is unusable.
    let now = i64::try_from(crate::totp::now_unix()).unwrap();
    for created_at in [
        Some(now - MAX_CACHE_AGE_SECS - 1),
        Some(now + 100),
        Some(i64::MAX),
    ] {
        let cache = SyncCache {
            version: SyncCache::VERSION,
            user_id: "user-1".to_string(),
            server_url: "https://vault.example.com".to_string(),
            body: body(),
            created_at,
        };
        assert!(is_cache_expired(created_at, now), "{created_at:?}");
        assert!(
            validate(&cache, "user-1", "https://vault.example.com").is_ok(),
            "validate must not consult the clock: {created_at:?}"
        );
        // The body check is still applied, so this is not a blanket bypass.
        let mut corrupt = cache;
        corrupt.body = b"not json".to_vec();
        assert!(matches!(
            validate(&corrupt, "user-1", "https://vault.example.com"),
            Err(SyncCacheError::CacheParse(_))
        ));
    }
    let fresh = SyncCache::from_body(body(), "https://vault.example.com").unwrap();
    assert!(!is_cache_expired(fresh.created_at, now));
    assert!(validate(&fresh, "user-1", "https://vault.example.com").is_ok());
}

#[cfg(target_os = "linux")]
#[test]
fn restore_guard_priority_puts_identity_checks_before_expiry() {
    let _lock = env_lock();
    let root = tempfile::tempdir().unwrap();
    let _cache_env = EnvGuard::set("XDG_CACHE_HOME", &root.path().join("xdg-cache-home"));
    let _config_env = EnvGuard::set("XDG_CONFIG_HOME", &root.path().join("xdg-config-home"));

    // One file that is expired AND belongs to another server AND another
    // account. `cached_sync_for_detailed` checks the envelope server first
    // (cache.rs:1066-1078), then the envelope account, then the clock.
    let expired = SyncCache {
        version: SyncCache::VERSION,
        user_id: "user-1".to_string(),
        server_url: "https://vault.example.com".to_string(),
        body: body(),
        created_at: Some(1),
    };
    save_default(&expired).unwrap();

    assert!(matches!(
        cached_sync_for_detailed("https://other.example.com", "user-2"),
        Err(SyncCacheError::ServerMismatch)
    ));
    // Matching server but wrong account still wins over the expiry check.
    assert!(matches!(
        cached_sync_for_detailed("https://vault.example.com", "user-2"),
        Err(SyncCacheError::UserMismatch)
    ));
    // Only once both identity checks pass does the expired marker surface.
    assert!(matches!(
        cached_sync_for_detailed("https://vault.example.com", "user-1"),
        Err(SyncCacheError::CacheExpired)
    ));
    assert!(cached_sync_for("https://vault.example.com", "user-1").is_none());
}

#[cfg(target_os = "linux")]
#[test]
fn restore_guard_priority_puts_expiry_before_body_parse_and_body_user_check() {
    let _lock = env_lock();
    let root = tempfile::tempdir().unwrap();
    let _cache_env = EnvGuard::set("XDG_CACHE_HOME", &root.path().join("xdg-cache-home"));
    let _config_env = EnvGuard::set("XDG_CONFIG_HOME", &root.path().join("xdg-config-home"));
    let path = default_path().expect("a cache directory from XDG_CACHE_HOME");

    // Expired + a body that no longer parses. `save` refuses a non-JSON body,
    // so write the envelope directly; the clock check (cache.rs:1075-1077)
    // must fire before `cache.sync()` (cache.rs:1079).
    let broken = SyncCache {
        version: SyncCache::VERSION,
        user_id: "user-1".to_string(),
        server_url: "https://vault.example.com".to_string(),
        body: b"not json".to_vec(),
        created_at: Some(1),
    };
    write_fixture(&path, &serde_json::to_vec(&broken).unwrap());
    assert!(matches!(
        cached_sync_for_detailed("https://vault.example.com", "user-1"),
        Err(SyncCacheError::CacheExpired)
    ));

    // Expired + a parseable body naming a different account. The envelope id
    // matches the caller, so the body-id check (cache.rs:1080-1082) is the only
    // competing guard; expiry still comes first.
    let mismatched = SyncCache {
        body: br#"{"profile":{"id":"body-user"},"folders":[],"ciphers":[]}"#.to_vec(),
        ..broken
    };
    write_fixture(&path, &serde_json::to_vec(&mismatched).unwrap());
    assert!(matches!(
        cached_sync_for_detailed("https://vault.example.com", "user-1"),
        Err(SyncCacheError::CacheExpired)
    ));

    // Control: with a fresh timestamp the very same envelope reaches the
    // body-id check and reports UserMismatch instead.
    let fresh = SyncCache {
        created_at: None,
        ..mismatched
    };
    write_fixture(&path, &serde_json::to_vec(&fresh).unwrap());
    assert!(matches!(
        cached_sync_for_detailed("https://vault.example.com", "user-1"),
        Err(SyncCacheError::UserMismatch)
    ));
}

#[test]
fn save_preserves_the_capture_time_instead_of_refreshing_it() {
    // Documented `created_at` contract on `save`: the sanitized copy keeps the
    // caller's timestamp, so writing an old cache cannot extend its offline
    // window. Only `from_body` stamps a fresh capture time.
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("sync-cache.json");
    let mut cache = SyncCache::from_body(body(), "https://vault.example.com").unwrap();
    cache.created_at = Some(1);
    save(&path, &cache).unwrap();
    assert_eq!(load_detailed(&path).unwrap().created_at, Some(1));
    assert_eq!(cache.created_at, Some(1), "the caller's value is untouched");

    // A legacy cache without a timestamp keeps it absent on the round trip.
    cache.created_at = None;
    save(&path, &cache).unwrap();
    assert_eq!(load_detailed(&path).unwrap().created_at, None);
}

#[test]
fn minimum_i64_capture_time_is_expired() {
    let now = 1_800_000_000_i64;
    // Premise: the direct subtraction overflows, so `is_cache_expired` must
    // take the saturating arm of the match (cache.rs:832-838).
    assert_eq!(now.checked_sub(i64::MIN), None);
    assert_eq!(now.saturating_sub(i64::MIN), i64::MAX);
    const {
        assert!(i64::MAX > MAX_CACHE_AGE_SECS);
    }
    assert!(is_cache_expired(Some(i64::MIN), now));
    assert!(is_cache_expired(Some(i64::MIN), 0));
    // The verdict is about the extreme capture time, not a blanket rejection
    // of old-but-representable timestamps.
    assert!(!is_cache_expired(Some(now), now));

    // The sentinel also survives a serde round-trip as an expired timestamp.
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("min-created-at.json");
    let envelope = serde_json::json!({
        "version": SyncCache::VERSION,
        "user_id": "user-1",
        "server_url": "https://vault.example.com",
        "body": body(),
        "created_at": i64::MIN,
    });
    write_fixture(&path, &serde_json::to_vec(&envelope).unwrap());
    let loaded = load_detailed(&path).unwrap();
    assert_eq!(loaded.created_at, Some(i64::MIN));
    assert!(is_cache_expired(loaded.created_at, now));
}
