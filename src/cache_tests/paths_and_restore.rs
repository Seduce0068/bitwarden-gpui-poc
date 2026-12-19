use super::*;

#[test]
fn restore_status_distinguishes_missing_and_user_mismatch() {
    // A missing cache is the normal first-launch case: no status text.
    assert_eq!(super::cache_restore_status(SyncCacheError::NotFound), None);
    // A cache from another account is an explicit failure with its own text.
    assert_eq!(
        super::cache_restore_status(SyncCacheError::UserMismatch),
        Some("同期に失敗しました（キャッシュが別のアカウントのものです）")
    );
    assert_eq!(REASON_MISSING, "キャッシュがありません");
    assert_eq!(REASON_USER_MISMATCH, "キャッシュが別のアカウントのものです");
}

#[test]
fn cache_restore_status_covers_all_nine_branches_table_driven() {
    use crate::error::BoxedCause;

    // `cache_restore_status` (cache.rs:820-832) has one arm per reason plus
    // the missing-cache arm and the catch-all. A table pins all nine so a
    // future variant cannot silently inherit the generic message.
    const GENERIC: &str = "同期に失敗しました（キャッシュを復元できませんでした）";
    let cases: Vec<(CacheLoadError, Option<&str>, &str)> = vec![
        (SyncCacheError::NotFound, None, "missing"),
        (
            SyncCacheError::CacheParse(BoxedCause::text("bad json")),
            Some("同期に失敗しました（キャッシュが破損しています）"),
            "corrupt",
        ),
        (
            SyncCacheError::ReadFailedCause(BoxedCause::text("denied")),
            Some("同期に失敗しました（キャッシュを読み込めません）"),
            "unreadable",
        ),
        (
            SyncCacheError::VersionMismatch,
            Some("同期に失敗しました（キャッシュのバージョンに互換性がありません）"),
            "outdated",
        ),
        (
            SyncCacheError::CacheExpired,
            Some("同期に失敗しました（キャッシュが有効期限を過ぎています）"),
            "expired",
        ),
        (
            SyncCacheError::UserMismatch,
            Some("同期に失敗しました（キャッシュが別のアカウントのものです）"),
            "user_mismatch",
        ),
        (
            SyncCacheError::ServerMismatch,
            Some("同期に失敗しました（キャッシュが別のサーバーのものです）"),
            "server_mismatch",
        ),
        (
            SyncCacheError::CacheTooLarge,
            Some("同期に失敗しました（キャッシュがサイズ上限を超えています）"),
            "too_large",
        ),
        (
            SyncCacheError::Other("unrelated".into()),
            Some(GENERIC),
            "fallback",
        ),
    ];
    assert_eq!(cases.len(), 9);
    for (error, expected, name) in cases {
        assert_eq!(super::cache_restore_status(error), expected, "{name}");
    }
}

#[test]
fn default_path_uses_cache_dir_and_legacy_path_uses_config_dir() {
    #[cfg(target_os = "linux")]
    let _lock = env_lock();
    let cache_name = std::path::Path::new("bitwarden-gpui-poc").join("sync-cache.json");
    assert_eq!(
        default_path(),
        dirs::cache_dir().map(|dir| dir.join(&cache_name))
    );
    assert_eq!(
        legacy_path(),
        dirs::config_dir().map(|dir| dir.join(&cache_name))
    );
}

#[cfg(target_os = "linux")]
#[test]
fn xdg_cache_home_selects_cache_dir_and_new_writes_land_there() {
    let _lock = env_lock();
    let root = tempfile::tempdir().unwrap();
    let xdg = root.path().join("xdg-cache-home");
    let _env = EnvGuard::set("XDG_CACHE_HOME", &xdg);

    let expected = xdg.join("bitwarden-gpui-poc").join("sync-cache.json");
    assert_eq!(default_path(), Some(expected.clone()));
    // The legacy path is config-based and must not follow XDG_CACHE_HOME.
    assert_eq!(
        legacy_path(),
        dirs::config_dir().map(|dir| dir.join("bitwarden-gpui-poc").join("sync-cache.json"))
    );
    assert_ne!(default_path(), legacy_path());

    let cache = SyncCache::from_body(body(), "https://vault.example.com").unwrap();
    save_default(&cache).unwrap();
    assert!(expected.is_file(), "new writes must go under the cache dir");
    assert_eq!(load_default(), Ok(cache));
}

#[test]
fn legacy_cache_is_read_but_never_rewritten() {
    let root = tempfile::tempdir().unwrap();
    let new = root.path().join("cache").join("sync-cache.json");
    let old = root.path().join("config").join("sync-cache.json");

    let legacy = SyncCache::from_body(body(), "https://vault.example.com").unwrap();
    save(&old, &legacy).unwrap();
    let legacy_bytes = std::fs::read(&old).unwrap();

    // A file left under the old config dir is still readable. Reading it must
    // not copy/move it: a load has no filesystem side effects.
    assert_eq!(load_with_fallback(&new, &old), Ok(legacy.clone()));
    assert!(
        !new.exists(),
        "reading legacy data must not create a new cache"
    );

    // A fresh write goes only to the cache-dir path.
    save(&new, &legacy).unwrap();
    assert!(new.is_file());
    assert_eq!(
        std::fs::read(&old).unwrap(),
        legacy_bytes,
        "the legacy file must remain untouched"
    );

    // Once the new file exists it wins, even if the legacy file now differs.
    let other = SyncCache {
        version: SyncCache::VERSION,
        user_id: "user-2".to_string(),
        server_url: "https://vault.example.com".to_string(),
        body: body(),
        created_at: None,
    };
    save(&old, &other).unwrap();
    assert_eq!(load_with_fallback(&new, &old), Ok(legacy));
}

#[cfg(target_os = "linux")]
#[test]
fn save_default_never_rewrites_the_legacy_path() {
    let _lock = env_lock();
    let root = tempfile::tempdir().unwrap();
    let cache_home = root.path().join("xdg-cache-home");
    let config_home = root.path().join("xdg-config-home");
    let _cache_env = EnvGuard::set("XDG_CACHE_HOME", &cache_home);
    let _config_env = EnvGuard::set("XDG_CONFIG_HOME", &config_home);

    let primary = default_path().expect("a cache directory from XDG_CACHE_HOME");
    let legacy = legacy_path().expect("a config directory from XDG_CONFIG_HOME");
    assert_ne!(primary, legacy, "the two locations must be distinct");

    let old = SyncCache::from_body(body(), "https://vault.example.com").unwrap();
    save(&legacy, &old).unwrap();
    let legacy_bytes = std::fs::read(&legacy).unwrap();

    let replacement = SyncCache {
        user_id: "user-2".to_string(),
        ..old.clone()
    };
    save_default(&replacement).unwrap();

    // The new cache lands under the cache directory and becomes the one that
    // loads; the config-dir file is left byte-for-byte untouched, with its
    // original account still intact.
    assert_eq!(load_detailed(&primary).unwrap(), replacement);
    assert_eq!(std::fs::read(&legacy).unwrap(), legacy_bytes);
    assert_eq!(load_detailed(&legacy).unwrap(), old);
}

#[test]
fn corrupt_primary_does_not_silently_fall_back_to_legacy() {
    let root = tempfile::tempdir().unwrap();
    let new = root.path().join("cache").join("sync-cache.json");
    let old = root.path().join("config").join("sync-cache.json");

    save(
        &old,
        &SyncCache::from_body(body(), "https://vault.example.com").unwrap(),
    )
    .unwrap();
    std::fs::create_dir_all(new.parent().unwrap()).unwrap();
    write_fixture(&new, b"not json");

    // `AppError`'s PartialEq compares rendered messages, so an `assert_eq!`
    // against the plain `ParseFailed` passed for the actual, cause-carrying
    // variant. Pin the exact variant with `matches!` instead.
    assert!(matches!(
        load_with_fallback(&new, &old).err(),
        Some(CacheLoadError::ParseFailedCause(_))
    ));
}

#[test]
fn missing_primary_propagates_the_corrupt_fallback_error() {
    let root = tempfile::tempdir().unwrap();
    let new = root.path().join("cache").join("sync-cache.json");
    let old = root.path().join("config").join("sync-cache.json");
    assert!(!new.exists(), "premise: the primary must really be absent");

    // `load_with_fallback` consults the legacy file only on NotFound
    // (cache.rs:1126-1135), but it does not swallow the fallback's own error:
    // a corrupt legacy envelope must surface as ParseFailedCause instead of
    // being downgraded to NotFound or silently ignored.
    write_fixture(&old, b"not json");
    let error = load_with_fallback(&new, &old).unwrap_err();
    assert!(
        matches!(&error, CacheLoadError::ParseFailedCause(_)),
        "the fallback's parse error must propagate unchanged: {error:?}"
    );
    assert!(
        std::error::Error::source(&error).is_some(),
        "the original serde error must stay reachable"
    );
    assert_eq!(cache_error_message(error), REASON_CORRUPT);
    // The read path has no repair side effects: nothing is created or rewritten.
    assert_eq!(std::fs::read(&old).unwrap(), b"not json".to_vec());
    assert!(!new.exists());

    // Control: with a readable fallback the same call succeeds, proving the
    // error above came from the fallback rather than from the missing primary.
    let cache = SyncCache::from_body(body(), "https://vault.example.com").unwrap();
    save(&old, &cache).unwrap();
    assert_eq!(load_with_fallback(&new, &old), Ok(cache));
}

#[test]
fn fallback_returns_not_found_when_both_locations_are_missing() {
    let root = tempfile::tempdir().unwrap();
    assert_eq!(
        load_with_fallback(
            root.path().join("cache/sync-cache.json"),
            root.path().join("config/sync-cache.json")
        )
        .err(),
        Some(CacheLoadError::NotFound)
    );
}

// --- Auth-facing restore path (cache is no longer test-only) ---

/// Uses the same process-global env lock as the XDG test above.
#[cfg(target_os = "linux")]
#[test]
fn cached_sync_for_restores_only_a_usable_cache_for_this_server() {
    let _lock = env_lock();
    let root = tempfile::tempdir().unwrap();
    let cache_home = root.path().join("xdg-cache-home");
    let config_home = root.path().join("xdg-config-home");
    let _cache_env = EnvGuard::set("XDG_CACHE_HOME", &cache_home);
    let _config_env = EnvGuard::set("XDG_CONFIG_HOME", &config_home);

    // No file: restore is a silent no-op so auth reports the sync failure.
    assert!(cached_sync_for("https://vault.example.com", "user-1").is_none());

    save_default(&SyncCache::from_body(body(), "https://vault.example.com").unwrap()).unwrap();
    let restored =
        cached_sync_for("https://vault.example.com", "user-1").expect("cache should restore");
    assert_eq!(restored.user_id(), "user-1");

    // A cache from another server must never be restored.
    assert!(cached_sync_for("https://other.example.com", "user-1").is_none());

    // A corrupted cache is ignored just like a missing one.
    let path = default_path().expect("cache path");
    write_fixture(&path, b"not json");
    assert!(cached_sync_for("https://vault.example.com", "user-1").is_none());
}

#[test]
fn load_default_resolves_all_four_location_combinations() {
    let root = tempfile::tempdir().unwrap();
    let primary = root.path().join("primary.json");
    let fallback = root.path().join("fallback.json");
    let cache = SyncCache::from_body(body(), "https://vault.example.com").unwrap();

    // (None, None): no platform directory at all.
    assert_eq!(
        super::load_from_paths(None, None).err(),
        Some(CacheLoadError::NotFound)
    );

    // (Some, None): primary only; missing and then present.
    assert_eq!(
        super::load_from_paths(Some(primary.clone()), None).err(),
        Some(CacheLoadError::NotFound)
    );
    save(&primary, &cache).unwrap();
    assert_eq!(
        super::load_from_paths(Some(primary.clone()), None),
        Ok(cache.clone())
    );

    // (None, Some): read-only legacy path only; missing and then present.
    assert_eq!(
        super::load_from_paths(None, Some(fallback.clone())).err(),
        Some(CacheLoadError::NotFound)
    );
    save(&fallback, &cache).unwrap();
    assert_eq!(
        super::load_from_paths(None, Some(fallback.clone())),
        Ok(cache.clone())
    );

    // (Some, Some): primary wins when both exist.
    let mut different = cache.clone();
    different.server_url = "https://other.example.com".to_string();
    save(&fallback, &different).unwrap();
    assert_eq!(
        super::load_from_paths(Some(primary.clone()), Some(fallback.clone())),
        Ok(cache.clone())
    );

    // (Some, Some): the fallback is used only when the primary is absent.
    let missing = root.path().join("missing.json");
    assert_eq!(
        super::load_from_paths(Some(missing), Some(fallback)),
        Ok(different)
    );
}

#[test]
fn unreadable_or_outdated_primary_never_falls_back_to_legacy() {
    // The fallback is only for a *missing* primary file (the cache-directory
    // migration). A primary that exists but cannot be trusted must report its
    // own failure, otherwise a broken cache-dir file could silently revive
    // stale legacy data. See `load_with_fallback` in cache.rs:546-555.
    let root = tempfile::tempdir().unwrap();
    let new = root.path().join("cache").join("sync-cache.json");
    let old = root.path().join("config").join("sync-cache.json");
    std::fs::create_dir_all(new.parent().unwrap()).unwrap();
    std::fs::create_dir_all(old.parent().unwrap()).unwrap();
    let legacy = SyncCache::from_body(body(), "https://vault.example.com").unwrap();
    save(&old, &legacy).unwrap();
    let legacy_bytes = std::fs::read(&old).unwrap();

    // An outdated (version-mismatched) primary is an error, not a reason to
    // read the legacy file.
    let mut outdated = legacy.clone();
    outdated.version += 1;
    save(&new, &outdated).unwrap();
    assert_eq!(
        load_with_fallback(&new, &old).err(),
        Some(CacheLoadError::VersionMismatch)
    );

    // The legacy file was not touched by either failed load.
    assert_eq!(std::fs::read(&old).unwrap(), legacy_bytes);
    assert_eq!(load_detailed(&old).unwrap(), legacy);
}

#[cfg(unix)]
#[test]
fn unreadable_primary_is_not_replaced_by_the_legacy_fallback() {
    use std::os::unix::fs::PermissionsExt;

    let root = tempfile::tempdir().unwrap();
    let new = root.path().join("cache").join("sync-cache.json");
    let old = root.path().join("config").join("sync-cache.json");
    std::fs::create_dir_all(new.parent().unwrap()).unwrap();
    std::fs::create_dir_all(old.parent().unwrap()).unwrap();
    let legacy = SyncCache::from_body(body(), "https://vault.example.com").unwrap();
    save(&old, &legacy).unwrap();
    save(&new, &legacy).unwrap();

    // Group/world permissions make the primary unreadable under the
    // private-file policy, but the legacy file stays valid.
    std::fs::set_permissions(&new, std::fs::Permissions::from_mode(0o644)).unwrap();
    let error = load_with_fallback(&new, &old).unwrap_err();
    assert!(
        matches!(&error, CacheLoadError::CacheInsecureMode { .. }),
        "unreadable primary must be reported as-is: {error:?}"
    );
    assert_eq!(cache_error_message(error), REASON_UNREADABLE);
    assert_eq!(load_detailed(&old).unwrap(), legacy);
}

#[cfg(target_os = "linux")]
#[test]
fn cached_sync_for_detailed_reports_a_direct_server_mismatch() {
    let _lock = env_lock();
    let root = tempfile::tempdir().unwrap();
    let _cache_env = EnvGuard::set("XDG_CACHE_HOME", &root.path().join("xdg-cache-home"));
    let _config_env = EnvGuard::set("XDG_CONFIG_HOME", &root.path().join("xdg-config-home"));

    save_default(&SyncCache::from_body(body(), "https://vault.example.com").unwrap()).unwrap();
    assert!(cached_sync_for_detailed("https://vault.example.com", "user-1").is_ok());
    // The detailed entry point keeps the classified reason rather than
    // collapsing it into `None` like the best-effort wrapper does.
    assert!(matches!(
        cached_sync_for_detailed("https://other.example.com", "user-1"),
        Err(SyncCacheError::ServerMismatch)
    ));
    assert!(cached_sync_for("https://other.example.com", "user-1").is_none());
}

#[cfg(target_os = "linux")]
#[test]
fn cached_sync_for_detailed_reports_a_broken_body_in_a_valid_envelope() {
    let _lock = env_lock();
    let root = tempfile::tempdir().unwrap();
    let _cache_env = EnvGuard::set("XDG_CACHE_HOME", &root.path().join("xdg-cache-home"));
    let _config_env = EnvGuard::set("XDG_CONFIG_HOME", &root.path().join("xdg-config-home"));

    // The envelope passes every load-time check (valid JSON, current version,
    // matching server, no expiry), so `load_default()` succeeds and the only
    // failure is the final `cache.sync()` call (cache.rs:749-765). This is the
    // branch a hand-edited or partially written cache file can reach.
    let broken = SyncCache {
        version: SyncCache::VERSION,
        user_id: "user-1".to_string(),
        server_url: "https://vault.example.com".to_string(),
        body: b"not json".to_vec(),
        created_at: None,
    };
    // `save` now applies `from_body`'s redaction at the write boundary and
    // refuses a body that is not JSON. Place the hand-crafted envelope on disk
    // directly (as the other invalid-body tests do) so this still exercises the
    // restore path's classification instead of the write-side guard.
    let path = default_path().expect("a cache directory from XDG_CACHE_HOME");
    write_fixture(&path, &serde_json::to_vec(&broken).unwrap());

    assert!(matches!(
        cached_sync_for_detailed("https://vault.example.com", "user-1"),
        Err(SyncCacheError::CacheParse(_))
    ));
    // The best-effort wrapper still collapses the classified reason to None.
    assert!(cached_sync_for("https://vault.example.com", "user-1").is_none());
}

#[cfg(target_os = "linux")]
#[test]
fn legacy_cache_is_used_by_the_offline_restore_path() {
    // `cached_sync_for_detailed` goes through `load_default` (cache.rs:753),
    // so a cache left in the old config directory is restorable even though
    // all new writes land under the cache directory.
    let _lock = env_lock();
    let root = tempfile::tempdir().unwrap();
    let cache_home = root.path().join("xdg-cache-home");
    let config_home = root.path().join("xdg-config-home");
    let _cache_env = EnvGuard::set("XDG_CACHE_HOME", &cache_home);
    let _config_env = EnvGuard::set("XDG_CONFIG_HOME", &config_home);

    let primary = default_path().expect("a cache directory from XDG_CACHE_HOME");
    let legacy = legacy_path().expect("a config directory from XDG_CONFIG_HOME");
    assert_ne!(primary, legacy);
    assert!(!primary.exists(), "the new cache file must not pre-exist");

    // A pre-timestamp cache is the harshest legacy case: it has no created_at
    // and therefore relies on the documented "legacy stays usable" rule.
    let mut cache = SyncCache::from_body(body(), "https://vault.example.com").unwrap();
    cache.created_at = None;
    save(&legacy, &cache).unwrap();
    let before = std::fs::read(&legacy).unwrap();

    let restored = cached_sync_for_detailed("https://vault.example.com", "user-1")
        .expect("the legacy cache must restore through load_default");
    assert_eq!(restored.user_id(), "user-1");
    // The fallback is read-only: neither location is created or rewritten.
    assert!(
        !primary.exists(),
        "reading legacy data must not create a new cache"
    );
    assert_eq!(
        std::fs::read(&legacy).unwrap(),
        before,
        "legacy file was rewritten"
    );
    assert!(matches!(
        cached_sync_for_detailed("https://other.example.com", "user-1"),
        Err(SyncCacheError::ServerMismatch)
    ));

    // A missing primary still falls back, but an unusable primary does not.
    write_fixture(&primary, b"not json");
    assert!(matches!(
        cached_sync_for_detailed("https://vault.example.com", "user-1"),
        Err(SyncCacheError::ParseFailedCause(_))
    ));
    assert_eq!(std::fs::read(&legacy).unwrap(), before);
}

#[cfg(target_os = "linux")]
#[test]
fn cached_sync_for_detailed_rejects_a_cache_for_another_account() {
    let _lock = env_lock();
    let root = tempfile::tempdir().unwrap();
    let _cache_env = EnvGuard::set("XDG_CACHE_HOME", &root.path().join("xdg-cache-home"));
    let _config_env = EnvGuard::set("XDG_CONFIG_HOME", &root.path().join("xdg-config-home"));

    save_default(&SyncCache::from_body(body(), "https://vault.example.com").unwrap()).unwrap();
    // Same server and still fresh, but a different account: refuse to restore.
    assert!(matches!(
        cached_sync_for_detailed("https://vault.example.com", "user-2"),
        Err(SyncCacheError::UserMismatch)
    ));
    assert!(cached_sync_for("https://vault.example.com", "user-2").is_none());
    // An empty or wrong id cannot unlock another account's cache either.
    assert!(matches!(
        cached_sync_for_detailed("https://vault.example.com", ""),
        Err(SyncCacheError::UserMismatch)
    ));
    // The matching account still restores; the server check still wins first.
    assert!(cached_sync_for_detailed("https://vault.example.com", "user-1").is_ok());
    assert!(matches!(
        cached_sync_for_detailed("https://other.example.com", "user-1"),
        Err(SyncCacheError::ServerMismatch)
    ));
}

#[cfg(target_os = "linux")]
#[test]
fn cached_sync_for_detailed_rejects_a_body_user_id_that_disagrees_with_the_envelope() {
    let _lock = env_lock();
    let root = tempfile::tempdir().unwrap();
    let _cache_env = EnvGuard::set("XDG_CACHE_HOME", &root.path().join("xdg-cache-home"));
    let _config_env = EnvGuard::set("XDG_CONFIG_HOME", &root.path().join("xdg-config-home"));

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
    save_default(&cache).unwrap();

    // Server, envelope id and freshness all check out; only the body disagrees.
    assert!(matches!(
        cached_sync_for_detailed("https://vault.example.com", "user-in-envelope"),
        Err(SyncCacheError::UserMismatch)
    ));
    assert!(
        cached_sync_for("https://vault.example.com", "user-in-envelope").is_none(),
        "the best-effort wrapper must collapse the classified mismatch"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn cached_sync_for_detailed_reports_not_found_with_no_cache_file() {
    let _lock = env_lock();
    let root = tempfile::tempdir().unwrap();
    let _cache_env = EnvGuard::set("XDG_CACHE_HOME", &root.path().join("xdg-cache-home"));
    let _config_env = EnvGuard::set("XDG_CONFIG_HOME", &root.path().join("xdg-config-home"));

    assert!(!default_path().expect("a cache directory").exists());
    assert!(!legacy_path().expect("a config directory").exists());

    // load_default() tries the cache path and then the read-only legacy path;
    // both miss, so the restore path keeps the classified NotFound reason
    // instead of silently turning it into a ServerMismatch or a parse failure.
    let error = cached_sync_for_detailed("https://vault.example.com", "user-1").unwrap_err();
    assert!(matches!(&error, SyncCacheError::NotFound), "{error:?}");
    assert_eq!(cache_error_message(error.clone()), REASON_MISSING);
    assert!(cache_restore_status(error).is_none());
    assert!(cached_sync_for("https://vault.example.com", "user-1").is_none());
}

#[cfg(target_os = "linux")]
#[test]
fn cached_sync_for_detailed_classifies_version_size_and_read_failures() {
    let _lock = env_lock();
    let root = tempfile::tempdir().unwrap();
    let _cache_env = EnvGuard::set("XDG_CACHE_HOME", &root.path().join("xdg-cache-home"));
    let _config_env = EnvGuard::set("XDG_CONFIG_HOME", &root.path().join("xdg-config-home"));
    let url = "https://vault.example.com";
    let path = default_path().expect("a cache directory from XDG_CACHE_HOME");

    // VersionMismatch: load_detailed rejects the envelope before the restore
    // path compares server, account or freshness (cache.rs:836-838).
    let mut outdated = SyncCache::from_body(body(), url).unwrap();
    outdated.version = SyncCache::VERSION + 1;
    save_default(&outdated).unwrap();
    assert!(matches!(
        cached_sync_for_detailed(url, "user-1"),
        Err(SyncCacheError::VersionMismatch)
    ));
    assert!(cached_sync_for(url, "user-1").is_none());

    // CacheTooLarge: the size gate runs before parsing and the private-file
    // permission check (cache.rs:809-811).
    write_fixture(&path, &vec![b'x'; (MAX_CACHE_BYTES + 1) as usize]);
    assert!(matches!(
        cached_sync_for_detailed(url, "user-1"),
        Err(SyncCacheError::CacheTooLarge)
    ));
    assert_eq!(
        cache_error_message(SyncCacheError::CacheTooLarge),
        REASON_TOO_LARGE
    );

    // CacheInsecureMode: a valid envelope left group-readable is refused by the
    // private-file policy. The two modes are structured fields rather than a
    // flattened cause string, so no source chain is needed here.
    let valid = SyncCache::from_body(body(), url).unwrap();
    save_default(&valid).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    }
    let error = cached_sync_for_detailed(url, "user-1").unwrap_err();
    assert!(
        matches!(
            &error,
            SyncCacheError::CacheInsecureMode {
                actual_mode: 0o644,
                expected_mode: 0o600,
            }
        ),
        "{error:?}"
    );
    assert!(std::error::Error::source(&error).is_none());
    assert_eq!(cache_error_message(error), REASON_UNREADABLE);

    // A matching, owner-only cache still restores, so the three classifications
    // above are about the specific failures rather than a broken fixture.
    save_default(&valid).unwrap();
    assert_eq!(
        cached_sync_for_detailed(url, "user-1").unwrap().user_id(),
        "user-1"
    );
}

#[test]
fn oversized_primary_does_not_fall_back_to_legacy() {
    // `load_with_fallback` (cache.rs:792-801) falls back to the legacy file
    // only on `CacheLoadError::NotFound`. A primary that exists but is too
    // large must keep its own classification, even when a perfectly good
    // legacy cache sits next to it; silently reviving stale legacy data is
    // exactly what the migration rule forbids.
    let root = tempfile::tempdir().unwrap();
    let new = root.path().join("cache").join("sync-cache.json");
    let old = root.path().join("config").join("sync-cache.json");
    std::fs::create_dir_all(new.parent().unwrap()).unwrap();
    std::fs::create_dir_all(old.parent().unwrap()).unwrap();
    let legacy = SyncCache::from_body(body(), "https://vault.example.com").unwrap();
    save(&old, &legacy).unwrap();
    let legacy_bytes = std::fs::read(&old).unwrap();

    // `save` refuses an oversized body, so write the envelope directly. An
    // 8 MiB `body` stays under MAX_CACHE_BYTES (the file-size gate) and is
    // rejected by the post-parse body check (cache.rs:907-909) instead.
    let oversized = SyncCache {
        body: vec![b'x'; MAX_CACHE_BODY_BYTES + 1],
        ..legacy.clone()
    };
    write_fixture(&new, &serde_json::to_vec(&oversized).unwrap());
    assert!(matches!(
        load_with_fallback(&new, &old).err(),
        Some(CacheLoadError::CacheTooLarge)
    ));
    assert_eq!(std::fs::read(&old).unwrap(), legacy_bytes);
    assert_eq!(load_detailed(&old).unwrap(), legacy);

    // Control: the fallback still applies when the primary is genuinely
    // absent, so the assertion above is about the size classification rather
    // than a disabled fallback.
    std::fs::remove_file(&new).unwrap();
    assert_eq!(load_with_fallback(&new, &old), Ok(legacy));
}

#[cfg(target_os = "linux")]
#[test]
fn simultaneous_server_and_user_mismatch_prefers_server_on_restore() {
    let _lock = env_lock();
    let root = tempfile::tempdir().unwrap();
    let _cache_env = EnvGuard::set("XDG_CACHE_HOME", &root.path().join("xdg-cache-home"));
    let _config_env = EnvGuard::set("XDG_CONFIG_HOME", &root.path().join("xdg-config-home"));
    save_default(&SyncCache::from_body(body(), "https://vault.example.com").unwrap()).unwrap();

    let error = cached_sync_for_detailed("https://other.example.com", "user-2").unwrap_err();
    assert!(
        matches!(&error, SyncCacheError::ServerMismatch),
        "{error:?}"
    );
    assert_eq!(cache_error_message(error), REASON_SERVER_MISMATCH);
    assert!(cached_sync_for("https://other.example.com", "user-2").is_none());

    // The other arm stays reachable: with the server matching, the wrong
    // account still reports UserMismatch.
    assert!(matches!(
        cached_sync_for_detailed("https://vault.example.com", "user-2"),
        Err(SyncCacheError::UserMismatch)
    ));
}

#[cfg(target_os = "linux")]
#[test]
fn empty_account_ids_fail_closed_on_the_restore_path() {
    let _lock = env_lock();
    let root = tempfile::tempdir().unwrap();
    let _cache_env = EnvGuard::set("XDG_CACHE_HOME", &root.path().join("xdg-cache-home"));
    let _config_env = EnvGuard::set("XDG_CONFIG_HOME", &root.path().join("xdg-config-home"));
    let url = "https://vault.example.com";

    save_default(&SyncCache {
        version: SyncCache::VERSION,
        user_id: String::new(),
        server_url: url.to_string(),
        body: br#"{"profile":{"id":""},"folders":[],"ciphers":[]}"#.to_vec(),
        created_at: None,
    })
    .unwrap();

    assert!(matches!(
        cached_sync_for_detailed(url, ""),
        Err(SyncCacheError::UserMismatch)
    ));
    assert!(cached_sync_for(url, "").is_none());
    assert!(matches!(
        cached_sync_for_detailed(url, "user-1"),
        Err(SyncCacheError::UserMismatch)
    ));
    // The server check still runs first and keeps its own classification.
    assert!(matches!(
        cached_sync_for_detailed("https://other.example.com", ""),
        Err(SyncCacheError::ServerMismatch)
    ));
}

#[test]
fn validate_accepts_the_same_normalized_server_as_the_restore_path() {
    let cache = SyncCache::from_body(body(), "https://VAULT.example.com:443/").unwrap();
    assert!(validate(&cache, "user-1", "https://vault.example.com").is_ok());
    assert!(matches!(
        validate(&cache, "user-1", "https://other.example.com"),
        Err(SyncCacheError::ServerMismatch)
    ));
}

#[cfg(target_os = "linux")]
#[test]
fn cached_sync_for_detailed_accepts_equivalent_server_urls() {
    let _lock = env_lock();
    let root = tempfile::tempdir().unwrap();
    let _cache_env = EnvGuard::set("XDG_CACHE_HOME", &root.path().join("xdg-cache-home"));
    let _config_env = EnvGuard::set("XDG_CONFIG_HOME", &root.path().join("xdg-config-home"));

    save_default(&SyncCache::from_body(body(), "https://vault.example.com").unwrap()).unwrap();

    // Stored without a trailing slash; each of these still names that server.
    for equivalent in [
        "https://vault.example.com/",
        "https://VAULT.example.com",
        "https://VAULT.EXAMPLE.COM:443/",
    ] {
        assert!(
            cached_sync_for_detailed(equivalent, "user-1").is_ok(),
            "{equivalent} must restore the cache"
        );
    }
    // A genuinely different server is still refused.
    assert!(matches!(
        cached_sync_for_detailed("https://other.example.com", "user-1"),
        Err(SyncCacheError::ServerMismatch)
    ));
}
