use super::*;

#[::core::prelude::v1::test]
fn load_detailed_distinguishes_failure_modes() {
    let dir = tempfile::tempdir().unwrap();
    let missing = dir.path().join("detailed-missing.json");
    // `AppError`'s PartialEq compares rendered messages, so an `assert_eq!`
    // could pass for a different variant with the same message. Pin the exact
    // variant with `matches!` for every failure mode.
    assert!(matches!(
        load_detailed(&missing).err(),
        Some(CacheLoadError::NotFound)
    ));

    let broken = dir.path().join("detailed-broken.json");
    write_fixture(&broken, b"not json");
    assert!(matches!(
        load_detailed(&broken).err(),
        Some(CacheLoadError::ParseFailedCause(_))
    ));

    // Reading a directory as a file fails (EISDIR on Unix). Set owner-only
    // mode first: with the default 0755 the private-file permission gate would
    // reject the directory before `read_to_end`, so the assertion would pass
    // for the wrong reason. 0700 lets the read happen and pins EISDIR itself.
    let directory = dir.path().join("detailed-dir");
    std::fs::create_dir_all(&directory).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    assert!(matches!(
        load_detailed(&directory).err(),
        Some(CacheLoadError::ReadFailedCause(_))
    ));

    let mut cache = SyncCache::from_body(body(), "https://vault.example.com").unwrap();
    cache.version += 1;
    let outdated = dir.path().join("detailed-old.json");
    save(&outdated, &cache).unwrap();
    assert!(matches!(
        load_detailed(&outdated).err(),
        Some(CacheLoadError::VersionMismatch)
    ));

    for error in [
        CacheLoadError::NotFound,
        CacheLoadError::ReadFailed,
        CacheLoadError::ParseFailed,
        CacheLoadError::VersionMismatch,
    ] {
        assert!(!error.message().is_empty());
    }
}

#[test]
fn every_corrupt_group_error_maps_to_the_corrupt_reason() {
    use crate::error::BoxedCause;
    for error in [
        SyncCacheError::InvalidCache,
        SyncCacheError::CacheParse(BoxedCause::text("bad json")),
        SyncCacheError::CacheRedact(BoxedCause::text("bad json")),
        SyncCacheError::CacheSerialize(BoxedCause::text("write failed")),
        SyncCacheError::ParseFailed,
        SyncCacheError::ParseFailedCause(BoxedCause::text("bad json")),
    ] {
        assert_eq!(cache_error_message(error), REASON_CORRUPT);
    }
}

#[cfg(unix)]
#[test]
fn group_or_world_access_is_refused_on_read() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("cache.json");
    let cache = SyncCache::from_body(body(), "https://vault.example.com").unwrap();
    save(&path, &cache).unwrap();

    // Any group/other read or write bit violates the private_file policy,
    // including a group-write-only mode that has no read bit.
    for mode in [0o644u32, 0o660, 0o606, 0o620] {
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
        let error = load_detailed(&path).unwrap_err();
        assert!(
            matches!(
                &error,
                CacheLoadError::CacheInsecureMode {
                    actual_mode,
                    expected_mode: 0o600,
                } if *actual_mode == mode
            ),
            "mode {mode:04o} must be refused: {error:?}"
        );
        assert_eq!(cache_error_message(error), REASON_UNREADABLE);
        assert!(load(&path).is_none());
    }

    // Owner-only modes still load.
    for mode in [0o600u32, 0o700] {
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
        assert_eq!(load_detailed(&path).unwrap(), cache, "mode {mode:04o}");
    }
}

#[cfg(unix)]
#[test]
fn special_mode_bits_do_not_change_the_permission_verdict() {
    use std::os::unix::fs::PermissionsExt;

    // The read-side gate masks only `0o066` (cache.rs:1040-1049), so setuid,
    // setgid and sticky bits are deliberately ignored: an owner-only file that
    // carries any of them stays readable. The same bits combined with a
    // group/other bit are still refused.
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("special-bits.json");
    let cache = SyncCache::from_body(body(), "https://vault.example.com").unwrap();
    save(&path, &cache).unwrap();

    for mode in [0o4600u32, 0o2600, 0o1600, 0o6600] {
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
        let applied = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(
            applied & 0o7000,
            mode & 0o7000,
            "mode {mode:04o} was not applied"
        );
        assert_eq!(load_detailed(&path).unwrap(), cache, "mode {mode:04o}");
    }

    for mode in [0o4660u32, 0o2660, 0o1604] {
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
        let error = load_detailed(&path).unwrap_err();
        assert!(
            matches!(&error, CacheLoadError::CacheInsecureMode { .. }),
            "mode {mode:04o} must still be refused: {error:?}"
        );
    }
}

#[cfg(unix)]
#[test]
fn oversized_world_readable_file_keeps_its_size_classification() {
    use std::os::unix::fs::PermissionsExt;

    // The size gate runs before the permission gate (cache.rs:923-941), so an
    // oversized file keeps its "too large" reason even when its mode would
    // otherwise be refused. Set the mode explicitly: relying on `std::fs::write`
    // and the ambient umask would silently create 0600 under a restrictive
    // umask, making the world-readable premise false.
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("cache.json");
    std::fs::write(&path, vec![b'x'; (MAX_CACHE_BYTES + 1) as usize]).unwrap();

    for mode in [0o600u32, 0o644] {
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
        assert!(
            matches!(load_detailed(&path), Err(CacheLoadError::CacheTooLarge)),
            "mode {mode:04o}: the size gate must win over the permission gate"
        );
    }

    // Control at the very same 0644 mode: a normally sized file IS refused by
    // the private-file check. This proves the permission gate is active and
    // the assertions above are about priority, not a disabled check.
    let normal = SyncCache::from_body(body(), "https://vault.example.com").unwrap();
    save(&path, &normal).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    let error = load_detailed(&path).unwrap_err();
    assert!(
        matches!(&error, CacheLoadError::CacheInsecureMode { .. }),
        "mode 0644 must be unreadable for a normal-sized file: {error:?}"
    );
    assert_eq!(cache_error_message(error), REASON_UNREADABLE);
}

#[cfg(unix)]
#[test]
fn permission_gate_is_checked_before_the_version_gate() {
    use std::os::unix::fs::PermissionsExt;

    // `load_detailed` applies the private-file permission gate before parsing
    // and before the version check (cache.rs:938-980). A file that is both
    // world-readable and stamped with an unknown version must be classified as
    // unreadable, never as a version mismatch.
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("wide-and-outdated.json");
    let mut cache = SyncCache::from_body(body(), "https://vault.example.com").unwrap();
    cache.version += 1;
    save(&path, &cache).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();

    let error = load_detailed(&path).unwrap_err();
    assert!(
        matches!(&error, CacheLoadError::CacheInsecureMode { .. }),
        "permission gate must win over version mismatch: {error:?}"
    );
    assert_eq!(cache_error_message(error), REASON_UNREADABLE);
}

#[cfg(unix)]
#[test]
fn permission_gate_wins_over_the_post_parse_body_size_gate() {
    use std::os::unix::fs::PermissionsExt;

    // `load_detailed` checks the private-file mode before parsing the envelope
    // (cache.rs:1175-1186), while the body-size cap is checked *after* parsing
    // (cache.rs:1192-1194). A world-readable cache whose body is also over
    // MAX_CACHE_BODY_BYTES must therefore be classified as unreadable; the
    // post-parse size gate never gets a chance. This is the missing pair in the
    // gate-priority matrix: the pre-parse metadata gate wins over permission
    // (`oversized_world_readable_file_keeps_its_size_classification`) and the
    // permission gate wins over the version gate
    // (`permission_gate_is_checked_before_the_version_gate`).
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("wide-and-oversized-body.json");

    // `save` refuses an over-large body, so build the envelope directly. Take
    // the version from `SyncCache::VERSION` rather than a literal so a schema
    // bump keeps this gate-priority fixture current. A compact array of `0`
    // bytes keeps the file below MAX_CACHE_BYTES: the earlier metadata size gate
    // must not classify this fixture instead.
    let mut envelope = format!(
        r#"{{"version":{},"user_id":"user-1","server_url":"https://vault.example.com","body":["#,
        SyncCache::VERSION
    )
    .into_bytes();
    for index in 0..=MAX_CACHE_BODY_BYTES {
        if index > 0 {
            envelope.push(b',');
        }
        envelope.push(b'0');
    }
    envelope.extend_from_slice(br#"],"created_at":null}"#);
    assert!(
        (envelope.len() as u64) <= MAX_CACHE_BYTES,
        "fixture must fit the pre-parse file cap"
    );
    write_fixture(&path, &envelope);
    assert_eq!(
        std::fs::metadata(&path).unwrap().permissions().mode() & 0o066,
        0,
        "premise: write_fixture created an owner-only file"
    );

    // Control at the same owner-only mode: the post-parse body gate really does
    // fire, so the assertion below is about priority, not a disabled check.
    assert!(matches!(
        load_detailed(&path),
        Err(CacheLoadError::CacheTooLarge)
    ));

    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    let error = load_detailed(&path).unwrap_err();
    assert!(
        matches!(&error, CacheLoadError::CacheInsecureMode { .. }),
        "permission gate must win over the post-parse body cap: {error:?}"
    );
    assert_eq!(cache_error_message(error), REASON_UNREADABLE);
    assert!(load(&path).is_none());
}

#[cfg(unix)]
#[test]
fn permission_gate_wins_over_json_parse_failure() {
    use std::os::unix::fs::PermissionsExt;

    // The private-file mode gate runs after `metadata` but before the bounded
    // read and `serde_json::from_slice` (cache.rs:1232-1252). A file that is
    // both world-readable and syntactically broken must therefore be reported
    // as unreadable with the permission cause, never as a JSON parse failure.
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("wide-and-broken.json");
    write_fixture(&path, b"not json");
    assert_eq!(
        std::fs::metadata(&path).unwrap().permissions().mode() & 0o066,
        0,
        "premise: write_fixture created an owner-only file"
    );

    // Control at the safe mode: the same bytes really do reach the parser, so
    // the assertion below is about priority rather than a disabled gate.
    let error = load_detailed(&path).unwrap_err();
    assert!(
        matches!(&error, CacheLoadError::ParseFailedCause(_)),
        "control: broken JSON at mode 0600 must be a parse failure: {error:?}"
    );
    assert!(
        std::error::Error::source(&error).is_some(),
        "the serde error must stay reachable through the cause chain"
    );

    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    let error = load_detailed(&path).unwrap_err();
    assert!(
        matches!(&error, CacheLoadError::CacheInsecureMode { .. }),
        "permission gate must win over the JSON parse failure: {error:?}"
    );
    assert_eq!(cache_error_message(error), REASON_UNREADABLE);
    assert!(load(&path).is_none());
}

// --- R2-CORE-121: write-side permissions and i64::MIN capture time ---

#[cfg(unix)]
#[test]
fn save_writes_owner_only_permissions() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir().unwrap();
    let nested = dir.path().join("nested");
    let path = nested.join("sync-cache.json");
    let cache = SyncCache::from_body(body(), "https://vault.example.com").unwrap();

    save(&path, &cache).unwrap();
    let mode = std::fs::metadata(&path).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600, "file mode {mode:04o}");
    assert_eq!(mode & 0o066, 0, "group/other bits must be clear");
    let parent_mode = std::fs::metadata(&nested).unwrap().permissions().mode();
    assert_eq!(parent_mode & 0o777, 0o700, "parent mode {parent_mode:04o}");

    // Replacing an existing world-readable file must tighten it again.
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    save(&path, &cache).unwrap();
    let mode = std::fs::metadata(&path).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600, "replacement mode {mode:04o}");
}

#[cfg(target_os = "linux")]
#[cfg(unix)]
#[test]
fn save_default_writes_owner_only_permissions() {
    use std::os::unix::fs::PermissionsExt;

    let _lock = env_lock();
    let root = tempfile::tempdir().unwrap();
    let cache_home = root.path().join("xdg-cache-home");
    let _env = EnvGuard::set("XDG_CACHE_HOME", &cache_home);

    let cache = SyncCache::from_body(body(), "https://vault.example.com").unwrap();
    save_default(&cache).unwrap();
    let path = default_path().expect("cache path");
    assert!(path.is_file(), "save_default must create the cache file");
    let mode = std::fs::metadata(&path).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600, "file mode {mode:04o}");
    assert_eq!(mode & 0o066, 0, "group/other bits must be clear");
}

#[cfg(unix)]
#[test]
fn insecure_mode_error_keeps_fixed_status_and_exposes_both_modes() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("cache.json");
    let cache = SyncCache::from_body(body(), "https://vault.example.com").unwrap();
    save(&path, &cache).unwrap();

    for (mode, expected_detail) in [
        (
            0o644u32,
            "同期に失敗しました（キャッシュを読み込めません（mode 0644、期待 0600））",
        ),
        (
            0o660u32,
            "同期に失敗しました（キャッシュを読み込めません（mode 0660、期待 0600））",
        ),
    ] {
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
        let error = load_detailed(&path).unwrap_err();
        assert!(matches!(
            &error,
            CacheLoadError::CacheInsecureMode {
                actual_mode,
                expected_mode: 0o600,
            } if *actual_mode == mode
        ));

        // Callers limited to a `&'static str` keep the exact old wording.
        assert_eq!(cache_error_message(error.clone()), REASON_UNREADABLE);
        assert_eq!(
            super::cache_restore_status(error.clone()),
            Some("同期に失敗しました（キャッシュを読み込めません）")
        );

        // Callers able to carry an owned string can now show the real mode.
        assert_eq!(
            CacheReadFailureKind::classify(&error),
            CacheReadFailureKind::InsecurePermissions { actual_mode: mode }
        );
        assert_eq!(
            CacheReadFailureKind::classify(&error).detail(),
            Some(format!("mode {mode:04o}、期待 0600"))
        );
        assert_eq!(cache_error_status_with_detail(&error), expected_detail);
    }
}

#[cfg(unix)]
#[test]
fn permission_detail_survives_clone_and_carries_no_path_or_secret() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("private-cache.json");
    let secret_url = "https://user:TOP_SECRET@host.example.com/vault";
    let cache = SyncCache::from_body(body(), secret_url).unwrap();
    save(&path, &cache).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o606)).unwrap();

    // The modes are structured fields now, so `AppError::clone()` keeps the
    // type instead of flattening a cause into parsed text. The legacy text
    // fallback below is exercised separately by the octal-normalization test.
    let error = load_detailed(&path).unwrap_err().clone();
    assert!(matches!(&error, CacheLoadError::CacheInsecureMode { .. }));
    assert_eq!(
        CacheReadFailureKind::classify(&error),
        CacheReadFailureKind::InsecurePermissions { actual_mode: 0o606 }
    );
    let detail = cache_error_status_with_detail(&error);
    assert_eq!(
        detail,
        "同期に失敗しました（キャッシュを読み込めません（mode 0606、期待 0600））"
    );
    assert!(!detail.contains("TOP_SECRET"), "{detail}");
    assert!(!detail.contains("host.example.com"), "{detail}");
    assert!(
        !detail.contains(dir.path().to_string_lossy().as_ref()),
        "{detail}"
    );
    assert!(!detail.contains("private-cache.json"), "{detail}");
}

#[test]
fn unrelated_cache_errors_are_not_mislabelled_as_permission_denied() {
    use crate::error::BoxedCause;

    let cases: Vec<SyncCacheError> = vec![
        SyncCacheError::ReadFailedCause(BoxedCause::new(std::io::Error::other("denied"))),
        // A cause that merely mentions `mode` without the module's marker must
        // not be classified as a permission violation.
        SyncCacheError::ReadFailedCause(BoxedCause::text("mode 0644")),
        SyncCacheError::CacheParse(BoxedCause::text("bad json")),
        SyncCacheError::NotFound,
    ];
    for error in cases {
        let kind = CacheReadFailureKind::classify(&error);
        assert_eq!(kind, CacheReadFailureKind::Other, "{error:?}");
        assert_eq!(kind.detail(), None);
        assert_eq!(
            cache_error_status_with_detail(&error),
            cache_error_message(error)
        );
    }
}

#[test]
fn typed_permission_error_classifies_without_parsing_status_text() {
    let error = SyncCacheError::CacheInsecureMode {
        actual_mode: 0o644,
        expected_mode: 0o600,
    };
    // This variant has no cause string at all: classification comes from the
    // discriminant and its mode fields, so rewording a Japanese status message
    // cannot silently downgrade it to `Other`.
    assert!(std::error::Error::source(&error).is_none());
    assert_eq!(
        CacheReadFailureKind::classify(&error),
        CacheReadFailureKind::InsecurePermissions { actual_mode: 0o644 }
    );
    assert_eq!(
        CacheReadFailureKind::classify(&error).detail(),
        Some("mode 0644、期待 0600".to_string())
    );

    // Every status surface keeps the exact previously shipped wording.
    assert_eq!(cache_error_message(error.clone()), REASON_UNREADABLE);
    assert_eq!(
        super::cache_restore_status(error.clone()),
        Some("同期に失敗しました（キャッシュを読み込めません）")
    );
    assert_eq!(
        cache_error_status_with_detail(&error),
        "同期に失敗しました（キャッシュを読み込めません（mode 0644、期待 0600））"
    );

    // A clone keeps the typed fields, and two different observed modes remain
    // distinct failures even though they share one static family label.
    assert_eq!(
        CacheReadFailureKind::classify(&error.clone()),
        CacheReadFailureKind::InsecurePermissions { actual_mode: 0o644 }
    );
    assert_ne!(
        error,
        SyncCacheError::CacheInsecureMode {
            actual_mode: 0o640,
            expected_mode: 0o600,
        }
    );
}

#[test]
fn permission_classification_normalizes_file_type_bits_and_rejects_bad_octal() {
    use crate::error::BoxedCause;

    let cause = |octal: &str| {
        SyncCacheError::ReadFailedCause(BoxedCause::text(format!(
            "{}（mode {octal}、期待 0600）",
            super::INSECURE_MODE_CAUSE_PREFIX
        )))
    };

    // Older cause text may include the Unix regular-file type bits. Only the
    // 0o7777 permission bits are kept, so 100644 and 0644 classify alike.
    assert_eq!(
        CacheReadFailureKind::classify(&cause("100644")),
        CacheReadFailureKind::InsecurePermissions { actual_mode: 0o644 }
    );
    assert_eq!(
        CacheReadFailureKind::classify(&cause("100606")),
        CacheReadFailureKind::InsecurePermissions { actual_mode: 0o606 }
    );

    // Malformed or out-of-range octal text fails closed as `Other` instead of
    // being guessed at or mislabelled as a permission violation.
    for bad in ["8", "", "999999999999999999999999999999999"] {
        let error = cause(bad);
        assert_eq!(
            CacheReadFailureKind::classify(&error),
            CacheReadFailureKind::Other,
            "{error:?}"
        );
        assert_eq!(
            cache_error_status_with_detail(&error),
            cache_error_message(error)
        );
    }
}
