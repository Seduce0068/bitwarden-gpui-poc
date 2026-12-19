use super::*;

#[test]
fn cache_round_trips_through_file() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("sync-cache.json");
    let cache = SyncCache::from_body(body(), "https://vault.example.com").unwrap();

    save(&path, &cache).unwrap();
    let loaded = load(&path).expect("cache should load");
    assert_eq!(loaded, cache);
    assert_eq!(loaded.user_id, "user-1");
    assert!(loaded.sync().is_ok());
}

#[test]
fn missing_and_broken_files_return_none() {
    let dir = tempfile::tempdir().unwrap();
    let missing = dir.path().join("no-cache.json");
    assert!(load(&missing).is_none());

    let path = dir.path().join("broken-cache.json");
    write_fixture(&path, b"not json");
    assert!(load(&path).is_none());
}

#[cfg(unix)]
#[test]
fn file_open_non_not_found_error_is_classified_as_read_failed_cause() {
    // `File::open` maps only `NotFound` to the silent missing case; every other
    // `io::ErrorKind` becomes `ReadFailedCause` (cache.rs:627-633). Opening a
    // directory succeeds on Unix and only fails at `read`, so the sibling test
    // above does not exercise this arm. A regular file used as a directory
    // component makes `open(2)` fail with ENOTDIR: the path exists but cannot be
    // opened, which is distinct from ENOENT/NotFound.
    let dir = tempfile::tempdir().unwrap();
    let blocker = dir.path().join("blocker");
    std::fs::write(&blocker, b"not a directory").unwrap();
    let path = blocker.join("sync-cache.json");

    let error = load_detailed(&path).unwrap_err();
    assert!(
        matches!(&error, CacheLoadError::ReadFailedCause(_)),
        "a path component that is a file must be unreadable, not missing: {error:?}"
    );
    assert!(
        std::error::Error::source(&error).is_some(),
        "the io error must stay reachable as the typed cause"
    );
    assert_eq!(cache_error_message(error), REASON_UNREADABLE);

    // The NotFound sibling still takes the other arm of the same match.
    let missing = dir.path().join("no-such-cache.json");
    assert!(matches!(
        load_detailed(missing).err(),
        Some(CacheLoadError::NotFound)
    ));
}

#[test]
fn bounded_read_rechecks_the_size_after_metadata() {
    // `load_detailed` checks `metadata.len()` first, then re-checks while
    // reading (cache.rs:637-658). The helper is generic so the guard can be
    // exercised with a small limit instead of a 64 MiB fixture: a file that
    // grew by one byte is still rejected, and the reader is capped at
    // limit + 1 bytes so no unbounded body is loaded.
    let mut at_limit = std::io::Cursor::new(vec![b'x'; 8]);
    assert_eq!(super::read_bounded(&mut at_limit, 8).unwrap().len(), 8);

    let mut one_too_many = std::io::Cursor::new(vec![b'x'; 9]);
    assert_eq!(
        super::read_bounded(&mut one_too_many, 8),
        Err(CacheLoadError::CacheTooLarge)
    );

    let mut much_too_many = std::io::Cursor::new(vec![b'x'; 1_000]);
    assert_eq!(
        super::read_bounded(&mut much_too_many, 8),
        Err(CacheLoadError::CacheTooLarge)
    );
}

#[test]
fn bounded_read_reports_a_failing_reader_as_read_failed_cause() {
    use std::io::{self, Read};

    struct FailingReader;
    impl Read for FailingReader {
        fn read(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
            Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "simulated read failure",
            ))
        }
    }

    let error = super::read_bounded(&mut FailingReader, 8).unwrap_err();
    assert!(
        matches!(error, CacheLoadError::ReadFailedCause(_)),
        "{error:?}"
    );
    let source = std::error::Error::source(&error).map(ToString::to_string);
    assert_eq!(
        source.as_deref(),
        Some("simulated read failure"),
        "{error:?}"
    );
    assert_eq!(cache_error_message(error), REASON_UNREADABLE);
}

#[test]
fn invalid_body_is_rejected() {
    // from_body returns the cause-carrying `CacheParse` variant, not the
    // generic `InvalidCache` marker. PartialEq compares only message/detail,
    // so an assert_eq! against InvalidCache passed without proving the type.
    let error = SyncCache::from_body(b"not json".to_vec(), "https://vault.example.com")
        .expect_err("invalid JSON must be rejected");
    assert!(matches!(error, SyncCacheError::CacheParse(_)), "{error:?}");
}

#[test]
fn error_messages_are_present() {
    assert!(!cache_error_message(SyncCacheError::InvalidCache).is_empty());
    assert!(!cache_error_message(SyncCacheError::UserMismatch).is_empty());
    assert!(!cache_error_message(SyncCacheError::ServerMismatch).is_empty());
}

#[test]
fn plain_read_failure_uses_the_unreadable_reason() {
    // The cause-carrying sibling is covered by the bounded-read test; the
    // plain `ReadFailed` arm (cache.rs:846) must map to the same reason so a
    // caller that drops the cause still sees "unreadable", not "corrupt".
    assert_eq!(
        cache_error_message(SyncCacheError::ReadFailed),
        REASON_UNREADABLE
    );
    assert_ne!(
        cache_error_message(SyncCacheError::ReadFailed),
        cache_error_message(SyncCacheError::ParseFailed)
    );
    assert_eq!(
        super::cache_restore_status(SyncCacheError::ReadFailed),
        Some("同期に失敗しました（キャッシュを読み込めません）")
    );
}

#[test]
fn cache_errors_are_not_all_reported_as_corruption() {
    use crate::error::BoxedCause;

    let corrupt = cache_error_message(SyncCacheError::CacheParse(BoxedCause::text("bad json")));
    let unreadable =
        cache_error_message(SyncCacheError::ReadFailedCause(BoxedCause::text("denied")));
    let missing = cache_error_message(SyncCacheError::NotFound);
    let outdated = cache_error_message(SyncCacheError::VersionMismatch);
    let other = cache_error_message(SyncCacheError::Other("unrelated".into()));

    assert_eq!(corrupt, "キャッシュが破損しています");
    assert_eq!(unreadable, "キャッシュを読み込めません");
    assert_eq!(missing, "キャッシュがありません");
    assert_eq!(outdated, "キャッシュのバージョンに互換性がありません");
    assert_eq!(other, crate::error::OTHER_ERROR_MESSAGE);
    assert_ne!(unreadable, corrupt);
    assert_ne!(missing, corrupt);
    // An unrelated failure from another layer must never be labelled corruption.
    assert_eq!(
        cache_error_message(SyncCacheError::RandomUnavailable),
        crate::error::OTHER_ERROR_MESSAGE
    );
}

#[test]
fn oversized_cache_is_rejected_before_parsing() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("cache.json");
    std::fs::write(&path, vec![b'x'; (MAX_CACHE_BYTES + 1) as usize]).unwrap();
    assert!(matches!(
        load_detailed(&path),
        Err(CacheLoadError::CacheTooLarge)
    ));
    assert_eq!(
        cache_error_message(CacheLoadError::CacheTooLarge),
        REASON_TOO_LARGE
    );
}

#[test]
fn from_body_rejects_an_oversized_raw_body() {
    let oversized = vec![b'x'; MAX_CACHE_BODY_BYTES + 1];
    assert_eq!(
        SyncCache::from_body(oversized, "https://vault.example.com"),
        Err(SyncCacheError::CacheTooLarge)
    );
    let at_limit = vec![b' '; MAX_CACHE_BODY_BYTES];
    // The limit itself must pass the size gate; parsing may still fail.
    let at_limit_result = SyncCache::from_body(at_limit, "https://vault.example.com");
    assert!(
        at_limit_result.is_err(),
        "invalid JSON at the boundary must fail"
    );
    assert!(
        !matches!(at_limit_result, Err(SyncCacheError::CacheTooLarge)),
        "the size gate must be inclusive at MAX_CACHE_BODY_BYTES"
    );
}

#[test]
fn oversized_cache_body_is_rejected_after_parsing() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("cache.json");
    let cache = SyncCache {
        version: SyncCache::VERSION,
        user_id: "user-1".to_string(),
        server_url: "https://vault.example.com".to_string(),
        body: vec![b'x'; MAX_CACHE_BODY_BYTES + 1],
        created_at: None,
    };
    // `save` now refuses an over-large body, so place the hand-crafted envelope
    // on disk directly to exercise the *read-side* post-parse check. The
    // write-side guard is pinned by `save_rejects_an_oversized_body`.
    write_fixture(&path, &serde_json::to_vec(&cache).unwrap());
    assert!(matches!(
        load_detailed(&path),
        Err(CacheLoadError::CacheTooLarge)
    ));
}

#[test]
fn save_and_save_default_report_write_and_path_failures() {
    let dir = tempfile::tempdir().unwrap();
    let cache = SyncCache::from_body(body(), "https://vault.example.com").unwrap();

    // Persisting onto an existing directory fails after the temporary file
    // has been written; the error must reach the caller unchanged.
    assert!(save(dir.path(), &cache).is_err());

    // `save_default` has no environment-mutable seam, so its failure branch is
    // exercised through the shared helper used by the public wrapper.
    let missing = super::save_to_path(None, &cache).unwrap_err();
    assert_eq!(missing.kind(), std::io::ErrorKind::NotFound);
    assert!(
        missing.to_string().contains("no platform cache directory"),
        "{missing}"
    );
    let unwritable = super::save_to_path(Some(dir.path().to_path_buf()), &cache).unwrap_err();
    assert_ne!(unwritable.kind(), std::io::ErrorKind::NotFound);

    // The destination is untouched on failure: it is still a directory and no
    // stray cache file was created beside it.
    assert!(dir.path().is_dir());
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
}

#[test]
fn user_id_is_extracted_from_pascal_case_and_uppercase_bodies() {
    // `from_body` parses a normalized *copy* of the raw body for the account id
    // (cache.rs:404-418). Casing variants must not make the cache anonymous,
    // otherwise the restore's account check could never match a real login.
    let pascal = br#"{"Profile":{"Id":"user-pascal","Key":"K1"},"Ciphers":[]}"#;
    let cache = SyncCache::from_body(pascal.to_vec(), "https://vault.example.com").unwrap();
    assert_eq!(cache.user_id, "user-pascal");
    assert!(!String::from_utf8(cache.body).unwrap().contains("K1"));

    let upper = br#"{
        "PROFILE": {"Id": "user-upper", "Key": "K2"},
        "profile": {"Id": "user-upper", "PrivateKey": "K3"},
        "CIPHERS": []
    }"#;
    let cache = SyncCache::from_body(upper.to_vec(), "https://vault.example.com").unwrap();
    assert_eq!(cache.user_id, "user-upper");
    let stored = String::from_utf8(cache.body).unwrap();
    assert!(!stored.contains("K2"), "{stored}");
    assert!(!stored.contains("K3"), "{stored}");
}

#[test]
fn bounded_read_consumes_no_more_than_limit_plus_one_byte() {
    use std::io::{self, Read};

    // Records how much of the source was actually pulled through the reader.
    struct CountingReader {
        data: Vec<u8>,
        pos: usize,
    }
    impl Read for CountingReader {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let remaining = &self.data[self.pos..];
            let count = remaining.len().min(buf.len());
            buf[..count].copy_from_slice(&remaining[..count]);
            self.pos += count;
            Ok(count)
        }
    }

    // `read_bounded` caps the reader at limit+1 bytes (cache.rs:603-613). The
    // oversized body must be rejected without draining the remaining bytes.
    let mut over = CountingReader {
        data: vec![b'x'; 1_000],
        pos: 0,
    };
    let error = super::read_bounded(&mut over, 8).unwrap_err();
    assert!(matches!(error, CacheLoadError::CacheTooLarge), "{error:?}");
    assert_eq!(over.pos, 9, "only limit+1 bytes may be consumed");
    assert_eq!(over.data.len() - over.pos, 991, "the rest stays unread");

    // A file exactly at the limit consumes exactly the limit, not one more.
    let mut exact = CountingReader {
        data: vec![b'x'; 8],
        pos: 0,
    };
    assert_eq!(super::read_bounded(&mut exact, 8).unwrap().len(), 8);
    assert_eq!(exact.pos, 8);
}

#[test]
fn undecryptable_uri_from_a_cached_body_has_no_match_type() {
    // A cached sync body whose URI ciphertext cannot be opened becomes the
    // UNDECRYPTABLE_URI marker. A decryption failure carries no wire `match`
    // value, so the marker's `match_type` must be None (vault_sync.rs:313-318).
    let raw = serde_json::json!({
        "profile": { "id": "user-1" },
        "folders": [],
        "ciphers": [{
            "id": "c1",
            "type": 1,
            "name": null,
            "login": { "uris": [{ "uri": "NOT_AN_ENC_STRING" }] },
            "revisionDate": "2024-01-01T00:00:00Z",
        }],
    });
    let cache =
        SyncCache::from_body(raw.to_string().into_bytes(), "https://vault.example.com").unwrap();
    let sync = cache.sync().unwrap();
    let key = openwarden::UserKey::from_bytes(&[0u8; 64]).unwrap();
    let state = openwarden::KeyState {
        protected_key: String::new(),
        kdf: None,
    };
    let mut vault = openwarden::Vault::open(key, state);
    vault.apply_sync(sync).unwrap();
    let model = crate::vault_sync::import_logins(&vault).unwrap();

    let uris = model.item("c1").unwrap().uris();
    assert_eq!(uris.len(), 1);
    assert_eq!(uris[0].uri, crate::vault_sync::UNDECRYPTABLE_URI);
    assert!(
        crate::vault_sync::is_undecryptable_uri(&uris[0].uri),
        "the marker must stay recognizable"
    );
    assert_eq!(uris[0].match_type, None);
}

#[test]
fn host_with_optional_port_ok_rejects_malformed_brackets_and_ports() {
    // A bracketed literal must be a closed '[...]' containing a colon
    // (cache.rs:183-190): `[]` has no address and `[host]` is not IPv6.
    assert!(!super::host_with_optional_port_ok("[]"));
    assert!(!super::host_with_optional_port_ok("[host]"));
    // Only an empty tail or ':port' may follow ']' (cache.rs:191-196).
    assert!(!super::host_with_optional_port_ok("[::1]x"));
    assert!(!super::host_with_optional_port_ok("[::1]:8443x"));
    // A port, when present, must be non-empty and all ASCII digits
    // (cache.rs:207).
    assert!(!super::host_with_optional_port_ok("vault.example.com:"));
    assert!(!super::host_with_optional_port_ok("vault.example.com:http"));
    assert!(!super::host_with_optional_port_ok("[::1]:"));
    assert!(!super::host_with_optional_port_ok("[::1]:http"));
    // Controls: the rejections above are about malformed input, not about
    // bracketed IPv6 or ports in general.
    assert!(super::host_with_optional_port_ok("vault.example.com"));
    assert!(super::host_with_optional_port_ok("vault.example.com:8443"));
    assert!(super::host_with_optional_port_ok("[::1]"));
    assert!(super::host_with_optional_port_ok("[::1]:8443"));
}

#[test]
fn host_with_optional_port_ok_rejects_authority_delimiters_and_empty_hosts() {
    // `host_with_optional_port_ok` refuses an empty host (cache.rs:180) and any
    // hostname containing '@', '=', '?' or '#' (cache.rs:204). These checks keep
    // `host_complete` in `at_is_in_query` from accepting a query tail as the
    // authority. One case per delimiter so a regression is easy to localize.
    let cases = [
        ("", "empty host"),
        (":8443", "empty host with a port"),
        ("user@host", "'@' in hostname"),
        ("host@", "trailing '@' in hostname"),
        ("user@host:8443", "'@' with a valid port"),
        ("ho=st", "'=' in hostname"),
        ("ho?st", "'?' in hostname"),
        ("ho#st", "'#' in hostname"),
    ];
    for (host, reason) in cases {
        assert!(
            !super::host_with_optional_port_ok(host),
            "{host} must be rejected ({reason})"
        );
    }
    // Controls: clean hostnames and numeric ports still pass, so the
    // rejections above are about the delimiters rather than about ports.
    assert!(super::host_with_optional_port_ok("vault.example.com"));
    assert!(super::host_with_optional_port_ok("vault.example.com:8443"));
}

#[test]
fn sync_cache_sync_reports_cache_parse_for_an_invalid_body() {
    // `SyncCache::sync()` (cache.rs:451-454) is the body-only parse used by the
    // restore and validate paths. A corrupt body must be a CacheParse with the
    // underlying parse error still reachable through Error::source(), not an
    // envelope-level ParseFailedCause.
    let cache = SyncCache {
        version: SyncCache::VERSION,
        user_id: "user-1".to_string(),
        server_url: "https://vault.example.com".to_string(),
        body: b"not json".to_vec(),
        created_at: Some(0),
    };
    let error = cache.sync().unwrap_err();
    assert!(matches!(&error, SyncCacheError::CacheParse(_)), "{error:?}");
    let source = std::error::Error::source(&error).expect("the parse error must stay reachable");
    assert!(!source.to_string().is_empty());
    assert_eq!(cache_error_message(error), REASON_CORRUPT);
}

#[test]
fn authority_start_skips_non_scheme_delimiters_and_counts_leading_slashes() {
    // `authority_start` (cache.rs:133-146) only accepts `://` at the very
    // front after a valid scheme. Every other candidate is skipped by the
    // loop and the fallback counts leading '/' bytes for scheme-less values.
    assert!(!super::is_scheme("1bad"));
    assert!(!super::is_scheme("/a"));
    assert_eq!(super::authority_start("1bad://user:p@host/p"), 0);
    assert_eq!(super::authority_start("/a://b://user:p@host/p"), 1);
    assert_eq!(
        super::authority_start("//host/p?next=https://cb.example.com/done"),
        2
    );
    // Two non-scheme delimiters before the leading slash: the loop advances
    // past both and the fallback still starts the authority after '/'.
    assert_eq!(
        super::authority_start("/a://b://user:p@host/p?next=x://y"),
        1
    );
}

#[test]
fn trailing_pair_separator_preserves_the_empty_final_pair() {
    // `mask_param_pairs` keeps the original delimiter and always pushes the
    // trailing slice, even when a query ends with `&`/`;` and that final pair
    // is empty (cache.rs:441-453). The empty pair must survive verbatim rather
    // than being dropped, duplicated, or turned into a stray rewrite.
    assert_eq!(
        super::mask_param_pairs("a=1&token=SECRET&", 0),
        "a=1&token=[redacted]&"
    );
    assert_eq!(super::mask_param_pairs("a=1&", 0), "a=1&");
    assert_eq!(super::mask_param_pairs("&", 0), "&");
    assert_eq!(
        super::mask_param_pairs("token=SECRET;", 0),
        "token=[redacted];"
    );
    assert_eq!(super::mask_param_pairs(";;", 0), ";;");
    assert_eq!(super::mask_param_pairs("a=1&;", 0), "a=1&;");

    // The same branch is reached through the public query and fragment masks.
    let url = "https://vault.example.com/p?token=SECRET&state=ok&";
    assert_eq!(
        super::mask_url_secrets(url),
        "https://vault.example.com/p?token=[redacted]&state=ok&"
    );
    let fragment = "https://vault.example.com/cb#code=FRAGMENT_SECRET;";
    assert_eq!(
        super::mask_url_secrets(fragment),
        "https://vault.example.com/cb#code=[redacted];"
    );
}

#[test]
fn save_rejects_an_oversized_body_without_touching_the_file() {
    // `save` (cache.rs:867+) now mirrors the read-side body cap: an oversized
    // body is refused before serialization or any filesystem write, so a file
    // this build could never load is never created.
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("cache.json");
    let oversized = SyncCache {
        version: SyncCache::VERSION,
        user_id: "user-1".to_string(),
        server_url: "https://vault.example.com".to_string(),
        body: vec![b'x'; MAX_CACHE_BODY_BYTES + 1],
        created_at: None,
    };

    let error = save(&path, &oversized).unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
    assert!(
        error.to_string().contains("MAX_CACHE_BODY_BYTES"),
        "{error}"
    );
    assert!(!path.exists(), "an oversized cache must not be persisted");

    // Control: a normal body still saves and loads. The exact numeric boundary
    // of the same cap is already pinned by
    // `from_body_rejects_an_oversized_raw_body` on the `from_body` side.
    let normal = SyncCache::from_body(body(), "https://vault.example.com").unwrap();
    assert!(normal.body.len() <= MAX_CACHE_BODY_BYTES);
    save(&path, &normal).unwrap();
    assert_eq!(load_detailed(&path).unwrap(), normal);
}

#[test]
fn parse_failed_cause_keeps_the_serde_error_as_source() {
    // An envelope that is not JSON reaches `load_detailed`'s
    // `ParseFailedCause` arm (cache.rs:905-906), which must keep the original
    // serde error reachable through `Error::source()` instead of flattening it
    // into the family message.
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("broken-envelope.json");
    write_fixture(&path, b"not json");

    let error = load_detailed(&path).unwrap_err();
    assert!(
        matches!(&error, CacheLoadError::ParseFailedCause(_)),
        "{error:?}"
    );
    let source_text = std::error::Error::source(&error)
        .expect("the serde parse error must stay reachable")
        .to_string();
    assert!(
        !source_text.is_empty(),
        "the source must carry the parser text"
    );
    assert_ne!(source_text, error.message());
    assert_eq!(cache_error_message(error), REASON_CORRUPT);

    // The plain sibling still reports no source: `source()` is only wired for
    // the `Cause` variants (error.rs:415-439).
    let plain = CacheLoadError::ParseFailed;
    assert!(std::error::Error::source(&plain).is_none());
    assert_eq!(cache_error_message(plain), REASON_CORRUPT);
}

#[test]
fn max_cache_body_bytes_boundary_is_accepted_by_from_body_save_and_load() {
    // The cap is inclusive: a valid sync body padded to exactly
    // MAX_CACHE_BODY_BYTES passes the raw-body gate, the write gate and the
    // post-parse read gate. One byte past it is still refused on write.
    let base = String::from_utf8(body()).unwrap();
    let padding = MAX_CACHE_BODY_BYTES - base.len();
    let at_limit = format!("{base}{}", " ".repeat(padding)).into_bytes();
    assert_eq!(at_limit.len(), MAX_CACHE_BODY_BYTES);

    let from_constructor = SyncCache::from_body(at_limit.clone(), "https://vault.example.com")
        .expect("the exact raw-body boundary must be accepted");
    assert_eq!(from_constructor.user_id, "user-1");

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("exact-body.json");
    let exact = SyncCache {
        body: at_limit.clone(),
        ..from_constructor
    };
    save(&path, &exact).expect("the exact write boundary must be accepted");
    assert!(path.is_file());

    // Read side: an envelope whose stored body is exactly at the cap loads.
    let read_path = dir.path().join("exact-read.json");
    write_fixture(&read_path, &serde_json::to_vec(&exact).unwrap());
    assert_eq!(
        load_detailed(&read_path).unwrap().body.len(),
        MAX_CACHE_BODY_BYTES
    );

    let mut over = exact;
    over.body.push(b' ');
    assert_eq!(over.body.len(), MAX_CACHE_BODY_BYTES + 1);
    let over_path = dir.path().join("over-body.json");
    assert_eq!(
        save(&over_path, &over).unwrap_err().kind(),
        std::io::ErrorKind::InvalidInput
    );
    assert!(!over_path.exists());
}

#[test]
fn save_at_max_body_size_roundtrips_with_compact_serialization() {
    let cache = SyncCache {
        version: SyncCache::VERSION,
        user_id: "user-1".to_string(),
        server_url: "https://vault.example.com".to_string(),
        body: format!("\"{}\"", "a".repeat(MAX_CACHE_BODY_BYTES - 2)).into_bytes(),
        created_at: None,
    };
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("cache.json");
    save(&path, &cache).expect("save at max body size must succeed");
    let loaded = load_detailed(&path).expect("compact cache must round-trip at max body size");
    assert_eq!(loaded.body.len(), MAX_CACHE_BODY_BYTES);
}

#[test]
fn file_exactly_at_max_cache_bytes_is_loaded_and_one_byte_over_is_not() {
    // The file-size gate in `load_detailed` is `metadata.len() > MAX_CACHE_BYTES`
    // (cache.rs:908-913): exactly at the cap must pass, one byte past must not.
    // Trailing spaces are valid JSON whitespace, so they can pad a real cache
    // to the exact boundary without changing its parsed value.
    let cache = SyncCache::from_body(body(), "https://vault.example.com").unwrap();
    let mut bytes = serde_json::to_vec(&cache).unwrap();
    assert!((bytes.len() as u64) < MAX_CACHE_BYTES, "fixture premise");
    bytes.resize(MAX_CACHE_BYTES as usize, b' ');
    assert_eq!(bytes.len() as u64, MAX_CACHE_BYTES);

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("exact-file-size.json");
    write_fixture(&path, &bytes);
    assert_eq!(load_detailed(&path).unwrap(), cache);

    bytes.push(b' ');
    write_fixture(&path, &bytes);
    assert_eq!(bytes.len() as u64, MAX_CACHE_BYTES + 1);
    assert!(matches!(
        load_detailed(&path),
        Err(CacheLoadError::CacheTooLarge)
    ));
}

#[test]
fn file_metadata_failure_is_classified_as_read_failed_cause() {
    use crate::error::BoxedCause;

    // `load_detailed` opens the cache file and then calls `File::metadata`
    // (cache.rs:917-927); any error there is mapped to `ReadFailedCause` with
    // the io error retained as the typed cause. There is no injected seam for
    // `fstat` on an already-open fd, so unlike the neighbouring `File::open`
    // ENOTDIR case the OS branch cannot be forced through the public API. Pin
    // the classification applied to such an error instead of implying coverage
    // of the syscall itself.
    let io_error = std::io::Error::other("simulated File::metadata failure");
    let error: CacheLoadError = CacheLoadError::ReadFailedCause(BoxedCause::new(io_error));
    assert!(matches!(&error, CacheLoadError::ReadFailedCause(_)));
    assert_eq!(
        std::error::Error::source(&error)
            .expect("the io cause must stay reachable")
            .to_string(),
        "simulated File::metadata failure"
    );
    assert_eq!(cache_error_message(error.clone()), REASON_UNREADABLE);
    assert_eq!(
        super::cache_restore_status(error),
        Some("同期に失敗しました（キャッシュを読み込めません）")
    );
}

#[test]
fn bounded_read_saturates_the_limit_plus_one() {
    // `read_bounded` caps the reader at `limit.saturating_add(1)` bytes
    // (cache.rs:905-915). A plain `limit + 1` would overflow at `u64::MAX`;
    // the saturating form must still read a short reader in full.
    let mut reader = std::io::Cursor::new(vec![b'x'; 8]);
    let contents = super::read_bounded(&mut reader, u64::MAX).unwrap();
    assert_eq!(contents, vec![b'x'; 8]);
    assert_eq!(reader.position(), 8);
}

#[test]
fn save_accepts_valid_json_but_non_sync_body() {
    // `save` (cache.rs:1221-1241) only runs `redact_profile_keys`, which parses
    // the body as *any* JSON value; it never calls `parse_sync`. A hand-built
    // cache whose body is valid JSON but not a sync response is therefore
    // written and loaded successfully, while the very same bytes are refused
    // by `SyncCache::from_body` (cache.rs:860-875). Pin the boundary between
    // the write path's JSON-shape check and the constructor's sync-shape check.
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("non-sync.json");
    for body in [
        br#"{"not":"a sync response"}"#.to_vec(),
        br#"[]"#.to_vec(),
        br#"42"#.to_vec(),
    ] {
        let cache = SyncCache {
            version: SyncCache::VERSION,
            user_id: "user-1".into(),
            server_url: "https://vault.example.com".into(),
            body: body.clone(),
            created_at: Some(1_700_000_000),
        };
        save(&path, &cache).unwrap_or_else(|error| panic!("{body:?}: {error}"));

        let loaded = load(&path).expect("a valid JSON body must be written and reloaded");
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&loaded.body).unwrap(),
            serde_json::from_slice::<serde_json::Value>(&body).unwrap()
        );
        assert!(
            loaded.sync().is_err(),
            "the body is not a sync response: {body:?}"
        );
        assert!(
            matches!(
                SyncCache::from_body(body.clone(), "https://vault.example.com"),
                Err(SyncCacheError::CacheParse(_))
            ),
            "the constructor must reject what save accepted: {body:?}"
        );
    }
}

#[test]
fn bounded_read_with_a_zero_limit_accepts_empty_and_rejects_one_byte() {
    // `read_bounded` (cache.rs:1183-1192) reads `limit.saturating_add(1)` bytes
    // and then compares the length with `limit`. At limit=0 the single probing
    // byte is still read, so an empty reader succeeds and a one-byte reader is
    // rejected as CacheTooLarge rather than silently accepted.
    let mut empty = std::io::Cursor::new(Vec::<u8>::new());
    assert_eq!(
        super::read_bounded(&mut empty, 0).unwrap(),
        Vec::<u8>::new()
    );

    let mut one_byte = std::io::Cursor::new(vec![b'x']);
    assert_eq!(
        super::read_bounded(&mut one_byte, 0),
        Err(CacheLoadError::CacheTooLarge)
    );
    assert_eq!(one_byte.position(), 1, "the probing byte is consumed");
}

#[cfg(unix)]
#[test]
fn cache_error_status_with_detail_uses_the_sync_family_heading() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("private-cache.json");
    save(
        &path,
        &SyncCache::from_body(body(), "https://vault.example.com").unwrap(),
    )
    .unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    let error = load_detailed(&path).unwrap_err();

    // Exact wording: the owned-detail branch keeps the sync family heading
    // used by every `cache_restore_status` branch, plus the observed mode.
    assert_eq!(
        cache_error_status_with_detail(&error),
        "同期に失敗しました（キャッシュを読み込めません（mode 0644、期待 0600））"
    );
    assert_eq!(
        cache_restore_status(error.clone()),
        Some("同期に失敗しました（キャッシュを読み込めません）")
    );
}
