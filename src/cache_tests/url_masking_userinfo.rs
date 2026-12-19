use super::*;

#[::core::prelude::v1::test]
fn debug_never_reveals_the_body() {
    let cache = SyncCache::from_body(body(), "https://vault.example.com").unwrap();
    let rendered = format!("{cache:?}");
    assert!(rendered.contains("redacted"), "{rendered}");
    assert!(!rendered.contains("ciphers"), "{rendered}");
}

#[test]
fn debug_masks_url_embedded_credentials_but_keeps_the_host() {
    // A server URL may carry userinfo (`https://user:pass@host`). `Debug` must
    // drop that part while leaving enough host information for diagnostics
    // (cache.rs:371-381). The stored field itself stays verbatim for the
    // byte-for-byte mismatch check, which is documented as a known constraint.
    let url = "https://user:SECRET-PASS@vault.example.com:8443/path?x=1";
    let cache = SyncCache::from_body(body(), url).unwrap();
    assert_eq!(cache.server_url, url, "storage keeps the exact URL");

    let rendered = format!("{cache:?}");
    assert!(!rendered.contains("SECRET-PASS"), "{rendered}");
    assert!(!rendered.contains("user:"), "{rendered}");
    assert!(rendered.contains("vault.example.com:8443"), "{rendered}");
    assert!(rendered.contains("[redacted]"), "{rendered}");
}

#[test]
fn userinfo_is_masked_when_the_authority_contains_question_or_hash() {
    // A '?' or '#' before the '@' is part of an unescaped userinfo value, not a
    // query/fragment delimiter. Stopping the authority scan there used to hide
    // the '@' and leave the credential in the diagnostic URL (cache.rs:94-150).
    for (url, expected) in [
        (
            "https://user:p?ss@vault.example.com/path",
            "https://[redacted]@vault.example.com/path",
        ),
        (
            "https://user:p#ss@vault.example.com/path",
            "https://[redacted]@vault.example.com/path",
        ),
        (
            "https://user:p?ss@vault.example.com:8443",
            "https://[redacted]@vault.example.com:8443",
        ),
        (
            "user:p?ss@vault.example.com/x",
            "[redacted]@vault.example.com/x",
        ),
    ] {
        assert_eq!(super::mask_url_userinfo(url), expected, "{url}");
        let cache = SyncCache::from_body(body(), url).unwrap();
        let rendered = format!("{cache:?}");
        assert!(!rendered.contains("p?ss"), "{rendered}");
        assert!(!rendered.contains("p#ss"), "{rendered}");
        assert!(
            rendered.contains("[redacted]@vault.example.com"),
            "{rendered}"
        );
    }

    // An '@' that really belongs to a query stays untouched: the `key=`
    // parameter before it marks the '?' as a genuine delimiter.
    let query = "https://vault.example.com?email=a@b.example";
    assert_eq!(super::mask_url_userinfo(query), query);
}

#[test]
fn slash_followed_by_question_or_hash_in_userinfo_password_is_masked() {
    // An unescaped '/' may be part of the password. A '?'/'#' directly after
    // that '/' is still password data, not a query/fragment delimiter: cutting
    // the authority scan there used to hide the real '@' and leave the whole
    // credential in the diagnostic URL (cache.rs:149-210).
    for (url, expected, secret) in [
        (
            "https://user:p/?@vault.example.com/path",
            "https://[redacted]@vault.example.com/path",
            "p/?",
        ),
        (
            "https://user:p/#@vault.example.com/path",
            "https://[redacted]@vault.example.com/path",
            "p/#",
        ),
        (
            "https://user:p/ass?word@vault.example.com:8443/path",
            "https://[redacted]@vault.example.com:8443/path",
            "p/ass?word",
        ),
        (
            "https://user:p/ass#word@vault.example.com/path",
            "https://[redacted]@vault.example.com/path",
            "p/ass#word",
        ),
        (
            "user:p/?@vault.example.com/path",
            "[redacted]@vault.example.com/path",
            "p/?",
        ),
    ] {
        assert_eq!(super::mask_url_userinfo(url), expected, "{url}");
        let cache = SyncCache::from_body(body(), url).unwrap();
        let rendered = format!("{cache:?}");
        assert!(!rendered.contains(secret), "leaked {secret}: {rendered}");
        assert!(
            rendered.contains("[redacted]@vault.example.com"),
            "{rendered}"
        );
        // Debug-only masking: the stored URL stays byte-for-byte identical.
        assert_eq!(cache.server_url, url);
    }
}

#[test]
fn every_dash_and_connector_separator_is_redacted_from_keys_and_cached_body() {
    // `is_key_separator` (cache.rs:903-923) keeps a hand-maintained list of
    // dash/connector punctuation after the ASCII, `Cf` and whitespace families.
    // Pin every code point of that list: one missing arm would leave a field
    // such as `k<sep>ey` in the stored body with its key material intact.
    const DASH_SEPARATORS: &[char] = &[
        '\u{2010}', '\u{2011}', '\u{2012}', '\u{2013}', '\u{2014}', '\u{2015}', '\u{2212}',
        '\u{2e17}', '\u{2e3a}', '\u{2e3b}', '\u{301c}', '\u{30a0}', '\u{fe31}', '\u{fe32}',
        '\u{fe33}', '\u{fe34}', '\u{fe4d}', '\u{fe4e}', '\u{fe4f}', '\u{fe58}', '\u{fe63}',
        '\u{ff0d}', '\u{ff3f}',
    ];

    for &separator in DASH_SEPARATORS {
        for (base, expected) in [("k", "ey"), ("private", "key")] {
            let key = format!("{base}{separator}{expected}");
            assert!(
                super::is_secret_profile_key(&key),
                "U+{:04X} must be folded: {key:?}",
                u32::from(separator)
            );
        }
    }

    // Classification alone is not enough: the same list must also strip every
    // field from the serialized body before it reaches disk (cache.rs:958-973).
    let mut profile = serde_json::json!({ "id": "user-1" });
    let mut secrets = Vec::new();
    for (index, &separator) in DASH_SEPARATORS.iter().enumerate() {
        let key = format!("k{separator}ey");
        let secret = format!("SEPARATOR_SECRET_{index}");
        profile[key.as_str()] = serde_json::json!(secret.as_str());
        secrets.push(secret);
    }
    let body = serde_json::json!({
        "profile": profile,
        "folders": [],
        "ciphers": [],
        "object": "sync",
    });
    let cache = SyncCache::from_body(body.to_string().into_bytes(), "https://vault.example.com")
        .expect("a keyless copy of the body must still be valid sync JSON");
    let stored = String::from_utf8(cache.body.clone()).unwrap();
    for secret in secrets {
        assert!(
            !stored.contains(secret.as_str()),
            "leaked {secret}: {stored}"
        );
    }
    assert!(cache.sync().is_ok());
}

#[test]
fn mask_url_userinfo_without_a_path_delimiter_masks_the_authority() {
    // With no '/', '?' or '#' after the authority, `authority_end` is the end
    // of the string (cache.rs:95-103). The whole remainder is still scanned for
    // the last '@', so userinfo must be masked on this path too.
    assert_eq!(
        super::mask_url_userinfo("https://user:SECRET@vault.example.com"),
        "https://[redacted]@vault.example.com"
    );
    assert_eq!(
        super::mask_url_userinfo("https://u:p@host:8443"),
        "https://[redacted]@host:8443"
    );
    assert_eq!(
        super::mask_url_userinfo("user:SECRET@vault.example.com"),
        "[redacted]@vault.example.com"
    );
    // No userinfo means no rewrite, even without a delimiter.
    assert_eq!(
        super::mask_url_userinfo("https://vault.example.com:8443"),
        "https://vault.example.com:8443"
    );

    let url = "https://user:SECRET@vault.example.com";
    let cache = SyncCache::from_body(body(), url).unwrap();
    let rendered = format!("{cache:?}");
    assert!(!rendered.contains("SECRET"), "{rendered}");
    assert!(
        rendered.contains("[redacted]@vault.example.com"),
        "{rendered}"
    );
    // Debug-only masking: the stored URL stays byte-for-byte identical.
    assert_eq!(cache.server_url, url);
}

#[test]
fn doubly_encoded_sensitive_keys_are_still_redacted() {
    // A key needs two decode passes: `%2574oken` -> `%74oken` -> `token`.
    // Decoding only once used to miss the sensitive-key list and leave the
    // credential value in the diagnostic URL (cache.rs:296-304).
    for (encoded, secret) in [
        ("%2574oken", "DOUBLE_TOKEN_SECRET"),
        ("%2561pi%255Fkey", "DOUBLE_API_KEY_SECRET"),
        ("%2573ession%255Fid", "DOUBLE_SESSION_SECRET"),
    ] {
        let url = format!("https://vault.example.com/sync?{encoded}={secret}&state=ok");
        let masked = super::mask_url_secrets(&url);
        assert!(!masked.contains(secret), "leaked {secret}: {masked}");
        assert!(
            masked.contains(&format!("{encoded}=[redacted]")),
            "{masked}"
        );
        assert!(masked.contains("state=ok"), "{masked}");
    }

    // A harmless doubly encoded key is left in its original spelling.
    let harmless = "https://vault.example.com/p?state%253Dok=plain";
    assert_eq!(super::mask_url_secrets(harmless), harmless);
}

#[test]
fn unclosed_ipv6_bracket_takes_the_no_closing_bracket_branches() {
    // Without a closing ']', `without_ipv6_literals` stops and keeps the text
    // (cache.rs:158-171), and `host_with_optional_port_ok` refuses the host
    // (cache.rs:183-186). A truncated `[::1` literal reaches both branches.
    let scan = "user:SECRET@[::1?email=a@b";
    assert_eq!(
        super::without_ipv6_literals("user:p?x=1@[::1?email=a@b"),
        "user:p?x=1@[::1?email=a@b"
    );
    assert!(!super::host_with_optional_port_ok("[::1"));
    assert!(!super::host_with_optional_port_ok("["));
    // A closed literal still takes the normal arm, so the assertions above
    // are about the missing bracket rather than IPv6 in general.
    assert!(super::host_with_optional_port_ok("[::1]"));
    assert!(super::host_with_optional_port_ok("[::1]:8443"));

    // The host cannot be marked complete without ']', so the '@' after '?'
    // is not classified as a query separator (cache.rs:135-149).
    let at = scan.rfind('@').expect("an '@' after the query marker");
    assert!(!super::at_is_in_query(scan, at));
}

#[test]
fn debug_pins_the_stored_body_byte_count() {
    let cache = SyncCache::from_body(body(), "https://vault.example.com").unwrap();
    let stored = String::from_utf8(cache.body.clone()).expect("the cached JSON body is UTF-8");
    let rendered = format!("{cache:?}");

    // Debug reports the exact byte length of the *stored* body, not of the
    // caller's raw input (from_body strips keys and re-serializes compactly).
    let expected = format!("body: \"<{} bytes redacted>\"", stored.len());
    assert!(rendered.contains(&expected), "{rendered}");
    assert_eq!(cache.body.len(), stored.len());
    assert!(!rendered.contains(&stored), "{rendered}");
    assert!(
        stored.len() < body().len(),
        "redaction must shrink the body"
    );

    // A different body size produces a different pinned count.
    let mut bigger_body = cache.body.clone();
    bigger_body.extend_from_slice(&[b' '; 10]);
    let bigger = SyncCache {
        body: bigger_body,
        ..cache
    };
    let bigger_rendered = format!("{bigger:?}");
    assert!(
        bigger_rendered.contains(&format!("body: \"<{} bytes redacted>\"", bigger.body.len())),
        "{bigger_rendered}"
    );
}

#[test]
fn has_userinfo_colon_empty_value_does_not_count_as_userinfo() {
    // `has_userinfo_colon` (cache.rs:166-171) requires a non-empty value after
    // the colon, so a bare `host:` (empty port) is not mistaken for a password.
    assert!(!super::has_userinfo_colon("host:"));
    assert!(!super::has_userinfo_colon(":"));
    assert!(!super::has_userinfo_colon("user:"));
    // A canonical port is still not userinfo; a non-empty non-digit value is.
    assert!(!super::has_userinfo_colon("host:8443"));
    assert!(super::has_userinfo_colon("user:pass"));
    // A non-canonical digit run counts as a numeric password.
    assert!(super::has_userinfo_colon("user:12345"));
    assert!(super::has_userinfo_colon("user:0"));

    // Integration: the empty value keeps the path delimiter authoritative, so
    // a later '@' in the path is not reinterpreted as the userinfo separator
    // and the whole URL is not masked. Without the guard the authority would
    // be extended past '/' and the credential-looking text would be rewritten.
    let url = "https://host:/user:SECRET@evil.example.com/p";
    assert_eq!(super::mask_url_userinfo(url), url);
}

#[test]
fn bare_authority_password_with_equals_is_masked_before_pair_splitting() {
    // A scheme-less authority used directly as a query value has no `key=`
    // prefix, so the '=' in its password is *not* a pair separator. The old
    // `split_once('=')` read `user:pa` as a key and copied the whole pair
    // verbatim, leaking `pa=ss` through `Debug` (cache.rs:725). The same
    // assumption in `mask_nested_userinfo_in_pairs` cut the candidate at '='
    // and skipped the pre-pass rewrite (cache.rs:610-625).
    let pairs = "user:pa=ss@cb.example.com/done";
    assert_eq!(
        super::mask_param_pairs(pairs, 0),
        "[redacted]@cb.example.com/done"
    );

    // An '&' inside the password used to be split into separate pairs before
    // the authority masker could see the whole `user:secret` marker.
    let with_separator = "user:p&a=b@cb.example.com/done";
    assert!(
        super::nested_authority_with_userinfo(with_separator),
        "premise: this is an authority with userinfo"
    );
    assert_eq!(
        super::mask_nested_userinfo_in_pairs(with_separator),
        "[redacted]@cb.example.com/done"
    );

    for (url, expected) in [
        (
            "https://vault.example.com/login?user:pa=ss@cb.example.com/done",
            "https://vault.example.com/login?[redacted]@cb.example.com/done",
        ),
        (
            "https://vault.example.com/login?user:p&a=b@cb.example.com/done",
            "https://vault.example.com/login?[redacted]@cb.example.com/done",
        ),
    ] {
        let masked = super::mask_url_secrets(url);
        assert_eq!(masked, expected, "{url}");
        assert!(!masked.contains("pa=ss"), "{masked}");
        assert!(!masked.contains("a=b"), "{masked}");
    }

    // `Debug` uses the same masker; the stored URL stays byte-for-byte intact
    // for the server-mismatch check.
    let url = "https://vault.example.com/login?user:pa=ss@cb.example.com/done";
    let cache = SyncCache::from_body(body(), url).unwrap();
    let rendered = format!("{cache:?}");
    assert!(!rendered.contains("pa=ss"), "{rendered}");
    assert_eq!(cache.server_url, url);
}

#[test]
fn bare_authority_equals_redescent_stops_at_the_mask_depth_limit() {
    // The bare-authority-with-'=' branch of `mask_param_pairs` masks the
    // userinfo and then descends once more (cache.rs:708-723) so a second
    // query behind the host is redacted too. That descent shares the
    // MAX_MASK_DEPTH cap with the ordinary nested-URL branch: at the cap the
    // whole tail becomes `[redacted]` instead of being rendered, so nothing
    // behind the limit can reach a diagnostic line.
    assert_eq!(super::MAX_MASK_DEPTH, 8);
    let leaf = "https://leaf.example.com/p?user:pa=ss@cb.example.com/done";

    // Seven `next=` wrappers place the leaf at depth 7, just below the cap:
    // the branch still descends and keeps the redacted authority's host.
    let mut below = leaf.to_string();
    for layer in 0..7 {
        below = format!("https://layer{layer}.example.com/next?next={below}");
    }
    let below_masked = super::mask_url_secrets(&below);
    assert!(
        below_masked.contains("leaf.example.com/p?[redacted]@cb.example.com/done"),
        "{below_masked}"
    );
    assert!(!below_masked.contains("pa=ss"), "{below_masked}");

    // At the cap, the bare-authority branch must redact the whole pair
    // instead of descending again: neither the password nor the authority
    // host may be rendered. Drive the branch directly with depth=8 so the
    // guard is exercised independently of the `next=` recursion depth.
    let at_cap = super::mask_param_pairs(leaf, super::MAX_MASK_DEPTH);
    assert_eq!(at_cap, "[redacted]");
    for hidden in ["pa=ss", "cb.example.com", "leaf.example.com"] {
        assert!(!at_cap.contains(hidden), "leaked {hidden}: {at_cap}");
    }
    // One level below the cap the branch still descends and keeps the host.
    let below_cap = super::mask_param_pairs(leaf, super::MAX_MASK_DEPTH - 1);
    assert_eq!(below_cap, "https://leaf.example.com/p?[redacted]");
}

#[test]
fn leading_slash_scheme_less_authority_userinfo_is_masked() {
    // A scheme-less nested authority can reach the recursive masker with a
    // leading '/': `?next=%2Fuser%3ASECRET%40host%2Fp` decodes to
    // `/user:SECRET@host/p`. `nested_authority_with_userinfo` correctly sends
    // it down the recursive path, but the old `authority_start` treated that
    // single '/' as the end of the authority, so `mask_url_userinfo` saw an
    // empty scan and left the credential untouched (cache.rs:81-107, 132-157).
    let nested = "/user:LEADING_SLASH_SECRET@cb.example.com/done";
    assert!(
        super::nested_authority_with_userinfo(nested),
        "this value must take the nested-authority recursion path"
    );
    assert_eq!(
        super::authority_start("/user:p@host/p"),
        1,
        "the authority starts after the leading '/'"
    );
    assert_eq!(super::authority_start("//user:p@host/p"), 2);
    assert_eq!(super::authority_start("user:p@host/p"), 0);

    assert_eq!(
        super::mask_url_userinfo("/user:SECRET@host.example.com/p"),
        "/[redacted]@host.example.com/p"
    );
    assert_eq!(
        super::mask_url_userinfo("/user:SECRET@host.example.com"),
        "/[redacted]@host.example.com"
    );
    // A path-absolute value without userinfo stays verbatim; an '@' in its
    // query is still not promoted to a userinfo separator.
    assert_eq!(
        super::mask_url_userinfo("/vault.example.com/p?email=a@b.example"),
        "/vault.example.com/p?email=a@b.example"
    );

    // The same value reaches the recursive masker directly when the query
    // carries it literally, not only through percent-decoding.
    let literal =
        "https://vault.example.com/login?next=/user:LITERAL_SLASH_SECRET@cb.example.com/done";
    let masked = super::mask_url_secrets(literal);
    assert!(!masked.contains("LITERAL_SLASH_SECRET"), "{masked}");
    assert!(
        masked.contains("next=/[redacted]@cb.example.com/done"),
        "{masked}"
    );

    // The recursive path: decoding the leading slash must not defeat masking.
    let encoded = "https://vault.example.com/login?next=%2Fuser%3ALEADING_SLASH_SECRET%40cb.example.com%2Fdone&state=ok";
    let masked = super::mask_url_secrets(encoded);
    assert!(!masked.contains("LEADING_SLASH_SECRET"), "{masked}");
    assert!(
        masked.contains("next=/[redacted]@cb.example.com/done"),
        "{masked}"
    );
    assert!(masked.contains("state=ok"), "{masked}");

    // Debug reaches the same recursive masker for the stored server URL, and
    // the stored value remains byte-for-byte identical for the mismatch check.
    let cache = SyncCache::from_body(body(), encoded).unwrap();
    let rendered = format!("{cache:?}");
    assert!(!rendered.contains("LEADING_SLASH_SECRET"), "{rendered}");
    assert!(
        rendered.contains("next=/[redacted]@cb.example.com/done"),
        "{rendered}"
    );
    assert_eq!(cache.server_url, encoded);
}

#[test]
fn unescaped_slash_in_a_password_is_masked_before_the_path_boundary() {
    // An unescaped '/' is legal inside userinfo. Stopping the authority at the
    // first '/' used to leave the password tail in a diagnostic URL. The
    // `user:secret` marker plus an `@` with a plausible host after the '/'
    // identifies such a slash as part of the password (cache.rs:145-192).
    for (url, expected) in [
        (
            "https://user:p/ss@vault.example.com/path",
            "https://[redacted]@vault.example.com/path",
        ),
        (
            "https://user:p/a/b@vault.example.com:8443/path?state=ok",
            "https://[redacted]@vault.example.com:8443/path?state=ok",
        ),
        (
            "user:p/ss@vault.example.com",
            "[redacted]@vault.example.com",
        ),
    ] {
        assert_eq!(super::mask_url_userinfo(url), expected, "{url}");
        let cache = SyncCache::from_body(body(), url).unwrap();
        let rendered = format!("{cache:?}");
        assert!(!rendered.contains("p/ss"), "{rendered}");
        assert!(!rendered.contains("p/a/b"), "{rendered}");
        assert!(
            rendered.contains("[redacted]@vault.example.com"),
            "{rendered}"
        );
        assert_eq!(cache.server_url, url, "masking is Debug-only");
    }

    // A '/' in an ordinary path still closes the authority: an '@' in its
    // query must not be promoted to a userinfo separator.
    let plain = "https://vault.example.com/path?q=a@b";
    assert_eq!(super::mask_url_userinfo(plain), plain);
    // A numeric port before the '/' is not a password marker either.
    let with_port = "https://vault.example.com:8443/path?email=a@b";
    assert_eq!(super::mask_url_userinfo(with_port), with_port);
}

#[test]
fn save_redacts_profile_keys_at_the_write_boundary() {
    // A caller can construct `SyncCache` directly (there is no production
    // writer), bypassing `from_body`'s redactor. `save` must apply the same
    // recursive redaction before serializing, without mutating the caller's
    // value (it takes `&SyncCache`).
    let mut cache = SyncCache::from_body(body(), "https://vault.example.com").unwrap();
    let mut document: serde_json::Value = serde_json::from_slice(&cache.body).unwrap();
    document["profile"]["key"] = serde_json::json!("WRITE_PROFILE_KEY");
    document["profile"]["privateKey"] = serde_json::json!("WRITE_PROFILE_PRIVATE_KEY");
    document["folders"][0]["Key"] = serde_json::json!("WRITE_FOLDER_KEY");
    document["ciphers"] = serde_json::json!([{
        "id": "c1",
        "type": 1,
        "name": null,
        "revisionDate": "2024-01-01T00:00:00Z",
        "login": { "uris": [] },
        "key": "WRITE_CIPHER_KEY",
    }]);
    cache.body = serde_json::to_vec(&document).unwrap();
    let before = cache.body.clone();
    assert!(String::from_utf8_lossy(&cache.body).contains("WRITE_PROFILE_KEY"));

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("redacted-on-save.json");
    save(&path, &cache).expect("a key-bearing body must be sanitized, not refused");
    let on_disk = String::from_utf8(std::fs::read(&path).unwrap()).unwrap();
    for secret in [
        "WRITE_PROFILE_KEY",
        "WRITE_PROFILE_PRIVATE_KEY",
        "WRITE_FOLDER_KEY",
        "WRITE_CIPHER_KEY",
    ] {
        assert!(!on_disk.contains(secret), "leaked {secret}: {on_disk}");
    }
    assert!(!on_disk.contains("\"privateKey\""), "{on_disk}");
    assert!(!on_disk.contains("\"key\""), "{on_disk}");
    // The caller's in-memory cache is untouched by the write-boundary copy.
    assert_eq!(cache.body, before);

    // The saved body is exactly what `from_body` would have stored, and it is
    // still a usable offline sync body.
    let loaded = load_detailed(&path).unwrap();
    let via_constructor =
        SyncCache::from_body(before, "https://vault.example.com").expect("valid sync body");
    assert_eq!(loaded.body, via_constructor.body);
    assert_ne!(loaded.body, cache.body);
    assert!(loaded.sync().is_ok());

    // A body that cannot be redacted is refused before touching the file.
    let invalid = SyncCache {
        body: b"not json".to_vec(),
        ..cache
    };
    let invalid_path = dir.path().join("invalid-on-save.json");
    assert_eq!(
        save(&invalid_path, &invalid).unwrap_err().kind(),
        std::io::ErrorKind::InvalidData
    );
    assert!(!invalid_path.exists());
}

#[test]
fn redacted_round_trip_keeps_encrypted_logins_decryptable() {
    // Redaction runs twice on this path (`from_body` and `save`). Both passes
    // remove key fields; neither may damage the ciphertext of a login whose
    // fields are encrypted directly under the user key (no per-item key, which
    // would itself be redacted). The on-disk copy must still decrypt.
    let user_bytes = [0x1au8; 64];
    let symmetric =
        openwarden::SymmetricKey::from_bytes(&user_bytes).expect("a 64-byte symmetric key");
    let enc = |plain: &[u8]| {
        openwarden::EncString::encrypt(&symmetric, plain)
            .expect("a field must encrypt")
            .to_string()
    };
    let raw = serde_json::json!({
        "profile": {
            "id": "user-1",
            "key": "PROFILE_KEY_MUST_BE_STRIPPED",
            "privateKey": "PRIVATE_KEY_MUST_BE_STRIPPED",
        },
        "folders": [],
        "ciphers": [{
            "id": "login-1",
            "type": 1,
            "name": enc(b"Redacted Login"),
            "login": {
                "username": enc(b"alice@example.com"),
                "password": enc(b"correct horse battery staple"),
                "uris": [{ "uri": enc(b"https://example.com") }],
            },
            "revisionDate": "2024-01-01T00:00:00Z",
            "key": "CIPHER_KEY_MUST_BE_STRIPPED",
        }],
    });

    let cache = SyncCache::from_body(raw.to_string().into_bytes(), "https://vault.example.com")
        .expect("a keyless copy of the body must still be valid sync JSON");
    let stored = String::from_utf8(cache.body.clone()).unwrap();
    for secret in [
        "PROFILE_KEY_MUST_BE_STRIPPED",
        "PRIVATE_KEY_MUST_BE_STRIPPED",
        "CIPHER_KEY_MUST_BE_STRIPPED",
    ] {
        assert!(!stored.contains(secret), "leaked {secret}: {stored}");
    }

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("sync-cache.json");
    save(&path, &cache).unwrap();
    let loaded = load_detailed(&path).unwrap();
    assert_eq!(loaded, cache, "the redaction at save must be idempotent");

    // Decrypt from the reloaded envelope, not from the caller's original body.
    let sync = loaded.sync().expect("the redacted body must still parse");
    let user_key = openwarden::UserKey::from_bytes(&user_bytes).unwrap();
    let state = openwarden::KeyState {
        protected_key: String::new(),
        kdf: None,
    };
    let mut vault = openwarden::Vault::open(user_key, state);
    vault.apply_sync(sync).expect("the keyless sync must apply");
    let model = crate::vault_sync::import_logins(&vault).expect("the login must decrypt");

    assert_eq!(model.items.len(), 1);
    let item = &model.items[0];
    assert_eq!(item.name, "Redacted Login");
    let (username, password, _totp, uris) = item.login().expect("the item is a login");
    assert_eq!(username, "alice@example.com");
    assert_eq!(password, "correct horse battery staple");
    assert_eq!(uris.len(), 1);
    assert_eq!(uris[0].uri, "https://example.com");
}

#[test]
fn multiple_ipv6_literals_are_all_removed_before_the_colon_checks() {
    // `without_ipv6_literals` loops over every `[...]` pair (cache.rs:268-281).
    // Removing only the first literal leaves a later address's colons in the
    // text, where they can be mistaken for a `user:password` marker and hide a
    // real credential in a diagnostic URL.
    let text = "user:SECRET@[2001:db8::1]:8443/[fe80::2]?email=a@b";
    assert_eq!(
        super::without_ipv6_literals(text),
        "user:SECRET@:8443/?email=a@b"
    );
    // Three literals, including an adjacent pair and one followed by a port.
    assert_eq!(
        super::without_ipv6_literals("[::1][::2] tail [2001:db8::3]:443 end"),
        " tail :443 end"
    );
    // No literal: the value is copied unchanged.
    let plain = "user:SECRET@vault.example.com:8443?email=a@b";
    assert_eq!(super::without_ipv6_literals(plain), plain);

    // With both literals present, the userinfo is still masked and the query
    // '@' is still left alone; neither address is rewritten by the masker.
    let url = "https://user:SECRET@[2001:db8::1]:8443/[fe80::2]?email=a@b";
    assert_eq!(
        super::mask_url_userinfo(url),
        "https://[redacted]@[2001:db8::1]:8443/[fe80::2]?email=a@b"
    );
    let cache = SyncCache::from_body(body(), url).unwrap();
    let rendered = format!("{cache:?}");
    assert!(!rendered.contains("SECRET"), "{rendered}");
    assert!(
        rendered.contains("[redacted]@[2001:db8::1]:8443"),
        "{rendered}"
    );
    assert!(rendered.contains("[fe80::2]"), "{rendered}");
    assert_eq!(cache.server_url, url, "masking is Debug-only");
}

#[test]
fn server_url_credentials_are_persisted_verbatim_in_the_cache_envelope() {
    // Documented on `SyncCache::server_url` and `save`: Debug masks the URL,
    // but the envelope on disk keeps the credential-bearing string as-is.
    let url = "https://alice:ON_DISK_SECRET@vault.example.com:8443/path?token=ON_DISK_TOKEN";
    let cache = SyncCache::from_body(body(), url).unwrap();
    assert_eq!(cache.server_url, url);
    assert!(!format!("{cache:?}").contains("ON_DISK_SECRET"));

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("credential-url-cache.json");
    save(&path, &cache).unwrap();
    let on_disk = String::from_utf8(std::fs::read(&path).unwrap()).unwrap();
    assert!(on_disk.contains("ON_DISK_SECRET"), "{on_disk}");
    assert!(on_disk.contains("ON_DISK_TOKEN"), "{on_disk}");
    assert_eq!(load_detailed(&path).unwrap().server_url, url);
}

#[test]
fn scheme_less_userinfo_without_an_assignment_is_masked() {
    for url in [
        "https://vault.example.com/cb?user:SECRET@cb.example.com",
        "https://vault.example.com/cb#user:SECRET@cb.example.com",
    ] {
        let masked = super::mask_url_secrets(url);
        assert!(!masked.contains("SECRET"), "{url} -> {masked}");
        assert!(masked.contains("[redacted]@cb.example.com"), "{masked}");
    }
    // A harmless `key@host` value with no colon is left alone.
    let plain = "https://vault.example.com/cb?state=ok@cb.example.com";
    assert_eq!(super::mask_url_secrets(plain), plain);
}

#[test]
fn hand_built_cache_server_url_credentials_are_plaintext_on_disk() {
    // Documented on `SyncCache::server_url` and `save`: masking is a Debug-only
    // concern. A caller that builds the envelope by hand (there is no
    // production writer) bypasses `from_body` entirely, yet `save` still
    // serializes its `server_url` verbatim -- userinfo and secret query
    // parameters included -- while redacting key material in the body.
    let url =
        "https://svc:HAND_BUILT_SECRET@vault.example.com:8443/sync?token=HAND_BUILT_TOKEN&state=ok";
    let cache = SyncCache {
        version: SyncCache::VERSION,
        user_id: "user-1".to_string(),
        server_url: url.to_string(),
        body: body(),
        created_at: None,
    };
    let rendered = format!("{cache:?}");
    assert!(!rendered.contains("HAND_BUILT_SECRET"), "{rendered}");
    assert!(!rendered.contains("HAND_BUILT_TOKEN"), "{rendered}");
    assert!(rendered.contains("vault.example.com:8443"), "{rendered}");

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("hand-built-credential-url.json");
    save(&path, &cache).unwrap();
    let on_disk = String::from_utf8(std::fs::read(&path).unwrap()).unwrap();
    assert!(on_disk.contains("HAND_BUILT_SECRET"), "{on_disk}");
    assert!(on_disk.contains("HAND_BUILT_TOKEN"), "{on_disk}");
    // The plaintext value is what the server-mismatch check later compares.
    assert_eq!(load_detailed(&path).unwrap().server_url, url);
}
