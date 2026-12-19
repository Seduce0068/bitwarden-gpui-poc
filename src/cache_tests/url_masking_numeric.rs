use super::*;

#[test]
fn host_with_optional_port_ok_rejects_non_ascii_digit_ports() {
    // cache.rs:207 checks `value.bytes().all(|byte| byte.is_ascii_digit())`,
    // so Unicode decimal digits are not a port even when they look like one.
    // Both the plain-host and the bracketed-IPv6 arms must agree.
    for port in ["１２３", "١٢٣", "१२३", "844３"] {
        let plain = format!("vault.example.com:{port}");
        let bracketed = format!("[::1]:{port}");
        assert!(!super::host_with_optional_port_ok(&plain), "{plain}");
        assert!(
            !super::host_with_optional_port_ok(&bracketed),
            "{bracketed}"
        );
    }
    // ASCII digits still pass on both arms, including a mixed ASCII/Unicode
    // spelling whose non-ASCII part must still be rejected.
    assert!(super::host_with_optional_port_ok("vault.example.com:8443"));
    assert!(super::host_with_optional_port_ok("[::1]:8443"));
    assert!(!super::host_with_optional_port_ok(
        "vault.example.com:84４3"
    ));
}

#[test]
fn all_digit_password_with_a_question_or_hash_is_masked() {
    // Regression: `at_is_in_query` treated every colon with an all-digit
    // value as `host:port`, so `12345?` / `12345#` at the end of a password
    // looked like a port followed by a query and the whole credential stayed
    // in the diagnostic URL. A delimiter directly before the '@' has no query
    // text after it and must stay part of the password.
    for (url, expected, secret) in [
        (
            "https://user:12345?@vault.example.com/path",
            "https://[redacted]@vault.example.com/path",
            "12345?",
        ),
        (
            "https://user:12345#@vault.example.com/path",
            "https://[redacted]@vault.example.com/path",
            "12345#",
        ),
        (
            "https://user:9876543210?@vault.example.com:8443",
            "https://[redacted]@vault.example.com:8443",
            "9876543210?",
        ),
        (
            "user:12345?@vault.example.com/path",
            "[redacted]@vault.example.com/path",
            "12345?",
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

    // The real query/fragment after the host is still redacted by the full
    // masker, and a genuine port + query '@' remains untouched (it has query
    // text between the delimiter and the '@').
    let url = "https://user:12345?@vault.example.com/path?token=QUERY_SECRET#code=FRAGMENT_SECRET";
    let masked = super::mask_url_secrets(url);
    assert!(
        masked.contains("[redacted]@vault.example.com/path"),
        "{masked}"
    );
    assert!(masked.contains("token=[redacted]"), "{masked}");
    assert!(masked.contains("code=[redacted]"), "{masked}");
    assert!(!masked.contains("12345?"), "{masked}");
    for url in [
        "https://host:8443?email=a@b",
        "https://vault.example.com:8443#frag@x",
    ] {
        assert_eq!(super::mask_url_userinfo(url), url, "{url}");
    }
}

#[test]
fn numeric_only_password_in_a_scheme_less_nested_authority_is_masked() {
    // A nested value `user:12345@host` has none of the `?`, `#` or `//` that
    // normally trigger recursion. The old authority detector rejected every
    // all-digit colon value as a `host:port`, so this credential reached Debug
    // verbatim. Once '@' and a plausible host are present, the digits are a
    // password, not a port (cache.rs:331-354).
    for value in [
        "user:12345@cb.example.com/done",
        "/user:12345@cb.example.com/done",
        "user:9876543210@cb.example.com",
    ] {
        assert!(
            super::nested_authority_with_userinfo(value),
            "must take the nested-authority path: {value}"
        );
    }
    // Controls: without an '@' the digit colon is a port, and without a colon
    // the '@' is harmless. Neither may start the recursive masker.
    assert!(!super::nested_authority_with_userinfo("host:8443/path"));
    assert!(!super::nested_authority_with_userinfo("a@b"));

    let url = "https://vault.example.com/login?next=user:12345@cb.example.com/done";
    let masked = super::mask_url_secrets(url);
    assert!(!masked.contains("12345"), "{masked}");
    assert!(
        masked.contains("next=[redacted]@cb.example.com/done"),
        "{masked}"
    );

    // Percent-encoded and leading-slash spellings reach the same recursion.
    let encoded = "https://vault.example.com/login?next=user%3A12345%40cb.example.com%2Fdone";
    let masked = super::mask_url_secrets(encoded);
    assert!(!masked.contains("12345"), "{masked}");
    assert!(
        masked.contains("[redacted]@cb.example.com/done"),
        "{masked}"
    );

    let slashed = "https://vault.example.com/login?next=/user:12345@cb.example.com/done";
    let masked = super::mask_url_secrets(slashed);
    assert!(!masked.contains("12345"), "{masked}");
    assert!(
        masked.contains("next=/[redacted]@cb.example.com/done"),
        "{masked}"
    );

    // The same path is used by `Debug`; the stored URL stays byte-for-byte
    // identical for the server-mismatch check.
    let cache = SyncCache::from_body(body(), url).unwrap();
    let rendered = format!("{cache:?}");
    assert!(!rendered.contains("12345"), "{rendered}");
    assert!(
        rendered.contains("[redacted]@cb.example.com/done"),
        "{rendered}"
    );
    assert_eq!(cache.server_url, url);
}

#[test]
fn numeric_password_question_and_nonempty_text_before_at_is_masked() {
    // A colon followed only by digits is a port *only* when the text after the
    // '?' looks like a query parameter. `user:12345?text@host` is userinfo with
    // a numeric password; treating the '?' as a query delimiter hid the '@'
    // and leaked the credential (cache.rs:236-290).
    for (url, expected, secret) in [
        (
            "https://user:12345?text@host",
            "https://[redacted]@host",
            "12345?text",
        ),
        (
            "https://user:12345?text@vault.example.com/path",
            "https://[redacted]@vault.example.com/path",
            "12345?text",
        ),
        (
            "https://user:0000#frag@host:8443/p",
            "https://[redacted]@host:8443/p",
            "0000#frag",
        ),
        ("user:12345?text@host/p", "[redacted]@host/p", "12345?text"),
    ] {
        assert_eq!(super::mask_url_userinfo(url), expected, "{url}");
        assert!(!super::mask_url_secrets(url).contains(secret), "{url}");
        let cache = SyncCache::from_body(body(), url).unwrap();
        let rendered = format!("{cache:?}");
        assert!(!rendered.contains(secret), "leaked {secret}: {rendered}");
        assert!(rendered.contains("[redacted]@"), "{rendered}");
        // Debug-only masking: the stored URL stays byte-for-byte identical.
        assert_eq!(cache.server_url, url);
    }

    // A real `host:port` followed by a `key=value` query '@' stays untouched.
    for url in ["https://host:8443?email=a@b", "https://host?email=a@b"] {
        assert_eq!(super::mask_url_userinfo(url), url, "{url}");
    }
}

#[test]
fn numeric_password_under_an_arbitrary_username_is_masked() {
    // `at_is_in_query` used to recognize only the literal `user:` prefix, so a
    // numeric password under any other username was dismissed as a
    // `host:port` plus query text and leaked through Debug (cache.rs:257+).
    for (url, expected, secret) in [
        (
            "https://alice:12345?text@host",
            "https://[redacted]@host",
            "12345?text",
        ),
        (
            "alice:9876543210#frag@host:8443/p",
            "[redacted]@host:8443/p",
            "9876543210#frag",
        ),
        (
            "https://bob:0000?text@host/path",
            "https://[redacted]@host/path",
            "0000?text",
        ),
    ] {
        assert_eq!(super::mask_url_userinfo(url), expected, "{url}");
        assert!(!super::mask_url_secrets(url).contains(secret), "{url}");
        let cache = SyncCache::from_body(body(), url).unwrap();
        let rendered = format!("{cache:?}");
        assert!(!rendered.contains(secret), "leaked {secret}: {rendered}");
        assert!(rendered.contains("[redacted]@"), "{rendered}");
        // Debug-only masking: the stored URL stays byte-for-byte identical.
        assert_eq!(cache.server_url, url);
    }

    // Canonical host:port spellings keep their query/fragment classification.
    for url in [
        "https://host:8443#frag@x",
        "https://vault.example.com:8443#frag@x",
    ] {
        assert_eq!(super::mask_url_userinfo(url), url, "{url}");
    }
}

#[test]
fn trailing_equals_in_a_numeric_password_is_not_a_query_assignment() {
    // A '=' directly before the '@' has no parameter name and no value: it is
    // password decoration, not a `key=value` query. Treating it as a genuine
    // assignment left the whole numeric credential visible in Debug output.
    let scan = "alice:12345?=@host";
    let at = scan.rfind('@').expect("an '@' after the trailing '='");
    assert!(!super::at_is_in_query(scan, at));

    for (url, expected, secret) in [
        (
            "https://alice:12345?=@host",
            "https://[redacted]@host",
            "12345?=",
        ),
        (
            "https://alice:12345?==@host/path",
            "https://[redacted]@host/path",
            "12345?==",
        ),
    ] {
        assert_eq!(super::mask_url_userinfo(url), expected, "{url}");
        let cache = SyncCache::from_body(body(), url).unwrap();
        let rendered = format!("{cache:?}");
        assert!(!rendered.contains(secret), "leaked {secret}: {rendered}");
        assert_eq!(cache.server_url, url);
    }

    // A real `key=value` assignment after the '?' still wins: the '@' belongs
    // to the query and the URL is copied through unchanged.
    for url in ["https://host:8443?email=a@b", "https://host?x=1@host"] {
        assert_eq!(super::mask_url_userinfo(url), url, "{url}");
    }
}

#[test]
fn numeric_password_with_a_key_value_query_and_at_sign_is_masked() {
    // `at_is_in_query` used to return "in query" as soon as a `?key=value`
    // assignment appeared before the '@', even when the leading authority was
    // a non-canonical numeric password. The whole credential then reached
    // `Debug` unmasked. The numeric-password check now runs first, so a
    // `user:<digits>?key=value@host` authority keeps its userinfo separator
    // (cache.rs:298+).
    for (url, expected, secret) in [
        (
            "https://user:12345?key=value@host",
            "https://[redacted]@host",
            "12345?key=value",
        ),
        (
            "user:98765?token=abc@host:8443/p",
            "[redacted]@host:8443/p",
            "98765?token=abc",
        ),
        (
            "https://bob:01234?state=ok@host/path?note=keep",
            "https://[redacted]@host/path?note=keep",
            "01234?state=ok",
        ),
    ] {
        assert_eq!(super::mask_url_userinfo(url), expected, "{url}");
        let masked = super::mask_url_secrets(url);
        assert!(!masked.contains(secret), "leaked {secret}: {masked}");
        let cache = SyncCache::from_body(body(), url).unwrap();
        let rendered = format!("{cache:?}");
        assert!(!rendered.contains(secret), "leaked {secret}: {rendered}");
        assert!(rendered.contains("[redacted]@"), "{rendered}");
        // Debug-only masking: the stored URL stays byte-for-byte identical.
        assert_eq!(cache.server_url, url);
    }

    // A canonical port plus a real query still keeps its '@' in the query and
    // is copied through unchanged; only non-canonical digit runs are passwords.
    for url in ["https://host:8443?email=a@b", "https://host?x=1@host"] {
        assert_eq!(super::mask_url_userinfo(url), url, "{url}");
    }
}

#[test]
fn numeric_password_with_an_unescaped_slash_is_masked_before_the_path_boundary() {
    // An all-digit colon value used to be dismissed as a `host:port`, so the
    // first '/' closed the authority and the '@' after the numeric password was
    // never scanned: `Debug` leaked the credential. `has_userinfo_colon` now
    // recognizes a non-canonical digit run (5+ digits or a leading zero)
    // *before* the slash is treated as a path separator (cache.rs:157-167,
    // 197-204).
    for (url, expected, secret) in [
        (
            "https://user:12345/secret@vault.example.com/path",
            "https://[redacted]@vault.example.com/path",
            "12345/secret",
        ),
        (
            "https://alice:9876543210/a/b@vault.example.com:8443/path?state=ok",
            "https://[redacted]@vault.example.com:8443/path?state=ok",
            "9876543210/a/b",
        ),
        (
            "https://bob:01234/secret@vault.example.com/path",
            "https://[redacted]@vault.example.com/path",
            "01234/secret",
        ),
        (
            "user:12345/secret@vault.example.com",
            "[redacted]@vault.example.com",
            "12345/secret",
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
        assert_eq!(cache.server_url, url, "masking is Debug-only");
    }

    // Boundary of the same heuristic: a canonical 1..=4 digit port before the
    // '/' stays a port, so its query '@' is still query text and the URL is
    // copied through verbatim. A five-digit run is deliberately read as a
    // numeric password (the documented `numeric_password_colon` policy) and is
    // therefore masked even though 10000 is a representable TCP port. Pin both
    // sides of the 4/5-digit boundary so the misjudgment cannot drift silently.
    let port_ok = "https://vault.example.com:8443/path?email=a@b";
    assert_eq!(super::mask_url_userinfo(port_ok), port_ok, "{port_ok}");
    assert_eq!(
        super::mask_url_userinfo("https://vault.example.com:10000/path?email=a@b"),
        "https://[redacted]@b"
    );
    assert!(!super::numeric_password_colon("user:9999"));
    assert!(super::numeric_password_colon("user:10000"));
    assert!(super::numeric_password_colon("user:0123"));
}

#[test]
fn bare_authority_numeric_password_with_equals_is_masked() {
    // `mask_param_pairs` reads the first '=' as a key/value separator. For a
    // scheme-less bare authority such as `user:12345=x@host` that '=' belongs
    // to the password, so the would-be key `user:12345` has an all-digit value.
    // The `bare_authority_with_equals` guard used to reject that shape and copy
    // the pair verbatim, leaking the numeric credential (cache.rs:710+).
    let pairs = "user:12345=x@cb.example.com/done";
    assert_eq!(
        super::mask_param_pairs(pairs, 0),
        "[redacted]@cb.example.com/done"
    );

    for (url, expected, secret) in [
        (
            "https://vault.example.com/login?user:12345=x@cb.example.com/done",
            "https://vault.example.com/login?[redacted]@cb.example.com/done",
            "12345=x",
        ),
        (
            "https://vault.example.com/login?user:01234=x@cb.example.com/done",
            "https://vault.example.com/login?[redacted]@cb.example.com/done",
            "01234=x",
        ),
        (
            "https://vault.example.com/login?user:9876543210=x@cb.example.com:8443/p",
            "https://vault.example.com/login?[redacted]@cb.example.com:8443/p",
            "9876543210=x",
        ),
    ] {
        assert_eq!(super::mask_url_secrets(url), expected, "{url}");
        let cache = SyncCache::from_body(body(), url).unwrap();
        let rendered = format!("{cache:?}");
        assert!(!rendered.contains(secret), "leaked {secret}: {rendered}");
        assert!(rendered.contains("[redacted]@cb.example.com"), "{rendered}");
        // Debug-only masking: the stored URL stays byte-for-byte identical.
        assert_eq!(cache.server_url, url);
    }

    // A second query behind the authority is still descended into and redacted.
    let two_queries = "user:12345=x@cb.example.com/done?token=SECOND_QUERY_SECRET&state=ok";
    assert_eq!(
        super::mask_param_pairs(two_queries, 0),
        "[redacted]@cb.example.com/done?token=[redacted]&state=ok"
    );
    let url = format!("https://vault.example.com/login?{two_queries}");
    let masked = super::mask_url_secrets(&url);
    assert!(!masked.contains("12345=x"), "{masked}");
    assert!(!masked.contains("SECOND_QUERY_SECRET"), "{masked}");
    assert!(masked.contains("token=[redacted]"), "{masked}");
}

#[test]
fn numeric_password_colon_guards_reject_invalid_users_and_values() {
    // `numeric_password_colon` (cache.rs:382+) requires a non-empty user with
    // no authority delimiter, and a non-empty all-digit value that is either
    // leading-zero or at least five digits long. Each guard is pinned so the
    // new bare-authority-with-'=' branch cannot start treating a `host:port`
    // authority as a numeric password.
    for authority in [
        ":12345",       // empty user
        "user:",        // empty value
        "u@ser:12345",  // '@' in user
        "u?ser:12345",  // '?' in user
        "u#ser:12345",  // '#' in user
        "u/ser:12345",  // '/' is a path split before the colon check
        "user:9999",    // canonical port length
        "user:1234a",   // not all digits
        "user:12345=x", // '=' is not part of the digit run
        "no-colon",     // no userinfo marker at all
    ] {
        assert!(
            !super::numeric_password_colon(authority),
            "must not be a numeric password: {authority}"
        );
    }
    for authority in ["user:12345", "user:10000", "user:0123", "alice:9876543210"] {
        assert!(
            super::numeric_password_colon(authority),
            "must be a numeric password: {authority}"
        );
    }
}
