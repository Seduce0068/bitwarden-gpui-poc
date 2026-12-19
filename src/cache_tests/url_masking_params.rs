use super::*;

#[test]
fn mask_url_userinfo_handles_missing_userinfo_scheme_and_query_at_signs() {
    // No userinfo: unchanged (cache.rs:94-119).
    assert_eq!(
        super::mask_url_userinfo("https://vault.example.com/path"),
        "https://vault.example.com/path"
    );
    // No scheme: the whole prefix before the first `/` is the authority, so
    // an `@` there is still userinfo and must be masked.
    assert_eq!(
        super::mask_url_userinfo("user:SECRET@vault.example.com/path"),
        "[redacted]@vault.example.com/path"
    );
    // An `@` outside the authority (query/fragment) is not userinfo and must
    // not be rewritten: doing so would corrupt the diagnostic URL.
    assert_eq!(
        super::mask_url_userinfo("https://vault.example.com/login?email=a@b.example#f@x"),
        "https://vault.example.com/login?email=a@b.example#f@x"
    );
    // Only the last `@` in a real authority separates userinfo from host.
    assert_eq!(
        super::mask_url_userinfo("https://u:p@host@vault.example.com/x"),
        "https://[redacted]@vault.example.com/x"
    );
}

#[test]
fn sensitive_param_keys_cover_pass_pwd_pw_and_credential() {
    // A bare `pass`/`pwd`/`pw`/`credential` key is just as secret as
    // `password`/`api_key`; the case-insensitive substring match must catch
    // them and the common camel/upper-case spellings (cache.rs:218-237).
    for key in [
        "pass",
        "pwd",
        "pw",
        "credential",
        "PassWord",
        "passphrase",
        "x-pwd",
        "apiCredential",
        "CREDENTIALS",
        "pW",
    ] {
        assert!(super::is_sensitive_param_key(key), "must be masked: {key}");
    }
    for key in ["state", "redirect", "nonce", "scope"] {
        assert!(
            !super::is_sensitive_param_key(key),
            "harmless key must stay: {key}"
        );
    }

    let url = "https://vault.example.com/sync?pass=P1&pwd=P2&pw=P3&credential=P4&state=ok";
    let masked = super::mask_url_secrets(url);
    for secret in ["P1", "P2", "P3", "P4"] {
        assert!(!masked.contains(secret), "leaked {secret}: {masked}");
    }
    for key in ["pass", "pwd", "pw", "credential"] {
        assert!(
            masked.contains(&format!("{key}=[redacted]")),
            "{key} not masked: {masked}"
        );
    }
    assert!(masked.contains("state=ok"), "{masked}");
}

#[test]
fn userinfo_password_question_and_hash_are_masked_with_a_real_query() {
    // A '?'/'#' inside the userinfo password is password data, while the later
    // '?'/'#' after the host is a genuine query/fragment. The authority scan
    // must keep the first pair together (cache.rs:161-221) and the full
    // `mask_url_secrets` pass must still redact the real query/fragment secrets
    // that coexist in the same URL (cache.rs:616-649).
    for (url, userinfo_masked, expected, password_secret, other_secrets) in [
        (
            "https://user:p?ss@vault.example.com/path?token=QUERY_SECRET&state=ok",
            "https://[redacted]@vault.example.com/path?token=QUERY_SECRET&state=ok",
            "https://[redacted]@vault.example.com/path?token=[redacted]&state=ok",
            "p?ss",
            &["QUERY_SECRET"][..],
        ),
        (
            "https://user:p#ss@vault.example.com/path?token=QUERY_SECRET#code=FRAGMENT_SECRET",
            "https://[redacted]@vault.example.com/path?token=QUERY_SECRET#code=FRAGMENT_SECRET",
            "https://[redacted]@vault.example.com/path?token=[redacted]#code=[redacted]",
            "p#ss",
            &["QUERY_SECRET", "FRAGMENT_SECRET"][..],
        ),
        (
            "https://user:p?#ss@vault.example.com/path?token=QUERY_SECRET&state=ok#code=FRAGMENT_SECRET",
            "https://[redacted]@vault.example.com/path?token=QUERY_SECRET&state=ok#code=FRAGMENT_SECRET",
            "https://[redacted]@vault.example.com/path?token=[redacted]&state=ok#code=[redacted]",
            "p?#ss",
            &["QUERY_SECRET", "FRAGMENT_SECRET"][..],
        ),
    ] {
        assert_eq!(super::mask_url_userinfo(url), userinfo_masked, "{url}");
        assert_eq!(super::mask_url_secrets(url), expected, "{url}");
        let cache = SyncCache::from_body(body(), url).unwrap();
        let rendered = format!("{cache:?}");
        assert!(!rendered.contains(password_secret), "leaked {password_secret}: {rendered}");
        for secret in other_secrets {
            assert!(!rendered.contains(secret), "leaked {secret}: {rendered}");
        }
        assert!(rendered.contains("[redacted]@vault.example.com/path"), "{rendered}");
        // Debug-only masking: the stored URL stays byte-for-byte identical for
        // the server-mismatch check.
        assert_eq!(cache.server_url, url);
    }
}

#[test]
fn userinfo_separator_is_found_even_with_query_at_signs_and_unescaped_delimiters() {
    // The separator is the last '@' of the authority, not the last '@' of the
    // pre-path text (cache.rs:94-150). A password may itself hold `?`/`#`/`=`
    // or an '@', and a query after the host may hold another '@'.
    for (url, expected) in [
        // No path: the query '@' must not be mistaken for the separator.
        (
            "https://user:pass@host?email=a@b",
            "https://[redacted]@host?email=a@b",
        ),
        // An unescaped '?' (even with a `key=`-shaped value) inside the
        // password is not a query delimiter.
        ("https://user:pass?x=1@host", "https://[redacted]@host"),
        // The same holds for '#', including a fragment after the real path.
        (
            "https://user:pa#ss=w@host/path#f=x",
            "https://[redacted]@host/path#f=x",
        ),
        // Multiple '@'s in userinfo: the last one before the host separates.
        (
            "https://u:p@ss@host/path?email=a@b",
            "https://[redacted]@host/path?email=a@b",
        ),
    ] {
        assert_eq!(super::mask_url_userinfo(url), expected, "{url}");
    }

    // A bare host (no userinfo marker) followed by a query/fragment '@' stays
    // untouched, including the pre-existing `?email=` regression case and a
    // numeric port (which is not a userinfo password).
    for url in [
        "https://host?email=a@b",
        "https://host:8443?email=a@b",
        "https://host#frag@x",
    ] {
        assert_eq!(super::mask_url_userinfo(url), url, "{url}");
    }
}

#[test]
fn empty_valued_query_or_fragment_at_sign_after_a_confirmed_host_is_not_userinfo() {
    // Regression: `at_is_in_query` dismissed every '@' directly after a
    // '?'/'#' as password decoration (cache.rs:333-343). Once an earlier '@'
    // plus a plausible host has closed the authority, that delimiter is a
    // genuine query/fragment start even with an empty value, so the reverse
    // separator search (cache.rs:268-278) must keep the first '@' as the
    // userinfo separator instead of cutting at the query '@'.
    for (url, expected) in [
        ("https://user:p@host?@evil", "https://[redacted]@host?@evil"),
        ("https://user:p@host#@evil", "https://[redacted]@host#@evil"),
        (
            "https://user:p@host?@evil/x",
            "https://[redacted]@host?@evil/x",
        ),
        (
            "https://user:p?x@host?@evil",
            "https://[redacted]@host?@evil",
        ),
        // An '@' inside the password followed by `?@host`: the real separator
        // is still the first one, so the password tail stays redacted too.
        ("https://user:p@ss?@host", "https://[redacted]@ss?@host"),
    ] {
        assert_eq!(super::mask_url_userinfo(url), expected, "{url}");
        assert_eq!(super::mask_url_secrets(url), expected, "{url}");
        let cache = SyncCache::from_body(body(), url).unwrap();
        let rendered = format!("{cache:?}");
        assert!(rendered.contains(expected), "{url}: {rendered}");
        assert!(!rendered.contains("user:p"), "{url}: {rendered}");
        // Debug masking never rewrites the stored value used by the mismatch
        // check.
        assert_eq!(cache.server_url, url);
    }

    // Control: with no completed host the adjacent delimiter is still password
    // decoration, so short/non-canonical numeric secrets remain masked.
    assert_eq!(
        super::mask_url_userinfo("https://user:12345?@host"),
        "https://[redacted]@host"
    );
    assert_eq!(
        super::mask_url_userinfo("https://user:p?@host"),
        "https://[redacted]@host"
    );
}

#[test]
fn debug_masks_userinfo_when_a_query_at_sign_is_present() {
    // The search starts at the first separator in the authority, so a query
    // '@' cannot hide a credential from the top-level `Debug` masker either.
    let url = "https://user:SECRET@host?email=a@b";
    let cache = SyncCache::from_body(body(), url).unwrap();
    let rendered = format!("{cache:?}");
    assert!(!rendered.contains("SECRET"), "{rendered}");
    assert!(rendered.contains("[redacted]@host?email=a@b"), "{rendered}");
    // The stored URL remains byte-for-byte identical for the mismatch check.
    assert_eq!(cache.server_url, url);
}

#[test]
fn debug_masks_secret_query_values_but_keeps_harmless_parameters() {
    let url = "https://vault.example.com/sync?token=TOPSECRET&state=abc&api_key=KEY123#frag";
    let masked = super::mask_url_secrets(url);
    assert!(!masked.contains("TOPSECRET"), "{masked}");
    assert!(!masked.contains("KEY123"), "{masked}");
    assert!(masked.contains("token=[redacted]"), "{masked}");
    assert!(masked.contains("api_key=[redacted]"), "{masked}");
    assert!(masked.contains("state=abc"), "{masked}");
    assert!(masked.ends_with("#frag"), "{masked}");

    let cache = SyncCache::from_body(body(), url).unwrap();
    let rendered = format!("{cache:?}");
    assert!(!rendered.contains("TOPSECRET"), "{rendered}");
    assert!(!rendered.contains("KEY123"), "{rendered}");
    // The stored URL is still the exact value used for the mismatch check.
    assert_eq!(cache.server_url, url);
}

#[test]
fn every_sensitive_query_key_is_masked_including_uppercase_spellings() {
    // The audit contract requires secret/password/passwd/auth/sig/session/code
    // in addition to the original token/key entries (cache.rs:218-237).
    for key in [
        "secret", "password", "passwd", "auth", "sig", "session", "code", "token", "key",
    ] {
        let value = format!("SENSITIVE-{key}-VALUE");
        let url = format!("https://vault.example.com/sync?{key}={value}&state=ok");
        let masked = super::mask_url_secrets(&url);
        assert!(!masked.contains(&value), "{masked}");
        assert!(masked.contains(&format!("{key}=[redacted]")), "{masked}");
        assert!(masked.contains("state=ok"), "{masked}");

        let upper_key = key.to_ascii_uppercase();
        let upper_url = format!("https://vault.example.com/sync?{upper_key}={value}");
        let upper_masked = super::mask_url_secrets(&upper_url);
        assert!(!upper_masked.contains(&value), "{upper_masked}");
    }
}

#[test]
fn fragment_values_are_masked_like_query_values() {
    let url = "https://vault.example.com/cb#access_token=FRAGMENT_SECRET&state=ok";
    let masked = super::mask_url_secrets(url);
    assert!(!masked.contains("FRAGMENT_SECRET"), "{masked}");
    assert!(masked.contains("access_token=[redacted]"), "{masked}");
    assert!(masked.contains("state=ok"), "{masked}");
    assert!(masked.contains('#'), "{masked}");

    // The same URL reaches Debug through `SyncCache`, and the stored value
    // remains byte-for-byte identical for the server-mismatch check.
    let cache = SyncCache::from_body(body(), url).unwrap();
    let rendered = format!("{cache:?}");
    assert!(!rendered.contains("FRAGMENT_SECRET"), "{rendered}");
    assert_eq!(cache.server_url, url);
}

#[test]
fn fragment_with_a_late_question_mark_is_masked() {
    // A `?` inside a fragment is not a query delimiter. The old code looked
    // for `?` first and copied everything before it verbatim, leaking the
    // fragment's credentials (cache.rs:344-369).
    let url = "https://vault.example.com/cb#access_token=FRAGMENT_SECRET&next=1?x=2";
    let masked = super::mask_url_secrets(url);
    assert!(!masked.contains("FRAGMENT_SECRET"), "{masked}");
    assert!(masked.contains("access_token=[redacted]"), "{masked}");
    assert!(masked.contains('#'), "{masked}");
    assert!(
        masked.ends_with("access_token=[redacted]&next=1?x=2"),
        "{masked}"
    );

    // A late `?` inside a fragment pair makes that pair's key contain
    // `?token`; the substring match still recognizes the credential.
    let with_queryish_key = "https://vault.example.com/cb#frag?token=QUERY_IN_FRAGMENT";
    let masked = super::mask_url_secrets(with_queryish_key);
    assert!(!masked.contains("QUERY_IN_FRAGMENT"), "{masked}");
    assert!(masked.contains("token=[redacted]"), "{masked}");

    // A URL with both sections in the canonical order is still handled.
    let both = "https://vault.example.com/cb?token=QUERY_SECRET#code=FRAGMENT_SECRET";
    let masked = super::mask_url_secrets(both);
    assert!(!masked.contains("QUERY_SECRET"), "{masked}");
    assert!(!masked.contains("FRAGMENT_SECRET"), "{masked}");
    assert!(
        masked.contains("token=[redacted]#code=[redacted]"),
        "{masked}"
    );
}

#[test]
fn sensitive_param_keys_match_camel_case_and_partial_names() {
    // The match is a case-insensitive substring, so casing and word
    // separators cannot be used to smuggle a credential past the masker.
    for key in [
        "accessToken",
        "token",
        "api_key",
        "session_id",
        "X-Session-ID",
        "oauth_code",
        "x-api-key",
        "Sig",
        "AuthToken",
    ] {
        assert!(super::is_sensitive_param_key(key), "must be masked: {key}");
    }
    for key in ["state", "redirect", "nonce", "scope", "expires", "locale"] {
        assert!(
            !super::is_sensitive_param_key(key),
            "harmless key must stay: {key}"
        );
    }
}

#[test]
fn value_less_parameters_survive_masking_verbatim() {
    // `mask_param_pairs` splits on `=` (cache.rs:288-328). A bare flag has no
    // value, so it takes the `else` branch and must be copied verbatim rather
    // than dropped or rewritten.
    assert_eq!(
        super::mask_param_pairs("flag&token=TOPSECRET&state=ok&bare", 0),
        "flag&token=[redacted]&state=ok&bare"
    );
    assert_eq!(super::mask_param_pairs("bare", 0), "bare");
    assert_eq!(super::mask_param_pairs("a&b&c", 0), "a&b&c");

    // The same branch is reached from a query and from a fragment.
    let masked = super::mask_url_secrets("https://vault.example.com/p?flag&token=SECRET#bare");
    assert!(masked.contains("?flag&token=[redacted]"), "{masked}");
    assert!(masked.ends_with("#bare"), "{masked}");
    assert!(!masked.contains("SECRET"), "{masked}");
}

#[test]
fn mask_url_userinfo_handles_ipv6_hosts_and_query_at_signs() {
    // The colons in `[::1]` were read as a `user:password` marker, so a query
    // '@' became the userinfo separator and the real credential stayed in the
    // diagnostic URL (cache.rs:94-208). Both must now be distinguished.
    for (url, expected) in [
        (
            "https://user:SECRET@[::1]?email=a@b",
            "https://[redacted]@[::1]?email=a@b",
        ),
        (
            "https://user:SECRET@[::1]:8443?email=a@b",
            "https://[redacted]@[::1]:8443?email=a@b",
        ),
        (
            "https://user:SECRET@[::1]/path?email=a@b",
            "https://[redacted]@[::1]/path?email=a@b",
        ),
        (
            "user:SECRET@[2001:db8::1]?email=a@b",
            "[redacted]@[2001:db8::1]?email=a@b",
        ),
    ] {
        assert_eq!(super::mask_url_userinfo(url), expected, "{url}");
    }
    // A host without userinfo is unchanged even when its query holds an '@':
    // the address's colons must not invent a separator. The combined
    // host + port + path forms exercise both delimiters at once: the ':8443'
    // port and the '/path' segment must not turn the query '@' into userinfo.
    for url in [
        "https://[::1]?email=a@b",
        "https://[::1]:8443?email=a@b",
        "https://[2001:db8::1]/path?email=a@b",
        "https://[::1]:8443/path?email=a@b",
        "https://[2001:db8::1]:8443/path?email=a@b",
    ] {
        assert_eq!(super::mask_url_userinfo(url), url, "{url}");
    }
    // The Debug masker reaches the same helper and must not leak the password.
    let url = "https://user:IPv6SECRET@[::1]:8443?email=a@b";
    let cache = SyncCache::from_body(body(), url).unwrap();
    let rendered = format!("{cache:?}");
    assert!(!rendered.contains("IPv6SECRET"), "{rendered}");
    assert!(rendered.contains("[redacted]@[::1]:8443"), "{rendered}");
    assert_eq!(cache.server_url, url);
}

#[test]
fn username_only_userinfo_keeps_the_query_at_sign_via_host_complete() {
    // cache.rs:135-149: with no `user:password` marker, `has_userinfo_colon`
    // alone would classify the query '@' as the userinfo separator. The
    // `host_complete` rescue recognizes the clean host after the real '@'.
    let scan = "user@host?email=a@b";
    let userinfo_at = scan.find('@').expect("userinfo '@'");
    let query_at = scan.rfind('@').expect("query '@'");
    assert!(!super::at_is_in_query(scan, userinfo_at));
    assert!(
        super::at_is_in_query(scan, query_at),
        "host_complete must classify the query '@' as in-query"
    );

    let url = "https://user@host?email=a@b";
    assert_eq!(
        super::mask_url_userinfo(url),
        "https://[redacted]@host?email=a@b"
    );
    assert_eq!(
        super::mask_url_userinfo("https://user@host:8443?email=a@b"),
        "https://[redacted]@host:8443?email=a@b"
    );

    let cache = SyncCache::from_body(body(), url).unwrap();
    let rendered = format!("{cache:?}");
    assert!(rendered.contains("[redacted]@host?email=a@b"), "{rendered}");
    assert!(!rendered.contains("[redacted]@b"), "{rendered}");
    assert_eq!(cache.server_url, url);
}

#[test]
fn real_fragment_with_sensitive_key_and_colonless_value_is_not_rewritten() {
    // `hash_continues_nested_password` only re-encodes a '#' when the query
    // carries a `user:secret` marker. A genuine fragment whose text merely
    // holds an '@', combined with a sensitive key whose value has no colon,
    // must keep its delimiter (cache.rs:720-744).
    let tail = "section@docs.example";
    for head in [
        "https://vault.example.com/cb?token=PLAIN_SECRET",
        "https://vault.example.com/cb?access_token=PLAIN_SECRET&state=ok",
        "https://vault.example.com/cb?password=PLAIN_SECRET",
        "https://vault.example.com/cb?next=done",
    ] {
        assert!(
            !super::hash_continues_nested_password(head, tail),
            "genuine fragment after {head}"
        );
    }

    // End to end: the '#' stays a fragment delimiter, the sensitive query key
    // is still redacted by the ordinary query pass, and no secret reaches Debug.
    let url = "https://vault.example.com/cb?token=FRAG_TOKEN_SECRET#section@docs.example";
    assert_eq!(
        super::mask_url_secrets(url),
        "https://vault.example.com/cb?token=[redacted]#section@docs.example"
    );
    let cache = SyncCache::from_body(body(), url).unwrap();
    let rendered = format!("{cache:?}");
    assert!(!rendered.contains("FRAG_TOKEN_SECRET"), "{rendered}");
    assert!(rendered.contains("#section@docs.example"), "{rendered}");
    // Debug-only masking: the stored URL stays byte-for-byte identical.
    assert_eq!(cache.server_url, url);
}

#[test]
fn authority_start_accepts_uppercase_schemes_and_ignores_query_schemes() {
    // A leading `://` is a scheme delimiter regardless of the scheme's case;
    // a `://` inside a query is just text and must not move the authority scan
    // (cache.rs:94-98).
    assert!(super::is_scheme("HTTPS"));
    assert!(super::is_scheme("hTtP+1.0-x"));
    assert!(!super::is_scheme("1https"));
    assert!(!super::is_scheme("https:"));
    assert!(!super::is_scheme(""));

    assert_eq!(super::authority_start("HTTPS://user:p@host/p"), 8);
    assert_eq!(super::authority_start("//user:p@host/p"), 2);
    assert_eq!(super::authority_start("user:p@host/p"), 0);
    assert_eq!(
        super::authority_start("//user:SECRET@host/p?next=https://cb.example.com/done"),
        2,
        "the nested query scheme must not become the outer scheme"
    );
    assert_eq!(
        super::authority_start("user:SECRET@host/p?next=https://cb.example.com/done"),
        0
    );
    assert_eq!(
        super::authority_start("HTTPS://host?next=https://cb.example.com"),
        8
    );
}

#[test]
fn uppercase_scheme_and_query_scheme_userinfo_are_masked() {
    for (url, expected) in [
        (
            "HTTPS://user:UPPER_SCHEME_SECRET@host.example.com/p",
            "HTTPS://[redacted]@host.example.com/p",
        ),
        (
            "//user:REL_SECRET@host.example.com/p?next=https://cb.example.com/done",
            "//[redacted]@host.example.com/p?next=https://cb.example.com/done",
        ),
        (
            "user:NO_SCHEME_SECRET@host.example.com/p?next=https://cb.example.com/done",
            "[redacted]@host.example.com/p?next=https://cb.example.com/done",
        ),
    ] {
        assert_eq!(super::mask_url_userinfo(url), expected, "{url}");
    }

    // The Debug masker reaches the same helper for the stored server URL.
    let url = "HTTPS://user:DEBUG_UPPER_SECRET@host.example.com/p?next=https://cb.example.com/done";
    let cache = SyncCache::from_body(body(), url).unwrap();
    let rendered = format!("{cache:?}");
    assert!(!rendered.contains("DEBUG_UPPER_SECRET"), "{rendered}");
    assert!(
        rendered.contains("HTTPS://[redacted]@host.example.com"),
        "{rendered}"
    );
    assert_eq!(cache.server_url, url);
}

#[test]
fn bare_authority_with_equals_also_masks_a_second_query_after_the_host() {
    // The bare-authority branch used to `continue` right after
    // `mask_url_userinfo`, which only rewrites the userinfo and copies the rest
    // verbatim. A scheme-less authority followed by a second '?'
    // (`?user:pa=ss@host?token=SECRET`) therefore left its own secret-bearing
    // query unmasked. Both the authority password and the second query key must
    // be redacted, while harmless parameters survive.
    let pairs = "user:pa=ss@cb.example.com/done?token=SECOND_QUERY_SECRET&state=ok";
    assert_eq!(
        super::mask_param_pairs(pairs, 0),
        "[redacted]@cb.example.com/done?token=[redacted]&state=ok"
    );

    let url = "https://vault.example.com/login?user:pa=ss@cb.example.com/done?token=SECOND_QUERY_SECRET&state=ok";
    let masked = super::mask_url_secrets(url);
    assert!(!masked.contains("pa=ss"), "{masked}");
    assert!(!masked.contains("SECOND_QUERY_SECRET"), "{masked}");
    assert_eq!(
        masked,
        "https://vault.example.com/login?[redacted]@cb.example.com/done?token=[redacted]&state=ok"
    );

    // `Debug` uses the same masker; the stored URL stays byte-for-byte intact
    // for the server-mismatch check.
    let cache = SyncCache::from_body(body(), url).unwrap();
    let rendered = format!("{cache:?}");
    assert!(!rendered.contains("pa=ss"), "{rendered}");
    assert!(!rendered.contains("SECOND_QUERY_SECRET"), "{rendered}");
    assert!(rendered.contains("token=[redacted]"), "{rendered}");
    assert_eq!(cache.server_url, url);
}

#[test]
fn query_delimiter_without_an_assignment_is_still_in_query() {
    // The last classifier arm used to be `has_assignment || !numeric_password`.
    // The numeric-password branch above already returned, so `!numeric_password`
    // was always true and the assignment test was dead. With the credential
    // shapes ruled out, a bare host or a canonical `host:8443` port keeps its
    // `?`/`#` as a genuine delimiter even without a `key=value` tail
    // (cache.rs:321-335).
    for scan in ["host#frag@x", "host:8443#frag@x", "host?text@x"] {
        let at = scan.rfind('@').expect("an '@' after the delimiter");
        assert!(super::at_is_in_query(scan, at), "{scan}");
    }
    // Control: a real assignment is classified the same way, so the assertions
    // above pin the no-assignment case rather than a blanket "always query".
    let with_assignment = "host:8443?email=a@b";
    assert!(super::at_is_in_query(
        with_assignment,
        with_assignment.rfind('@').unwrap()
    ));
    for url in ["https://host#frag@x", "https://host:8443#frag@x"] {
        assert_eq!(super::mask_url_userinfo(url), url, "{url}");
    }
}

#[test]
fn scheme_less_userinfo_without_key_prefix_is_masked_in_query_and_fragment() {
    // `mask_param_pairs` copies pairs without '=' verbatim, so a scheme-less
    // `user:secret@host` needs the pre-pass in
    // `mask_nested_userinfo_in_pairs` (cache.rs:555-625). With no `key=` prefix
    // the candidate starts at byte zero -- the `pair_start == 0` branch -- and
    // the userinfo itself must be replaced, not a value after '='.
    let query = "https://vault.example.com/cb?user:P&SS@cb.example.com/done&state=ok";
    let masked = super::mask_url_secrets(query);
    assert!(!masked.contains("P&SS"), "{masked}");
    assert!(
        masked.contains("?[redacted]@cb.example.com/done&state=ok"),
        "{masked}"
    );

    // A ';' in the password is both a legal credential character and a pair
    // separator. In a fragment it must not cut the authority in two either.
    let fragment = "https://vault.example.com/cb#user:P;SS@cb.example.com/done&state=ok";
    let masked = super::mask_url_secrets(fragment);
    assert!(!masked.contains("P;SS"), "{masked}");
    assert!(
        masked.contains("#[redacted]@cb.example.com/done&state=ok"),
        "{masked}"
    );

    // Direct check of the no-'=' branch: there is no `key=` prefix to keep.
    assert_eq!(
        super::mask_nested_userinfo_in_pairs("user:P&SS@cb.example.com/done"),
        "[redacted]@cb.example.com/done"
    );
    // A harmless '@' without a `user:secret` marker stays untouched.
    let harmless = "a@b;state=ok";
    assert_eq!(super::mask_nested_userinfo_in_pairs(harmless), harmless);

    // Debug reaches the same redactor through the stored server URL; the
    // stored value itself remains byte-for-byte the one used for comparisons.
    let cache = SyncCache::from_body(body(), query).unwrap();
    let rendered = format!("{cache:?}");
    assert!(!rendered.contains("P&SS"), "{rendered}");
    assert_eq!(cache.server_url, query);
}

#[test]
fn sensitive_param_key_substring_match_masks_innocent_names() {
    // `is_sensitive_param_key` (cache.rs:463-482) is a case-insensitive
    // *substring* test, not a token-boundary test. Harmless names that merely
    // contain a needle (`key`, `code`) are therefore classified as secret too.
    // Pin this over-match so changing it becomes a deliberate contract change.
    for key in [
        "monkey",   // ends with "key"
        "turkey",   // ends with "key"
        "keyboard", // starts with "key"
        "encode",   // contains "code"
        "decode",   // contains "code"
        "encoder",  // contains "code"
        "MonKey",   // case-insensitive "key"
        "ENCODE",   // case-insensitive "code"
    ] {
        assert!(
            super::is_sensitive_param_key(key),
            "substring match must flag: {key}"
        );
    }

    // The masker applies that classification to rendered diagnostic URLs: the
    // innocent key's spelling is kept, but its value is redacted. A neighbour
    // with no sensitive substring is preserved verbatim.
    assert_eq!(
        super::mask_url_secrets("https://vault.example.com/x?monkey=A&encode=B&state=ok"),
        "https://vault.example.com/x?monkey=[redacted]&encode=[redacted]&state=ok"
    );
    assert!(!super::is_sensitive_param_key("state"));
}

#[test]
fn server_urls_match_keeps_path_query_and_fragment_trailing_slashes_significant() {
    // A trailing slash inside the path, query or fragment is data, not an
    // equivalent spelling of the same server. The old whole-string
    // `trim_end_matches('/')` erased it, so a cache written for one endpoint
    // could be restored for another (e.g. `?next=/` vs `?next=`).
    for (stored, supplied) in [
        (
            "https://vault.example.com/path/",
            "https://vault.example.com/path",
        ),
        (
            "https://vault.example.com/?next=/",
            "https://vault.example.com/?next=",
        ),
        (
            "https://vault.example.com/path?next=/",
            "https://vault.example.com/path?next=",
        ),
        (
            "https://vault.example.com/#frag/",
            "https://vault.example.com/#frag",
        ),
    ] {
        assert!(
            !super::server_urls_match(stored, supplied),
            "{stored} and {supplied} must be different servers"
        );
        assert!(
            !super::server_urls_match(supplied, stored),
            "the comparison must be symmetric: {stored} vs {supplied}"
        );
    }
}

#[test]
fn validate_rejects_a_cache_with_a_different_query_or_path_trailing_slash() {
    let cache = SyncCache::from_body(body(), "https://vault.example.com/path/?next=/").unwrap();

    assert!(validate(&cache, "user-1", "https://vault.example.com/path/?next=/").is_ok());
    assert!(matches!(
        validate(&cache, "user-1", "https://vault.example.com/path?next=/"),
        Err(SyncCacheError::ServerMismatch)
    ));
    assert!(matches!(
        validate(&cache, "user-1", "https://vault.example.com/path/?next="),
        Err(SyncCacheError::ServerMismatch)
    ));
    // Equivalent authority spellings are still accepted by the same gate.
    assert!(validate(
        &cache,
        "user-1",
        "https://VAULT.EXAMPLE.COM:443/path/?next=/"
    )
    .is_ok());
}
