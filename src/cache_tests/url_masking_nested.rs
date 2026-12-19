use super::*;

#[test]
fn nested_per_item_keys_are_stripped_before_storage() {
    // Per-item keys are just as sensitive as the profile key: leaving one on
    // disk would let an attacker decrypt that item offline. The walk must be
    // recursive over objects and arrays while keeping the JSON shape intact.
    let body = serde_json::json!({
        "profile": {
            "id": "user-1",
            "key": "PROFILE_KEY",
            "privateKey": "PROFILE_PRIVATE_KEY",
            "keyId": "keep-profile-key-id"
        },
        "folders": [
            { "id": "f1", "name": "2.work", "Key": "FOLDER_KEY" }
        ],
        "ciphers": [{
            "id": "c1",
            "type": 1,
            "name": null,
            "revisionDate": "2024-01-01T00:00:00Z",
            "key": "CIPHER_ITEM_KEY",
            "login": {
                "uris": [{ "uri": null, "match": null }],
                "attachments": [{ "id": "a1", "key": "ATTACHMENT_KEY" }],
                "keyId": "keep-login-key-id"
            }
        }],
        "object": "sync"
    });
    let cache = SyncCache::from_body(body.to_string().into_bytes(), "https://vault.example.com")
        .expect("a keyless copy of the body must still be valid sync JSON");
    let stored = String::from_utf8(cache.body.clone()).unwrap();
    for secret in [
        "PROFILE_KEY",
        "PROFILE_PRIVATE_KEY",
        "FOLDER_KEY",
        "CIPHER_ITEM_KEY",
        "ATTACHMENT_KEY",
    ] {
        assert!(!stored.contains(secret), "leaked {secret}: {stored}");
    }
    // Non-secret fields, arrays and object nesting must survive the redactor.
    assert!(stored.contains("keep-profile-key-id"), "{stored}");
    assert!(stored.contains("keep-login-key-id"), "{stored}");
    assert!(stored.contains("\"ciphers\""), "{stored}");
    assert!(stored.contains("\"folders\""), "{stored}");
    assert!(stored.contains("\"attachments\""), "{stored}");
    assert!(stored.contains("\"name\":null"), "{stored}");
    let parsed: serde_json::Value = serde_json::from_slice(&cache.body).unwrap();
    assert_eq!(parsed["ciphers"][0]["id"], "c1");
    assert_eq!(parsed["folders"][0]["id"], "f1");
    assert!(cache.sync().is_ok());
}

#[test]
fn scheme_less_nested_ipv6_authority_userinfo_is_masked() {
    // A decoded nested value can be a scheme-less authority whose host is a
    // bracketed IPv6 literal. `authority_start` must skip the leading `/` (or
    // `//`) instead of treating it as the end of the authority, and the colons
    // inside `[::1]` must not look like a `user:password` marker or a port
    // (cache.rs:120-146, 274-330, 376-411).
    for (url, expected) in [
        (
            "/user:SECRET@[::1]:8443/path",
            "/[redacted]@[::1]:8443/path",
        ),
        (
            "//user:SECRET@[2001:db8::1]/path",
            "//[redacted]@[2001:db8::1]/path",
        ),
    ] {
        assert_eq!(super::mask_url_userinfo(url), expected, "{url}");
        assert!(!super::mask_url_secrets(url).contains("SECRET"), "{url}");
        let cache = SyncCache::from_body(body(), url).unwrap();
        let rendered = format!("{cache:?}");
        assert!(!rendered.contains("SECRET"), "{rendered}");
        assert!(rendered.contains("[redacted]@["), "{rendered}");
        // Debug masking never rewrites the stored value used by the mismatch
        // check.
        assert_eq!(cache.server_url, url);
    }

    // The same scheme-less IPv6 authority nested in a harmless query value is
    // masked recursively, while the surrounding key and URL stay traceable.
    let nested = "https://vault.example.com/?next=/user:NESTED@[::1]/p";
    assert_eq!(
        super::mask_url_secrets(nested),
        "https://vault.example.com/?next=/[redacted]@[::1]/p"
    );
    let cache = SyncCache::from_body(body(), nested).unwrap();
    let rendered = format!("{cache:?}");
    assert!(!rendered.contains("NESTED"), "{rendered}");
    assert_eq!(cache.server_url, nested);
}

#[test]
fn nested_url_values_are_masked_recursively() {
    let url = "https://vault.example.com/login?redirect=https://cb.example.com/done?token=NESTED_SECRET&state=ok";
    let masked = super::mask_url_secrets(url);
    assert!(!masked.contains("NESTED_SECRET"), "{masked}");
    assert!(masked.contains("token=[redacted]"), "{masked}");
    assert!(
        masked.contains("redirect=https://cb.example.com/done"),
        "{masked}"
    );
    assert!(masked.contains("state=ok"), "{masked}");

    // A nested fragment value is masked as well.
    let with_fragment =
        "https://vault.example.com/login?next=https://cb.example.com/done#code=NESTED_CODE";
    let masked = super::mask_url_secrets(with_fragment);
    assert!(!masked.contains("NESTED_CODE"), "{masked}");
    assert!(masked.contains("code=[redacted]"), "{masked}");
}

#[test]
fn double_encoded_nested_urls_are_decoded_twice_before_masking() {
    // `%253F` decodes to `%3F` and only a second pass yields `?`. Without the
    // second pass the nested `?token=...` would be copied verbatim.
    let query = "https://vault.example.com/login?next=https%3A%2F%2Fcb.example.com%2Fdone%253Ftoken%253DDOUBLE_SECRET&state=ok";
    let masked = super::mask_url_secrets(query);
    assert!(!masked.contains("DOUBLE_SECRET"), "{masked}");
    assert!(masked.contains("token=[redacted]"), "{masked}");
    assert!(masked.contains("state=ok"), "{masked}");

    // The same applies to a doubly encoded fragment delimiter (`%2523`).
    let fragment =
        "https://vault.example.com/cb#next=https%3A%2F%2Fcb.example.com%2Fdone%2523code%253DDOUBLE_FRAGMENT";
    let masked = super::mask_url_secrets(fragment);
    assert!(!masked.contains("DOUBLE_FRAGMENT"), "{masked}");
    assert!(masked.contains("code=[redacted]"), "{masked}");

    // A doubly encoded but harmless value is not a nested URL: the pair must
    // remain verbatim rather than being rewritten by the extra decode pass.
    let harmless = "https://vault.example.com/p?state=%252Fdone";
    assert_eq!(super::mask_url_secrets(harmless), harmless);
}

#[test]
fn nested_url_userinfo_is_masked_by_the_recursive_pass() {
    // A nested URL in a harmless-looking parameter still goes through
    // `mask_url_secrets` (cache.rs:344-369), whose first step masks userinfo
    // (cache.rs:94-119). Credentials in the nested authority must not leak.
    let with_query = "https://vault.example.com/login?next=https://user:NESTED_USER_SECRET@cb.example.com/done?state=ok";
    let masked = super::mask_url_secrets(with_query);
    assert!(!masked.contains("NESTED_USER_SECRET"), "{masked}");
    assert!(masked.contains("[redacted]@cb.example.com"), "{masked}");
    assert!(masked.contains("next=https://"), "{masked}");
    assert!(masked.contains("state=ok"), "{masked}");

    // The same holds for a nested URL carried in a fragment value.
    let with_fragment =
        "https://vault.example.com/cb#next=https://u:FRAG_USER_SECRET@cb.example.com/done#x=1";
    let masked = super::mask_url_secrets(with_fragment);
    assert!(!masked.contains("FRAG_USER_SECRET"), "{masked}");
    assert!(masked.contains("[redacted]@cb.example.com"), "{masked}");

    // Percent-encoded nested userinfo is decoded before the recursive pass.
    let encoded = "https://vault.example.com/login?next=https%3A%2F%2Fu%3AENCODED_USER_SECRET%40cb.example.com%2Fdone%3Fstate%3Dok";
    let masked = super::mask_url_secrets(encoded);
    assert!(!masked.contains("ENCODED_USER_SECRET"), "{masked}");
    assert!(masked.contains("[redacted]@cb.example.com"), "{masked}");
}

#[test]
fn deeply_nested_urls_stop_at_the_mask_depth_limit() {
    // cache.rs:279-345: a harmless parameter whose value is another URL is
    // masked recursively, but the recursion is capped so a hostile URL cannot
    // exhaust the stack. Legitimate one- and two-level nesting keeps working.
    assert_eq!(super::MAX_MASK_DEPTH, 8);

    let shallow =
        "https://outer.example.com/next?next=https://cb.example.com/done?token=SHALLOW_SECRET";
    let shallow_masked = super::mask_url_secrets(shallow);
    assert!(
        shallow_masked.contains("token=[redacted]"),
        "{shallow_masked}"
    );
    assert!(
        !shallow_masked.contains("SHALLOW_SECRET"),
        "{shallow_masked}"
    );

    // Sixteen levels: the first eight are rendered, the rest is replaced by a
    // single `[redacted]` rather than descended into (so the call returns
    // instead of recursing without bound).
    let mut nested = "https://deep.example.com/cb?token=DEEPEST_SECRET".to_string();
    for layer in 0..16 {
        nested = format!("https://layer{layer}.example.com/next?next={nested}");
    }
    let masked = super::mask_url_secrets(&nested);
    assert!(masked.contains("next=[redacted]"), "{masked}");
    assert!(masked.contains("layer15.example.com"), "{masked}");
    assert!(masked.contains("layer7.example.com"), "{masked}");
    for unreachable in ["layer6", "layer0", "deep.example.com", "DEEPEST_SECRET"] {
        assert!(
            !masked.contains(unreachable),
            "leaked {unreachable} beyond the depth cap: {masked}"
        );
    }
}

#[test]
fn protocol_relative_nested_urls_are_masked_within_the_depth_limit() {
    // cache.rs:94-119 and 288-345: a protocol-relative URL has no `://`, so it
    // needs its own nested-URL detection and its own authority scan. Without
    // both, `//user:SECRET@host/p` would be copied verbatim into a log line.
    assert_eq!(
        super::mask_url_secrets("//user:SECRET@host.example.com/p"),
        "//[redacted]@host.example.com/p"
    );

    for (url, expected) in [
        (
            "https://vault.example.com/login?next=//user:NESTED_SECRET@cb.example.com/done",
            "next=//[redacted]@cb.example.com/done",
        ),
        (
            "https://vault.example.com/cb#next=//u:FRAG_SECRET@cb.example.com/done",
            "#next=//[redacted]@cb.example.com/done",
        ),
        (
            "https://vault.example.com/login?next=%2F%2Fu%3AENC_SECRET%40cb.example.com%2Fdone",
            "next=//[redacted]@cb.example.com/done",
        ),
    ] {
        let masked = super::mask_url_secrets(url);
        assert!(masked.contains(expected), "{url} -> {masked}");
        for secret in ["NESTED_SECRET", "FRAG_SECRET", "ENC_SECRET"] {
            assert!(!masked.contains(secret), "leaked {secret}: {masked}");
        }
    }

    // The same recursion cap applies to protocol-relative nesting: layers down
    // to `layer7` are rendered, the deeper tail is a single `[redacted]`.
    assert_eq!(super::MAX_MASK_DEPTH, 8);
    let mut nested = "//deep.example.com/cb?token=DEEPEST_SECRET".to_string();
    for layer in 0..16 {
        nested = format!("//layer{layer}.example.com/next?next={nested}");
    }
    let masked = super::mask_url_secrets(&nested);
    assert!(masked.contains("next=[redacted]"), "{masked}");
    assert!(masked.contains("layer15.example.com"), "{masked}");
    assert!(masked.contains("layer7.example.com"), "{masked}");
    for unreachable in ["layer6", "layer0", "deep.example.com", "DEEPEST_SECRET"] {
        assert!(
            !masked.contains(unreachable),
            "leaked {unreachable} beyond the depth cap: {masked}"
        );
    }
}

#[test]
fn nested_scheme_less_authorities_and_semicolon_separators_are_masked() {
    // A nested value without a scheme (`user:SECRET@host`) has neither `?`,
    // `#` nor `//`, so the old recursion trigger never fired and the password
    // reached Debug verbatim. The authority helper closes that gap.
    let plain =
        "https://vault.example.com/login?next=user:NESTED_NO_SCHEME_SECRET@cb.example.com/done";
    let masked = super::mask_url_secrets(plain);
    assert!(!masked.contains("NESTED_NO_SCHEME_SECRET"), "{masked}");
    assert!(
        masked.contains("next=[redacted]@cb.example.com/done"),
        "{masked}"
    );

    // Percent-encoded delimiters are decoded before the same authority check.
    let encoded =
        "https://vault.example.com/login?next=user%3ANESTED_ENC_SECRET%40cb.example.com%2Fdone";
    let masked = super::mask_url_secrets(encoded);
    assert!(!masked.contains("NESTED_ENC_SECRET"), "{masked}");
    assert!(
        masked.contains("[redacted]@cb.example.com/done"),
        "{masked}"
    );

    // A harmless '@' without a userinfo colon stays untouched.
    let harmless = "https://vault.example.com/p?state=a@b&note=ok";
    assert_eq!(super::mask_url_secrets(harmless), harmless);

    // ';' is a query separator too; a secret behind it must not survive.
    let semicolon = "https://vault.example.com/sync?token=SEMI_TOKEN;state=ok;api_key=SEMI_KEY";
    let masked = super::mask_url_secrets(semicolon);
    assert!(!masked.contains("SEMI_TOKEN"), "{masked}");
    assert!(!masked.contains("SEMI_KEY"), "{masked}");
    assert!(
        masked.contains("token=[redacted];state=ok;api_key=[redacted]"),
        "{masked}"
    );

    // Both fixes reach Debug through the cache's stored server_url.
    let url = "https://vault.example.com/login?next=user:DEBUG_NESTED_SECRET@cb.example.com/done;token=DEBUG_SEMI_SECRET";
    let cache = SyncCache::from_body(body(), url).unwrap();
    let rendered = format!("{cache:?}");
    assert!(!rendered.contains("DEBUG_NESTED_SECRET"), "{rendered}");
    assert!(!rendered.contains("DEBUG_SEMI_SECRET"), "{rendered}");
    assert_eq!(cache.server_url, url);
}

#[test]
fn literal_hash_in_nested_userinfo_password_is_masked() {
    // A scheme-less nested authority whose password carries a *literal* '#'
    // used to be cut at the outer fragment boundary before `mask_param_pairs`
    // could recurse into it. The delimiter is now re-encoded for the nested
    // authority so the whole `user:secret@host` pair is redacted. Percent-
    // encoding the same '#' follows the same recursive path.
    let literal =
        "https://vault.example.com/login?next=user:p#NESTED_HASH_SECRET@cb.example.com/done";
    let masked = super::mask_url_secrets(literal);
    assert!(
        !masked.contains("NESTED_HASH_SECRET"),
        "literal '#' must not shield the nested password: {masked}"
    );

    let encoded =
        "https://vault.example.com/login?next=user:p%23NESTED_HASH_SECRET@cb.example.com/done";
    let masked = super::mask_url_secrets(encoded);
    assert!(!masked.contains("NESTED_HASH_SECRET"), "{masked}");
    assert!(
        masked.contains("next=[redacted]@cb.example.com/done"),
        "{masked}"
    );

    // Debug reaches the same redactor through the stored server URL, so the
    // same limit applies to a cached entry while the stored value itself stays
    // byte-for-byte the one used for the mismatch check.
    let cache = SyncCache::from_body(body(), literal).unwrap();
    let rendered = format!("{cache:?}");
    assert!(
        !rendered.contains("NESTED_HASH_SECRET"),
        "Debug must not leak the nested password: {rendered}"
    );
    assert_eq!(cache.server_url, literal);
}

#[test]
fn genuine_fragment_delimiter_is_not_rewritten_as_a_nested_password_hash() {
    // A real fragment may contain an '@' while the query has a '?'. The old
    // re-encode condition (`tail.contains('@') && head.contains('?')`) turned
    // that delimiter into `%23`, erasing the query/fragment boundary. The
    // refined check requires a `user:secret` marker in the query value, so
    // these URLs must come back byte-for-byte unchanged.
    for url in [
        "https://vault.example.com/cb?state=ok#section@docs.example",
        "https://vault.example.com/cb?status=OK#frag@example.com",
        "https://vault.example.com/p?next=done#step@wizard.example",
    ] {
        assert_eq!(
            super::mask_url_secrets(url),
            url,
            "fragment must survive: {url}"
        );
    }

    // The credential-bearing form still takes the re-encode path: the whole
    // nested authority is redacted and no password text reaches Debug.
    let nested =
        "https://vault.example.com/login?next=user:p#NESTED_HASH_SECRET@cb.example.com/done";
    let masked = super::mask_url_secrets(nested);
    assert!(!masked.contains("NESTED_HASH_SECRET"), "{masked}");
    assert!(
        masked.contains("next=[redacted]@cb.example.com/done"),
        "{masked}"
    );
    let cache = SyncCache::from_body(body(), nested).unwrap();
    assert!(!format!("{cache:?}").contains("NESTED_HASH_SECRET"));
    assert_eq!(cache.server_url, nested);
}

#[test]
fn ambiguous_hash_is_treated_as_a_nested_password_and_fails_closed() {
    // `hash_continues_nested_password` (cache.rs:707-744) deliberately fails
    // closed: a `user:secret`-shaped query value plus a tail whose '@' is
    // followed by a plausible host is treated as a nested authority even when
    // the text is ambiguous (`?next=a:b#frag@x`). Re-encoding that '#' keeps
    // the credential inside the value instead of exposing it as fragment text.
    let head = "https://vault.example.com/login?next=a:b";
    assert!(super::hash_continues_nested_password(head, "frag@x"));
    assert!(super::hash_continues_nested_password(
        head,
        "frag@docs.example:8443/path"
    ));

    // Each half of the ambiguity is required: no user:secret marker, an
    // all-digit "secret" (a port, not a password), no query in the head, and
    // no plausible host after '@' all stay on the genuine-fragment path.
    for (plain_head, tail) in [
        ("https://vault.example.com/login?state=ok", "frag@x"),
        ("https://vault.example.com/login?next=a:12345", "frag@x"),
        ("https://vault.example.com/login/path", "frag@x"),
        (head, "frag"),
        (head, "frag@"),
    ] {
        assert!(
            !super::hash_continues_nested_password(plain_head, tail),
            "ambiguous branch must not rewrite {plain_head} #{tail}"
        );
    }

    // End to end: the ambiguity is redacted like any other credential, so a
    // sensitive key's value never reaches Debug even though the '#' was the
    // only character that looked like a fragment delimiter.
    let url = "https://vault.example.com/login?token=a:b#frag@x";
    assert_eq!(
        super::mask_url_secrets(url),
        "https://vault.example.com/login?token=[redacted]"
    );
    let cache = SyncCache::from_body(body(), url).unwrap();
    let rendered = format!("{cache:?}");
    assert!(!rendered.contains("a:b"), "{rendered}");
    assert!(!rendered.contains("frag@x"), "{rendered}");
    // Debug-only masking: the stored URL stays byte-for-byte identical.
    assert_eq!(cache.server_url, url);
}

#[test]
fn hash_continues_nested_password_requires_a_usable_user_and_secret() {
    // Both halves of the `user:secret` marker are checked independently
    // (cache.rs:725-733): an empty user, a user carrying '@'/'?'/'/' and an
    // empty secret must each leave a genuine fragment delimiter intact.
    let tail = "frag@cb.example.com";
    let good = "https://vault.example.com/login?next=user:NESTED_SECRET";
    assert!(
        super::hash_continues_nested_password(good, tail),
        "premise: a real user:secret marker takes the re-encode path"
    );

    for head in [
        "https://vault.example.com/login?next=:NESTED_SECRET", // empty user
        "https://vault.example.com/login?next=u@ser:NESTED_SECRET", // '@' in user
        "https://vault.example.com/login?next=u?ser:NESTED_SECRET", // '?' in user
        "https://vault.example.com/login?next=u/ser:NESTED_SECRET", // '/' in user
        "https://vault.example.com/login?next=user:",          // empty secret
    ] {
        assert!(
            !super::hash_continues_nested_password(head, tail),
            "invalid user/secret must not rewrite {head} #{tail}"
        );
    }
}

#[test]
fn semicolon_in_nested_userinfo_is_masked_before_pair_splitting() {
    // A ';' is a pair separator, but it is also legal inside a password. A
    // nested URL in a value must have its userinfo masked *before* the pair is
    // split, otherwise the credential survives in the diagnostic URL.
    let with_scheme = "https://vault.example.com/login?next=https://user:SEMI_USER_SECRET;a=s@cb.example.com/done&state=ok";
    let masked = super::mask_url_secrets(with_scheme);
    assert!(!masked.contains("SEMI_USER_SECRET"), "{masked}");
    assert!(
        masked.contains("next=https://[redacted]@cb.example.com/done"),
        "{masked}"
    );
    assert!(masked.contains("state=ok"), "{masked}");

    let without_scheme =
        "https://vault.example.com/login?next=user:NO_SCHEME_SEMI;a=s@cb.example.com/done&state=ok";
    let masked = super::mask_url_secrets(without_scheme);
    assert!(!masked.contains("NO_SCHEME_SEMI"), "{masked}");
    assert!(
        masked.contains("next=[redacted]@cb.example.com/done"),
        "{masked}"
    );
    assert!(masked.contains("state=ok"), "{masked}");

    // A real ';' separator after a harmless '@' is still applied.
    let harmless_at = "https://vault.example.com/p?state=a@b;token=SEMI_AFTER_AT";
    let masked = super::mask_url_secrets(harmless_at);
    assert!(!masked.contains("SEMI_AFTER_AT"), "{masked}");
    assert!(masked.contains("state=a@b;token=[redacted]"), "{masked}");

    // Debug goes through the same path for the stored server URL.
    let cache = SyncCache::from_body(body(), with_scheme).unwrap();
    let rendered = format!("{cache:?}");
    assert!(!rendered.contains("SEMI_USER_SECRET"), "{rendered}");
    assert_eq!(cache.server_url, with_scheme);
}

#[test]
fn amp_in_nested_userinfo_password_is_masked_before_pair_splitting() {
    // '&' is a pair separator but also a legal password character. The
    // pre-pass must see the whole authority before `mask_param_pairs` splits on
    // '&', otherwise the credential survives in the diagnostic URL
    // (cache.rs:359-412).
    let with_scheme =
        "https://vault.example.com/login?next=https://user:P&SS@cb.example.com/done&state=ok";
    let masked = super::mask_url_secrets(with_scheme);
    assert!(!masked.contains("P&SS"), "{masked}");
    assert!(
        masked.contains("next=https://[redacted]@cb.example.com/done"),
        "{masked}"
    );
    assert!(masked.contains("state=ok"), "{masked}");

    // A scheme-less nested authority has no '/', '?' or '#' before the '@', so
    // it takes the `pair_start == 0` branch: the `key=` prefix is kept and the
    // first '=' is the pair separator (cache.rs:385-393).
    assert_eq!(
        super::mask_nested_userinfo_in_pairs("next=user:P&SS@cb.example.com/done"),
        "next=[redacted]@cb.example.com/done"
    );
    let no_scheme = "https://vault.example.com/login?next=user:P&SS@cb.example.com/done&state=ok";
    let masked = super::mask_url_secrets(no_scheme);
    assert!(!masked.contains("P&SS"), "{masked}");
    assert!(
        masked.contains("next=[redacted]@cb.example.com/done"),
        "{masked}"
    );
    assert!(masked.contains("state=ok"), "{masked}");

    // A harmless '@' without a `user:secret` marker is not rewritten by the
    // pre-pass, so the pair separator still applies normally after it.
    let harmless = "https://vault.example.com/p?state=a@b&token=AMP_AFTER_AT";
    let masked = super::mask_url_secrets(harmless);
    assert!(!masked.contains("AMP_AFTER_AT"), "{masked}");
    assert!(masked.contains("state=a@b&token=[redacted]"), "{masked}");

    // Percent-encoded '&' reaches the recursive masker through the nested
    // authority check, which decodes before inspecting the candidate.
    let encoded = "https://vault.example.com/login?next=user:P%26SS@cb.example.com/done&state=ok";
    let masked = super::mask_url_secrets(encoded);
    assert!(!masked.contains("P%26SS"), "{masked}");
    assert!(
        masked.contains("[redacted]@cb.example.com/done"),
        "{masked}"
    );
    assert!(masked.contains("state=ok"), "{masked}");

    // Debug reaches the same path through the stored server URL.
    let cache = SyncCache::from_body(body(), with_scheme).unwrap();
    let rendered = format!("{cache:?}");
    assert!(!rendered.contains("P&SS"), "{rendered}");
    assert_eq!(cache.server_url, with_scheme);
}

#[test]
fn slash_and_amp_in_nested_userinfo_password_are_masked() {
    // '/' is a legal password character too. When a nested password holds both
    // '/' and '&', treating that '/' as the end of the enclosing pair used to
    // cut the authority before the userinfo colon was visible, so the pre-pass
    // skipped the mask and the pair splitter leaked the credential
    // (cache.rs:416-482).
    let with_scheme =
        "https://vault.example.com/login?next=https://user:P/&SS@cb.example.com/done&state=ok";
    let masked = super::mask_url_secrets(with_scheme);
    assert!(!masked.contains("P/&SS"), "{masked}");
    assert!(
        masked.contains("next=https://[redacted]@cb.example.com/done"),
        "{masked}"
    );
    assert!(masked.contains("state=ok"), "{masked}");

    let without_scheme =
        "https://vault.example.com/login?next=user:P/&SS@cb.example.com/done&state=ok";
    let masked = super::mask_url_secrets(without_scheme);
    assert!(!masked.contains("P/&SS"), "{masked}");
    assert!(
        masked.contains("next=[redacted]@cb.example.com/done"),
        "{masked}"
    );
    assert!(masked.contains("state=ok"), "{masked}");

    // Pin the pre-pass directly: the whole `user:secret` candidate is
    // rewritten, not just the tail after the '/'.
    assert_eq!(
        super::mask_nested_userinfo_in_pairs("next=https://user:P/&SS@cb.example.com/done"),
        "next=https://[redacted]@cb.example.com/done"
    );
    assert_eq!(
        super::mask_nested_userinfo_in_pairs("next=user:P/&SS@cb.example.com/done"),
        "next=[redacted]@cb.example.com/done"
    );
    // A harmless '@' is still copied verbatim by the same pre-pass.
    assert_eq!(
        super::mask_nested_userinfo_in_pairs("state=a@b&token=AMP_AFTER_AT"),
        "state=a@b&token=AMP_AFTER_AT"
    );

    // Debug reaches the same path through the stored server URL; the stored
    // value itself remains byte-for-byte identical for the mismatch check.
    let cache = SyncCache::from_body(body(), with_scheme).unwrap();
    let rendered = format!("{cache:?}");
    assert!(!rendered.contains("P/&SS"), "{rendered}");
    assert_eq!(cache.server_url, with_scheme);
}

#[test]
fn at_signs_inside_nested_passwords_with_pair_separators_are_masked() {
    // '@' is legal inside a password. When the password also holds '&' or ';',
    // the pre-pass used to stop at the first '@', see a host containing another
    // '@', and leave the whole credential in the diagnostic URL (cache.rs:
    // 415-511). The real separator is the last '@' of the nested authority.
    let with_scheme = "https://vault.example.com/login?next=https://user:AMP_AT_P&SS@INSIDE@cb.example.com/done&state=ok";
    let masked = super::mask_url_secrets(with_scheme);
    for secret in ["AMP_AT_P&SS", "INSIDE"] {
        assert!(!masked.contains(secret), "leaked {secret}: {masked}");
    }
    assert!(
        masked.contains("next=https://[redacted]@cb.example.com/done"),
        "{masked}"
    );
    assert!(masked.contains("state=ok"), "{masked}");

    let without_scheme = "https://vault.example.com/login?next=user:SEMI_AT_P;SS@INSIDE@cb.example.com/done&state=ok";
    let masked = super::mask_url_secrets(without_scheme);
    for secret in ["SEMI_AT_P;SS", "INSIDE"] {
        assert!(!masked.contains(secret), "leaked {secret}: {masked}");
    }
    assert!(
        masked.contains("next=[redacted]@cb.example.com/done"),
        "{masked}"
    );
    assert!(masked.contains("state=ok"), "{masked}");

    // Both separators at once, and an '@' followed by a host-looking prefix
    // inside the password: the rightmost '@' with a plausible host still wins.
    let mixed = "https://vault.example.com/login?next=https://user:MIX&P;SS@evil.example@cb.example.com/done&state=ok";
    let masked = super::mask_url_secrets(mixed);
    for secret in ["MIX&P;SS", "evil.example"] {
        assert!(!masked.contains(secret), "leaked {secret}: {masked}");
    }
    assert!(
        masked.contains("next=https://[redacted]@cb.example.com/done"),
        "{masked}"
    );

    // Pin the pre-pass directly: it rewrites the whole userinfo, not just the
    // tail after the in-password '@'.
    assert_eq!(
        super::mask_nested_userinfo_in_pairs(
            "next=https://user:AMP_AT_P&SS@INSIDE@cb.example.com/done"
        ),
        "next=https://[redacted]@cb.example.com/done"
    );
    assert_eq!(
        super::mask_nested_userinfo_in_pairs("next=user:SEMI_AT_P;SS@INSIDE@cb.example.com/done"),
        "next=[redacted]@cb.example.com/done"
    );

    // Debug reaches the same path through the stored server URL, and the
    // stored value is still byte-for-byte the one used for the mismatch check.
    let cache = SyncCache::from_body(body(), with_scheme).unwrap();
    let rendered = format!("{cache:?}");
    for secret in ["AMP_AT_P&SS", "INSIDE"] {
        assert!(!rendered.contains(secret), "leaked {secret}: {rendered}");
    }
    assert_eq!(cache.server_url, with_scheme);
}

#[test]
fn nested_userinfo_password_with_equals_uses_the_pair_start_zero_branch() {
    // With no `?`/`#`/`/` before the '@', `pair_start == 0` and the *first*
    // '=' is the `key=` separator; later '=' characters are part of the
    // password (cache.rs:598-625). A `rfind('=')` shortcut would cut at
    // `x=1` and leave the real credential in the diagnostic URL.
    for pairs in [
        "next=user:P=SS&x=1@cb.example.com/done",
        "next=user:P=SS;x=1@cb.example.com/done",
        "next=user:a=b=c&flag=1@cb.example.com/done",
    ] {
        assert_eq!(
            super::mask_nested_userinfo_in_pairs(pairs),
            "next=[redacted]@cb.example.com/done",
            "{pairs}"
        );
    }

    let url = "https://vault.example.com/login?next=user:P=SS&x=1@cb.example.com/done&state=ok";
    let masked = super::mask_url_secrets(url);
    assert!(!masked.contains("P=SS"), "{masked}");
    assert!(
        masked.contains("next=[redacted]@cb.example.com/done"),
        "{masked}"
    );
    assert!(masked.contains("state=ok"), "{masked}");
}

#[test]
fn nested_hash_password_coexists_with_a_real_fragment() {
    // The nested authority's password carries a literal '#', while the URL
    // also has a genuine fragment with a sensitive key. Only the first '#'
    // may be re-encoded as `%23`; the second must stay a fragment delimiter so
    // both secrets are redacted independently (cache.rs:834-845).
    let url = "https://vault.example.com/login?next=user:p#NESTED_HASH_SECRET@cb.example.com#code=FRAGMENT_SECRET";
    let head = "https://vault.example.com/login?next=user:p";
    let tail = "NESTED_HASH_SECRET@cb.example.com#code=FRAGMENT_SECRET";
    assert!(
        super::hash_continues_nested_password(head, tail),
        "premise: the first '#' belongs to the nested password"
    );
    assert_eq!(
        super::mask_url_secrets(url),
        "https://vault.example.com/login?next=[redacted]@cb.example.com#code=[redacted]"
    );

    let cache = SyncCache::from_body(body(), url).unwrap();
    let rendered = format!("{cache:?}");
    assert!(!rendered.contains("NESTED_HASH_SECRET"), "{rendered}");
    assert!(!rendered.contains("FRAGMENT_SECRET"), "{rendered}");
    assert!(rendered.contains("#code=[redacted]"), "{rendered}");
    assert_eq!(cache.server_url, url);
}

#[test]
fn pair_start_zero_without_an_equals_sign_masks_the_whole_authority() {
    // With no `?`/`#`/`/` before the '@' the pre-pass takes `pair_start == 0`.
    // When there is no '=' either, `prefix_end` falls back to 0 (cache.rs:
    // 496-503), so the whole `user:secret` text is treated as userinfo.
    for pairs in [
        "user:P&SS@cb.example.com/done",
        "user:P;SS@cb.example.com/done",
    ] {
        assert_eq!(
            super::mask_nested_userinfo_in_pairs(pairs),
            "[redacted]@cb.example.com/done",
            "{pairs}"
        );
    }
    // A harmless '@' without a `user:secret` marker is still copied verbatim.
    assert_eq!(
        super::mask_nested_userinfo_in_pairs("state=a@b&flag=1"),
        "state=a@b&flag=1"
    );

    let url = "https://vault.example.com/p?user:P&SS@cb.example.com/done";
    let masked = super::mask_url_secrets(url);
    assert!(!masked.contains("P&SS"), "{masked}");
    assert!(
        masked.contains("[redacted]@cb.example.com/done"),
        "{masked}"
    );
}

#[test]
fn every_nested_authority_is_masked_by_the_pair_prepass() {
    // `mask_nested_userinfo_in_pairs` (cache.rs:594-672) loops over every '@'
    // in the pair string; it must not stop after rewriting the first nested
    // authority. Each password below contains a pair separator, so both are
    // rewrites this pre-pass owns rather than ordinary `key=value` pairs.
    let pairs =
        "next=user:P&SS@cb1.example.com/done&also=user:Q;TT@cb2.example.com/finish&state=ok";
    // The second rewrite starts at the '/' after the first host, so the text
    // `done&also=` is part of the second authority candidate and is replaced
    // together with its password.
    let expected = "next=[redacted]@cb1.example.com/[redacted]@cb2.example.com/finish&state=ok";
    assert_eq!(super::mask_nested_userinfo_in_pairs(pairs), expected);

    // The same loop runs inside `mask_url_secrets`: neither secret reaches the
    // rendered diagnostic URL, and the harmless `state` pair survives.
    let url = format!("https://vault.example.com/login?{pairs}");
    let masked = super::mask_url_secrets(&url);
    assert!(!masked.contains("P&SS"), "{masked}");
    assert!(!masked.contains("Q;TT"), "{masked}");
    assert_eq!(
        masked,
        format!("https://vault.example.com/login?{expected}")
    );
    assert!(masked.contains("state=ok"), "{masked}");

    // Debug uses the same masker; the stored URL stays byte-for-byte intact.
    let cache = SyncCache::from_body(body(), &url).unwrap();
    let rendered = format!("{cache:?}");
    assert!(!rendered.contains("P&SS"), "{rendered}");
    assert!(!rendered.contains("Q;TT"), "{rendered}");
    assert_eq!(cache.server_url, url);
}

#[test]
fn hash_continues_nested_password_scans_every_query_pair() {
    let tail = "frag@cb.example.com/done";
    // The `user:secret` marker sits in a later pair. The `any()` scan over
    // `&`/`;`-separated pairs (cache.rs:822-830) must not stop at the first
    // pair, or the literal '#' would be mistaken for a real fragment delimiter.
    for head in [
        "https://vault.example.com/login?state=ok&nonce=abc&next=user:NESTED_SECRET&flag=1",
        "https://vault.example.com/login?state=ok;nonce=abc;next=user:NESTED_SECRET",
        "https://vault.example.com/login?state=ok;nonce=abc&next=user:NESTED_SECRET&flag=1",
    ] {
        assert!(
            super::hash_continues_nested_password(head, tail),
            "later query pair was not scanned: {head}"
        );
    }

    // A decoy pair with an empty secret is not a marker, but must not hide a
    // valid marker that follows it.
    let decoy = "https://vault.example.com/login?note=user:&next=user:NESTED_SECRET";
    assert!(super::hash_continues_nested_password(decoy, tail));

    // Control: when no pair carries a usable marker, an '@' in the tail stays
    // a genuine fragment and the delimiter is left alone.
    for clean in [
        "https://vault.example.com/login?state=ok&nonce=abc&next=done",
        "https://vault.example.com/login?note=user:&state=ok",
    ] {
        assert!(
            !super::hash_continues_nested_password(clean, tail),
            "no marker in {clean}"
        );
    }

    // End to end: the marker is the *second* query pair, so the re-encode and
    // the recursive masker must see it through the pair scan. The whole tail
    // behind the first pair's '=' is redacted, but no secret text survives.
    let url = "https://vault.example.com/login?state=ok&next=user:p#NESTED_HASH_SECRET@cb.example.com/done";
    assert_eq!(
        super::mask_url_secrets(url),
        "https://vault.example.com/login?state=[redacted]@cb.example.com/done"
    );
    let cache = SyncCache::from_body(body(), url).unwrap();
    let rendered = format!("{cache:?}");
    assert!(!rendered.contains("NESTED_HASH_SECRET"), "{rendered}");
    assert!(!rendered.contains("user:p"), "{rendered}");
    assert_eq!(cache.server_url, url);
}
