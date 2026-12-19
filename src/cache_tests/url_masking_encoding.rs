use super::*;

#[test]
fn secret_profile_keys_fold_non_ascii_separators() {
    // Stripping only ASCII '-'/'_' let a field decorated with an invisible Cf
    // character or a full-width dash keep its separator and survive redaction.
    // The fold now drops the separator families listed in `is_key_separator`.
    for key in [
        "k\u{200b}ey", // zero-width space (Cf)
        "k\u{200d}ey", // zero-width joiner (Cf)
        "k\u{00ad}ey", // soft hyphen (Cf)
        "k\u{feff}ey", // BOM (Cf)
        "private\u{200b}key",
        "private\u{ff0d}key", // full-width hyphen-minus
        "k\u{2014}ey",        // em dash
        "k\u{ff0d}ey-",       // full-width plus ASCII separator
        "private\u{3000}key", // ideographic space
        "PRIVATE\u{ff3f}KEY", // full-width low line
        "\u{200b}key\u{200b}",
    ] {
        assert!(
            super::is_secret_profile_key(key),
            "must be redacted: {key:?}"
        );
    }
    // Documented limits: symbols/marks outside the explicit separator list are
    // still part of the name, and non-ASCII letters receive no full case fold.
    for key in [
        "k.e.y",
        "k!ey",
        "ke\u{0301}y",
        "Ｋｅｙ",
        "keyId",
        "privateKeyValue",
        "\u{200b}",
        "",
    ] {
        assert!(
            !super::is_secret_profile_key(key),
            "must not be redacted: {key:?}"
        );
    }
}

#[test]
fn non_ascii_separated_key_is_stripped_from_the_cached_body() {
    // `from_body` writes the raw JSON after redaction, so the fold must remove
    // the field before serialization, not merely classify it correctly.
    let body = serde_json::json!({
        "profile": {
            "id": "user-1",
            "k\u{200b}ey": "ZWSP_PROFILE_KEY",
            "private\u{ff0d}key": "FULLWIDTH_PRIVATE_KEY"
        },
        "folders": [],
        "ciphers": [],
        "object": "sync"
    });
    let cache = SyncCache::from_body(body.to_string().into_bytes(), "https://vault.example.com")
        .expect("a keyless copy of the body must still be valid sync JSON");
    let stored = String::from_utf8(cache.body.clone()).unwrap();
    assert!(!stored.contains("ZWSP_PROFILE_KEY"), "{stored}");
    assert!(!stored.contains("FULLWIDTH_PRIVATE_KEY"), "{stored}");
    // Removing an unknown field must not change the body's parseability.
    assert!(cache.sync().is_ok());
}

#[test]
fn percent_encoded_nested_urls_are_decoded_and_masked() {
    // An encoded `?`/`#` cannot hide a nested URL's credentials from the
    // recursive masker.
    let encoded_query = "https://vault.example.com/login?next=https%3A%2F%2Fcb.example.com%2Fdone%3Ftoken%3DNESTED_SECRET&state=ok";
    let masked = super::mask_url_secrets(encoded_query);
    assert!(!masked.contains("NESTED_SECRET"), "{masked}");
    assert!(masked.contains("token=[redacted]"), "{masked}");
    assert!(masked.contains("state=ok"), "{masked}");

    let encoded_fragment =
        "https://vault.example.com/cb#next=https%3A%2F%2Fcb.example.com%2Fdone%23code%3DFRAG_SECRET";
    let masked = super::mask_url_secrets(encoded_fragment);
    assert!(!masked.contains("FRAG_SECRET"), "{masked}");
    assert!(masked.contains("code=[redacted]"), "{masked}");

    // A literal scheme plus an encoded delimiter must be decoded too.
    let mixed = "https://vault.example.com/login?redirect=https://cb.example.com/done%3Ftoken%3DMIXED_SECRET";
    let masked = super::mask_url_secrets(mixed);
    assert!(!masked.contains("MIXED_SECRET"), "{masked}");
    assert!(masked.contains("token=[redacted]"), "{masked}");

    // Malformed escapes and harmless encoded values are left verbatim.
    let literal = "https://vault.example.com/p?state=abc%zz&next=%2Fdone";
    assert_eq!(super::mask_url_secrets(literal), literal);
    assert_eq!(super::percent_decode("%3F%23%3a%2F%2F"), "?#://");
    assert_eq!(super::percent_decode("%E3%81%82"), "%E3%81%82");
}

#[test]
fn percent_encoded_keys_are_matched_after_decoding() {
    // A key can hide a sensitive name behind escapes. `is_sensitive_param_key`
    // is fed the decoded form (cache.rs:303-304), but the diagnostic keeps the
    // original spelling so the URL stays traceable.
    for (encoded, secret) in [
        ("%74oken", "ENCODED_TOKEN_SECRET"),
        ("%61pi%5Fkey", "ENCODED_KEY_SECRET"),
        ("%73ession%5Fid", "ENCODED_SESSION_SECRET"),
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
}

#[test]
fn short_and_trailing_percent_escapes_stay_literal() {
    // An incomplete escape at the end of input, or one with a non-hex second
    // digit, is not a `%XX` pair and must be copied verbatim.
    assert_eq!(super::percent_decode("%"), "%");
    assert_eq!(super::percent_decode("abc%"), "abc%");
    assert_eq!(super::percent_decode("abc%2"), "abc%2");
    assert_eq!(super::percent_decode("%2G"), "%2G");
    assert_eq!(super::percent_decode("%zz"), "%zz");
    // An incomplete escape must not swallow a following valid one.
    assert_eq!(super::percent_decode("%2%74"), "%2t");

    // The masker must not rewrite an otherwise harmless URL just because it
    // contains such escapes; the sensitive key beside it is still masked.
    let url = "https://vault.example.com/p?token=ok&state=abc%&next=%2";
    let masked = super::mask_url_secrets(url);
    assert!(masked.contains("token=[redacted]"), "{masked}");
    assert!(masked.contains("state=abc%&next=%2"), "{masked}");
}

#[test]
fn percent_decode_keeps_control_character_escapes_literal() {
    // Decoding `%0A`/`%00` would inject a newline or NUL into a Debug line;
    // percent_decode (cache.rs:277-305) only decodes printable ASCII.
    for escape in ["%00", "%01", "%09", "%0A", "%0D", "%1F", "%7F"] {
        assert_eq!(super::percent_decode(escape), escape, "{escape}");
        let byte = u8::from_str_radix(&escape[1..], 16).unwrap();
        assert!(byte.is_ascii_control(), "{escape} must be a control byte");
    }

    // Printable escapes in the same value are still decoded and recognized.
    assert_eq!(
        super::percent_decode("%74%6F%6B%65%6E%3D%0A%53%45%43%52%45%54"),
        "token=%0ASECRET"
    );
    let url = "https://vault.example.com/p?to%6B%65n%0A=SECRET_VALUE";
    let masked = super::mask_url_secrets(url);
    assert!(masked.contains("to%6B%65n%0A=[redacted]"), "{masked}");
    assert!(!masked.contains("SECRET_VALUE"), "{masked}");
    assert!(!masked.contains('\n'), "{masked}");
}

#[test]
fn non_ascii_percent_escaped_keys_are_a_documented_masking_limit() {
    // `percent_decode` keeps non-ASCII escapes as `%XX`, so an ASCII key name
    // split by such an escape never matches the sensitive-name list. This is a
    // known constraint of the Debug redactor, not a failure of the ASCII path.
    let url = "https://vault.example.com/sync?%74%E3%81%82oken=NON_ASCII_KEY_SECRET&state=ok";
    let masked = super::mask_url_secrets(url);
    assert!(
        masked.contains("NON_ASCII_KEY_SECRET"),
        "documented limit: {masked}"
    );
    assert!(masked.contains("state=ok"), "{masked}");

    let ascii = "https://vault.example.com/sync?token=NON_ASCII_KEY_SECRET&state=ok";
    let masked = super::mask_url_secrets(ascii);
    assert!(!masked.contains("NON_ASCII_KEY_SECRET"), "{masked}");
    assert!(masked.contains("token=[redacted]"), "{masked}");
}

#[test]
fn percent_decode_advances_by_whole_non_ascii_characters() {
    // A non-'%' character is copied and the remaining slice advances by
    // `first.len_utf8()` (cache.rs:334-350). Advancing by one byte would slice
    // inside a multibyte scalar and panic, so each case puts a valid escape
    // directly after a multibyte character: both the byte advance and the
    // decoded result are observable.
    assert_eq!(super::percent_decode("あ%41"), "あA");
    assert_eq!(super::percent_decode("あい%3F%23"), "あい?#");
    assert_eq!(super::percent_decode("🔑%74oken"), "🔑token");
    assert_eq!(super::percent_decode("%41あ%42"), "AあB");
    // A multibyte character between incomplete escapes keeps both literal.
    assert_eq!(super::percent_decode("%2あ%"), "%2あ%");
}

#[test]
fn raw_control_characters_in_the_server_url_are_masked_and_escaped_on_disk() {
    // These are literal control bytes, not `%XX` escapes, so the
    // `percent_decode` control-escape rule does not apply. `Debug` must drop
    // the whole userinfo: a newline or NUL inside a password must not split a
    // log line or expose its tail. The envelope still stores the exact string.
    let url = "https://alice:RAW\nSECRET\rWITH\0NUL@vault.example.com/path?state=ok";
    let cache = SyncCache::from_body(body(), url).unwrap();
    assert_eq!(cache.server_url, url);

    let rendered = format!("{cache:?}");
    for secret in ["RAW", "SECRET", "WITH", "NUL"] {
        assert!(!rendered.contains(secret), "leaked {secret}: {rendered}");
    }
    assert!(!rendered.contains('\n'), "{rendered:?}");
    assert!(!rendered.contains('\r'), "{rendered:?}");
    assert!(!rendered.contains('\0'), "{rendered:?}");
    assert!(
        rendered.contains("[redacted]@vault.example.com/path?state=ok"),
        "{rendered}"
    );

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("control-url-cache.json");
    save(&path, &cache).unwrap();
    let on_disk = String::from_utf8(std::fs::read(&path).unwrap()).unwrap();
    // serde escapes the raw control bytes in the JSON string, so the
    // credential text is still present (escaped) on disk; masking never
    // rewrites the stored field.
    assert!(
        on_disk.contains("RAW\\nSECRET\\rWITH\\u0000NUL"),
        "{on_disk:?}"
    );
    assert!(!on_disk.contains("RAW\nSECRET"), "{on_disk:?}");
    assert_eq!(load_detailed(&path).unwrap().server_url, url);
}

#[test]
fn hex_value_accepts_lowercase_b_to_f_and_uppercase_b_c_e() {
    // Every hex digit must decode in both cases; a missing arm would leave a
    // `%62` / `%42` escape literal and could hide the name of a secret key
    // from `is_sensitive_param_key` (cache.rs:482-490).
    for (byte, expected) in [
        (b'a', 10),
        (b'b', 11),
        (b'c', 12),
        (b'd', 13),
        (b'e', 14),
        (b'f', 15),
        (b'A', 10),
        (b'B', 11),
        (b'C', 12),
        (b'E', 14),
    ] {
        assert_eq!(super::hex_value(byte), Some(expected), "0x{byte:02X}");
    }
    // Controls: digits and the remaining uppercase letters still decode, and
    // non-hex bytes are rejected rather than mapped to zero.
    assert_eq!(super::hex_value(b'0'), Some(0));
    assert_eq!(super::hex_value(b'9'), Some(9));
    assert_eq!(super::hex_value(b'D'), Some(13));
    assert_eq!(super::hex_value(b'F'), Some(15));
    for byte in [b'g', b'G', b'@', 0x80] {
        assert_eq!(super::hex_value(byte), None, "0x{byte:02X}");
    }
    // End-to-end through `percent_decode`: lowercase and uppercase digits in
    // the same value decode to their ASCII characters.
    assert_eq!(super::percent_decode("%62%42%63%43"), "bBcC");
}

#[test]
fn raw_non_ascii_multibyte_characters_pass_through_the_url_redactor() {
    // The redactor slices URLs at byte offsets found for ASCII delimiters and
    // advances over non-'%' characters with `len_utf8()` (cache.rs:525-545,
    // 662-740). Raw multibyte scalars must therefore survive unchanged and
    // must never trigger a mid-scalar slice panic, while ASCII secret keys are
    // still redacted in both the query and the fragment.
    let url = "https://vault.example.com/パス?token=SECRET🔑&state=あい#code=FRAGMENT秘密";
    let masked = super::mask_url_secrets(url);
    assert_eq!(
        masked, "https://vault.example.com/パス?token=[redacted]&state=あい#code=[redacted]",
        "{masked}"
    );
    assert!(!masked.contains("SECRET"), "{masked}");
    assert!(!masked.contains("FRAGMENT"), "{masked}");
    assert!(masked.contains("パス"), "{masked}");
    assert!(masked.contains("あい"), "{masked}");

    // A raw multibyte password in userinfo is masked as a whole; the host and
    // the non-ASCII path stay traceable for diagnostics.
    let with_userinfo = "https://user:秘密🔑@vault.example.com/パス?state=あい";
    assert_eq!(
        super::mask_url_userinfo(with_userinfo),
        "https://[redacted]@vault.example.com/パス?state=あい",
    );
    assert_eq!(
        super::mask_url_secrets(with_userinfo),
        "https://[redacted]@vault.example.com/パス?state=あい",
    );

    // The same URL reaches Debug through `SyncCache`: no secret leaks, the
    // non-ASCII text is preserved, and the stored URL stays byte-for-byte
    // identical for the server-mismatch check.
    let cache = SyncCache::from_body(body(), url).unwrap();
    let rendered = format!("{cache:?}");
    assert!(!rendered.contains("SECRET"), "{rendered}");
    assert!(!rendered.contains("FRAGMENT"), "{rendered}");
    assert!(rendered.contains("vault.example.com/パス"), "{rendered}");
    assert_eq!(cache.server_url, url);
}
