use super::*;

#[test]
fn numeric_pins_are_charged_the_digit_pool() {
    // 10 digits * 4 chars = ~13 bits, not 33 bits.
    assert_eq!(estimate_entropy("1234"), entropy_bits(10, 4).round() as u32);
    // 12 digits * 10 symbols ~= 40 bits; the cutoff is not precise, but a
    // date-style numeric string should not score like a random 12-byte
    // password.
    assert!(estimate_entropy("170419880001") < 45);
}

#[test]
fn very_long_numeric_pins_are_clamped_like_the_character_pool_path() {
    // 400 digits * log2(10) is ~1329 bits. The character-pool and passphrase
    // paths clamp their estimate to 1000 bits; the numeric-PIN branch must
    // apply the same ceiling so an ultra-long digit run cannot report more.
    let long = "1234567890".repeat(40);
    assert_eq!(long.len(), 400);
    assert_eq!(estimate_entropy(&long), 1000);
    assert_eq!(password_strength(&long).1, Strength::Strong);
    // A mixed-character value of the same length is clamped identically.
    let mixed = "aB3!".repeat(100);
    assert_eq!(estimate_entropy(&mixed), 1000);
}

#[test]
fn word_plus_short_suffix_is_charged_only_the_suffix() {
    let suffixed = estimate_entropy("sunflower42");
    let unsuffixed = estimate_entropy("sunflower");
    assert!(suffixed > unsuffixed);
    // The raw 11-character pool estimate is ~57 bits; the suffix model
    // should cap it near the word (9 letters ~= 42 bits) plus the two
    // digit suffix (~6.6 bits), i.e. well below the raw value.
    let raw = entropy_bits(36, 11);
    assert!(suffixed < raw as u32, "{suffixed} vs raw {raw}");
}

#[test]
fn password_prefix_cap_is_the_boundary_for_the_dictionary_shortcut() {
    const VALID_TOTP: &str = "GEZDGNBVGY3TQOJQ";
    let weak_bits = Thresholds::default().weak_bits;

    // Exactly at the cap: still a dictionary guess, hence Weak. The last
    // character is alphanumeric on purpose: `strip_decoration` strips a
    // trailing digit run, so a value ending in a digit would have a shorter
    // guessable core than its raw length suggests.
    let at_cap = format!("password{}", "Vt7#kQmA"); // 8 + 8 = 16 chars
    assert_eq!(at_cap.len(), PASSWORD_PREFIX_LIMIT);
    let at_cap_lower = at_cap.to_lowercase();
    let at_cap_core = super::strip_decoration(&at_cap_lower);
    assert_eq!(at_cap_core.chars().count(), PASSWORD_PREFIX_LIMIT);
    let at_cap_bits = estimate_entropy(&at_cap);
    assert!(at_cap_bits < weak_bits, "{at_cap}: {at_cap_bits}");

    // One character past the cap: the same kind of value keeps its genuine
    // entropy and is no longer flagged Weak. Again the extra character is
    // alphanumeric: a trailing `!` is now decoration and would be stripped.
    let past_cap = format!("{at_cap}a"); // 17 chars
    assert_eq!(past_cap.len(), PASSWORD_PREFIX_LIMIT + 1);
    let past_cap_bits = estimate_entropy(&past_cap);
    assert!(past_cap_bits >= weak_bits, "{past_cap}: {past_cap_bits}");
    assert!(
        past_cap_bits > at_cap_bits,
        "{past_cap_bits} vs {at_cap_bits}"
    );

    // Confirm the boundary through the report path too: only the at-cap value
    // produces a WeakPassword finding, with a valid TOTP and https URI so no
    // other finding can appear.
    let short_report = report_of(vec![login(
        "1",
        "Short",
        &at_cap,
        "https://a.example",
        VALID_TOTP,
    )]);
    assert!(
        short_report.items[0]
            .findings
            .contains(&Finding::WeakPassword { bits: at_cap_bits }),
        "{short_report:?}"
    );
    let long_report = report_of(vec![login(
        "2",
        "Long",
        &past_cap,
        "https://b.example",
        VALID_TOTP,
    )]);
    assert!(
        !long_report.items.iter().any(|item| item
            .findings
            .iter()
            .any(|finding| matches!(finding, Finding::WeakPassword { .. }))),
        "a value past the cap must not be Weak: {long_report:?}"
    );
}

#[test]
fn non_ascii_suffix_counts_towards_the_prefix_cap_by_characters() {
    // The caps are expressed in characters. A multibyte suffix used to make
    // the byte length exceed the cap, so a short dictionary guess escaped the
    // shortcut and was scored as high-entropy (health.rs:532-539).
    let password = "passwordあいうえお";
    assert_eq!(password.chars().count(), 13);
    assert!(password.len() > PASSWORD_PREFIX_LIMIT, "{}", password.len());
    assert!(super::is_common_password(&password.to_lowercase()));
    let bits = estimate_entropy(password);
    assert!(bits < 20, "{password}: {bits}");

    let qwerty = "qwertyあいうえお";
    assert_eq!(qwerty.chars().count(), 11);
    assert!(
        qwerty.len() > super::QWERTY_PREFIX_LIMIT,
        "{}",
        qwerty.len()
    );
    assert!(super::is_common_password(qwerty));
    assert!(estimate_entropy(qwerty) < 20);

    // A genuinely long value with a multibyte suffix still keeps its real
    // estimate: the cap must not classify every non-ASCII password as common.
    let long = "passwordあいうえおかきくけこさ";
    assert!(long.chars().count() > PASSWORD_PREFIX_LIMIT);
    assert!(!super::is_common_password(long));
    assert!(estimate_entropy(long) >= Thresholds::default().weak_bits);

    // The audit path applies the same estimate through the WeakPassword
    // finding, with a valid TOTP and https URI so no other finding appears.
    let report = report_of(vec![login(
        "1",
        "NonAscii",
        password,
        "https://a.example",
        "GEZDGNBVGY3TQOJQ",
    )]);
    assert!(
        report.items[0]
            .findings
            .contains(&Finding::WeakPassword { bits }),
        "{report:?}"
    );
}

#[test]
fn qwerty_prefix_cap_boundary_changes_the_estimate() {
    // The cap counts the decoration-free core: end with a letter so neither
    // fixture loses a trailing digit run to `strip_decoration`.
    let at_cap = "qwerty12345a"; // exactly 12 characters
    let past_cap = "qwerty12345ab"; // 13 characters
    assert_eq!(at_cap.len(), 12);
    assert_eq!(past_cap.len(), 13);
    assert_eq!(
        super::strip_decoration(at_cap).chars().count(),
        QWERTY_PREFIX_LIMIT
    );
    let at_bits = estimate_entropy(at_cap);
    let past_bits = estimate_entropy(past_cap);
    assert!(at_bits < 20, "{at_bits}");
    assert!(past_bits >= Thresholds::default().weak_bits, "{past_bits}");
    assert!(past_bits > at_bits);
}

#[test]
fn twelve_digit_pin_sits_exactly_on_the_40_bit_boundary() {
    // A numeric PIN is charged the 10-symbol pool: 12 * log2(10) rounds to
    // exactly 40 bits, the Weak/Fair boundary (generator.rs:249 and the
    // numeric branch of estimate_entropy). Eleven digits stay Weak.
    let twelve = "123456789012";
    let eleven = "12345678901";
    assert_eq!(estimate_entropy(twelve), 40);
    assert_eq!(estimate_entropy(eleven), 37);
    assert_eq!(password_strength(twelve).1, Strength::Fair);
    assert_eq!(password_strength(eleven).1, Strength::Weak);

    // Documented limitation: the estimator has no "sequential digits" rule,
    // so a 12-digit counter is Fair at the default threshold. The boundary is
    // asserted here so a future pattern penalty is an intentional change.
    let report = report_of(vec![login(
        "1",
        "Counter",
        twelve,
        "https://a.example",
        "GEZDGNBVGY3TQOJQ",
    )]);
    assert!(
        !report.items.iter().any(|item| item
            .findings
            .iter()
            .any(|finding| matches!(finding, Finding::WeakPassword { .. }))),
        "40 bits is not below the 40-bit threshold: {report:?}"
    );
}

#[test]
fn word_suffix_discount_requires_at_least_three_letters() {
    // The word-suffix branch of `estimate_entropy` (health.rs:398-405) only
    // discounts a trailing digit run when the stripped body is at least three
    // ASCII lowercase letters. Two letters stay on the raw character-pool
    // estimate; three (or more) switch to the word + suffix model. Using the
    // same four-digit suffix isolates the length threshold from the suffix
    // itself. Neither value is a dictionary word or a generated passphrase,
    // so both take the character-pool path before the discount.
    let two = "ab1234";
    let three = "abc1234";
    let four = "abcd1234";
    let raw_two = entropy_bits(36, 6).round() as u32;
    let discounted_three = (entropy_bits(26, 3) + entropy_bits(10, 4)).round() as u32;
    let discounted_four = (entropy_bits(26, 4) + entropy_bits(10, 4)).round() as u32;

    // Premise: the word list has no `abc`/`ab` entry, so no passphrase path
    // hijacks these values (WORDS is prefix-free).
    assert!(!crate::words::WORDS.contains(&"abc"));
    assert_eq!(estimate_entropy(two), raw_two, "{two}");
    assert_eq!(estimate_entropy(three), discounted_three, "{three}");
    assert_eq!(estimate_entropy(four), discounted_four, "{four}");
    assert!(
        discounted_three < raw_two,
        "{discounted_three} vs {raw_two}"
    );
    assert!(
        discounted_four > discounted_three,
        "a longer word costs more"
    );

    // The three-letter test is on ASCII lowercase letters. A digit inside the
    // three-character body disqualifies it, and uppercase input is folded by
    // `password.to_lowercase()` before the check, so uppercase still discounts.
    assert_eq!(
        estimate_entropy("a1b1234"),
        entropy_bits(36, 7).round() as u32
    );
    assert_eq!(estimate_entropy("ABC1234"), discounted_three);

    // A two-letter body with no digits at all must also stay undiscounted:
    // the threshold is on the word length, not on the presence of a suffix
    // (`ab` alone is still the raw pool estimate).
    assert_eq!(estimate_entropy("ab"), entropy_bits(26, 2).round() as u32);
}

#[test]
fn only_digit_suffixes_get_the_word_suffix_discount() {
    // `estimate_entropy`'s comment now matches the code: only a trailing digit
    // run is modelled (health.rs:370-377). A symbol suffix keeps the raw
    // character-pool estimate and must not be silently discounted as well.
    let digits = estimate_entropy("sunflower42");
    let symbols = estimate_entropy("sunflower!!");
    assert!(digits < symbols, "{digits} vs {symbols}");
    // The documented digit case still beats an unsuffixed word in raw bits.
    let plain = estimate_entropy("sunflower");
    assert!(digits > plain, "{digits} vs {plain}");
}

#[test]
fn repeated_character_with_a_digit_suffix_does_not_escape_the_all_same_penalty() {
    // Regression: `all_same` compared every char with chars[0], so the last
    // digit in "aaaaaaaaaa1" hid a bare ten-character run. The digit-suffix
    // discount then still charged ~50 bit for those identical letters.
    assert_eq!(estimate_entropy("aaaaaaaaaa1"), 0);
    assert_eq!(estimate_entropy("AAAAAAAAAA1"), 0);
    assert_eq!(estimate_entropy("zzzz9"), 0);
    assert_eq!(estimate_entropy("aaaaaaaa"), 0);
    // A genuinely varied word keeps the documented suffix behaviour.
    let plain = estimate_entropy("sunflower");
    let suffixed = estimate_entropy("sunflower42");
    assert!(suffixed > plain, "{suffixed} vs {plain}");
    assert!(
        suffixed < estimate_entropy("sunflower!!"),
        "only digits get the suffix discount"
    );

    let bits = estimate_entropy("aaaaaaaaaa1");
    let report = report_of(vec![login(
        "repeat",
        "Repeat",
        "aaaaaaaaaa1",
        "https://a.example",
        "GEZDGNBVGY3TQOJQ",
    )]);
    assert!(
        report.items[0]
            .findings
            .contains(&Finding::WeakPassword { bits }),
        "{report:?}"
    );
}

#[test]
fn leading_digit_dictionary_passwords_take_the_prefix_cap() {
    // Regression: `is_common_password` only tested `starts_with("password")`,
    // so "1password" escaped the cap and was scored from the raw character
    // pool instead of the ~11-bit dictionary estimate.
    assert!(!super::is_exact_common_password("1password"));
    assert!(super::is_common_password("1password"));
    assert!(estimate_entropy("1password") < 20);
    assert!(super::is_common_password("1qwerty"));
    assert!(estimate_entropy("1qwerty") < 20);

    // The cap still protects long values that merely start with the prefix.
    let weak_bits = Thresholds::default().weak_bits;
    let long = "1passwordVt7#kQm2!zR9wP4$xL8@";
    assert!(!super::is_common_password(long));
    assert!(estimate_entropy(long) >= weak_bits, "{long}");

    let bits = estimate_entropy("1password");
    let report = report_of(vec![login(
        "p",
        "Leading digit",
        "1password",
        "https://a.example",
        "GEZDGNBVGY3TQOJQ",
    )]);
    assert!(
        report.items[0]
            .findings
            .contains(&Finding::WeakPassword { bits }),
        "{report:?}"
    );
}

#[test]
fn digit_suffix_only_and_exact_common_contracts_survive_the_prefix_rule() {
    // The two contracts named in the change stay pinned: only a trailing digit
    // run earns the word-suffix discount, and COMMON remains an exact match.
    assert!(estimate_entropy("sunflower42") < estimate_entropy("sunflower!!"));
    assert!(estimate_entropy("sunflower42") > estimate_entropy("sunflower"));
    for word in [
        "password",
        "password1",
        "password123",
        "qwerty123",
        "1234567890",
        "correcthorsebatterystaple",
    ] {
        assert!(super::is_exact_common_password(word), "{word}");
    }
    assert!(!super::is_exact_common_password("1password"));
    assert!(!super::is_exact_common_password("password123!"));
}

#[test]
fn leading_whitespace_and_symbol_dictionary_passwords_take_the_prefix_cap() {
    // Regression: `is_common_password` only stripped a leading ASCII digit
    // run, so a short dictionary guess padded with whitespace or symbols at
    // the front escaped the cap and was scored from the raw character pool.
    let weak_bits = Thresholds::default().weak_bits;
    for password in [
        " password",
        "!password123",
        "\t1qwerty",
        "!1password",
        "  qwerty123",
        "【password1", // non-ASCII symbol decoration
    ] {
        let lower = password.to_lowercase();
        assert!(!super::is_exact_common_password(&lower), "{password}");
        assert!(super::is_common_password(&lower), "{password}");
        let bits = estimate_entropy(password);
        assert!(bits < weak_bits, "{password}: {bits} >= {weak_bits}");
    }

    // The cap still protects long values that merely start with a decorated
    // prefix: decoration is not counted toward the limit either way.
    let long = "!passwordVt7#kQm2!zR9wP4$xL8@";
    assert!(!super::is_common_password(&long.to_lowercase()));
    assert!(estimate_entropy(long) >= weak_bits, "{long}");

    // End-to-end: with a valid TOTP and HTTPS URI only the weak password can
    // produce a finding, so the estimate must reach the report verbatim.
    let password = "!password123";
    let bits = estimate_entropy(password);
    let report = report_of(vec![login(
        "leading-decoration",
        "Leading decoration",
        password,
        "https://a.example",
        "GEZDGNBVGY3TQOJQ",
    )]);
    assert!(
        report.items[0]
            .findings
            .contains(&Finding::WeakPassword { bits }),
        "{report:?}"
    );
}

#[test]
fn digit_then_symbol_then_word_leading_decoration_takes_the_prefix_cap() {
    // `strip_leading_decoration` alternates its symbol and ASCII-digit steps,
    // so "1!password" (digit -> symbol -> word) must collapse to "password"
    // just like the already-pinned symbol -> digit -> word spelling
    // "!1password". Without the digit-first pass the '!' would hide the leading
    // digit run and the raw character-pool estimate would clear the threshold.
    let weak_bits = Thresholds::default().weak_bits;
    for password in [
        "1!password",
        "1#qwerty",
        "12!@password",
        " 1 ! password",
        "1!password123",
    ] {
        assert!(
            !super::is_exact_common_password(&password.to_lowercase()),
            "{password}"
        );
        assert!(
            super::is_common_password(&password.to_lowercase()),
            "{password}"
        );
        let bits = estimate_entropy(password);
        assert!(bits < weak_bits, "{password}: {bits} >= {weak_bits}");
    }
    assert_eq!(super::strip_leading_decoration("1!password"), "password");
    assert_eq!(super::strip_leading_decoration("1#qwerty"), "qwerty");

    // The cap still protects long values that merely start with a decorated
    // dictionary prefix.
    let long = "1!passwordVt7#kQm2!zR9wP4$xL8@";
    assert!(!super::is_common_password(&long.to_lowercase()));
    assert!(estimate_entropy(long) >= weak_bits, "{long}");

    // End-to-end: with a valid TOTP and HTTPS URI only the weak password can
    // produce a finding, so the estimate reaches the report verbatim.
    let password = "1!password";
    let bits = estimate_entropy(password);
    let report = report_of(vec![login(
        "digit-symbol-word",
        "Digit then symbol",
        password,
        "https://a.example",
        "GEZDGNBVGY3TQOJQ",
    )]);
    assert!(
        report.items[0]
            .findings
            .contains(&Finding::WeakPassword { bits }),
        "{report:?}"
    );
}

#[test]
fn digit_run_with_trailing_decoration_keeps_its_numeric_core() {
    // Regression: `strip_leading_decoration` alternates its symbol and digit
    // steps. For a numeric core followed by decoration (`12345678!`) it used to
    // strip the whole digit run, hand the loop a decoration-only tail and
    // return `"!"`. The all-same check then scored the varied PIN 0 bits,
    // far below the pure-digit estimate. The digit run is the core here, not
    // decoration before a word, so it must survive to the trailing stripper.
    // Once it has, the stripped core is an exact COMMON entry, so the audit
    // now awards the dictionary estimate instead of the raw PIN score: the
    // guard below is "positive and weak", not "at least the bare PIN's bits".
    for password in ["12345678!", "12345678!!!", "!12345678!", "12345678!1"] {
        let body = super::strip_decoration(password);
        assert_eq!(
            body, "12345678",
            "{password:?} -> {body:?}: the digit core was discarded"
        );
        let bits = estimate_entropy(password);
        assert!(
            bits > 0 && bits < Thresholds::default().weak_bits,
            "{password:?}: {bits} bits lost the numeric core or escaped the weak check"
        );
    }
    // The all-same penalty still applies to a uniform digit core.
    assert_eq!(estimate_entropy("11111111!"), 0);
    assert_eq!(estimate_entropy("1111111111!"), 0);
    // Leading digits before a real word remain decoration and are stripped.
    assert_eq!(super::strip_leading_decoration("1!password"), "password");
    assert_eq!(super::strip_decoration("12!@password!"), "password");
    assert!(super::is_common_password(&"1!password".to_lowercase()));

    // The audit surfaces the corrected estimate, not a fake zero-bit result.
    let password = "12345678!";
    let bits = estimate_entropy(password);
    let report = report_of(vec![login(
        "pin-decoration",
        "PinDecoration",
        password,
        "https://a.example",
        "GEZDGNBVGY3TQOJQ",
    )]);
    assert!(
        report.items[0]
            .findings
            .contains(&Finding::WeakPassword { bits }),
        "{report:?}"
    );
    assert!(bits > 0, "the numeric core must not be scored as 0 bits");
}

#[test]
fn trailing_dictionary_decoration_does_not_escape_the_prefix_cap() {
    // Regression: `is_common_password` stripped only leading decoration, so a
    // short guess padded at the *end* pushed its character count past the cap
    // and was scored from the raw character pool (health.rs:669,677-678).
    let weak_bits = Thresholds::default().weak_bits;
    for password in [
        "password!",
        "password123!",
        "qwerty!",
        "qwerty123!",
        "qwerty1234567!",
        "password!!!",
        "password  ",
        "password1 ",
        "1password!",
        "!password123!",
        "1!password!2",
    ] {
        let lower = password.to_lowercase();
        assert!(!super::is_exact_common_password(&lower), "{password}");
        assert!(super::is_common_password(&lower), "{password}");
        let bits = estimate_entropy(password);
        assert!(bits < weak_bits, "{password}: {bits} >= {weak_bits}");
    }

    // Both strip helpers are applied in sequence, so mixed leading/trailing
    // runs collapse all the way to the bare dictionary prefix.
    assert_eq!(super::strip_decoration("!1password!2"), "password");
    assert_eq!(super::strip_decoration(" password123 "), "password");
    assert_eq!(super::strip_decoration("qwerty!!"), "qwerty");

    // Long values that merely start with the prefix keep their real estimate
    // even when they end with decoration: the cap is not a blanket rule.
    let long = "passwordVt7#kQm2!zR9wP4$xL8@";
    assert!(!super::is_common_password(&long.to_lowercase()));
    assert!(estimate_entropy(long) >= weak_bits, "{long}");

    // End-to-end: with a valid TOTP and HTTPS URI only the weak password can
    // produce a finding, so the estimate reaches the report verbatim.
    let password = "password123!";
    let bits = estimate_entropy(password);
    let report = report_of(vec![login(
        "trailing-decoration",
        "Trailing decoration",
        password,
        "https://a.example",
        "GEZDGNBVGY3TQOJQ",
    )]);
    assert!(
        report.items[0]
            .findings
            .contains(&Finding::WeakPassword { bits }),
        "{report:?}"
    );
}

#[test]
fn leading_decoration_does_not_hide_a_repeated_character_run() {
    // Regression: the all-same body stripped only the trailing edge, so a run
    // prefixed with `!` (a digit, whitespace or a symbol) kept a non-uniform
    // first code point and escaped the zero-entropy penalty. `strip_decoration`
    // now removes decoration at both ends before the uniform-run check.
    for password in [
        "!aaaaaaaa",
        "1aaaaaaaa",
        " aaaaaaaa",
        "!1aaaaaaaa",
        "1!aaaaaaaa",
        "!aaaaaaaa!",
        "!aaaaaaaa1!",
        "!aAaAaA",
        "!@aaaaaaaa",
        "！あああああ",
        " !!!!!!!!",
        "1########",
    ] {
        assert_eq!(estimate_entropy(password), 0, "{password}");
    }

    // A bare all-digit value is still left intact for the numeric-PIN branch.
    assert_eq!(estimate_entropy("1234"), entropy_bits(10, 4).round() as u32);
    // A leading symbol makes the *input* a mixed-class value, so it keeps the
    // combined digit+symbol pool rather than the pure-PIN score.
    assert!(estimate_entropy("!1234") > estimate_entropy("1234"));

    // Only the ends are decoration: an interior symbol keeps the body varied.
    assert!(estimate_entropy("!a!aaa") > 0);
    assert!(estimate_entropy("!aB3!aB3!") > 0);
    assert!(estimate_entropy("!@#$%^&*!@#$%^&*") > 0);

    // The audit path surfaces the zero estimate as a WeakPassword finding.
    let bits = estimate_entropy("!aaaaaaaa");
    let report = report_of(vec![login(
        "leading-repeat",
        "Leading repeat",
        "!aaaaaaaa",
        "https://a.example",
        "GEZDGNBVGY3TQOJQ",
    )]);
    assert!(
        report.items[0]
            .findings
            .contains(&Finding::WeakPassword { bits }),
        "{report:?}"
    );
}

#[test]
fn repeated_body_with_a_fullwidth_digit_suffix_escapes_the_all_same_penalty() {
    // Characterization of a known overestimate, not a desired invariant.
    // `strip_decoration` / `strip_trailing_digits` strip only ASCII digit runs
    // (health.rs:585-616,745-747), so a repeated body followed by a full-width
    // digit keeps two distinct code points and misses the 0-bit all-same arm
    // (health.rs:397-407). The full-width digit still switches on WIDE_POOL
    // (health.rs:345-370), so the estimate stays high even though the value is
    // no harder to guess than its ASCII-suffixed twin.
    assert_eq!(super::strip_decoration("aaaaaaaaaa1"), "aaaaaaaaaa");
    assert_eq!(super::strip_decoration("aaaaaaaaaa１"), "aaaaaaaaaa１");

    for (ascii, wide, pool) in [
        ("aaaaaaaaaa1", "aaaaaaaaaa１", LOWERCASE.len() + 100), // 126-char pool
        ("zzzz9", "zzzz９", LOWERCASE.len() + 100),
        ("あああああ1", "あああああ１", 100), // wide pool only
    ] {
        assert_eq!(estimate_entropy(ascii), 0, "{ascii}");
        let expected = entropy_bits(pool, wide.chars().count()).round() as u32;
        assert_eq!(estimate_entropy(wide), expected, "{wide}");
        assert!(expected > 0, "{wide}");
    }

    // End-to-end: the ASCII twin is flagged WeakPassword{bits: 0} while the
    // high full-width estimate clears the default 40-bit threshold and leaves
    // the login clean (valid TOTP and HTTPS URI avoid any other finding).
    let ascii_bits = estimate_entropy("aaaaaaaaaa1");
    let ascii_report = report_of(vec![login(
        "ascii-suffix",
        "AsciiSuffix",
        "aaaaaaaaaa1",
        "https://a.example",
        "GEZDGNBVGY3TQOJQ",
    )]);
    assert_eq!(ascii_bits, 0);
    assert!(ascii_report.items[0]
        .findings
        .contains(&Finding::WeakPassword { bits: 0 }));

    let wide_bits = estimate_entropy("aaaaaaaaaa１");
    let wide_report = report_of(vec![login(
        "wide-suffix",
        "WideSuffix",
        "aaaaaaaaaa１",
        "https://b.example",
        "GEZDGNBVGY3TQOJQ",
    )]);
    assert!(wide_bits >= Thresholds::default().weak_bits, "{wide_bits}");
    assert!(
        wide_report.items.is_empty(),
        "the overestimated value is not Weak today: {wide_report:?}"
    );
}

#[test]
fn sequential_pin_is_charged_the_digit_pool_by_length_only() {
    let weak_bits = Thresholds::default().weak_bits;

    // Ascending, descending and a leading-zero counter are all plain decimal
    // digits: the estimator has no sequential-digit rule, so only the length
    // and the 10-symbol pool decide (health.rs:408-412).
    for pin in ["1234", "0123456789", "9876543210"] {
        let bits = entropy_bits(10, pin.chars().count()).round() as u32;
        assert_eq!(estimate_entropy(pin), bits, "{pin}");
        assert_eq!(password_strength(pin).1, Strength::Weak, "{pin}");
        assert!(bits < weak_bits, "{pin}: {bits}");
        let report = report_of(vec![login(
            "pin",
            "Pin",
            pin,
            "https://a.example",
            "GEZDGNBVGY3TQOJQ",
        )]);
        assert!(
            report.items[0]
                .findings
                .contains(&Finding::WeakPassword { bits }),
            "{pin}: {report:?}"
        );
    }

    // The boundary stays exactly where the sibling test pins it: twelve
    // sequential digits reach 40 bits (Fair), eleven remain Weak.
    assert_eq!(estimate_entropy("123456789012"), weak_bits);
    assert_eq!(estimate_entropy("12345678901"), 37);
}

#[test]
fn stripping_exact_common_decoration_does_not_widen_the_prefix_cap() {
    // The new exact check must not turn every decorated value starting with a
    // COMMON word into a dictionary guess. A long high-entropy value with a
    // trailing symbol still keeps its real estimate.
    let weak_bits = Thresholds::default().weak_bits;
    for long in [
        "qwertyVt7#kQm2!zR9wP4$xL8@!",
        "passwordVt7#kQm2!zR9wP4$xL8@!",
    ] {
        assert!(!super::is_exact_common_password(&long.to_lowercase()));
        assert!(
            !super::is_exact_common_password(super::strip_decoration(&long.to_lowercase())),
            "{long}"
        );
        assert!(estimate_entropy(long) >= weak_bits, "{long}");
    }
}

#[test]
fn invisible_characters_do_not_lift_a_numeric_pin_past_the_weak_threshold() {
    // `estimate_entropy` used to gate the numeric-PIN branch on the raw `chars`
    // slice (health.rs:435 before the fix). A ZWSP/ZWJ renders nothing, but
    // counting it as a draw inflated `entropy_bits(10, len)` by ~3.3 bits per
    // code point. Eleven visible digits plus two invisible characters therefore
    // scored 43 bits -- above the 40-bit default threshold -- instead of the
    // 37 bits the same PIN
    // scores on its own, so the audit stopped reporting `WeakPassword`. The
    // branch now judges the `visible_lowercase` value already computed above.
    const PIN: &str = "12345678901";
    const HIDDEN: &str = "\u{200b}\u{200d}";
    let laced = format!("{PIN}{HIDDEN}");

    let plain_bits = estimate_entropy(PIN);
    assert_eq!(plain_bits, entropy_bits(10, PIN.len()).round() as u32);
    assert_eq!(
        plain_bits, 37,
        "eleven digits sit below the 40-bit boundary"
    );
    assert!(plain_bits < Thresholds::default().weak_bits, "{plain_bits}");

    // The invisible suffix must not change the score at all, and the laced PIN
    // must take the same numeric-PIN path as the bare one.
    let laced_bits = estimate_entropy(&laced);
    assert_eq!(
        laced_bits, plain_bits,
        "invisible padding must not inflate the PIN score"
    );
    assert_ne!(laced_bits, 43, "43 bits is the pre-fix, escaped value");

    // The fold is position-independent: Cf at the front, in the middle, and a
    // Zs (NBSP) plus a BOM at either end all reduce to the same visible PIN.
    for variant in [
        format!("{HIDDEN}{PIN}"),
        "123\u{200b}45678901".to_string(),
        format!("\u{00a0}{PIN}\u{feff}"),
    ] {
        assert_eq!(estimate_entropy(&variant), plain_bits, "{variant:?}");
    }

    // The audit path turns the corrected estimate back into a WeakPassword
    // finding. A valid TOTP and https URI keep it the only finding.
    let report = report_of(vec![login(
        "1",
        "HiddenPin",
        &laced,
        "https://a.example",
        "GEZDGNBVGY3TQOJQ",
    )]);
    assert!(
        report.items[0]
            .findings
            .contains(&Finding::WeakPassword { bits: plain_bits }),
        "{report:?}"
    );

    // Control: a genuinely longer visible PIN still scores higher, so the
    // invariant above is about invisible characters, not a disabled branch.
    assert!(estimate_entropy("123456789012") > plain_bits);
}
