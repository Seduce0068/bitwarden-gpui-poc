use super::*;

#[test]
fn common_passwords_collapse_to_a_dictionary_estimate() {
    let common = estimate_entropy("password123");
    let random = estimate_entropy("vT7#kQm2!zR9");
    assert!(common < random, "{common} vs {random}");
    assert!(common < 20, "{common}");
    assert!(estimate_entropy("PASSWORD") < 20);
    assert!(estimate_entropy("qwerty") < 20);
}

#[test]
fn long_high_entropy_password_prefix_is_not_mistaken_for_common() {
    let long = "passwordVt7#kQm2!zR9wP4$xL8@";
    assert!(
        long.len() > PASSWORD_PREFIX_LIMIT,
        "the value must exceed the prefix cap"
    );
    let bits = estimate_entropy(long);
    assert!(bits >= 50, "{bits}");
    assert!(bits > estimate_entropy("password123"), "{bits}");
    // The classic short value must still take the dictionary shortcut.
    assert!(estimate_entropy("password123") < 20);
}

#[test]
fn short_dictionary_passwords_are_weak_at_the_default_threshold() {
    let weak_bits = Thresholds::default().weak_bits;
    // Every value here is at or below PASSWORD_PREFIX_LIMIT, so it takes the
    // dictionary shortcut: the estimate lands far below weak_bits even though
    // the raw pool x length score of e.g. `password123` is ~57 bit and would
    // otherwise clear the threshold.
    for password in [
        "password",
        "password1",
        "password123",
        "PASSWORD123",
        "password12345678", // exactly PASSWORD_PREFIX_LIMIT characters
    ] {
        assert!(password.len() <= PASSWORD_PREFIX_LIMIT, "{password}");
        let bits = estimate_entropy(password);
        assert!(bits < weak_bits, "{password}: {bits} >= {weak_bits}");
        // The audit path turns the low estimate into a WeakPassword finding.
        let report = report_of(vec![login(
            "1",
            "P",
            password,
            "https://a.example",
            "SECRET",
        )]);
        assert!(
            report.items[0]
                .findings
                .contains(&Finding::WeakPassword { bits }),
            "{password}: {report:?}"
        );
    }
}

#[test]
fn exact_common_list_and_prefix_rule_are_independent_branches() {
    // Entries that do not start with "password"/"qwerty" can only be
    // classified by the exact COMMON match (health.rs:491-557).
    for word in [
        "correcthorsebatterystaple",
        "1234567890",
        "letmein",
        "trustno1",
        "zaq12wsx",
    ] {
        assert!(
            super::is_exact_common_password(word),
            "exact list entry: {word}"
        );
        assert!(super::is_common_password(word), "{word}");
    }
    // An unlisted short value is common via the prefix cap, NOT via the list.
    for prefixed in ["passwordabc", "qwertyabc"] {
        assert!(
            !super::is_exact_common_password(prefixed),
            "not a literal COMMON entry: {prefixed}"
        );
        assert!(super::is_common_password(prefixed), "{prefixed}");
    }
    // The list is matched verbatim (callers pass a lowercased value), and a
    // longer lookalike is not an exact member.
    assert!(!super::is_exact_common_password("Password123"));
    assert!(!super::is_exact_common_password(
        "correcthorsebatterystaple!"
    ));
    assert!(!super::is_exact_common_password(""));
}

#[test]
fn all_thirty_eight_common_dictionary_entries_are_detected() {
    // The exact-match table in `is_exact_common_password` (health.rs:498-537)
    // has 38 entries. An earlier regression test sampled only five; pinning the
    // whole table catches a deleted or mistyped entry.
    const COMMON_ENTRIES: &[&str] = &[
        "password",
        "password1",
        "password123",
        "passw0rd",
        "p@ssw0rd",
        "123456",
        "12345678",
        "123456789",
        "1234567890",
        "qwerty",
        "qwerty123",
        "qwertyuiop",
        "letmein",
        "welcome",
        "admin",
        "administrator",
        "root",
        "toor",
        "iloveyou",
        "monkey",
        "dragon",
        "sunshine",
        "princess",
        "football",
        "baseball",
        "abc123",
        "master",
        "shadow",
        "superman",
        "batman",
        "trustno1",
        "starwars",
        "whatever",
        "zaq12wsx",
        "1q2w3e4r",
        "1qaz2wsx",
        "asdfghjkl",
        "correcthorsebatterystaple",
    ];
    assert_eq!(COMMON_ENTRIES.len(), 38);
    for word in COMMON_ENTRIES {
        assert!(
            super::is_exact_common_password(word),
            "missing from COMMON: {word}"
        );
        assert!(super::is_common_password(word), "{word}");
        // Matching is exact, not substring-based: a trailing character makes
        // the value fall back to the prefix/cap rules instead of the table.
        let near_miss = format!("{word}!");
        assert!(
            !super::is_exact_common_password(&near_miss),
            "exact match must not be a substring test: {near_miss}"
        );
    }
}

#[test]
fn dictionary_passwords_gain_exactly_one_bit_for_uppercase() {
    // health.rs:383-385: the dictionary estimate is `entropy_bits(2_000, 1)`
    // plus one bit when the value has an uppercase letter. Pin the exact
    // numbers so a future pool/size change cannot silently remove the bonus.
    let base = entropy_bits(2_000, 1).round() as u32;
    assert_eq!(base, 11);
    for (lower, upper) in [
        ("password123", "PASSWORD123"),
        ("letmein", "LETMEIN"),
        ("password", "Password"),
    ] {
        assert!(super::is_exact_common_password(lower), "{lower}");
        assert_eq!(estimate_entropy(lower), base, "{lower}");
        assert_eq!(estimate_entropy(upper), base + 1, "{upper}");
        assert_eq!(
            estimate_entropy(upper) - estimate_entropy(lower),
            1,
            "{lower} -> {upper}"
        );
    }
    // The uppercase form is still far below the weak-password threshold, so
    // the +1 bit does not turn a dictionary guess into an acceptable password.
    assert!(estimate_entropy("PASSWORD123") < Thresholds::default().weak_bits);
}

#[test]
fn embedded_invisible_characters_do_not_break_dictionary_classification() {
    // A Cf/Cc character inserted *inside* a common password used to defeat the
    // `starts_with("password")` prefix rule (and, for non-ASCII Cf/C1, add the
    // wide pool), pushing an ~11-bit guess above the 40-bit weak threshold.
    let weak_bits = Thresholds::default().weak_bits;
    for (padded, plain) in [
        ("pass\u{200b}word123", "password123"),
        ("password\u{200b}123", "password123"),
        ("\u{200b}password123", "password123"),
        ("pass\u{0}word123", "password123"),
        ("pass\u{9f}word123", "password123"),
        ("qwerty\u{200b}123", "qwerty123"),
        ("\u{feff}letmein\u{200d}", "letmein"),
    ] {
        let bits = estimate_entropy(padded);
        assert!(bits < weak_bits, "{padded:?}: {bits} >= {weak_bits}");
        assert_eq!(bits, estimate_entropy(plain), "{padded:?} vs {plain}");
    }

    // The same normalization must not extend the prefix cap to a long value
    // that merely starts with a dictionary word: the core is still measured in
    // characters after the invisible characters are removed.
    let long = format!("password{}", "Vt7#kQm2!zR9wP4$xL8@");
    let decorated = format!("pass\u{200b}word{}", "Vt7#kQm2!zR9wP4$xL8@");
    let normalized = super::visible_lowercase(&decorated);
    assert_eq!(normalized.as_str(), long.to_lowercase(), "{decorated}");
    assert!(!super::is_common_password(&normalized));
    assert!(estimate_entropy(&decorated) >= weak_bits, "{decorated}");

    // End-to-end: with a valid TOTP and HTTPS URI only the weak password can
    // produce a finding, so the low estimate reaches the report verbatim.
    let padded = "pass\u{200b}word123";
    let bits = estimate_entropy(padded);
    let report = report_of(vec![login(
        "cf-dictionary",
        "CfDictionary",
        padded,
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
fn digits_only_common_entries_never_reach_the_common_cap() {
    // health.rs:399-410 orders the all-digits PIN short-circuit *before* the
    // `is_common_password` check. Four entries of the COMMON table
    // (health.rs:625-665) are ASCII digit runs, so their dictionary cap
    // (~11 bits) is unreachable from `estimate_entropy`: they are scored with
    // the 10-symbol PIN pool instead. Characterization of current control
    // flow, not a claim that the PIN score is the desirable one.
    let common_cap = entropy_bits(2_000, 1).round() as u32;
    for word in ["123456", "12345678", "123456789", "1234567890"] {
        assert!(super::is_exact_common_password(word), "{word}");
        assert!(super::is_common_password(word), "{word}");
        let pin = estimate_entropy(word);
        assert_eq!(
            pin,
            entropy_bits(10, word.chars().count()).round() as u32,
            "{word} must be scored by the PIN branch"
        );
        assert!(
            pin > common_cap,
            "{word}: PIN score {pin} must exceed the unreachable common cap {common_cap}"
        );
    }
}

// --- R2-CORE-146: decorated variants of exact COMMON entries ---

#[test]
fn decorated_exact_common_entries_take_the_dictionary_estimate() {
    // `is_exact_common_password` stays a verbatim-membership predicate: a
    // visible leading/trailing character must not make `near_miss` a member.
    // `estimate_entropy` removes edge decoration at its call site (both the
    // shared two-sided stripper and a symbols-only trim), so a decorated entry
    // gets the same ~11-bit dictionary estimate as the bare word instead of a
    // raw pool x length score that can clear 40 bits.
    let weak_bits = Thresholds::default().weak_bits;
    let dictionary_bits = entropy_bits(2_000, 1).round() as u32;
    assert_eq!(dictionary_bits, 11);

    for (decorated, core) in [
        ("12345678!", "12345678"),
        ("12345678!!!", "12345678"),
        ("!12345678!", "12345678"),
        ("12345678!1", "12345678"),
        ("qwerty!", "qwerty"),
        ("!qwerty!", "qwerty"),
        ("qwerty!!!", "qwerty"),
        ("admin!", "admin"),
        ("trustno1!", "trustno1"),
        ("abc123!", "abc123"),
        ("correcthorsebatterystaple!", "correcthorsebatterystaple"),
    ] {
        let lower = decorated.to_lowercase();
        let symbols_only = lower.trim_matches(|ch: char| !ch.is_alphanumeric());
        assert!(
            super::strip_decoration(&lower) == core || symbols_only == core,
            "{decorated}: neither stripper produced {core}"
        );
        assert!(super::is_exact_common_password(core), "{core}");
        assert!(
            !super::is_exact_common_password(&lower),
            "the exact predicate must stay verbatim: {decorated}"
        );
        let bits = estimate_entropy(decorated);
        assert!(bits < weak_bits, "{decorated}: {bits} >= {weak_bits}");
        if core.chars().all(|ch| ch.is_ascii_digit()) {
            // A bare all-digit COMMON entry still takes the PIN branch
            // (digits_only_common_entries_never_reach_the_common_cap), while
            // its decorated spelling now reaches the dictionary shortcut.
            assert_eq!(bits, dictionary_bits, "{decorated}");
            assert!(bits < estimate_entropy(core), "{decorated}");
        } else {
            assert_eq!(bits, estimate_entropy(core), "{decorated} vs {core}");
        }
        assert_eq!(
            password_strength(decorated).1,
            Strength::Weak,
            "{decorated}"
        );
    }

    // Case folding still earns the generator's documented one-bit bonus and
    // never turns the guess into an acceptable password.
    assert_eq!(estimate_entropy("QWERTY!"), dictionary_bits + 1);
    assert!(estimate_entropy("QWERTY!") < weak_bits);
}

#[test]
fn decorated_common_entries_are_flagged_as_weak_by_the_audit() {
    // The estimation reaches `Finding::WeakPassword` verbatim. Use a valid
    // TOTP and an HTTPS URI, and name the items, so no other finding can be
    // produced by these fixtures. `123456789!` is the case that used to score
    // ~42 bits from the digit+symbol pool and clear the threshold; it is now
    // recognized as a decorated exact COMMON entry.
    let weak_bits = Thresholds::default().weak_bits;
    let dictionary_bits = estimate_entropy("qwerty!");
    assert!(dictionary_bits < weak_bits, "{dictionary_bits}");

    for (index, password) in ["12345678!", "123456789!", "qwerty!!"]
        .into_iter()
        .enumerate()
    {
        let bits = estimate_entropy(password);
        let report = report_of(vec![login(
            &format!("decorated-{index}"),
            "Decorated",
            password,
            "https://a.example",
            "GEZDGNBVGY3TQOJQ",
        )]);
        assert_eq!(
            report.items[0].findings,
            vec![Finding::WeakPassword { bits }],
            "{password}: {report:?}"
        );
        assert!(bits < weak_bits, "{password}: {bits}");
    }
}
