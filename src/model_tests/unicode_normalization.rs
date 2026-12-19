use super::*;

#[test]
fn nfkd_absorbs_canonical_and_compatibility_differences() {
    // NFC vs NFD (precomposed vs base + combining mark).
    assert_eq!(nfkd("Caf\u{e9}"), nfkd("Cafe\u{301}"));
    // Canonical ordering of combining marks with different combining classes.
    assert_eq!(nfkd("a\u{301}\u{327}"), nfkd("a\u{327}\u{301}"));
    // Full-width ASCII vs ASCII.
    assert_eq!(nfkd("\u{ff21}\u{ff22}\u{ff23}"), "ABC");
    // Ideographic space vs ASCII space.
    assert_eq!(nfkd("\u{3000}"), " ");
    // Half-width katakana (with a half-width voiced mark) vs full-width ガ.
    assert_eq!(nfkd("\u{ff76}\u{ff9e}"), nfkd("\u{30ac}"));
}

#[test]
fn comparison_key_folds_the_documented_cases_and_is_idempotent() {
    // `to_lowercase` alone leaves these pairs distinct; the search, duplicate
    // and sort paths all go through this one key so they agree. The doc does
    // not claim a complete Unicode full case fold (model.rs:35-45): only the
    // explicitly listed mappings are guaranteed.
    assert_eq!(comparison_key("Straße"), comparison_key("STRASSE"));
    assert_eq!(comparison_key("ß"), comparison_key("ss"));
    assert_eq!(comparison_key("ẞ"), comparison_key("ss"));
    assert_eq!(comparison_key("ς"), comparison_key("σ"));
    assert_eq!(comparison_key("Σ"), comparison_key("σ"));
    assert_eq!(comparison_key("ſ"), comparison_key("s"));
    for value in ["Straße", "STRASSE", "ΟΔΟΣ", "οδος", "ſnail", "Café"] {
        assert_eq!(
            comparison_key(&comparison_key(value)),
            comparison_key(value),
            "{value}"
        );
    }
}

#[test]
fn comparison_key_is_idempotent_for_titlecase_dz_variants() {
    // U+01C4/01C5/01C6 (capital / titlecase / small DZ with caron) all NFKD to
    // D or d + z + combining caron once lowercasing is applied. The fixed-point
    // loop (model.rs:86-96) must leave the folded key unchanged on a second
    // pass; otherwise a normalized needle would drift on the `view()` path.
    let title = comparison_key("\u{01c5}");
    let small = comparison_key("\u{01c6}");
    assert_eq!(title, small);
    assert_eq!(comparison_key("\u{01c4}"), title);
    assert_eq!(comparison_key("dz\u{030c}"), title);
    for key in [&title, &small] {
        assert_eq!(comparison_key(key), *key, "{key:?}");
        assert_eq!(comparison_key(&comparison_key(key)), *key, "{key:?}");
    }
}

#[test]
fn comparison_key_is_idempotent_for_combining_greek_ypogegrammeni() {
    // U+0345 COMBINING GREEK YPOGEGRAMMENI is a combining mark that this
    // Unicode table keeps verbatim. The fixed-point loop must still leave it
    // unchanged, so a normalized search needle does not drift when fed back
    // through `view()`.
    let key = comparison_key("\u{0345}");
    assert_eq!(comparison_key(&key), key, "{key:?}");
    assert_eq!(comparison_key(&comparison_key(&key)), key, "{key:?}");

    // The same must hold when the mark follows a base letter.
    let with_base = comparison_key("Α\u{0345}");
    assert_eq!(comparison_key(&with_base), with_base, "{with_base:?}");
    assert_eq!(
        comparison_key(&comparison_key(&with_base)),
        with_base,
        "{with_base:?}"
    );
}

#[test]
fn comparison_key_trims_whitespace_revealed_by_invisible_characters() {
    // Trimming the raw input first let a leading/trailing `Cf`/`Cc` shield the
    // whitespace next to it: `fold_once` then dropped the invisible character
    // and left a trailing space in the key (model.rs:96-110). The fold must
    // now happen before the trim so padded and bare spellings agree.
    assert_eq!(comparison_key("GitHub"), "github");
    assert_eq!(comparison_key("GitHub \u{200b}"), "github");
    assert_eq!(comparison_key("\u{200b} GitHub"), "github");
    // NUL is a `Cc`, not whitespace: `str::trim()` cannot remove it either.
    assert_eq!(comparison_key(" GitHub \u{0}"), "github");
    // A name that is whitespace plus invisible characters only is blank.
    assert_eq!(comparison_key("\u{200b} \u{200b}"), "");
    assert_eq!(comparison_key("\u{200d}\u{200f} \t"), "");
    for value in ["GitHub \u{200b}", "\u{200b} GitHub", " GitHub \u{0}"] {
        assert_eq!(
            comparison_key(&comparison_key(value)),
            comparison_key(value)
        );
    }

    // All three consumers of the key agree: duplicate detection, search and
    // sorting. A padded name must be a duplicate of the bare spelling and a
    // padded needle must still find both.
    let mut vault = Vault::new();
    vault
        .items
        .push(login("1", "GitHub \u{200b}", "u", "p", "https://a.example"));
    vault
        .items
        .push(login("2", "github", "u", "p", "https://b.example"));
    let groups = vault.duplicate_names();
    assert_eq!(groups.len(), 1, "{groups:?}");
    assert_eq!(groups[0].1, vec!["1".to_string(), "2".to_string()]);
    assert_eq!(
        vault.view(&Filter::All, "github", SortKey::NameAsc).len(),
        2
    );
    assert_eq!(
        vault
            .view(&Filter::All, "github \u{200b}", SortKey::NameAsc)
            .len(),
        2
    );
}

#[test]
fn search_absorbs_halfwidth_katakana() {
    let mut vault = Vault::new();
    vault.items.push(login(
        "1",
        "\u{30ab}\u{30bf}\u{30ab}\u{30ca}",
        "user",
        "pw",
        "https://example.com",
    ));
    assert_eq!(
        vault
            .view(
                &Filter::All,
                "\u{ff76}\u{ff80}\u{ff76}\u{ff85}",
                SortKey::NameAsc,
            )
            .len(),
        1
    );
}

#[test]
fn format_only_query_does_not_match_every_item() {
    // `comparison_key` drops Unicode Cf, so a query made only of invisible
    // characters folds to the empty key. That must NOT be confused with a
    // blank query, which is the "show all" sentinel in both `matches_query`
    // and `Vault::view` (model.rs:831-842, 1003-1014).
    let item = login("1", "GitHub", "u", "p", "https://example.com");
    let vault = Vault {
        items: vec![item],
        folders: Vec::new(),
    };

    // Premise: a genuinely blank query still returns everything.
    assert_eq!(vault.view(&Filter::All, "", SortKey::NameAsc).len(), 1);
    assert_eq!(vault.view(&Filter::All, "   ", SortKey::NameAsc).len(), 1);

    for invisible in [
        "\u{200b}",
        "\u{2060}",
        "\u{feff}",
        "\u{ad}",
        " \u{200b}\u{200d} ",
    ] {
        // Whitespace mixed with Cf folds to a whitespace-only key; the
        // matchers treat both invisible-only forms as "no visible needle".
        assert!(comparison_key(invisible).trim().is_empty(), "{invisible:?}");
        assert!(
            !vault.items[0].matches_query(invisible),
            "a Cf-only needle must not match all fields: {invisible:?}"
        );
        assert!(
            vault
                .view(&Filter::All, invisible, SortKey::NameAsc)
                .is_empty(),
            "a Cf-only query must not show every item: {invisible:?}"
        );
        // The filter is still applied: no items even when the filter would
        // otherwise accept them all.
        assert!(vault
            .view(&Filter::Kind(ItemKind::Login), invisible, SortKey::NameAsc)
            .is_empty());
    }

    // A query with visible characters alongside Cf still searches normally.
    assert_eq!(
        vault
            .view(&Filter::All, "\u{200b}github\u{200d}", SortKey::NameAsc)
            .len(),
        1
    );
}

#[test]
fn invisible_only_names_and_needles_share_the_view_rule() {
    // `credential_is_blank` (model.rs:110-114) is the shared "no visible content"
    // rule. Needles and names made only of whitespace + Unicode Cf must be
    // blank everywhere, including Cf separated by *internal* whitespace:
    // checking only `comparison_key().is_empty()` left a single space in the
    // key and let such a needle match every item.
    let invisible = [
        "\u{200b}",
        "\u{2060}",
        "\u{feff}",
        "\u{ad}",
        "\u{200b} \u{200d}",
        " \u{2060}\t\u{feff} ",
        "\u{ad} \u{200f}",
    ];
    for value in invisible {
        assert!(super::credential_is_blank(value), "{value:?}");
    }
    assert!(!super::credential_is_blank("GitHub"));
    assert!(
        !super::credential_is_blank("\u{200b}GitHub"),
        "visible letters remain"
    );

    let mut vault = Vault::new();
    vault
        .items
        .push(login("1", "GitHub", "u", "p", "https://a.example"));
    for value in invisible {
        assert!(
            !vault.items[0].matches_query(value),
            "Cf/whitespace-only needle matched everything: {value:?}"
        );
        assert!(
            vault.view(&Filter::All, value, SortKey::NameAsc).is_empty(),
            "Cf/whitespace-only query showed an item: {value:?}"
        );
    }
    // A genuinely blank needle keeps the "show everything" contract on both
    // paths, so the assertions above are about invisibility, not a dead matcher.
    for blank in ["", " ", " \t\u{3000}\n "] {
        assert!(vault.items[0].matches_query(blank), "{blank:?}");
        assert_eq!(
            vault.view(&Filter::All, blank, SortKey::NameAsc).len(),
            1,
            "{blank:?}"
        );
    }

    // Two invisible-only names do not form a duplicate group even with Cf
    // separated by whitespace, while a real pair still groups under the
    // Cf-free key.
    let mut names = Vault::new();
    names.items.push(login(
        "a",
        "\u{200b} \u{200d}",
        "u",
        "p",
        "https://a.example",
    ));
    names.items.push(login(
        "b",
        " \u{2060}\t\u{feff} ",
        "u",
        "p",
        "https://b.example",
    ));
    let groups = names.duplicate_names();
    assert!(groups.is_empty(), "{groups:?}");
    names
        .items
        .push(login("c", "Git\u{200b}Hub", "u", "p", "https://c.example"));
    names
        .items
        .push(login("d", "github", "u", "p", "https://d.example"));
    let groups = names.duplicate_names();
    assert_eq!(groups.len(), 1, "{groups:?}");
    assert_eq!(groups[0].0, "github");
    assert_eq!(groups[0].1, vec!["c".to_string(), "d".to_string()]);
}

#[test]
fn comparison_key_drops_embedded_control_characters() {
    // `comparison_key` (model.rs:46-96) drops `Cc` like it already dropped
    // `Cf`: a literal NUL or C1 control inside a name must not split an
    // otherwise identical search or duplicate pair. `credential_is_blank`
    // (model.rs:110-114) still handles values made *only* of such characters.
    for control in ['\u{0}', '\u{1f}', '\u{7f}', '\u{80}', '\u{9f}'] {
        let with_cc = format!("Git{control}Hub");
        assert_eq!(
            comparison_key(&with_cc),
            "github",
            "U+{:04X} was not dropped",
            control as u32
        );
        assert!(!comparison_key(&with_cc).contains(control));
        assert_eq!(
            comparison_key(comparison_key(&with_cc).as_str()),
            "github",
            "idempotence must survive the Cc drop"
        );
    }

    let mut vault = Vault::new();
    vault
        .items
        .push(login("cc-1", "Git\u{0}Hub", "u", "p", "https://a.example"));
    vault
        .items
        .push(login("cc-2", "github", "u", "p", "https://b.example"));
    assert_eq!(
        vault.view(&Filter::All, "github", SortKey::NameAsc).len(),
        2
    );
    // A Cc-bearing needle finds the plain name too (both sides use this key).
    assert_eq!(
        vault
            .view(&Filter::All, "Git\u{1f}Hub", SortKey::NameAsc)
            .len(),
        2
    );
    let groups = vault.duplicate_names();
    assert_eq!(groups.len(), 1, "{groups:?}");
    assert_eq!(groups[0].0, "github");
    assert_eq!(groups[0].1, vec!["cc-1".to_string(), "cc-2".to_string()]);
}

#[test]
fn invisible_characters_in_non_name_haystack_fields_do_not_hide_search_hits() {
    // `comparison_key` drops Cc/Cf code points from every haystack
    // (model.rs:46-63), not just the name. A Cf/Cc inserted into a username,
    // URI, note or kind-specific field must therefore not hide its text from
    // search, and a needle carrying an invisible character folds the same way
    // (model.rs:837-909).
    let mut hidden = login(
        "l",
        "Unrelated Title",
        "ali\u{200b}ce@example.com",
        "pw",
        "https://ex\u{0007}ample.com/path",
    );
    hidden.notes = Zeroizing::new("rec\u{0000}overy-\u{2060}code".to_string());
    assert!(
        !hidden.name.contains("alice"),
        "precondition: name is unrelated"
    );
    assert!(hidden.matches_query("alice"), "username with ZWSP");
    assert!(hidden.matches_query("ali\u{200b}ce"), "needle with ZWSP");
    assert!(hidden.matches_query("example.com"), "URI with BEL control");
    assert!(
        hidden.matches_query("ex\u{0007}ample.com/path"),
        "URI-only needle folds like the plain spelling"
    );
    assert!(
        hidden.matches_query("recovery-code"),
        "notes with NUL + word joiner"
    );
    assert!(
        hidden.matches_query("rec\u{200b}overy-code"),
        "padded needle"
    );

    let note = VaultItem::new(
        "n",
        "Unrelated Title",
        ItemData::SecureNote {
            text: "to\u{200b}do-\u{202e}list".into(),
        },
    );
    assert!(note.matches_query("todo-list"), "secure-note text");

    let card = VaultItem::new(
        "c",
        "Unrelated Title",
        ItemData::Card(CardData {
            cardholder_name: "Vi\u{200b}sa".into(),
            brand: "Ma\u{0000}ster".into(),
            number: "4111111111111234".into(),
            ..CardData::default()
        }),
    );
    assert!(card.matches_query("visa"), "cardholder name");
    assert!(card.matches_query("master"), "card brand");

    let identity = VaultItem::new(
        "i",
        "Unrelated Title",
        ItemData::Identity(IdentityData {
            company: "A\u{2060}cme".into(),
            address: "42 Ma\u{200b}ple Ave".into(),
            ..IdentityData::default()
        }),
    );
    assert!(identity.matches_query("acme"), "identity company");
    assert!(identity.matches_query("maple ave"), "identity address");

    let ssh = VaultItem::new(
        "s",
        "Unrelated Title",
        ItemData::SshKey(SshKeyData {
            public_key: "ssh-ed25519 AAAA".into(),
            private_key: String::new().into(),
            fingerprint: "SHA256:\u{0000}abc".into(),
        }),
    );
    assert!(ssh.matches_query("sha256:abc"), "SSH fingerprint");

    // A needle made only of invisible characters is still blank, so it must
    // not widen the result through any of those fields.
    for blank in ["\u{200b}", "\u{0000}", "\u{202e}\u{200b}", " \u{200b} "] {
        assert!(!hidden.matches_query(blank), "blank needle {blank:?}");
    }

    // The same folded key is used when the needle goes through Vault::view.
    let mut vault = Vault::new();
    vault.items = vec![hidden];
    assert_eq!(
        vault
            .view(&Filter::All, "ali\u{200b}ce", SortKey::NameAsc)
            .len(),
        1
    );
    assert_eq!(
        vault
            .view(&Filter::All, "recovery-code", SortKey::NameAsc)
            .len(),
        1
    );
}

#[test]
fn mark_only_totp_value_is_present_for_the_badge_but_has_no_visible_identity() {
    // A bare combining mark is not whitespace, Cc or Cf, so the narrow
    // `credential_is_blank` rule used by the TOTP badge keeps the field present.
    // The stricter `has_no_visible_identity` rule used by search and duplicate
    // detection adds the mark-only case and treats the same value as blank
    // (model.rs:114-149). The two rules must not be conflated for a TOTP field.
    const MARKS: &str = "\u{0301}\u{0300}\u{0301}";
    assert!(!super::credential_is_blank(MARKS));
    assert!(super::has_no_visible_identity(MARKS));
    assert!(super::credential_is_blank("\u{200b}"));
    assert!(super::has_no_visible_identity("\u{200b}"));

    let mut item = login("1", "Login", "u", "p", "https://example.com");
    if let ItemData::Login { totp, .. } = &mut item.data {
        *totp = Zeroizing::new(MARKS.to_string());
    }
    let value = item.totp_secret().expect("a login has a TOTP field");
    assert_eq!(value, MARKS);
    assert!(
        !super::credential_is_blank(value),
        "field counts as present"
    );
    assert!(
        super::has_no_visible_identity(value),
        "but it is not a usable identifier"
    );
    assert!(
        !item.matches_query(MARKS),
        "a mark-only needle must not widen the result"
    );
}

#[test]
fn shared_visibility_predicates_pin_the_credential_vs_identifier_split() {
    // The per-character predicates are the single source for both whole-string
    // rules and for the UI's glyph count. Whitespace, `Cc` and `Cf` are
    // invisible to both; only marks separate the credential rule from the
    // strict identifier rule.
    for ch in [
        ' ', '\t', '\0', '\u{1f}', '\u{200b}', '\u{feff}', '\u{202e}',
    ] {
        assert!(is_non_rendering_char(ch), "U+{:04X}", ch as u32);
        assert!(is_invisible_identity_char(ch), "U+{:04X}", ch as u32);
    }
    for ch in ['\u{0301}', '\u{093e}', '\u{20dd}'] {
        assert!(!is_non_rendering_char(ch), "U+{:04X}", ch as u32);
        assert!(is_invisible_identity_char(ch), "U+{:04X}", ch as u32);
    }
    assert!(!is_non_rendering_char('e'));
    assert!(!is_invisible_identity_char('e'));

    // Whole-string rules derived from them differ exactly on mark-only text.
    const MARKS: &str = "\u{0301}\u{093e}\u{20dd}";
    assert!(!credential_is_blank(MARKS));
    assert!(has_no_visible_identity(MARKS));
    assert!(!crate::auth::credential_is_blank(MARKS));
    for blank in ["", " \t ", "\u{0}\u{202e}", "\u{200b}\u{feff}"] {
        assert!(credential_is_blank(blank), "{blank:?}");
        assert!(has_no_visible_identity(blank), "{blank:?}");
        assert!(crate::auth::credential_is_blank(blank), "{blank:?}");
    }

    // A mark attached to a base is a real identifier under the strict rule,
    // and the shared predicate still excludes the bare mark from the glyph
    // count ("Café" -> 3 glyphs, not 4).
    const DECORATED: &str = "Caf\u{0301}";
    assert!(!credential_is_blank(DECORATED));
    assert!(!has_no_visible_identity(DECORATED));
    assert_eq!(
        DECORATED
            .chars()
            .filter(|ch| !is_invisible_identity_char(*ch))
            .count(),
        3
    );
}

// --- AS10: 先頭結合文字付き needle / 名前の characterization ---

#[test]
fn leading_combining_mark_stays_before_its_base_in_comparison_keys() {
    // `comparison_key` = NFKD + lowercase + Cf/Cc 除去 + trim (model.rs:96-110)。
    // 正規順序化は先行する基準文字をまたいで結合文字を移動しないので、
    // 先頭に付いた結合文字はそのままキー先頭に残る。事前合成形 (`é`) の
    // キーでは結合文字が基準文字の後ろに来るため、両者は等しくならない。
    // NFKD の正規順序は ccc=0 の基準文字をまたいで mark を動かさない点を固定する。
    const LEADING: &str = "\u{301}e"; // ◌́ + e
    const PRECOMPOSED: &str = "\u{e9}"; // é
    assert_eq!(nfkd(LEADING), "\u{301}e");
    assert_eq!(nfkd(PRECOMPOSED), "e\u{301}");
    assert_eq!(comparison_key(LEADING), "\u{301}e");
    assert_eq!(comparison_key(PRECOMPOSED), "e\u{301}");
    assert_ne!(comparison_key(LEADING), comparison_key(PRECOMPOSED));
    // 主張が定数によるものではなく実際のキーに由来することを確認する。
    assert_eq!(
        comparison_key(&comparison_key(LEADING)),
        comparison_key(LEADING)
    );
    assert_eq!(
        comparison_key(&comparison_key(PRECOMPOSED)),
        comparison_key(PRECOMPOSED)
    );
    // 先頭 mark だけでは名前にならないが、基準文字が続けば通常の識別子になる。
    assert!(super::has_no_visible_identity("\u{301}"));
    assert!(!super::has_no_visible_identity(LEADING));
    assert!(!super::credential_is_blank(LEADING));
}

#[test]
fn leading_mark_needle_and_name_search_asymmetrically() {
    // 先頭 mark 付きの名前のキーは "\u{301}cafe" なので、素の "cafe" は
    // 部分文字列として依然見つかる。逆に事前合成形のキー "cafe\u{301}" は
    // 先頭 mark 付き needle を含まない。この非対称性を characterization として
    // 固定し、どちら向きにも「正規化すれば一致する」と誤って期待しないようにする。
    let leading_name = "\u{301}Cafe";
    let precomposed_name = "Caf\u{e9}";
    let mut vault = Vault::new();
    vault.items.push(login(
        "leading",
        leading_name,
        "u",
        "p",
        "https://leading.example",
    ));
    vault.items.push(login(
        "precomposed",
        precomposed_name,
        "u",
        "p",
        "https://precomposed.example",
    ));

    assert_eq!(comparison_key(leading_name), "\u{301}cafe");
    assert_eq!(comparison_key(precomposed_name), "cafe\u{301}");

    // 先頭 mark 付き needle は同じ綴りの名前だけをヒットさせる。
    assert!(vault.items[0].matches_query("\u{301}cafe"));
    assert!(!vault.items[1].matches_query("\u{301}cafe"));
    assert_eq!(
        vault
            .view(&Filter::All, "\u{301}cafe", SortKey::NameAsc)
            .len(),
        1
    );
    // 素の needle は両方のキーの部分文字列として残る（非対称）。
    assert!(vault.items[0].matches_query("Cafe"));
    assert!(vault.items[1].matches_query("Cafe"));
    assert_eq!(vault.view(&Filter::All, "Cafe", SortKey::NameAsc).len(), 2);
    // 先頭 mark 単独の needle は mark-only として扱われ、全件を広げない。
    assert!(vault
        .view(&Filter::All, "\u{301}", SortKey::NameAsc)
        .is_empty());

    // 重複判定でも mark の位置が区別され、2 つは別グループのままになる。
    assert!(vault.duplicate_names().is_empty());
}
