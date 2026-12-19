use super::*;

#[test]
fn raw_login_uris_stay_in_the_search_haystack() {
    // `haystacks` pushes `uri.uri` verbatim (model.rs:763-765). `mask_uri`
    // protects Debug and reports, but the search index is a separate path: a
    // credential in a URI query can still be found through search hints. This
    // is a documented known constraint, asserted here so it cannot drift
    // silently.
    let item = login(
        "1",
        "Site",
        "alice",
        "pw",
        "https://example.com/cb?token=RAW_URI_SECRET",
    );
    assert!(item.matches_query("token=RAW_URI_SECRET"));
    assert!(item.matches_query("raw_uri_secret"));
    assert!(item.matches_query("example.com"));
    let debug = format!("{item:?}");
    assert!(!debug.contains("RAW_URI_SECRET"), "{debug}");
}

#[test]
fn login_uri_matches_host_starts_with_and_regex_modes() {
    let opts = openwarden::MatchOptions::default();

    // Host (wire 1): host and port must agree; subdomains and a downgraded
    // scheme do not match.
    let host = LoginUri {
        uri: "https://app.example.com:8443/login".into(),
        match_type: Some(1),
    };
    assert_eq!(host.match_enum(), Some(openwarden::UriMatch::Host));
    assert!(host.matches("https://app.example.com:8443/other", &opts));
    assert!(
        !host.matches("https://app.example.com/login", &opts),
        "a different port must not match"
    );
    assert!(!host.matches("https://evil-app.example.com:8443/login", &opts));
    assert!(!host.matches("http://app.example.com:8443/login", &opts));

    // StartsWith (wire 2): the page must begin with the URI at a boundary.
    let prefix = LoginUri {
        uri: "https://bank.example.com".into(),
        match_type: Some(2),
    };
    assert_eq!(prefix.match_enum(), Some(openwarden::UriMatch::StartsWith));
    assert!(prefix.matches("https://bank.example.com/login", &opts));
    assert!(prefix.matches("https://bank.example.com:8443/", &opts));
    assert!(!prefix.matches("https://bank.example.com.evil.net/", &opts));

    // RegularExpression (wire 4): regex is off by default, opt-in and
    // case-insensitive once enabled.
    let regex = LoginUri {
        uri: r"^https://[a-z]+\.example\.com/login$".into(),
        match_type: Some(4),
    };
    assert_eq!(
        regex.match_enum(),
        Some(openwarden::UriMatch::RegularExpression)
    );
    assert!(
        !regex.matches("https://app.example.com/login", &opts),
        "regex must stay inert unless explicitly enabled"
    );
    let regex_opts = openwarden::MatchOptions {
        allow_regex: true,
        ..Default::default()
    };
    assert!(regex.matches("https://app.example.com/login", &regex_opts));
    assert!(regex.matches("https://APP.EXAMPLE.COM/login", &regex_opts));
    assert!(!regex.matches("https://app.example.com/other", &regex_opts));
}

#[test]
fn an_item_with_multiple_uris_matches_any_of_them() {
    let item = VaultItem::new(
        "multi",
        "Multi",
        ItemData::Login {
            username: "u".into(),
            password: Zeroizing::new("p".into()),
            totp: Zeroizing::new(String::new()),
            uris: vec![
                LoginUri {
                    uri: "https://one.example.com/login".into(),
                    match_type: Some(3),
                },
                LoginUri {
                    uri: "https://two.example.net/login".into(),
                    match_type: Some(3),
                },
                // `never` must not make the item match its own URI.
                LoginUri {
                    uri: "https://never.example.org/".into(),
                    match_type: Some(5),
                },
            ],
        },
    );
    let opts = openwarden::MatchOptions::default();
    assert!(item.matches_page("https://one.example.com/login", &opts));
    assert!(item.matches_page("https://two.example.net/login", &opts));
    assert!(!item.matches_page("https://never.example.org/", &opts));
    assert!(!item.matches_page("https://elsewhere.example.com/login", &opts));

    // A vault returns a multi-URI item once, not once per matching URI.
    let vault = Vault {
        items: vec![item],
        folders: Vec::new(),
    };
    let hits = vault.matches_page("https://two.example.net/login", &opts);
    assert_eq!(hits.len(), 1, "a matching item must not be duplicated");
    assert_eq!(hits[0].id, "multi");
}

#[test]
fn login_uri_match_enum_maps_every_wire_value() {
    // Every wire number must reach its own enum variant, not collapse into
    // the low-value defaults; pin each one and its serde form
    // (model.rs:169-189). Wire 3 and 5 are the upper-bound regressions: they
    // are the last two values `from_wire` accepts.
    for (wire, expected) in [
        (0, openwarden::UriMatch::Domain),
        (1, openwarden::UriMatch::Host),
        (2, openwarden::UriMatch::StartsWith),
        (3, openwarden::UriMatch::Exact),
        (4, openwarden::UriMatch::RegularExpression),
        (5, openwarden::UriMatch::Never),
    ] {
        let uri = LoginUri {
            uri: "https://example.com".into(),
            match_type: Some(wire),
        };
        assert_eq!(uri.match_enum(), Some(expected), "wire {wire}");
        assert_eq!(expected.to_wire(), wire);
        let json = serde_json::to_string(&uri).unwrap();
        let restored: LoginUri = serde_json::from_str(&json).unwrap();
        assert_eq!(restored, uri, "{json}");
        assert_eq!(restored.match_enum(), Some(expected));
    }
    for unknown in [6u8, 255] {
        let uri = LoginUri {
            uri: "https://example.com".into(),
            match_type: Some(unknown),
        };
        assert_eq!(uri.match_enum(), None, "wire {unknown}");
    }
    assert_eq!(LoginUri::new("https://example.com").match_enum(), None);
}

#[test]
fn every_login_uri_joins_the_search_haystack() {
    // `VaultItem::haystacks` (model.rs:759-802) extends one Borrowed field per
    // login URI, so a token that only appears in the *third* URI is still
    // searchable. Passwords and TOTP secrets stay out of the index.
    const URIS: [&str; 3] = [
        "https://first.example.com/login",
        "https://second.example.net/login?token=SECOND_URI_TOKEN",
        "https://third.example.org/x#THIRD_URI_FRAGMENT",
    ];
    let item = VaultItem::new(
        "multi-uri-search",
        "Multi URI",
        ItemData::Login {
            username: "alice".into(),
            password: Zeroizing::new("HAYSTACK_PASSWORD_SECRET".into()),
            totp: Zeroizing::new("HAYSTACK_TOTP_SECRET".into()),
            uris: URIS.iter().map(|uri| LoginUri::new(*uri)).collect(),
        },
    );

    let fields: Vec<String> = item
        .haystacks()
        .iter()
        .map(|field| field.to_string())
        .collect();
    assert_eq!(fields.len(), 6, "name + notes + username + three URIs");
    for uri in URIS {
        assert!(
            fields.iter().any(|field| field.as_str() == uri),
            "URI missing from haystack: {uri}"
        );
    }
    assert!(fields.iter().any(|field| field == "alice"));
    // The empty notes field is still a haystack slot (it is not a URI).
    assert!(fields.iter().any(String::is_empty));
    for secret in ["HAYSTACK_PASSWORD_SECRET", "HAYSTACK_TOTP_SECRET"] {
        assert!(
            !fields.iter().any(|field| field.contains(secret)),
            "{secret}"
        );
    }

    for needle in [
        "first.example.com",
        "SECOND_URI_TOKEN",
        "third.example.org",
        "THIRD_URI_FRAGMENT",
    ] {
        assert!(
            item.matches_query(needle),
            "needle {needle:?} must be found"
        );
    }
    assert!(!item.matches_query("HAYSTACK_PASSWORD_SECRET"));
    assert!(!item.matches_query("HAYSTACK_TOTP_SECRET"));
    assert!(!item.matches_query("absent.example"));

    // The same hit survives the public view path (Vault::view -> matches_query).
    let mut vault = Vault::new();
    vault.items.push(item);
    let hits = vault.view(&Filter::All, "THIRD_URI_FRAGMENT", SortKey::NameAsc);
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].id, "multi-uri-search");
}

#[test]
fn match_options_allow_regex_reaches_both_matches_page_entry_points() {
    // `LoginUri::matches` already pins `allow_regex`; the two `matches_page`
    // wrappers (model.rs:820-823 and 1103-1123) must forward the same options
    // instead of silently using `MatchOptions::default()`.
    let item = VaultItem::new(
        "regex-page",
        "Regex Login",
        ItemData::Login {
            username: "alice".into(),
            password: Zeroizing::new("pw".into()),
            totp: Zeroizing::new(String::new()),
            uris: vec![LoginUri {
                uri: r"^https://[a-z]+\.example\.com/login$".into(),
                match_type: Some(4),
            }],
        },
    );
    let mut vault = Vault::new();
    vault.items.push(item.clone());

    let page = "https://app.example.com/login";
    let strict = openwarden::MatchOptions::default();
    assert!(!item.matches_page(page, &strict));
    assert!(vault.matches_page(page, &strict).is_empty());

    let regex = openwarden::MatchOptions {
        allow_regex: true,
        ..Default::default()
    };
    assert!(item.matches_page(page, &regex));
    let hits = vault.matches_page(page, &regex);
    assert_eq!(hits.len(), 1, "{hits:?}");
    assert_eq!(hits[0].id, "regex-page");
    // Enabling regex does not make an unrelated page match.
    assert!(!item.matches_page("https://app.example.com/other", &regex));
}
