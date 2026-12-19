use super::*;

#[test]
fn link_local_servers_are_blocked() {
    assert!(is_blocked_server_url("http://169.254.169.254"));
    assert!(is_blocked_server_url("http://169.254.1.1:8080"));
    assert!(is_blocked_server_url("http://[fe80::1]"));
    // fe80::/10 spans fe80:: through febf::; fe7f is outside the range.
    assert!(is_blocked_server_url("http://[febf::1]"));
    assert!(!is_blocked_server_url("http://[fe7f::1]"));
    assert!(is_blocked_server_url("http://[::ffff:169.254.169.254]"));
    assert!(is_blocked_server_url("http://0xa9fea9fe"));
    // Literal rules are network-free; use the pure form for DNS-looking names
    // so the deterministic test suite never performs a real lookup.
    assert!(!is_blocked_server_url_without_dns(
        "https://vault.example.com"
    ));
    assert!(!is_blocked_server_url(" http://127.0.0.1:8080".trim()));
    assert!(!is_blocked_server_url("http://192.168.1.10"));

    let mut value = config();
    value.server_url = "http://169.254.169.254".into();
    assert_eq!(validate_config(&value), Err(AuthError::BlockedServerUrl));
}

#[test]
fn link_local_ip_classification_covers_mapped_and_v6_forms() {
    assert!(is_link_local_ip("169.254.0.1".parse().unwrap()));
    assert!(is_link_local_ip("169.254.169.254".parse().unwrap()));
    assert!(!is_link_local_ip("169.255.0.1".parse().unwrap()));
    assert!(is_link_local_ip("fe80::1".parse().unwrap()));
    assert!(is_link_local_ip("febf::ffff".parse().unwrap()));
    assert!(!is_link_local_ip("fec0::1".parse().unwrap()));
    assert!(is_link_local_ip("::ffff:169.254.169.254".parse().unwrap()));
    assert!(!is_link_local_ip("::ffff:192.168.1.1".parse().unwrap()));
}

#[test]
fn known_metadata_hostnames_are_blocked_without_dns() {
    for value in [
        "http://metadata.google.internal",
        "https://metadata.google.internal/",
        "http://metadata.google.internal.:80",
        "http://METADATA.GOOGLE.INTERNAL",
        "http://metadata.goog",
        "http://metadata",
        "http://instance-data",
        "http://instance-data.ec2.internal/latest/meta-data",
    ] {
        assert!(is_blocked_server_url(value), "{value}");
        assert!(is_blocked_server_url_without_dns(value), "{value}");
    }
    // A name that merely ends with / contains the blocked name stays allowed.
    assert!(!is_blocked_server_url_without_dns(
        "https://not-metadata.google.internal"
    ));
    assert!(!is_blocked_server_url_without_dns(
        "https://metadata.google.internal.example.com"
    ));

    let mut value = config();
    value.server_url = "http://metadata.google.internal".into();
    assert_eq!(validate_config(&value), Err(AuthError::BlockedServerUrl));
}

#[test]
fn every_metadata_host_entry_is_case_and_trailing_dot_normalized() {
    // `BLOCKED_METADATA_HOSTS` (auth.rs:546-552) has five entries, and
    // `is_blocked_metadata_host` folds them with `trim_end_matches('.')` and
    // `to_ascii_lowercase()` (auth.rs:587-590). Cover all five in every
    // spelling combination so a shortened list or a dropped normalization
    // step cannot slip through unnoticed.
    const HOSTS: &[&str] = &[
        "metadata.google.internal",   // GCP
        "metadata.goog",              // GCP short alias
        "metadata",                   // GCP guest-local short name
        "instance-data",              // AWS EC2
        "instance-data.ec2.internal", // AWS EC2
    ];
    assert_eq!(HOSTS.len(), 5, "the metadata host list has five entries");
    for host in HOSTS {
        let upper = host.to_ascii_uppercase();
        let dotted = format!("{host}.");
        let upper_dotted = format!("{upper}.");
        for spelling in [(*host).to_string(), upper, dotted, upper_dotted] {
            assert!(
                super::is_blocked_metadata_host(&spelling),
                "{spelling} was not normalized by is_blocked_metadata_host"
            );
            assert!(
                is_blocked_server_url_without_dns(&format!("https://{spelling}/")),
                "the URL classifier must agree for {spelling}"
            );
        }
    }
    // Normalization must not widen the rule to names that merely contain a
    // blocked host as a suffix or prefix.
    assert!(!super::is_blocked_metadata_host("not-metadata.goog"));
    assert!(!super::is_blocked_metadata_host(
        "metadata.goog.example.com"
    ));
}

#[test]
fn wildcard_dns_aliases_with_embedded_link_local_literals_are_blocked() {
    // No DNS is needed: the address encoded in the hostname is enough.
    for value in [
        "http://169.254.169.254.nip.io",
        "https://169.254.1.1.sslip.io",
        "http://169-254-169-254.nip.io",
    ] {
        assert!(is_blocked_server_url_without_dns(value), "{value}");
    }
    assert!(!is_blocked_server_url_without_dns("https://1.1.1.1.nip.io"));
    assert!(!is_blocked_server_url_without_dns(
        "https://192.168.1.10.nip.io"
    ));

    // The public validation entry point must reach the same check, so a
    // credential-carrying config cannot bypass it by using an alias.
    for value in [
        "http://169.254.169.254.nip.io",
        "https://169.254.1.1.sslip.io",
        "http://169-254-169-254.nip.io",
    ] {
        let mut config = config();
        config.server_url = value.into();
        assert_eq!(
            validate_config(&config),
            Err(AuthError::BlockedServerUrl),
            "{value}"
        );
    }
}

#[test]
fn dns_answers_are_checked_for_link_local_addresses() {
    let public: IpAddr = "93.184.216.34".parse().unwrap();
    let lan: IpAddr = "192.168.1.10".parse().unwrap();
    let metadata: IpAddr = "169.254.169.254".parse().unwrap();
    let v6_link_local: IpAddr = "fe80::1".parse().unwrap();

    // A split-horizon / rebinding answer mixing public and link-local is
    // rejected as a whole.
    assert!(is_blocked_server_url_with(
        "https://vault.example.com",
        |_| { vec![public, metadata] }
    ));
    // IPv6 link-local answers are rejected too.
    assert!(is_blocked_server_url_with(
        "https://vault.example.com",
        |_| { vec![public, v6_link_local] }
    ));
    // Public-only or LAN answers stay allowed, as does a failed lookup.
    assert!(!is_blocked_server_url_with(
        "https://vault.example.com",
        |_| { vec![public] }
    ));
    assert!(!is_blocked_server_url_with(
        "https://vault.example.com",
        |_| { vec![lan] }
    ));
    assert!(!is_blocked_server_url_with(
        "https://vault.example.com",
        |_| { Vec::new() }
    ));

    // Literal / known-metadata hosts are classified before any resolver call.
    assert!(is_blocked_server_url_with("http://169.254.1.1", |_| {
        panic!("literal host must not trigger DNS")
    }));
    assert!(is_blocked_server_url_with(
        "http://metadata.google.internal",
        |_| panic!("metadata hostname must not trigger DNS")
    ));
}

#[test]
fn real_resolver_branch_is_exercised_with_localhost_only() {
    // `resolve_host` is the only network-touching branch of the SSRF guard
    // (auth.rs:685-690). `localhost` resolves from the local hosts file, so
    // this test needs no external DNS; loopback is deliberately allowed.
    let resolved = super::resolve_host("localhost");
    assert!(!resolved.is_empty(), "localhost must resolve locally");
    assert!(resolved.iter().any(|ip| ip.is_loopback()), "{resolved:?}");
    assert!(!is_blocked_server_url("http://localhost:8080"));

    // Link-local answers remain covered by the injected resolver, so the
    // security-relevant DNS rule is deterministic and network-free.
    let metadata: IpAddr = "169.254.169.254".parse().unwrap();
    assert!(is_blocked_server_url_with(
        "https://vault.example.com",
        |_| vec![metadata]
    ));
}

#[test]
fn unparseable_urls_never_consult_the_resolver() {
    // `Url::parse` fails before the host classifier runs (auth.rs:655-657), so
    // a resolver that panics proves no DNS path was reached. The plain
    // network-free entry point must agree and return false for the same input.
    for value in ["not a url", "://bad", "https://exa mple.com", ""] {
        assert!(
            !is_blocked_server_url_with(value, |_| {
                panic!("a URL parse failure must not consult DNS")
            }),
            "{value}"
        );
        assert!(!is_blocked_server_url_without_dns(value), "{value}");
    }
    // A parseable host still reaches the injected resolver, so the guard above
    // is about the parse branch and not a blanket "no DNS" rule.
    assert!(is_blocked_server_url_with("http://metadata", |_| {
        panic!("known metadata host must not trigger DNS")
    }));
}

#[test]
fn urls_without_a_host_fail_open_in_the_ssrf_classifier() {
    // `Url::host()` is None for cannot-be-a-base schemes (auth.rs:658-673).
    // The classifier deliberately returns false for them; the separate
    // `ServerUrls::self_hosted` validation is what rejects such URLs as a
    // server base. No DNS may be consulted on the host-less path.
    for value in [
        "mailto:alice@example.com",
        "data:text/plain,hello",
        "about:blank",
    ] {
        let parsed = url::Url::parse(value).expect("a parseable URL");
        assert_eq!(parsed.host(), None, "{value}");
        assert!(
            !is_blocked_server_url_with(value, |_| {
                panic!("a host-less URL must not consult DNS")
            }),
            "{value}"
        );
        assert!(!is_blocked_server_url_without_dns(value), "{value}");
    }
}

#[test]
fn embedded_literal_and_metadata_hosts_normalize_case_and_trailing_dot() {
    // Both literal rules (auth.rs:525-590) fold the host before matching, so
    // uppercase spellings and a trailing DNS dot cannot slip past the guard.
    for value in [
        "http://169.254.169.254.NIP.IO",
        "http://169.254.169.254.nip.io.",
        "http://169.254.169.254.NIP.IO.",
        "http://169-254-169-254.NIP.IO.",
        "https://169.254.1.1.SSLIP.IO.",
        "http://METADATA.GOOGLE.INTERNAL.",
        "http://INSTANCE-DATA.EC2.INTERNAL.",
    ] {
        assert!(is_blocked_server_url_without_dns(value), "{value}");
    }
    // Call the two classifiers directly as well: `url::Url` already folds
    // ASCII host case, so only this path proves the helper's own fold.
    assert!(super::hostname_embeds_link_local("169.254.169.254.NIP.IO."));
    assert!(super::hostname_embeds_link_local("169-254-169-254.NIP.IO."));
    assert!(super::is_blocked_metadata_host("METADATA.GOOGLE.INTERNAL."));

    // The same fold must not turn public hosts into blocked ones.
    for value in ["https://1.1.1.1.NIP.IO.", "https://vault.example.com."] {
        assert!(!is_blocked_server_url_without_dns(value), "{value}");
    }
    assert!(!super::hostname_embeds_link_local("1.1.1.1.NIP.IO."));

    // validate_config reaches the same classifier on the login path.
    let mut blocked = config();
    blocked.server_url = "http://169.254.169.254.NIP.IO.".into();
    assert_eq!(validate_config(&blocked), Err(AuthError::BlockedServerUrl));
}

#[test]
fn embedded_link_local_literals_are_detected_in_non_leading_and_hyphenated_labels() {
    // `hostname_embeds_link_local` scans every four-label window and every
    // hyphenated label (auth.rs:592-646), not only the leading labels. A
    // wildcard-DNS alias may prefix the literal or put it in the middle of the
    // name, so those spellings must still be blocked without DNS.
    for value in [
        "http://prefix.169.254.169.254.nip.io",
        "https://a.b.169.254.1.1.sslip.io",
        "http://sub.169-254-169-254.nip.io",
        "https://svc.169-254-1-1.example.com",
    ] {
        assert!(is_blocked_server_url_without_dns(value), "{value}");
    }
    // Pin the classifier directly as well: `url::Url` only lowercases/folds
    // the host, it does not move the literal into a leading label.
    assert!(super::hostname_embeds_link_local(
        "prefix.169.254.169.254.nip.io"
    ));
    assert!(super::hostname_embeds_link_local(
        "sub.169-254-169-254.nip.io"
    ));

    // A non-link-local literal in the same positions stays allowed.
    for value in [
        "https://prefix.1.1.1.1.nip.io",
        "https://sub.192-168-1-10.nip.io",
    ] {
        assert!(!is_blocked_server_url_without_dns(value), "{value}");
    }

    // The public validation entry point reaches the same non-leading check.
    let mut blocked = config();
    blocked.server_url = "http://prefix.169.254.169.254.nip.io".into();
    assert_eq!(validate_config(&blocked), Err(AuthError::BlockedServerUrl));
}

#[test]
fn resolve_host_failure_fails_open_to_an_empty_vector_without_dns() {
    // `resolve_host` (auth.rs:685-690) returns an empty vector when
    // `to_socket_addrs` fails. Injecting a failing resolver is impossible from
    // this module (no seam), and relying on an unresolvable public name would
    // make the test depend on real DNS. An interior NUL is rejected while the
    // `&str` is converted to a C string, i.e. before any resolver call, so the
    // error arm is exercised deterministically and offline.
    let malformed = "not\0a-host.example.com";
    assert!(super::resolve_host(malformed).is_empty());

    // Fail-open semantics: an empty answer contains no link-local address, so
    // the classifier does not block the URL. The injected-resolver path pins
    // the same policy a real lookup would use after this empty vector.
    assert!(!is_blocked_server_url_with(
        "https://vault.example.com",
        |_| Vec::new()
    ));
    assert!(!is_blocked_server_url_without_dns(
        "https://vault.example.com"
    ));
    // A non-empty link-local answer still blocks, so the assertions above are
    // about the empty-answer policy rather than a disabled SSRF guard.
    let link_local: IpAddr = "169.254.169.254".parse().unwrap();
    assert!(is_blocked_server_url_with(
        "https://vault.example.com",
        |_| vec![link_local]
    ));
}

#[test]
fn blocked_server_url_status_message_covers_metadata_ips_and_hosts() {
    // The guard rejects link-local literals, known metadata hosts, wildcard-DNS
    // names with an embedded metadata literal and the non-link-local Alibaba
    // endpoint. The status bar must not claim that only link-local addresses
    // were rejected.
    let status = "サーバー URL が link-local またはメタデータアドレスを指しています";
    for url in [
        "https://169.254.169.254",
        "https://[fe80::1]",
        "https://100.100.100.200",
        "https://metadata.google.internal",
        "https://169.254.169.254.nip.io",
    ] {
        let mut value = config();
        value.server_url = url.into();
        let error = validate_config(&value).expect_err("the URL must be blocked");
        assert_eq!(error, AuthError::BlockedServerUrl, "{url}");
        assert_eq!(error.status_message(), status, "{url}");
    }
    // An ordinary server URL still validates without any blocked status.
    assert_eq!(validate_config(&config()), Ok(()));
}

#[test]
fn ipv4_mapped_ipv6_link_local_dns_answers_are_blocked() {
    // `is_link_local_ip` (auth.rs:554-585) unwraps `::ffff:a.b.c.d` before the
    // fe80::/10 check. A DNS answer in that mapped form must block a name just
    // like a native 169.254.* answer, including when mixed with a public A
    // record (split-horizon / rebinding).
    let mapped_metadata: IpAddr = "::ffff:169.254.169.254".parse().unwrap();
    let mapped_lan: IpAddr = "::ffff:192.168.1.10".parse().unwrap();
    let public: IpAddr = "93.184.216.34".parse().unwrap();

    assert!(is_link_local_ip(mapped_metadata));
    assert!(!is_link_local_ip(mapped_lan));
    assert!(is_blocked_server_url_with(
        "https://vault.example.com",
        |_| vec![public, mapped_metadata]
    ));
    assert!(is_blocked_server_url_with(
        "https://vault.example.com",
        |_| vec![mapped_metadata]
    ));
    // A mapped private-LAN address is not link-local, so the same name stays
    // allowed -- the filter is not a blanket "block every mapped address".
    assert!(!is_blocked_server_url_with(
        "https://vault.example.com",
        |_| vec![public, mapped_lan]
    ));

    // The bracketed literal form takes the Ipv6 host arm of the classifier.
    assert!(is_blocked_server_url_without_dns(
        "https://[::ffff:169.254.169.254]"
    ));
    assert!(!is_blocked_server_url_without_dns(
        "https://[::ffff:192.168.1.10]"
    ));
}

#[test]
fn userinfo_does_not_hide_a_blocked_host_from_the_ssrf_classifier() {
    // The classifier matches on `url.host()` / `url.host_str()` (auth.rs:658-
    // 673), which exclude userinfo. Credentials in a URL must therefore not
    // change the literal, metadata-host, wildcard-alias or DNS-answer result.
    for value in [
        "https://user:pass@169.254.169.254/latest/meta-data",
        "https://user:pass@[fe80::1]/",
        "https://user:pass@[::ffff:169.254.1.1]/",
        "https://user:pass@metadata.google.internal/latest",
        "https://user:pass@169.254.169.254.nip.io",
    ] {
        assert!(
            is_blocked_server_url_without_dns(value),
            "userinfo must not hide the blocked host: {value}"
        );
        let mut invalid = config();
        invalid.server_url = value.to_string();
        assert_eq!(
            validate_config(&invalid),
            Err(AuthError::BlockedServerUrl),
            "{value}"
        );
    }

    // A public host with userinfo stays allowed without DNS and with a public
    // answer; only a link-local answer in the injected resolver blocks it.
    const PUBLIC: &str = "https://user:pass@vault.example.com/login";
    assert!(!is_blocked_server_url_without_dns(PUBLIC));
    let public: IpAddr = "93.184.216.34".parse().unwrap();
    let metadata: IpAddr = "169.254.169.254".parse().unwrap();
    assert!(!is_blocked_server_url_with(PUBLIC, |_| vec![public]));
    assert!(is_blocked_server_url_with(PUBLIC, |_| vec![
        public, metadata
    ]));
}

#[test]
fn nondecimal_and_ipv6_embedded_link_local_literals_are_a_known_constraint() {
    // Documented limit of `hostname_embeds_link_local` (auth.rs:592-646):
    // only dotted/hyphenated *decimal* IPv4 quads are decoded there. A bare
    // non-decimal literal used as the WHOLE host is still normalized by
    // `url::Url`'s WHATWG IPv4 parser before the classifier sees it, so every
    // spelling of 169.254.169.254 below stays blocked offline.
    for whole_host in [
        "http://169.254.169.254",     // decimal control
        "http://0xa9fea9fe",          // hexadecimal integer
        "http://0251.0376.0251.0376", // octal dotted quad (0251=169, 0376=254)
        "http://2852039166",          // 32-bit decimal integer
    ] {
        assert!(
            is_blocked_server_url_without_dns(whole_host),
            "whole-host spelling must be blocked: {whole_host}"
        );
        // A literal Ipv4 host never reaches the resolver, so the network-capable
        // form must agree without any DNS.
        assert!(
            is_blocked_server_url(whole_host),
            "network-capable classifier must agree: {whole_host}"
        );
        // Pin the premise: `url::Url` really normalized the literal to the
        // link-local IPv4 address rather than leaving a DNS name to look up.
        assert_eq!(
            url::Url::parse(whole_host).unwrap().host(),
            Some(url::Host::Ipv4(std::net::Ipv4Addr::new(169, 254, 169, 254))),
            "{whole_host}"
        );
    }

    // The same spellings embedded in a wildcard-DNS name are invisible to the
    // network-free classifier and to `validate_config`'s SSRF check. Pin the
    // constraint so it is reviewed rather than rediscovered.
    let metadata: IpAddr = "169.254.169.254".parse().unwrap();
    for alias in [
        "http://0xa9fea9fe.nip.io",
        "http://0251.0376.0251.0376.nip.io",
        "http://2852039166.nip.io",
        "http://fe80--1.sslip.io",
        "http://fe80-0-0-0-0-0-0-1.nip.io",
    ] {
        assert!(
            !is_blocked_server_url_without_dns(alias),
            "documented classifier limit: {alias}"
        );
        // The resolver-backed form still closes the gap whenever DNS is
        // available: a link-local answer rejects the whole name.
        assert!(
            is_blocked_server_url_with(alias, |_| vec![metadata]),
            "resolver path must still block {alias}"
        );
    }

    // Control: the decimal form the classifier does understand is blocked
    // without any lookup, so the assertions above are about the spelling and
    // not about a disabled wildcard-alias rule.
    assert!(is_blocked_server_url_without_dns(
        "http://169.254.169.254.nip.io"
    ));
}

#[test]
fn ipv4_compatible_ipv6_link_local_is_detected() {
    use std::net::{Ipv4Addr, Ipv6Addr};

    // `::a9fe:a9fe` is the IPv4-COMPATIBLE (`::a.b.c.d`) spelling of the
    // link-local address 169.254.169.254. It is a different form from the
    // IPv4-MAPPED `::ffff:a9fe:a9fe`, which the guard already blocks.
    let compatible: Ipv6Addr = "::a9fe:a9fe".parse().unwrap();
    // Rust's stable API has no `to_ipv4_compatible`; check the trailing
    // 32 bits directly to pin the same premise.
    let octets = compatible.octets();
    assert_eq!(
        Ipv4Addr::new(octets[12], octets[13], octets[14], octets[15]),
        Ipv4Addr::new(169, 254, 169, 254),
        "premise: compatible form of the link-local address"
    );
    assert_eq!(
        compatible.to_ipv4_mapped(),
        None,
        "premise: not an IPv4-mapped address"
    );

    // IPv4-compatible forms are unwrapped via to_ipv4() and detected.
    assert!(is_link_local_ip(IpAddr::V6(compatible)));
    assert!(is_blocked_server_url_without_dns("http://[::a9fe:a9fe]"));
    // The bracketed URL really does reach the classifier as an Ipv6 host, so
    // the assertion above is about the compatible-form blind spot and not
    // about a parse failure that never inspected the address.
    match url::Url::parse("http://[::a9fe:a9fe]").unwrap().host() {
        Some(url::Host::Ipv6(host)) => assert_eq!(host, compatible),
        other => panic!("expected a bracketed IPv6 host, got {other:?}"),
    }

    // Control: the mapped spelling of the same address is also blocked.
    assert!(is_link_local_ip("::ffff:169.254.169.254".parse().unwrap()));
    assert!(is_blocked_server_url_without_dns(
        "http://[::ffff:a9fe:a9fe]"
    ));
    assert!(!is_link_local_ip("::c0a8:010a".parse().unwrap()));
}

#[test]
fn injected_resolver_receives_only_the_parsed_host_name() {
    // `is_blocked_server_url_with` (auth.rs:648-674) passes `url.host_str()`
    // to the resolver, not the raw URL: userinfo, an explicit port, the path,
    // the query and ASCII host case must not reach DNS. Capture the argument
    // so the seam's contract is checked rather than only its boolean result.
    let seen = std::cell::RefCell::new(Vec::new());
    for value in [
        "https://vault.example.com:8443/path?token=x",
        "https://user:pass@VAULT.EXAMPLE.COM/login",
    ] {
        seen.borrow_mut().clear();
        let blocked = is_blocked_server_url_with(value, |host| {
            seen.borrow_mut().push(host.to_string());
            Vec::new()
        });
        assert!(!blocked, "{value}");
        let hosts = seen.borrow();
        assert_eq!(hosts.len(), 1, "{value}: {hosts:?}");
        assert_eq!(hosts[0], "vault.example.com", "{value}: {hosts:?}");
    }

    // A literal host is classified before the resolver is consulted at all.
    // A resolver that panics proves this branch never reaches DNS.
    assert!(is_blocked_server_url_with("http://169.254.1.1", |_| {
        panic!("a literal host must not consult DNS")
    }));
}

#[test]
fn link_local_urls_with_unicode_internal_whitespace_are_blocked() {
    // Unicode whitespace in the path, query or userinfo is percent-encoded by
    // `Url::parse` and never moves the host out of a link-local range. Both the
    // network-capable classifier (literal / metadata hosts need no DNS here)
    // and the offline subset used by `validate_config` must reject these.
    for value in [
        "http://169.254.169.254/\u{3000}latest/meta-data",
        "http://169.254.169.254/latest?q=\u{3000}value",
        "http://user\u{3000}pass@169.254.169.254/",
        "http://[fe80::1]/\u{3000}path",
        "http://metadata.google.internal/\u{3000}latest",
    ] {
        assert!(is_blocked_server_url(value), "{value:?}");
        assert!(is_blocked_server_url_without_dns(value), "{value:?}");

        let mut config = config();
        config.server_url = value.into();
        assert_eq!(
            validate_config(&config),
            Err(AuthError::BlockedServerUrl),
            "{value:?}"
        );
    }
}

#[test]
fn padded_link_local_urls_are_blocked_after_the_caller_trims_them() {
    // `validate_config` and `authenticate_inner` both pass
    // `server_url.trim()` to the classifier (auth.rs:755,1126), so Rust's
    // Unicode-aware trim removes U+3000 padding before `Url::parse` sees it.
    // Padding must never let a metadata endpoint through validation.
    for padded in [
        " \thttp://169.254.169.254\u{3000}",
        "\u{3000}http://[fe80::1]\t",
        "  http://metadata.google.internal  ",
    ] {
        let trimmed = padded.trim();
        assert!(is_blocked_server_url(trimmed), "{padded:?}");
        assert!(is_blocked_server_url_without_dns(trimmed), "{padded:?}");

        let mut config = config();
        config.server_url = padded.into();
        assert_eq!(
            validate_config(&config),
            Err(AuthError::BlockedServerUrl),
            "{padded:?}"
        );
    }
}

#[test]
fn non_link_local_metadata_ip_is_blocked_in_every_classifier_path() {
    // Alibaba's metadata endpoint uses an address outside link-local ranges.
    // The literal, wildcard-DNS and resolver paths must all reject it.
    let metadata: IpAddr = "100.100.100.200".parse().unwrap();
    assert!(!is_link_local_ip(metadata), "premise: not link-local");
    assert!(super::is_blocked_metadata_ip(metadata));

    for value in [
        "http://100.100.100.200",
        "https://100.100.100.200/latest/meta-data",
        "http://100.100.100.200.nip.io",
        "http://100-100-100-200.nip.io",
    ] {
        assert!(is_blocked_server_url_without_dns(value), "{value}");
        assert!(is_blocked_server_url(value), "{value}");
        let mut config = config();
        config.server_url = value.into();
        assert_eq!(validate_config(&config), Err(AuthError::BlockedServerUrl));
    }
    // A DNS name resolving to the metadata IP is refused as a whole.
    assert!(is_blocked_server_url_with(
        "https://vault.example.com",
        |_| { vec![metadata] }
    ));

    // A neighbouring address stays allowed: the guard is not a blanket block
    // of the surrounding range.
    let neighbour: IpAddr = "100.100.100.201".parse().unwrap();
    assert!(!is_blocked_server_url_without_dns("http://100.100.100.201"));
    assert!(!is_blocked_server_url_with(
        "https://vault.example.com",
        |_| { vec![neighbour] }
    ));
    let mut allowed = config();
    allowed.server_url = "https://100.100.100.201".into();
    assert_eq!(validate_config(&allowed), Ok(()));
}

#[test]
fn ipv4_mapped_non_link_local_metadata_ip_is_blocked() {
    // The Alibaba endpoint is outside link-local ranges, so only the explicit
    // BLOCKED_METADATA_IPS entry can reject it. Its IPv4-mapped IPv6 spelling
    // must be unwrapped to IPv4 before that lookup: `is_link_local_ip` alone
    // does not cover a non-link-local address, and an `IpAddr::V6` never
    // compares equal to the IPv4 entry in the list.
    let mapped: IpAddr = "::ffff:100.100.100.200".parse().unwrap();
    assert!(!is_link_local_ip(mapped), "premise: not link-local");
    assert!(super::is_blocked_metadata_ip(mapped));

    for value in [
        "http://[::ffff:100.100.100.200]",
        "https://[::ffff:100.100.100.200]/latest/meta-data",
    ] {
        assert!(is_blocked_server_url_without_dns(value), "{value}");
        assert!(is_blocked_server_url(value), "{value}");
        let mut invalid = config();
        invalid.server_url = value.into();
        assert_eq!(
            validate_config(&invalid),
            Err(AuthError::BlockedServerUrl),
            "{value}"
        );
    }
    // A DNS answer in mapped form is rejected as a whole too.
    assert!(is_blocked_server_url_with(
        "https://vault.example.com",
        |_| vec![mapped]
    ));
    // A neighbouring mapped address is not metadata and stays allowed.
    let neighbour: IpAddr = "::ffff:100.100.100.201".parse().unwrap();
    assert!(!super::is_blocked_metadata_ip(neighbour));
    assert!(!is_blocked_server_url_without_dns(
        "http://[::ffff:100.100.100.201]"
    ));
}

#[test]
fn ipv4_compatible_metadata_addresses_are_detected_in_every_path() {
    use std::net::Ipv4Addr;

    // `::a.b.c.d` (IPv4-compatible) is distinct from `::ffff:a.b.c.d`
    // (IPv4-mapped). The guard unwraps both forms via to_ipv4(), so the
    // link-local and non-link-local metadata addresses are detected in
    // compatible form on the literal, DNS-answer and classifier paths.
    for compatible in [
        "::a9fe:a9fe".parse::<IpAddr>().unwrap(), // 169.254.169.254
        "::6464:64c8".parse::<IpAddr>().unwrap(), // 100.100.100.200
    ] {
        let IpAddr::V6(v6) = compatible else {
            panic!("premise: a compatible IPv6 literal")
        };
        assert_eq!(v6.to_ipv4_mapped(), None, "{compatible}");
        let octets = v6.octets();
        let embedded = Ipv4Addr::new(octets[12], octets[13], octets[14], octets[15]);
        assert!(
            super::is_blocked_metadata_ip(IpAddr::V4(embedded)),
            "premise: the trailing 32 bits are a metadata address: {embedded}"
        );
        assert_eq!(
            is_link_local_ip(compatible),
            embedded.octets()[0] == 169 && embedded.octets()[1] == 254,
            "{compatible}"
        );
        assert!(super::is_blocked_metadata_ip(compatible), "{compatible}");
        assert!(
            is_blocked_server_url_with(&format!("http://[{compatible}]"), |_| Vec::new()),
            "{compatible}"
        );
        assert!(
            is_blocked_server_url_with("http://vault.example.com", |_| vec![compatible]),
            "{compatible}"
        );
    }

    // Control: the IPv4-mapped spelling of the same addresses is blocked on
    // both the literal and the resolver path.
    for mapped in ["::ffff:169.254.169.254", "::ffff:100.100.100.200"] {
        let ip: IpAddr = mapped.parse().unwrap();
        assert!(super::is_blocked_metadata_ip(ip), "{mapped}");
        assert!(
            is_blocked_server_url_with(&format!("http://[{mapped}]"), |_| Vec::new()),
            "{mapped}"
        );
        assert!(
            is_blocked_server_url_with("http://vault.example.com", |_| vec![ip]),
            "{mapped}"
        );
    }
}

#[test]
fn blocked_server_url_is_returned_by_authenticate_with_timeout() {
    // `authenticate_with_timeout` validates the clamped copy before starting
    // the watchdog race (auth.rs:998-1007), so a link-local URL fails
    // deterministically: no DNS lookup, no network and no timeout wait.
    let mut blocked = config();
    blocked.server_url = "http://169.254.169.254".into();
    assert_eq!(validate_config(&blocked), Err(AuthError::BlockedServerUrl));

    let error = smol::block_on(authenticate_with_timeout(
        &blocked,
        "device",
        std::time::Duration::ZERO,
    ))
    .err();
    assert_eq!(error.as_ref(), Some(&AuthError::BlockedServerUrl));
    // Even with a zero-length budget the validation failure wins the race: a
    // blocked URL must not be misreported as a timeout.
    assert_ne!(error.as_ref(), Some(&AuthError::Timeout));
    assert_eq!(
        error
            .expect("the blocked URL must carry an error")
            .message(),
        "サーバー URL が link-local アドレスを指しています"
    );
}

#[test]
fn aws_ipv6_imds_and_nat64_metadata_addresses_are_blocked() {
    // AWS EC2 IPv6 IMDS endpoint (fd00:ec2::254) and RFC 6052 well-known
    // NAT64 prefix embedding link-local or Alibaba metadata IPv4 addresses.
    for blocked in [
        "https://[fd00:ec2::254]",
        "https://[fd00:ec2::254]/latest/meta-data/",
        "https://[64:ff9b::169.254.169.254]",
        "https://[64:ff9b::a9fe:a9fe]",
        "https://[64:ff9b::100.100.100.200]",
    ] {
        assert!(
            is_blocked_server_url_without_dns(blocked),
            "expected metadata URL to be blocked: {blocked}"
        );
        let mut cfg = config();
        cfg.server_url = blocked.to_string();
        assert_eq!(
            validate_config(&cfg),
            Err(AuthError::BlockedServerUrl),
            "validate_config must block {blocked}"
        );
    }

    // DNS AAAA answers pointing at AWS IPv6 IMDS or NAT64-embedded metadata
    // addresses must also be blocked.
    for addr in [
        "fd00:ec2::254",
        "64:ff9b::169.254.169.254",
        "64:ff9b::100.100.100.200",
    ] {
        let parsed: IpAddr = addr.parse().unwrap();
        assert!(
            is_blocked_server_url_with("https://vault.example.com", |_| vec![parsed]),
            "DNS AAAA answer {addr} must be blocked"
        );
    }

    // Ordinary ULA addresses and NAT64-embedded public IPv4 addresses stay
    // allowed for self-hosted Vaultwarden deployments.
    for allowed in [
        "https://[fd00:1::1]",
        "https://[64:ff9b::192.0.2.1]",
        "https://[64:ff9b::10.0.0.1]",
    ] {
        assert!(
            !is_blocked_server_url_without_dns(allowed),
            "expected non-metadata IPv6 URL to stay allowed: {allowed}"
        );
    }
}
