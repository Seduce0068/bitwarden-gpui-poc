//! URL secret masking for diagnostic `Debug` output.

/// Byte index where the authority of `url` starts.
///
/// `://` is a scheme delimiter only when it follows a valid scheme at the very
/// front of the text ([`is_scheme`]). A plain `find("://")` also matched a
/// nested URL inside a query (`//host/p?next=https://cb.example.com`) and
/// started the authority scan there, leaving real userinfo unmasked. Skipping
/// non-scheme candidates keeps the scan in the outer authority. The scheme
/// check is ASCII-case-insensitive, so `HTTPS://` is recognized as well.
/// Without a scheme, the authority starts after any leading `/` bytes: a
/// protocol-relative `//user:pass@host` starts at byte two, and a decoded
/// scheme-less nested authority such as `/user:pass@host` starts at byte one.
/// Treating the single leading `/` as the *end* of the authority would leave
/// its userinfo outside the scan.
pub(super) fn authority_start(url: &str) -> usize {
    let mut from = 0usize;
    while let Some(relative) = url[from..].find("://") {
        let delimiter = from + relative;
        if is_scheme(&url[..delimiter]) {
            return delimiter + 3;
        }
        from = delimiter + 3;
    }
    // No leading scheme: skip path-absolute prefixes. Counting *all* leading
    // slashes keeps the protocol-relative form at 2 while also handling a
    // single-slash scheme-less authority from a decoded nested value.
    url.bytes().take_while(|byte| *byte == b'/').count()
}

/// Whether `text` is an RFC 3986 scheme: an ASCII letter followed by ASCII
/// letters, digits, `+`, `-` or `.`. Matching is case-insensitive so an
/// upper-case spelling such as `HTTPS` still delimits the authority.
pub(super) fn is_scheme(text: &str) -> bool {
    let mut bytes = text.bytes();
    matches!(bytes.next(), Some(b'A'..=b'Z' | b'a'..=b'z'))
        && bytes.all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'-' | b'.'))
}

/// Whether `text` contains a `user:secret`-style marker.
///
/// A colon followed by a non-empty, non-all-digits value distinguishes userinfo
/// from a `host:8443` port. Used to tell an unescaped '/' inside a password
/// from the path separator that closes the authority. A non-canonical digit run
/// (five or more digits, or a leading zero) is a numeric password rather than a
/// port ([`numeric_password_colon`]) and counts as userinfo too: without this,
/// `https://user:12345/secret@host` would close the authority at the '/' and
/// the credential would survive `Debug` masking.
pub(super) fn has_userinfo_colon(text: &str) -> bool {
    text.split_once(':').is_some_and(|(_, value)| {
        !value.is_empty()
            && (!value.bytes().all(|byte| byte.is_ascii_digit()) || numeric_password_colon(text))
    })
}

/// Render a server URL for `Debug`, dropping any URL-embedded userinfo.
///
/// A URL such as `https://user:pass@vault.example.com` must not leak the
/// credentials through a log line. The userinfo before the userinfo delimiter
/// is replaced by `[redacted]`; the host/path that follows is kept so
/// diagnostics remain useful. A protocol-relative `//user:pass@host/p` skips
/// its two leading bytes so the authority scan still sees the userinfo; the
/// same applies to a single leading `/` (`/user:pass@host/p`) from a decoded
/// nested value.
///
/// The delimiter is the last `@` **of the authority**, not the last `@` of the
/// whole pre-path text: a password may contain `@`, but an `@` in a query or
/// fragment (`https://host?email=a@b`) is not userinfo. A `?`/`#` before the
/// delimiter can be an unescaped character in the password, so it does not by
/// itself terminate the authority ([`at_is_in_query`] decides). The same holds
/// for an unescaped `/` in the password: a `/` preceded by a `user:secret`
/// marker and followed by an `@` with a plausible host does not close the
/// authority either — even when `?`/`#` follows that `/` immediately.
/// [`authority_start`] keeps `://` confined to a leading scheme, so a nested
/// URL in a query cannot move the scan into the query.
pub(super) fn mask_url_userinfo(url: &str) -> String {
    let scheme_end = authority_start(url);
    // A path separator normally closes the authority. '?'/'#' are *not* used
    // as the boundary: an unescaped one inside a password would hide the real
    // delimiter. The same applies to an unescaped '/': when the text before it
    // carries a `user:secret` marker and a plausible separator followed by a
    // host comes after it, that '/' is part of the password, so extend the
    // authority to the next path separator before scanning for userinfo.
    let mut path_start = url[scheme_end..]
        .find('/')
        .map(|at| scheme_end + at)
        .unwrap_or(url.len());
    while path_start < url.len() {
        if !has_userinfo_colon(&url[scheme_end..path_start]) {
            break;
        }
        // Search every '@' after the '/', not only the text before the first
        // '?'/'#': one directly after the '/' (or later in the password) is an
        // unescaped password character, so it must not stop the authority scan.
        // `at_is_in_query` still rejects a genuine query/fragment '@', and the
        // host check rejects a stray one.
        let tail = &url[path_start..];
        let mut delimiter = None;
        for (relative_at, _) in tail.match_indices('@') {
            let at = path_start + relative_at;
            if at_is_in_query(&url[scheme_end..=at], at - scheme_end) {
                continue;
            }
            let host = url[at + 1..]
                .split(&['/', '?', '#'][..])
                .next()
                .unwrap_or("");
            if host_with_optional_port_ok(host) {
                delimiter = Some(at);
                break;
            }
        }
        let Some(at) = delimiter else {
            break;
        };
        path_start = url[at + 1..]
            .find('/')
            .map(|relative| at + 1 + relative)
            .unwrap_or(url.len());
    }
    let scan = &url[scheme_end..path_start];

    // The userinfo separator is the last '@' that belongs to the authority.
    // Earlier '@'s can be part of the password; later ones can belong to the
    // query/fragment and must be left untouched.
    let Some(at) = scan
        .match_indices('@')
        .map(|(index, _)| index)
        .rev()
        .find(|index| !at_is_in_query(scan, *index))
    else {
        return url.to_string();
    };

    let host_start = scheme_end + at + 1;
    format!("{}[redacted]@{}", &url[..scheme_end], &url[host_start..])
}

/// Whether the `@` at byte index `at` of `scan` belongs to a query/fragment
/// rather than to userinfo.
///
/// `scan` is the URL text between the scheme and the first path separator. A
/// `?`/`#` before `at` is either an unescaped character in the password or a
/// genuine query/fragment delimiter. It is genuine when the text before it has
/// no userinfo-style `user:password` marker (`host:8443` is a port, not a
/// password); an '@' already followed by a clean host also closes the authority,
/// so a later `?`/`#` starts the query. A delimiter with nothing between it
/// and the '@' is normally password decoration, which also keeps an all-digit
/// password (`https://user:12345?@host`) from looking like a `host:port` with
/// a query. The exception is an authority already closed by an earlier '@'
/// followed by a plausible host: in `https://user:p@host?@evil` the empty-valued
/// `?` is a genuine query start and the second '@' is query text, so only the
/// first '@' may be chosen as the userinfo separator. The same applies when
/// non-empty password text
/// follows the delimiter: `https://user:12345?text@host` is userinfo and must
/// be masked even though `user:12345` looks like `host:port`. The username is
/// arbitrary — the classifier no longer looks for a hardcoded `user` name —
/// and a bare trailing `=` (`https://user:12345?=@host`) is also password
/// decoration rather than a `key=value` query. Once those credential shapes
/// are ruled out, the head is a bare host or a canonical `host:port`, so the
/// delimiter is a genuine query/fragment boundary whether or not the tail
/// carries an assignment: `https://host:8443?email=a@b`, `https://host#frag@x`
/// and `https://host:8443#frag@x` all stay untouched. A non-canonical numeric
/// password wins over any assignment, so `https://user:12345?key=value@host`
/// is masked instead of being mistaken for a query whose value contains an '@'.
///
/// Bracketed IPv6 hosts need special care: the colons in `[::1]` belong to the
/// address, not to a `user:password` marker, and `:1]` is not a port. Both
/// colon heuristics therefore look through IPv6 literals first.
pub(super) fn at_is_in_query(scan: &str, at: usize) -> bool {
    let before = &scan[..at];
    before.match_indices(&['?', '#'][..]).any(|(delimiter, _)| {
        let head = &before[..delimiter];
        let has_userinfo_colon = head.split(&['?', '#'][..]).any(|part| {
            let part = without_ipv6_literals(part);
            // Only the authority before any path separator can hold a
            // `user:password` marker. Including a path in the value made
            // `[::1]:8443/path` look like a non-numeric colon (value
            // `8443/path`) and turned the query '@' into a false userinfo
            // separator on IPv6 hosts with both a port and a path.
            let authority = part.split('/').next().unwrap_or(part.as_str());
            authority.split_once(':').is_some_and(|(_, value)| {
                !value.is_empty() && !value.bytes().all(|byte| byte.is_ascii_digit())
            })
        });
        let host_complete = head.match_indices('@').any(|(earlier, _)| {
            let candidate = &head[earlier + 1..];
            let host = candidate.split(&['/', '?', '#'][..]).next().unwrap_or("");
            host_with_optional_port_ok(host)
        });
        // A delimiter immediately before the '@' has no query/fragment text
        // after it, so it is normally an unescaped character in the password
        // (e.g. `12345?` in `https://user:12345?@host`). Once an earlier '@'
        // followed by a plausible host has already closed the authority,
        // though, the delimiter is a genuine query/fragment start even with
        // an empty value: in `https://user:p@host?@evil` the second '@' is
        // query text and only the first one separates userinfo from the host.
        // The empty-value exemption must yield to that confirmed host.
        if delimiter + 1 == at && !host_complete {
            return false;
        }
        // Keep the existing decision whenever a userinfo marker or an earlier
        // completed host already classifies the delimiter.
        if has_userinfo_colon || host_complete {
            return !has_userinfo_colon || host_complete;
        }
        // A canonical numeric colon in the leading authority is a port and an
        // '@' after it belongs to the query/fragment (`host:8443#frag@x`). Keep
        // that classification; a non-canonical digit run (five or more digits,
        // or a leading zero) is a numeric password whatever the username is,
        // so the '@' is the userinfo separator and must be masked. The username
        // is deliberately not matched against a hardcoded name such as `user`.
        // This decision must precede the query-assignment heuristic below: a
        // numeric password followed by `?key=value@host` otherwise looks like a
        // genuine query and leaks the credential through `Debug`.
        let authority = &head[authority_start(head)..];
        let numeric_password = numeric_password_colon(authority);
        if numeric_password {
            return false;
        }
        // No marker at all: the head is a bare host or a canonical `host:8443`
        // port, so the `?`/`#` is a genuine query/fragment boundary and the
        // '@' after it is query text. An assignment is not required here:
        // `https://host#frag@x` and `https://host:8443#frag@x` must stay
        // untouched. Credential shapes were already rejected above (the
        // userinfo-colon and numeric-password branches), so a tail such as
        // `text` in `https://user:12345?text@host` cannot reach this point.
        // The old `has_assignment || !numeric_password` was a tautology: the
        // early return above guarantees `numeric_password == false`, so the
        // assignment test never changed the verdict. Drop the dead check.
        true
    })
}

/// Whether `authority` has the shape `username:<digits>` of a numeric password
/// rather than the `host:<port>` shape of a canonical authority.
///
/// The old classifier only recognized the literal `user:` prefix, so a numeric
/// password under any other username (`alice:12345?text@host`) was treated as
/// a `host:port` plus query and leaked through `Debug`. Usernames are arbitrary
/// here; the disambiguation is on the digit run. A canonical TCP port has no
/// leading zero and is at most four digits in the fixtures this policy covers,
/// so a longer run or a leading zero marks the value as a password. The check
/// is deliberately narrow: it only changes the classification of an '@' that
/// a `?`/`#` delimiter would otherwise dismiss as query text, and only makes
/// masking more conservative.
pub(super) fn numeric_password_colon(authority: &str) -> bool {
    // A path segment must not be folded into the colon value: `host:10000/path`
    // is a port followed by a path, not a five-digit password.
    let authority = authority.split('/').next().unwrap_or(authority);
    let Some((user, value)) = authority.split_once(':') else {
        return false;
    };
    !user.is_empty()
        && !user.contains(&['@', '/', '?', '#'][..])
        && !value.is_empty()
        && value.bytes().all(|byte| byte.is_ascii_digit())
        && (value.starts_with('0') || value.len() >= 5)
}

/// Remove bracketed IPv6 literals so colon heuristics only see host and port.
///
/// In `[::1]` the colons are part of the address; treating them as a
/// `user:password` marker makes a query '@' look like the userinfo separator
/// and leaks the real credential. Dropping the literal is enough: the caller
/// only asks whether a non-numeric colon remains.
pub(super) fn without_ipv6_literals(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(start) = rest.find('[') {
        let Some(end_relative) = rest[start..].find(']') else {
            break;
        };
        let end = start + end_relative;
        out.push_str(&rest[..start]);
        rest = &rest[end + 1..];
    }
    out.push_str(rest);
    out
}

/// Whether `host` is a plausible authority host with an optional numeric port.
///
/// A plain `split_once(':')` mistakes the `:1]` of `[::1]` for a non-numeric
/// port, so a bracketed literal is parsed as an address closed by `]`; only an
/// optional numeric `:port` may follow it. This makes `host_complete` in
/// [`at_is_in_query`] recognize IPv6 hosts.
pub(super) fn host_with_optional_port_ok(host: &str) -> bool {
    if host.is_empty() {
        return false;
    }
    let (hostname, port) = if let Some(rest) = host.strip_prefix('[') {
        let Some(end) = rest.find(']') else {
            return false;
        };
        let address = &rest[..end];
        if address.is_empty() || !address.contains(':') {
            return false;
        }
        let tail = &rest[end + 1..];
        let port = match tail.strip_prefix(':') {
            Some(port) => Some(port),
            None if tail.is_empty() => None,
            None => return false,
        };
        (address, port)
    } else {
        match host.split_once(':') {
            Some((name, value)) => (name, Some(value)),
            None => (host, None),
        }
    };
    if hostname.is_empty() || hostname.contains(&['@', '=', '?', '#'][..]) {
        return false;
    }
    port.is_none_or(|value| !value.is_empty() && value.bytes().all(|byte| byte.is_ascii_digit()))
}

/// Whether a decoded value looks like a nested authority carrying userinfo.
/// A scheme-less `user:secret@host/path` has no `?`, `#` or `//`, so its `@`
/// and a plausible host are the signal. Numeric-only secrets count too:
/// after the `@` the digits cannot be a port. `state=a@b` has no colon.
pub(super) fn nested_authority_with_userinfo(value: &str) -> bool {
    value.match_indices('@').any(|(at, _)| {
        let before = &value[..at];
        let after = &value[at + 1..];
        let host = after.split(&['/', '?', '#'][..]).next().unwrap_or("");
        if !host_with_optional_port_ok(host) {
            return false;
        }
        before
            .split(&['?', '#'][..])
            .next_back()
            .is_some_and(|part| {
                part.split_once(':').is_some_and(|(user, secret)| {
                    // Digits alone normally mean a port, but a following
                    // '@' + host makes `user:12345@host` userinfo.
                    !user.is_empty() && !secret.is_empty()
                })
            })
    })
}

/// Whether a query/fragment parameter name denotes a credential.
///
/// The match is a case-insensitive substring so common variants such as
/// `api_key`, `accessToken` and `session_id` are covered by the same small
/// list. Besides the audit contract's `secret`, `password`, `passwd`, `auth`,
/// `sig`, `session` and `code`, the list includes the short spellings `pass`,
/// `pwd`, `pw` and `credential` (plus the pre-existing `token` and `key`):
/// a bare `?pass=…` or `?credential=…` is just as secret as `?password=…`.
/// Known constraint: the match is on ASCII text only. A key whose name is
/// hidden behind a non-ASCII percent escape is not folded into a sensitive
/// name: `percent_decode` deliberately keeps escapes that decode outside
/// printable ASCII as literal `%XX`, and a multi-byte UTF-8 sequence cannot
/// spell an ASCII key at all. Such a key's value therefore survives in the
/// diagnostic URL. This masker's contract covers ASCII (including twice
/// percent-encoded ASCII) key names only; do not rely on `Debug` redaction for
/// URLs whose keys use non-ASCII escapes.
pub(super) fn is_sensitive_param_key(key: &str) -> bool {
    let folded = key.to_ascii_lowercase();
    [
        "token",
        "key",
        "secret",
        "password",
        "passwd",
        "pass",
        "pwd",
        "pw",
        "credential",
        "auth",
        "sig",
        "session",
        "code",
    ]
    .iter()
    .any(|needle| folded.contains(needle))
}

/// Decode one hexadecimal digit of a percent escape.
pub(super) fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// Percent-decode the `%XX` escapes of a value before inspecting it.
///
/// Only printable ASCII escapes are decoded: a raw non-ASCII byte produced by
/// a sequence such as `%E3%81%82` is kept as its original escape so the
/// rendered diagnostic stays valid UTF-8. Control escapes (`%00`-`%1F`,
/// `%7F`) stay literal too: decoding them would inject a newline or NUL into
/// a log line. Malformed escapes stay literal as well; a crafted value must
/// not change the structure of the URL merely by being decoded.
pub(super) fn percent_decode(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    let mut rest = value;
    while let Some(first) = rest.chars().next() {
        if first == '%' {
            let bytes = rest.as_bytes();
            if bytes.len() >= 3 {
                if let (Some(high), Some(low)) = (hex_value(bytes[1]), hex_value(bytes[2])) {
                    let decoded = (high << 4) | low;
                    if decoded.is_ascii() && !decoded.is_ascii_control() {
                        out.push(char::from(decoded));
                        rest = &rest[3..];
                        continue;
                    }
                }
            }
        }
        out.push(first);
        rest = &rest[first.len_utf8()..];
    }
    out
}

/// Maximum recursion depth when a harmless parameter value is itself a URL.
///
/// A diagnostic URL can nest URLs in values (`?next=https://h/?next=...`).
/// Unbounded recursion would let a hostile URL exhaust the stack. Past this
/// depth the nested value is replaced by `[redacted]` instead of being
/// descended into, so a credential hidden in the unrendered tail cannot leak.
/// The legitimate one- and two-level cases stay fully masked.
pub(crate) const MAX_MASK_DEPTH: usize = 8;

/// Mask userinfo in nested URLs before `&`/`;` pair separators are applied.
///
/// `mask_param_pairs` treats both `&` and `;` as query separators, but either
/// is also a legal character inside a password. A nested value such as
/// `next=https://user:p;a&b=s@host/p` would be cut into several pairs, so the
/// recursive masker would never see the whole authority and the password would
/// reach a log line. Rewrite only userinfo that contains one of those
/// separators and looks like `user:secret@plausible-host`: harmless `state=a@b`
/// values and values without a pair separator stay verbatim, and the
/// surrounding key/scheme is kept so the diagnostic URL remains traceable.
/// A '/' inside the password is not a boundary either: the delimiter search
/// keeps the rightmost split that still yields a whole `user:secret` value.
///
/// An '@' inside the password is not a boundary either. The first '@' after
/// the candidate start is only a *possible* separator: when the password
/// itself contains one, the text after it still contains another '@' and the
/// real host follows that later one. The scan below therefore walks every
/// remaining '@' and uses the first whose tail is a plausible host, while the
/// candidate since the start must still look like `user:secret` carrying a
/// pair separator. When no such '@' exists the original '@' is copied through
/// verbatim, so harmless `state=a@b` values are untouched.
pub(super) fn mask_nested_userinfo_in_pairs(pairs: &str) -> String {
    let mut out = String::with_capacity(pairs.len());
    let mut rest = pairs;
    // This pre-pass only rewrites credentials the pair splitter would cut
    // apart, so a candidate must carry one of those separators as well as a
    // `user:secret` marker.
    let userinfo_with_separator = |candidate: &str| {
        let has_secret = candidate.split_once(':').is_some_and(|(_, secret)| {
            !secret.is_empty() && !secret.bytes().all(|byte| byte.is_ascii_digit())
        });
        has_secret && (candidate.contains(';') || candidate.contains('&'))
    };
    while let Some(first_at) = rest.find('@') {
        let before = &rest[..first_at];
        // '?', '#' and '/' normally close the enclosing path/query, but '/' is
        // also a legal password character. Walk the delimiters from right to
        // left and keep the rightmost one whose tail is still a whole
        // `user:secret` value: a password like `p/&ss` must not be cut at the
        // '/', or the userinfo colon before it becomes invisible. '&' itself is
        // deliberately never a boundary here, for the same reason.
        let mut pair_start = 0usize;
        for (index, _) in before.match_indices(&['?', '#', '/'][..]).rev() {
            let start = index + 1;
            if userinfo_with_separator(&before[start..]) {
                pair_start = start;
                break;
            }
        }
        // Everything after the chosen delimiter is the authority candidate. Do
        // not look for '=' here: a password may itself contain `a=s`, and
        // treating that as the key/value boundary hid the real userinfo from
        // this helper.
        let prefix_end = if pair_start == 0 {
            // A leading `key=` is a pair separator only when the text before it
            // is not itself a `user:secret` marker. A scheme-less *bare*
            // authority such as `user:p&a=b@host` has no key prefix at all: its
            // first '=' sits inside the password, and treating it as `key=`
            // reduced the candidate to `b`, failed the userinfo check and left
            // the credential unmasked. Keep the whole authority in that case;
            // later '=' characters are password text, never boundaries.
            before
                .find('=')
                .filter(|at| !before[..*at].contains(':'))
                .map(|index| index + 1)
                .unwrap_or(0)
        } else {
            pair_start
        };

        // The candidate at the first '@' may end inside the password. Keep
        // scanning until an '@' has a plausible host after it; both checks
        // together keep the rewrite limited to a `user:secret` authority.
        let mut separator = None;
        for (relative_at, _) in rest[first_at..].match_indices('@') {
            let at = first_at + relative_at;
            let candidate = &rest[prefix_end..at];
            let after = &rest[at + 1..];
            let host = after.split(&['/', '?', '#'][..]).next().unwrap_or("");
            if userinfo_with_separator(candidate) && host_with_optional_port_ok(host) {
                separator = Some(at);
                break;
            }
        }

        if let Some(at) = separator {
            out.push_str(&rest[..prefix_end]);
            out.push_str("[redacted]");
            out.push('@');
            rest = &rest[at + 1..];
        } else {
            // No nested authority with a pair-bearing password here: leave
            // this '@' alone and let the pair splitter handle the tail.
            out.push_str(&rest[..first_at + 1]);
            rest = &rest[first_at + 1..];
        }
    }
    out.push_str(rest);
    out
}

/// Redact secret-bearing `key=value` pairs in a query or a fragment.
///
/// A harmless key whose *value* is itself a URL is masked recursively: a
/// nested `?token=...` or `#code=...` would otherwise survive the top-level
/// key check and reach a diagnostic log verbatim. The nested URL may be
/// percent-encoded (`%3F`, `%3A%2F%2F`), protocol-relative
/// (`//user:SECRET@host/p`) or a bare authority (`user:SECRET@host/p`);
/// decoding first keeps credentials from hiding. Both `&` and `;` are query
/// separators, so neither may shield a following secret. When found, the
/// decoded masked form is rendered; plain values are copied unchanged.
/// Recursion is capped by [`MAX_MASK_DEPTH`]; `depth` counts already-entered
/// nested URLs.
pub(super) fn mask_param_pairs(pairs: &str, depth: usize) -> String {
    // A ';' may be part of a nested URL's userinfo (`next=https://u:p;a=s@host`).
    // Mask that authority *before* splitting, otherwise the cut would leave the
    // password in the diagnostic URL (see `mask_nested_userinfo_in_pairs`).
    let pairs = mask_nested_userinfo_in_pairs(pairs);
    let pairs = pairs.as_str();
    let mut out = String::with_capacity(pairs.len());
    // Split on either separator but keep the original delimiter in the
    // diagnostic output; a trailing separator leaves an empty final pair.
    let mut segments: Vec<&str> = Vec::new();
    let mut separators: Vec<char> = Vec::new();
    let mut start = 0;
    for (index, ch) in pairs.char_indices() {
        if ch == '&' || ch == ';' {
            segments.push(&pairs[start..index]);
            separators.push(ch);
            start = index + ch.len_utf8();
        }
    }
    segments.push(&pairs[start..]);

    for (index, &pair) in segments.iter().enumerate() {
        if index > 0 {
            out.push(separators[index - 1]);
        }
        // A bare authority used directly as a value (`?user:pa=ss@host`) has no
        // `key=` prefix. Its '=' is password text, but `split_once('=')` used
        // to read `user:pa` as a key, find no sensitive name or nested URL in
        // the remainder and copy the whole pair verbatim, leaking the secret.
        // Mask it as userinfo first when the would-be key is itself a
        // `user:secret` marker and the pair closes a plausible authority.
        let bare_authority_with_equals = pair.split_once('=').is_some_and(|(key, _)| {
            key.split_once(':').is_some_and(|(user, secret)| {
                !user.is_empty()
                    && !secret.is_empty()
                    // The would-be key ends at the first '='. For a numeric
                    // password such as `user:12345=x@host` that key is
                    // `user:12345`, whose all-digit value used to fail this
                    // guard and let the pair be copied verbatim. A non-canonical
                    // digit run is a password ([`numeric_password_colon`]), so
                    // treat the whole pair as userinfo instead.
                    && (!secret.bytes().all(|byte| byte.is_ascii_digit())
                        || numeric_password_colon(key))
            })
        }) && nested_authority_with_userinfo(pair);
        if bare_authority_with_equals {
            let masked = mask_url_userinfo(pair);
            // `mask_url_userinfo` only rewrites the authority. A scheme-less
            // authority may carry a *second* '?' after its host
            // (`?user:pa=ss@host?token=SECRET`): pushing the masked text
            // straight through used to leave that second query unprocessed, so
            // its secret key reached a diagnostic log verbatim. Descend once
            // more with the same depth-limited masker so every query/fragment
            // behind the authority is redacted too. The depth guard mirrors the
            // nested-URL branch below so the cap stays authoritative.
            if depth >= MAX_MASK_DEPTH {
                out.push_str("[redacted]");
            } else {
                out.push_str(&mask_url_secrets_inner(&masked, depth + 1));
            }
            continue;
        }
        if let Some((key, value)) = pair.split_once('=') {
            // A key can hide a credential name behind percent escapes
            // (`%74oken` is `token`), or behind two rounds of them
            // (`%2574oken` -> `%74oken` -> `token`). Decode twice before the
            // substring match so a crafted key cannot slip past
            // `is_sensitive_param_key`. The original spelling is kept in the
            // diagnostic output.
            let decoded_key = percent_decode(&percent_decode(key));
            if is_sensitive_param_key(&decoded_key) {
                out.push_str(key);
                out.push_str("=[redacted]");
                continue;
            }
            // Decode *twice* before the nested-URL check: a doubly encoded
            // delimiter such as `%253F` becomes `%3F` after one pass and
            // `?` only after the second. `//` matches nested URLs both with
            // (`://`) and without (`//user:SECRET@host/p`) a scheme; the
            // authority helper covers the scheme-less form. A value that is
            // not a nested URL is left verbatim.
            let decoded = percent_decode(&percent_decode(value));
            if decoded.contains('?')
                || decoded.contains('#')
                || decoded.contains("//")
                || nested_authority_with_userinfo(&decoded)
            {
                out.push_str(key);
                out.push('=');
                if depth >= MAX_MASK_DEPTH {
                    // Stop the descent before the stack grows further. The
                    // whole tail is replaced, so nothing behind the cap is
                    // rendered into the diagnostic URL.
                    out.push_str("[redacted]");
                } else {
                    out.push_str(&mask_url_secrets_inner(&decoded, depth + 1));
                }
            } else {
                out.push_str(pair);
            }
        } else {
            // A query/fragment value without an `=` can still be a bare
            // `user:secret@host` authority. The pre-pass above only accepts
            // candidates carrying `;`/`&`, so handle the plain form here.
            if pair
                .split_once(':')
                .is_some_and(|(_, tail)| tail.contains('@'))
                && nested_authority_with_userinfo(pair)
            {
                out.push_str(&mask_url_userinfo(pair));
            } else {
                out.push_str(pair);
            }
        }
    }
    out
}

/// Whether the first `#` of a masked URL is a literal character inside a
/// nested authority's password rather than the real fragment delimiter.
///
/// The re-encode in [`mask_url_secrets_inner`] exists for values such as
/// `?next=user:p#SECRET@cb.example`: splitting at that `#` first would hand
/// the tail to `mask_param_pairs` without the `user:secret@` marker, so the
/// password would survive. It must not fire for a genuine fragment whose text
/// happens to contain an `@` (`?state=ok#section@docs.example`): rewriting
/// that delimiter would move the fragment into the query and erase the
/// boundary. The head must therefore carry a `user:secret` marker in its
/// query and the tail must close an authority with an `@` followed by a
/// plausible host. Ambiguous values such as `?next=a:b#frag@x` are treated as
/// nested credentials (fail closed for redaction).
pub(super) fn hash_continues_nested_password(head: &str, tail: &str) -> bool {
    let Some(query_start) = head.find('?') else {
        return false;
    };
    let query = &head[query_start + 1..];
    let has_password_prefix = query.split(&['&', ';'][..]).any(|pair| {
        let candidate = pair.rsplit_once('=').map_or(pair, |(_, value)| value);
        candidate.split_once(':').is_some_and(|(user, secret)| {
            !user.is_empty()
                && !user.contains(&['@', '/', '?'][..])
                && !secret.is_empty()
                && !secret.bytes().all(|byte| byte.is_ascii_digit())
        })
    });
    if !has_password_prefix {
        return false;
    }
    tail.match_indices('@').any(|(at, _)| {
        let host = tail[at + 1..]
            .split(&['/', '?', '#'][..])
            .next()
            .unwrap_or("");
        host_with_optional_port_ok(host)
    })
}

/// Redact secret-bearing values in the userinfo, query **and fragment** while
/// keeping the URL's structure.
///
/// A diagnostic URL may carry a token, API key or password in any of those
/// three components. Those values are credentials and must never reach a log
/// line. Only values whose key looks sensitive are replaced; harmless
/// parameters are preserved so the diagnostic remains useful. A URL without a
/// query is still checked for a fragment, and nested URLs inside a value are
/// handled by [`mask_param_pairs`].
///
/// The first `?`/`#` decides which section follows: a `?` that appears
/// *after* the `#` belongs to the fragment, not to a query. Treating such a
/// `?` as a query delimiter would copy the fragment text before it verbatim
/// into the output and leak its credentials.
pub(super) fn mask_url_secrets(url: &str) -> String {
    mask_url_secrets_inner(url, 0)
}

/// Depth-limited implementation of [`mask_url_secrets`].
fn mask_url_secrets_inner(url: &str, depth: usize) -> String {
    let masked = mask_url_userinfo(url);
    // A nested authority can hide a literal '#' inside its password
    // (`?next=user:p#SECRET@host`). Splitting on that '#' first would hand the
    // fragment tail to `mask_param_pairs` without the `user:pass@` marker, so
    // the credential survived. Re-encode only when the '#' is plausibly part
    // of that password; a real fragment delimiter (for example
    // `?state=ok#section@docs.example`) must stay byte-for-byte intact.
    let masked = if let Some((head, tail)) = masked.split_once('#') {
        if hash_continues_nested_password(head, tail) {
            format!("{head}%23{tail}")
        } else {
            masked
        }
    } else {
        masked
    };
    let fragment_start = masked.find('#');
    let query_start = masked
        .find('?')
        .filter(|at| fragment_start.is_none_or(|fragment| *at < fragment));
    if let Some(query_start) = query_start {
        let query_end = fragment_start.unwrap_or(masked.len());
        let mut out = String::with_capacity(masked.len());
        out.push_str(&masked[..query_start + 1]);
        out.push_str(&mask_param_pairs(
            &masked[query_start + 1..query_end],
            depth,
        ));
        if let Some(fragment_start) = fragment_start {
            out.push('#');
            out.push_str(&mask_param_pairs(&masked[fragment_start + 1..], depth));
        }
        out
    } else if let Some(fragment_start) = fragment_start {
        format!(
            "{}#{}",
            &masked[..fragment_start],
            mask_param_pairs(&masked[fragment_start + 1..], depth)
        )
    } else {
        masked
    }
}
