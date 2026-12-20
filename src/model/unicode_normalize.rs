//! Unicode normalization for vault-name comparison.
//!
//! Reuses the mature `unicode-normalization` crate (unicode-rs, MIT OR
//! Apache-2.0) instead of a hand-maintained decomposition table, so every
//! Unicode code point is covered. NFKD is used rather than NFKC because
//! canonically or compatibility-equivalent strings share the same NFKD, so
//! comparing keys absorbs NFC/NFD and full-/half-width differences.

use unicode_normalization::UnicodeNormalization;

pub(crate) fn nfkd(input: &str) -> String {
    input.chars().nfkd().collect()
}

/// Whether a code point is a Unicode mark without standalone identity.
///
/// The normalization crate exposes the `General_Category=Mark` set (Mn,
/// Mc and Me) through its public `char` module, so the blank-name rule can
/// reuse the same Unicode table as NFKD instead of a hand-maintained range
/// list. A name made only of these code points has no visible identity of
/// its own and must not be treated as a duplicate of another such name.
pub(crate) fn is_mark(ch: char) -> bool {
    unicode_normalization::char::is_combining_mark(ch)
}

/// One NFKD + lowercase pass with a small set of extra case mappings.
///
/// This is **not** a complete Unicode full case fold. `str::to_lowercase`
/// is Unicode lowercasing, which is not the same operation as case folding,
/// and `unicode-normalization` supplies NFKD only. The explicit mapping
/// below covers the well-known cases that would otherwise differ (`ß`/`ẞ`
/// vs `ss`, final sigma `ς` vs `σ`, and long s `ſ` vs `s`); every other
/// character falls back to the standard library's lowercase mapping.
/// Other full-fold equivalences are therefore *not* guaranteed to compare
/// equal here. Callers must not rely on a stronger contract than the
/// listed cases.
fn fold_once(input: &str) -> String {
    let mut out = String::new();
    for character in nfkd(input).chars() {
        // Invisible format/control characters carry no visible identity.
        // Keeping them in the key made a plain search miss a name that
        // contained one and split otherwise identical duplicates.
        if character.is_control() || crate::limits::is_format_character(character) {
            continue;
        }
        match character {
            'ß' | 'ẞ' => out.push_str("ss"),
            'ς' => out.push('σ'),
            'ſ' => out.push('s'),
            other => out.extend(other.to_lowercase()),
        }
    }
    out
}

/// NFKD key with the documented extra case mappings, shared by search,
/// duplicate-name detection and sorting.
///
/// Unicode `Cf` (format) and `Cc` (control) characters are dropped from the
/// key. They render nothing, so `Git\u{200b}Hub` and `Git\u{0}Hub` must
/// compare equal to `GitHub`: keeping an invisible code point made a plain
/// search query miss an otherwise identical name. Dropping them here keeps
/// search, duplicate detection and sorting on the same normalized value.
///
/// Leading/trailing whitespace is trimmed here too, on the shared-key
/// side: the padded and bare spellings of a name must fold to one key on
/// every path (duplicate detection, `view` sorting and `matches_page`
/// ordering). A caller-local trim in `duplicate_names` alone used to make
/// that path disagree with the two sort paths. The trim is applied *after*
/// the `Cf`/`Cc` pass in [`fold_once`], so an invisible code point at
/// an edge cannot shield the whitespace next to it: `GitHub \u{200b}` and
/// `GitHub` must share one key. Trimming the input first left a trailing
/// space in the key whenever the invisible character sat at the boundary.
///
/// Lowercasing a decomposed string can surface a code point that NFKD
/// would decompose again (for example U+01C4 LATIN CAPITAL LETTER DZ WITH
/// CARON decomposes to `D` + U+017E; lowercasing leaves U+017E intact until
/// the next NFKD pass splits it into `z` + U+030C), so a single pass is not
/// guaranteed to be a fixed point. U+0345 COMBINING GREEK YPOGEGRAMMENI is
/// *not* such a case: `char::to_lowercase` leaves it unchanged and NFKD
/// keeps it as a mark (only case folding maps it to U+03B9). Repeating the
/// pass until the text stops changing makes
/// `comparison_key(comparison_key(x)) == comparison_key(x)` for every
/// input, which is what the search and sort paths rely on when they feed a
/// normalized needle back through this function. The loop bound is
/// defensive: two passes suffice for the mappings above.
pub(crate) fn comparison_key(input: &str) -> String {
    // Fold before trimming: `fold_once` drops the leading/trailing `Cf`
    // and `Cc` code points, so a space next to one of them reaches the
    // edge of the folded string and is removed. Trimming `input` first
    // left that space in the key (`"GitHub \u{200b}"` -> `"github "`).
    let mut key = fold_once(input).trim().to_string();
    for _ in 0..3 {
        let next = fold_once(&key).trim().to_string();
        if next == key {
            return key;
        }
        key = next;
    }
    key
}
