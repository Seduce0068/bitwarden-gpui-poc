#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use crate::settings::Settings;
use crate::ui::keys::*;

fn ctx(key: &str) -> KeyContext<'_> {
    KeyContext {
        screen: Screen::Unlocked,
        panel: Panel::Vault,
        key,
        key_char: None,
        modifiers: KeyModifiers::default(),
        editing_auth: false,
        searching: false,
        editing_settings: false,
        login_failed: false,
        has_audit_report: true,
        query_nonempty: false,
    }
}

#[test]
fn text_editing_actions_are_mode_specific() {
    let mut value = ctx("a");
    value.searching = true;
    assert_eq!(classify_key(&value), UiAction::InsertSearchText("a".into()));

    value.key = "backspace";
    assert_eq!(classify_key(&value), UiAction::BackspaceSearch);

    value.searching = false;
    value.panel = Panel::Settings;
    value.editing_settings = true;
    value.key = "b";
    assert_eq!(
        classify_key(&value),
        UiAction::InsertSettingsText("b".into())
    );

    value.screen = Screen::Locked;
    value.editing_auth = true;
    assert_eq!(classify_key(&value), UiAction::InsertAuthText("b".into()));
    value.key = "backspace";
    assert_eq!(classify_key(&value), UiAction::BackspaceAuth);

    value.screen = Screen::Unlocked;
    value.panel = Panel::Vault;
    value.editing_auth = false;
    value.editing_settings = false;
    value.query_nonempty = true;
    assert_eq!(classify_key(&value), UiAction::BackspaceQuery);
}

#[test]
fn arrow_keys_in_text_editing_are_delegated_to_gpui() {
    // Auth, search and settings editing deliberately do not add a movement
    // action: GPUI's text field owns the caret, so classification is `None`.
    for key in ["up", "down", "left", "right", "arrowleft", "home", "end"] {
        let mut value = ctx(key);
        value.searching = true;
        assert_eq!(classify_key(&value), UiAction::None, "search/{key}");

        value.searching = false;
        value.panel = Panel::Settings;
        value.editing_settings = true;
        assert_eq!(classify_key(&value), UiAction::None, "settings/{key}");

        value.screen = Screen::Locked;
        value.editing_auth = true;
        assert_eq!(classify_key(&value), UiAction::None, "auth/{key}");
    }

    // Outside editing modes the same key keeps the existing list-navigation
    // meaning, so no new binding was introduced by this delegation.
    assert_eq!(classify_key(&ctx("up")), UiAction::MoveSelection(-1));
    assert_eq!(classify_key(&ctx("down")), UiAction::MoveSelection(1));

    // The hint must not promise caret movement: classification only delegates
    // to GPUI's text input via `UiAction::None`, so native caret behaviour is
    // not guaranteed by this module.
    assert!(TEXT_EDIT_ARROW_KEYS_HINT.contains("矢印キー"));
    assert!(TEXT_EDIT_ARROW_KEYS_HINT.contains("GPUI"));
    assert!(
        TEXT_EDIT_ARROW_KEYS_HINT.contains("保証"),
        "the hint must state that caret movement is not guaranteed, got: {TEXT_EDIT_ARROW_KEYS_HINT}"
    );
    assert!(
        !TEXT_EDIT_ARROW_KEYS_HINT.contains("（キャレット移動）"),
        "the old unconditional caret-movement promise must be gone"
    );
}

#[test]
fn generator_plus_minus_change_length_and_word_count_together() {
    let mut value = ctx("+");
    value.panel = Panel::Generator;
    let action = classify_key(&value);
    assert_eq!(action, UiAction::Generator(GeneratorOption::LengthUp));

    let mut settings = Settings::default();
    let before_length = settings.password_generator.length;
    let before_words = settings.passphrase_generator.words;
    apply_generator_key(&mut settings, GeneratorOption::LengthUp);
    assert_eq!(settings.password_generator.length, before_length + 1);
    assert_eq!(settings.passphrase_generator.words, before_words + 1);

    value.key = "-";
    assert_eq!(
        classify_key(&value),
        UiAction::Generator(GeneratorOption::LengthDown)
    );
    apply_generator_key(&mut settings, GeneratorOption::LengthDown);
    assert_eq!(settings.password_generator.length, before_length);
    assert_eq!(settings.passphrase_generator.words, before_words);
}

#[test]
fn finish_actions_are_mode_specific() {
    let mut value = ctx("enter");
    value.searching = true;
    assert_eq!(classify_key(&value), UiAction::FinishSearch);

    value.searching = false;
    value.panel = Panel::Settings;
    value.editing_settings = true;
    assert_eq!(classify_key(&value), UiAction::FinishSettingsEdit);

    value.screen = Screen::Locked;
    value.editing_auth = true;
    assert_eq!(classify_key(&value), UiAction::FinishAuthEdit);
}

#[test]
fn lock_screen_keys_and_retry_gate() {
    let mut value = ctx("enter");
    value.screen = Screen::Locked;
    assert_eq!(classify_key(&value), UiAction::Authenticate);

    value.key = "m";
    assert_eq!(classify_key(&value), UiAction::OpenDemoVault);

    value.key = "r";
    assert_eq!(classify_key(&value), UiAction::None);
    value.login_failed = true;
    assert_eq!(classify_key(&value), UiAction::RetryLogin);

    value.key = "4";
    assert_eq!(
        classify_key(&value),
        UiAction::EditAuthField(AuthField::ClientSecret)
    );
}

#[test]
fn lock_screen_email_client_id_and_master_password_field_keys() {
    let mut value = ctx("2");
    value.screen = Screen::Locked;
    assert_eq!(
        classify_key(&value),
        UiAction::EditAuthField(AuthField::Email)
    );

    value.key = "3";
    assert_eq!(
        classify_key(&value),
        UiAction::EditAuthField(AuthField::ClientId)
    );

    value.key = "5";
    assert_eq!(
        classify_key(&value),
        UiAction::EditAuthField(AuthField::MasterPassword)
    );
}

#[test]
fn paging_keys_stay_unbound_on_the_lock_screen_outside_editing() {
    // Complements the in-module `paging_keys_stay_unbound_in_every_editing_mode`:
    // the lock screen has no vault list, so PageUp/PageDown/Home/End must stay
    // inert when no credential field is focused instead of leaking the
    // unlocked list-movement bindings.
    for key in ["pageup", "pagedown", "home", "end"] {
        let mut value = ctx(key);
        value.screen = Screen::Locked;
        assert_eq!(
            classify_key(&value),
            UiAction::None,
            "locked/{key} must not move a list selection"
        );

        // A failed login must not bind the paging keys either; only `r` is
        // gated by `login_failed`.
        value.login_failed = true;
        assert_eq!(classify_key(&value), UiAction::None, "locked/retry/{key}");
    }
}

#[test]
fn generator_keys_toggle_options_and_clamp_lengths() {
    use crate::ui::keys::GeneratorOption;

    let mut state = Settings::default();
    apply_generator_key(&mut state, GeneratorOption::Lowercase);
    assert!(!state.password_generator.lowercase);
    apply_generator_key(&mut state, GeneratorOption::Capitalize);
    assert!(!state.passphrase_generator.capitalize);

    apply_generator_key(&mut state, GeneratorOption::LengthUp);
    assert_eq!(state.password_generator.length, 21);
    assert_eq!(state.passphrase_generator.words, 5);
    apply_generator_key(&mut state, GeneratorOption::LengthDown);
    assert_eq!(state.password_generator.length, 20);
    assert_eq!(state.passphrase_generator.words, 4);

    state.password_generator.length = 127;
    state.passphrase_generator.words = 19;
    apply_generator_key(&mut state, GeneratorOption::LengthUp);
    assert_eq!(state.password_generator.length, 128);
    assert_eq!(state.passphrase_generator.words, 20);
    apply_generator_key(&mut state, GeneratorOption::LengthUp);
    assert_eq!(state.password_generator.length, 128);
    assert_eq!(state.passphrase_generator.words, 20);

    state.password_generator.length = 5;
    state.passphrase_generator.words = 3;
    apply_generator_key(&mut state, GeneratorOption::LengthDown);
    assert_eq!(state.password_generator.length, 4);
    assert_eq!(state.passphrase_generator.words, 2);
    apply_generator_key(&mut state, GeneratorOption::LengthDown);
    assert_eq!(state.password_generator.length, 4);
    assert_eq!(state.passphrase_generator.words, 2);

    for expected in [".", "_", "", "-"] {
        apply_generator_key(&mut state, GeneratorOption::Separator);
        assert_eq!(state.passphrase_generator.separator, expected);
    }
}

#[test]
fn separator_falls_back_to_dash_for_unknown_values() {
    // The documented cycle is "-" -> "." -> "_" -> "" -> "-". A hand-edited
    // or legacy value outside that set must land on "-" through the `_` arm
    // in `apply_generator_key` (keys.rs:87), rather than being kept or cleared.
    let mut settings = Settings::default();
    for unknown in ["x", "::", "unknown"] {
        settings.passphrase_generator.separator = unknown.into();
        apply_generator_key(&mut settings, GeneratorOption::Separator);
        assert_eq!(
            settings.passphrase_generator.separator, "-",
            "unknown separator {unknown:?} must fall back to '-'"
        );

        // After the fallback the next press re-enters the normal cycle.
        apply_generator_key(&mut settings, GeneratorOption::Separator);
        assert_eq!(
            settings.passphrase_generator.separator, ".",
            "the fallback value must be the cycle's '-' state"
        );
    }
}

#[test]
fn vault_keys_map_to_actions() {
    assert_eq!(classify_key(&ctx("up")), UiAction::MoveSelection(-1));
    assert_eq!(classify_key(&ctx("down")), UiAction::MoveSelection(1));
    assert_eq!(classify_key(&ctx("f")), UiAction::ToggleFavorite);
    assert_eq!(classify_key(&ctx("y")), UiAction::CopyTotp);
    assert_eq!(classify_key(&ctx("p")), UiAction::CopySelectedPassword);
    assert_eq!(classify_key(&ctx("u")), UiAction::CopySelectedUsername);
    assert_eq!(classify_key(&ctx("g")), UiAction::OpenAudit);
    assert_eq!(classify_key(&ctx("/")), UiAction::StartSearch);
    assert_eq!(classify_key(&ctx("c")), UiAction::SetPanel(Panel::Settings));
    assert_eq!(classify_key(&ctx("q")), UiAction::None);
}

#[test]
fn vault_filter_sort_and_generator_navigation_keys() {
    assert_eq!(classify_key(&ctx("t")), UiAction::CycleFilter);
    assert_eq!(classify_key(&ctx("s")), UiAction::CycleSort);
    assert_eq!(
        classify_key(&ctx("n")),
        UiAction::SetPanel(Panel::Generator)
    );
}

#[test]
fn settings_and_generator_keys() {
    let mut value = ctx("w");
    value.panel = Panel::Settings;
    assert_eq!(classify_key(&value), UiAction::SaveSettings);
    value.key = "+";
    assert_eq!(classify_key(&value), UiAction::AdjustThreshold(1));
    value.key = "i";
    assert_eq!(classify_key(&value), UiAction::AdjustIdleLock(1));
    value.key = "u";
    assert_eq!(classify_key(&value), UiAction::AdjustIdleLock(-1));

    value.panel = Panel::Generator;
    value.key = "p";
    assert_eq!(classify_key(&value), UiAction::GeneratePassword);
    value.key = "Y";
    assert_eq!(classify_key(&value), UiAction::CopyPassphrase);
    value.key = "-";
    assert_eq!(
        classify_key(&value),
        UiAction::Generator(GeneratorOption::LengthDown)
    );
}

#[test]
fn editing_mode_swallows_shortcut_keys() {
    let mut value = ctx("l");
    value.searching = true;
    assert_eq!(classify_key(&value), UiAction::InsertSearchText("l".into()));

    let mut value = ctx("enter");
    value.searching = true;
    assert_eq!(classify_key(&value), UiAction::FinishSearch);

    let mut value = ctx("backspace");
    value.searching = true;
    assert_eq!(classify_key(&value), UiAction::BackspaceSearch);
}

#[test]
fn command_modifiers_suppress_key_actions() {
    let mut value = ctx("l");
    for modifier in [
        KeyModifiers {
            control: true,
            ..Default::default()
        },
        KeyModifiers {
            platform: true,
            ..Default::default()
        },
        KeyModifiers {
            alt: true,
            ..Default::default()
        },
        KeyModifiers {
            function: true,
            ..Default::default()
        },
    ] {
        value.modifiers = modifier;
        assert_eq!(classify_key(&value), UiAction::None);
    }
}

#[test]
fn ime_composed_text_is_inserted_whole() {
    let mut value = ctx("unknown");
    value.key_char = Some("日本語");
    value.screen = Screen::Locked;
    value.editing_auth = true;
    assert_eq!(
        classify_key(&value),
        UiAction::InsertAuthText("日本語".into())
    );

    value.screen = Screen::Unlocked;
    value.editing_auth = false;
    value.searching = true;
    assert_eq!(
        classify_key(&value),
        UiAction::InsertSearchText("日本語".into())
    );

    value.searching = false;
    value.panel = Panel::Settings;
    value.editing_settings = true;
    assert_eq!(
        classify_key(&value),
        UiAction::InsertSettingsText("日本語".into())
    );
}

#[test]
fn key_char_is_preferred_over_ascii_key() {
    let mut value = ctx("a");
    value.key_char = Some("ä");
    value.searching = true;
    assert_eq!(classify_key(&value), UiAction::InsertSearchText("ä".into()));
}

#[test]
fn shift_characters_are_matched_through_key_char() {
    let mut value = ctx("y");
    value.key_char = Some("Y");
    value.panel = Panel::Generator;
    assert_eq!(classify_key(&value), UiAction::CopyPassphrase);

    value.key = "=";
    value.key_char = Some("+");
    assert_eq!(
        classify_key(&value),
        UiAction::Generator(GeneratorOption::LengthUp)
    );
}

#[test]
fn alt_produced_text_is_inserted() {
    let mut value = ctx("s");
    value.key_char = Some("ß");
    value.modifiers.alt = true;
    value.searching = true;
    assert_eq!(classify_key(&value), UiAction::InsertSearchText("ß".into()));
}

#[test]
fn alt_single_character_physical_key_without_key_char_is_inserted_while_editing() {
    // `typed_text` falls back to a one-character physical `key` when no glyph
    // is reported, so Alt+S with `key_char: None` still inserts "s" in every
    // text-editing mode. A composed `key_char` is not required by the guard.
    let mut value = ctx("s");
    value.key_char = None;
    value.modifiers.alt = true;

    value.searching = true;
    assert_eq!(classify_key(&value), UiAction::InsertSearchText("s".into()));

    value.searching = false;
    value.panel = Panel::Settings;
    value.editing_settings = true;
    assert_eq!(
        classify_key(&value),
        UiAction::InsertSettingsText("s".into())
    );

    value.editing_settings = false;
    value.screen = Screen::Locked;
    value.editing_auth = true;
    assert_eq!(classify_key(&value), UiAction::InsertAuthText("s".into()));

    // The same keystroke in a command panel stays inert: Alt never leaks a
    // printable physical key into a vault or generator command.
    value.editing_auth = false;
    value.screen = Screen::Unlocked;
    value.panel = Panel::Vault;
    assert_eq!(classify_key(&value), UiAction::None);
    value.panel = Panel::Generator;
    assert_eq!(classify_key(&value), UiAction::None);

    // A multi-character key name has no printable fallback and stays inert
    // even while editing, which is the other half of the guard's contract.
    value.key = "backspace";
    value.panel = Panel::Vault;
    value.screen = Screen::Locked;
    value.editing_auth = true;
    assert_eq!(classify_key(&value), UiAction::None);
}

#[test]
fn space_key_name_inserts_a_space() {
    let mut value = ctx("space");
    value.searching = true;
    assert_eq!(classify_key(&value), UiAction::InsertSearchText(" ".into()));
}

#[test]
fn audit_shortcut_reports_missing_report_with_a_dedicated_action() {
    let mut value = ctx("g");
    assert_eq!(classify_key(&value), UiAction::OpenAudit);

    value.has_audit_report = false;
    assert_eq!(
        classify_key(&value),
        UiAction::AuditUnavailable,
        "'g' must still respond when no report exists"
    );
    assert_ne!(
        classify_key(&value),
        UiAction::None,
        "an inert key is the bug this fallback fixes"
    );

    // The fallback is local to that shortcut; other vault keys stay available.
    value.key = "y";
    assert_eq!(classify_key(&value), UiAction::CopyTotp);
}

#[test]
fn audit_unavailable_shortcut_is_case_insensitive_and_panel_scoped() {
    let mut value = ctx("g");
    value.has_audit_report = false;

    // Shift / Caps Lock spellings fold to the same `g` binding.
    for (key, key_char) in [("G", None), ("g", Some("G"))] {
        value.key = key;
        value.key_char = key_char;
        assert_eq!(
            classify_key(&value),
            UiAction::AuditUnavailable,
            "{key}/{key_char:?}"
        );
    }

    // The fallback belongs to the vault panel only; the audit panel keeps its
    // own `g` binding back to the vault regardless of report availability.
    value.key_char = None;
    value.panel = Panel::Audit;
    assert_eq!(classify_key(&value), UiAction::SetPanel(Panel::Vault));
}

#[test]
fn backspace_query_requires_a_nonempty_query() {
    let mut value = ctx("backspace");
    assert_eq!(classify_key(&value), UiAction::None);

    value.query_nonempty = true;
    assert_eq!(classify_key(&value), UiAction::BackspaceQuery);

    // Editing modes keep their own backspace action even with an empty query.
    value.query_nonempty = false;
    value.searching = true;
    assert_eq!(classify_key(&value), UiAction::BackspaceSearch);
}

#[test]
fn confirmed_query_accepts_printable_text_without_restarting_search() {
    let mut value = ctx("a");
    // Without a confirmed query a plain character stays inert, as before.
    assert_eq!(classify_key(&value), UiAction::None);

    // A confirmed query is editable with the same insertable-text rule as
    // search mode (keys.rs vault fallback), mirroring BackspaceQuery.
    value.query_nonempty = true;
    assert_eq!(classify_key(&value), UiAction::InsertQueryText("a".into()));

    // `/` keeps starting a *fresh* search instead of appending a slash.
    value.key = "/";
    assert_eq!(classify_key(&value), UiAction::StartSearch);

    // Backspace keeps its existing confirmed-query action.
    value.key = "backspace";
    assert_eq!(classify_key(&value), UiAction::BackspaceQuery);
}

#[test]
fn confirmed_query_text_insertion_keeps_command_and_cursor_keys() {
    let mut value = ctx("x");
    value.query_nonempty = true;
    for (key, expected) in [
        ("l", UiAction::Lock),
        ("t", UiAction::CycleFilter),
        ("s", UiAction::CycleSort),
        ("f", UiAction::ToggleFavorite),
        ("y", UiAction::CopyTotp),
        ("p", UiAction::CopySelectedPassword),
        ("u", UiAction::CopySelectedUsername),
        ("g", UiAction::OpenAudit),
        ("n", UiAction::SetPanel(Panel::Generator)),
        ("c", UiAction::SetPanel(Panel::Settings)),
        ("up", UiAction::MoveSelection(-1)),
        ("down", UiAction::MoveSelection(1)),
        ("pageup", UiAction::MoveSelectionPage(-1)),
        ("pagedown", UiAction::MoveSelectionPage(1)),
        ("home", UiAction::MoveSelectionToEdge(SelectionEdge::First)),
        ("end", UiAction::MoveSelectionToEdge(SelectionEdge::Last)),
        ("escape", UiAction::quit_or_warn()),
        // Control/function/cursor names are never text, even with a query.
        ("enter", UiAction::None),
        ("left", UiAction::None),
        ("f1", UiAction::None),
    ] {
        value.key = key;
        assert_eq!(classify_key(&value), expected, "confirmed/{key}");
    }

    // Uppercase layout glyphs and IME compositions are appended verbatim.
    value.key = "a";
    value.key_char = Some("A");
    assert_eq!(classify_key(&value), UiAction::InsertQueryText("A".into()));
    value.key = "unknown";
    value.key_char = Some("日本語");
    assert_eq!(
        classify_key(&value),
        UiAction::InsertQueryText("日本語".into())
    );
}

#[test]
fn confirmed_query_text_edges_match_editing_mode_guards() {
    let mut value = ctx("x");
    value.query_nonempty = true;

    // `space` is printable, not a key name: it reaches the confirmed query
    // field through the same `insertable_text` rule as the editing modes.
    value.key = "space";
    value.key_char = None;
    assert_eq!(classify_key(&value), UiAction::InsertQueryText(" ".into()));
    value.key_char = Some(" ");
    assert_eq!(classify_key(&value), UiAction::InsertQueryText(" ".into()));

    // An empty glyph falls back to the physical key, exactly as in search,
    // auth and settings editing.
    value.key = "x";
    value.key_char = Some("");
    assert_eq!(classify_key(&value), UiAction::InsertQueryText("x".into()));

    // Genuine multi-character IME commits are appended verbatim. Use keys that
    // are not vault commands: command keys keep their own binding even while a
    // query is confirmed (already covered above).
    for (key, text) in [("unknown", "日本語"), ("ime", "かな文字")] {
        value.key = key;
        value.key_char = Some(text);
        assert_eq!(
            classify_key(&value),
            UiAction::InsertQueryText(text.into()),
            "confirmed/ime/{key}"
        );
    }

    // A single non-ASCII glyph also wins over the physical ASCII command key,
    // matching the `ß` behaviour of the search field.
    value.key = "s";
    value.key_char = Some("ß");
    assert_eq!(classify_key(&value), UiAction::InsertQueryText("ß".into()));

    // A confirmed query IS a text-editing context for the modifier guards:
    // Alt and macOS Ctrl+Alt (AltGr) glyphs must reach `InsertQueryText`
    // instead of being dropped (R2-UI-94). Only key names with no insertable
    // text, such as F1, stay inert.
    value.modifiers.alt = true;
    for (key, key_char, expected) in [
        ("a", None, "a"),
        ("x", Some("X"), "X"),
        ("space", None, " "),
        ("unknown", Some("日本語"), "日本語"),
    ] {
        value.key = key;
        value.key_char = key_char;
        assert_eq!(
            classify_key(&value),
            UiAction::InsertQueryText(expected.into()),
            "confirmed/alt/{key}/{key_char:?}"
        );
    }
    value.key = "f1";
    value.key_char = Some("F1");
    assert_eq!(classify_key(&value), UiAction::None, "confirmed/alt/f1");
    value.modifiers.alt = false;

    // Bare Ctrl, Windows and Fn stay reserved for the platform, even with a
    // layout glyph. Ctrl+Alt is different: it is macOS AltGr, so with a glyph
    // it now inserts into the confirmed query like any other editing mode.
    for modifiers in [
        KeyModifiers {
            control: true,
            ..Default::default()
        },
        KeyModifiers {
            platform: true,
            ..Default::default()
        },
        KeyModifiers {
            function: true,
            ..Default::default()
        },
    ] {
        value.modifiers = modifiers;
        value.key = "c";
        value.key_char = Some("ç");
        assert_eq!(
            classify_key(&value),
            UiAction::None,
            "confirmed/modifiers/{modifiers:?}"
        );
    }
    value.modifiers = KeyModifiers {
        control: true,
        alt: true,
        ..Default::default()
    };
    value.key = "c";
    value.key_char = Some("ç");
    assert_eq!(
        classify_key(&value),
        UiAction::InsertQueryText("ç".into()),
        "confirmed/ctrl-alt/ç"
    );
}

#[test]
fn confirmed_query_accepts_alt_and_altgr_glyphs() {
    // R2-UI-94: a confirmed query (query_nonempty = true, searching = false)
    // must not drop layout characters produced by Alt or macOS AltGr.
    let mut value = ctx("s");
    value.query_nonempty = true;

    // Alt + a layout glyph carried by `key_char`.
    value.key_char = Some("ß");
    value.modifiers.alt = true;
    assert_eq!(
        classify_key(&value),
        UiAction::InsertQueryText("ß".into()),
        "confirmed/alt/ß"
    );

    // macOS AltGr arrives as Ctrl+Alt with the glyph in `key_char`.
    value.modifiers = KeyModifiers {
        control: true,
        alt: true,
        ..Default::default()
    };
    assert_eq!(
        classify_key(&value),
        UiAction::InsertQueryText("ß".into()),
        "confirmed/ctrl-alt/ß"
    );

    // A genuine multi-character composition reaches the same path. Use a
    // non-command physical key so command matching falls through.
    value.key = "unknown";
    value.key_char = Some("日本語");
    assert_eq!(
        classify_key(&value),
        UiAction::InsertQueryText("日本語".into()),
        "confirmed/ctrl-alt/ime"
    );

    // Without any modifier the same glyph still inserts (existing contract).
    value.modifiers = KeyModifiers::default();
    assert_eq!(
        classify_key(&value),
        UiAction::InsertQueryText("日本語".into()),
        "confirmed/plain/ime"
    );

    // Scope: a leftover query in a command panel or on the lock screen is not
    // an editing context, so the Alt guard must still suppress the glyph.
    value.key_char = Some("ß");
    value.modifiers.alt = true;
    value.panel = Panel::Settings;
    assert_eq!(classify_key(&value), UiAction::None, "settings/alt/ß");
    value.panel = Panel::Audit;
    assert_eq!(classify_key(&value), UiAction::None, "audit/alt/ß");
    value.panel = Panel::Vault;
    value.screen = Screen::Locked;
    assert_eq!(classify_key(&value), UiAction::None, "locked/alt/ß");
}

#[test]
fn confirmed_query_without_a_report_still_answers_g_with_audit_unavailable() {
    // R2-UI-94: the confirmed-query text fallback must not swallow `g`, which
    // keeps its own audit binding before that fallback in the vault arm.
    let mut value = ctx("g");
    value.query_nonempty = true;
    value.has_audit_report = false;
    assert_eq!(classify_key(&value), UiAction::AuditUnavailable);
    assert_ne!(classify_key(&value), UiAction::None);

    // With a report the same key opens the audit panel, as before.
    value.has_audit_report = true;
    assert_eq!(classify_key(&value), UiAction::OpenAudit);

    // A Shift/Caps-Lock glyph folds to the same `g` binding.
    value.has_audit_report = false;
    value.key_char = Some("G");
    assert_eq!(classify_key(&value), UiAction::AuditUnavailable);
}

#[test]
fn settings_editing_inserts_threshold_time_and_adjustment_keys_as_text() {
    // R2-UI-94: while a settings field is focused, 3-6, +/-/=/_ and i/u must
    // be literal text (a URL or time may contain them) and must not adjust any
    // setting or escape into a global action.
    let mut value = ctx("3");
    value.panel = Panel::Settings;

    // Outside editing the very same keys keep their adjustment bindings.
    for (key, expected) in [
        ("3", UiAction::AdjustLoginTimeout(1)),
        ("4", UiAction::AdjustLoginTimeout(-1)),
        ("5", UiAction::AdjustClipboardRestore(1)),
        ("6", UiAction::AdjustClipboardRestore(-1)),
        ("+", UiAction::AdjustThreshold(1)),
        ("=", UiAction::AdjustThreshold(1)),
        ("-", UiAction::AdjustThreshold(-1)),
        ("_", UiAction::AdjustThreshold(-1)),
        ("i", UiAction::AdjustIdleLock(1)),
        ("u", UiAction::AdjustIdleLock(-1)),
    ] {
        value.key = key;
        value.key_char = None;
        assert_eq!(classify_key(&value), expected, "settings/{key}");
    }

    // With the field focused every one of them is inserted verbatim.
    value.editing_settings = true;
    for key in ["3", "4", "5", "6", "+", "-", "=", "_", "i", "u"] {
        value.key = key;
        value.key_char = None;
        assert_eq!(
            classify_key(&value),
            UiAction::InsertSettingsText(key.into()),
            "settings/editing/{key}"
        );
    }

    // A layout glyph still wins over the physical character, as in every
    // other editing mode.
    value.key = "i";
    value.key_char = Some("ï");
    assert_eq!(
        classify_key(&value),
        UiAction::InsertSettingsText("ï".into())
    );
}

#[test]
fn field_routing_distinguishes_shared_and_credential_fields() {
    use crate::settings::SharedSettingsField;
    use crate::ui::state::{AuthField, SettingsField};

    assert_eq!(
        SharedSettingsField::from(SettingsField::ServerUrl),
        SharedSettingsField::ServerUrl
    );
    assert_eq!(
        SharedSettingsField::from(SettingsField::Email),
        SharedSettingsField::Email
    );
    assert_eq!(
        AuthField::ServerUrl.shared(),
        Some(SharedSettingsField::ServerUrl)
    );
    assert_eq!(AuthField::Email.shared(), Some(SharedSettingsField::Email));
    assert_eq!(AuthField::ClientId.shared(), None);
    assert_eq!(AuthField::ClientSecret.shared(), None);
    assert_eq!(AuthField::MasterPassword.shared(), None);
}

#[test]
fn every_generator_option_toggles_from_its_default() {
    use crate::ui::keys::GeneratorOption;

    for option in [
        GeneratorOption::Lowercase,
        GeneratorOption::Uppercase,
        GeneratorOption::Digits,
        GeneratorOption::Symbols,
        GeneratorOption::AvoidAmbiguous,
        GeneratorOption::Capitalize,
        GeneratorOption::IncludeNumber,
    ] {
        let mut state = Settings::default();
        let before = state.clone();
        apply_generator_key(&mut state, option);
        assert_ne!(state, before, "{option:?} must change the settings");
        apply_generator_key(&mut state, option);
        assert_eq!(state, before, "{option:?} must toggle back");
    }
}

#[test]
fn generator_keys_map_to_typed_options() {
    use crate::ui::keys::GeneratorOption;

    let mut value = ctx("enter");
    value.panel = Panel::Generator;
    for (key, option) in [
        ("1", GeneratorOption::Lowercase),
        ("2", GeneratorOption::Uppercase),
        ("3", GeneratorOption::Digits),
        ("4", GeneratorOption::Symbols),
        ("5", GeneratorOption::AvoidAmbiguous),
        ("6", GeneratorOption::Capitalize),
        ("7", GeneratorOption::IncludeNumber),
        ("+", GeneratorOption::LengthUp),
        ("=", GeneratorOption::LengthUp),
        ("-", GeneratorOption::LengthDown),
        ("_", GeneratorOption::LengthDown),
        (",", GeneratorOption::Separator),
    ] {
        value.key = key;
        assert_eq!(
            classify_key(&value),
            UiAction::Generator(option),
            "key {key:?}"
        );
    }
}

#[test]
fn settings_keys_adjust_seconds_fields() {
    let mut value = ctx("3");
    value.panel = Panel::Settings;
    assert_eq!(classify_key(&value), UiAction::AdjustLoginTimeout(1));
    value.key = "4";
    assert_eq!(classify_key(&value), UiAction::AdjustLoginTimeout(-1));
    value.key = "5";
    assert_eq!(classify_key(&value), UiAction::AdjustClipboardRestore(1));
    value.key = "6";
    assert_eq!(classify_key(&value), UiAction::AdjustClipboardRestore(-1));
}

#[test]
fn generator_navigation_and_generation_keys() {
    let mut value = ctx("n");
    value.panel = Panel::Generator;
    assert_eq!(classify_key(&value), UiAction::SetPanel(Panel::Vault));
    value.key = "h";
    assert_eq!(classify_key(&value), UiAction::GeneratePassphrase);
    value.key = "y";
    assert_eq!(classify_key(&value), UiAction::CopyPassword);
}

#[test]
fn settings_navigation_and_field_selection_keys() {
    use crate::ui::state::SettingsField;

    let mut value = ctx("c");
    value.panel = Panel::Settings;
    assert_eq!(classify_key(&value), UiAction::SetPanel(Panel::Vault));
    value.key = "1";
    assert_eq!(
        classify_key(&value),
        UiAction::EditSettingsField(SettingsField::ServerUrl)
    );
    value.key = "2";
    assert_eq!(
        classify_key(&value),
        UiAction::EditSettingsField(SettingsField::Email)
    );
    value.key = "-";
    assert_eq!(classify_key(&value), UiAction::AdjustThreshold(-1));
}

#[test]
fn settings_editing_keeps_every_letter_as_text() {
    let mut value = ctx("w");
    value.panel = Panel::Settings;
    assert_eq!(classify_key(&value), UiAction::SaveSettings);
    value.editing_settings = true;
    assert_eq!(
        classify_key(&value),
        UiAction::InsertSettingsText("w".into()),
        "typing w in a URL must not save the settings"
    );
    for key in ["c", "l", "d"] {
        value.key = key;
        assert_eq!(
            classify_key(&value),
            UiAction::InsertSettingsText(key.into()),
            "{key} must be plain text while editing a settings field"
        );
    }
    value.key = "enter";
    assert_eq!(classify_key(&value), UiAction::FinishSettingsEdit);
}

#[test]
fn settings_editing_backspace_maps_to_backspace_settings() {
    let mut value = ctx("backspace");
    value.panel = Panel::Settings;
    assert_eq!(classify_key(&value), UiAction::None);

    value.editing_settings = true;
    assert_eq!(classify_key(&value), UiAction::BackspaceSettings);
}

#[test]
fn auth_editing_digits_and_enter_are_text_and_confirmation() {
    let mut value = ctx("1");
    value.screen = Screen::Locked;
    assert_eq!(
        classify_key(&value),
        UiAction::EditAuthField(AuthField::ServerUrl)
    );
    value.editing_auth = true;
    for key in ["1", "2", "3", "4", "5"] {
        value.key = key;
        assert_eq!(
            classify_key(&value),
            UiAction::InsertAuthText(key.into()),
            "{key} selects a field only outside editing mode"
        );
    }
    value.key = "enter";
    assert_eq!(
        classify_key(&value),
        UiAction::FinishAuthEdit,
        "Enter confirms the field; authentication is a separate action"
    );
}

#[test]
fn auth_editing_keeps_l_m_r_as_text() {
    let mut value = ctx("l");
    value.screen = Screen::Locked;

    // Outside editing these keys keep their lock-screen bindings: `l` has no
    // vault to lock here, `m` opens the demo vault and `r` needs a failure.
    assert_eq!(classify_key(&value), UiAction::None);
    value.key = "m";
    assert_eq!(classify_key(&value), UiAction::OpenDemoVault);
    value.key = "r";
    assert_eq!(classify_key(&value), UiAction::None);
    value.login_failed = true;
    assert_eq!(classify_key(&value), UiAction::RetryLogin);

    // While editing an auth field the same keys are plain text (keys.rs
    // auth-editing branch), even after a failed login, so a client id, secret
    // or password may contain them.
    value.editing_auth = true;
    for key in ["l", "m", "r"] {
        value.key = key;
        assert_eq!(
            classify_key(&value),
            UiAction::InsertAuthText(key.into()),
            "{key} must be inserted while editing an auth field"
        );
    }

    // Confirmation is still a dedicated action, not a character.
    value.key = "enter";
    assert_eq!(classify_key(&value), UiAction::FinishAuthEdit);
}

#[test]
fn generator_and_settings_save_discard_keys() {
    let mut value = ctx("w");
    value.panel = Panel::Generator;
    assert_eq!(classify_key(&value), UiAction::SaveSettings);
    value.key = "d";
    assert_eq!(classify_key(&value), UiAction::DiscardSettings);

    value.panel = Panel::Settings;
    assert_eq!(classify_key(&value), UiAction::DiscardSettings);
    value.key = "w";
    assert_eq!(classify_key(&value), UiAction::SaveSettings);
}

mod navigation_and_modifiers;
mod regressions;
mod text_and_cursor;
