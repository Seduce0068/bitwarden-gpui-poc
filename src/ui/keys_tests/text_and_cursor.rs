#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use super::super::*;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod alt_text_tests {
    use super::*;

    fn auth_ctx<'a>(key: &'a str, key_char: Option<&'a str>, alt: bool) -> KeyContext<'a> {
        KeyContext {
            screen: Screen::Locked,
            panel: Panel::Vault,
            key,
            key_char,
            modifiers: KeyModifiers {
                alt,
                ..KeyModifiers::default()
            },
            editing_auth: true,
            searching: false,
            editing_settings: false,
            login_failed: false,
            has_audit_report: false,
            query_nonempty: false,
        }
    }

    #[::core::prelude::v1::test]
    fn alt_printable_character_is_inserted_into_the_auth_field() {
        // Option+S on a layout without `s` produces `ß` in `key_char` while
        // `key` stays the physical character. The Alt guard must let it
        // through while editing, and the auth fallback must insert the
        // composed text instead of the ASCII key.
        let ctx = auth_ctx("s", Some("ß"), true);
        assert_eq!(classify_key(&ctx), UiAction::InsertAuthText("ß".into()));

        // The same composed text without Alt follows the same insert path.
        let ctx = auth_ctx("s", Some("ß"), false);
        assert_eq!(classify_key(&ctx), UiAction::InsertAuthText("ß".into()));

        // Multi-character IME text is inserted whole while editing auth.
        let ctx = auth_ctx("unknown", Some("日本語"), true);
        assert_eq!(
            classify_key(&ctx),
            UiAction::InsertAuthText("日本語".into())
        );
    }

    #[::core::prelude::v1::test]
    fn insert_auth_text_redacts_secret_in_debug() {
        let action = UiAction::InsertAuthText("s3cr3t-pass".into());
        let rendered = format!("{action:?}");
        assert!(!rendered.contains("s3cr3t-pass"), "{rendered}");
        assert!(rendered.contains("[redacted]"), "{rendered}");
    }

    #[::core::prelude::v1::test]
    fn alt_without_printable_text_stays_inert_in_the_auth_field() {
        // These key names produce no text, so the guard keeps them inert even
        // while an auth field is focused.
        for key in ["enter", "backspace", "up", "arrowleft"] {
            let ctx = auth_ctx(key, None, true);
            assert_eq!(classify_key(&ctx), UiAction::None, "auth/{key}");
        }
    }

    #[::core::prelude::v1::test]
    fn alt_printable_text_outside_editing_does_not_reach_the_auth_insert_path() {
        // Outside editing modes Alt stays inert even with a printable glyph,
        // so the guard never leaks into command panels.
        let mut ctx = auth_ctx("s", Some("ß"), true);
        ctx.editing_auth = false;
        assert_eq!(classify_key(&ctx), UiAction::None);

        ctx.screen = Screen::Unlocked;
        ctx.panel = Panel::Generator;
        assert_eq!(classify_key(&ctx), UiAction::None);

        ctx.panel = Panel::Settings;
        assert_eq!(classify_key(&ctx), UiAction::None);
    }

    #[::core::prelude::v1::test]
    fn ctrl_alt_layout_glyph_is_inserted_in_every_editing_mode() {
        // macOS AltGr arrives as Ctrl+Alt with the composed glyph in
        // `key_char`; it must reach the same insert path as plain Alt text.
        let mut ctx = auth_ctx("s", Some("ß"), false);
        ctx.modifiers = KeyModifiers {
            control: true,
            alt: true,
            ..KeyModifiers::default()
        };
        assert_eq!(
            classify_key(&ctx),
            UiAction::InsertAuthText("ß".into()),
            "auth"
        );

        ctx.screen = Screen::Unlocked;
        ctx.editing_auth = false;
        ctx.searching = true;
        assert_eq!(
            classify_key(&ctx),
            UiAction::InsertSearchText("ß".into()),
            "search"
        );

        ctx.searching = false;
        ctx.panel = Panel::Settings;
        ctx.editing_settings = true;
        assert_eq!(
            classify_key(&ctx),
            UiAction::InsertSettingsText("ß".into()),
            "settings"
        );
    }

    #[::core::prelude::v1::test]
    fn ctrl_alt_without_a_glyph_or_outside_editing_is_inert() {
        let ctrl_alt = KeyModifiers {
            control: true,
            alt: true,
            ..KeyModifiers::default()
        };
        let mut ctx = auth_ctx("l", None, false);
        ctx.modifiers = ctrl_alt;
        assert_eq!(
            classify_key(&ctx),
            UiAction::None,
            "without key_char the physical key must not be inserted"
        );

        ctx.key_char = Some("ß");
        ctx.editing_auth = false;
        assert_eq!(classify_key(&ctx), UiAction::None, "outside editing");

        ctx.editing_auth = true;
        for extra in [
            KeyModifiers {
                platform: true,
                ..ctrl_alt
            },
            KeyModifiers {
                function: true,
                ..ctrl_alt
            },
        ] {
            ctx.modifiers = extra;
            assert_eq!(classify_key(&ctx), UiAction::None, "{extra:?}");
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod cursor_key_tests {
    use super::*;

    /// Every name accepted by `is_text_cursor_key`, including both the bare
    /// and the `arrow`-prefixed spellings plus Home/End/PageUp/PageDown.
    const CURSOR_KEYS: &[&str] = &[
        "up",
        "down",
        "left",
        "right",
        "arrowup",
        "arrowdown",
        "arrowleft",
        "arrowright",
        "home",
        "end",
        "pageup",
        "pagedown",
    ];

    #[::core::prelude::v1::test]
    fn is_text_cursor_key_covers_every_native_name() {
        for key in CURSOR_KEYS {
            assert!(
                is_text_cursor_key(key),
                "{key} must stay inert while editing"
            );
        }
        for key in ["enter", "escape", "backspace", "a", "", "f1"] {
            assert!(
                !is_text_cursor_key(key),
                "{key} must not be treated as a cursor key"
            );
        }
    }

    #[::core::prelude::v1::test]
    fn arrow_key_hint_states_caret_movement_is_unsupported() {
        // R2-UI-128: the old copy claimed GPUI text input owned the caret, but
        // edit mode has no real text-input widget. The hint must say "未対応"
        // instead, while keeping the shared "入力中:" prefix and the key names
        // that other modules' tests and inline hints rely on.
        let hint = TEXT_EDIT_ARROW_KEYS_HINT;
        assert!(hint.starts_with("入力中:"), "{hint}");
        assert!(hint.contains("矢印キー"), "{hint}");
        assert!(hint.contains("Home/End"), "{hint}");
        assert!(hint.contains("未対応"), "{hint}");
        assert!(
            !hint.contains("に任せています"),
            "the hint must not claim GPUI text input handles the keys: {hint}"
        );
        assert!(hint.contains("保証"), "{hint}");
    }

    #[::core::prelude::v1::test]
    fn arrow_key_hint_announces_pageup_pagedown_as_unsupported() {
        // R2-UI-139: `PageUp`/`PageDown` are already classified as inert while
        // editing (see `is_text_cursor_key` and `paging_keys_stay_unbound_in_every_editing_mode`),
        // so the user-facing hint must announce that disabling instead of
        // listing only arrows/Home/End (R2-UI-128).
        let hint = TEXT_EDIT_ARROW_KEYS_HINT;
        assert!(
            hint.contains("PageUp/PageDown"),
            "the hint must announce PageUp/PageDown as unsupported while editing: {hint}"
        );
    }

    #[::core::prelude::v1::test]
    fn every_cursor_key_stays_unbound_in_all_editing_modes() {
        // Inert classification, not caret handling: there is no text-input
        // widget in edit mode yet. A multi-character key must also never fall
        // through to `insertable_text`, which would insert e.g. "arrowup" as
        // literal text in a field.
        for key in CURSOR_KEYS {
            let mut ctx = KeyContext {
                screen: Screen::Locked,
                panel: Panel::Vault,
                key,
                key_char: None,
                modifiers: KeyModifiers::default(),
                editing_auth: true,
                searching: false,
                editing_settings: false,
                login_failed: false,
                has_audit_report: false,
                query_nonempty: false,
            };
            assert_eq!(classify_key(&ctx), UiAction::None, "auth/{key}");

            ctx.editing_auth = false;
            ctx.screen = Screen::Unlocked;
            ctx.searching = true;
            assert_eq!(classify_key(&ctx), UiAction::None, "search/{key}");

            ctx.searching = false;
            ctx.panel = Panel::Settings;
            ctx.editing_settings = true;
            assert_eq!(classify_key(&ctx), UiAction::None, "settings/{key}");

            // The generator shares the settings edit flag: its early return
            // must also suppress the new scroll bindings.
            ctx.panel = Panel::Generator;
            assert_eq!(classify_key(&ctx), UiAction::None, "generator/{key}");
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod page_navigation_key_tests {
    use super::*;

    fn panel_ctx(panel: Panel, key: &str) -> KeyContext<'_> {
        KeyContext {
            screen: Screen::Unlocked,
            panel,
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

    #[::core::prelude::v1::test]
    fn vault_and_audit_own_page_home_and_end_keys() {
        for panel in [Panel::Vault, Panel::Audit] {
            for (key, expected) in [
                ("pageup", UiAction::MoveSelectionPage(-1)),
                ("pagedown", UiAction::MoveSelectionPage(1)),
                ("home", UiAction::MoveSelectionToEdge(SelectionEdge::First)),
                ("end", UiAction::MoveSelectionToEdge(SelectionEdge::Last)),
            ] {
                assert_eq!(
                    classify_key(&panel_ctx(panel, key)),
                    expected,
                    "{panel:?}/{key}"
                );
            }
        }
    }

    #[::core::prelude::v1::test]
    fn paging_reaches_scrollable_panels_without_changing_list_keys() {
        for panel in [Panel::Vault, Panel::Audit] {
            assert_eq!(
                classify_key(&panel_ctx(panel, "up")),
                UiAction::MoveSelection(-1),
                "{panel:?}/up"
            );
            assert_eq!(
                classify_key(&panel_ctx(panel, "down")),
                UiAction::MoveSelection(1),
                "{panel:?}/down"
            );
        }
        // The generator and settings bodies track a `ScrollHandle` too, so the
        // page/edge keys reuse the list intents to scroll them. Both key tables
        // above remain byte-for-byte unchanged.
        for panel in [Panel::Generator, Panel::Settings] {
            for (key, expected) in [
                ("up", UiAction::MoveSelection(-1)),
                ("down", UiAction::MoveSelection(1)),
                ("pageup", UiAction::MoveSelectionPage(-1)),
                ("pagedown", UiAction::MoveSelectionPage(1)),
                ("home", UiAction::MoveSelectionToEdge(SelectionEdge::First)),
                ("end", UiAction::MoveSelectionToEdge(SelectionEdge::Last)),
            ] {
                assert_eq!(
                    classify_key(&panel_ctx(panel, key)),
                    expected,
                    "{panel:?}/{key}"
                );
            }
        }
    }

    #[::core::prelude::v1::test]
    fn paging_keys_stay_unbound_in_every_editing_mode() {
        for key in ["pageup", "pagedown", "home", "end"] {
            let mut ctx = panel_ctx(Panel::Vault, key);
            ctx.searching = true;
            assert_eq!(classify_key(&ctx), UiAction::None, "search/{key}");

            ctx.searching = false;
            ctx.panel = Panel::Settings;
            ctx.editing_settings = true;
            assert_eq!(classify_key(&ctx), UiAction::None, "settings/{key}");

            // The generator's editing guard returns before the scroll helper.
            ctx.panel = Panel::Generator;
            assert_eq!(classify_key(&ctx), UiAction::None, "generator/{key}");

            ctx.editing_settings = false;
            ctx.screen = Screen::Locked;
            ctx.editing_auth = true;
            assert_eq!(classify_key(&ctx), UiAction::None, "auth/{key}");
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod single_character_text_tests {
    use super::*;

    fn editing_ctx<'a>(key: &'a str, key_char: Option<&'a str>) -> KeyContext<'a> {
        KeyContext {
            screen: Screen::Locked,
            panel: Panel::Vault,
            key,
            key_char,
            modifiers: KeyModifiers::default(),
            editing_auth: true,
            searching: false,
            editing_settings: false,
            login_failed: false,
            has_audit_report: false,
            query_nonempty: false,
        }
    }

    #[::core::prelude::v1::test]
    fn typed_text_accepts_only_a_single_character_glyph() {
        let ctx = editing_ctx("s", Some("ß"));
        assert_eq!(typed_text(&ctx), Some("ß"));

        // A multi-character `key_char` is never a single glyph: neither an
        // echoed function-key name nor a genuine IME commit.
        assert_eq!(typed_text(&editing_ctx("f1", Some("F1"))), None);
        assert_eq!(typed_text(&editing_ctx("unknown", Some("日本語"))), None);

        // The physical-key and `space` fallbacks are unchanged.
        assert_eq!(typed_text(&editing_ctx("x", None)), Some("x"));
        assert_eq!(typed_text(&editing_ctx("space", None)), Some(" "));
        assert_eq!(typed_text(&editing_ctx("x", Some(""))), Some("x"));
    }

    #[::core::prelude::v1::test]
    fn non_text_key_names_cover_function_and_control_keys() {
        for name in [
            "f1",
            "F1",
            "f2",
            "F12",
            "f24",
            "escape",
            "Enter",
            "backspace",
            "pageup",
            "arrowleft",
        ] {
            assert!(is_non_text_key_name(name), "{name} must carry no text");
        }
        for name in ["space", "a", "unknown", "日本語"] {
            assert!(
                !is_non_text_key_name(name),
                "{name} must not be treated as a control key"
            );
        }
    }

    #[::core::prelude::v1::test]
    fn out_of_range_function_key_names_are_non_text() {
        // The old F1..=F24 window let an echoed `F0`/`F25` reach `composed_text`
        // and be inserted as a literal into a focused field.
        for name in [
            "f0", "F0", "f25", "F25", "f30", "f35", "f99", "f000", "arrowf25",
        ] {
            assert!(is_non_text_key_name(name), "{name} must carry no text");
        }
        // A bare `f` and names that merely start with `f` remain printable.
        for name in ["f", "F", "field", "f1a", "space", "日本語"] {
            assert!(
                !is_non_text_key_name(name),
                "{name} must not be treated as a control key"
            );
        }
    }

    #[::core::prelude::v1::test]
    fn out_of_range_function_keys_never_insert_text_while_editing() {
        for (key, key_char) in [
            ("f0", Some("F0")),
            ("f25", Some("F25")),
            ("F25", Some("f25")),
            ("f0", None),
        ] {
            let mut ctx = editing_ctx(key, key_char);
            assert_eq!(composed_text(&ctx), None, "{key}/{key_char:?}");
            assert_eq!(insertable_text(&ctx), None, "{key}/{key_char:?}");

            assert_eq!(classify_key(&ctx), UiAction::None, "auth/{key}");

            ctx.editing_auth = false;
            ctx.screen = Screen::Unlocked;
            ctx.searching = true;
            assert_eq!(classify_key(&ctx), UiAction::None, "search/{key}");

            ctx.searching = false;
            ctx.panel = Panel::Settings;
            ctx.editing_settings = true;
            assert_eq!(classify_key(&ctx), UiAction::None, "settings/{key}");

            // Alt must not revive the echoed key name through the text fallback.
            ctx.modifiers.alt = true;
            assert_eq!(classify_key(&ctx), UiAction::None, "settings/alt/{key}");
        }
    }

    #[::core::prelude::v1::test]
    fn every_enumerated_non_text_key_name_is_non_text() {
        // Mirrors the complete list in `is_non_text_key_name`'s `matches!`:
        // every name enumerated there must be classified as carrying no text.
        for name in [
            "escape",
            "esc",
            "enter",
            "return",
            "backspace",
            "tab",
            "delete",
            "del",
            "insert",
            "ins",
            "clear",
            "pause",
            "print",
            "capslock",
            "shift",
            "control",
            "alt",
            "platform",
            "function",
        ] {
            assert!(is_non_text_key_name(name), "{name} must carry no text");
        }
    }

    #[::core::prelude::v1::test]
    fn composed_text_keeps_ime_and_alt_text_but_rejects_key_names() {
        for key in ["unknown", "s"] {
            let ctx = editing_ctx(key, Some("日本語"));
            assert_eq!(composed_text(&ctx), Some("日本語"), "key={key}");
            assert_eq!(insertable_text(&ctx), Some("日本語"), "key={key}");
        }
        for (key, key_char) in [
            ("f1", Some("F1")),
            ("F1", Some("F1")),
            ("f12", Some("f12")),
            ("unknown", Some("F1")),
            ("f1", None),
        ] {
            let ctx = editing_ctx(key, key_char);
            assert_eq!(composed_text(&ctx), None, "{key}/{key_char:?}");
            assert_eq!(insertable_text(&ctx), None, "{key}/{key_char:?}");
        }
    }

    #[::core::prelude::v1::test]
    fn function_keys_are_inert_in_every_editing_mode() {
        for (key, key_char) in [
            ("f1", Some("F1")),
            ("f1", Some("f1")),
            ("f1", None),
            ("F1", Some("F1")),
            ("f12", Some("F12")),
            // Even a stray single-character glyph on a function key stays inert.
            ("f1", Some("\u{f1}")),
        ] {
            let mut ctx = editing_ctx(key, key_char);
            assert_eq!(classify_key(&ctx), UiAction::None, "auth/{key}");

            ctx.editing_auth = false;
            ctx.screen = Screen::Unlocked;
            ctx.searching = true;
            assert_eq!(classify_key(&ctx), UiAction::None, "search/{key}");

            ctx.searching = false;
            ctx.panel = Panel::Settings;
            ctx.editing_settings = true;
            assert_eq!(classify_key(&ctx), UiAction::None, "settings/{key}");

            // Alt must not revive a function key through the text fallback.
            ctx.modifiers.alt = true;
            assert_eq!(classify_key(&ctx), UiAction::None, "settings/alt/{key}");
        }
    }

    #[::core::prelude::v1::test]
    fn alt_multi_character_text_still_reaches_every_editing_mode() {
        let mut ctx = editing_ctx("unknown", Some("日本語"));
        ctx.modifiers.alt = true;
        assert_eq!(
            classify_key(&ctx),
            UiAction::InsertAuthText("日本語".into())
        );

        ctx.editing_auth = false;
        ctx.screen = Screen::Unlocked;
        ctx.searching = true;
        assert_eq!(
            classify_key(&ctx),
            UiAction::InsertSearchText("日本語".into())
        );

        ctx.searching = false;
        ctx.panel = Panel::Settings;
        ctx.editing_settings = true;
        assert_eq!(
            classify_key(&ctx),
            UiAction::InsertSettingsText("日本語".into())
        );
    }
}
