#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use super::super::*;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod r2_ui_110_tests {
    use super::*;

    fn nav_ctx(key: &str) -> KeyContext<'_> {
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

    #[::core::prelude::v1::test]
    fn arrow_prefixed_names_drive_vault_row_movement() {
        // Backends that spell navigation keys with an `arrow` prefix used to
        // fall through to `UiAction::None` in both list panels.
        for (key, delta) in [
            ("up", -1),
            ("down", 1),
            ("arrowup", -1),
            ("arrowdown", 1),
            ("ArrowUp", -1),
            ("ArrowDown", 1),
        ] {
            assert_eq!(
                classify_key(&nav_ctx(key)),
                UiAction::MoveSelection(delta),
                "vault/{key}"
            );
        }

        // Page/Home/End keep their dedicated actions under the same prefix.
        assert_eq!(
            classify_key(&nav_ctx("arrowpageup")),
            UiAction::MoveSelectionPage(-1)
        );
        assert_eq!(
            classify_key(&nav_ctx("arrowpagedown")),
            UiAction::MoveSelectionPage(1)
        );
        assert_eq!(
            classify_key(&nav_ctx("arrowhome")),
            UiAction::MoveSelectionToEdge(SelectionEdge::First)
        );
        assert_eq!(
            classify_key(&nav_ctx("arrowend")),
            UiAction::MoveSelectionToEdge(SelectionEdge::Last)
        );
    }

    #[::core::prelude::v1::test]
    fn arrow_prefixed_names_drive_audit_row_movement() {
        let mut ctx = nav_ctx("arrowup");
        ctx.panel = Panel::Audit;
        assert_eq!(classify_key(&ctx), UiAction::MoveSelection(-1));
        ctx.key = "ArrowDown";
        assert_eq!(classify_key(&ctx), UiAction::MoveSelection(1));
    }

    #[::core::prelude::v1::test]
    fn editing_modes_keep_arrow_prefixed_keys_inert() {
        // Normalizing the command name must not add a list-movement binding:
        // editing modes keep these keys inert (no caret widget yet, R2-UI-128).
        for key in ["arrowup", "ArrowDown", "arrowleft"] {
            let mut ctx = nav_ctx(key);
            ctx.searching = true;
            assert_eq!(classify_key(&ctx), UiAction::None, "search/{key}");

            ctx.searching = false;
            ctx.panel = Panel::Settings;
            ctx.editing_settings = true;
            assert_eq!(classify_key(&ctx), UiAction::None, "settings/{key}");
        }
    }

    #[::core::prelude::v1::test]
    fn confirmed_query_hint_matches_the_reedit_bindings() {
        let hint = CONFIRMED_QUERY_REEDIT_HINT;
        assert!(hint.contains("Backspace"), "{hint}");
        assert!(hint.contains("文字入力（コマンド文字を除く）"), "{hint}");

        let mut ctx = nav_ctx("backspace");
        ctx.query_nonempty = true;
        assert_eq!(classify_key(&ctx), UiAction::BackspaceQuery);
        ctx.key = "a";
        assert_eq!(classify_key(&ctx), UiAction::InsertQueryText("a".into()));

        // Command characters keep their vault bindings even with a confirmed
        // query instead of being inserted, so the hint excludes them.
        ctx.key = "l";
        assert_eq!(classify_key(&ctx), UiAction::Lock);
        ctx.key = "/";
        assert_eq!(classify_key(&ctx), UiAction::StartSearch);
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod r2_ui_119_tests {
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
    fn generator_c_jumps_to_settings_without_shadowing_existing_keys() {
        assert_eq!(
            classify_key(&panel_ctx(Panel::Generator, "c")),
            UiAction::SetPanel(Panel::Settings),
            "generator/c must open settings directly"
        );

        // `n` still means "back to vault", and every generator-own command
        // keeps its existing spelling.
        for (key, expected) in [
            ("n", UiAction::SetPanel(Panel::Vault)),
            ("l", UiAction::Lock),
            ("p", UiAction::GeneratePassword),
            ("h", UiAction::GeneratePassphrase),
            ("y", UiAction::CopyPassword),
            ("Y", UiAction::CopyPassphrase),
            ("w", UiAction::SaveSettings),
            ("d", UiAction::DiscardSettings),
        ] {
            assert_eq!(
                classify_key(&panel_ctx(Panel::Generator, key)),
                expected,
                "generator/{key}"
            );
        }
    }

    #[::core::prelude::v1::test]
    fn settings_n_jumps_to_generator_without_shadowing_existing_keys() {
        assert_eq!(
            classify_key(&panel_ctx(Panel::Settings, "n")),
            UiAction::SetPanel(Panel::Generator),
            "settings/n must open the generator directly"
        );

        // `c` still means "back to vault", and every settings-own command
        // keeps its existing spelling.
        for (key, expected) in [
            ("c", UiAction::SetPanel(Panel::Vault)),
            ("l", UiAction::Lock),
            ("d", UiAction::DiscardSettings),
            ("w", UiAction::SaveSettings),
            ("i", UiAction::AdjustIdleLock(1)),
            ("u", UiAction::AdjustIdleLock(-1)),
            ("1", UiAction::EditSettingsField(SettingsField::ServerUrl)),
            ("2", UiAction::EditSettingsField(SettingsField::Email)),
        ] {
            assert_eq!(
                classify_key(&panel_ctx(Panel::Settings, key)),
                expected,
                "settings/{key}"
            );
        }
    }

    #[::core::prelude::v1::test]
    fn caps_lock_glyphs_keep_the_new_panel_jumps_bound() {
        // `command_key` folds ASCII case, so a Caps Lock glyph must not
        // disable either new jump.
        let mut ctx = panel_ctx(Panel::Generator, "y");
        ctx.key_char = Some("C");
        assert_eq!(
            classify_key(&ctx),
            UiAction::SetPanel(Panel::Settings),
            "generator/C"
        );

        let mut ctx = panel_ctx(Panel::Settings, "y");
        ctx.key_char = Some("N");
        assert_eq!(
            classify_key(&ctx),
            UiAction::SetPanel(Panel::Generator),
            "settings/N"
        );
    }

    #[::core::prelude::v1::test]
    fn editing_modes_do_not_expose_the_new_panel_jumps() {
        // The generator's settings-edit guard returns early for every key.
        let mut ctx = panel_ctx(Panel::Generator, "c");
        ctx.editing_settings = true;
        assert_eq!(classify_key(&ctx), UiAction::None, "generator editing/c");

        // While a settings field is focused, `n` is literal text rather than
        // a panel jump, like every other printable command character.
        let mut ctx = panel_ctx(Panel::Settings, "n");
        ctx.editing_settings = true;
        assert_eq!(
            classify_key(&ctx),
            UiAction::InsertSettingsText("n".into()),
            "settings editing/n"
        );
    }

    #[::core::prelude::v1::test]
    fn command_modifiers_still_suppress_the_new_panel_jumps() {
        for (panel, key) in [(Panel::Generator, "c"), (Panel::Settings, "n")] {
            let mut ctx = panel_ctx(panel, key);
            ctx.modifiers.control = true;
            assert_eq!(classify_key(&ctx), UiAction::None, "{panel:?}/ctrl+{key}");
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod r2_ui_150_tests {
    use super::*;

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

    /// Pin the canonical action, then require the alias to produce exactly the
    /// same action from the same state (so a shared wrong action cannot pass).
    fn assert_alias_matches<'a>(mut canonical: KeyContext<'a>, alias: &'a str, expected: UiAction) {
        let canonical_action = classify_key(&canonical);
        assert_eq!(canonical_action, expected, "canonical/{0}", canonical.key);
        canonical.key = alias;
        assert_eq!(classify_key(&canonical), canonical_action, "alias/{alias}");
    }

    #[::core::prelude::v1::test]
    fn alias_names_normalize_at_the_command_choke_point() {
        assert_eq!(&*command_key(&ctx("esc")), "escape");
        assert_eq!(&*command_key(&ctx("ESC")), "escape");
        assert_eq!(&*command_key(&ctx("return")), "enter");
        assert_eq!(&*command_key(&ctx("RETURN")), "enter");
        // A single-character key_char echo must not hide the alias.
        let mut echoed = ctx("return");
        echoed.key_char = Some("\r");
        assert_eq!(&*command_key(&echoed), "enter");
        // Existing normalization and canonical names are unchanged.
        assert_eq!(&*command_key(&ctx("ArrowUp")), "up");
        assert_eq!(&*command_key(&ctx("escape")), "escape");
        assert_eq!(&*command_key(&ctx("enter")), "enter");
    }

    #[::core::prelude::v1::test]
    fn esc_answers_every_escape_binding() {
        let mut auth = ctx("escape");
        auth.screen = Screen::Locked;
        auth.editing_auth = true;
        assert_alias_matches(auth, "esc", UiAction::CancelAuthEdit);

        let mut locked = ctx("escape");
        locked.screen = Screen::Locked;
        assert_alias_matches(locked, "esc", UiAction::quit_or_warn());

        let mut search = ctx("escape");
        search.searching = true;
        assert_alias_matches(search, "esc", UiAction::CancelSearch);

        let mut settings_editing = ctx("escape");
        settings_editing.panel = Panel::Settings;
        settings_editing.editing_settings = true;
        assert_alias_matches(settings_editing, "esc", UiAction::CancelSettingsEdit);

        // The generator shares the settings edit flag: Escape cancels there
        // too, while other keys stay inert (pinned in keys_tests.rs).
        let mut generator_editing = ctx("escape");
        generator_editing.panel = Panel::Generator;
        generator_editing.editing_settings = true;
        assert_alias_matches(generator_editing, "esc", UiAction::CancelSettingsEdit);

        for panel in [
            Panel::Audit,
            Panel::Generator,
            Panel::Settings,
            Panel::Vault,
        ] {
            let mut panel_ctx = ctx("escape");
            panel_ctx.panel = panel;
            assert_alias_matches(panel_ctx, "esc", UiAction::quit_or_warn());
        }

        // A confirmed query still resolves Escape before the insert fallback.
        let mut confirmed = ctx("escape");
        confirmed.query_nonempty = true;
        assert_alias_matches(confirmed, "esc", UiAction::quit_or_warn());
    }

    #[::core::prelude::v1::test]
    fn return_answers_every_enter_binding() {
        let mut auth = ctx("enter");
        auth.screen = Screen::Locked;
        auth.editing_auth = true;
        assert_alias_matches(auth, "return", UiAction::FinishAuthEdit);

        let mut locked = ctx("enter");
        locked.screen = Screen::Locked;
        assert_alias_matches(locked, "return", UiAction::Authenticate);

        let mut search = ctx("enter");
        search.searching = true;
        assert_alias_matches(search, "return", UiAction::FinishSearch);

        let mut audit = ctx("enter");
        audit.panel = Panel::Audit;
        assert_alias_matches(audit, "return", UiAction::focus_selected_audit_row());

        let mut settings_editing = ctx("enter");
        settings_editing.panel = Panel::Settings;
        settings_editing.editing_settings = true;
        assert_alias_matches(settings_editing, "return", UiAction::FinishSettingsEdit);

        // These panels have no Enter binding, so both spellings stay inert.
        for panel in [Panel::Generator, Panel::Settings] {
            let mut panel_ctx = ctx("enter");
            panel_ctx.panel = panel;
            assert_alias_matches(panel_ctx, "return", UiAction::None);
        }
        assert_alias_matches(ctx("enter"), "return", UiAction::None);
        let mut confirmed = ctx("enter");
        confirmed.query_nonempty = true;
        assert_alias_matches(confirmed, "return", UiAction::None);
    }

    #[::core::prelude::v1::test]
    fn aliases_with_an_echoed_key_char_keep_their_command_action() {
        // Backends may echo a name or a control glyph in `key_char`; the
        // physical alias in `key` still decides the command (R2-UI-150).
        for (key, echo, expected) in [
            ("esc", "Esc", UiAction::quit_or_warn()),
            ("esc", "\r", UiAction::quit_or_warn()),
            ("return", "Return", UiAction::None),
            ("return", "\r", UiAction::None),
        ] {
            let mut value = ctx(key);
            value.key_char = Some(echo);
            assert_eq!(classify_key(&value), expected, "{key}/{echo:?}");
        }
    }
}
