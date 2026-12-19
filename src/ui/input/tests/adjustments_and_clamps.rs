use super::*;

#[::core::prelude::v1::test]
fn no_generated_copy_status_keeps_the_unsaved_marker() {
    for kind in ["パスワード", "パスフレーズ"] {
        let clean = no_generated_copy_status(kind, false);
        assert_eq!(clean, crate::ui::logic::no_generated_status(kind));
        assert!(!clean.contains("[未保存"), "{clean}");

        let dirty = no_generated_copy_status(kind, true);
        assert_eq!(
            dirty,
            crate::ui::app::status_with_unsaved(&clean, true),
            "{kind}"
        );
        assert!(dirty.contains("[未保存の設定変更があります]"), "{dirty}");
        assert!(dirty.contains("生成パネルで生成してください"), "{dirty}");
    }
}

#[::core::prelude::v1::test]
fn seconds_adjust_status_keeps_save_hint_and_unsaved_marker() {
    let clean = seconds_adjust_status("ログインタイムアウト", 31, false);
    assert_eq!(
        clean,
        "ログインタイムアウトを変更しました: 31秒（w: 保存 / d: 破棄）"
    );
    assert!(!clean.contains("[未保存"), "{clean}");

    // The seconds-based 3/4 and 5/6 branches mark the settings dirty
    // before writing the status, so the unsaved marker must survive.
    let dirty = seconds_adjust_status("ログインタイムアウト", 31, true);
    assert_eq!(
        dirty,
        crate::ui::app::status_with_unsaved(clean.as_str(), true)
    );
    assert!(dirty.contains("[未保存の設定変更があります]"), "{dirty}");
    assert!(dirty.contains("w: 保存 / d: 破棄"), "{dirty}");
}

#[::core::prelude::v1::test]
fn seconds_adjust_status_names_the_adjusted_target() {
    let login = seconds_adjust_status("ログインタイムアウト", 30, false);
    let clipboard = seconds_adjust_status("クリップボード保持", 30, false);

    assert!(login.contains("ログインタイムアウト"), "{login}");
    assert!(!login.contains("クリップボード保持"), "{login}");
    assert!(clipboard.contains("クリップボード保持"), "{clipboard}");
    assert!(!clipboard.contains("ログインタイムアウト"), "{clipboard}");
    // The same value must no longer collapse into one generic status.
    assert_ne!(login, clipboard, "3/4 and 5/6 must be distinguishable");
    assert!(login.contains("30秒"), "{login}");
    assert!(clipboard.contains("30秒"), "{clipboard}");

    let login_dirty = seconds_adjust_status("ログインタイムアウト", 30, true);
    let clipboard_dirty = seconds_adjust_status("クリップボード保持", 30, true);
    assert_ne!(login_dirty, clipboard_dirty);
    assert!(
        login_dirty.contains("[未保存の設定変更があります]"),
        "{login_dirty}"
    );
    assert!(
        clipboard_dirty.contains("[未保存の設定変更があります]"),
        "{clipboard_dirty}"
    );
}

#[::core::prelude::v1::test]
fn idle_lock_adjust_status_reports_minutes_not_seconds() {
    let clean = idle_lock_adjust_status(360, false);
    assert_eq!(clean, "分を変更しました: 6分（w: 保存 / d: 破棄）");
    assert!(!clean.contains("秒"), "{clean}");

    let dirty = idle_lock_adjust_status(360, true);
    assert_eq!(
        dirty,
        crate::ui::app::status_with_unsaved(clean.as_str(), true)
    );
    assert!(dirty.contains("[未保存の設定変更があります]"), "{dirty}");
    assert!(dirty.contains("w: 保存 / d: 破棄"), "{dirty}");

    // The 3-6 fields really are seconds-based and keep their unit.
    assert_eq!(
        seconds_adjust_status("ログインタイムアウト", 31, false),
        "ログインタイムアウトを変更しました: 31秒（w: 保存 / d: 破棄）"
    );
    assert!(!seconds_adjust_status("ログインタイムアウト", 31, false).contains("分を変更"));
}

#[::core::prelude::v1::test]
fn idle_lock_keys_route_to_the_minute_status() {
    for (key, delta) in [("i", 1), ("u", -1)] {
        let ctx = context(Screen::Unlocked, Panel::Settings, key);
        assert_eq!(classify_key(&ctx), UiAction::AdjustIdleLock(delta));
        assert!(
            idle_lock_adjust_status(360, true).contains("分を変更しました"),
            "{key} must report minutes, not seconds"
        );
    }
}

#[::core::prelude::v1::test]
fn threshold_adjust_status_reports_the_change_and_unsaved_marker() {
    let thresholds = crate::health::Thresholds {
        weak_bits: 45,
        stale_days: 395,
    };
    let clean = threshold_adjust_status(thresholds, false);
    assert_eq!(
        clean,
        "監査閾値を変更しました: 弱パスワード < 45 bit / 更新が古い: 395 日以上（w: 保存 / d: 破棄）"
    );
    assert!(!clean.contains("[未保存"), "{clean}");

    // The branch marks the settings dirty before writing the status.
    let dirty = threshold_adjust_status(thresholds, true);
    assert_eq!(dirty, crate::ui::app::status_with_unsaved(&clean, true));
    assert!(dirty.contains("[未保存の設定変更があります]"), "{dirty}");
    assert!(dirty.contains("w: 保存 / d: 破棄"), "{dirty}");

    // Confirm the keys that reach this branch are still the threshold keys.
    for (key, delta) in [("+", 1), ("=", 1), ("-", -1), ("_", -1)] {
        let ctx = context(Screen::Unlocked, Panel::Settings, key);
        assert_eq!(
            classify_key(&ctx),
            UiAction::AdjustThreshold(delta),
            "{key}"
        );
    }
}

#[::core::prelude::v1::test]
fn clamped_settings_adjustments_are_not_reported_as_changes() {
    use crate::health::Thresholds;
    use crate::ui::logic::{adjust_idle_lock, adjust_seconds, adjust_thresholds};

    // At a bound the clamp returns the stored value unchanged, so the
    // dispatcher must skip both the "変更しました" status and the unsaved
    // marker; it reports the boundary instead.
    let idle_before = crate::limits::MIN_IDLE_LOCK_MINUTES * 60;
    let idle = Adjustment::new(idle_before, adjust_idle_lock(idle_before, -1));
    assert!(!idle.changed, "idle {idle_before} - 1 is clamped");
    assert_eq!(idle.value, idle_before);
    let idle = Adjustment::new(idle_before, adjust_idle_lock(idle_before, 1));
    assert!(
        idle.changed,
        "a step away from the bound still changes idle"
    );

    // Both seconds-based settings share the same 1..=3600 bounds.
    for (before, delta) in [
        (crate::limits::MIN_LOGIN_TIMEOUT_SECONDS, -1),
        (crate::limits::MAX_LOGIN_TIMEOUT_SECONDS, 1),
    ] {
        let adj = Adjustment::new(before, adjust_seconds(before, delta));
        assert!(!adj.changed, "seconds {before} / {delta} is clamped");
        assert_eq!(adj.value, before);
    }

    // Both threshold fields clamp at their shared bounds.
    let at_max = Thresholds {
        weak_bits: crate::limits::MAX_WEAK_BITS,
        stale_days: crate::limits::MAX_STALE_DAYS,
    };
    let adj = Adjustment::new(at_max, adjust_thresholds(at_max, 1));
    assert!(!adj.changed);
    assert_eq!(adj.value, at_max);

    let at_min = Thresholds {
        weak_bits: crate::limits::MIN_WEAK_BITS,
        stale_days: crate::limits::MIN_STALE_DAYS,
    };
    let adj = Adjustment::new(at_min, adjust_thresholds(at_min, -1));
    assert!(!adj.changed);
    assert_eq!(adj.value, at_min);
}

#[::core::prelude::v1::test]
fn effective_settings_adjustments_are_reported_as_changes() {
    use crate::health::Thresholds;
    use crate::ui::logic::{adjust_idle_lock, adjust_seconds, adjust_thresholds};

    // Guard the positive case too: the fix must not silence real changes.
    let idle = Adjustment::new(300, adjust_idle_lock(300, 1));
    assert!(idle.changed);
    assert_eq!(idle.value, 360);

    for (delta, expected) in [(1, 31), (-1, 29)] {
        let adj = Adjustment::new(30, adjust_seconds(30, delta));
        assert!(adj.changed, "delta={delta}");
        assert_eq!(adj.value, expected);
    }

    let base = Thresholds::default();
    let adj = Adjustment::new(base, adjust_thresholds(base, 1));
    assert!(adj.changed);
    assert_ne!(adj.value, base);
}

#[::core::prelude::v1::test]
fn generator_and_settings_panels_scroll_with_navigation_keys() {
    // These panels now own ScrollHandles: the same actions that move a
    // vault selection drive their vertical scroll offset instead.
    use crate::ui::keys::SelectionEdge;
    for panel in [Panel::Generator, Panel::Settings] {
        for (key, expected) in [
            ("up", UiAction::MoveSelection(-1)),
            ("down", UiAction::MoveSelection(1)),
            ("arrowup", UiAction::MoveSelection(-1)),
            ("arrowdown", UiAction::MoveSelection(1)),
            ("pageup", UiAction::MoveSelectionPage(-1)),
            ("pagedown", UiAction::MoveSelectionPage(1)),
            ("home", UiAction::MoveSelectionToEdge(SelectionEdge::First)),
            ("end", UiAction::MoveSelectionToEdge(SelectionEdge::Last)),
        ] {
            assert_eq!(
                classify_key(&context(Screen::Unlocked, panel, key)),
                expected,
                "{panel:?}/{key}"
            );
        }
    }
    // The vault list still maps Up to the same action, so the dispatcher
    // (not the classifier) decides whether it moves a row or a scroll.
    assert_eq!(
        classify_key(&context(Screen::Unlocked, Panel::Vault, "up")),
        UiAction::MoveSelection(-1)
    );
}

#[::core::prelude::v1::test]
fn edge_delta_also_drives_the_audit_row_clamp() {
    let next_audit = crate::ui::app::next_audit_row;
    for (edge, expected) in [
        (SelectionEdge::First, Some(0)),
        (SelectionEdge::Last, Some(2)),
    ] {
        let delta = edge_move_delta(None, 3, edge).expect("three rows exist");
        assert_eq!(next_audit(None, delta, 3), expected, "{edge:?}");
    }

    let delta = edge_move_delta(Some(1), 3, SelectionEdge::Last).expect("three rows exist");
    assert_eq!(next_audit(Some(1), delta, 3), Some(2));

    // A stale highlight past the end is clamped by the shared helper too.
    let delta = edge_move_delta(Some(99), 3, SelectionEdge::Last).expect("three rows exist");
    assert_eq!(delta, 0);
    assert_eq!(next_audit(Some(99), delta, 3), Some(2));
}

#[::core::prelude::v1::test]
fn generator_key_changes_detects_clamped_boundaries() {
    let mut settings = crate::settings::Settings::default();

    // `+` at the maximum and `-` at the minimum are clamped to identical
    // values, so the dispatcher must skip the change announcement.
    settings.password_generator.length = crate::limits::MAX_PASSWORD_LENGTH;
    settings.passphrase_generator.words = crate::limits::MAX_PASSPHRASE_WORDS;
    assert!(!generator_key_changes(&settings, GeneratorOption::LengthUp));
    assert!(generator_key_changes(
        &settings,
        GeneratorOption::LengthDown
    ));

    settings.password_generator.length = crate::limits::MIN_PASSWORD_LENGTH;
    settings.passphrase_generator.words = crate::limits::MIN_PASSPHRASE_WORDS;
    assert!(!generator_key_changes(
        &settings,
        GeneratorOption::LengthDown
    ));
    assert!(generator_key_changes(&settings, GeneratorOption::LengthUp));

    // Every toggle still changes a stored value, at any boundary.
    for option in [
        GeneratorOption::Lowercase,
        GeneratorOption::Uppercase,
        GeneratorOption::Digits,
        GeneratorOption::Symbols,
        GeneratorOption::AvoidAmbiguous,
        GeneratorOption::Capitalize,
        GeneratorOption::IncludeNumber,
        GeneratorOption::Separator,
    ] {
        assert!(generator_key_changes(&settings, option), "{option:?}");
    }
}

#[::core::prelude::v1::test]
fn generator_adjust_status_shows_the_new_value_and_unsaved_marker() {
    let mut settings = crate::settings::Settings::default();
    crate::ui::keys::apply_generator_key(&mut settings, GeneratorOption::LengthUp);
    let value = generator_value_text(&settings, GeneratorOption::LengthUp);
    assert_eq!(value, "パスワード 21 文字 / パスフレーズ 5 語");

    let clean = generator_adjust_status(&value, false);
    assert_eq!(
        clean,
        "生成設定を変更しました: パスワード 21 文字 / パスフレーズ 5 語（w: 保存 / d: 破棄）"
    );
    assert!(!clean.contains("[未保存"), "{clean}");
    let dirty = generator_adjust_status(&value, true);
    assert_eq!(dirty, crate::ui::app::status_with_unsaved(&clean, true));
    assert!(dirty.contains("[未保存の設定変更があります]"), "{dirty}");
}

#[::core::prelude::v1::test]
fn adjusted_values_are_included_in_time_and_threshold_statuses() {
    assert!(seconds_adjust_status("ログインタイムアウト", 1, false).contains("1秒"));
    assert_ne!(
        seconds_adjust_status("ログインタイムアウト", 1, false),
        seconds_adjust_status("ログインタイムアウト", 2, false)
    );
    assert!(idle_lock_adjust_status(90, false).contains("1分30秒"));

    let thresholds = crate::health::Thresholds {
        weak_bits: 50,
        stale_days: 400,
    };
    let status = threshold_adjust_status(thresholds, false);
    assert!(status.contains("50 bit"), "{status}");
    assert!(status.contains("400 日"), "{status}");
    assert_ne!(
        status,
        threshold_adjust_status(
            crate::health::Thresholds {
                weak_bits: 55,
                stale_days: 400
            },
            false
        )
    );
}

#[::core::prelude::v1::test]
fn generator_value_text_describes_each_option_after_the_change() {
    let mut settings = crate::settings::Settings::default();
    for (option, expected) in [
        (GeneratorOption::Lowercase, "英小文字: 無効"),
        (GeneratorOption::Uppercase, "英大文字: 無効"),
        (GeneratorOption::Digits, "数字: 無効"),
        (GeneratorOption::Symbols, "記号: 無効"),
        (
            GeneratorOption::AvoidAmbiguous,
            "紛らわしい文字を除外: 有効",
        ),
        (GeneratorOption::Capitalize, "先頭大文字: 無効"),
        (GeneratorOption::IncludeNumber, "数字を含める: 有効"),
        (GeneratorOption::Separator, "区切り: ."),
    ] {
        crate::ui::keys::apply_generator_key(&mut settings, option);
        assert_eq!(
            generator_value_text(&settings, option),
            expected,
            "{option:?}"
        );
    }

    settings.passphrase_generator.separator = String::new();
    assert_eq!(
        generator_value_text(&settings, GeneratorOption::Separator),
        "区切り: (なし)"
    );
}

#[::core::prelude::v1::test]
fn clamp_boundary_status_names_the_bound_and_keeps_the_marker() {
    for (edge, named, other) in [
        (ClampEdge::Upper, "上限", "下限"),
        (ClampEdge::Lower, "下限", "上限"),
    ] {
        let clean = clamp_boundary_status("自動ロック", edge, false);
        assert!(clean.contains(named), "{clean}");
        assert!(!clean.contains(other), "{clean}");
        assert!(!clean.contains("[未保存"), "{clean}");

        let dirty = clamp_boundary_status("自動ロック", edge, true);
        assert_eq!(dirty, crate::ui::app::status_with_unsaved(&clean, true));
        assert!(dirty.contains("[未保存の設定変更があります]"), "{dirty}");
    }

    assert_eq!(clamp_edge_for_delta(1), ClampEdge::Upper);
    assert_eq!(clamp_edge_for_delta(-1), ClampEdge::Lower);
    assert_eq!(
        threshold_boundary_status(1, false),
        clamp_boundary_status("監査閾値", ClampEdge::Upper, false)
    );
    assert_eq!(
        idle_lock_boundary_status(-1, false),
        clamp_boundary_status("自動ロック", ClampEdge::Lower, false)
    );
    assert_eq!(
        seconds_boundary_status("復元", 1, false),
        clamp_boundary_status("復元", ClampEdge::Upper, false)
    );
}

#[::core::prelude::v1::test]
fn generator_clamp_edge_only_comes_from_the_length_keys() {
    assert_eq!(
        generator_clamp_edge(GeneratorOption::LengthUp),
        Some(ClampEdge::Upper)
    );
    assert_eq!(
        generator_clamp_edge(GeneratorOption::LengthDown),
        Some(ClampEdge::Lower)
    );
    for option in [
        GeneratorOption::Lowercase,
        GeneratorOption::Uppercase,
        GeneratorOption::Digits,
        GeneratorOption::Symbols,
        GeneratorOption::AvoidAmbiguous,
        GeneratorOption::Capitalize,
        GeneratorOption::IncludeNumber,
        GeneratorOption::Separator,
    ] {
        assert_eq!(generator_clamp_edge(option), None, "{option:?}");
    }
}
