//! Clipboard state with automatic restoration of the previous contents.
//!
//! State transitions are pure; the GPUI clipboard I/O lives in the callers so
//! they can be tested independently.

use std::time::{Duration, Instant};

use zeroize::Zeroizing;

/// Tracks the clipboard contents from before the first pending secret copy.
///
/// The contents are restored after the delay configured in `Settings`
/// (default 30 seconds) or on lock.
#[derive(Default)]
pub(super) struct ClipboardState {
    restore: Option<Zeroizing<String>>,
    clear_at: Option<Instant>,
}

/// Compute the restore snapshot and deadline for a new secret copy.
///
/// This is a pure transition: it performs no clipboard or GPUI I/O. When a
/// restore is already pending (`pending_restore` is `Some`), the initial
/// snapshot captured before the first copy is preserved so consecutive secret
/// copies never overwrite it with an earlier secret (or drop it if a later read
/// fails), while the deadline is refreshed. When no restore is pending
/// (`pending_restore` is `None`), `current` is captured as the snapshot; `None`
/// means the clipboard text could not be read, so restoration is skipped
/// instead of writing an empty string.
pub(super) fn next_restore_state(
    pending_restore: Option<Option<Zeroizing<String>>>,
    current: Option<String>,
    now: Instant,
    restore_seconds: u64,
) -> (Option<Zeroizing<String>>, Instant) {
    // Wrap `current` in `Zeroizing` before branching so a discarded snapshot on
    // consecutive copies (which holds the previously copied secret) is wiped on
    // drop instead of staying in freed heap memory.
    let current = current.map(Zeroizing::new);
    let snapshot = pending_restore.unwrap_or(current);
    let deadline = now
        .checked_add(Duration::from_secs(restore_seconds))
        .or_else(|| {
            now.checked_add(Duration::from_secs(
                crate::limits::MAX_CLIPBOARD_RESTORE_SECONDS,
            ))
        })
        .unwrap_or(now);
    (snapshot, deadline)
}

impl ClipboardState {
    /// Create an empty state.
    pub(super) fn new() -> Self {
        Self::default()
    }

    /// Whether the previous contents should be restored at `now`.
    pub(super) fn due(&self, now: Instant) -> bool {
        self.clear_at.is_some_and(|deadline| now >= deadline)
    }

    /// Whether a secret is currently pending restoration.
    #[cfg(test)]
    pub(super) fn is_pending(&self) -> bool {
        self.clear_at.is_some()
    }

    /// Record a copy made at `now`, capturing the clipboard text it replaced.
    ///
    /// Each copy refreshes the restoration deadline. If a restore is already
    /// pending, the initial snapshot from before the first copy is preserved so
    /// consecutive secret copies do not overwrite it with an earlier secret.
    /// When no restore is pending and the clipboard could not be read,
    /// `restore` stays empty and restoration is a no-op rather than overwriting
    /// the clipboard with an empty string.
    pub(super) fn begin_copy(
        &mut self,
        current: Option<String>,
        now: Instant,
        restore_seconds: u64,
    ) {
        let pending_restore = if self.clear_at.is_some() {
            Some(self.restore.take())
        } else {
            None
        };
        let (snapshot, deadline) =
            next_restore_state(pending_restore, current, now, restore_seconds);
        self.restore = snapshot;
        self.clear_at = Some(deadline);
    }

    /// Take the text to restore, consuming the pending state.
    ///
    /// Returns `None` when no copy is pending or the original text was
    /// unavailable; callers must not write to the clipboard in that case.
    pub(super) fn take_restore(&mut self) -> Option<Zeroizing<String>> {
        self.clear_at.take()?;
        self.restore.take()
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn due_requires_a_pending_copy_and_elapsed_deadline() {
        let state = ClipboardState::new();
        assert!(!state.due(Instant::now()));
        assert!(!state.is_pending());

        let mut state = ClipboardState::new();
        let now = Instant::now();
        state.begin_copy(Some("original".into()), now, 1);
        assert!(state.is_pending());
        assert!(!state.due(now));
        assert!(state.due(now + Duration::from_secs(2)));
    }

    #[test]
    fn zero_delay_is_due_immediately() {
        let mut state = ClipboardState::new();
        let now = Instant::now();
        state.begin_copy(Some("original".into()), now, 0);
        assert!(state.due(now));
    }

    #[test]
    fn consecutive_copies_restore_the_text_they_replaced() {
        let mut state = ClipboardState::new();
        let now = Instant::now();
        state.begin_copy(Some("original".into()), now, 30);
        state.begin_copy(Some("first secret".into()), now, 30);
        assert_eq!(
            state.take_restore().as_deref(),
            Some(&"original".to_string())
        );
        assert!(!state.is_pending());
    }

    #[test]
    fn unreadable_original_does_not_erase_the_clipboard() {
        let mut state = ClipboardState::new();
        state.begin_copy(None, Instant::now(), 30);
        assert_eq!(state.take_restore(), None);
        assert!(!state.is_pending());
    }

    #[test]
    fn restore_without_a_pending_copy_is_a_no_op() {
        let mut state = ClipboardState::new();
        assert_eq!(state.take_restore(), None);
    }

    #[test]
    fn next_restore_state_uses_the_pre_copy_read_and_refreshes_the_deadline() {
        let now = Instant::now();

        let (snapshot, deadline) = next_restore_state(None, Some("user text".into()), now, 30);
        assert_eq!(snapshot.as_deref(), Some(&"user text".to_string()));
        assert_eq!(deadline, now + Duration::from_secs(30));

        // An unreadable clipboard yields no snapshot, so restore writes nothing.
        let (snapshot, deadline) = next_restore_state(None, None, now, 30);
        assert_eq!(snapshot, None);
        assert_eq!(deadline, now + Duration::from_secs(30));

        // A pending restore preserves the initial snapshot instead of capturing
        // the previously copied secret.
        let (snapshot, deadline) = next_restore_state(
            Some(Some(zeroize::Zeroizing::new("original".to_string()))),
            Some("first secret".into()),
            now,
            30,
        );
        assert_eq!(snapshot.as_deref(), Some(&"original".to_string()));
        assert_eq!(deadline, now + Duration::from_secs(30));

        // If the initial clipboard was unreadable, a pending restore stays None
        // rather than capturing the first copied secret.
        let (snapshot, deadline) =
            next_restore_state(Some(None), Some("first secret".into()), now, 30);
        assert_eq!(snapshot, None);
        assert_eq!(deadline, now + Duration::from_secs(30));
    }

    #[test]
    fn pending_copy_preserves_initial_snapshot_and_refreshes_deadline() {
        let mut state = ClipboardState::new();
        let now = Instant::now();

        state.begin_copy(Some("original".into()), now, 30);
        state.begin_copy(Some("secret A".into()), now + Duration::from_secs(20), 30);

        // The first deadline has passed, but the second copy opened a new
        // window while keeping the non-secret snapshot from before the first copy.
        assert!(!state.due(now + Duration::from_secs(30)));
        assert!(state.due(now + Duration::from_secs(50)));
        assert_eq!(
            state.take_restore().as_deref(),
            Some(&"original".to_string())
        );
        assert!(!state.is_pending());
    }

    #[test]
    fn unreadable_second_copy_preserves_initial_snapshot() {
        let mut state = ClipboardState::new();
        let now = Instant::now();
        state.begin_copy(Some("original".into()), now, 30);
        state.begin_copy(None, now, 30);

        assert!(state.is_pending());
        assert_eq!(
            state.take_restore().as_deref(),
            Some(&"original".to_string())
        );
        assert!(!state.is_pending());
    }

    #[test]
    fn unreadable_first_copy_does_not_capture_second_copy_secret() {
        let mut state = ClipboardState::new();
        let now = Instant::now();
        state.begin_copy(None, now, 30);
        state.begin_copy(Some("first secret".into()), now, 30);

        assert!(state.is_pending());
        assert_eq!(state.take_restore(), None);
        assert!(!state.is_pending());
    }

    #[test]
    fn overflowing_restore_seconds_does_not_panic_and_bounds_deadline() {
        let now = Instant::now();
        let (snapshot, deadline) = next_restore_state(None, Some("original".into()), now, u64::MAX);
        assert_eq!(snapshot.as_deref(), Some(&"original".to_string()));
        assert!(deadline >= now);

        let mut state = ClipboardState::new();
        state.begin_copy(Some("original".into()), now, u64::MAX);
        assert!(state.is_pending());
        assert_eq!(
            state.take_restore().as_deref(),
            Some(&"original".to_string())
        );
    }
}
