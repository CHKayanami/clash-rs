use std::{
    collections::HashMap,
    mem,
    time::{Duration, Instant},
};

use shadowsocks::security::replay::PacketWindow;

// A valid SS2022 timestamp can be 30 seconds in the future and is accepted
// until 30 seconds afterwards. Keep windows longer than that entire interval
// so expiring one cannot make an old authenticated packet valid again.
const SESSION_TTL: Duration = Duration::from_secs(120);
const MAX_SERVER_SESSIONS: usize = 64;

#[derive(Default)]
pub(super) enum ServerSessions {
    #[default]
    Empty,
    Single(Box<(u64, PacketWindow, Instant)>),
    Multi(HashMap<u64, (PacketWindow, Instant)>),
}

impl ServerSessions {
    #[cfg(test)]
    fn len(&self) -> usize {
        match self {
            Self::Empty => 0,
            Self::Single(_) => 1,
            Self::Multi(windows) => windows.len(),
        }
    }

    pub(super) fn check_and_set(
        &mut self,
        session_id: u64,
        packet_id: u64,
        now: Instant,
    ) -> bool {
        match self {
            Self::Empty => {
                let mut window = PacketWindow::new();
                window.check_and_set(packet_id);
                *self = Self::Single(Box::new((session_id, window, now)));
                false
            }
            Self::Single(entry) => {
                if entry.0 == session_id {
                    if entry.1.check_and_set(packet_id) {
                        return true;
                    }
                    entry.2 = now;
                    return false;
                }
                let Self::Single(prev) = mem::take(self) else {
                    unreachable!("checked single session state");
                };
                let (prev_id, prev_window, prev_last_seen) = *prev;
                let mut windows = HashMap::with_capacity(2);
                windows.insert(prev_id, (prev_window, prev_last_seen));
                let mut new_window = PacketWindow::new();
                new_window.check_and_set(packet_id);
                windows.insert(session_id, (new_window, now));
                *self = Self::Multi(windows);
                false
            }
            Self::Multi(windows) => {
                if windows.len() >= MAX_SERVER_SESSIONS
                    && !windows.contains_key(&session_id)
                {
                    windows.retain(|_, (_, last_seen)| {
                        now.duration_since(*last_seen) < SESSION_TTL
                    });
                    // Do not evict live windows: that would allow replays simply
                    // by alternating enough authenticated server sessions.
                    if windows.len() >= MAX_SERVER_SESSIONS {
                        return true;
                    }
                }
                let (window, last_seen) = windows
                    .entry(session_id)
                    .or_insert_with(|| (PacketWindow::new(), now));
                if window.check_and_set(packet_id) {
                    return true;
                }
                *last_seen = now;
                false
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn single_session_stays_boxed_and_migrates_state_on_second_session() {
        let mut sessions = ServerSessions::default();
        assert!(matches!(sessions, ServerSessions::Empty));
        let now = Instant::now();
        assert!(!sessions.check_and_set(1, 10, now));
        assert!(matches!(sessions, ServerSessions::Single(_)));
        assert!(sessions.check_and_set(1, 10, now));
        assert!(!sessions.check_and_set(1, 9, now));
        assert!(matches!(sessions, ServerSessions::Single(_)));

        let later = now + Duration::from_secs(10);
        assert!(!sessions.check_and_set(2, 5, later));
        assert!(matches!(sessions, ServerSessions::Multi(_)));
        assert_eq!(sessions.len(), 2);
        // Migrated window keeps rejecting earlier packets from session 1.
        assert!(sessions.check_and_set(1, 10, later));
        assert!(sessions.check_and_set(1, 9, later));
        assert!(sessions.check_and_set(2, 5, later));

        // Migrated last_seen participates in TTL expiry when capacity is reached.
        let mut sessions = ServerSessions::default();
        assert!(!sessions.check_and_set(0, 0, now));
        assert!(!sessions.check_and_set(1, 0, now));
        for id in 2..MAX_SERVER_SESSIONS as u64 {
            assert!(!sessions.check_and_set(id, 0, later));
        }
        let expiry = now + SESSION_TTL;
        assert!(!sessions.check_and_set(100, 0, expiry));
        assert_eq!(sessions.len(), MAX_SERVER_SESSIONS - 1);
        assert!(!sessions.check_and_set(0, 0, expiry));
    }

    #[test]
    fn alternating_sessions_preserve_replay_windows() {
        let mut sessions = ServerSessions::default();
        let now = Instant::now();
        assert!(!sessions.check_and_set(1, 10, now));
        assert!(!sessions.check_and_set(2, 10, now));
        for _ in 0..4 {
            assert!(sessions.check_and_set(1, 10, now));
            assert!(sessions.check_and_set(2, 10, now));
        }
        assert!(!sessions.check_and_set(1, 9, now));
        assert!(!sessions.check_and_set(2, 11, now));
    }

    #[test]
    fn session_limit_retains_live_windows_and_reclaims_expired_ones() {
        let mut sessions = ServerSessions::default();
        let now = Instant::now();
        for id in 0..MAX_SERVER_SESSIONS as u64 {
            assert!(!sessions.check_and_set(id, 0, now));
        }
        assert!(sessions.check_and_set(100, 0, now));
        assert!(sessions.check_and_set(0, 0, now));
        let later = now + SESSION_TTL;
        assert!(!sessions.check_and_set(0, 1, later));
        assert!(!sessions.check_and_set(100, 0, later));
        assert!(sessions.check_and_set(0, 1, later));
        assert_eq!(sessions.len(), 2);
    }
}
