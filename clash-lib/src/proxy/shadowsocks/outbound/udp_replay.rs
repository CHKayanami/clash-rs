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

pub(super) struct ServerWindow {
    window: PacketWindow,
    last_seen: Instant,
}

impl ServerWindow {
    fn new(now: Instant) -> Self {
        Self { window: PacketWindow::new(), last_seen: now }
    }

    fn check_and_set(&mut self, packet_id: u64, now: Instant) -> bool {
        if self.window.check_and_set(packet_id) {
            return true;
        }
        self.last_seen = now;
        false
    }
}

#[derive(Default)]
pub(super) enum ServerSessions {
    #[default]
    Empty,
    Single { id: u64, state: Box<ServerWindow> },
    Multi(HashMap<u64, ServerWindow>),
}

impl ServerSessions {
    #[cfg(test)]
    fn len(&self) -> usize {
        match self {
            Self::Empty => 0,
            Self::Single { .. } => 1,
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
            Self::Single { id, state } if *id == session_id => {
                return state.check_and_set(packet_id, now);
            }
            Self::Multi(windows) => {
                if windows.len() >= MAX_SERVER_SESSIONS
                    && !windows.contains_key(&session_id)
                {
                    windows.retain(|_, state| {
                        now.duration_since(state.last_seen) < SESSION_TTL
                    });
                    // Evicting a live window would allow replays across sessions.
                    if windows.len() >= MAX_SERVER_SESSIONS {
                        return true;
                    }
                }
                return windows.entry(session_id)
                    .or_insert_with(|| ServerWindow::new(now))
                    .check_and_set(packet_id, now);
            }
            _ => {}
        }

        let mut state = ServerWindow::new(now);
        state.window.check_and_set(packet_id);
        *self = if let Self::Single { id, state: previous } = mem::take(self) {
            Self::Multi(HashMap::from([(id, *previous), (session_id, state)]))
        } else {
            Self::Single { id: session_id, state: Box::new(state) }
        };
        false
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
        assert!(matches!(sessions, ServerSessions::Single { .. }));
        assert!(sessions.check_and_set(1, 10, now));
        assert!(!sessions.check_and_set(1, 9, now));
        assert!(matches!(sessions, ServerSessions::Single { .. }));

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
