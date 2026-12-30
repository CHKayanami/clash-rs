use parking_lot::Mutex;
use tokio::sync::Notify;

#[derive(Clone, Copy, Eq, PartialEq)]
enum PoolState {
    Open,
    Closing,
    Interrupted,
    Closed,
}

struct AdmissionState {
    phase: PoolState,
    in_flight: usize,
}

pub struct AdmissionGate {
    state: Mutex<AdmissionState>,
    changed: Notify,
}

pub struct AdmissionPermit<'a> {
    gate: &'a AdmissionGate,
}

pub struct ClosePermit<'a> {
    gate: &'a AdmissionGate,
    armed: bool,
}

impl Default for AdmissionGate {
    fn default() -> Self {
        Self::new()
    }
}

impl AdmissionGate {
    pub fn new() -> Self {
        Self {
            state: Mutex::new(AdmissionState {
                phase: PoolState::Open,
                in_flight: 0,
            }),
            changed: Notify::new(),
        }
    }

    pub fn admit(&self) -> Option<AdmissionPermit<'_>> {
        let mut state = self.state.lock();
        if state.phase != PoolState::Open {
            return None;
        }
        state.in_flight += 1;
        Some(AdmissionPermit { gate: self })
    }

    pub async fn acquire_close(&self) -> Option<ClosePermit<'_>> {
        loop {
            let changed = self.changed.notified();
            tokio::pin!(changed);
            changed.as_mut().enable();
            {
                let mut state = self.state.lock();
                match state.phase {
                    PoolState::Open | PoolState::Interrupted => {
                        state.phase = PoolState::Closing;
                        return Some(ClosePermit::new(self));
                    }
                    PoolState::Closing => {}
                    PoolState::Closed => return None,
                };
            }
            changed.await;
        }
    }

    pub async fn wait_for_idle(&self) {
        loop {
            let changed = self.changed.notified();
            tokio::pin!(changed);
            changed.as_mut().enable();
            if self.state.lock().in_flight == 0 {
                return;
            }
            changed.await;
        }
    }
}

impl<'a> ClosePermit<'a> {
    fn new(gate: &'a AdmissionGate) -> Self {
        Self { gate, armed: true }
    }

    pub fn complete(mut self) {
        {
            let mut state = self.gate.state.lock();
            state.phase = PoolState::Closed;
        }
        self.armed = false;
        self.gate.changed.notify_waiters();
    }
}

impl Drop for ClosePermit<'_> {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        {
            let mut state = self.gate.state.lock();
            state.phase = PoolState::Interrupted;
        }
        self.gate.changed.notify_waiters();
    }
}

impl Drop for AdmissionPermit<'_> {
    fn drop(&mut self) {
        let became_idle = {
            let mut state = self.gate.state.lock();
            debug_assert!(state.in_flight > 0);
            state.in_flight -= 1;
            state.in_flight == 0
        };
        if became_idle {
            self.gate.changed.notify_waiters();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures::poll;

    #[tokio::test]
    async fn interrupted_close_remains_sealed_and_can_resume() {
        let gate = AdmissionGate::new();
        let request = gate.admit().unwrap();
        let first = gate.acquire_close().await.unwrap();
        let next = gate.acquire_close();
        tokio::pin!(next);
        assert!(poll!(&mut next).is_pending());
        drop(first);
        assert!(gate.admit().is_none());
        let resumed = next.await.unwrap();
        let idle = gate.wait_for_idle();
        tokio::pin!(idle);
        assert!(poll!(&mut idle).is_pending());
        drop(request);
        idle.await;
        resumed.complete();
        assert!(gate.acquire_close().await.is_none());
        assert!(gate.admit().is_none());
    }
}
