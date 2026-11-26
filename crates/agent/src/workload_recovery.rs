//! Short, bounded deferral of original observations during service verification.
//! This queue carries no assessment or response authority.
use darkaegis_events::Event;
use std::{
    collections::VecDeque,
    time::{Duration, Instant},
};

const CAPACITY: usize = 64;
const MAX_WAIT: Duration = Duration::from_secs(2);

#[derive(Default)]
pub(super) struct Deferred {
    events: VecDeque<(Instant, Event)>,
}

impl Deferred {
    pub(super) fn push(&mut self, received: Instant, event: Event) -> bool {
        if self.events.len() == CAPACITY {
            return false;
        }
        self.events.push_back((received, event));
        true
    }

    pub(super) fn pop(&mut self) -> Option<(Instant, Event)> {
        self.events.pop_front()
    }

    pub(super) fn expire(&mut self, now: Instant) -> usize {
        let before = self.events.len();
        // Requeued observations keep their original admission time, including
        // when another service transition occurs while draining the queue.
        self.events
            .retain(|(received, _)| now.saturating_duration_since(*received) < MAX_WAIT);
        before - self.events.len()
    }
}
