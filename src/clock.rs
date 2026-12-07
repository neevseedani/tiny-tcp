use std::cell::Cell;
use std::cmp::Ordering;
use std::rc::Rc;

/// Milliseconds since an arbitrary epoch (virtual or wall-derived).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Instant(pub u64);

impl Instant {
    pub fn saturating_duration_since(self, earlier: Instant) -> u64 {
        self.0.saturating_sub(earlier.0)
    }
}

impl PartialOrd for Instant {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Instant {
    fn cmp(&self, other: &Self) -> Ordering {
        self.0.cmp(&other.0)
    }
}

pub trait Clock {
    fn now(&self) -> Instant;
}

/// Deterministic clock advanced explicitly by tests and demos.
#[derive(Clone)]
pub struct VirtualClock {
    ms: Rc<Cell<u64>>,
}

impl VirtualClock {
    pub fn new() -> Self {
        Self {
            ms: Rc::new(Cell::new(0)),
        }
    }

    pub fn now(&self) -> Instant {
        Instant(self.ms.get())
    }

    pub fn advance(&self, ms: u64) {
        self.ms.set(self.ms.get().saturating_add(ms));
    }

    pub fn set(&self, ms: u64) {
        self.ms.set(ms);
    }
}

impl Default for VirtualClock {
    fn default() -> Self {
        Self::new()
    }
}

impl Clock for VirtualClock {
    fn now(&self) -> Instant {
        VirtualClock::now(self)
    }
}
