//! Fixed-window attempt counters, and short-lived state for multi-step ceremonies.

use std::collections::HashMap;
use std::sync::Mutex;

pub const MINUTE: u64 = 60_000;

#[derive(Default)]
pub struct Limits(Mutex<HashMap<String, (u32, u64)>>);

impl Limits {
    /// Count one attempt against `key`; false once `max` attempts were made within `window_ms`.
    pub fn allow(&self, key: String, max: u32, window_ms: u64, now: u64) -> bool {
        let mut map = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if map.len() > 50_000 {
            map.retain(|_, (_, until)| *until > now);
        }
        let entry = map.entry(key).or_insert((0, now + window_ms));
        if entry.1 <= now {
            *entry = (0, now + window_ms);
        }
        entry.0 += 1;
        entry.0 <= max
    }

    pub fn clear(&self, key: &str) {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).remove(key);
    }
}

/// Server-side half of a passkey ceremony. Each entry can be taken once.
pub struct Flows<T>(Mutex<HashMap<String, (u64, T)>>);

impl<T> Default for Flows<T> {
    fn default() -> Self {
        Self(Mutex::new(HashMap::new()))
    }
}

impl<T> Flows<T> {
    const TTL: u64 = 5 * MINUTE;
    const MAX: usize = 20_000;

    pub fn put(&self, value: T, now: u64) -> Option<String> {
        let mut map = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if map.len() >= Self::MAX {
            map.retain(|_, (until, _)| *until > now);
        }
        if map.len() >= Self::MAX {
            return None;
        }
        let id = hex::encode(crate::random::<16>());
        map.insert(id.clone(), (now + Self::TTL, value));
        Some(id)
    }

    pub fn take(&self, id: &str, now: u64) -> Option<T> {
        let (until, value) = self.0.lock().unwrap_or_else(|e| e.into_inner()).remove(id)?;
        (until > now).then_some(value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn attempts_are_capped_per_key_and_window() {
        let limits = Limits::default();
        let hit = |key: &str, now| limits.allow(key.into(), 2, MINUTE, now);
        assert!(hit("a", 0) && hit("a", 1));
        assert!(!hit("a", 2));
        assert!(hit("b", 2), "other keys are unaffected");
        assert!(hit("a", MINUTE), "a new window starts fresh");
    }

    #[test]
    fn flows_are_single_use_and_expire() {
        let flows = Flows::default();
        let id = flows.put(7, 0).unwrap();
        assert_eq!(flows.take(&id, 1), Some(7));
        assert_eq!(flows.take(&id, 1), None);
        let id = flows.put(7, 0).unwrap();
        assert_eq!(flows.take(&id, Flows::<i32>::TTL), None);
    }
}
