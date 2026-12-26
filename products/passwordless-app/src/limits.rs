//! Fixed-window attempt counters, and short-lived state for multi-step ceremonies.

use std::collections::HashMap;
use std::net::IpAddr;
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

/// The part of an address one customer controls: all of an IPv4 address, the first half of an IPv6 one.
pub fn network(ip: &str) -> String {
    match ip.trim().parse::<IpAddr>().map(|ip| ip.to_canonical()) {
        Ok(IpAddr::V6(v6)) => {
            let [a, b, c, d, ..] = v6.segments();
            format!("{a:x}:{b:x}:{c:x}:{d:x}::/64")
        }
        Ok(v4) => v4.to_string(),
        Err(_) => ip.to_string(),
    }
}

struct Flow<T> {
    until: u64,
    owner: String,
    value: T,
}

/// Server-side half of a passkey ceremony. Each entry can be taken once.
pub struct Flows<T>(Mutex<HashMap<String, Flow<T>>>);

impl<T> Default for Flows<T> {
    fn default() -> Self {
        Self(Mutex::new(HashMap::new()))
    }
}

impl<T> Flows<T> {
    const TTL: u64 = 5 * MINUTE;
    const MAX: usize = 20_000;

    /// Keep `value` for the ceremony's second step. An owner who starts more than `max` at once loses
    /// their own oldest, so nobody can fill the table for everyone else.
    pub fn put(&self, owner: String, max: usize, value: T, now: u64) -> String {
        let mut map = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if map.len() >= Self::MAX {
            map.retain(|_, flow| flow.until > now);
        }
        let own = map.values().filter(|flow| flow.owner == owner).count();
        let crowded = if own >= max { Some(owner.as_str()) } else { None };
        if crowded.is_some() || map.len() >= Self::MAX {
            let oldest = map
                .iter()
                .filter(|(_, flow)| crowded.is_none_or(|o| o == flow.owner))
                .min_by_key(|(_, flow)| flow.until)
                .map(|(id, _)| id.clone());
            oldest.and_then(|id| map.remove(&id));
        }
        let id = hex::encode(crate::random::<16>());
        map.insert(id.clone(), Flow { until: now + Self::TTL, owner, value });
        id
    }

    pub fn take(&self, id: &str, now: u64) -> Option<T> {
        let flow = self.0.lock().unwrap_or_else(|e| e.into_inner()).remove(id)?;
        (flow.until > now).then_some(flow.value)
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
        let id = flows.put("a".into(), 5, 7, 0);
        assert_eq!(flows.take(&id, 1), Some(7));
        assert_eq!(flows.take(&id, 1), None);
        let id = flows.put("a".into(), 5, 7, 0);
        assert_eq!(flows.take(&id, Flows::<i32>::TTL), None);
    }

    #[test]
    fn one_owner_cannot_crowd_out_another() {
        let flows = Flows::default();
        let honest = flows.put("honest".into(), 5, 0, 0);
        let mine: Vec<_> = (1..=25_000).map(|n| flows.put("greedy".into(), 5, n, n as u64 % 100)).collect();
        assert_eq!(flows.take(&honest, 100), Some(0));
        assert_eq!(mine.iter().filter(|id| flows.take(id, 100).is_some()).count(), 5);
    }

    #[test]
    fn a_full_table_drops_its_oldest_entry() {
        let flows = Flows::default();
        let ids: Vec<_> = (0..=Flows::<usize>::MAX).map(|n| flows.put(n.to_string(), 5, n, (n > 0) as u64)).collect();
        assert_eq!(flows.take(&ids[0], 1), None);
        assert_eq!(flows.take(&ids[1], 1), Some(1));
        assert_eq!(flows.take(ids.last().unwrap(), 1), Some(Flows::<usize>::MAX));
    }

    #[test]
    fn an_ipv6_customer_counts_once() {
        assert_eq!(network("2001:db8:1:2:3::9"), network("2001:db8:1:2:ffff::1"));
        assert_ne!(network("2001:db8:1:2::1"), network("2001:db8:1:3::1"));
        assert_eq!(network("::ffff:203.0.113.7"), "203.0.113.7");
        assert_ne!(network("203.0.113.7"), network("203.0.113.8"));
    }
}
