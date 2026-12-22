use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

struct Entry {
    started: Instant,
    count: u64,
}

pub struct RateLimiter {
    limit: u64,
    window: Duration,
    entries: Mutex<HashMap<String, Entry>>,
}

impl RateLimiter {
    pub fn new(limit: u64, window: Duration) -> Self {
        Self {
            limit,
            window,
            entries: Mutex::new(HashMap::new()),
        }
    }

    pub fn check(&self, ip: IpAddr) -> bool {
        self.check_at(&ip.to_string(), Instant::now())
    }

    pub fn check_key(&self, key: &str) -> bool {
        self.check_at(key, Instant::now())
    }

    fn check_at(&self, key: &str, now: Instant) -> bool {
        if self.limit == 0 {
            return true;
        }
        let mut entries = self
            .entries
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        if entries.len() > 4096 {
            entries.retain(|_, entry| now.duration_since(entry.started) <= self.window);
        }
        let entry = entries.entry(key.to_string()).or_insert_with(|| Entry {
            started: now,
            count: 0,
        });
        if now.duration_since(entry.started) >= self.window {
            entry.started = now;
            entry.count = 0;
        }
        if entry.count >= self.limit {
            return false;
        }
        entry.count += 1;
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enforces_per_ip_window() {
        let limiter = RateLimiter::new(2, Duration::from_secs(60));
        let ip = "127.0.0.1";
        let now = Instant::now();
        assert!(limiter.check_at(ip, now));
        assert!(limiter.check_at(ip, now));
        assert!(!limiter.check_at(ip, now));
        assert!(limiter.check_at(ip, now + Duration::from_secs(61)));
    }

    #[test]
    fn zero_limit_disables_rate_limiting() {
        let limiter = RateLimiter::new(0, Duration::from_secs(60));
        let ip = "127.0.0.1".parse().unwrap();
        for _ in 0..1000 {
            assert!(limiter.check(ip));
        }
    }

    #[test]
    fn limits_arbitrary_account_keys() {
        let limiter = RateLimiter::new(2, Duration::from_secs(60));
        let now = Instant::now();
        assert!(limiter.check_at("ABCD_alice", now));
        assert!(limiter.check_at("ABCD_alice", now));
        assert!(!limiter.check_at("ABCD_alice", now));
        assert!(limiter.check_at("ABCD_bob", now));
    }
}
