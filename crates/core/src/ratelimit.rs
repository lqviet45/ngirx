//! Per-client token bucket rate limiting.
//!
//! Buckets live in a small number of mutex-protected shards so concurrent
//! requests from different clients rarely contend. Memory is bounded by
//! `max_clients`: when a shard is full, clients whose bucket has refilled
//! completely (idle clients) are forgotten, then the least recently seen.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use ngirx_config::RateLimitConfig;

const SHARDS: usize = 16;

#[derive(Debug, Clone, Copy)]
struct Bucket {
    tokens: f64,
    last: Instant,
}

/// Rate limiter for one route.
#[derive(Debug)]
pub struct RateLimiter {
    rate: f64,
    burst: f64,
    per_shard: usize,
    shards: Vec<Mutex<HashMap<u128, Bucket>>>,
}

/// Client key: the IPv4 address, or the /64 prefix of an IPv6 address.
fn client_key(ip: IpAddr) -> u128 {
    match ip {
        IpAddr::V4(v4) => u128::from(v4.to_bits()),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => u128::from(v4.to_bits()),
            None => v6.to_bits() & !((1u128 << 64) - 1),
        },
    }
}

impl RateLimiter {
    pub fn new(cfg: &RateLimitConfig) -> Self {
        Self {
            rate: cfg.requests_per_second,
            burst: f64::from(cfg.burst()),
            per_shard: cfg.max_clients.div_ceil(SHARDS).max(1),
            shards: (0..SHARDS).map(|_| Mutex::new(HashMap::new())).collect(),
        }
    }

    /// Takes one token for `ip`. On refusal returns how long until the next
    /// token is available.
    pub fn check(&self, ip: IpAddr) -> Result<(), Duration> {
        self.check_at(ip, Instant::now())
    }

    fn check_at(&self, ip: IpAddr, now: Instant) -> Result<(), Duration> {
        let key = client_key(ip);
        // The low bits of an IPv4 address / the prefix bits of IPv6 differ
        // the most between clients; mix them for the shard index.
        let mixed = (key ^ (key >> 64) ^ (key >> 32)) as usize;
        let mut shard = match self.shards[mixed % SHARDS].lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };

        if !shard.contains_key(&key) && shard.len() >= self.per_shard {
            self.evict(&mut shard, now);
        }
        let bucket = shard.entry(key).or_insert(Bucket { tokens: self.burst, last: now });
        let elapsed = now.saturating_duration_since(bucket.last).as_secs_f64();
        bucket.tokens = (bucket.tokens + elapsed * self.rate).min(self.burst);
        bucket.last = now;
        if bucket.tokens >= 1.0 {
            bucket.tokens -= 1.0;
            Ok(())
        } else {
            Err(Duration::from_secs_f64((1.0 - bucket.tokens) / self.rate))
        }
    }

    fn evict(&self, shard: &mut HashMap<u128, Bucket>, now: Instant) {
        // Time after which an idle bucket is full again: forgetting it
        // changes nothing for that client.
        let refill = Duration::from_secs_f64(self.burst / self.rate);
        shard.retain(|_, b| now.saturating_duration_since(b.last) < refill);
        if shard.len() >= self.per_shard {
            if let Some(oldest) = shard.iter().min_by_key(|(_, b)| b.last).map(|(k, _)| *k) {
                shard.remove(&oldest);
            }
        }
    }

    /// Number of clients currently tracked (for tests and metrics).
    pub fn tracked_clients(&self) -> usize {
        self.shards.iter().map(|s| s.lock().map_or(0, |g| g.len())).sum()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn limiter(rate: f64, burst: u32, max_clients: usize) -> RateLimiter {
        RateLimiter::new(&RateLimitConfig {
            requests_per_second: rate,
            burst: Some(burst),
            max_clients,
        })
    }

    fn v4(last: u8) -> IpAddr {
        IpAddr::from([198, 51, 100, last])
    }

    #[test]
    fn allows_burst_then_refills() {
        let rl = limiter(2.0, 3, 100);
        let t0 = Instant::now();
        for _ in 0..3 {
            assert!(rl.check_at(v4(1), t0).is_ok());
        }
        let wait = rl.check_at(v4(1), t0).unwrap_err();
        assert!(
            wait > Duration::from_millis(400) && wait <= Duration::from_millis(500),
            "{wait:?}"
        );
        // Other clients have their own bucket.
        assert!(rl.check_at(v4(2), t0).is_ok());
        // Half a second at 2/s gives one token back.
        assert!(rl.check_at(v4(1), t0 + Duration::from_millis(500)).is_ok());
        assert!(rl.check_at(v4(1), t0 + Duration::from_millis(500)).is_err());
        // Never more than `burst` tokens, however long the client was idle.
        let later = t0 + Duration::from_secs(3600);
        for _ in 0..3 {
            assert!(rl.check_at(v4(1), later).is_ok());
        }
        assert!(rl.check_at(v4(1), later).is_err());
    }

    #[test]
    fn groups_ipv6_by_64() {
        let rl = limiter(1.0, 1, 100);
        let t0 = Instant::now();
        let a: IpAddr = "2001:db8:1:2::1".parse().unwrap();
        let b: IpAddr = "2001:db8:1:2:ffff::9".parse().unwrap();
        let other: IpAddr = "2001:db8:1:3::1".parse().unwrap();
        assert!(rl.check_at(a, t0).is_ok());
        assert!(rl.check_at(b, t0).is_err());
        assert!(rl.check_at(other, t0).is_ok());
        // IPv4-mapped IPv6 counts as the IPv4 address.
        let mapped: IpAddr = "::ffff:198.51.100.1".parse().unwrap();
        assert!(rl.check_at(v4(1), t0).is_ok());
        assert!(rl.check_at(mapped, t0).is_err());
    }

    #[test]
    fn memory_is_bounded() {
        let rl = limiter(1.0, 5, 32);
        let t0 = Instant::now();
        for i in 0..2000u32 {
            let ip = IpAddr::from(std::net::Ipv4Addr::from(0x0a00_0000 + i));
            let _ = rl.check_at(ip, t0 + Duration::from_millis(u64::from(i)));
        }
        assert!(rl.tracked_clients() <= 32, "{}", rl.tracked_clients());
    }
}
