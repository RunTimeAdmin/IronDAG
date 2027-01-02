//! Rate limiting for RPC API
//!
//! Implements token bucket rate limiting (global and per-IP) to prevent abuse.

use dashmap::DashMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::RwLock;
use tokio::time::Instant;

/// Add the tokens earned since `last_refill`. Part of a token counts toward the next
/// refill, unless the bucket is full.
fn refill(tokens: &mut u32, last_refill: &mut Instant, now: Instant, rate: f64, max_tokens: u32) {
    let elapsed = now.saturating_duration_since(*last_refill);
    let earned = (elapsed.as_secs_f64() * rate) as u32;
    if earned == 0 {
        return;
    }
    *tokens = tokens.saturating_add(earned).min(max_tokens);
    *last_refill = if *tokens == max_tokens {
        now
    } else {
        *last_refill + Duration::from_secs_f64(f64::from(earned) / rate)
    };
}

/// Rate limiter using token bucket algorithm
pub struct RateLimiter {
    /// Maximum number of tokens (requests)
    max_tokens: u32,
    /// Current number of tokens
    tokens: Arc<RwLock<u32>>,
    /// Token refill rate (tokens per second)
    refill_rate: f64,
    /// Last refill time
    last_refill: Arc<RwLock<Instant>>,
}

impl RateLimiter {
    /// Create a new rate limiter
    ///
    /// # Arguments
    /// * `max_tokens` - Maximum number of tokens (burst capacity)
    /// * `tokens_per_second` - Token refill rate
    pub fn new(max_tokens: u32, tokens_per_second: f64) -> Self {
        Self {
            max_tokens,
            tokens: Arc::new(RwLock::new(max_tokens)),
            refill_rate: tokens_per_second,
            last_refill: Arc::new(RwLock::new(Instant::now())),
        }
    }

    /// Try to acquire a token (allow a request)
    ///
    /// Returns `true` if request is allowed, `false` if rate limited
    pub async fn try_acquire(&self) -> bool {
        let mut tokens = self.tokens.write().await;
        let mut last_refill = self.last_refill.write().await;

        refill(
            &mut tokens,
            &mut last_refill,
            Instant::now(),
            self.refill_rate,
            self.max_tokens,
        );

        // Try to consume a token
        if *tokens > 0 {
            *tokens -= 1;
            true
        } else {
            false
        }
    }

    /// Get current token count (for monitoring)
    pub async fn current_tokens(&self) -> u32 {
        *self.tokens.read().await
    }
}

/// Most buckets one limiter keeps. An entry is well under 100 bytes, so a full
/// table is a few MB.
const MAX_BUCKETS: usize = 100_000;

/// When the table is full, a sweep may run this soon after the last one.
const FULL_SWEEP_INTERVAL: Duration = Duration::from_secs(1);

/// Per-IP rate limiter: each client IP has its own token bucket.
/// Use when client IP is available (e.g. from HTTP/gRPC) to limit abuse per source.
pub struct PerIpRateLimiter {
    max_tokens: u32,
    refill_rate: f64,
    buckets: DashMap<IpAddr, (u32, Instant)>,
    /// Most buckets kept at once; see `try_acquire`.
    max_buckets: usize,
    /// Buckets idle for longer than this are dropped during a sweep.
    idle_ttl: Duration,
    /// Minimum time between sweeps.
    sweep_interval: Duration,
    /// Last sweep time. A std mutex is fine: it is held only for a comparison.
    last_sweep: std::sync::Mutex<Instant>,
}

impl PerIpRateLimiter {
    pub fn new(max_tokens: u32, tokens_per_second: f64) -> Self {
        Self {
            max_tokens,
            refill_rate: tokens_per_second,
            buckets: DashMap::new(),
            max_buckets: MAX_BUCKETS,
            idle_ttl: Duration::from_secs(600),
            sweep_interval: Duration::from_secs(60),
            last_sweep: std::sync::Mutex::new(Instant::now()),
        }
    }

    /// Drop buckets that have refilled to capacity or have been idle beyond the TTL.
    ///
    /// A full bucket behaves exactly like a missing bucket: the next request
    /// inserts a full one. Dropping it therefore does not change admission
    /// behavior. This bounds memory use under many-source-IP traffic. Runs only
    /// if the last sweep was at least `interval` ago.
    fn maybe_sweep(&self, now: Instant, interval: Duration) {
        let mut last = match self.last_sweep.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        if now.duration_since(*last) < interval {
            return;
        }
        *last = now;
        drop(last);

        let max_tokens = self.max_tokens;
        let idle_ttl = self.idle_ttl;
        let refill_rate = self.refill_rate;
        self.buckets.retain(|_, (tokens, last_refill)| {
            // The stored count is from the bucket's last request; add what has
            // refilled since.
            let idle = now.saturating_duration_since(*last_refill);
            let refilled = (idle.as_secs_f64() * refill_rate) as u32;
            tokens.saturating_add(refilled) < max_tokens && idle < idle_ttl
        });
    }

    /// Whether `try_acquire` would find a token in this IP's bucket. Takes none.
    pub fn has_token(&self, ip: IpAddr) -> bool {
        self.buckets
            .get(&crate::network::peer_ip_key(ip))
            .is_none_or(|bucket| {
                let (tokens, last_refill) = *bucket;
                tokens > 0 || last_refill.elapsed().as_secs_f64() * self.refill_rate >= 1.0
            })
    }

    /// Try to acquire a token for this IP. Returns true if allowed, false if rate limited.
    /// An IPv6 address shares its bucket with the rest of its /64 (`peer_ip_key`): a
    /// host is usually handed a whole /64 and can send from any address in it. The
    /// bucket is found or made and charged under one map lock, so two first
    /// requests at once cannot both start from a full bucket.
    ///
    /// The table holds at most `max_buckets` sources. When it is full, a new source
    /// triggers an early sweep, and is refused if that frees nothing. Sources
    /// already in the table are unaffected. Concurrent new sources can each pass
    /// the check before inserting, so the table can briefly exceed the cap by the
    /// number of requests in flight.
    pub async fn try_acquire(&self, ip: IpAddr) -> bool {
        let now = Instant::now();
        self.maybe_sweep(now, self.sweep_interval);
        let key = crate::network::peer_ip_key(ip);
        if !self.buckets.contains_key(&key) && self.buckets.len() >= self.max_buckets {
            self.maybe_sweep(now, FULL_SWEEP_INTERVAL);
            if self.buckets.len() >= self.max_buckets {
                return false;
            }
        }
        let mut entry = self.buckets.entry(key).or_insert((self.max_tokens, now));
        let (tokens, last_refill) = &mut *entry;
        refill(tokens, last_refill, now, self.refill_rate, self.max_tokens);
        if *tokens > 0 {
            *tokens -= 1;
            true
        } else {
            false
        }
    }
}

#[cfg(test)]
mod tests {
    // A test that refills a bucket runs on tokio's paused clock, where only `sleep`
    // moves time, so a slow machine can't hand it extra tokens.
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};
    use std::time::Duration;
    use tokio::time::sleep;

    /// The sweep drops an address whose bucket has refilled since its last request,
    /// and keeps one that has not.
    #[tokio::test]
    async fn sweep_drops_refilled_buckets_only() {
        let limiter = PerIpRateLimiter::new(50, 1.0);
        let once = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
        let often = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2));
        limiter.try_acquire(once).await;
        let now = Instant::now();
        limiter
            .buckets
            .insert(often, (0, now + Duration::from_secs(30)));
        limiter.maybe_sweep(now + Duration::from_secs(61), limiter.sweep_interval);
        assert!(!limiter.buckets.contains_key(&once));
        assert!(limiter.buckets.contains_key(&often));
    }

    /// Addresses in one IPv6 /64 share a bucket; another /64 has its own, and an
    /// IPv4-mapped address shares the IPv4 address's.
    #[tokio::test]
    async fn an_ipv6_slash_64_shares_one_bucket() {
        let limiter = PerIpRateLimiter::new(2, 0.0);
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        assert!(limiter.try_acquire(ip("2001:db8:1:2::1")).await);
        assert!(limiter.try_acquire(ip("2001:db8:1:2:ffff::9")).await);
        assert!(!limiter.try_acquire(ip("2001:db8:1:2::abcd")).await);
        assert!(limiter.try_acquire(ip("2001:db8:1:3::1")).await);

        assert!(limiter.try_acquire(ip("198.51.100.7")).await);
        assert!(limiter.try_acquire(ip("::ffff:198.51.100.7")).await);
        assert!(!limiter.try_acquire(ip("198.51.100.7")).await);
    }

    /// Many first requests from one address at once get exactly the burst.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_first_requests_share_one_bucket() {
        let limiter = Arc::new(PerIpRateLimiter::new(5, 0.0));
        let ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 50));
        let tasks: Vec<_> = (0..64)
            .map(|_| {
                let limiter = limiter.clone();
                tokio::spawn(async move { limiter.try_acquire(ip).await })
            })
            .collect();
        let mut allowed = 0;
        for task in tasks {
            allowed += task.await.unwrap() as usize;
        }
        assert_eq!(allowed, 5);
    }

    /// A full table refuses a new source but still serves the ones it holds, and
    /// takes new sources again once a sweep frees room.
    #[tokio::test]
    async fn a_full_table_refuses_only_new_sources() {
        let mut limiter = PerIpRateLimiter::new(5, 0.0);
        limiter.max_buckets = 2;
        let ip = |n: u8| IpAddr::from([198, 51, 100, n]);
        assert!(limiter.try_acquire(ip(1)).await);
        assert!(limiter.try_acquire(ip(2)).await);
        assert!(!limiter.try_acquire(ip(3)).await);
        assert!(limiter.try_acquire(ip(1)).await);
        assert_eq!(limiter.buckets.len(), 2);

        // Once the held buckets have gone idle past the TTL, the early sweep
        // drops them and the new source gets in.
        limiter.idle_ttl = Duration::ZERO;
        *limiter.last_sweep.lock().unwrap() = Instant::now() - FULL_SWEEP_INTERVAL;
        assert!(limiter.try_acquire(ip(3)).await);
        assert!(limiter.buckets.contains_key(&ip(3)));
    }

    /// A limiter with no burst refuses everything instead of panicking.
    #[tokio::test]
    async fn a_zero_burst_refuses() {
        let limiter = PerIpRateLimiter::new(0, 1.0);
        assert!(!limiter.try_acquire(IpAddr::V4(Ipv4Addr::LOCALHOST)).await);
    }

    /// A caller that asks for a little more than its limit gets all of the limit. The
    /// part of a token earned by a request counts toward the next one.
    #[tokio::test(start_paused = true)]
    async fn a_refill_keeps_part_of_a_token() {
        let all = RateLimiter::new(5, 10.0);
        let per_ip = PerIpRateLimiter::new(5, 10.0);
        let ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9));
        let (mut by_all, mut by_ip) = (0, 0);
        for _ in 0..100 {
            by_all += all.try_acquire().await as u32;
            by_ip += per_ip.try_acquire(ip).await as u32;
            sleep(Duration::from_millis(90)).await;
        }
        // The burst of 5, and 10 a second for 8.9 seconds.
        assert!(by_all >= 93 && by_ip >= 93, "{by_all} and {by_ip} of 94");
        assert!(by_all <= 94 && by_ip <= 94, "{by_all} and {by_ip} of 94");
    }

    // =========================================================================
    // Rate Limiter Tests (TEST-04)
    // =========================================================================

    #[tokio::test(start_paused = true)]
    async fn test_rate_limiter() {
        let limiter = RateLimiter::new(10, 1.0); // 10 tokens, 1 per second

        // Should allow initial requests
        for _ in 0..10 {
            assert!(limiter.try_acquire().await);
        }

        // Should rate limit after tokens exhausted
        assert!(!limiter.try_acquire().await);

        // Should refill after time passes
        sleep(Duration::from_secs(2)).await;
        assert!(limiter.try_acquire().await);
    }

    #[tokio::test]
    async fn test_rate_limiter_within_limit() {
        // Test that requests within the limit pass
        let limiter = RateLimiter::new(5, 10.0); // 5 tokens, 10 per second refill

        // All 5 requests should pass
        for i in 0..5 {
            assert!(limiter.try_acquire().await, "Request {} should pass", i);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn test_rate_limiter_exceeds_limit() {
        // Test that requests exceeding the limit are rejected
        let limiter = RateLimiter::new(3, 10.0); // 3 tokens, 10 per second refill

        // First 3 requests should pass
        for _ in 0..3 {
            assert!(limiter.try_acquire().await);
        }

        // 4th request should be rejected
        assert!(
            !limiter.try_acquire().await,
            "4th request should be rate limited"
        );

        // 5th request should also be rejected
        assert!(
            !limiter.try_acquire().await,
            "5th request should also be rate limited"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn test_rate_limiter_refill_after_window() {
        // Test that rate limit resets after window
        let limiter = RateLimiter::new(2, 5.0); // 2 tokens, 5 per second refill

        // Exhaust tokens
        assert!(limiter.try_acquire().await);
        assert!(limiter.try_acquire().await);
        assert!(!limiter.try_acquire().await);

        // Wait for refill (200ms for 1 token at 5 tokens/sec rate)
        sleep(Duration::from_millis(250)).await;

        // Should have at least 1 token now
        assert!(
            limiter.try_acquire().await,
            "Should have refilled at least 1 token"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn test_rate_limiter_burst_then_refill() {
        // Test burst capacity followed by refill
        let limiter = RateLimiter::new(5, 2.0); // 5 tokens, 2 per second refill

        // Burst: use all 5 tokens
        for _ in 0..5 {
            assert!(limiter.try_acquire().await);
        }

        // Should be rate limited
        assert!(!limiter.try_acquire().await);

        // Wait 1 second - should get 2 tokens back
        sleep(Duration::from_secs(1)).await;

        // Should be able to make 2 more requests
        assert!(limiter.try_acquire().await);
        assert!(limiter.try_acquire().await);

        // Third should be rejected
        assert!(!limiter.try_acquire().await);
    }

    #[tokio::test(start_paused = true)]
    async fn test_rate_limiter_current_tokens() {
        let limiter = RateLimiter::new(10, 1.0);

        // Initially should have max tokens
        assert_eq!(limiter.current_tokens().await, 10);

        // Use some tokens
        limiter.try_acquire().await;
        limiter.try_acquire().await;
        limiter.try_acquire().await;

        assert_eq!(limiter.current_tokens().await, 7);

        // Exhaust all
        for _ in 0..7 {
            limiter.try_acquire().await;
        }

        assert_eq!(limiter.current_tokens().await, 0);
    }

    #[tokio::test(start_paused = true)]
    async fn test_rate_limiter_zero_refill_rate() {
        // Test with zero refill rate (pure burst bucket)
        let limiter = RateLimiter::new(3, 0.0); // 3 tokens, no refill

        // Use all tokens
        for _ in 0..3 {
            assert!(limiter.try_acquire().await);
        }

        // Should be rejected
        assert!(!limiter.try_acquire().await);

        // Wait a bit - still no refill
        sleep(Duration::from_millis(100)).await;
        assert!(!limiter.try_acquire().await);
    }

    // =========================================================================
    // Per-IP Rate Limiter Tests (TEST-04)
    // =========================================================================

    #[tokio::test(start_paused = true)]
    async fn test_per_ip_rate_limiter_basic() {
        let limiter = PerIpRateLimiter::new(5, 1.0); // 5 tokens per IP
        let ip1 = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1));
        let ip2 = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 2));

        // Both IPs should have independent buckets
        for _ in 0..5 {
            assert!(limiter.try_acquire(ip1).await);
            assert!(limiter.try_acquire(ip2).await);
        }

        // Both should be rate limited now
        assert!(!limiter.try_acquire(ip1).await);
        assert!(!limiter.try_acquire(ip2).await);
    }

    #[tokio::test(start_paused = true)]
    async fn test_per_ip_rate_limiter_isolation() {
        let limiter = PerIpRateLimiter::new(3, 10.0);
        let ip1 = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        let ip2 = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));

        // Exhaust ip1's tokens
        for _ in 0..3 {
            assert!(limiter.try_acquire(ip1).await);
        }
        assert!(!limiter.try_acquire(ip1).await);

        // ip2 should still have all tokens
        for _ in 0..3 {
            assert!(limiter.try_acquire(ip2).await);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn test_per_ip_rate_limiter_refill() {
        let limiter = PerIpRateLimiter::new(2, 5.0); // 2 tokens, 5 per second
        let ip = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1));

        // Exhaust tokens
        assert!(limiter.try_acquire(ip).await);
        assert!(limiter.try_acquire(ip).await);
        assert!(!limiter.try_acquire(ip).await);

        // Wait for refill
        sleep(Duration::from_millis(250)).await;

        // Should have at least 1 token
        assert!(limiter.try_acquire(ip).await);
    }

    /// `has_token` takes nothing, and sees a token that has refilled since the last
    /// request.
    #[tokio::test(start_paused = true)]
    async fn has_token_takes_none_and_counts_the_refill() {
        let limiter = PerIpRateLimiter::new(1, 1.0);
        let ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7));
        assert!(limiter.has_token(ip) && limiter.has_token(ip));
        assert!(limiter.try_acquire(ip).await);
        assert!(!limiter.has_token(ip));
        tokio::time::sleep(Duration::from_millis(1100)).await;
        assert!(limiter.has_token(ip) && limiter.try_acquire(ip).await);
    }

    #[tokio::test]
    async fn test_per_ip_rate_limiter_sweep() {
        let mut limiter = PerIpRateLimiter::new(2, 0.0);
        limiter.sweep_interval = Duration::ZERO;
        let ip = |n: u8| IpAddr::from([10, 0, 0, n]);

        // A used bucket stays; a full one is dropped (a missing bucket acts the same).
        assert!(limiter.try_acquire(ip(1)).await);
        limiter.buckets.insert(ip(2), (2, Instant::now()));
        assert!(limiter.try_acquire(ip(3)).await);
        assert!(limiter.buckets.contains_key(&ip(1)));
        assert!(!limiter.buckets.contains_key(&ip(2)));
        assert!(limiter.buckets.contains_key(&ip(3)));

        // Past the idle TTL every bucket goes, so the map cannot grow without bound.
        limiter.idle_ttl = Duration::ZERO;
        assert!(limiter.try_acquire(ip(4)).await);
        assert_eq!(limiter.buckets.len(), 1);
        assert!(limiter.buckets.contains_key(&ip(4)));
    }

    #[tokio::test]
    async fn test_per_ip_rate_limiter_new_ip() {
        let limiter = PerIpRateLimiter::new(5, 1.0);
        let new_ip = IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4));

        // New IP should get a fresh bucket
        assert!(limiter.try_acquire(new_ip).await);
        assert!(limiter.try_acquire(new_ip).await);
        assert!(limiter.try_acquire(new_ip).await);
    }
}
