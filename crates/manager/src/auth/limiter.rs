use std::collections::HashMap;
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use crate::clock::Clock;

/// Throttles failed sign-ins separately by IP address and username. After
/// `max_failures` failed attempts within `window`, the key is locked until
/// the end of the window.
#[derive(Debug)]
pub struct LoginLimiter {
    max_failures: u32,
    window_ms: i64,
    clock: Clock,
    entries: Mutex<HashMap<String, Entry>>,
}

#[derive(Debug)]
struct Entry {
    failures: u32,
    first: i64,
}

fn keys(ip: &str, username: &str) -> [String; 2] {
    [
        format!("ip:{ip}"),
        format!("user:{}", username.to_lowercase()),
    ]
}

impl LoginLimiter {
    /// Default: 10 failed attempts per 15 minutes.
    pub fn new(clock: Clock) -> Self {
        Self {
            max_failures: 10,
            window_ms: 15 * 60 * 1000,
            clock,
            entries: Mutex::new(HashMap::new()),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<String, Entry>> {
        self.entries.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// `Err(wait_time)` if the attempt is locked.
    pub fn check(&self, ip: &str, username: &str) -> Result<(), Duration> {
        let now = self.clock.now_ms();
        let mut entries = self.lock();
        let mut wait = 0;
        for k in keys(ip, username) {
            let Some(e) = entries.get(&k) else { continue };
            let age = now - e.first;
            if age >= self.window_ms {
                entries.remove(&k);
            } else if e.failures >= self.max_failures {
                wait = wait.max(self.window_ms - age);
            }
        }
        if wait == 0 {
            Ok(())
        } else {
            Err(Duration::from_millis(wait.unsigned_abs()))
        }
    }

    /// Records a failed attempt.
    pub fn fail(&self, ip: &str, username: &str) {
        let now = self.clock.now_ms();
        let mut entries = self.lock();
        for k in keys(ip, username) {
            match entries.get_mut(&k) {
                Some(e) if now - e.first < self.window_ms => e.failures += 1,
                _ => {
                    entries.insert(
                        k,
                        Entry {
                            failures: 1,
                            first: now,
                        },
                    );
                }
            }
        }
    }

    /// Resets the counter of the username. The IP counter stays, so that a
    /// valid account cannot be used to try out other accounts.
    pub fn success(&self, username: &str) {
        self.lock()
            .remove(&format!("user:{}", username.to_lowercase()));
    }

    /// Removes expired entries.
    pub fn cleanup(&self) {
        let now = self.clock.now_ms();
        self.lock().retain(|_, e| now - e.first < self.window_ms);
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicI64, Ordering};

    use super::*;

    #[test]
    fn locks_and_unlocks() {
        let now = Arc::new(AtomicI64::new(0));
        let n = now.clone();
        let l = LoginLimiter::new(Clock::from_fn(move || n.load(Ordering::SeqCst)));
        for _ in 0..10 {
            assert!(l.check("1.2.3.4", "Admin").is_ok());
            l.fail("1.2.3.4", "Admin");
        }
        assert!(l.check("1.2.3.4", "admin").is_err());
        // Different IP, same name: still locked.
        assert!(l.check("5.6.7.8", "admin").is_err());
        // A success only lifts the lock on the name.
        l.success("admin");
        assert!(l.check("5.6.7.8", "admin").is_ok());
        assert!(l.check("1.2.3.4", "other").is_err());
        now.store(15 * 60 * 1000, Ordering::SeqCst);
        assert!(l.check("1.2.3.4", "other").is_ok());
        l.cleanup();
        assert!(l.lock().is_empty());
    }
}
