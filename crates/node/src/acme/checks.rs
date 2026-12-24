//! Runs the checks in the background and retries them for a while: often the
//! web server or the DNS record is only ready seconds later.

use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::sync::Semaphore;
use tokio::task::JoinSet;

use super::store::{self, Job};
use super::verify::{self, Failure, Net};
use super::{P, problem};
use crate::api::Handle;
use crate::ca::Ca;
use crate::{Inner, R, lock, now};

/// Concurrent checks and queue length per CA.
pub const PARALLEL_CHECKS: usize = 32;
const MAX_CHECKS: usize = 1000;
/// Maximum duration of a single attempt.
const ATTEMPT: Duration = Duration::from_secs(10);
const MAX_PAUSE: Duration = Duration::from_secs(5);

impl Inner {
    /// Starts the check of a challenge. It ends with the CA and is resumed the
    /// next time the CA starts.
    pub(super) fn start_check(&self, ca: &Ca, challenge: &str) -> P<()> {
        let mut run = lock(&ca.run);
        let checks = &mut run
            .as_mut()
            .ok_or_else(|| problem("serverInternal", "The CA is shutting down."))?
            .checks;
        while checks.try_join_next().is_some() {}
        if checks.len() >= MAX_CHECKS {
            return Err(problem(
                "rateLimited",
                "Too many checks are running. Try again shortly.",
            ));
        }
        let jobs = ca.with_db(|c| {
            store::begin_challenge(c, challenge).and_then(|new| {
                if new {
                    store::jobs(c, Some(challenge))
                } else {
                    Ok(Vec::new())
                }
            })
        })?;
        self.spawn_checks(ca, checks, jobs);
        Ok(())
    }

    /// Checks that were still running when the CA was last stopped.
    pub(crate) fn resume_checks(&self, ca: &Ca, checks: &mut JoinSet<()>) -> R<()> {
        let jobs = ca.with_db(|c| {
            store::recover(c)?;
            store::jobs(c, None)
        })?;
        self.spawn_checks(ca, checks, jobs);
        Ok(())
    }

    fn spawn_checks(&self, ca: &Ca, checks: &mut JoinSet<()>, jobs: Vec<Job>) {
        for job in jobs {
            let handle = Handle {
                inner: self.me.clone(),
                id: ca.id.clone(),
            };
            let net = self.acme_net.get_or_init(Net::default).clone();
            checks.spawn_on(run_check(handle, net, ca.acme.slots.clone(), job), &self.rt);
        }
    }
}

async fn run_check(h: Handle, net: Net, slots: Arc<Semaphore>, job: Job) {
    let start = Instant::now();
    let mut pause = Duration::from_secs(1).min(net.patience / 4);
    loop {
        let res = {
            let Ok(_slot) = slots.acquire().await else {
                return;
            };
            tokio::time::timeout(ATTEMPT, verify::check(&net, &job))
                .await
                .unwrap_or_else(|_| {
                    Err(Failure {
                        kind: "connection",
                        message: format!("{} did not respond in time.", job.identifier.host()),
                    })
                })
        };
        let last = res.is_ok() || start.elapsed() + pause > net.patience;
        let (h, job) = (h.clone(), job.clone());
        let saved = tokio::task::spawn_blocking(move || save_check(&h, &job, &res, last)).await;
        if last || !matches!(saved, Ok(true)) {
            return;
        }
        tokio::time::sleep(pause).await;
        pause = (pause * 2).min(MAX_PAUSE);
    }
}

/// Stores the result of an attempt; `false` if the CA no longer exists.
fn save_check(h: &Handle, job: &Job, res: &Result<(), Failure>, last: bool) -> bool {
    let Some(ca) = h.inner.upgrade().and_then(|i| i.ca(&h.id).ok()) else {
        return false;
    };
    let name = job.identifier.san().to_string();
    let result = res
        .as_ref()
        .copied()
        .map_err(|f| (f.kind, f.message.as_str()));
    let saved = match result {
        Err((kind, message)) if !last => {
            ca.with_db(|c| store::note_failure(c, &job.challenge, kind, message))
        }
        result => {
            let mut fields = vec![("name", name.as_str()), ("challenge", &job.kind)];
            match result {
                Ok(()) => ca.log.info("ACME check passed", &fields),
                Err((_, message)) => {
                    fields.push(("err", message));
                    ca.log.warn("ACME check failed", &fields);
                }
            }
            ca.with_db(|c| store::finish_challenge(c, &job.challenge, result, now()))
        }
    };
    if let Err(e) = &saved {
        ca.log
            .error("cannot store ACME check", &[("err", &e.message)]);
    }
    saved.is_ok()
}
