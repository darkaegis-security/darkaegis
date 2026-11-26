//! Deadline-bounded waiting for a local descriptor inspection.
//!
//! A slow read cannot be cancelled safely in a Rust thread. The permission
//! owner therefore retains the event, delegates only a duplicate file handle,
//! and stops waiting at its deadline. At most one inspection is outstanding;
//! later attempts fail open as busy until it completes. Late results never
//! authorize a response to a different kernel request.

use std::fs::File;
use std::io;
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, SyncSender, TrySendError};
use std::thread;
use std::time::{Duration, Instant};

use crate::{ExecutionDecision, ExecutionDisposition, ExecutionPolicy};

/// One bounded inspection worker with no permission event/group ownership.
pub struct BoundedInspector {
    jobs: SyncSender<File>,
    results: Receiver<ExecutionDecision>,
    busy: bool,
}

impl BoundedInspector {
    /// Starts one worker. Dropping this handle never joins potentially stuck I/O.
    pub fn new(policy: ExecutionPolicy) -> io::Result<Self> {
        Self::spawn(move |file| policy.evaluate_file(file))
    }

    fn spawn(inspect: impl Fn(&File) -> ExecutionDecision + Send + 'static) -> io::Result<Self> {
        let (jobs, requests) = mpsc::sync_channel::<File>(1);
        let (answers, results) = mpsc::sync_channel(1);
        thread::Builder::new()
            .name("darkaegis-file-inspection".to_owned())
            .spawn(move || {
                while let Ok(file) = requests.recv() {
                    let result =
                        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| inspect(&file)))
                            .unwrap_or_else(|_| unavailable("inspection_worker_panicked"));
                    if answers.send(result).is_err() {
                        break;
                    }
                }
            })?;
        Ok(Self {
            jobs,
            results,
            busy: false,
        })
    }

    /// Waits only until the request's dequeue deadline or an owner stop request.
    /// Metadata lookup and file reads happen exclusively on the worker thread.
    pub fn inspect(
        &mut self,
        file: &File,
        deadline: Instant,
        stopped: impl Fn() -> bool,
    ) -> ExecutionDecision {
        if self.busy {
            match self.results.try_recv() {
                Ok(_) => self.busy = false, // Discard an expired request's result.
                Err(mpsc::TryRecvError::Empty) => return unavailable("inspection_worker_busy"),
                Err(mpsc::TryRecvError::Disconnected) => {
                    return unavailable("inspection_worker_unavailable");
                }
            }
        }
        if stopped() {
            return unavailable("protection_stopping");
        }
        if Instant::now() >= deadline {
            return unavailable("inspection_deadline_exceeded");
        }
        let Ok(copy) = file.try_clone() else {
            return unavailable("inspection_descriptor_unavailable");
        };
        match self.jobs.try_send(copy) {
            Ok(()) => self.busy = true,
            Err(TrySendError::Full(_)) => return unavailable("inspection_worker_busy"),
            Err(TrySendError::Disconnected(_)) => {
                return unavailable("inspection_worker_unavailable");
            }
        }
        loop {
            if stopped() {
                return unavailable("protection_stopping");
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return unavailable("inspection_deadline_exceeded");
            }
            match self
                .results
                .recv_timeout(remaining.min(Duration::from_millis(5)))
            {
                Ok(decision) => {
                    self.busy = false;
                    // A completion that raced the deadline cannot become a deny.
                    return if Instant::now() < deadline {
                        decision
                    } else {
                        unavailable("inspection_deadline_exceeded")
                    };
                }
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => {
                    return unavailable("inspection_worker_unavailable");
                }
            }
        }
    }
}

fn unavailable(reason: &'static str) -> ExecutionDecision {
    ExecutionDecision {
        disposition: ExecutionDisposition::Unavailable,
        sha256: None,
        reason,
        identity: None,
    }
}
