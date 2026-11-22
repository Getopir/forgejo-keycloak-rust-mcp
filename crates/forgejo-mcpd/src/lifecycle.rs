// SPDX-License-Identifier: AGPL-3.0-or-later

//! Bounded graceful shutdown for accepted HTTP work and detached operations.
//!
//! The gateway owns upstream mutations after a request is accepted. A caller
//! that disconnects must not abort the durable receipt transition, so operation
//! execution runs in a task that outlives the request future. Those tasks are
//! tracked here and drained before exit; the process never reports a terminal
//! outcome it did not observe.
//!
//! A shutdown signal closes the work gate under the same lock that admits new
//! work, so a task cannot be spawned after the tracker is closed. Accepted
//! handlers are drained by the HTTP server itself; detached tasks are drained
//! by the tracker. The caller bounds the combined wait and exits non-zero on
//! timeout, leaving any dispatched receipt ambiguous for restart reconciliation.

use std::future::IntoFuture;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::task::JoinHandle;
use tokio_util::task::TaskTracker;

/// Result of the bounded drain after a shutdown signal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShutdownOutcome {
    /// Every accepted handler and tracked operation finished before the bound.
    Drained,
    /// The drain deadline expired. Any unfinished durable operation remains
    /// ambiguous; the caller must exit without claiming completion.
    ForcedTimeout,
}

#[derive(Debug)]
struct Gate {
    accepting: bool,
}

#[derive(Clone)]
pub struct ServiceLifecycle {
    inner: Arc<ServiceLifecycleInner>,
}

struct ServiceLifecycleInner {
    gate: Mutex<Gate>,
    tasks: TaskTracker,
}

impl Default for ServiceLifecycle {
    fn default() -> Self {
        Self::new()
    }
}

impl ServiceLifecycle {
    pub fn new() -> Self {
        Self {
            inner: Arc::new(ServiceLifecycleInner {
                gate: Mutex::new(Gate { accepting: true }),
                tasks: TaskTracker::new(),
            }),
        }
    }

    /// Admit and track one unit of accepted work. Returns `None` once the
    /// drain gate is closed; the check and the tracked spawn share one lock so
    /// the tracker cannot be closed between them.
    pub fn spawn<F>(&self, future: F) -> Option<JoinHandle<F::Output>>
    where
        F: std::future::Future + Send + 'static,
        F::Output: Send + 'static,
    {
        let gate = self
            .inner
            .gate
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if !gate.accepting {
            return None;
        }
        Some(self.inner.tasks.spawn(future))
    }

    /// Close the work gate and close the tracker so `wait` can complete once
    /// outstanding work finishes. Idempotent.
    pub fn begin_shutdown(&self) {
        let mut gate = self
            .inner
            .gate
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        gate.accepting = false;
        self.inner.tasks.close();
    }

    pub fn is_draining(&self) -> bool {
        !self
            .inner
            .gate
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .accepting
    }

    /// Number of tracked operations that have not finished. After the gate
    /// closes this is the remaining detached work.
    pub fn outstanding(&self) -> usize {
        self.inner.tasks.len()
    }

    /// Wait until every tracked operation has finished. The caller must bound
    /// this with a deadline.
    pub async fn wait(&self) {
        self.inner.tasks.wait().await;
    }
}

/// Serve one already-bound listener until `shutdown` resolves or the server
/// fails. After the signal, refuse new operations, drain accepted HTTP work
/// and tracked detached operations, and return the bounded outcome.
pub async fn serve_gateway<F>(
    listener: tokio::net::TcpListener,
    app: axum::Router,
    lifecycle: ServiceLifecycle,
    drain_timeout: Duration,
    shutdown: F,
) -> anyhow::Result<ShutdownOutcome>
where
    F: std::future::Future<Output = ()> + Send + 'static,
{
    let (http_drain_tx, http_drain_rx) = tokio::sync::oneshot::channel::<()>();
    let (signal_seen_tx, signal_seen_rx) = tokio::sync::oneshot::channel::<()>();
    let signal_lifecycle = lifecycle.clone();
    tokio::spawn(async move {
        shutdown.await;
        signal_lifecycle.begin_shutdown();
        let _ = http_drain_tx.send(());
        let _ = signal_seen_tx.send(());
    });

    let server = axum::serve(listener, app)
        .with_graceful_shutdown(async move {
            let _ = http_drain_rx.await;
        })
        .into_future();
    tokio::pin!(server);

    tokio::select! {
        result = &mut server => {
            result.map_err(anyhow::Error::from)?;
            return Ok(ShutdownOutcome::Drained);
        }
        _ = signal_seen_rx => {}
    }

    tracing::info!(
        drain_timeout_seconds = drain_timeout.as_secs(),
        outstanding_operations = lifecycle.outstanding(),
        "graceful shutdown started; refusing new work and draining accepted work"
    );

    let drain = async {
        (&mut server).await.map_err(anyhow::Error::from)?;
        lifecycle.wait().await;
        Ok::<(), anyhow::Error>(())
    };
    match tokio::time::timeout(drain_timeout, drain).await {
        Ok(Ok(())) => {
            tracing::info!("all accepted handlers and tracked operations drained");
            Ok(ShutdownOutcome::Drained)
        }
        Ok(Err(error)) => Err(error),
        Err(_) => {
            tracing::warn!(
                outstanding_operations = lifecycle.outstanding(),
                "drain deadline exceeded; exiting without claiming completion for unfinished operations"
            );
            Ok(ShutdownOutcome::ForcedTimeout)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Instant;

    #[test]
    fn a_closed_gate_refuses_new_work_and_reports_outstanding_tasks() {
        let runtime = tokio::runtime::Runtime::new().unwrap();
        runtime.block_on(async {
            let lifecycle = ServiceLifecycle::new();
            let release = Arc::new(tokio::sync::Notify::new());
            let signal = release.clone();
            let handle = lifecycle
                .spawn(async move {
                    signal.notified().await;
                    7
                })
                .expect("work admitted before shutdown");
            assert_eq!(lifecycle.outstanding(), 1);
            assert!(!lifecycle.is_draining());

            lifecycle.begin_shutdown();
            assert!(lifecycle.is_draining());
            assert!(lifecycle.spawn(async { 1 }).is_none());

            release.notify_one();
            assert_eq!(handle.await.unwrap(), 7);
            lifecycle.wait().await;
            assert_eq!(lifecycle.outstanding(), 0);
        });
    }

    #[test]
    fn a_bounded_drain_reports_a_forced_timeout_instead_of_completion() {
        let runtime = tokio::runtime::Runtime::new().unwrap();
        runtime.block_on(async {
            let lifecycle = ServiceLifecycle::new();
            let never = Arc::new(tokio::sync::Notify::new());
            let signal = never.clone();
            let _handle = lifecycle
                .spawn(async move {
                    signal.notified().await;
                })
                .unwrap();
            lifecycle.begin_shutdown();
            let started = Instant::now();
            let drained = tokio::time::timeout(Duration::from_millis(50), lifecycle.wait()).await;
            assert!(drained.is_err());
            assert!(started.elapsed() >= Duration::from_millis(40));
            assert_eq!(lifecycle.outstanding(), 1);
            never.notify_one();
        });
    }

    #[test]
    fn one_tracked_task_cannot_spawn_more_work_after_the_gate_closes() {
        let runtime = tokio::runtime::Runtime::new().unwrap();
        runtime.block_on(async {
            let lifecycle = ServiceLifecycle::new();
            let started = Arc::new(AtomicBool::new(false));
            let flag = started.clone();
            let handle = lifecycle
                .spawn(async move {
                    flag.store(true, Ordering::SeqCst);
                })
                .unwrap();
            handle.await.unwrap();
            lifecycle.begin_shutdown();
            assert!(started.load(Ordering::SeqCst));
            assert!(
                lifecycle.spawn(async {}).is_none(),
                "a drained tracker must not accept a late task"
            );
        });
    }
}
