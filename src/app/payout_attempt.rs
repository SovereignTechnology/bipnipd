//! bipnip: at most one buyer payout attempt per order at a time.
//!
//! `release_action` and `admin_settle_action` hand the payout to its own task
//! (`release::spawn_payment`), so an attempt can still be resolving the
//! buyer's Lightning address while the message loop, the retry job and the
//! stranded-payout re-drive go on. The payout claim in the database stays the
//! only thing that authorises a payment; [`PayoutAttempt`] covers the time
//! before it. Without it two attempts for one order would each count a failure
//! and each tell the buyer, and a buyer could replace the invoice while the
//! old one is being paid.
//!
//! Process-wide rather than a field of `AppContext`, because the admin RPC
//! builds a context of its own.
// Drop-when: upstream Mostro runs the payout in a task of its own

use std::collections::BTreeSet;
use std::sync::{Mutex, MutexGuard, PoisonError};
use uuid::Uuid;

static RUNNING: Mutex<BTreeSet<Uuid>> = Mutex::new(BTreeSet::new());

fn running() -> MutexGuard<'static, BTreeSet<Uuid>> {
    // Every critical section is one set operation, so a panic elsewhere
    // cannot leave the set half-written.
    RUNNING.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The right to attempt an order's payout, or to replace the invoice it would
/// pay. Held from [`PayoutAttempt::begin`] until dropped.
#[derive(Debug)]
#[must_use = "the attempt ends when this is dropped"]
pub struct PayoutAttempt(Uuid);

impl PayoutAttempt {
    /// Start an attempt for `order_id`, or `None` while another one runs.
    /// Never waits: callers sit on the message loop or in a retry pass, and
    /// both come back to the order later.
    pub fn begin(order_id: Uuid) -> Option<Self> {
        // `then`, not `then_some`: the latter builds a `Self` even when the
        // insert fails, and dropping that one would lock the set again, which
        // is still locked here, or end the other attempt.
        running().insert(order_id).then(|| Self(order_id))
    }
}

/// Whether an attempt for `order_id` runs now.
#[cfg(test)]
pub(crate) fn is_running(order_id: Uuid) -> bool {
    running().contains(&order_id)
}

impl Drop for PayoutAttempt {
    fn drop(&mut self) {
        running().remove(&self.0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc;
    use std::time::Duration;

    /// The refused call must leave the running attempt alone, or the one after
    /// it would be let in (`then_some` instead of `then`, see `begin`).
    ///
    /// In a thread of its own: a `begin` that drops a surplus right while it
    /// holds the lock waits for itself, and must fail this test, not hang it.
    #[test]
    fn a_refused_begin_does_not_end_the_running_attempt() {
        let (done, finished) = mpsc::channel();
        std::thread::spawn(move || {
            let order_id = Uuid::new_v4();
            let _running = PayoutAttempt::begin(order_id).expect("no attempt runs yet");
            let refused = [(); 3].map(|()| PayoutAttempt::begin(order_id).is_none());
            let _ = done.send(refused);
        });
        let refused = finished
            .recv_timeout(Duration::from_secs(4))
            .expect("begin must never wait");
        assert_eq!(refused, [true; 3], "one attempt per order at a time");
    }

    #[test]
    fn attempts_for_other_orders_are_independent() {
        let (first_id, second_id) = (Uuid::new_v4(), Uuid::new_v4());
        let first = PayoutAttempt::begin(first_id).expect("no attempt runs yet");
        let second = PayoutAttempt::begin(second_id).expect("another order is not held up");

        // Ending one leaves the other running.
        drop(second);
        assert!(PayoutAttempt::begin(first_id).is_none());
        assert!(PayoutAttempt::begin(second_id).is_some());
        drop(first);
    }

    #[test]
    fn an_order_is_free_again_when_its_attempt_is_dropped() {
        let order_id = Uuid::new_v4();
        let attempt = PayoutAttempt::begin(order_id).expect("no attempt runs yet");
        assert!(PayoutAttempt::begin(order_id).is_none());
        drop(attempt);
        assert!(PayoutAttempt::begin(order_id).is_some());
    }

    /// A payout task that panics must not lock its order out of every retry
    /// until the daemon restarts.
    #[tokio::test]
    async fn an_order_is_free_again_after_its_attempt_panicked() {
        let order_id = Uuid::new_v4();
        let task = tokio::spawn(async move {
            let _attempt = PayoutAttempt::begin(order_id).expect("no attempt runs yet");
            panic!("expected by the test: the payout task dies");
        });
        assert!(task.await.unwrap_err().is_panic());
        assert!(PayoutAttempt::begin(order_id).is_some());
    }
}
