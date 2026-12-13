//! RFC 3261 client-transaction timers (§17.1, proxy Timer C from §16.8) as a
//! pure state machine. The engine owns one per upstream request, sends the
//! request, and calls [`ClientTx::on_timer`] once [`ClientTx::next_wake`]
//! has passed, performing the [`Action`] it returns.
//!
//! - **non-INVITE**: Timer E retransmits with backoff capped at T2 (4 s), and
//!   every T2 once a provisional arrived; Timer F (64·T1 = 32 s) gives up.
//! - **INVITE**: Timer A retransmits with exponential backoff until Timer B
//!   (32 s) gives up. A provisional stops retransmits and Timer B and arms
//!   Timer C (3 min, re-armed by every further provisional); on its expiry a
//!   CANCEL goes upstream and one more Timer B waits for the final response
//!   it provokes (typically a `487`, relayed to the client).
//!
//! A final response ends the transaction: the engine simply drops it.

use std::time::{Duration, Instant};

/// RFC 3261 T1 = 500 ms.
pub const T1: Duration = Duration::from_millis(500);
/// RFC 3261 T2 = 4 s (cap for non-INVITE retransmissions).
pub const T2: Duration = Duration::from_secs(4);
/// Timer B / Timer F = 64 · T1 = 32 s.
pub const TIMER_BF: Duration = Duration::from_secs(32);
/// Proxy Timer C (> 3 min): how long an INVITE may ring.
pub const TIMER_C: Duration = Duration::from_secs(180);

/// What a timer expiry asks the engine to do.
#[derive(Debug, PartialEq, Eq)]
pub enum Action {
    /// Send the request again.
    Retransmit,
    /// Timer C expired on a ringing INVITE: send its CANCEL upstream.
    Cancel,
    /// No response at all from this address: re-send the request to the
    /// next one (only when the engine armed failover).
    Failover,
    /// Give up: answer the client `408` and end the transaction.
    TimedOut,
}

/// How long an address may stay completely silent before failover: the
/// first retransmissions (0.5 s, 1.5 s, 3.5 s) have gone unanswered. An SBC
/// that is up answers within milliseconds, so six addresses fit in Timer F.
pub const FAILOVER: Duration = Duration::from_secs(4);

#[derive(Debug)]
pub struct ClientTx {
    invite: bool,
    interval: Duration,
    next_retx: Option<Instant>,
    deadline: Instant,
    proceeding: bool,
    cancelled: bool,
    /// When to give up on the current address, if failover is armed.
    failover: Option<Instant>,
}

impl ClientTx {
    /// A transaction whose request was just sent at `now`.
    pub fn new(invite: bool, now: Instant) -> Self {
        Self {
            invite,
            interval: T1,
            next_retx: Some(now + T1),
            deadline: now + TIMER_BF,
            proceeding: false,
            cancelled: false,
            failover: None,
        }
    }

    /// Fail over to another address if this one stays silent for
    /// [`FAILOVER`] from `now`.
    pub fn arm_failover(&mut self, now: Instant) {
        self.failover = Some(now + FAILOVER);
    }

    /// The request was just re-sent to another address at `now` (failover):
    /// retransmit from T1 again, keeping the overall deadline. Failover stays
    /// disarmed until [`ClientTx::arm_failover`].
    pub fn retarget(&mut self, now: Instant) {
        self.interval = T1;
        self.next_retx = Some(now + T1);
        self.failover = None;
    }

    /// When [`ClientTx::on_timer`] next has something to do.
    pub fn next_wake(&self) -> Instant {
        [self.next_retx, self.failover]
            .into_iter()
            .flatten()
            .fold(self.deadline, Instant::min)
    }

    /// A provisional (1xx) response arrived.
    pub fn on_provisional(&mut self, now: Instant) {
        self.proceeding = true;
        self.failover = None; // this address is alive
        if self.invite {
            self.next_retx = None;
            if !self.cancelled {
                self.deadline = now + TIMER_C;
            }
        } else {
            self.interval = T2;
            self.next_retx = Some(now + T2);
        }
    }

    /// Advance the timers to `now`; `None` while nothing is due.
    pub fn on_timer(&mut self, now: Instant) -> Option<Action> {
        if now >= self.deadline {
            if self.invite && self.proceeding && !self.cancelled {
                self.cancelled = true;
                self.deadline = now + TIMER_BF;
                return Some(Action::Cancel);
            }
            return Some(Action::TimedOut);
        }
        if self.failover.is_some_and(|f| now >= f) {
            self.failover = None;
            return Some(Action::Failover);
        }
        if now < self.next_retx? {
            return None;
        }
        self.interval = if self.invite {
            self.interval * 2
        } else {
            (self.interval * 2).min(T2)
        };
        self.next_retx = Some(now + self.interval);
        Some(Action::Retransmit)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Drive `tx` from `start` by jumping to each wake-up until `until`,
    /// recording `(elapsed, action)`.
    fn run(tx: &mut ClientTx, start: Instant, until: Duration) -> Vec<(Duration, Action)> {
        let mut out = Vec::new();
        loop {
            let now = tx.next_wake();
            if now - start > until {
                return out;
            }
            if let Some(a) = tx.on_timer(now) {
                let done = a == Action::TimedOut;
                out.push((now - start, a));
                if done {
                    return out;
                }
            }
        }
    }

    #[test]
    fn invite_backs_off_exponentially_until_timer_b() {
        let t0 = Instant::now();
        let mut tx = ClientTx::new(true, t0);
        let got = run(&mut tx, t0, Duration::from_secs(60));
        let ms: Vec<u128> = got.iter().map(|(d, _)| d.as_millis()).collect();
        assert_eq!(ms, [500, 1500, 3500, 7500, 15500, 31500, 32000]);
        assert_eq!(got.last().unwrap().1, Action::TimedOut);
    }

    #[test]
    fn non_invite_caps_at_t2_and_times_out_at_timer_f() {
        let t0 = Instant::now();
        let mut tx = ClientTx::new(false, t0);
        let got = run(&mut tx, t0, Duration::from_secs(60));
        let gaps: Vec<u128> = got
            .windows(2)
            .map(|w| (w[1].0 - w[0].0).as_millis())
            .collect();
        assert!(gaps.iter().all(|g| *g <= 4000));
        assert_eq!(got.last().unwrap(), &(TIMER_BF, Action::TimedOut));
    }

    /// A provisional stops Timer B: a ringing INVITE outlives it, and only
    /// Timer C ends it — with a CANCEL, then (no final arriving) a timeout.
    #[test]
    fn provisional_replaces_timer_b_with_timer_c() {
        let t0 = Instant::now();
        let mut tx = ClientTx::new(true, t0);
        tx.on_provisional(t0 + Duration::from_secs(1));
        let got = run(&mut tx, t0, Duration::from_secs(600));
        assert_eq!(
            got,
            [
                (Duration::from_secs(1) + TIMER_C, Action::Cancel),
                (
                    Duration::from_secs(1) + TIMER_C + TIMER_BF,
                    Action::TimedOut
                ),
            ]
        );
    }

    #[test]
    fn further_provisionals_rearm_timer_c() {
        let t0 = Instant::now();
        let mut tx = ClientTx::new(true, t0);
        tx.on_provisional(t0);
        tx.on_provisional(t0 + Duration::from_secs(100));
        assert_eq!(tx.next_wake(), t0 + Duration::from_secs(100) + TIMER_C);
    }

    #[test]
    fn failover_fires_once_after_silence_and_not_after_a_response() {
        let t0 = Instant::now();
        let mut tx = ClientTx::new(false, t0);
        tx.arm_failover(t0);
        let acts = run(&mut tx, t0, FAILOVER);
        assert_eq!(acts.last(), Some(&(FAILOVER, Action::Failover)));
        // Retarget restarts retransmission at T1 and disarms failover.
        tx.retarget(t0 + FAILOVER);
        assert_eq!(tx.next_wake(), t0 + FAILOVER + T1);
        assert!(run(&mut tx, t0 + FAILOVER, TIMER_BF)
            .iter()
            .all(|(_, a)| *a != Action::Failover));

        // Any response from the address keeps it.
        let mut tx = ClientTx::new(false, t0);
        tx.arm_failover(t0);
        tx.on_provisional(t0 + T1);
        assert!(run(&mut tx, t0, TIMER_BF)
            .iter()
            .all(|(_, a)| *a != Action::Failover));
    }
}
