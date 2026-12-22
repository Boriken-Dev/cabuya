//! Joining a stream of one link to a stream of another, for a host that holds both and only moves the bytes.

use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use coqui_transport::Failure;

use crate::mux::{CloseReason, LinkStream, StreamEnd, StreamLife};

const IDLE_TEXT: &str = "the join was idle for too long";
const EXPIRED_TEXT: &str = "the join reached its time limit";
const UNFIT_TEXT: &str = "a message does not fit the other link";
const FAILED_TEXT: &str = "the join failed";

/// How a join runs. Everything but `poll` is off by default.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct JoinOptions {
    /// How long one receive or send waits before it looks at the other side, so it is also how long a close from the host, or
    /// a limit, takes to end the join. Under a millisecond reads as a millisecond. Default 50 ms.
    pub poll: Duration,
    /// Where the bytes delivered so far are counted, for a thread that reads them while the join runs.
    pub counts: Option<Arc<JoinCounts>>,
    /// No message either way for this long ends the join. Only messages received or delivered on the joined streams count.
    pub idle: Option<Duration>,
    /// The join ends this long after it began, whatever passes.
    pub lasts: Option<Duration>,
}

impl Default for JoinOptions {
    fn default() -> Self {
        Self {
            poll: Duration::from_millis(50),
            counts: None,
            idle: None,
            lasts: None,
        }
    }
}

/// Bytes delivered so far by a join, readable from any thread while it runs.
#[derive(Debug, Default)]
pub struct JoinCounts {
    a_to_b: AtomicU64,
    b_to_a: AtomicU64,
}

impl JoinCounts {
    /// Bytes of messages delivered from the first stream to the second.
    #[must_use]
    pub fn a_to_b(&self) -> u64 {
        self.a_to_b.load(Ordering::SeqCst)
    }

    /// Bytes of messages delivered from the second stream to the first.
    #[must_use]
    pub fn b_to_a(&self) -> u64 {
        self.b_to_a.load(Ordering::SeqCst)
    }
}

/// What a join moved and how it ended.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Joined {
    /// Bytes of messages delivered from the first stream to the second.
    pub a_to_b: u64,
    /// Bytes of messages delivered from the second stream to the first.
    pub b_to_a: u64,
    /// Why it ended.
    pub end: JoinEnd,
}

/// Why a join ended.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum JoinEnd {
    /// Both peers finished, in order, and everything each sent was delivered.
    Finished,
    /// The first stream ended, as its end reads on this side. A stream the host closed reads as its peer would read that close,
    /// and a close with [`CloseReason::Done`] as [`StreamEnd::PeerClosed`].
    A(StreamEnd),
    /// The second stream ended, as the first does.
    B(StreamEnd),
    /// No message passed for [`JoinOptions::idle`].
    Idle,
    /// [`JoinOptions::lasts`] passed.
    Expired,
}

/// [`join_with`] with [`JoinOptions::default`].
pub fn join(a: &dyn LinkStream, b: &dyn LinkStream) -> Joined {
    join_with(a, b, &JoinOptions::default())
}

/// Joins stream `a` to stream `b`: what the peer of one sends, the peer of the other receives, message by message and in order,
/// both ways, until both directions have finished or either stream ends. It judges nothing and reads nothing: who may be joined
/// is the host's, and the bytes are opaque.
///
/// - A message is never split, joined, dropped or repeated, and at most one per direction is held outside the streams' own
///   windows: a reader that stops reading stops the far writer.
/// - A peer's `finish` is passed on once what it sent has been delivered, and the other direction goes on. A peer's close in
///   order without `finish` is an end, and closes the other stream with [`CloseReason::Done`], so it never reads as a finish.
/// - A stream that ends any other way closes the other with the same reason and text, and what it had received and not yet
///   delivered is dropped, so a cut-short transfer is never taken for a finished one. A lost link closes it as
///   [`CloseReason::Broken`], saying so. A message the other link cannot carry ends both as `Broken`, named as the stream that
///   could not take it.
/// - `close_with` on either stream, from any thread, ends the join within [`JoinOptions::poll`] and closes the other stream
///   with the same reason, even while a send waits for the other side's credit.
/// - [`JoinOptions::idle`] and [`JoinOptions::lasts`] close both streams with [`CloseReason::Revoked`] and a text that says which.
///
/// When several things have happened by the time the join looks, one is named: an end other than an orderly close, the first
/// stream before the second; then both finished; then a limit; then an orderly close, the first stream before the second.
/// Both streams are closed when it returns, and every thread it started has ended. It blocks the calling thread, and one thread
/// of its own, in `receive` while idle.
///
/// # Panics
///
/// Only when a stream's own methods panic: the other direction is stopped, both streams are closed as
/// [`CloseReason::Broken`], and the panic goes on.
pub fn join_with(a: &dyn LinkStream, b: &dyn LinkStream, options: &JoinOptions) -> Joined {
    let began = Instant::now();
    let run = Run {
        a,
        b,
        poll: options.poll.max(Duration::from_millis(1)),
        idle: options.idle,
        // A time past what the clock can hold is never reached.
        deadline: options.lasts.and_then(|lasts| began.checked_add(lasts)),
        last: Mutex::new(began),
        abort: AtomicBool::new(false),
        limit: Mutex::new(None),
        unfit: Mutex::new(None),
        finished: [AtomicBool::new(false), AtomicBool::new(false)],
        own: JoinCounts::default(),
        shared: options.counts.as_deref(),
    };
    let panic = thread::scope(|scope| {
        let backward = scope.spawn(|| direction(&run, false));
        let forward = catch_unwind(AssertUnwindSafe(|| direction(&run, true)));
        let backward = backward.join();
        forward.err().or(backward.err())
    });
    if let Some(payload) = panic {
        a.close_with(CloseReason::Broken, FAILED_TEXT);
        b.close_with(CloseReason::Broken, FAILED_TEXT);
        resume_unwind(payload);
    }
    let (end, reason, text) = run.settle();
    a.close_with(reason, &text);
    b.close_with(reason, &text);
    Joined {
        a_to_b: run.own.a_to_b(),
        b_to_a: run.own.b_to_a(),
        end,
    }
}

#[derive(Clone, Copy)]
enum Limit {
    Idle,
    Expired,
}

struct Run<'a> {
    a: &'a dyn LinkStream,
    b: &'a dyn LinkStream,
    poll: Duration,
    idle: Option<Duration>,
    deadline: Option<Instant>,
    /// When a message last passed.
    last: Mutex<Instant>,
    /// Both directions stop at their next look.
    abort: AtomicBool,
    limit: Mutex<Option<Limit>>,
    /// Which stream (`false` the first) could not take a message.
    unfit: Mutex<Option<bool>>,
    /// Per direction (first, then second): its peer's `finish` was passed on.
    finished: [AtomicBool; 2],
    own: JoinCounts,
    shared: Option<&'a JoinCounts>,
}

/// Stops the other direction when this one panics, so it is never left blocked.
struct StopOnPanic<'r, 'a>(&'r Run<'a>);

impl Drop for StopOnPanic<'_, '_> {
    fn drop(&mut self) {
        if thread::panicking() {
            self.0.abort.store(true, Ordering::SeqCst);
        }
    }
}

/// What a stream's end is worth to the join: how it reads, what the other stream is closed with, and whether it was orderly.
struct Ending {
    end: StreamEnd,
    reason: CloseReason,
    text: String,
    orderly: bool,
}

impl Ending {
    fn of_end(end: StreamEnd) -> Self {
        let (reason, text, orderly) = match &end {
            StreamEnd::PeerClosed => (CloseReason::Done, String::new(), true),
            StreamEnd::Refused(text) => (CloseReason::Refused, text.clone(), false),
            StreamEnd::Broken => (CloseReason::Broken, String::new(), false),
            StreamEnd::Superseded(text) => (CloseReason::Superseded, text.clone(), false),
            StreamEnd::Revoked(text) => (CloseReason::Revoked, text.clone(), false),
            StreamEnd::LinkLost(failure) => (
                CloseReason::Broken,
                format!("the link was lost: {failure}"),
                false,
            ),
            // The enum may grow: an end this does not know is not an orderly one.
            #[allow(unreachable_patterns)]
            _ => (CloseReason::Broken, String::new(), false),
        };
        Self {
            end,
            reason,
            text,
            orderly,
        }
    }

    fn of_close(reason: CloseReason, text: String) -> Self {
        let end = match reason {
            CloseReason::Done => StreamEnd::PeerClosed,
            CloseReason::Refused => StreamEnd::Refused(text.clone()),
            CloseReason::Superseded => StreamEnd::Superseded(text.clone()),
            CloseReason::Revoked => StreamEnd::Revoked(text.clone()),
            _ => StreamEnd::Broken,
        };
        Self {
            end,
            reason,
            text,
            orderly: reason == CloseReason::Done,
        }
    }

    /// `None` while the stream is running.
    fn of(stream: &dyn LinkStream) -> Option<Self> {
        if let Some(end) = stream.end() {
            return Some(Self::of_end(end));
        }
        if let Some((reason, text)) = stream.closed_here() {
            return Some(Self::of_close(reason, text));
        }
        (stream.life() == StreamLife::Gone).then(|| Self {
            end: StreamEnd::Broken,
            reason: CloseReason::Broken,
            text: "the stream ended".to_owned(),
            orderly: false,
        })
    }
}

impl Run<'_> {
    fn stop(&self) {
        self.abort.store(true, Ordering::SeqCst);
    }

    fn touch(&self) {
        *self.last.lock().unwrap_or_else(PoisonError::into_inner) = Instant::now();
    }

    /// Whether a limit has been reached, stopping both directions when it first is.
    fn limited(&self) -> bool {
        let mut limit = self.limit.lock().unwrap_or_else(PoisonError::into_inner);
        if limit.is_some() {
            return true;
        }
        let now = Instant::now();
        let reached = if self.deadline.is_some_and(|deadline| now >= deadline) {
            Some(Limit::Expired)
        } else {
            let last = *self.last.lock().unwrap_or_else(PoisonError::into_inner);
            self.idle
                .is_some_and(|idle| now.saturating_duration_since(last) >= idle)
                .then_some(Limit::Idle)
        };
        *limit = reached;
        if reached.is_some() {
            self.stop();
        }
        reached.is_some()
    }

    fn count(&self, forward: bool, bytes: usize) {
        let bytes = u64::try_from(bytes).unwrap_or(u64::MAX);
        for counts in std::iter::once(&self.own).chain(self.shared) {
            let counter = if forward {
                &counts.a_to_b
            } else {
                &counts.b_to_a
            };
            counter.fetch_add(bytes, Ordering::SeqCst);
        }
    }

    /// How the join ended, and what to close both streams with. Called once both directions have stopped, before the join closes
    /// anything, so every end it finds is a real one.
    fn settle(&self) -> (JoinEnd, CloseReason, String) {
        let first = Ending::of(self.a);
        let second = Ending::of(self.b);
        let unfit = *self.unfit.lock().unwrap_or_else(PoisonError::into_inner);
        let limit = *self.limit.lock().unwrap_or_else(PoisonError::into_inner);
        let both_finished = self.finished.iter().all(|done| done.load(Ordering::SeqCst));
        let joined = |ending: Ending, first: bool| {
            let end = if first {
                JoinEnd::A(ending.end)
            } else {
                JoinEnd::B(ending.end)
            };
            (end, ending.reason, ending.text)
        };
        match (first, second) {
            (Some(ending), _) if !ending.orderly => joined(ending, true),
            (_, Some(ending)) if !ending.orderly => joined(ending, false),
            (first, second) => {
                if let Some(is_second) = unfit {
                    let end = if is_second {
                        JoinEnd::B(StreamEnd::Broken)
                    } else {
                        JoinEnd::A(StreamEnd::Broken)
                    };
                    (end, CloseReason::Broken, UNFIT_TEXT.to_owned())
                } else if both_finished {
                    (JoinEnd::Finished, CloseReason::Done, String::new())
                } else if let Some(limit) = limit {
                    match limit {
                        Limit::Idle => (JoinEnd::Idle, CloseReason::Revoked, IDLE_TEXT.to_owned()),
                        Limit::Expired => (
                            JoinEnd::Expired,
                            CloseReason::Revoked,
                            EXPIRED_TEXT.to_owned(),
                        ),
                    }
                } else if let Some(ending) = first {
                    joined(ending, true)
                } else if let Some(ending) = second {
                    joined(ending, false)
                } else {
                    (
                        JoinEnd::A(StreamEnd::Broken),
                        CloseReason::Broken,
                        FAILED_TEXT.to_owned(),
                    )
                }
            }
        }
    }
}

/// Moves one direction until its peer has finished, either stream has ended, or the join is stopped.
fn direction(run: &Run<'_>, forward: bool) {
    let _stop_on_panic = StopOnPanic(run);
    let (source, target) = if forward {
        (run.a, run.b)
    } else {
        (run.b, run.a)
    };
    loop {
        if run.abort.load(Ordering::SeqCst) || run.limited() {
            return;
        }
        if source.life() == StreamLife::Gone || target.life() == StreamLife::Gone {
            run.stop();
            return;
        }
        // Its peer closed in order, so nothing more can go there. The other direction may still be draining what it sent.
        if target.life() == StreamLife::Draining {
            return;
        }
        match source.receive(Some(run.poll)) {
            Ok(Some(message)) => {
                // Received but ended hard before it could go: not delivered, so nothing cut short reads as whole.
                if source.life() == StreamLife::Gone {
                    run.stop();
                    return;
                }
                run.touch();
                if !deliver(run, source, target, &message, forward) {
                    return;
                }
                run.touch();
                run.count(forward, message.len());
            }
            Ok(None) => {
                if source.finished_by_peer() {
                    match target.finish() {
                        Ok(()) => run.finished[usize::from(!forward)].store(true, Ordering::SeqCst),
                        Err(_) => stop_unless_draining(run, target),
                    }
                } else {
                    // A close in order with no `finish` may have cut the peer's message short: an end, not a finish.
                    run.stop();
                }
                return;
            }
            Err(Failure::Timeout) => {}
            Err(_) => {
                run.stop();
                return;
            }
        }
    }
}

/// An end of `stream` other than its peer's orderly close stops the join. After that close what it sent is still being read.
fn stop_unless_draining(run: &Run<'_>, stream: &dyn LinkStream) {
    if stream.life() != StreamLife::Draining {
        run.stop();
    }
}

/// `false` when the message did not go and this direction is over.
fn deliver(
    run: &Run<'_>,
    source: &dyn LinkStream,
    target: &dyn LinkStream,
    message: &[u8],
    forward: bool,
) -> bool {
    loop {
        match target.send_within(message, run.poll) {
            Ok(()) => return true,
            // Not taken, so it is tried again.
            Err(Failure::NoProgress) => {
                if run.abort.load(Ordering::SeqCst) || run.limited() {
                    return false;
                }
                if source.life() == StreamLife::Gone || target.life() == StreamLife::Gone {
                    run.stop();
                    return false;
                }
                if target.life() == StreamLife::Draining {
                    return false;
                }
            }
            Err(_) => {
                if target.life() == StreamLife::Open {
                    // The stream is fine and the message is not: nothing here may split it.
                    *run.unfit.lock().unwrap_or_else(PoisonError::into_inner) = Some(forward);
                }
                stop_unless_draining(run, target);
                return false;
            }
        }
    }
}
