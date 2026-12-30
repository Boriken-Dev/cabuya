//! A line with one other end: nobody arrives on it, so it is opened, answered on, and opened again.

use core::time::Duration;
use std::io;
use std::sync::{Arc, Mutex, PoisonError, Weak};
use std::thread;
use std::time::Instant;

use coqui_transport::Channel;

/// How long a line does not open before it is lost: one that its last user is still closing opens within it.
const LOST: Duration = Duration::from_secs(1);

type Opens = dyn Fn() -> io::Result<Box<dyn Channel>> + Send + Sync;

pub(super) struct Line {
    open: Box<Opens>,
    /// Between two looks at whether the last channel is dropped.
    poll: Duration,
    /// From the end of one use to the next opening, which discards what the last peer still sent, and from one try to the next.
    again: Duration,
    state: Mutex<State>,
}

struct State {
    /// Opened and not handed over yet.
    ready: Option<Box<dyn Channel>>,
    /// The one handed over last, until it is seen that nobody holds it.
    used: Option<Weak<Box<dyn Channel>>>,
    /// When it was last tried, or was seen to be free.
    rested: Instant,
    /// Since when it does not open.
    failing: Option<Instant>,
    /// Whether that was told.
    told: bool,
}

impl Line {
    /// Opens the line, so that one that is not there is known at once; with `absent` such a line is waited for.
    pub(super) fn new(
        poll: Duration,
        again: Duration,
        absent: bool,
        open: impl Fn() -> io::Result<Box<dyn Channel>> + Send + Sync + 'static,
    ) -> io::Result<Self> {
        let ready = match open() {
            Err(_) if absent => None,
            opened => Some(opened?),
        };
        let state = State {
            failing: ready.is_none().then(Instant::now),
            ready,
            used: None,
            rested: Instant::now(),
            told: false,
        };
        Ok(Self {
            open: Box::new(open),
            poll,
            again: again.max(poll),
            state: Mutex::new(state),
        })
    }

    /// The line's channel, once nobody has held the last one for the time between two openings, or `None` when that took longer than `wait`.
    ///
    /// # Errors
    ///
    /// Why it does not open, once that has lasted [`LOST`], whatever `wait` is; then not again until it has opened.
    pub(super) fn next(&self, wait: Duration) -> io::Result<Option<Arc<Box<dyn Channel>>>> {
        let until = Instant::now() + wait;
        loop {
            let pause = {
                let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
                if state
                    .used
                    .as_ref()
                    .is_some_and(|used| used.strong_count() > 0)
                {
                    self.poll
                } else if let Some(channel) = state.ready.take() {
                    return Ok(Some(state.hand_over(channel)));
                } else {
                    if state.used.take().is_some() {
                        state.rested = Instant::now();
                    }
                    let rest = self.again.saturating_sub(state.rested.elapsed());
                    if rest.is_zero() {
                        state.rested = Instant::now();
                        match (self.open)() {
                            Ok(channel) => return Ok(Some(state.hand_over(channel))),
                            Err(error) => state.failed(error)?,
                        }
                        self.again
                    } else {
                        rest
                    }
                }
            };
            let left = until.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Ok(None);
            }
            thread::sleep(left.min(pause));
        }
    }
}

impl State {
    fn hand_over(&mut self, channel: Box<dyn Channel>) -> Arc<Box<dyn Channel>> {
        let channel = Arc::new(channel);
        self.used = Some(Arc::downgrade(&channel));
        self.failing = None;
        self.told = false;
        channel
    }

    /// Notes that it did not open: the error, when it is time to tell it.
    fn failed(&mut self, error: io::Error) -> io::Result<()> {
        let since = *self.failing.get_or_insert_with(Instant::now);
        if self.told || since.elapsed() < LOST {
            return Ok(());
        }
        self.told = true;
        Err(error)
    }
}
