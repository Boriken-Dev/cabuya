use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

/// A stream's terminal notification. A half-close leaves it pending.
#[derive(Clone, Debug)]
pub struct EndSignal(Arc<(Mutex<State>, Condvar)>);

#[derive(Debug, Default)]
struct State {
    ended: bool,
    next: u64,
    wakers: Vec<(Option<u64>, Waker)>,
}

impl EndSignal {
    pub(super) fn new(ended: bool) -> Self {
        Self(Arc::new((
            Mutex::new(State {
                ended,
                ..State::default()
            }),
            Condvar::new(),
        )))
    }

    pub(super) fn set(self) {
        let (state, changed) = &*self.0;
        let wakers = {
            let mut state = state.lock().unwrap_or_else(PoisonError::into_inner);
            state.ended = true;
            core::mem::take(&mut state.wakers)
        };
        changed.notify_all();
        for (_, waker) in wakers {
            waker.wake();
        }
    }

    /// Waits for the stream's end, returning `false` when the timeout expires first.
    #[must_use]
    pub fn wait(&self, timeout: Option<Duration>) -> bool {
        let (state, changed) = &*self.0;
        let state = state.lock().unwrap_or_else(PoisonError::into_inner);
        match timeout {
            Some(timeout) => {
                changed
                    .wait_timeout_while(state, timeout, |state| !state.ended)
                    .unwrap_or_else(PoisonError::into_inner)
                    .0
                    .ended
            }
            None => {
                changed
                    .wait_while(state, |state| !state.ended)
                    .unwrap_or_else(PoisonError::into_inner)
                    .ended
            }
        }
    }

    /// Polls for the stream's end. Retains the waker until the end.
    pub fn poll(&self, context: &mut Context<'_>) -> Poll<()> {
        self.poll_as(None, context)
    }

    fn poll_as(&self, id: Option<u64>, context: &mut Context<'_>) -> Poll<()> {
        let mut state = self.0.0.lock().unwrap_or_else(PoisonError::into_inner);
        if state.ended {
            return Poll::Ready(());
        }
        let waker = context.waker();
        let kept = state
            .wakers
            .iter_mut()
            .find(|(who, held)| *who == id && (id.is_some() || held.will_wake(waker)));
        match kept {
            Some((_, held)) => held.clone_from(waker),
            None => state.wakers.push((id, waker.clone())),
        }
        Poll::Pending
    }

    /// Waits for the stream's end without a thread. Dropping it removes its waker.
    pub async fn wait_async(&self) {
        let waiting = {
            let mut state = self.0.0.lock().unwrap_or_else(PoisonError::into_inner);
            let id = state.next;
            state.next += 1;
            Registration { signal: self, id }
        };
        core::future::poll_fn(|context| self.poll_as(Some(waiting.id), context)).await;
    }
}

struct Registration<'a> {
    signal: &'a EndSignal,
    id: u64,
}

impl Drop for Registration<'_> {
    fn drop(&mut self) {
        let mut state = self
            .signal
            .0
            .0
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let at = state.wakers.iter().position(|(id, _)| *id == Some(self.id));
        let waker = at.map(|at| state.wakers.swap_remove(at));
        drop(state);
        drop(waker);
    }
}
