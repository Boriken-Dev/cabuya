//! PIN pairing over any channel, so it works through a reverse proxy that ends TLS.
//!
//! Two strangers run the handshake admitting anyone who proves a key, which yields a pairing session: it runs one exchange and
//! can carry nothing else, so a connection like this can never reach the application. Inside it the PIN confirms both keys, both PAKE
//! messages and a secret export of the session, so a relay that swaps a key or changes a message fails on both sides. A peer then
//! connects again, pinned. Only PIN mode is offered, with the PIN this side shows.
//!
//! Both sides pair by their identity's method, and a joiner of the other method fails the handshake. The key a joiner stores is
//! the one its method proved, so the pairing names the method the two then connect by.
//!
//! A pairing and a proof begin with the same handshake message under either method, so a listener that serves both cannot
//! tell them apart from it. [`join_shared`] sends [`MARKER`] first, and [`answer`] reads the first message and runs a
//! pairing or a proof by it: one listener, no second port.

use core::cell::Cell;
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, mpsc};
use std::time::{Duration, Instant};

use coqui_peer::pair::{DeskLimits, Paired, Pairing, PairingDesk, PairingOptions, Pin, PinRole};
use coqui_peer::{Established, Handshake, MessageTransport, ReadTimeout, TrustStore};
use coqui_peer_noise as noise;
use coqui_peer_webcrypto as webcrypto;
use coqui_transport::{Channel, Failure};

use crate::Error;
use crate::auth::{Identity, MAX_PROOF_MESSAGE, prove, prove_out};
use crate::link::Prefilled;

/// The error and each cause beneath it, so a refusal says which: a wrong PIN, an expired one, a disabled mode.
fn failed(error: impl core::error::Error) -> Error {
    let mut text = error.to_string();
    let mut cause = error.source();
    while let Some(next) = cause {
        let more = next.to_string();
        if !text.ends_with(&more) {
            text = format!("{text}: {more}");
        }
        cause = next.source();
    }
    Error::Proof(text)
}

/// A channel as the messages a pairing exchange expects, never waiting past `deadline`.
struct OverChannel<'a, C> {
    channel: &'a C,
    wait: Cell<Option<Duration>>,
    deadline: Instant,
}

impl<C: Channel> OverChannel<'_, C> {
    /// What the next receive waits at most: the timeout set, within what is left of the deadline.
    fn waiting(&self) -> Duration {
        let left = self.deadline.saturating_duration_since(Instant::now());
        self.wait.get().map_or(left, |wait| wait.min(left))
    }
}

impl<C: Channel> MessageTransport for OverChannel<'_, C> {
    fn send(&mut self, message: &[u8]) -> io::Result<()> {
        self.channel.send(message).map_err(io_error)
    }

    fn recv(&mut self) -> io::Result<Vec<u8>> {
        match self.channel.receive(Some(self.waiting())) {
            Ok(Some(message)) => Ok(message),
            Ok(None) => Err(io::ErrorKind::UnexpectedEof.into()),
            Err(failure) => Err(io_error(failure)),
        }
    }
}

impl<C: Channel> ReadTimeout for OverChannel<'_, C> {
    fn set_read_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        self.wait.set(timeout);
        Ok(())
    }
}

/// Noise's responder bounds a stranger's first message by the smaller of this and its own setting, so this is the wait a
/// receive would really take: never past the deadline.
impl<C: Channel> noise::CurrentReadTimeout for OverChannel<'_, C> {
    fn current_read_timeout(&self) -> Option<Duration> {
        Some(self.waiting())
    }
}

fn io_error(failure: Failure) -> io::Error {
    match failure {
        Failure::Timeout => io::ErrorKind::TimedOut.into(),
        other => io::Error::other(other.to_string()),
    }
}

/// A desk that takes only PIN runs, as [`respond`] needs: a joiner asking for another mode is told it is disabled.
///
/// # Errors
///
/// [`Error::Proof`] when the options are refused.
pub fn desk() -> Result<PairingDesk, Error> {
    desk_with(PairingOptions::default(), DeskLimits::default())
}

/// [`desk`] with `options` and `limits`: how long a PIN lasts, how many runs may try it, its alphabet and length, and the bounds
/// on pending runs. A PIN is the only mode a desk offers, whatever `options` says of the others.
///
/// # Errors
///
/// [`Error::Proof`] when `options` are meaningless (a zero lifetime or zero attempts, an empty alphabet).
pub fn desk_with(mut options: PairingOptions, limits: DeskLimits) -> Result<PairingDesk, Error> {
    options.invitation = false;
    options.device = false;
    // Nobody is at a desk here to enter a PIN the joiner shows, so such a run must not wait for one.
    options.pin_shown = false;
    PairingDesk::builder()
        .random(coqui_peer_webcrypto::random())
        .options(options)
        .limits(limits)
        .build()
        .map_err(failed)
}

/// The side that shows the PIN, on a [`desk`], pairing by `identity`'s method. A joiner it pairs with is accepted in `store`
/// before the joiner is told.
///
/// # Errors
///
/// [`Error::Proof`] for a wrong PIN, a changed message, a failed proof or a joiner of the other method; [`Error::Channel`] for
/// silence or a failed channel.
pub fn respond<C: Channel>(
    channel: &C,
    identity: &Identity,
    store: &TrustStore,
    desk: &PairingDesk,
    source: Option<SocketAddr>,
    limit: Duration,
) -> Result<Paired, Error> {
    let deadline = Instant::now() + limit;
    let mut transport = OverChannel {
        channel,
        wait: Cell::new(None),
        deadline,
    };
    match identity {
        Identity::WebCrypto(identity) => {
            let method = webcrypto::PairingMethod::builder()
                .identity(identity.clone())
                .build()
                .map_err(failed)?;
            let established = prove(&method, channel, limit, MAX_PROOF_MESSAGE)?;
            established
                .session
                .respond(store, desk, source, &mut transport)
                .map_err(failed)
        }
        Identity::Noise(identity) => {
            let method = noise::PairingMethod::builder()
                .identity(identity.clone())
                .build()
                .map_err(failed)?;
            let established = prove(&method, channel, limit, MAX_PROOF_MESSAGE)?;
            established
                .session
                .respond(store, desk, source, &mut transport)
                .map_err(failed)
        }
    }
}

/// The side that was given the PIN, pairing by `identity`'s method. The responder's key is accepted in `store` once it is
/// confirmed.
///
/// # Errors
///
/// As [`respond`].
pub fn join<C: Channel>(
    channel: &C,
    identity: &Identity,
    pin: Pin,
    store: &TrustStore,
    limit: Duration,
) -> Result<Paired, Error> {
    join_as(
        channel,
        identity,
        Pairing::pin(pin, PinRole::Typed),
        store,
        limit,
    )
}

/// [`join`] asking for any mode, to show what a responder refuses.
#[doc(hidden)]
pub fn join_as<C: Channel>(
    channel: &C,
    identity: &Identity,
    pairing: Pairing,
    store: &TrustStore,
    limit: Duration,
) -> Result<Paired, Error> {
    let deadline = Instant::now() + limit;
    let mut transport = OverChannel {
        channel,
        wait: Cell::new(None),
        deadline,
    };
    let paired = match identity {
        Identity::WebCrypto(identity) => {
            let method = webcrypto::PairingMethod::builder()
                .identity(identity.clone())
                .build()
                .map_err(failed)?;
            let established = prove_out(&method, channel, limit, MAX_PROOF_MESSAGE)?;
            established
                .session
                .join(pairing, &mut transport)
                .map_err(failed)?
                .finish()
                .map_err(failed)?
        }
        Identity::Noise(identity) => {
            let method = noise::PairingMethod::builder()
                .identity(identity.clone())
                .build()
                .map_err(failed)?;
            let established = prove_out(&method, channel, limit, MAX_PROOF_MESSAGE)?;
            established
                .session
                .join(pairing, &mut transport)
                .map_err(failed)?
                .finish()
                .map_err(failed)?
        }
    };
    match store.accept_key(&paired.peer) {
        Ok(_) | Err(coqui_peer::Error::AlreadyAccepted) => Ok(paired),
        Err(error) => Err(failed(error)),
    }
}

/// What a joiner sends first on a listener that also takes proofs, so that listener knows a pairing follows. It is neither
/// 32 bytes (Noise's first message) nor JSON (WebCrypto's), so no proof begins with it.
pub const MARKER: &[u8] = b"cabuya/pairing/1";

/// Whether `first_message` is a joiner's [`MARKER`]: a pairing follows on that channel, not a proof.
#[must_use]
pub fn starts_pairing(first_message: &[u8]) -> bool {
    first_message == MARKER
}

/// [`join`] on a listener that also takes proofs: sends [`MARKER`] first, so the listener's [`answer`] runs a pairing.
///
/// # Errors
///
/// As [`join`].
pub fn join_shared<C: Channel>(
    channel: &C,
    identity: &Identity,
    pin: Pin,
    store: &TrustStore,
    limit: Duration,
) -> Result<Paired, Error> {
    channel.send(MARKER)?;
    join(channel, identity, pin, store, limit)
}

/// What a listener's connection turned out to be.
#[non_exhaustive]
pub enum Answered<T> {
    /// A pairing, complete: the joiner's key is accepted in the store.
    Paired(Paired),
    /// A proof, complete, as [`prove`] answers it.
    Proven(Established<T>),
}

/// What [`answer`] needs to pair a joiner: this side's identity, the store a joiner's key is accepted in, and the desk that
/// holds the PIN (a desk with no PIN shown refuses a joiner as one that is not offered).
#[derive(Clone, Copy)]
pub struct PairingHost<'a> {
    /// The key this side pairs by.
    pub identity: &'a Identity,
    /// Where a paired joiner is accepted.
    pub store: &'a TrustStore,
    /// The desk showing the PIN.
    pub desk: &'a PairingDesk,
}

/// Why [`answer`] ended without an answer, and whether the connection was a pairing.
#[derive(Debug)]
#[non_exhaustive]
pub struct Unanswered {
    /// `true` when the joiner sent [`MARKER`]: a refused pairing, never a failed proof.
    pub pairing: bool,
    /// What went wrong, as [`respond`] or [`prove`] report it.
    pub error: Error,
}

impl core::fmt::Display for Unanswered {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        self.error.fmt(f)
    }
}

impl core::error::Error for Unanswered {}

/// The responder of a listener that takes proofs and pairings: reads the first message, and runs [`respond`] when it is
/// [`MARKER`], otherwise [`prove`] with `method` (the message is not lost). `limit` bounds the whole run. With `pairing` `None`
/// a joiner is sent away at once, unanswered.
///
/// # Errors
///
/// [`Unanswered`], holding what [`respond`] reports for a pairing and what [`prove`] reports for a proof, or
/// [`Error::Channel`] for silence before the first message.
pub fn answer<M: coqui_peer::Method, C: Channel>(
    channel: &C,
    method: &M,
    session_message: usize,
    pairing: Option<PairingHost<'_>>,
    source: Option<SocketAddr>,
    limit: Duration,
) -> Result<Answered<<M::Handshake as Handshake>::Output>, Unanswered> {
    let deadline = Instant::now() + limit;
    let first = crate::auth::next(channel, deadline).map_err(|error| Unanswered {
        pairing: false,
        error,
    })?;
    let left = deadline.saturating_duration_since(Instant::now());
    if starts_pairing(&first) {
        let unanswered = |error| Unanswered {
            pairing: true,
            error,
        };
        let Some(pairing) = pairing else {
            return Err(unanswered(Error::Proof(
                "pairing is not offered on this listener".to_owned(),
            )));
        };
        respond(
            channel,
            pairing.identity,
            pairing.store,
            pairing.desk,
            source,
            left,
        )
        .map(Answered::Paired)
        .map_err(unanswered)
    } else {
        let channel = Prefilled::new(channel, first);
        prove(method, &channel, left, session_message)
            .map(Answered::Proven)
            .map_err(|error| Unanswered {
                pairing: false,
                error,
            })
    }
}

impl<T> core::fmt::Debug for Answered<T> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::Paired(_) => "Answered::Paired",
            Self::Proven(_) => "Answered::Proven",
        })
    }
}

impl core::fmt::Debug for PairingHost<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PairingHost").finish_non_exhaustive()
    }
}

/// One connection to be paired, run to its end on a thread of its own: what pairing it gives (the peer, or whatever the caller
/// makes of a pairing), or why it did not.
pub type Job<T> = Box<dyn FnOnce() -> Result<T, String> + Send>;

/// How long [`wait_for_pairing`] waits, how many connections it pairs at once, and what ends it early.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct Waiting {
    /// How long the PIN waits for a connection to use it. At most the PIN's own life matters: a spent or expired PIN ends the
    /// wait first. Default ten minutes.
    pub timeout: Duration,
    /// Connections paired at once; one past it is dropped unanswered. Default 16.
    pub max_runs: usize,
    /// Raised to end the wait with the PIN unused.
    pub cancelled: Option<Arc<AtomicBool>>,
}

impl Default for Waiting {
    fn default() -> Self {
        Self {
            timeout: Duration::from_secs(600),
            max_runs: 16,
            cancelled: None,
        }
    }
}

/// Why [`wait_for_pairing`] ended without a pairing.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Ended {
    /// [`Waiting::cancelled`] was raised.
    Cancelled,
    /// [`Waiting::timeout`] passed.
    TimedOut,
    /// A connection failed and the desk's PIN is no longer shown: it was used up or expired.
    PinSpent,
    /// `accept` failed; the text is its own.
    Accept(String),
}

impl core::fmt::Display for Ended {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Cancelled => f.write_str("pairing was cancelled"),
            Self::TimedOut => f.write_str("nobody paired in time"),
            Self::PinSpent => f.write_str("the PIN is used up or expired: start again"),
            Self::Accept(why) => f.write_str(why),
        }
    }
}

impl core::error::Error for Ended {}

/// The responder's loop for a PIN already shown on `desk` (`desk.show_pin()`): takes connections from `accept`, runs each
/// [`Job`] on a thread of its own so one that connects and says nothing costs neither the PIN nor the wait, and returns the
/// first pairing that succeeds. A job normally calls [`respond`] and then does what else the caller needs of a paired key.
///
/// `accept` returns `Ok(None)` when no connection came, and must return within a moment (the loop looks at the clock and
/// [`Waiting::cancelled`] between calls); `Err` ends the wait. `failed` hears the text of each job that failed, then the wait
/// goes on unless the desk's PIN is no longer shown. Jobs still running when this returns go on to their ends; the PIN is not
/// cleared here (`desk.clear_pin()`).
///
/// # Errors
///
/// [`Ended`]: cancelled, timed out, the PIN used up or expired, or `accept` failed.
pub fn wait_for_pairing<T: Send + 'static>(
    desk: &PairingDesk,
    waiting: &Waiting,
    mut accept: impl FnMut() -> Result<Option<Job<T>>, String>,
    mut failed: impl FnMut(&str),
) -> Result<T, Ended> {
    let until = Instant::now() + waiting.timeout;
    let (report, reports) = mpsc::channel::<Result<T, String>>();
    let running = Arc::new(AtomicUsize::new(0));
    loop {
        if waiting
            .cancelled
            .as_ref()
            .is_some_and(|cancelled| cancelled.load(Ordering::SeqCst))
        {
            return Err(Ended::Cancelled);
        }
        while let Ok(result) = reports.try_recv() {
            match result {
                Ok(paired) => return Ok(paired),
                Err(why) => {
                    failed(&why);
                    if desk.shown_pin().is_none() {
                        return Err(Ended::PinSpent);
                    }
                }
            }
        }
        if Instant::now() >= until {
            return Err(Ended::TimedOut);
        }
        let Some(job) = accept().map_err(Ended::Accept)? else {
            continue;
        };
        if running.fetch_add(1, Ordering::SeqCst) >= waiting.max_runs {
            running.fetch_sub(1, Ordering::SeqCst);
            continue;
        }
        let (report, running) = (report.clone(), Arc::clone(&running));
        std::thread::spawn(move || {
            let result = job();
            running.fetch_sub(1, Ordering::SeqCst);
            let _ = report.send(result);
        });
    }
}
