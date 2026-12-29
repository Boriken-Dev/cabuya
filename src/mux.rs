//! Named channels inside one link, so any number of protocols can share one proven connection. Each stream is a
//! [`Channel`] of its own, and a reader that stops holds up only its own stream.
//!
//! The wire is in `docs/link.md`, and `vectors/mux.json` holds it as data for every language to run. Nothing here replays: a stream
//! delivers in order or fails with why, and resuming is the host's, with its own cursor in the metadata of a new stream.

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll, Waker};
use std::thread;
use std::time::{Duration, Instant, SystemTime};

use coqui_transport::{Capabilities, Channel, Failure};

use crate::Error;

mod end_signal;
pub use end_signal::EndSignal;
mod pack;

/// One frame's kind, the first byte of a message on the link.
const OPEN: u8 = 0;
const DATA: u8 = 1;
const CREDIT: u8 = 2;
const CLOSE: u8 = 3;
const PING: u8 = 4;
const PONG: u8 = 5;
const MORE: u8 = 6;
const FINISH: u8 = 7;
const PACKED: u8 = 8;
/// The bit, in a `credit` on stream 0, that says raw deflate is unpacked.
const DEFLATE: u32 = 1;
/// A kind, then a stream id.
const HEADER: usize = 5;
/// How often the reader of a channel that cannot be woken ([`Channel::can_wake`]) looks up to see whether the mux has ended, and a
/// patient send on a full link whether its stream has.
const POLL: Duration = Duration::from_millis(100);
/// How long a frame the mux itself owes the peer may wait on a full link. Credit that is never delivered would stall a stream
/// for good, so past this the link is treated as gone.
const CONTROL_WAIT: Duration = Duration::from_secs(30);
/// How long one part of a message already begun may wait on a full link, since the rest of it cannot be taken back.
const PART_WAIT: Duration = Duration::from_secs(30);
/// How long this side keeps credit it owes, while its reader calls `receive`, before giving it back short of half a window. A
/// sender on a long path waits for this credit, so holding it costs that path at most this much a round trip, where half a window
/// can take it longer than the round trip to send; and a peer whose streams start with a smaller window than this side's is never
/// left waiting for the half. A small call far shorter than this seldom costs a credit frame.
const CREDIT_GRACE: Duration = Duration::from_millis(2);
/// What a stream is told when its link's channel reports that the peer's access was taken away.
const REVOKED: &str = "this peer may no longer use this link";
/// The longest protocol token, which an `OPEN` carries.
pub const MAX_PROTOCOL: usize = 64;
/// The longest reason a `CLOSE` carries, in bytes.
pub const MAX_REASON: usize = 256;

/// Whether to notice a link that has gone silent, and how soon. Silence on a stream never ends it: only a link that answers
/// nothing, not even this, is lost.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct Heartbeat {
    /// How often to ask. Set this under a reverse proxy's read timeout, which it also keeps from closing an idle link.
    pub interval: Duration,
    /// Intervals with nothing heard after which the link is lost.
    pub misses: u32,
}

impl Heartbeat {
    /// A heartbeat with these settings.
    #[must_use]
    pub const fn new(interval: Duration, misses: u32) -> Self {
        Self { interval, misses }
    }
}

/// What a mux will hold for its peer, which the peer cannot make it exceed, and how it behaves. Every one is a setting.
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub struct Limits {
    /// Streams open at once, in both directions together.
    pub max_streams: usize,
    /// Streams open at once speaking one protocol.
    pub max_per_protocol: usize,
    /// Streams the peer has ended and this side has not let go of yet, held beyond `max_streams` and `max_per_protocol`. The peer
    /// stops counting a stream when it closes it, so without these its next open is refused for work still winding down here;
    /// without a bound a peer opening and closing in a loop would pile that work up. Zero counts an ended stream as an open one.
    pub max_ended: usize,
    /// Bytes a peer may send on a stream ahead of what has been read. A message may overrun by its own size, so a message
    /// larger than this can still pass one at a time. It is the credit both sides assume at a stream's start, so it has to be the
    /// same on both sides; a side that wants more on one stream grants it with [`Stream::grant`], up to `max_window`.
    pub window: u32,
    /// The most a stream's receive window may grow to, by [`Stream::grant`] or `auto_window`. A value below `window` means
    /// `window`, so nothing grows unless this is set.
    pub max_window: u32,
    /// Grow a stream's receive window by itself: the link is probed with a `ping` while data arrives, and a stream that received
    /// more than two thirds of its window before the `pong` comes back has its window doubled, up to `max_window`. Never shrinks.
    /// Costs one `ping` per round trip while data flows, and memory up to `max_window` for each stream whose reader falls behind.
    pub auto_window: bool,
    /// The largest message on a stream: what is sent before it is packed, and what arrives once it is unpacked.
    pub max_message: usize,
    /// The largest part of a message in one frame, so a long message cannot hold other streams up for as long as it takes. An
    /// interrupt gets through between two parts of someone else's message. A frame is this plus its header, so what the channel
    /// under the mux has to take is [`Limits::largest_frame`], not this.
    pub max_frame: usize,
    /// The most metadata an `OPEN` carries.
    pub max_metadata: usize,
    /// Streams the peer may have opened and nobody has accepted yet.
    pub max_pending_opens: usize,
    /// Streams the peer may open in a minute.
    pub max_opens_per_minute: u32,
    /// How long a send waits for credit before answering [`Failure::NoProgress`].
    pub send_wait: Duration,
    /// How long an open waits for a stream to end when this side holds `max_streams`, or `max_per_protocol` of that protocol,
    /// before answering [`Failure::NoProgress`]. A stream closed here leaves the count at once, but a caller that opens one
    /// after another can be ahead of the ends its own threads are still making; zero refuses at once.
    pub open_wait: Duration,
    /// None sends nothing and notices only what the transport notices.
    pub heartbeat: Option<Heartbeat>,
}

impl Limits {
    /// The longest frame of a message a mux with these limits puts on its link: `max_frame` and the frame's header. The channel
    /// under the mux has to take a message this long, both ways. Over a sealed channel the session's limit counts records, so
    /// it is at least `Method::record_length` of this.
    ///
    /// An `open` carries up to `max_metadata` and a protocol token, so with a `max_frame` smaller than those the channel has to
    /// take them too.
    #[must_use]
    pub const fn largest_frame(&self) -> usize {
        self.max_frame.saturating_add(HEADER)
    }

    /// The most any stream's receive window may reach.
    const fn ceiling(&self) -> u32 {
        if self.max_window > self.window {
            self.max_window
        } else {
            self.window
        }
    }
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_streams: 32,
            max_per_protocol: 16,
            max_ended: 32,
            window: 1024 * 1024,
            max_window: 1024 * 1024,
            auto_window: false,
            max_message: 16 * 1024 * 1024,
            max_frame: 64 * 1024,
            max_metadata: 4096,
            max_pending_opens: 8,
            max_opens_per_minute: 600,
            send_wait: Duration::from_millis(250),
            open_wait: Duration::from_millis(250),
            heartbeat: None,
        }
    }
}

/// Which side of the link this is, so the two never pick the same stream id. Either side may open streams, whoever connected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Side {
    /// The side that connected: odd stream ids.
    Dialed,
    /// The side that was connected to: even stream ids.
    Answered,
}

/// Why a stream was closed, on the wire.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum CloseReason {
    /// In order, by whoever opened or accepted it.
    Done,
    /// Refused: nobody serves that protocol here, or this peer may not open it.
    Refused,
    /// It broke its bounds, and only it pays for that.
    Broken,
    /// A newer stream took its place.
    Superseded,
    /// The grant it ran under was taken away.
    Revoked,
}

impl CloseReason {
    const fn code(self) -> u8 {
        match self {
            Self::Done => 0,
            Self::Refused => 1,
            Self::Broken => 2,
            Self::Superseded => 3,
            Self::Revoked => 4,
        }
    }

    const fn from_code(code: u8) -> Option<Self> {
        match code {
            0 => Some(Self::Done),
            1 => Some(Self::Refused),
            2 => Some(Self::Broken),
            3 => Some(Self::Superseded),
            4 => Some(Self::Revoked),
            _ => None,
        }
    }
}

/// One frame on the link, as it goes over the wire.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Frame {
    /// Starts a stream speaking this protocol.
    Open {
        /// The stream.
        stream: u32,
        /// Its protocol token.
        protocol: String,
        /// Opaque to the link, for the side accepting it: a token, a session key or a resume cursor.
        metadata: Vec<u8>,
    },
    /// The last or only part of a message on a stream.
    Data {
        /// The stream.
        stream: u32,
        /// This part, never empty.
        body: Vec<u8>,
    },
    /// A part of a message on a stream, with more to come.
    More {
        /// The stream.
        stream: u32,
        /// This part, never empty.
        body: Vec<u8>,
    },
    /// The receiver has read this many more bytes. On stream 0, which is no stream, it says instead what the sending side
    /// unpacks, so that its peer may pack what it sends.
    Credit {
        /// The stream.
        stream: u32,
        /// How many, never zero. On stream 0, a set of codings: bit 0 is raw deflate (RFC 1951), the other bits mean nothing.
        bytes: u32,
    },
    /// This side will send nothing more on the stream, and still reads.
    Finish {
        /// The stream.
        stream: u32,
    },
    /// Ends a stream.
    Close {
        /// The stream.
        stream: u32,
        /// Why.
        reason: CloseReason,
        /// In words, for a person or a log. Possibly empty.
        text: String,
    },
    /// Is the link there?
    Ping,
    /// It is.
    Pong,
    /// The last or only part of a packed message: the parts together are the message's length, a u32, little-endian, then the
    /// message in raw deflate.
    Packed {
        /// The stream.
        stream: u32,
        /// This part, never empty.
        body: Vec<u8>,
    },
}

impl Frame {
    /// The bytes of this frame.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let (kind, stream, body): (u8, u32, Vec<u8>) = match self {
            Self::Open {
                stream,
                protocol,
                metadata,
            } => {
                let mut body = Vec::with_capacity(1 + protocol.len() + metadata.len());
                body.push(u8::try_from(protocol.len()).unwrap_or(u8::MAX));
                body.extend_from_slice(protocol.as_bytes());
                body.extend_from_slice(metadata);
                (OPEN, *stream, body)
            }
            Self::Data { stream, body } => (DATA, *stream, body.clone()),
            Self::More { stream, body } => (MORE, *stream, body.clone()),
            Self::Credit { stream, bytes } => (CREDIT, *stream, bytes.to_le_bytes().to_vec()),
            Self::Finish { stream } => (FINISH, *stream, Vec::new()),
            Self::Close {
                stream,
                reason,
                text,
            } => {
                let mut body = Vec::with_capacity(1 + text.len());
                body.push(reason.code());
                body.extend_from_slice(text.as_bytes());
                (CLOSE, *stream, body)
            }
            Self::Ping => (PING, 0, Vec::new()),
            Self::Pong => (PONG, 0, Vec::new()),
            Self::Packed { stream, body } => (PACKED, *stream, body.clone()),
        };
        let mut out = Vec::with_capacity(HEADER + body.len());
        out.push(kind);
        out.extend_from_slice(&stream.to_le_bytes());
        out.extend_from_slice(&body);
        out
    }

    /// Reads a frame. Anything else is `None`, whoever sent it.
    #[must_use]
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let (&kind, rest) = bytes.split_first()?;
        let id: [u8; 4] = rest.get(..4)?.try_into().ok()?;
        let stream = u32::from_le_bytes(id);
        let body = rest.get(4..)?;
        match kind {
            OPEN => {
                let (&length, body) = body.split_first()?;
                let token = body.get(..usize::from(length))?;
                let protocol = core::str::from_utf8(token).ok()?;
                valid_protocol(protocol).then(|| Self::Open {
                    stream,
                    protocol: protocol.to_owned(),
                    metadata: body[usize::from(length)..].to_vec(),
                })
            }
            DATA => (!body.is_empty()).then(|| Self::Data {
                stream,
                body: body.to_vec(),
            }),
            MORE => (!body.is_empty()).then(|| Self::More {
                stream,
                body: body.to_vec(),
            }),
            CREDIT => {
                let bytes = u32::from_le_bytes(body.try_into().ok()?);
                (bytes != 0).then_some(Self::Credit { stream, bytes })
            }
            FINISH => body.is_empty().then_some(Self::Finish { stream }),
            CLOSE => {
                let (&code, text) = body.split_first()?;
                if text.len() > MAX_REASON {
                    return None;
                }
                Some(Self::Close {
                    stream,
                    reason: CloseReason::from_code(code)?,
                    text: core::str::from_utf8(text).ok()?.to_owned(),
                })
            }
            PING => (stream == 0 && body.is_empty()).then_some(Self::Ping),
            PONG => (stream == 0 && body.is_empty()).then_some(Self::Pong),
            PACKED => (!body.is_empty()).then(|| Self::Packed {
                stream,
                body: body.to_vec(),
            }),
            _ => None,
        }
    }
}

/// A protocol token: `files/1`, `rpc/1`, `tcp`. Printable ASCII with no spaces, so it can go in a DNS-SD record as it is.
#[must_use]
pub fn valid_protocol(protocol: &str) -> bool {
    !protocol.is_empty()
        && protocol.len() <= MAX_PROTOCOL
        && protocol
            .bytes()
            .all(|byte| byte.is_ascii_graphic() && byte != b',' && byte != b'=')
}

/// Whether a link's first message opens a mux, rather than being a plain message, such as JSON, which starts with `{` or whitespace. Lets one
/// listener serve both, with nothing to agree first, and so through any proxy.
#[must_use]
pub fn starts_mux(first_message: &[u8]) -> bool {
    first_message.first() == Some(&OPEN)
}

/// Why a stream ended, each cause its own, so a host can tell what to do next.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum StreamEnd {
    /// The peer closed it in order. Everything it sent has been delivered.
    PeerClosed,
    /// The peer refused it, saying why.
    Refused(String),
    /// A side broke its bounds.
    Broken,
    /// A newer stream took its place, so this one must not be reopened automatically.
    Superseded(String),
    /// The grant it ran under was taken away.
    Revoked(String),
    /// The link went. What was on its way may be lost, which the host's own cursor answers.
    LinkLost(Failure),
}

impl StreamEnd {
    /// What [`Channel`] answers for it: nothing for an orderly end, otherwise a failure.
    const fn failure(&self) -> Option<Failure> {
        match self {
            Self::PeerClosed => None,
            Self::Refused(_) | Self::Superseded(_) | Self::Revoked(_) => Some(Failure::Permission),
            Self::Broken => Some(Failure::Protocol),
            // `NoProgress` from a stream means full, try again, and that will never again be true. `end` has the cause.
            Self::LinkLost(Failure::NoProgress) => Some(Failure::PathLost),
            Self::LinkLost(failure) => Some(*failure),
        }
    }
}

/// A whole message not yet read, as it crossed the link.
struct Arrived {
    bytes: Vec<u8>,
    /// Unpacked when it is read, so what waits to be read stays as small as it came.
    packed: bool,
}

struct StreamState {
    protocol: String,
    /// What this side lets the peer have in flight on the stream: `window` at first, raised by grants.
    window: u32,
    /// Bytes that arrived since the current probe began.
    probe_bytes: usize,
    incoming: VecDeque<Arrived>,
    /// Messages sent of at least this many bytes are packed; `None` packs none.
    pack_from: Option<usize>,
    /// The parts so far of a message still arriving.
    partial: Vec<u8>,
    /// What the peer has sent and this side has not read.
    held: usize,
    /// What this side has read and not yet given back as credit.
    unreturned: u32,
    /// When the oldest of `unreturned` was read; `None` while nothing is owed.
    owed_since: Option<Instant>,
    /// What this side may still send.
    credit: i64,
    /// The peer will send nothing more, and may still read.
    peer_finished: bool,
    finished: bool,
    ended: Option<StreamEnd>,
    end_signal: Option<EndSignal>,
    /// A [`Channel::wake`] of the stream that no `receive` has spent.
    woken: bool,
}

impl StreamState {
    fn new(protocol: String, window: u32) -> Self {
        Self {
            protocol,
            window,
            probe_bytes: 0,
            incoming: VecDeque::new(),
            pack_from: None,
            partial: Vec::new(),
            held: 0,
            unreturned: 0,
            owed_since: None,
            credit: i64::from(window),
            peer_finished: false,
            finished: false,
            ended: None,
            end_signal: None,
            woken: false,
        }
    }
}

impl StreamState {
    /// Counts `bytes` read, and answers the credit to give back now: all that is owed, once that is half the stream's window or
    /// the oldest of it has been owed for [`CREDIT_GRACE`].
    ///
    /// The peer has at least its window less what is held, in flight and owed, so with less than a window owed a reader that has
    /// taken everything always leaves the peer some credit, which is all a sender needs to start a message of any size.
    fn read(&mut self, bytes: usize) -> Option<u32> {
        if bytes == 0 {
            return None;
        }
        self.unreturned = self
            .unreturned
            .saturating_add(u32::try_from(bytes).unwrap_or(u32::MAX));
        let now = Instant::now();
        let since = *self.owed_since.get_or_insert(now);
        (self.unreturned >= (self.window / 2).max(1) || now >= since + CREDIT_GRACE)
            .then(|| self.give_back())
    }

    /// Ends it for breaking its bounds, dropping what it holds.
    fn break_off(&mut self) {
        self.ended = Some(StreamEnd::Broken);
        self.incoming.clear();
        self.partial = Vec::new();
        self.held = 0;
    }

    /// Takes all the credit owed, for a frame that gives it back.
    fn give_back(&mut self) -> u32 {
        self.owed_since = None;
        core::mem::take(&mut self.unreturned)
    }
}

struct Waiting {
    stream: u32,
    protocol: String,
    metadata: Vec<u8>,
}

struct State {
    streams: HashMap<u32, StreamState>,
    /// When the last stream held here went, or the mux began.
    unused_since: Instant,
    pending: VecDeque<Waiting>,
    next_stream: u32,
    /// The highest id the peer has used: ids only go up, so a stream that has ended cannot be opened again.
    peer_stream: u32,
    link: Option<Failure>,
    ended: bool,
    /// When the link went, for a host deciding what is lost.
    down_at: Option<SystemTime>,
    opens_this_minute: u32,
    minute_began: Instant,
    last_heard: Instant,
    /// A `ping` sent to size the windows is out, and its `pong` has not come.
    probing: bool,
    /// The peer's last `credit` on stream 0 says it unpacks.
    peer_unpacks: bool,
    /// The last frame the channel refused for its length: that length, and the channel's limit.
    over_limit: Option<(usize, usize)>,
    /// The tasks waiting for a stream to accept. All of them are woken for each, and those that find none come back here.
    acceptors: Vec<(Acceptor, Waker)>,
    next_acceptor: u64,
}

impl State {
    fn remove(&mut self, stream: u32) -> Option<StreamState> {
        let gone = self.streams.remove(&stream);
        if gone.is_some() && self.streams.is_empty() {
            self.unused_since = Instant::now();
        }
        gone
    }
}

/// Whose waker waits in [`State::acceptors`].
#[derive(Clone, Copy, PartialEq, Eq)]
enum Acceptor {
    /// A caller of [`Mux::poll_accept`], known by its waker alone.
    Task,
    /// One [`Mux::accept_async`], which takes its waker away when it is dropped.
    Future(u64),
}

struct Shared {
    state: Mutex<State>,
    /// What a stream's sends and receives wait on: data, credit, a finish, an end.
    changed: Condvar,
    /// What `accept`, an open at the limit and the heartbeat wait on: an open, a stream closed here, the link's end, a stop. Apart
    /// from `changed`, so a frame of data does not wake them.
    events: Condvar,
    /// Held from choosing a stream id until its `OPEN` is sent, so opens leave in id order: a lower id after a higher one ends the
    /// peer's link. Only `open_with` takes it, and never while waiting on the state, so the reader is never held up by it.
    opening: Mutex<()>,
    limits: Limits,
    stop: AtomicBool,
    side: Side,
    /// What this side unpacks is on its way to the peer, so a packed message may reach it. Never set by a side that unpacks
    /// nothing.
    told: AtomicBool,
}

impl Shared {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn opened_by_peer(&self, stream: u32) -> bool {
        (stream % 2 == 1) == (self.side == Side::Answered)
    }

    /// Says, once, that this side unpacks, if it does: a `credit` on stream 0. The side that connected calls this only after
    /// a frame of its own, never before: a host tells a mux by its first message, an `open`.
    fn tell<C: Channel>(&self, channel: &C) {
        if pack::UNPACKS && !self.told.swap(true, Ordering::SeqCst) {
            // A link that will not take it is reported by whatever uses it next.
            let unpacks = Frame::Credit {
                stream: 0,
                bytes: DEFLATE,
            };
            let _ = control(channel, &unpacks);
        }
    }

    /// Notes a frame the channel refused for its length, which shows as [`Failure::Protocol`] from a channel whose limit is
    /// under the frame. A channel that does not say its limit leaves nothing to note.
    fn note_over_limit<C: Channel>(&self, channel: &C, frame: usize, failure: Failure) {
        if failure == Failure::Protocol
            && let Some(limit) = channel.capabilities().max_send
            && frame > limit
        {
            self.lock().over_limit = Some((frame, limit));
        }
    }

    fn frame_over_limit(&self) -> Option<Error> {
        let over = self.lock().over_limit;
        over.map(|(frame, limit)| Error::FrameOverLimit { frame, limit })
    }

    fn lost(&self, failure: Failure) {
        let mut state = self.lock();
        if state.link.is_none() {
            state.link = Some(failure);
            state.down_at = Some(SystemTime::now());
        }
        for stream in state.streams.values_mut() {
            stream.ended.get_or_insert(StreamEnd::LinkLost(failure));
        }
        self.wake_link_end(state);
        self.wake_acceptors();
    }

    fn wake_link_end(&self, mut state: MutexGuard<'_, State>) {
        let signals: Vec<_> = state
            .streams
            .values_mut()
            .filter_map(|stream| stream.end_signal.take())
            .collect();
        drop(state);
        self.notify_all();
        for signal in signals {
            signal.set();
        }
    }

    /// Wakes every task waiting for a stream to accept. Outside the lock: a waker may run anything, a poll included.
    fn wake_acceptors(&self) {
        let waiting = core::mem::take(&mut self.lock().acceptors);
        for (_, waker) in waiting {
            waker.wake();
        }
    }

    /// Wakes every waiter, on either condvar.
    fn notify_all(&self) {
        self.changed.notify_all();
        self.events.notify_all();
    }
}

/// Whether a link is up, as a host deciding what is lost wants to know it.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum LinkState {
    /// Still up.
    Up,
    /// Closed in order.
    Closed,
    /// Lost, why, and when.
    Lost(Failure, SystemTime),
}

/// How a mux and its streams reach the channel: borrowed for [`Mux::run`], or a share of a link [`Mux::start`] owns.
enum Hold<'c, C: Channel> {
    Borrowed(&'c C),
    Owned(Arc<Owned<C>>),
}

impl<C: Channel> Clone for Hold<'_, C> {
    fn clone(&self) -> Self {
        match self {
            Self::Borrowed(channel) => Self::Borrowed(channel),
            Self::Owned(owned) => Self::Owned(Arc::clone(owned)),
        }
    }
}

impl<C: Channel> Hold<'_, C> {
    fn channel(&self) -> &C {
        match self {
            Self::Borrowed(channel) => channel,
            Self::Owned(owned) => &owned.channel,
        }
    }
}

/// A link [`Mux::start`] owns, shared by its mux and every stream of it. The last of them to go stops the link's threads and
/// closes the channel.
struct Owned<C: Channel> {
    channel: Arc<C>,
    shared: Arc<Shared>,
    threads: Vec<thread::JoinHandle<()>>,
}

impl<C: Channel> Drop for Owned<C> {
    fn drop(&mut self) {
        stop(&self.shared);
        // Closing ends a blocked `receive` on most channels that cannot be woken, so the join below does not wait for the reader's
        // poll. No stream is left to send on it: each held a share of this.
        self.channel.wake();
        self.channel.close();
        for thread in self.threads.drain(..) {
            let _ = thread.join();
        }
    }
}

/// Channels inside one link.
pub struct Mux<'c, C: Channel> {
    hold: Hold<'c, C>,
    shared: Arc<Shared>,
}

impl<C: Channel> core::fmt::Debug for Mux<'_, C> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Mux")
    }
}

/// Whether a link is used: it is while a stream of either side is held here. See [`Mux::usage`].
#[derive(Clone)]
pub struct Usage(Arc<Shared>);

impl core::fmt::Debug for Usage {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "Usage({:?})", self.unused_since())
    }
}

impl Usage {
    /// Since when no stream is held, or `None` while one is. A stream the peer has ended counts until its handler lets it go,
    /// and one that nothing accepted yet counts too.
    #[must_use]
    pub fn unused_since(&self) -> Option<Instant> {
        let state = self.0.lock();
        state.streams.is_empty().then_some(state.unused_since)
    }
}

/// A stream the peer opened, which is not served until the host says so. See [`Mux::accept`].
#[non_exhaustive]
pub struct Incoming<'c, C: Channel> {
    /// Its protocol token.
    pub protocol: String,
    /// What the peer sent with it, opaque to the link: a token, a session key, a resume cursor. It is not a credential of the
    /// link's, and nothing here keeps it.
    pub metadata: Vec<u8>,
    /// The stream. Use it to serve, or [`Stream::close_with`] to refuse.
    pub stream: Stream<'c, C>,
}

impl<C: Channel> core::fmt::Debug for Incoming<'_, C> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "Incoming({})", self.protocol)
    }
}

fn shared(side: Side, limits: Limits) -> Arc<Shared> {
    Arc::new(Shared {
        state: Mutex::new(State {
            streams: HashMap::new(),
            unused_since: Instant::now(),
            pending: VecDeque::new(),
            next_stream: if side == Side::Dialed { 1 } else { 2 },
            peer_stream: 0,
            link: None,
            ended: false,
            down_at: None,
            opens_this_minute: 0,
            minute_began: Instant::now(),
            last_heard: Instant::now(),
            probing: false,
            peer_unpacks: false,
            over_limit: None,
            acceptors: Vec::new(),
            next_acceptor: 0,
        }),
        changed: Condvar::new(),
        events: Condvar::new(),
        opening: Mutex::new(()),
        limits,
        stop: AtomicBool::new(false),
        side,
        told: AtomicBool::new(false),
    })
}

/// Tells the reader, the heartbeat and every waiter that the mux has ended.
fn stop(shared: &Shared) {
    // Under the lock, so a waiter that has just read `stop` as false is already waiting when this notifies.
    let state = shared.lock();
    shared.stop.store(true, Ordering::SeqCst);
    shared.wake_link_end(state);
}

impl<C: Channel + 'static> Mux<'static, C> {
    /// Starts a mux that owns `channel`, reading it on a thread of its own, and answers it at once. The mux and every stream of it
    /// share the link: when the last of them is dropped, the reader (and the heartbeat) stop, are joined, and `channel` is closed,
    /// so nothing is left running. A stream outlives the `Mux` it came from, which only `accept` and `open` need. `first` is as
    /// for [`Mux::run`].
    ///
    /// The streams it gives are `Stream<'static, C>`, for a holder that cannot keep a borrow, such as one that hands a stream to
    /// another thread for as long as it likes. [`Mux::run`] is the same mux over a borrowed channel that it leaves open.
    #[must_use]
    pub fn start(channel: C, side: Side, limits: Limits, first: Option<Vec<u8>>) -> Self {
        let shared = shared(side, limits);
        let channel = Arc::new(channel);
        let mut threads = Vec::with_capacity(2);
        let (reading, sharing) = (Arc::clone(&channel), Arc::clone(&shared));
        threads.push(thread::spawn(move || {
            Reader {
                channel: &*reading,
                shared: &sharing,
            }
            .run(first);
        }));
        if let Some(heartbeat) = limits.heartbeat {
            let (beating, sharing) = (Arc::clone(&channel), Arc::clone(&shared));
            threads.push(thread::spawn(move || beat(&*beating, &sharing, heartbeat)));
        }
        Mux {
            hold: Hold::Owned(Arc::new(Owned {
                channel,
                shared: Arc::clone(&shared),
                threads,
            })),
            shared,
        }
    }
}

impl<'c, C: Channel> Mux<'c, C> {
    /// Runs `body` with a mux over `channel`. The link is read for as long as `body` runs, and streams end when it returns.
    /// `first`, if given, is a message already read from the channel, as when [`starts_mux`] looked at it. The channel is left
    /// open; [`Mux::start`] is the mux that owns its channel.
    pub fn run<R>(
        channel: &'c C,
        side: Side,
        limits: Limits,
        first: Option<Vec<u8>>,
        body: impl FnOnce(&Mux<'c, C>) -> R,
    ) -> R {
        let shared = shared(side, limits);
        let mux = Mux {
            hold: Hold::Borrowed(channel),
            shared: Arc::clone(&shared),
        };
        let result = thread::scope(|scope| {
            let reader = Reader {
                channel,
                shared: &shared,
            };
            scope.spawn(move || reader.run(first));
            if let Some(heartbeat) = limits.heartbeat {
                let shared = &shared;
                scope.spawn(move || beat(channel, shared, heartbeat));
            }
            // Also when `body` panics: otherwise the reader goes on for ever, and the scope never ends.
            let _stop = StopOnDrop {
                shared: &shared,
                channel,
            };
            body(&mux)
        });
        // The reader is gone. `wake` leaves a mark that the caller's next `receive` would answer with one early `Failure::Timeout`
        // unless the reader's own `receive` took it, which it does not when it was between two reads: cancel it, so that
        // `receive` waits as its timeout says.
        channel.unwake();
        result
    }

    /// Opens a stream. See [`Mux::open_with`].
    ///
    /// # Errors
    ///
    /// As [`Mux::open_with`].
    pub fn open(&self, protocol: &str) -> Result<Stream<'c, C>, Failure> {
        self.open_with(protocol, &[])
    }

    /// Opens a stream, carrying `metadata` for the side accepting it. The peer may still refuse: the stream's first receive then
    /// answers [`Failure::Permission`], and [`Stream::end`] why.
    ///
    /// # Errors
    ///
    /// [`Failure::Protocol`] for a malformed token or too much metadata, [`Failure::NoProgress`] when no stream ended within
    /// `open_wait` of this side holding as many as it allows, [`Failure::PathLost`] once the peer has ended the link, and the
    /// link's own failure.
    pub fn open_with(&self, protocol: &str, metadata: &[u8]) -> Result<Stream<'c, C>, Failure> {
        let limits = &self.shared.limits;
        if !valid_protocol(protocol) || metadata.len() > limits.max_metadata {
            return Err(Failure::Protocol);
        }
        // The id and its `OPEN` go out together: two threads opening at once must not send the higher id first.
        let _opening = self
            .shared
            .opening
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let until = Instant::now() + limits.open_wait;
        let stream = {
            let mut state = self.shared.lock();
            loop {
                if let Some(failure) = state.link {
                    return Err(failure);
                }
                // Nothing reads a link its peer has ended, so a stream opened on it would never be told of its end.
                if state.ended {
                    return Err(Failure::PathLost);
                }
                let same = state
                    .streams
                    .values()
                    .filter(|held| held.protocol == protocol)
                    .count();
                if state.streams.len() < limits.max_streams && same < limits.max_per_protocol {
                    break;
                }
                // Holding `opening`, so the opens behind this one keep their order.
                state = wait(&self.shared.events, state, Some(until)).ok_or(Failure::NoProgress)?;
            }
            let stream = state.next_stream;
            state.next_stream = stream.checked_add(2).ok_or(Failure::NoProgress)?;
            state
                .streams
                .insert(stream, StreamState::new(protocol.to_owned(), limits.window));
            stream
        };
        let open = Frame::Open {
            stream,
            protocol: protocol.to_owned(),
            metadata: metadata.to_vec(),
        }
        .encode();
        if let Err(failure) = send_within(self.hold.channel(), &open, CONTROL_WAIT) {
            self.shared
                .note_over_limit(self.hold.channel(), open.len(), failure);
            // The peer never heard of it, so it must not count against the limits here. Its id is not reused, and ids may skip.
            self.shared.lock().remove(stream);
            return Err(failure);
        }
        self.shared.tell(self.hold.channel());
        Ok(self.handle(stream))
    }

    /// The next stream the peer opened, or `None` when the link has ended in order. It is the host's to serve or to refuse: a
    /// proof admits a peer to the link and grants it no protocol.
    ///
    /// # Errors
    ///
    /// [`Failure::Timeout`] when none came within `timeout`, after which the mux is still usable, and the link's own failure.
    pub fn accept(&self, timeout: Option<Duration>) -> Result<Option<Incoming<'c, C>>, Failure> {
        let until = timeout.map(|limit| Instant::now() + limit);
        let mut state = self.shared.lock();
        loop {
            if let Some(next) = self.next_incoming(&mut state) {
                return next;
            }
            state = wait(&self.shared.events, state, until).ok_or(Failure::Timeout)?;
        }
    }

    /// What an accept answers now: a stream that waits, or the link's end; `None` to go on waiting.
    #[allow(clippy::type_complexity)]
    fn next_incoming(&self, state: &mut State) -> Option<Result<Option<Incoming<'c, C>>, Failure>> {
        if let Some(waiting) = state.pending.pop_front() {
            return Some(Ok(Some(Incoming {
                protocol: waiting.protocol,
                metadata: waiting.metadata,
                stream: self.handle(waiting.stream),
            })));
        }
        if let Some(failure) = state.link {
            return Some(Err(failure));
        }
        state.ended.then_some(Ok(None))
    }

    /// [`Mux::accept`] for a task: the next stream the peer opened, or [`Poll::Pending`] with the task's waker kept, to be woken
    /// when a stream arrives or the link ends. No thread waits, and no runtime is needed.
    ///
    /// Any number of tasks may wait, and threads in `accept` beside them. All are woken for each stream: one takes it, and the
    /// others are pending again. A waker is kept until the next stream or the link's end, once however often its task polls; a task
    /// that may stop waiting sooner uses [`Mux::accept_async`], which takes it back.
    ///
    /// # Errors
    ///
    /// The link's own failure.
    pub fn poll_accept(
        &self,
        context: &mut Context<'_>,
    ) -> Poll<Result<Option<Incoming<'c, C>>, Failure>> {
        self.poll_accept_as(Acceptor::Task, context)
    }

    fn poll_accept_as(
        &self,
        who: Acceptor,
        context: &mut Context<'_>,
    ) -> Poll<Result<Option<Incoming<'c, C>>, Failure>> {
        let mut state = self.shared.lock();
        if let Some(next) = self.next_incoming(&mut state) {
            return Poll::Ready(next);
        }
        let waker = context.waker();
        let kept = state.acceptors.iter_mut().find(|(other, held)| {
            *other == who && (who != Acceptor::Task || held.will_wake(waker))
        });
        match kept {
            Some((_, held)) => held.clone_from(waker),
            None => state.acceptors.push((who, waker.clone())),
        }
        Poll::Pending
    }

    /// [`Mux::poll_accept`] as a future. Dropping it before it answers loses nothing: a stream that arrives goes to whoever
    /// accepts next, and no other waiter misses its wake-up.
    ///
    /// # Errors
    ///
    /// The link's own failure.
    pub async fn accept_async(&self) -> Result<Option<Incoming<'c, C>>, Failure> {
        let waiting = {
            let mut state = self.shared.lock();
            let id = state.next_acceptor;
            state.next_acceptor += 1;
            Registered {
                shared: &self.shared,
                who: Acceptor::Future(id),
            }
        };
        core::future::poll_fn(|context| self.poll_accept_as(waiting.who, context)).await
    }

    /// The last frame of this link that the channel refused because it is over the channel's limit, as
    /// [`Error::FrameOverLimit`] with both lengths, or `None` when there has been none. The call that sent it answered
    /// [`Failure::Protocol`], nothing of its message was sent, and the link stays up. It says so only over a channel whose
    /// [`Channel::capabilities`] gives its limit, and only for this side's sends: a peer whose channel cannot read a frame of
    /// this side's ends the link with [`Failure::Protocol`] and no more.
    #[must_use]
    pub fn frame_over_limit(&self) -> Option<Error> {
        self.shared.frame_over_limit()
    }

    /// What tells whether this link is used, for a holder that outlives the borrow of the mux, on any thread.
    #[must_use]
    pub fn usage(&self) -> Usage {
        Usage(Arc::clone(&self.shared))
    }

    /// Whether the link is up, and if not since when.
    #[must_use]
    pub fn link_state(&self) -> LinkState {
        let state = self.shared.lock();
        match (state.link, state.down_at, state.ended) {
            (Some(failure), Some(at), _) => LinkState::Lost(failure, at),
            (_, _, true) => LinkState::Closed,
            _ => LinkState::Up,
        }
    }

    fn handle(&self, id: u32) -> Stream<'c, C> {
        Stream {
            id,
            hold: self.hold.clone(),
            shared: Arc::clone(&self.shared),
            closed: AtomicBool::new(false),
            closed_with: Mutex::new(None),
        }
    }
}

/// Takes an [`Mux::accept_async`]'s waker away when the future is done or dropped.
struct Registered<'a> {
    shared: &'a Shared,
    who: Acceptor,
}

impl Drop for Registered<'_> {
    fn drop(&mut self) {
        let mut state = self.shared.lock();
        let at = state.acceptors.iter().position(|(who, _)| *who == self.who);
        let waker = at.map(|at| state.acceptors.swap_remove(at));
        drop(state);
        // Outside the lock: the last waker of a task may drop the task, and what it holds.
        drop(waker);
    }
}

struct StopOnDrop<'a, C: Channel> {
    shared: &'a Shared,
    channel: &'a C,
}

impl<C: Channel> Drop for StopOnDrop<'_, C> {
    fn drop(&mut self) {
        stop(self.shared);
        // The reader may be blocked in `receive`: end that wait without closing the channel, which the caller reuses.
        self.channel.wake();
    }
}

/// Sends a frame the mux owes the peer, waiting out a full link, since there is no caller to hand that back to.
fn control<C: Channel>(channel: &C, frame: &Frame) -> Result<(), Failure> {
    send_within(channel, &frame.encode(), CONTROL_WAIT)
}

fn send_within<C: Channel>(channel: &C, message: &[u8], limit: Duration) -> Result<(), Failure> {
    let until = Instant::now() + limit;
    loop {
        match channel.send(message) {
            Err(Failure::NoProgress) if Instant::now() < until => {
                thread::sleep(Duration::from_millis(10))
            }
            other => return other,
        }
    }
}

fn wait<'a>(
    changed: &Condvar,
    state: MutexGuard<'a, State>,
    until: Option<Instant>,
) -> Option<MutexGuard<'a, State>> {
    match until {
        None => Some(changed.wait(state).unwrap_or_else(PoisonError::into_inner)),
        Some(until) => {
            let left = until.checked_duration_since(Instant::now())?;
            Some(
                changed
                    .wait_timeout(state, left)
                    .unwrap_or_else(PoisonError::into_inner)
                    .0,
            )
        }
    }
}

/// Asks, and notices silence. Only a link with nothing at all heard for this long is lost: a stream silent for hours is fine, since
/// the other side answers this whatever its streams are doing.
fn beat<C: Channel>(channel: &C, shared: &Shared, heartbeat: Heartbeat) {
    if heartbeat.interval.is_zero() || heartbeat.misses == 0 {
        return;
    }
    let mut next = Instant::now() + heartbeat.interval;
    loop {
        // Waits on the condvar `StopOnDrop` notifies, so a close does not wait out the interval.
        let state = shared.lock();
        if shared.stop.load(Ordering::SeqCst) {
            return;
        }
        if let Some(left) = next
            .checked_duration_since(Instant::now())
            .filter(|d| !d.is_zero())
        {
            drop(
                shared
                    .events
                    .wait_timeout(state, left)
                    .unwrap_or_else(PoisonError::into_inner),
            );
            continue;
        }
        drop(state);
        next = Instant::now() + heartbeat.interval;
        let (heard, down) = {
            let state = shared.lock();
            (state.last_heard, state.link.is_some() || state.ended)
        };
        if down {
            return;
        }
        if heard.elapsed() >= heartbeat.interval.saturating_mul(heartbeat.misses) {
            return shared.lost(Failure::NoProgress);
        }
        // A full link is not silence, and the next beat asks again.
        let _ = channel.send(&Frame::Ping.encode());
    }
}

struct Reader<'a, 'c, C: Channel> {
    channel: &'c C,
    shared: &'a Shared,
}

impl<C: Channel> Reader<'_, '_, C> {
    fn run(&self, first: Option<Vec<u8>>) {
        if self.shared.side == Side::Answered {
            self.shared.tell(self.channel);
        }
        if let Some(message) = first
            && !self.take(message)
        {
            return self.shared.lost(Failure::Protocol);
        }
        // Stopping wakes a channel that can be woken, so an idle link's reader sleeps until something arrives.
        let wait = (!self.channel.can_wake()).then_some(POLL);
        while !self.shared.stop.load(Ordering::SeqCst) {
            match self.channel.receive(wait) {
                Ok(Some(message)) => {
                    if !self.take(message) {
                        return self.shared.lost(Failure::Protocol);
                    }
                }
                Ok(None) => return self.ended(),
                Err(Failure::Timeout) => {}
                Err(failure) => {
                    if failure == Failure::Permission {
                        self.revoke_open();
                    }
                    return self.shared.lost(failure);
                }
            }
        }
    }

    /// A channel that answers [`Failure::Permission`] from `receive` is saying its peer may no longer be here, as a sealed channel
    /// does when its check fails. Each stream still open is closed [`CloseReason::Revoked`] before the link is lost, so the peer
    /// hears why and not only that the link went.
    fn revoke_open(&self) {
        let mut open: Vec<u32> = self
            .shared
            .lock()
            .streams
            .iter()
            .filter(|(_, entry)| entry.ended.is_none())
            .map(|(&id, _)| id)
            .collect();
        open.sort_unstable();
        for stream in open {
            let frame = Frame::Close {
                stream,
                reason: CloseReason::Revoked,
                text: REVOKED.to_owned(),
            };
            if send_within(self.channel, &frame.encode(), self.shared.limits.send_wait).is_err() {
                return;
            }
        }
    }

    fn ended(&self) {
        let mut state = self.shared.lock();
        state.ended = true;
        for stream in state.streams.values_mut() {
            stream.ended.get_or_insert(StreamEnd::PeerClosed);
        }
        self.shared.wake_link_end(state);
        self.shared.wake_acceptors();
    }

    /// One frame. `false` for what breaks the link as a whole: a frame no peer may send. What one stream does wrong ends that
    /// stream only.
    fn take(&self, message: Vec<u8>) -> bool {
        let frame = match message.first() {
            // Data, by far the most frames, keeps the message's own buffer as its body: no copy.
            Some(&kind @ (DATA | MORE | PACKED)) if message.len() > HEADER => {
                let stream = u32::from_le_bytes([message[1], message[2], message[3], message[4]]);
                let mut body = message;
                body.drain(..HEADER);
                match kind {
                    DATA => Frame::Data { stream, body },
                    MORE => Frame::More { stream, body },
                    _ => Frame::Packed { stream, body },
                }
            }
            _ => match Frame::decode(&message) {
                Some(frame) => frame,
                None => return false,
            },
        };
        let opened = matches!(frame, Frame::Open { .. });
        // The stream this frame may end, whose end signal is then set.
        let touched = match &frame {
            Frame::Data { stream, .. }
            | Frame::More { stream, .. }
            | Frame::Packed { stream, .. }
            | Frame::Finish { stream }
            | Frame::Close { stream, .. } => Some(*stream),
            _ => None,
        };
        let mut reply = None;
        let mut owed = Vec::new();
        let ended;
        let fine = {
            let mut state = self.shared.lock();
            state.last_heard = Instant::now();
            let limits = &self.shared.limits;
            // The first data after a probe ended starts the next one, and counts from its own bytes.
            if limits.auto_window
                && !state.probing
                && matches!(
                    frame,
                    Frame::Data { .. } | Frame::More { .. } | Frame::Packed { .. }
                )
            {
                state.probing = true;
                for entry in state.streams.values_mut() {
                    entry.probe_bytes = 0;
                }
                owed.push(Frame::Ping);
            }
            let fine = match frame {
                Frame::Open {
                    stream,
                    protocol,
                    metadata,
                } => self.opened(&mut state, stream, protocol, metadata, &mut reply),
                Frame::Data { stream, body } => {
                    let part = Part::Last(Arrived {
                        bytes: body,
                        packed: false,
                    });
                    Self::part(limits, &mut state, stream, part, &mut reply);
                    true
                }
                Frame::More { stream, body } => {
                    Self::part(limits, &mut state, stream, Part::More(body), &mut reply);
                    true
                }
                // Only a side that said it unpacks may be sent one.
                Frame::Packed { stream, body } => {
                    let told = self.shared.told.load(Ordering::SeqCst);
                    if told {
                        let part = Part::Last(Arrived {
                            bytes: body,
                            packed: true,
                        });
                        Self::part(limits, &mut state, stream, part, &mut reply);
                    }
                    told
                }
                // No stream has id 0: what its credit counts is codings.
                Frame::Credit { stream: 0, bytes } => {
                    state.peer_unpacks = bytes & DEFLATE != 0;
                    true
                }
                Frame::Credit { stream, bytes } => {
                    if let Some(entry) = state.streams.get_mut(&stream) {
                        entry.credit = entry
                            .credit
                            .saturating_add(i64::from(bytes))
                            .min(i64::from(u32::MAX));
                    }
                    true
                }
                Frame::Finish { stream } => {
                    if let Some(entry) = state.streams.get_mut(&stream)
                        && entry.ended.is_none()
                    {
                        if entry.partial.is_empty() {
                            entry.peer_finished = true;
                        } else {
                            Self::break_stream(entry, stream, &mut reply);
                        }
                    }
                    true
                }
                Frame::Close {
                    stream,
                    reason,
                    text,
                } => {
                    if let Some(entry) = state.streams.get_mut(&stream) {
                        entry.ended.get_or_insert(match reason {
                            CloseReason::Done => StreamEnd::PeerClosed,
                            CloseReason::Refused => StreamEnd::Refused(text),
                            CloseReason::Broken => StreamEnd::Broken,
                            CloseReason::Superseded => StreamEnd::Superseded(text),
                            CloseReason::Revoked => StreamEnd::Revoked(text),
                        });
                    }
                    true
                }
                Frame::Ping => {
                    reply = Some(Frame::Pong);
                    true
                }
                Frame::Pong => {
                    if state.probing {
                        state.probing = false;
                        let ceiling = limits.ceiling();
                        for (&stream, entry) in &mut state.streams {
                            let seen = u64::try_from(entry.probe_bytes).unwrap_or(u64::MAX);
                            entry.probe_bytes = 0;
                            if entry.ended.is_some()
                                || entry.window >= ceiling
                                || seen.saturating_mul(3) <= u64::from(entry.window) * 2
                            {
                                continue;
                            }
                            let wider = entry.window.saturating_mul(2).min(ceiling);
                            owed.push(Frame::Credit {
                                stream,
                                bytes: wider - entry.window,
                            });
                            entry.window = wider;
                        }
                    }
                    true
                }
            };
            ended = touched
                .and_then(|stream| state.streams.get_mut(&stream))
                .filter(|entry| entry.ended.is_some())
                .and_then(|entry| entry.end_signal.take());
            fine
        };
        self.shared.changed.notify_all();
        if let Some(signal) = ended {
            signal.set();
        }
        if opened {
            self.shared.events.notify_all();
            self.shared.wake_acceptors();
        }
        for frame in reply.into_iter().chain(owed) {
            if control(self.channel, &frame).is_ok() && frame != Frame::Ping {
                self.shared.tell(self.channel);
            }
        }
        fine
    }

    fn opened(
        &self,
        state: &mut State,
        stream: u32,
        protocol: String,
        metadata: Vec<u8>,
        reply: &mut Option<Frame>,
    ) -> bool {
        // An id from the wrong side's range, or one already used, is a peer not speaking this at all.
        if !self.shared.opened_by_peer(stream) || stream <= state.peer_stream {
            return false;
        }
        state.peer_stream = stream;
        let limits = &self.shared.limits;
        if state.minute_began.elapsed() >= Duration::from_secs(60) {
            state.minute_began = Instant::now();
            state.opens_this_minute = 0;
        }
        state.opens_this_minute = state.opens_this_minute.saturating_add(1);
        let ended = state
            .streams
            .values()
            .filter(|held| held.ended.is_some())
            .count();
        let (mut same, mut same_ended) = (0, 0);
        for held in state.streams.values() {
            if held.protocol == protocol {
                same += 1;
                same_ended += usize::from(held.ended.is_some());
            }
        }
        // Those the peer has ended are not open, up to `max_ended` of them; past that each counts.
        let open = |held: usize, ended: usize| held - ended.min(limits.max_ended);
        if open(state.streams.len(), ended) >= limits.max_streams
            || open(same, same_ended) >= limits.max_per_protocol
            || state.pending.len() >= limits.max_pending_opens
            || state.opens_this_minute > limits.max_opens_per_minute
            || metadata.len() > limits.max_metadata
        {
            *reply = Some(Frame::Close {
                stream,
                reason: CloseReason::Refused,
                text: "over a limit".to_owned(),
            });
            return true;
        }
        state
            .streams
            .insert(stream, StreamState::new(protocol.clone(), limits.window));
        state.pending.push_back(Waiting {
            stream,
            protocol,
            metadata,
        });
        true
    }

    fn part(
        limits: &Limits,
        state: &mut State,
        stream: u32,
        part: Part,
        reply: &mut Option<Frame>,
    ) {
        // Data for a stream already over is what was on its way when it ended.
        let Some(entry) = state.streams.get_mut(&stream) else {
            return;
        };
        if entry.ended.is_some() {
            return;
        }
        // A sender may start a message only while it has credit, so what is held before a new message is under the window. More
        // than that is a peer ignoring credit, and it costs that stream only. So at most a window and one message are ever held.
        let window = usize::try_from(entry.window).unwrap_or(usize::MAX);
        let starting = entry.partial.is_empty();
        let body = match &part {
            Part::More(body) => body,
            Part::Last(last) => &last.bytes,
        };
        let whole = entry.partial.len().saturating_add(body.len());
        if whole > limits.max_message || (starting && entry.held >= window) || entry.peer_finished {
            Self::break_stream(entry, stream, reply);
            return;
        }
        entry.held += body.len();
        entry.probe_bytes = entry.probe_bytes.saturating_add(body.len());
        match part {
            Part::More(body) => entry.partial.extend_from_slice(&body),
            Part::Last(mut last) => {
                if !starting {
                    entry.partial.extend_from_slice(&last.bytes);
                    last.bytes = core::mem::take(&mut entry.partial);
                }
                entry.incoming.push_back(last);
            }
        }
    }

    fn break_stream(entry: &mut StreamState, stream: u32, reply: &mut Option<Frame>) {
        entry.break_off();
        *reply = Some(broken(stream));
    }
}

/// One part of a message, off the link.
enum Part {
    More(Vec<u8>),
    Last(Arrived),
}

/// What tells the peer a stream broke its bounds.
const fn broken(stream: u32) -> Frame {
    Frame::Close {
        stream,
        reason: CloseReason::Broken,
        text: String::new(),
    }
}

/// One stream inside a link, as a [`Channel`] of its own.
pub struct Stream<'c, C: Channel> {
    id: u32,
    hold: Hold<'c, C>,
    shared: Arc<Shared>,
    closed: AtomicBool,
    /// What this side closed it with, kept after the stream has left the table.
    closed_with: Mutex<Option<(CloseReason, String)>>,
}

impl<C: Channel> core::fmt::Debug for Stream<'_, C> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "Stream({})", self.id)
    }
}

/// How much of a stream is left, for a service that has to notice while it waits on something else.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamLife {
    /// Running.
    Open,
    /// The other side closed it in order. What it sent can still be read.
    Draining,
    /// Ended any other way, here or there, or its link went. Stop at once.
    Gone,
}

/// A stream as a service sees it, whatever carries the link: it can stop sending and go on reading, and say why it ended.
pub trait LinkStream: Channel {
    /// How much of it is left.
    fn life(&self) -> StreamLife;
    /// See [`Stream::finish`].
    ///
    /// # Errors
    ///
    /// The link's own failure.
    fn finish(&self) -> Result<(), Failure>;

    /// See [`Stream::finished_by_peer`]. A carrier that cannot tell answers `false`, which is what this says unless it is
    /// overridden.
    fn finished_by_peer(&self) -> bool {
        false
    }

    /// See [`Stream::grant`]. A carrier with no window to widen answers [`Failure::Unsupported`], which is what this says unless
    /// it is overridden.
    ///
    /// # Errors
    ///
    /// As [`Stream::grant`].
    fn grant(&self, _bytes: u32) -> Result<u32, Failure> {
        Err(Failure::Unsupported)
    }

    /// See [`Stream::pack_from`]. A carrier that packs nothing ignores it, which is what this does unless it is overridden: what
    /// is sent arrives the same either way.
    fn pack_from(&self, _least: Option<usize>) {}

    /// See [`Stream::close_with`].
    fn close_with(&self, reason: CloseReason, text: &str);

    /// See [`Stream::end`]. A carrier that cannot say answers `None`, which is what this says unless it is overridden.
    fn end(&self) -> Option<StreamEnd> {
        None
    }

    /// See [`Stream::end_signal`].
    ///
    /// # Errors
    ///
    /// [`Failure::Unsupported`] unless the carrier can notify when the stream ends.
    fn end_signal(&self) -> Result<EndSignal, Failure> {
        Err(Failure::Unsupported)
    }

    /// What this side closed the stream with, once it has: the reason and the text as the peer reads them. A carrier that does not
    /// keep it answers `None`, which is what this says unless it is overridden.
    fn closed_here(&self) -> Option<(CloseReason, String)> {
        None
    }

    /// See [`Stream::frame_over_limit`]. A carrier with no frames of its own answers `None`, which is what this says unless it
    /// is overridden.
    fn frame_over_limit(&self) -> Option<Error> {
        None
    }

    /// As [`Channel::send`], waiting at most `wait` for room: [`Failure::NoProgress`] means the message was not taken and may be
    /// sent again. A carrier with no shorter wait than its own answers as `send` does, which is what this says unless it is
    /// overridden.
    ///
    /// # Errors
    ///
    /// As [`Channel::send`].
    fn send_within(&self, message: &[u8], _wait: Duration) -> Result<(), Failure> {
        self.send(message)
    }
}

impl<C: Channel> LinkStream for Stream<'_, C> {
    fn life(&self) -> StreamLife {
        let state = self.shared.lock();
        if state.link.is_some() {
            return StreamLife::Gone;
        }
        match state
            .streams
            .get(&self.id)
            .map(|entry| entry.ended.as_ref())
        {
            // A mux that has stopped reads nothing more, so nothing further can reach an open stream.
            Some(None) if self.shared.stop.load(Ordering::SeqCst) => StreamLife::Gone,
            Some(None) => StreamLife::Open,
            Some(Some(StreamEnd::PeerClosed)) => StreamLife::Draining,
            _ => StreamLife::Gone,
        }
    }
    fn finish(&self) -> Result<(), Failure> {
        Stream::finish(self)
    }

    fn finished_by_peer(&self) -> bool {
        Stream::finished_by_peer(self)
    }

    fn grant(&self, bytes: u32) -> Result<u32, Failure> {
        Stream::grant(self, bytes)
    }

    fn pack_from(&self, least: Option<usize>) {
        Stream::pack_from(self, least);
    }

    fn close_with(&self, reason: CloseReason, text: &str) {
        Stream::close_with(self, reason, text);
    }

    fn frame_over_limit(&self) -> Option<Error> {
        Stream::frame_over_limit(self)
    }

    fn end(&self) -> Option<StreamEnd> {
        Stream::end(self)
    }

    fn end_signal(&self) -> Result<EndSignal, Failure> {
        Ok(Stream::end_signal(self))
    }

    fn closed_here(&self) -> Option<(CloseReason, String)> {
        self.closed_with
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn send_within(&self, message: &[u8], wait: Duration) -> Result<(), Failure> {
        self.send_by(
            message,
            Wait::Until(Instant::now() + wait),
            Failure::NoProgress,
            false,
        )
    }
}

impl<C: Channel> Stream<'_, C> {
    /// Why it ended, once it has.
    #[must_use]
    pub fn end(&self) -> Option<StreamEnd> {
        self.shared
            .lock()
            .streams
            .get(&self.id)
            .and_then(|entry| entry.ended.clone())
    }

    /// Notifies when the stream or link ends. The signal shares no thread with the reader.
    #[must_use]
    pub fn end_signal(&self) -> EndSignal {
        let mut state = self.shared.lock();
        if !self.shared.stop.load(Ordering::SeqCst)
            && let Some(entry) = state.streams.get_mut(&self.id)
            && entry.ended.is_none()
        {
            return entry
                .end_signal
                .get_or_insert_with(|| EndSignal::new(false))
                .clone();
        }
        EndSignal::new(true)
    }

    /// Whether the peer said it was done sending with [`Stream::finish`]. A receive answers `None` both for that and for a stream
    /// or link closed in order, and this tells them apart: `false` after `None` means what the peer sent may be a part of what it
    /// meant to. It stays `true` once the peer's `finish` has arrived, however the stream ends after.
    #[must_use]
    pub fn finished_by_peer(&self) -> bool {
        self.shared
            .lock()
            .streams
            .get(&self.id)
            .is_some_and(|entry| entry.peer_finished)
    }

    /// What this side lets the peer have in flight on the stream: [`Limits::window`] at first, and more after [`Stream::grant`] or
    /// `auto_window`. A stream that is gone answers `Limits::window`.
    #[must_use]
    pub fn window(&self) -> u32 {
        self.shared
            .lock()
            .streams
            .get(&self.id)
            .map_or(self.shared.limits.window, |entry| entry.window)
    }

    /// Packs each message sent from here on that is `least` bytes long or longer, with raw deflate, when the peer has said it
    /// unpacks and the packed form, four bytes of length and the deflate, is smaller; `None`, as a stream begins, packs nothing.
    /// It can be changed between any two messages. The window and credit count the packed bytes. Without the `pack` feature
    /// nothing is packed.
    ///
    /// Do not pack a message holding both a secret and text someone else chose: its length tells them how much of their text
    /// matched the secret.
    pub fn pack_from(&self, least: Option<usize>) {
        if let Some(entry) = self.shared.lock().streams.get_mut(&self.id) {
            entry.pack_from = least;
        }
    }

    /// As [`Mux::frame_over_limit`], for the link this stream is on: what a send that answered [`Failure::Protocol`] asks to
    /// tell a channel limit under the mux's frames from any other cause.
    #[must_use]
    pub fn frame_over_limit(&self) -> Option<Error> {
        self.shared.frame_over_limit()
    }

    /// Widens what the peer may have in flight on this stream by `bytes`, up to [`Limits::max_window`], with one credit frame for
    /// the increase, and answers the new window. The peer need not know anything: it counts the credit as it counts what is read,
    /// and it only widens this stream, so a receiver that pays the memory chooses. A grant that can add nothing sends nothing.
    ///
    /// # Errors
    ///
    /// The stream's own end as a failure for one that has ended, and the link's own failure.
    pub fn grant(&self, bytes: u32) -> Result<u32, Failure> {
        let ceiling = self.shared.limits.ceiling();
        let (window, more) = {
            let mut state = self.shared.lock();
            let entry = state.streams.get_mut(&self.id).ok_or(Failure::Protocol)?;
            if let Some(end) = &entry.ended {
                return Err(end.failure().unwrap_or(Failure::PathLost));
            }
            let more = bytes.min(ceiling.saturating_sub(entry.window));
            entry.window += more;
            (entry.window, more)
        };
        if more > 0 {
            self.control(&Frame::Credit {
                stream: self.id,
                bytes: more,
            })?;
        }
        Ok(window)
    }

    /// Sends now or says it cannot: [`Failure::NoProgress`] means full, for a host that would rather drop a slow reader than wait.
    /// Nothing is charged.
    ///
    /// # Errors
    ///
    /// [`Failure::NoProgress`] when full, and otherwise as [`Channel::send`].
    pub fn try_send(&self, message: &[u8]) -> Result<(), Failure> {
        self.send_by(message, Wait::Now, Failure::NoProgress, false)
    }

    /// Says this side will send nothing more, and goes on reading: a request answered on the same stream. The peer's receive
    /// answers `None` after what was sent, which tells a finished message from a truncated one.
    ///
    /// # Errors
    ///
    /// The link's own failure.
    pub fn finish(&self) -> Result<(), Failure> {
        self.mark_finished()?;
        self.control(&Frame::Finish { stream: self.id })
    }

    /// Sends a frame of this stream that the mux owes the peer. It may be the first this side sends in answer to anything.
    fn control(&self, frame: &Frame) -> Result<(), Failure> {
        control(self.hold.channel(), frame)?;
        self.shared.tell(self.hold.channel());
        Ok(())
    }

    /// Breaks the stream for a message that does not unpack within its bounds.
    fn break_off(&self) {
        let mut state = self.shared.lock();
        let Some(entry) = state.streams.get_mut(&self.id) else {
            return;
        };
        let running = entry.ended.is_none();
        entry.break_off();
        let signal = entry.end_signal.take();
        drop(state);
        self.shared.notify_all();
        if let Some(signal) = signal {
            signal.set();
        }
        if running {
            let _ = self.control(&broken(self.id));
        }
    }

    pub(crate) fn send_question(&self, message: &[u8], until: Instant) -> Result<(), Failure> {
        self.send_by(message, Wait::Question(until), Failure::Timeout, true)?;
        self.mark_finished()?;
        self.offer(
            &Frame::Finish { stream: self.id }.encode(),
            Wait::Question(until),
        )
    }

    fn mark_finished(&self) -> Result<(), Failure> {
        {
            let mut state = self.shared.lock();
            let entry = state.streams.get_mut(&self.id).ok_or(Failure::Protocol)?;
            if let Some(end) = &entry.ended {
                return Err(end.failure().unwrap_or(Failure::PathLost));
            }
            entry.finished = true;
        }
        Ok(())
    }

    /// Ends it from this side, saying why: refused, superseded or revoked, so the other side knows not to simply try again.
    pub fn close_with(&self, reason: CloseReason, text: &str) {
        if self.closed.swap(true, Ordering::SeqCst) {
            return;
        }
        let mut end = text.len().min(MAX_REASON);
        while !text.is_char_boundary(end) {
            end -= 1;
        }
        // Before the stream leaves the table, so whoever sees it gone finds why.
        *self
            .closed_with
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some((reason, text[..end].to_owned()));
        let tell_peer = self.remove();
        if tell_peer {
            let _ = self.control(&Frame::Close {
                stream: self.id,
                reason,
                text: text[..end].to_owned(),
            });
        }
    }

    pub(crate) fn release(&self) {
        if !self.closed.swap(true, Ordering::SeqCst) {
            self.remove();
        }
    }

    fn remove(&self) -> bool {
        let entry = self.shared.lock().remove(self.id);
        self.shared.notify_all();
        let Some(entry) = entry else { return false };
        if let Some(signal) = entry.end_signal {
            signal.set();
        }
        entry.ended.is_none()
    }

    /// Sends one message. `until` bounds the wait for credit, and `late` is what a wait past it answers. A patient send also waits
    /// out a full link until then for the message's first part, answering [`Failure::Timeout`] past it, where an impatient one
    /// gives the message back at once.
    fn send_by(
        &self,
        message: &[u8],
        until: Wait,
        late: Failure,
        patient: bool,
    ) -> Result<(), Failure> {
        if message.is_empty() || message.len() > self.shared.limits.max_message {
            return Err(Failure::Protocol);
        }
        let mut packed = None;
        let mut tried = false;
        let mut state = self.shared.lock();
        loop {
            let peer_unpacks = state.peer_unpacks;
            let entry = state.streams.get_mut(&self.id).ok_or(Failure::Protocol)?;
            if let Some(end) = &entry.ended {
                return Err(end.failure().unwrap_or(Failure::PathLost));
            }
            if entry.finished {
                return Err(Failure::Protocol);
            }
            if entry.credit > 0 {
                // Packed once there is room, so a send that would give up packs nothing, and outside the lock.
                if !tried
                    && peer_unpacks
                    && entry.pack_from.is_some_and(|least| message.len() >= least)
                {
                    drop(state);
                    packed = pack::pack(message);
                    tried = true;
                    state = self.shared.lock();
                    continue;
                }
                let wire = packed.as_deref().unwrap_or(message);
                entry.credit -= i64::try_from(wire.len()).unwrap_or(i64::MAX);
                break;
            }
            // A mux that has stopped reads nothing more, so no credit can come.
            if self.shared.stop.load(Ordering::SeqCst) {
                return Err(late);
            }
            state = match until {
                Wait::Now => return Err(late),
                Wait::Until(until) | Wait::Question(until) => {
                    wait(&self.shared.changed, state, Some(until)).ok_or(late)?
                }
                Wait::Ever => wait(&self.shared.changed, state, None).ok_or(late)?,
            };
        }
        drop(state);
        let channel = self.hold.channel();
        let max_frame = self.shared.limits.max_frame.max(1);
        let (wire, last) = match &packed {
            Some(packed) => (packed.as_slice(), PACKED),
            None => (message, DATA),
        };
        let mut parts = wire.chunks(max_frame).peekable();
        let mut first = true;
        while let Some(part) = parts.next() {
            let kind = if parts.peek().is_some() { MORE } else { last };
            let frame = part_frame(kind, self.id, part);
            // Only the first part can be taken back. Once a message has begun, the link has to take the rest or be lost.
            let sent = match (first, patient) {
                (true, false) => channel.send(&frame),
                (true, true) => self.offer(&frame, until),
                (false, _) if matches!(until, Wait::Question(_)) => self.offer(&frame, until),
                (false, _) => send_within(channel, &frame, PART_WAIT),
            };
            if let Err(failure) = sent {
                self.shared.note_over_limit(channel, frame.len(), failure);
                if first && let Some(entry) = self.shared.lock().streams.get_mut(&self.id) {
                    // Not sent, so a caller who tries again is not charged twice.
                    entry.credit = entry
                        .credit
                        .saturating_add(i64::try_from(wire.len()).unwrap_or(i64::MAX));
                }
                if !first && !(matches!(until, Wait::Question(_)) && failure == Failure::Timeout) {
                    self.shared.lost(failure);
                }
                return Err(failure);
            }
            first = false;
        }
        self.shared.tell(channel);
        Ok(())
    }

    /// Sends a message's first frame with the channel's own wait for room, and offers it again until `until`:
    /// [`Failure::Timeout`] past it, the frame not sent. The stream's end or the mux's ends the wait too.
    fn offer(&self, frame: &[u8], until: Wait) -> Result<(), Failure> {
        let channel = self.hold.channel();
        loop {
            let left = match until {
                Wait::Now => Duration::ZERO,
                Wait::Until(until) | Wait::Question(until) => {
                    until.saturating_duration_since(Instant::now())
                }
                Wait::Ever => POLL,
            };
            match channel.send_timeout(frame, Some(left.min(POLL))) {
                Err(Failure::NoProgress | Failure::Timeout) if !left.is_zero() => {}
                Err(Failure::NoProgress) => return Err(Failure::Timeout),
                other => return other,
            }
            {
                let state = self.shared.lock();
                let entry = state.streams.get(&self.id).ok_or(Failure::Protocol)?;
                if let Some(end) = &entry.ended {
                    return Err(end.failure().unwrap_or(Failure::PathLost));
                }
                if self.shared.stop.load(Ordering::SeqCst) {
                    return Err(Failure::Timeout);
                }
            }
            // A channel without a wait of its own answers at once; this is its wait.
            thread::sleep(Duration::from_millis(1));
        }
    }
}

/// How long a send waits for credit.
#[derive(Clone, Copy)]
enum Wait {
    Now,
    Until(Instant),
    Question(Instant),
    Ever,
}

/// A `data`, `more` or `packed` frame carrying `part`, built in one copy.
fn part_frame(kind: u8, stream: u32, part: &[u8]) -> Vec<u8> {
    let mut frame = Vec::with_capacity(HEADER + part.len());
    frame.push(kind);
    frame.extend_from_slice(&stream.to_le_bytes());
    frame.extend_from_slice(part);
    frame
}

impl<C: Channel> Channel for Stream<'_, C> {
    fn send(&self, message: &[u8]) -> Result<(), Failure> {
        let until = Instant::now() + self.shared.limits.send_wait;
        self.send_by(message, Wait::Until(until), Failure::NoProgress, false)
    }

    /// Waits up to `timeout` for credit, and for room on the link for the message's first part, rather than answering
    /// [`Failure::NoProgress`] after [`Limits::send_wait`]; `None` waits for as long as the stream lives.
    ///
    /// # Errors
    ///
    /// [`Failure::Timeout`] when there was no room in time, the message not sent and nothing charged; otherwise as `send`.
    fn send_timeout(&self, message: &[u8], timeout: Option<Duration>) -> Result<(), Failure> {
        let until = timeout.map_or(Wait::Ever, |limit| Wait::Until(Instant::now() + limit));
        self.send_by(message, until, Failure::Timeout, true)
    }

    fn receive(&self, timeout: Option<Duration>) -> Result<Option<Vec<u8>>, Failure> {
        let until = timeout.map(|limit| Instant::now() + limit);
        let mut state = self.shared.lock();
        loop {
            let entry = state.streams.get_mut(&self.id).ok_or(Failure::Protocol)?;
            if let Some(arrived) = entry.incoming.pop_front() {
                entry.woken = false;
                entry.held = entry.held.saturating_sub(arrived.bytes.len());
                let owed = entry.read(arrived.bytes.len());
                drop(state);
                // Outside the lock, which holds up every stream of the link.
                let message = if arrived.packed {
                    let max = self.shared.limits.max_message;
                    let Ok(message) = pack::unpack(&arrived.bytes, max) else {
                        self.break_off();
                        return Err(Failure::Protocol);
                    };
                    message
                } else {
                    arrived.bytes
                };
                // A link that has gone reports that on the next call.
                if let Some(bytes) = owed {
                    let _ = self.control(&Frame::Credit {
                        stream: self.id,
                        bytes,
                    });
                }
                return Ok(Some(message));
            }
            if let Some(end) = &entry.ended {
                return end.failure().map_or(Ok(None), Err);
            }
            if entry.peer_finished {
                return Ok(None);
            }
            if core::mem::take(&mut entry.woken) {
                return Err(Failure::Timeout);
            }
            let Some(since) = entry.owed_since else {
                state = wait(&self.shared.changed, state, until).ok_or(Failure::Timeout)?;
                continue;
            };
            let now = Instant::now();
            let due = since + CREDIT_GRACE;
            if now >= due {
                let bytes = entry.give_back();
                drop(state);
                let _ = self.control(&Frame::Credit {
                    stream: self.id,
                    bytes,
                });
                state = self.shared.lock();
                continue;
            }
            if until.is_some_and(|until| until <= now) {
                return Err(Failure::Timeout);
            }
            let next = until.map_or(due, |until| until.min(due));
            // Past `next` already: look again, and the checks above decide.
            state =
                wait(&self.shared.changed, state, Some(next)).unwrap_or_else(|| self.shared.lock());
        }
    }

    fn close(&self) {
        self.close_with(CloseReason::Done, "");
    }

    /// The stream's own: it ends a `receive` of this stream, and of no other on the link.
    fn wake(&self) {
        if let Some(entry) = self.shared.lock().streams.get_mut(&self.id) {
            entry.woken = true;
        }
        self.shared.changed.notify_all();
    }

    fn unwake(&self) {
        if let Some(entry) = self.shared.lock().streams.get_mut(&self.id) {
            entry.woken = false;
        }
    }

    /// Whatever carries the link: the stream waits on the mux and not on the channel.
    fn can_wake(&self) -> bool {
        true
    }

    /// The mux's `max_message`, both ways: what a mux over this stream is held to.
    fn capabilities(&self) -> Capabilities {
        let max = self.shared.limits.max_message;
        Capabilities::new().limits(max, max)
    }
}

impl<C: Channel> Drop for Stream<'_, C> {
    fn drop(&mut self) {
        Channel::close(self);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc::{Receiver, Sender, channel as queue};

    /// Two ends of a link in memory, which can be told to refuse to carry anything for a while.
    struct Wire {
        out: Sender<Vec<u8>>,
        incoming: Mutex<Receiver<Vec<u8>>>,
        full: AtomicBool,
    }

    fn wires() -> (Wire, Wire) {
        let (a_out, b_in) = queue();
        let (b_out, a_in) = queue();
        let wire = |out, incoming| Wire {
            out,
            incoming: Mutex::new(incoming),
            full: AtomicBool::new(false),
        };
        (wire(a_out, a_in), wire(b_out, b_in))
    }

    impl Channel for Wire {
        fn send(&self, message: &[u8]) -> Result<(), Failure> {
            if self.full.load(Ordering::SeqCst) {
                return Err(Failure::NoProgress);
            }
            self.out
                .send(message.to_vec())
                .map_err(|_| Failure::PathLost)
        }

        fn receive(&self, timeout: Option<Duration>) -> Result<Option<Vec<u8>>, Failure> {
            let incoming = self.incoming.lock().unwrap();
            match incoming.recv_timeout(timeout.unwrap_or(Duration::from_secs(5))) {
                Ok(message) => Ok(Some(message)),
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => Err(Failure::Timeout),
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => Ok(None),
            }
        }

        fn close(&self) {}
    }

    const WAIT: Option<Duration> = Some(Duration::from_secs(5));

    #[test]
    fn a_link_is_unused_while_neither_side_holds_a_stream_of_it() {
        let began = Instant::now();
        both(
            Limits::default(),
            |mux| {
                let usage = mux.usage();
                let first = usage.unused_since().unwrap();
                assert!(first >= began);
                let stream = mux.open("echo/1").unwrap();
                assert!(usage.unused_since().is_none());
                assert_eq!(stream.receive(WAIT), Ok(Some(b"held".to_vec())));
                let before = Instant::now();
                drop(stream);
                assert!(usage.unused_since().unwrap() >= before);
            },
            |mux| {
                let usage = mux.usage();
                let incoming = accepted(mux);
                assert!(usage.unused_since().is_none());
                incoming.stream.send(b"held").unwrap();
                assert!(incoming.stream.end_signal().wait(WAIT));
                // The peer ended it, and it is still in the hands of whoever serves it.
                assert!(usage.unused_since().is_none());
                drop(incoming);
                assert!(usage.unused_since().is_some());
            },
        );
    }

    /// Runs both ends at once.
    fn both(
        limits: Limits,
        dialed: impl FnOnce(&Mux<'_, Wire>) + Send,
        answered: impl FnOnce(&Mux<'_, Wire>) + Send,
    ) {
        let (a, b) = wires();
        thread::scope(|scope| {
            scope.spawn(|| Mux::run(&a, Side::Dialed, limits, None, dialed));
            Mux::run(&b, Side::Answered, limits, None, answered);
        });
    }

    fn accepted<'c, C: Channel>(mux: &Mux<'c, C>) -> Incoming<'c, C> {
        mux.accept(WAIT).unwrap().unwrap()
    }

    #[test]
    fn two_protocols_run_at_once_each_on_its_own_stream() {
        both(
            Limits::default(),
            |mux| {
                let acp = mux.open("acp/1").unwrap();
                let mcp = mux.open("mcp").unwrap();
                acp.send(b"to acp").unwrap();
                mcp.send(b"to mcp").unwrap();
                assert_eq!(acp.receive(WAIT).unwrap().unwrap(), b"acp says");
                assert_eq!(mcp.receive(WAIT).unwrap().unwrap(), b"mcp says");
            },
            |mux| {
                let mut kept = Vec::new();
                for _ in 0..2 {
                    let incoming = accepted(mux);
                    let (expected, answer): (&[u8], &[u8]) = if incoming.protocol == "acp/1" {
                        (b"to acp", b"acp says")
                    } else {
                        (b"to mcp", b"mcp says")
                    };
                    assert_eq!(incoming.stream.receive(WAIT).unwrap().unwrap(), expected);
                    incoming.stream.send(answer).unwrap();
                    kept.push(incoming.stream);
                }
                thread::sleep(Duration::from_millis(100));
            },
        );
    }

    #[test]
    fn either_side_opens_streams_whoever_connected() {
        both(
            Limits::default(),
            |mux| {
                let incoming = accepted(mux);
                assert_eq!(incoming.protocol, "org.example/tether");
                assert_eq!(
                    incoming.stream.receive(WAIT).unwrap().unwrap(),
                    b"from the side that answered"
                );
                thread::sleep(Duration::from_millis(50));
            },
            |mux| {
                let stream = mux.open("org.example/tether").unwrap();
                stream.send(b"from the side that answered").unwrap();
                thread::sleep(Duration::from_millis(50));
            },
        );
    }

    #[test]
    fn metadata_reaches_the_side_accepting_and_a_refusal_says_why() {
        both(
            Limits::default(),
            |mux| {
                let stream = mux.open_with("a2a/1", b"cursor=42").unwrap();
                assert_eq!(stream.receive(WAIT), Err(Failure::Permission));
                assert_eq!(
                    stream.end(),
                    Some(StreamEnd::Refused("not for this Station".to_owned()))
                );
                assert_eq!(stream.send(b"x"), Err(Failure::Permission));
                let other = mux.open("acp/1").unwrap();
                assert_eq!(other.receive(WAIT).unwrap().unwrap(), b"still here");
            },
            |mux| {
                let incoming = accepted(mux);
                assert_eq!(incoming.metadata, b"cursor=42");
                incoming
                    .stream
                    .close_with(CloseReason::Refused, "not for this Station");
                let other = accepted(mux);
                other.stream.send(b"still here").unwrap();
                thread::sleep(Duration::from_millis(100));
            },
        );
    }

    /// A channel that, once told, answers `Permission` to every receive, as a sealed channel does for a peer whose access was taken
    /// away, and goes on carrying what is sent.
    struct Revocable<'a> {
        wire: &'a Wire,
        revoked: AtomicBool,
    }

    impl Channel for Revocable<'_> {
        fn send(&self, message: &[u8]) -> Result<(), Failure> {
            self.wire.send(message)
        }

        fn receive(&self, timeout: Option<Duration>) -> Result<Option<Vec<u8>>, Failure> {
            if self.revoked.load(Ordering::SeqCst) {
                return Err(Failure::Permission);
            }
            self.wire
                .receive(timeout.map(|limit| limit.min(Duration::from_millis(20))))
        }

        fn close(&self) {}
    }

    #[test]
    fn a_link_whose_channel_answers_permission_closes_each_stream_revoked_first() {
        let (a, b) = wires();
        let b = Revocable {
            wire: &b,
            revoked: AtomicBool::new(false),
        };
        let (told, hear) = queue::<()>();
        thread::scope(|scope| {
            scope.spawn(|| {
                Mux::run(&a, Side::Dialed, Limits::default(), None, |mux| {
                    let running = mux.open("bulk").unwrap();
                    let idle = mux.open("idle").unwrap();
                    told.send(()).unwrap();
                    // The link was cut by the peer's check, not by the peer's stream: still, each stream is told why.
                    assert_eq!(running.receive(WAIT), Err(Failure::Permission));
                    assert!(matches!(running.end(), Some(StreamEnd::Revoked(_))));
                    assert_eq!(idle.receive(WAIT), Err(Failure::Permission));
                    assert!(matches!(idle.end(), Some(StreamEnd::Revoked(_))));
                });
            });
            Mux::run(&b, Side::Answered, Limits::default(), None, |mux| {
                let _first = accepted(mux);
                let _second = accepted(mux);
                hear.recv_timeout(Duration::from_secs(5)).unwrap();
                b.revoked.store(true, Ordering::SeqCst);
                thread::sleep(Duration::from_millis(300));
                assert!(matches!(
                    mux.link_state(),
                    LinkState::Lost(Failure::Permission, _)
                ));
            });
        });
    }

    #[test]
    fn each_end_says_its_own_cause() {
        for (reason, expected) in [
            (
                CloseReason::Superseded,
                StreamEnd::Superseded("detached".to_owned()),
            ),
            (
                CloseReason::Revoked,
                StreamEnd::Revoked("detached".to_owned()),
            ),
            (CloseReason::Broken, StreamEnd::Broken),
            (CloseReason::Done, StreamEnd::PeerClosed),
        ] {
            let wanted = expected.clone();
            both(
                Limits::default(),
                move |mux| {
                    let stream = mux.open("x").unwrap();
                    let _ = stream.receive(WAIT);
                    assert_eq!(stream.end(), Some(wanted));
                },
                move |mux| {
                    accepted(mux).stream.close_with(reason, "detached");
                    thread::sleep(Duration::from_millis(100));
                },
            );
        }
    }

    #[test]
    fn finishing_ends_one_direction_and_the_answer_still_comes_back() {
        both(
            Limits::default(),
            |mux| {
                let stream = mux.open("a2a/1").unwrap();
                stream.send(b"request").unwrap();
                stream.finish().unwrap();
                assert_eq!(
                    stream.send(b"more"),
                    Err(Failure::Protocol),
                    "this side said it was done"
                );
                assert_eq!(stream.receive(WAIT).unwrap().unwrap(), b"answer");
                assert_eq!(stream.receive(WAIT).unwrap(), None);
            },
            |mux| {
                let incoming = accepted(mux);
                assert_eq!(incoming.stream.receive(WAIT).unwrap().unwrap(), b"request");
                assert_eq!(
                    incoming.stream.receive(WAIT).unwrap(),
                    None,
                    "finished, not truncated"
                );
                incoming.stream.send(b"answer").unwrap();
                drop(incoming);
                thread::sleep(Duration::from_millis(100));
            },
        );
    }

    #[test]
    fn a_receive_ending_in_none_says_whether_the_peer_finished() {
        // Finished, then closed: the whole of what it meant to send.
        both(
            Limits::default(),
            |mux| {
                let stream = mux.open("a2a/1").unwrap();
                assert!(!stream.finished_by_peer());
                stream.send(b"request").unwrap();
                stream.finish().unwrap();
                assert_eq!(stream.receive(WAIT).unwrap().unwrap(), b"answer");
                assert_eq!(stream.receive(WAIT).unwrap(), None);
                assert!(stream.finished_by_peer());
                assert!(LinkStream::finished_by_peer(&stream));
            },
            |mux| {
                let incoming = accepted(mux);
                incoming.stream.receive(WAIT).unwrap().unwrap();
                incoming.stream.send(b"answer").unwrap();
                incoming.stream.finish().unwrap();
                thread::sleep(Duration::from_millis(100));
                drop(incoming);
                thread::sleep(Duration::from_millis(100));
            },
        );
        // Closed in order with no finish: the same `None`, and not finished.
        both(
            Limits::default(),
            |mux| {
                let stream = mux.open("a2a/1").unwrap();
                stream.send(b"request").unwrap();
                assert_eq!(stream.receive(WAIT).unwrap().unwrap(), b"partial");
                assert_eq!(stream.receive(WAIT).unwrap(), None);
                assert_eq!(stream.end(), Some(StreamEnd::PeerClosed));
                assert!(!stream.finished_by_peer());
                assert!(!LinkStream::finished_by_peer(&stream));
            },
            |mux| {
                let incoming = accepted(mux);
                incoming.stream.receive(WAIT).unwrap().unwrap();
                incoming.stream.send(b"partial").unwrap();
                drop(incoming);
                thread::sleep(Duration::from_millis(100));
            },
        );
    }

    #[test]
    fn a_link_ended_in_order_without_a_finish_is_not_finished() {
        let (a, b) = wires();
        thread::scope(|scope| {
            scope.spawn(move || {
                Mux::run(&b, Side::Answered, Limits::default(), None, |mux| {
                    let incoming = accepted(mux);
                    incoming.stream.receive(WAIT).unwrap().unwrap();
                    // Only the link ends, with no frame for the stream.
                    std::mem::forget(incoming);
                });
                drop(b);
            });
            Mux::run(&a, Side::Dialed, Limits::default(), None, |mux| {
                let stream = mux.open("a2a/1").unwrap();
                stream.send(b"request").unwrap();
                assert_eq!(stream.receive(WAIT).unwrap(), None);
                assert_eq!(stream.end(), Some(StreamEnd::PeerClosed));
                assert!(!stream.finished_by_peer());
            });
        });
    }

    /// A link whose sends take a different time each, as a busy one does, so frames sent at once can leave in any order.
    struct Jittery<'a> {
        wire: &'a Wire,
        sends: std::sync::atomic::AtomicU32,
    }

    impl Channel for Jittery<'_> {
        fn send(&self, message: &[u8]) -> Result<(), Failure> {
            let turn = self.sends.fetch_add(1, Ordering::SeqCst);
            thread::sleep(Duration::from_micros(u64::from(turn * 7 % 5) * 400));
            self.wire.send(message)
        }

        fn receive(&self, timeout: Option<Duration>) -> Result<Option<Vec<u8>>, Failure> {
            self.wire.receive(timeout)
        }

        fn close(&self) {
            self.wire.close();
        }
    }

    #[test]
    fn streams_opened_at_once_from_many_threads_are_opened_in_order() {
        const THREADS: usize = 12;
        for _ in 0..20 {
            let (a, b) = wires();
            let jittery = Jittery {
                wire: &a,
                sends: std::sync::atomic::AtomicU32::new(0),
            };
            let limits = Limits {
                max_pending_opens: THREADS,
                ..Limits::default()
            };
            thread::scope(|scope| {
                scope.spawn(|| {
                    Mux::run(&jittery, Side::Dialed, limits, None, |mux| {
                        let barrier = std::sync::Barrier::new(THREADS);
                        thread::scope(|opening| {
                            for _ in 0..THREADS {
                                opening.spawn(|| {
                                    barrier.wait();
                                    let stream = mux.open("a2a/1").unwrap();
                                    stream.send(b"hello").unwrap();
                                    thread::sleep(Duration::from_millis(300));
                                });
                            }
                        });
                    });
                });
                Mux::run(&b, Side::Answered, limits, None, |mux| {
                    for _ in 0..THREADS {
                        let incoming = accepted(mux);
                        assert_eq!(incoming.stream.receive(WAIT).unwrap().unwrap(), b"hello");
                    }
                    assert_eq!(mux.link_state(), LinkState::Up);
                });
            });
        }
    }

    #[test]
    fn an_open_at_the_limit_waits_for_a_stream_to_end() {
        let limits = Limits {
            max_streams: 1,
            open_wait: Duration::from_secs(30),
            ..Limits::default()
        };
        both(
            limits,
            |mux| {
                let first = mux.open("x").unwrap();
                thread::scope(|scope| {
                    scope.spawn(move || {
                        thread::sleep(Duration::from_millis(150));
                        drop(first);
                    });
                    // Without the wait this is `NoProgress` at once: the only slot is held until the thread above lets go.
                    let began = Instant::now();
                    let second = mux.open("x").unwrap();
                    assert!(began.elapsed() >= Duration::from_millis(100));
                    drop(second);
                });
            },
            |mux| {
                accepted(mux);
                accepted(mux);
            },
        );
    }

    #[test]
    fn an_open_at_the_limit_gives_up_after_open_wait() {
        for (wait, least) in [
            (Duration::ZERO, Duration::ZERO),
            (Duration::from_millis(150), Duration::from_millis(150)),
        ] {
            let limits = Limits {
                max_per_protocol: 1,
                open_wait: wait,
                ..Limits::default()
            };
            both(
                limits,
                |mux| {
                    let _held = mux.open("x").unwrap();
                    let began = Instant::now();
                    assert_eq!(mux.open("x").err(), Some(Failure::NoProgress));
                    assert!(began.elapsed() >= least);
                    // Another protocol is not held up by it.
                    assert!(mux.open("y").is_ok());
                },
                |mux| {
                    accepted(mux);
                    accepted(mux);
                },
            );
        }
    }

    #[test]
    fn an_open_that_cannot_be_sent_leaves_no_stream_behind() {
        let (ours, theirs) = wires();
        drop(theirs);
        Mux::run(&ours, Side::Dialed, Limits::default(), None, |mux| {
            assert_eq!(mux.open("a2a/1").err(), Some(Failure::PathLost));
            assert!(mux.shared.lock().streams.is_empty());
        });
    }

    #[test]
    fn a_long_message_arrives_whole_with_another_stream_passing_between_its_parts() {
        let limits = Limits {
            max_frame: 1024,
            window: 1024 * 1024,
            ..Limits::default()
        };
        let (a, b) = wires();
        thread::scope(|scope| {
            scope.spawn(|| {
                Mux::run(&a, Side::Dialed, limits, None, |mux| {
                    let long = mux.open("long").unwrap();
                    let interrupt = mux.open("interrupt").unwrap();
                    thread::scope(|inner| {
                        inner.spawn(|| long.send(&vec![9; 512 * 1024]).unwrap());
                        interrupt.send(b"stop").unwrap();
                    });
                    thread::sleep(Duration::from_millis(100));
                });
            });
            Mux::run(&b, Side::Answered, limits, None, |mux| {
                let first = accepted(mux);
                let second = accepted(mux);
                let (long, interrupt) = if first.protocol == "long" {
                    (first, second)
                } else {
                    (second, first)
                };
                assert_eq!(interrupt.stream.receive(WAIT).unwrap().unwrap(), b"stop");
                let message = long.stream.receive(WAIT).unwrap().unwrap();
                assert_eq!(message.len(), 512 * 1024);
                assert!(message.iter().all(|byte| *byte == 9));
            });
        });
    }

    #[test]
    fn parts_past_the_largest_message_end_the_stream_before_they_are_held() {
        let limits = Limits {
            max_message: 8,
            ..Limits::default()
        };
        let more = |size| Frame::More {
            stream: 1,
            body: vec![1; size],
        };
        against(limits, &[open(1), more(5), more(5)], |mux, _| {
            assert_eq!(accepted(mux).stream.receive(WAIT), Err(Failure::Protocol));
        });
    }

    #[test]
    fn a_stream_that_stops_reading_holds_up_only_itself() {
        let limits = Limits {
            window: 16,
            send_wait: Duration::from_millis(50),
            ..Limits::default()
        };
        both(
            limits,
            |mux| {
                let stuck = mux.open("stuck").unwrap();
                let live = mux.open("live").unwrap();
                // One message past the window goes, then the sender has no credit left.
                stuck.send(&[1; 32]).unwrap();
                assert_eq!(stuck.send(&[2; 8]), Err(Failure::NoProgress));
                assert_eq!(stuck.try_send(&[2; 8]), Err(Failure::NoProgress));
                for round in 0..100_u8 {
                    live.send(&[round; 8]).unwrap();
                    assert_eq!(live.receive(WAIT).unwrap().unwrap(), [round; 8]);
                }
            },
            |mux| {
                let stuck = accepted(mux);
                let live = accepted(mux);
                for _ in 0..100 {
                    let message = live.stream.receive(WAIT).unwrap().unwrap();
                    live.stream.send(&message).unwrap();
                }
                drop(stuck);
                thread::sleep(Duration::from_millis(100));
            },
        );
    }

    #[test]
    fn reading_gives_credit_back_and_a_retried_send_is_not_charged_twice() {
        let limits = Limits {
            window: 8,
            send_wait: Duration::from_millis(20),
            ..Limits::default()
        };
        let (a, b) = wires();
        thread::scope(|scope| {
            scope.spawn(|| {
                Mux::run(&b, Side::Answered, limits, None, |mux| {
                    let incoming = accepted(mux);
                    for _ in 0..20 {
                        assert_eq!(incoming.stream.receive(WAIT).unwrap().unwrap().len(), 8);
                    }
                    assert_eq!(incoming.stream.receive(WAIT).unwrap(), None);
                });
            });
            Mux::run(&a, Side::Dialed, limits, None, |mux| {
                let stream = mux.open("x").unwrap();
                a.full.store(true, Ordering::SeqCst);
                assert_eq!(stream.send(&[0; 8]), Err(Failure::NoProgress));
                assert_eq!(stream.send(&[0; 8]), Err(Failure::NoProgress));
                a.full.store(false, Ordering::SeqCst);
                for _ in 0..20 {
                    loop {
                        match stream.send(&[0; 8]) {
                            Ok(()) => break,
                            Err(Failure::NoProgress) => {}
                            Err(failure) => panic!("{failure:?}"),
                        }
                    }
                }
            });
        });
    }

    /// A wire that records when it is closed and when it is dropped, for a mux that owns it.
    struct Watched {
        wire: Wire,
        closed: Arc<AtomicBool>,
        dropped: Arc<AtomicBool>,
    }

    impl Channel for Watched {
        fn send(&self, message: &[u8]) -> Result<(), Failure> {
            self.wire.send(message)
        }

        fn receive(&self, timeout: Option<Duration>) -> Result<Option<Vec<u8>>, Failure> {
            self.wire.receive(timeout)
        }

        fn close(&self) {
            self.closed.store(true, Ordering::SeqCst);
        }
    }

    impl Drop for Watched {
        fn drop(&mut self) {
            self.dropped.store(true, Ordering::SeqCst);
        }
    }

    #[test]
    fn an_owned_link_has_streams_that_outlive_its_mux_and_ends_when_the_last_goes() {
        let (a, b) = wires();
        let closed = Arc::new(AtomicBool::new(false));
        let dropped = Arc::new(AtomicBool::new(false));
        let ours = Watched {
            wire: a,
            closed: Arc::clone(&closed),
            dropped: Arc::clone(&dropped),
        };
        let answering = thread::spawn(move || {
            Mux::run(&b, Side::Answered, Limits::default(), None, |mux| {
                let echo = accepted(mux);
                let heard = echo.stream.receive(WAIT).unwrap().unwrap();
                echo.stream.send(&heard).unwrap();
                // The other side's last owner closed the stream in order.
                assert_eq!(echo.stream.receive(WAIT), Ok(None));
                assert_eq!(echo.stream.end(), Some(StreamEnd::PeerClosed));
            });
        });
        let mux = Mux::start(ours, Side::Dialed, Limits::default(), None);
        let stream: Stream<'static, Watched> = mux.open("echo").unwrap();
        drop(mux);
        // Owned, so it goes to a thread that is not scoped to anything.
        let stream = thread::spawn(move || {
            stream.send(b"hello").unwrap();
            assert_eq!(stream.receive(WAIT).unwrap().unwrap(), b"hello");
            stream
        })
        .join()
        .unwrap();
        assert!(!closed.load(Ordering::SeqCst) && !dropped.load(Ordering::SeqCst));
        drop(stream);
        // The reader has been joined and let go of its share: nothing of the link is left.
        assert!(closed.load(Ordering::SeqCst), "the channel was not closed");
        assert!(dropped.load(Ordering::SeqCst), "the channel is still held");
        answering.join().unwrap();
    }

    #[test]
    fn an_owned_link_with_a_heartbeat_stops_both_its_threads() {
        let (a, _b) = wires();
        let dropped = Arc::new(AtomicBool::new(false));
        let ours = Watched {
            wire: a,
            closed: Arc::new(AtomicBool::new(false)),
            dropped: Arc::clone(&dropped),
        };
        let limits = Limits {
            heartbeat: Some(Heartbeat::new(Duration::from_secs(60), 3)),
            ..Limits::default()
        };
        let mux = Mux::start(ours, Side::Dialed, limits, None);
        let at = Instant::now();
        drop(mux);
        assert!(dropped.load(Ordering::SeqCst));
        // The heartbeat waits on what `stop` notifies, not out its interval; the reader's poll is the most it waits.
        assert!(at.elapsed() < Duration::from_secs(1), "{:?}", at.elapsed());
    }

    #[test]
    fn a_send_with_a_timeout_waits_for_credit_past_send_wait_and_one_that_gives_up_is_not_charged()
    {
        let limits = Limits {
            window: 8,
            send_wait: Duration::from_millis(20),
            ..Limits::default()
        };
        both(
            limits,
            |mux| {
                let stream = mux.open("x").unwrap();
                stream.send(&[1; 8]).unwrap();
                assert_eq!(stream.send(&[2; 8]), Err(Failure::NoProgress));
                let at = Instant::now();
                assert_eq!(
                    stream.send_timeout(&[2; 8], Some(Duration::from_millis(60))),
                    Err(Failure::Timeout)
                );
                assert!(at.elapsed() >= Duration::from_millis(55));
                // Well past `send_wait`: the reader starts 300 ms after the open.
                stream
                    .send_timeout(&[3; 8], Some(Duration::from_secs(5)))
                    .unwrap();
                stream.send_timeout(&[4; 8], None).unwrap();
                stream.finish().unwrap();
                assert_eq!(stream.receive(WAIT), Ok(None));
            },
            |mux| {
                let incoming = accepted(mux);
                thread::sleep(Duration::from_millis(300));
                for expected in [1, 3, 4] {
                    assert_eq!(
                        incoming.stream.receive(WAIT).unwrap().unwrap(),
                        [expected; 8]
                    );
                }
                assert_eq!(incoming.stream.receive(WAIT), Ok(None));
                incoming.stream.finish().unwrap();
                thread::sleep(Duration::from_millis(50));
            },
        );
    }

    #[test]
    fn a_send_with_a_timeout_waits_out_a_full_link_and_sends_once() {
        let (a, b) = wires();
        thread::scope(|scope| {
            scope.spawn(|| {
                Mux::run(&b, Side::Answered, Limits::default(), None, |mux| {
                    let incoming = accepted(mux);
                    for expected in [b"after", b"later"] {
                        assert_eq!(&incoming.stream.receive(WAIT).unwrap().unwrap(), expected);
                    }
                    assert_eq!(incoming.stream.receive(WAIT), Ok(None));
                });
            });
            Mux::run(&a, Side::Dialed, Limits::default(), None, |mux| {
                let stream = mux.open("x").unwrap();
                a.full.store(true, Ordering::SeqCst);
                assert_eq!(
                    stream.send_timeout(b"never", Some(Duration::from_millis(30))),
                    Err(Failure::Timeout)
                );
                thread::scope(|inner| {
                    inner.spawn(|| {
                        thread::sleep(Duration::from_millis(100));
                        a.full.store(false, Ordering::SeqCst);
                    });
                    stream
                        .send_timeout(b"after", Some(Duration::from_secs(5)))
                        .unwrap();
                });
                stream.send_timeout(b"later", None).unwrap();
                stream.finish().unwrap();
                thread::sleep(Duration::from_millis(50));
            });
        });
    }

    #[test]
    fn a_send_without_a_limit_on_a_full_link_ends_when_its_stream_or_its_mux_does() {
        for close_stream in [true, false] {
            let (a, _b) = wires();
            thread::scope(|scope| {
                let (sending, stream) =
                    Mux::run(&a, Side::Dialed, Limits::default(), None, |mux| {
                        let stream = Arc::new(mux.open("x").unwrap());
                        a.full.store(true, Ordering::SeqCst);
                        let sender = Arc::clone(&stream);
                        let sending = scope.spawn(move || sender.send_timeout(b"never", None));
                        thread::sleep(Duration::from_millis(50));
                        if close_stream {
                            // Room for the close alone would do; the link is full, so do not wait for it here.
                            let closer = Arc::clone(&stream);
                            scope.spawn(move || closer.close());
                        }
                        (sending, stream)
                    });
                let until = Instant::now() + Duration::from_secs(2);
                while !sending.is_finished() && Instant::now() < until {
                    thread::sleep(Duration::from_millis(5));
                }
                let ended = sending.is_finished();
                // Lets a send that did not end go, so a failure is reported and not hung on.
                a.full.store(false, Ordering::SeqCst);
                assert!(
                    sending.join().unwrap().is_err() && ended,
                    "closed: {close_stream}"
                );
                drop(stream);
            });
        }
    }

    /// A wire that counts the frames it carries by kind.
    struct Counted {
        wire: Wire,
        kinds: [std::sync::atomic::AtomicUsize; 10],
    }

    impl Counted {
        fn new(wire: Wire) -> Self {
            Self {
                wire,
                kinds: Default::default(),
            }
        }

        fn sent(&self, kind: u8) -> usize {
            self.kinds[usize::from(kind)].load(Ordering::SeqCst)
        }
    }

    impl Channel for Counted {
        fn send(&self, message: &[u8]) -> Result<(), Failure> {
            if let Some(counter) = message
                .first()
                .and_then(|&kind| self.kinds.get(usize::from(kind)))
            {
                counter.fetch_add(1, Ordering::SeqCst);
            }
            self.wire.send(message)
        }

        fn receive(&self, timeout: Option<Duration>) -> Result<Option<Vec<u8>>, Failure> {
            self.wire.receive(timeout)
        }

        fn close(&self) {}
    }

    #[test]
    fn credit_goes_back_at_half_a_window_or_once_the_oldest_of_it_is_past_the_grace() {
        let mut stream = StreamState::new("x".to_owned(), 1 << 20);
        assert_eq!(stream.read(0), None);
        assert_eq!(stream.owed_since, None);
        assert_eq!(stream.read((1 << 19) - 1), None);
        stream.owed_since = Some(Instant::now());
        assert_eq!(stream.read(1), Some(1 << 19));
        // Data that never stops arriving, far under half a window: a sender on a long path is waiting for this.
        assert_eq!(stream.read(1024), None);
        thread::sleep(CREDIT_GRACE);
        assert_eq!(stream.read(1024), Some(2048));
        assert_eq!((stream.unreturned, stream.owed_since), (0, None));
    }

    #[test]
    fn a_small_call_is_two_frames_and_credit_goes_back_by_half_windows() {
        let limits = Limits {
            window: 64 * 1024,
            ..Limits::default()
        };
        let (a, b) = wires();
        let (a, b) = (Counted::new(a), Counted::new(b));
        let calls = 1000;
        thread::scope(|scope| {
            scope.spawn(|| {
                Mux::run(&b, Side::Answered, limits, None, |mux| {
                    let echo = accepted(mux);
                    while let Some(call) = echo.stream.receive(WAIT).unwrap() {
                        echo.stream.send(&call).unwrap();
                    }
                });
            });
            Mux::run(&a, Side::Dialed, limits, None, |mux| {
                let stream = mux.open("echo").unwrap();
                for call in 0..calls {
                    let message = [u8::try_from(call % 251).unwrap(); 1024];
                    stream.send(&message).unwrap();
                    assert_eq!(stream.receive(WAIT).unwrap().unwrap(), message);
                }
                stream.finish().unwrap();
                assert_eq!(stream.receive(WAIT), Ok(None));
            });
        });
        for side in [&a, &b] {
            assert_eq!(side.sent(DATA), calls);
            // 1000 KiB read each way is 31 whole half windows, and `CREDIT_GRACE` gives some back sooner; one a message would be 1000.
            let credits = side.sent(CREDIT);
            assert!(
                (31..calls / 2).contains(&credits),
                "{credits} credit frames"
            );
        }
    }

    /// Runs `limits` at both ends, each sending `count` messages of `size` while it reads the other's, and checks that every
    /// message arrives in order.
    fn both_ways(dialed: Limits, answered: Limits, count: usize, size: usize) {
        one_way_each(dialed, answered, [count, count], size);
    }

    /// As `both_ways`, with the dialed side sending `counts[0]` and the answered side `counts[1]`.
    fn one_way_each(dialed: Limits, answered: Limits, counts: [usize; 2], size: usize) {
        let talk = |stream: &Stream<'_, Wire>, sends: usize, reads: usize| {
            thread::scope(|scope| {
                scope.spawn(|| {
                    for at in 0..sends {
                        let message = vec![u8::try_from(at % 251).unwrap(); size];
                        stream
                            .send_timeout(&message, Some(Duration::from_secs(5)))
                            .unwrap();
                    }
                    stream.finish().unwrap();
                });
                for at in 0..reads {
                    let message = stream.receive(WAIT).unwrap().unwrap();
                    assert_eq!(message, vec![u8::try_from(at % 251).unwrap(); size]);
                }
                assert_eq!(stream.receive(WAIT), Ok(None));
            });
        };
        both_with(
            dialed,
            answered,
            |mux| talk(&mux.open("talk").unwrap(), counts[0], counts[1]),
            |mux| talk(&accepted(mux).stream, counts[1], counts[0]),
        );
    }

    #[test]
    fn a_window_of_one_message_never_leaves_a_waiting_reader_without_its_peers_data() {
        let limits = Limits {
            window: 8,
            ..Limits::default()
        };
        both_ways(limits, limits, 500, 8);
        // One byte: half of it is still one.
        let tiny = Limits {
            window: 1,
            ..Limits::default()
        };
        both_ways(tiny, tiny, 200, 1);
    }

    #[test]
    fn messages_larger_than_the_window_pass_one_at_a_time_both_ways() {
        let limits = Limits {
            window: 8,
            max_frame: 16,
            ..Limits::default()
        };
        both_ways(limits, limits, 200, 100);
        both_ways(limits, limits, 50, 1000);
    }

    #[test]
    fn a_peer_that_starts_streams_with_a_smaller_window_is_not_left_waiting_for_credit() {
        let small = Limits {
            window: 1024,
            ..Limits::default()
        };
        let large = Limits {
            window: 64 * 1024,
            ..Limits::default()
        };
        // The larger side holds credit until half its own window is read, which is more than the smaller side ever had. (The other
        // way round, a sender with more credit than its receiver's window breaks the stream, as it always has.)
        one_way_each(small, large, [300, 0], 512);
        one_way_each(large, small, [0, 300], 512);
    }

    #[test]
    fn a_reader_that_polls_without_waiting_still_gives_credit_back_to_a_smaller_window() {
        let small = Limits {
            window: 1024,
            ..Limits::default()
        };
        let large = Limits {
            window: 64 * 1024,
            ..Limits::default()
        };
        let count = 50;
        both_with(
            small,
            large,
            |mux| {
                let stream = mux.open("poll").unwrap();
                for at in 0..count {
                    stream
                        .send_timeout(&[at; 512], Some(Duration::from_secs(5)))
                        .unwrap();
                }
                stream.finish().unwrap();
                assert_eq!(stream.receive(WAIT), Ok(None));
            },
            |mux| {
                let incoming = accepted(mux);
                // No call waits at all (a timer's wait can overshoot the grace on its own), so only a quiet time counted across
                // calls gives the credit back.
                let poll = Some(Duration::ZERO);
                let until = Instant::now() + Duration::from_secs(10);
                let mut read = 0;
                loop {
                    assert!(Instant::now() < until, "stalled after {read} messages");
                    match incoming.stream.receive(poll) {
                        Ok(Some(message)) => {
                            assert_eq!(message, [read; 512]);
                            read += 1;
                        }
                        Ok(None) => break,
                        Err(Failure::Timeout) => thread::sleep(CREDIT_GRACE / 8),
                        Err(other) => panic!("{other:?}"),
                    }
                }
                assert_eq!(read, count);
                incoming.stream.finish().unwrap();
            },
        );
    }

    /// The peer of a mux as it was built with credit given back for each message read: it reads at once, gives back what it read,
    /// and sends only while its credit is above zero, as every earlier build does.
    fn today(theirs: &Wire, window: u32, sends: &[usize], reads: usize) {
        let mut credit = i64::from(window);
        let mut held = 0_usize;
        let mut partial = 0_usize;
        let mut received = Vec::new();
        let mut sending = sends.iter().copied().enumerate().peekable();
        let until = Instant::now() + Duration::from_secs(10);
        let mut stream = None;
        while received.len() < reads || sending.peek().is_some() {
            assert!(
                Instant::now() < until,
                "stalled: {} read, credit {credit}",
                received.len()
            );
            if let (Some(id), Some(&(at, size))) = (stream, sending.peek())
                && credit > 0
            {
                let body = vec![u8::try_from(at % 251).unwrap(); size];
                theirs
                    .out
                    .send(Frame::Data { stream: id, body }.encode())
                    .unwrap();
                credit -= i64::try_from(size).unwrap();
                sending.next();
                continue;
            }
            let Ok(message) = theirs
                .incoming
                .lock()
                .unwrap()
                .recv_timeout(Duration::from_millis(20))
            else {
                continue;
            };
            match Frame::decode(&message).unwrap() {
                Frame::Credit { stream: 0, .. } => {}
                Frame::Open { stream: id, .. } => stream = Some(id),
                Frame::Credit { bytes, .. } => credit += i64::from(bytes),
                Frame::More { body, .. } => {
                    assert!(
                        partial > 0 || held < window as usize,
                        "a message began past the window"
                    );
                    partial += body.len();
                }
                Frame::Data { stream: id, body } => {
                    assert!(
                        partial > 0 || held < window as usize,
                        "a message began past the window"
                    );
                    let size = partial + body.len();
                    partial = 0;
                    held += size;
                    // Read at once, and every byte read given back.
                    held -= size;
                    received.push(size);
                    let bytes = u32::try_from(size).unwrap();
                    theirs
                        .out
                        .send(Frame::Credit { stream: id, bytes }.encode())
                        .unwrap();
                }
                other => panic!("{other:?}"),
            }
        }
        assert_eq!(received.len(), reads);
    }

    #[test]
    fn a_peer_built_before_gets_and_gives_credit_as_it_did_both_ways_round() {
        let limits = Limits {
            window: 1024,
            max_frame: 256,
            ..Limits::default()
        };
        let sizes: Vec<usize> = (0..300).map(|at| [1, 300, 1024, 3000][at % 4]).collect();
        let (ours, theirs) = wires();
        thread::scope(|scope| {
            scope.spawn(|| today(&theirs, limits.window, &sizes, sizes.len()));
            Mux::run(&ours, Side::Dialed, limits, None, |mux| {
                let stream = mux.open("today").unwrap();
                thread::scope(|inner| {
                    inner.spawn(|| {
                        for (at, &size) in sizes.iter().enumerate() {
                            let message = vec![u8::try_from(at % 251).unwrap(); size];
                            stream
                                .send_timeout(&message, Some(Duration::from_secs(5)))
                                .unwrap();
                        }
                    });
                    for (at, &size) in sizes.iter().enumerate() {
                        let message = stream.receive(WAIT).unwrap().unwrap();
                        assert_eq!(message, vec![u8::try_from(at % 251).unwrap(); size]);
                    }
                });
            });
        });
    }

    /// Two ends in memory where each message takes `delay` to arrive, in order.
    struct SlowWire {
        out: Sender<(Instant, Vec<u8>)>,
        incoming: Mutex<Receiver<(Instant, Vec<u8>)>>,
        delay: Duration,
    }

    impl Channel for SlowWire {
        fn send(&self, message: &[u8]) -> Result<(), Failure> {
            self.out
                .send((Instant::now() + self.delay, message.to_vec()))
                .map_err(|_| Failure::PathLost)
        }

        fn receive(&self, timeout: Option<Duration>) -> Result<Option<Vec<u8>>, Failure> {
            let incoming = self.incoming.lock().unwrap();
            match incoming.recv_timeout(timeout.unwrap_or(Duration::from_secs(5))) {
                Ok((due, message)) => {
                    thread::sleep(due.saturating_duration_since(Instant::now()));
                    Ok(Some(message))
                }
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => Err(Failure::Timeout),
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => Ok(None),
            }
        }

        fn close(&self) {}
    }

    fn slow_wires(delay: Duration) -> (SlowWire, SlowWire) {
        let (a_out, b_in) = queue();
        let (b_out, a_in) = queue();
        let wire = |out, incoming| SlowWire {
            out,
            incoming: Mutex::new(incoming),
            delay,
        };
        (wire(a_out, a_in), wire(b_out, b_in))
    }

    /// Runs both ends at once with a limit each.
    fn both_with(
        dialed_limits: Limits,
        answered_limits: Limits,
        dialed: impl FnOnce(&Mux<'_, Wire>) + Send,
        answered: impl FnOnce(&Mux<'_, Wire>) + Send,
    ) {
        let (a, b) = wires();
        thread::scope(|scope| {
            scope.spawn(|| Mux::run(&a, Side::Dialed, dialed_limits, None, dialed));
            Mux::run(&b, Side::Answered, answered_limits, None, answered);
        });
    }

    #[test]
    fn a_widened_stream_carries_max_window_in_flight_and_a_peer_that_never_grants_interoperates() {
        // The sender knows nothing of grants and has the plain window; only the receiver widens.
        let plain = Limits {
            window: 1024,
            ..Limits::default()
        };
        let wide = Limits {
            window: 1024,
            max_window: 8192,
            ..Limits::default()
        };
        both_with(
            plain,
            wide,
            |mux| {
                let stream = mux.open("bulk").unwrap();
                let signal = mux.open("signal").unwrap();
                assert_eq!(stream.receive(WAIT).unwrap().unwrap(), b"ready");
                for _ in 0..8 {
                    stream.try_send(&[1; 1024]).unwrap();
                }
                assert_eq!(stream.try_send(&[1; 1024]), Err(Failure::NoProgress));
                // Only now may the reader start, which is what gives credit back.
                signal.send(b"go").unwrap();
                // The other way the plain window is all there is, and it still flows as the reader reads.
                for _ in 0..4 {
                    assert_eq!(stream.receive(WAIT).unwrap().unwrap().len(), 1024);
                }
                assert_eq!(stream.end(), None);
                stream.send(b"done").unwrap();
            },
            |mux| {
                let incoming = accepted(mux);
                let signal = accepted(mux);
                assert_eq!(incoming.stream.window(), 1024);
                assert_eq!(incoming.stream.grant(7168), Ok(8192));
                assert_eq!(incoming.stream.window(), 8192);
                incoming.stream.send(b"ready").unwrap();
                assert_eq!(signal.stream.receive(WAIT).unwrap().unwrap(), b"go");
                for _ in 0..8 {
                    assert_eq!(incoming.stream.receive(WAIT).unwrap().unwrap().len(), 1024);
                }
                for _ in 0..4 {
                    incoming.stream.send(&[2; 1024]).unwrap();
                }
                assert_eq!(incoming.stream.receive(WAIT).unwrap().unwrap(), b"done");
            },
        );
    }

    #[test]
    fn a_widened_stream_is_not_broken_by_a_peer_that_uses_the_credit_and_one_that_ignores_it_is() {
        let limits = Limits {
            window: 8,
            max_window: 24,
            ..Limits::default()
        };
        against(limits, &[open(1), open(3), data(1, 8)], |mux, theirs| {
            let first = accepted(mux);
            let second = accepted(mux);
            assert_eq!(first.stream.grant(16), Ok(24));
            assert_eq!(
                told(theirs),
                Frame::Credit {
                    stream: 1,
                    bytes: 16
                }
            );
            // Up to the widened window is fine, with nothing read.
            theirs.out.send(data(1, 8).encode()).unwrap();
            theirs.out.send(data(1, 8).encode()).unwrap();
            theirs.out.send(data(3, 8).encode()).unwrap();
            theirs.out.send(data(3, 1).encode()).unwrap();
            // The stream that was not widened still holds its own window.
            while second.stream.end().is_none() {
                thread::sleep(Duration::from_millis(1));
            }
            assert_eq!(second.stream.receive(WAIT), Err(Failure::Protocol));
            for _ in 0..3 {
                assert_eq!(first.stream.receive(WAIT).unwrap().unwrap().len(), 8);
            }
            assert_eq!(first.stream.end(), None);
        });
    }

    #[test]
    fn a_grant_past_max_window_is_capped_and_one_that_adds_nothing_sends_nothing() {
        let limits = Limits {
            window: 1024,
            max_window: 2048,
            ..Limits::default()
        };
        against(limits, &[open(1)], |mux, theirs| {
            let stream = accepted(mux).stream;
            assert_eq!(stream.grant(u32::MAX), Ok(2048));
            assert_eq!(
                told(theirs),
                Frame::Credit {
                    stream: 1,
                    bytes: 1024
                }
            );
            assert_eq!(stream.grant(1), Ok(2048));
            assert_eq!(stream.grant(0), Ok(2048));
            // Nothing else was sent: the next thing is what this closing says.
            stream.close();
            assert!(matches!(told(theirs), Frame::Close { .. }));
        });
        // Without a max_window nothing widens.
        against(Limits::default(), &[open(1)], |mux, _| {
            let stream = accepted(mux).stream;
            assert_eq!(stream.grant(1), Ok(Limits::default().window));
        });
        // A max_window below the window is the window.
        let below = Limits {
            window: 1024,
            max_window: 16,
            ..Limits::default()
        };
        against(below, &[open(1)], |mux, _| {
            assert_eq!(accepted(mux).stream.grant(99), Ok(1024));
        });
    }

    #[test]
    fn a_grant_on_a_stream_that_has_ended_answers_how_it_ended() {
        both(
            Limits::default(),
            |mux| {
                let stream = mux.open("bulk").unwrap();
                stream.close_with(CloseReason::Revoked, "gone");
            },
            |mux| {
                let incoming = accepted(mux);
                assert_eq!(incoming.stream.receive(WAIT), Err(Failure::Permission));
                assert_eq!(incoming.stream.grant(1), Err(Failure::Permission));
            },
        );
    }

    #[test]
    fn auto_window_grows_a_busy_stream_over_a_slow_link_and_not_an_idle_one() {
        let limits = Limits {
            window: 4096,
            max_window: 1024 * 1024,
            auto_window: true,
            // A loaded machine may hold a sender longer than the default wait for credit.
            send_wait: Duration::from_secs(30),
            ..Limits::default()
        };
        let (a, b) = slow_wires(Duration::from_millis(50));
        thread::scope(|scope| {
            scope.spawn(|| {
                Mux::run(&a, Side::Dialed, limits, None, |mux| {
                    let busy = mux.open("bulk").unwrap();
                    let _idle = mux.open("idle").unwrap();
                    for _ in 0..192 {
                        busy.send(&[3; 2048]).unwrap();
                    }
                    assert_eq!(busy.receive(WAIT).unwrap().unwrap(), b"done");
                });
            });
            Mux::run(&b, Side::Answered, limits, None, |mux| {
                let busy = accepted(mux);
                let idle = accepted(mux);
                assert_eq!(busy.stream.window(), 4096);
                let mut total = 0;
                while total < 192 * 2048 {
                    total += busy.stream.receive(WAIT).unwrap().unwrap().len();
                }
                assert!(busy.stream.window() > 4096, "{}", busy.stream.window());
                assert!(busy.stream.window() <= 1024 * 1024);
                assert_eq!(idle.stream.window(), 4096);
                busy.stream.send(b"done").unwrap();
            });
        });
    }

    #[test]
    fn without_auto_window_no_ping_is_sent_and_a_stream_stays_as_wide_as_it_began() {
        let limits = Limits {
            window: 4096,
            max_window: 1024 * 1024,
            ..Limits::default()
        };
        against(limits, &[open(1), data(1, 100)], |mux, theirs| {
            let incoming = accepted(mux);
            assert_eq!(incoming.stream.receive(WAIT).unwrap().unwrap().len(), 100);
            // Under half the window read, the credit goes back once it has been owed for the grace; no ping comes first.
            assert_eq!(
                incoming.stream.receive(Some(Duration::from_millis(50))),
                Err(Failure::Timeout)
            );
            assert_eq!(
                told(theirs),
                Frame::Credit {
                    stream: 1,
                    bytes: 100
                }
            );
            assert_eq!(incoming.stream.window(), 4096);
        });
    }

    #[test]
    fn a_probe_that_saw_most_of_a_window_doubles_it_once_the_pong_comes_and_never_past_the_ceiling()
    {
        let limits = Limits {
            window: 90,
            max_window: 200,
            auto_window: true,
            ..Limits::default()
        };
        against(
            limits,
            &[open(1), open(3), data(1, 61), data(3, 60)],
            |mux, theirs| {
                let one = accepted(mux);
                let three = accepted(mux);
                // The data started a probe: one ping, whatever else arrives meanwhile.
                assert_eq!(told(theirs), Frame::Ping);
                theirs.out.send(Frame::Pong.encode()).unwrap();
                // 61 of 90 is over two thirds, 60 is not.
                assert_eq!(
                    told(theirs),
                    Frame::Credit {
                        stream: 1,
                        bytes: 90
                    }
                );
                assert_eq!(one.stream.window(), 180);
                assert_eq!(three.stream.window(), 90);
                // The next data starts the next probe, and 180 of 200 widens only to the ceiling.
                theirs.out.send(data(1, 150).encode()).unwrap();
                assert_eq!(told(theirs), Frame::Ping);
                theirs.out.send(Frame::Pong.encode()).unwrap();
                assert_eq!(
                    told(theirs),
                    Frame::Credit {
                        stream: 1,
                        bytes: 20
                    }
                );
                assert_eq!(one.stream.window(), 200);
            },
        );
    }

    /// A hostile peer, by frames, against a real mux.
    fn against(limits: Limits, frames: &[Frame], check: impl FnOnce(&Mux<'_, Wire>, &Wire)) {
        let (ours, theirs) = wires();
        for frame in frames {
            theirs.out.send(frame.encode()).unwrap();
        }
        Mux::run(&ours, Side::Answered, limits, None, |mux| {
            check(mux, &theirs)
        });
    }

    fn data(stream: u32, size: usize) -> Frame {
        Frame::Data {
            stream,
            body: vec![7; size],
        }
    }

    fn open(stream: u32) -> Frame {
        Frame::Open {
            stream,
            protocol: "x".to_owned(),
            metadata: Vec::new(),
        }
    }

    /// The next frame the mux sent, past what it says it unpacks.
    fn told(theirs: &Wire) -> Frame {
        loop {
            let message = theirs
                .incoming
                .lock()
                .unwrap()
                .recv_timeout(Duration::from_secs(5))
                .unwrap();
            match Frame::decode(&message).unwrap() {
                Frame::Credit { stream: 0, .. } => {}
                frame => return frame,
            }
        }
    }

    #[test]
    fn a_credit_on_stream_0_is_no_streams_credit() {
        let limits = Limits {
            window: 8,
            ..Limits::default()
        };
        against(limits, &[open(1), open(3)], |mux, theirs| {
            let first = accepted(mux);
            let second = accepted(mux);
            first.stream.try_send(&[7; 8]).unwrap();
            second.stream.try_send(&[7; 8]).unwrap();
            for stream in [1, 3] {
                assert!(matches!(told(theirs), Frame::Data { stream: at, .. } if at == stream));
            }
            let unpacks = Frame::Credit {
                stream: 0,
                bytes: u32::MAX,
            };
            theirs.out.send(unpacks.encode()).unwrap();
            // Data after it, so that reading it shows the frame before has been taken.
            theirs.out.send(data(1, 1).encode()).unwrap();
            assert_eq!(first.stream.receive(WAIT).unwrap().unwrap(), [7]);
            for stream in [&first.stream, &second.stream] {
                assert_eq!(stream.try_send(&[7]), Err(Failure::NoProgress));
                assert_eq!(stream.window(), 8);
            }
        });
    }

    #[test]
    fn a_peer_ignoring_credit_loses_that_stream_and_not_the_link() {
        let limits = Limits {
            window: 8,
            ..Limits::default()
        };
        against(
            limits,
            &[open(1), open(3), data(1, 8), data(1, 8), data(3, 1)],
            |mux, theirs| {
                let first = accepted(mux);
                let second = accepted(mux);
                assert_eq!(second.stream.receive(WAIT).unwrap().unwrap(), [7]);
                assert_eq!(first.stream.receive(WAIT), Err(Failure::Protocol));
                assert_eq!(
                    told(theirs),
                    Frame::Close {
                        stream: 1,
                        reason: CloseReason::Broken,
                        text: String::new()
                    }
                );
            },
        );
    }

    #[test]
    fn data_after_finish_is_a_broken_stream() {
        against(
            Limits::default(),
            &[open(1), Frame::Finish { stream: 1 }, data(1, 1)],
            |mux, _| {
                let incoming = accepted(mux);
                // Read too soon, the stream has only finished, so wait for what came after that.
                let until = Instant::now() + Duration::from_secs(5);
                while incoming.stream.end().is_none() {
                    assert!(Instant::now() < until);
                    thread::sleep(Duration::from_millis(5));
                }
                assert_eq!(incoming.stream.end(), Some(StreamEnd::Broken));
            },
        );
    }

    #[test]
    fn a_message_over_the_limit_ends_its_stream() {
        let limits = Limits {
            max_message: 8,
            ..Limits::default()
        };
        against(limits, &[open(1), data(1, 9)], |mux, _| {
            assert_eq!(accepted(mux).stream.receive(WAIT), Err(Failure::Protocol));
        });
    }

    fn refused_with(stream: u32) -> Frame {
        Frame::Close {
            stream,
            reason: CloseReason::Refused,
            text: "over a limit".to_owned(),
        }
    }

    #[test]
    fn opens_past_the_limits_are_refused_and_held_for_nobody() {
        let limits = Limits {
            max_pending_opens: 2,
            ..Limits::default()
        };
        against(limits, &[open(1), open(3), open(5)], |mux, theirs| {
            assert_eq!(told(theirs), refused_with(5));
            let _first = accepted(mux);
            let _second = accepted(mux);
            assert_eq!(
                mux.accept(Some(Duration::from_millis(50))).err(),
                Some(Failure::Timeout)
            );
        });
    }

    fn close(stream: u32) -> Frame {
        Frame::Close {
            stream,
            reason: CloseReason::Done,
            text: String::new(),
        }
    }

    #[test]
    fn a_stream_the_peer_ended_makes_room_before_its_handler_lets_go() {
        // By the protocol's limit and by the link's: each peer never has more than two open.
        for limits in [
            Limits {
                max_streams: 2,
                ..Limits::default()
            },
            Limits {
                max_per_protocol: 2,
                ..Limits::default()
            },
        ] {
            against(
                limits,
                &[open(1), open(3), close(1), open(5), close(3), open(7)],
                |mux, _| {
                    let held: Vec<_> = (0..4).map(|_| accepted(mux)).collect();
                    assert_eq!(held[0].stream.end(), Some(StreamEnd::PeerClosed));
                    assert_eq!(held[3].stream.end(), None);
                },
            );
        }
    }

    #[test]
    fn streams_the_peer_ended_are_held_up_to_a_bound() {
        let limits = Limits {
            max_streams: 1,
            max_ended: 2,
            ..Limits::default()
        };
        against(
            limits,
            &[
                open(1),
                close(1),
                open(3),
                close(3),
                open(5),
                close(5),
                open(7),
            ],
            |mux, theirs| {
                // One may be open and two ended be held; the third ended one counts, and takes the open one's place.
                assert_eq!(told(theirs), refused_with(7));
                let held: Vec<_> = (0..3).map(|_| accepted(mux)).collect();
                drop(held);
                theirs.out.send(open(9).encode()).unwrap();
                accepted(mux);
            },
        );
        let limits = Limits {
            max_streams: 1,
            max_ended: 0,
            ..Limits::default()
        };
        against(limits, &[open(1), close(1), open(3)], |_, theirs| {
            assert_eq!(told(theirs), refused_with(3));
        });
    }

    #[test]
    fn too_much_metadata_a_protocol_at_its_limit_and_too_many_opens_are_each_refused() {
        let heavy = Frame::Open {
            stream: 1,
            protocol: "x".to_owned(),
            metadata: vec![0; 9],
        };
        against(
            Limits {
                max_metadata: 8,
                ..Limits::default()
            },
            &[heavy],
            |_, theirs| {
                assert_eq!(told(theirs), refused_with(1));
            },
        );
        let limits = Limits {
            max_per_protocol: 1,
            ..Limits::default()
        };
        let other = Frame::Open {
            stream: 5,
            protocol: "y".to_owned(),
            metadata: Vec::new(),
        };
        against(limits, &[open(1), open(3), other], |mux, theirs| {
            assert_eq!(told(theirs), refused_with(3));
            assert_eq!(accepted(mux).protocol, "x");
            assert_eq!(accepted(mux).protocol, "y");
        });
        let limits = Limits {
            max_opens_per_minute: 1,
            ..Limits::default()
        };
        against(limits, &[open(1), open(3)], |_, theirs| {
            assert_eq!(told(theirs), refused_with(3));
        });
    }

    #[test]
    fn a_frame_no_peer_may_send_ends_the_link() {
        for frames in [
            vec![open(2)],
            vec![open(1), open(1)],
            vec![open(3), open(1)],
        ] {
            against(Limits::default(), &frames, |mux, _| {
                let until = Instant::now() + Duration::from_secs(5);
                loop {
                    match mux.accept(Some(Duration::from_millis(50))) {
                        Err(Failure::Protocol) => break,
                        Ok(Some(_)) | Err(Failure::Timeout) => {
                            assert!(Instant::now() < until, "{frames:?}")
                        }
                        other => panic!("{other:?}"),
                    }
                }
                assert!(matches!(
                    mux.link_state(),
                    LinkState::Lost(Failure::Protocol, _)
                ));
            });
        }
        let (ours, theirs) = wires();
        theirs.out.send(vec![10, 0, 0, 0, 0]).unwrap();
        Mux::run(&ours, Side::Answered, Limits::default(), None, |mux| {
            let until = Instant::now() + Duration::from_secs(5);
            while !matches!(
                mux.accept(Some(Duration::from_millis(50))),
                Err(Failure::Protocol)
            ) {
                assert!(Instant::now() < until);
            }
        });
    }

    #[test]
    fn a_closed_link_ends_the_mux_in_order() {
        let (ours, theirs) = wires();
        drop(theirs);
        Mux::run(&ours, Side::Dialed, Limits::default(), None, |mux| {
            let until = Instant::now() + Duration::from_secs(5);
            while !matches!(mux.accept(Some(Duration::from_millis(50))), Ok(None)) {
                assert!(Instant::now() < until);
            }
            assert_eq!(mux.link_state(), LinkState::Closed);
        });
    }

    /// A wire whose `receive` never waits more than 2 ms, so the reader's own poll adds almost nothing to a close.
    struct Eager(Wire);

    impl Channel for Eager {
        fn send(&self, message: &[u8]) -> Result<(), Failure> {
            self.0.send(message)
        }

        fn receive(&self, timeout: Option<Duration>) -> Result<Option<Vec<u8>>, Failure> {
            let most = Duration::from_millis(2);
            self.0.receive(Some(timeout.map_or(most, |t| t.min(most))))
        }

        fn close(&self) {}
    }

    #[test]
    fn a_stream_is_not_opened_on_a_link_its_peer_has_ended() {
        let (ours, theirs) = wires();
        // The peer ends its sending and still takes what is sent, as a tunnel's far end does.
        let Wire {
            out,
            incoming: _hears,
            ..
        } = theirs;
        Mux::run(&ours, Side::Dialed, Limits::default(), None, |mux| {
            drop(out);
            let until = Instant::now() + Duration::from_secs(10);
            while mux.link_state() == LinkState::Up {
                assert!(Instant::now() < until, "the link did not end");
                thread::sleep(Duration::from_millis(5));
            }
            assert_eq!(mux.link_state(), LinkState::Closed);
            let asked = Instant::now();
            let heard = mux
                .open("echo")
                .and_then(|stream| stream.receive(Some(Duration::from_secs(3))));
            assert_eq!(heard, Err(Failure::PathLost), "after {:?}", asked.elapsed());
        });
    }

    #[test]
    fn closing_a_mux_does_not_wait_out_the_heartbeat_interval() {
        let limits = Limits {
            heartbeat: Some(Heartbeat::new(Duration::from_secs(60), 3)),
            ..Limits::default()
        };
        let (ours, _theirs) = wires();
        let ours = Eager(ours);
        let round = || {
            let mut worst = Duration::ZERO;
            for lead in [5u64, 30, 55, 80] {
                let mut left = None;
                Mux::run(&ours, Side::Dialed, limits, None, |_| {
                    thread::sleep(Duration::from_millis(lead));
                    left = Some(Instant::now());
                });
                worst = worst.max(left.unwrap().elapsed());
            }
            worst
        };
        // A heartbeat that slept out its 100 ms poll would take most of it for at least one of these start phases, in every round;
        // a loaded machine is late in some.
        assert!(
            (0..20).any(|_| round() < Duration::from_millis(45)),
            "closing waited out the poll"
        );
    }

    #[test]
    fn closing_a_mux_over_a_stream_channel_does_not_wait_out_the_readers_poll() {
        use coqui_transport::{StreamChannel, frame::LengthPrefix, memory};
        let (one, other) = memory::pipe(1 << 16);
        let ours = StreamChannel::start(one, LengthPrefix::u32_le()).unwrap();
        let theirs = StreamChannel::start(other, LengthPrefix::u32_le()).unwrap();
        let round = || {
            let mut worst = Duration::ZERO;
            for lead in [5u64, 30, 55, 80] {
                let mut left = None;
                Mux::run(&ours, Side::Dialed, Limits::default(), None, |_| {
                    thread::sleep(Duration::from_millis(lead));
                    left = Some(Instant::now());
                });
                worst = worst.max(left.unwrap().elapsed());
                // The channel was not closed, and the next use of it works.
                ours.send(b"after").unwrap();
                assert_eq!(theirs.receive(WAIT).unwrap().unwrap(), b"after");
                theirs.send(b"back").unwrap();
                assert_eq!(ours.receive(WAIT).unwrap().unwrap(), b"back");
            }
            worst
        };
        // A reader that slept out its 100 ms poll would take most of it for at least one of these start phases, in every round; a
        // loaded machine is late in some.
        assert!(
            (0..20).any(|_| round() < Duration::from_millis(45)),
            "closing waited out the poll"
        );
    }

    #[test]
    fn a_silent_link_is_lost_by_the_heartbeat_and_a_silent_stream_is_not() {
        let limits = Limits {
            heartbeat: Some(Heartbeat::new(Duration::from_millis(200), 5)),
            ..Limits::default()
        };
        // A peer that answers: a stream silent for many intervals stays open.
        both(
            limits,
            |mux| {
                let stream = mux.open("quiet").unwrap();
                assert_eq!(
                    stream.receive(Some(Duration::from_millis(2000))),
                    Err(Failure::Timeout)
                );
                assert_eq!(stream.end(), None);
                assert_eq!(mux.link_state(), LinkState::Up);
            },
            |mux| {
                let _kept = accepted(mux);
                thread::sleep(Duration::from_millis(2200));
            },
        );
        // A peer that has gone quiet altogether: the link is lost, and every stream hears why.
        let (ours, theirs) = wires();
        Mux::run(&ours, Side::Dialed, limits, None, |mux| {
            let stream = mux.open("quiet").unwrap();
            let until = Instant::now() + Duration::from_secs(10);
            while stream.end().is_none() {
                assert!(Instant::now() < until);
                thread::sleep(Duration::from_millis(10));
            }
            assert_eq!(stream.end(), Some(StreamEnd::LinkLost(Failure::NoProgress)));
            assert!(matches!(
                mux.link_state(),
                LinkState::Lost(Failure::NoProgress, _)
            ));
        });
        drop(theirs);
    }

    #[test]
    fn no_heartbeat_sends_nothing_and_a_zero_interval_turns_it_off() {
        for limits in [
            Limits::default(),
            Limits {
                heartbeat: Some(Heartbeat::new(Duration::ZERO, 3)),
                ..Limits::default()
            },
        ] {
            let (ours, theirs) = wires();
            Mux::run(&ours, Side::Dialed, limits, None, |mux| {
                thread::sleep(Duration::from_millis(200));
                assert_eq!(mux.link_state(), LinkState::Up);
            });
            assert!(theirs.incoming.lock().unwrap().try_recv().is_err());
        }
    }

    #[test]
    fn a_body_that_panics_does_not_hang_the_link() {
        let (ours, _theirs) = wires();
        let result = std::panic::catch_unwind(core::panic::AssertUnwindSafe(|| {
            Mux::run(&ours, Side::Dialed, Limits::default(), None, |_| {
                panic!("the host's own bug")
            });
        }));
        assert!(result.is_err());
    }

    #[test]
    fn a_first_message_already_read_is_not_lost() {
        let (ours, theirs) = wires();
        let first = open(1).encode();
        assert!(starts_mux(&first));
        assert!(!starts_mux(b"{\"jsonrpc\":\"2.0\"}"));
        assert!(!starts_mux(b""));
        theirs.out.send(data(1, 1).encode()).unwrap();
        Mux::run(
            &ours,
            Side::Answered,
            Limits::default(),
            Some(first),
            |mux| {
                assert_eq!(accepted(mux).stream.receive(WAIT).unwrap().unwrap(), [7]);
            },
        );
    }

    #[test]
    fn the_vectors_are_the_wire() {
        let vectors: serde_json::Value =
            serde_json::from_str(include_str!("../vectors/mux.json")).unwrap();
        let hex = |text: &str| -> Vec<u8> {
            (0..text.len())
                .step_by(2)
                .map(|at| u8::from_str_radix(&text[at..at + 2], 16).unwrap())
                .collect()
        };
        for vector in vectors["frames"].as_array().unwrap() {
            let bytes = hex(vector["hex"].as_str().unwrap());
            let stream = u32::try_from(vector["stream"].as_u64().unwrap_or(0)).unwrap();
            let expected = match vector["kind"].as_str().unwrap() {
                "open" => Frame::Open {
                    stream,
                    protocol: vector["protocol"].as_str().unwrap().to_owned(),
                    metadata: hex(vector["metadata"].as_str().unwrap_or("")),
                },
                "data" => Frame::Data {
                    stream,
                    body: hex(vector["body"].as_str().unwrap()),
                },
                "more" => Frame::More {
                    stream,
                    body: hex(vector["body"].as_str().unwrap()),
                },
                "credit" => Frame::Credit {
                    stream,
                    bytes: u32::try_from(vector["bytes"].as_u64().unwrap()).unwrap(),
                },
                "finish" => Frame::Finish { stream },
                "close" => Frame::Close {
                    stream,
                    reason: match vector["reason"].as_str().unwrap() {
                        "done" => CloseReason::Done,
                        "refused" => CloseReason::Refused,
                        "superseded" => CloseReason::Superseded,
                        "revoked" => CloseReason::Revoked,
                        _ => CloseReason::Broken,
                    },
                    text: vector["text"].as_str().unwrap_or("").to_owned(),
                },
                "ping" => Frame::Ping,
                "pong" => Frame::Pong,
                "packed" => Frame::Packed {
                    stream,
                    body: hex(vector["body"].as_str().unwrap()),
                },
                other => panic!("{other}"),
            };
            assert_eq!(Frame::decode(&bytes).as_ref(), Some(&expected), "{vector}");
            assert_eq!(expected.encode(), bytes, "{vector}");
        }
        for vector in vectors["invalid"].as_array().unwrap() {
            assert_eq!(
                Frame::decode(&hex(vector["hex"].as_str().unwrap())),
                None,
                "{vector}"
            );
        }
    }

    #[cfg(feature = "pack")]
    #[test]
    fn a_message_waits_to_be_read_as_packed_as_it_came() {
        let body = pack::pack(&vec![7; 1 << 20]).unwrap();
        let packed = Frame::Packed {
            stream: 1,
            body: body.clone(),
        };
        against(Limits::default(), &[open(1)], |mux, theirs| {
            let stream = accepted(mux).stream;
            theirs.out.send(packed.encode()).unwrap();
            let until = Instant::now() + Duration::from_secs(5);
            loop {
                let state = mux.shared.lock();
                let entry = &state.streams[&1];
                if let Some(arrived) = entry.incoming.front() {
                    assert_eq!(arrived.bytes, body);
                    assert_eq!(entry.held, body.len());
                    break;
                }
                drop(state);
                assert!(Instant::now() < until, "nothing arrived");
                thread::sleep(Duration::from_millis(1));
            }
            assert_eq!(stream.receive(WAIT).unwrap().unwrap(), vec![7; 1 << 20]);
        });
    }

    #[test]
    fn a_protocol_token_can_go_in_a_record_as_it_is() {
        for good in ["acp/1", "a2a/1", "mcp", "tcp/1", "org.example/tether"] {
            assert!(valid_protocol(good), "{good}");
        }
        for bad in ["", "a b", "a,b", "a=b", "\u{e9}", &"x".repeat(65)] {
            assert!(!valid_protocol(bad), "{bad}");
        }
    }

    proptest::proptest! {
        /// Whatever arrives, the decoder answers, and what it takes is exactly what it would send.
        #[test]
        fn the_decoder_takes_any_bytes_and_what_it_takes_encodes_back(bytes in proptest::collection::vec(0_u8..10, 0..24)) {
            if let Some(frame) = Frame::decode(&bytes) {
                proptest::prop_assert_eq!(frame.encode(), bytes);
            }
        }

        #[test]
        fn the_decoder_takes_any_bytes_at_all(bytes in proptest::collection::vec(proptest::num::u8::ANY, 0..300)) {
            let _ = Frame::decode(&bytes);
        }
    }
}
