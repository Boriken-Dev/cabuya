# `cabuya` — API header

Header-file-style reference for the `cabuya` crate: every public item with its signature, contract and gotchas, so the crate can be used without reading its source. It ships inside the package and is self-contained. Development documentation lives with the source at <https://github.com/Boriken-Dev/cabuya>.

| Feature | Adds | Default |
| --- | --- | --- |
| `sealed` | `auth` and `pairing`; `coqui-peer`, `coqui-peer-noise` and `coqui-peer-webcrypto` (each with `pin`), `coqui-builder`, `zeroize` | no |
| `forward` | `forward`; `socket2`, `coqui-net-acl` | no |
| `places` | `places`; `coqui-builder` with its derive (`syn`, `quote`) | no |
| `tcp` | `address` over TCP; `socket2` | no |
| `pipe` | `address` over named pipes and Unix sockets; `coqui-transport-pipe` | no |
| `websocket` | `address` over `ws` and `wss`; `coqui-transport-web`, `coqui-peer-tls`, `rustls`, `url` | no |
| `webtransport` | `address` over WebTransport; those of `websocket` and `zeroize`, with QUIC and a small Tokio runtime inside the carrier | no |
| `serial` | `address` over a serial line; `coqui-transport-serial` | no |
| `stdio` | `address` over a started program's standard streams; `coqui-transport/process` | no |
| `address`, `web` | nothing alone: what the carriers above share (`guamo`, `coqui-builder` with its derive) | no |
| `cli` | the `cabuya` program (`sealed`, `forward`, `places`, every carrier, `clap`, and `coqui-peer`'s `folder`, which nothing else here turns on); no library item | no |
| `pack` | messages packed with raw deflate: without it `pack_from` does nothing and it never says it unpacks; `miniz_oxide` | no |

MSRV Rust 1.89. Version `0.0.0-alpha.0`, not published. A default build depends on `coqui-transport` (by revision, no default features; its `Channel` and `Failure` are what every link and stream is generic over) and `serde_json`. Nothing is re-exported at the root but `Error`; the public modules are `ask`, `mux`, `link` and `peers`, with `auth` and `pairing` under `sealed`, `forward` under `forward`, `places` under `places` and `address` under any carrier. No `unsafe` code.

## `cabuya::mux`

```rust
pub const MAX_PROTOCOL: usize = 64;
pub fn valid_protocol(protocol: &str) -> bool      // printable ASCII, no space, comma or equals; goes in a DNS-SD record as it is
pub fn starts_mux(first_message: &[u8]) -> bool    // true for a link with streams; JSON never starts with a zero byte
pub const MAX_REASON: usize = 256;
pub struct Limits { pub max_streams: usize, pub max_per_protocol: usize, pub max_ended: usize, pub window: u32, pub max_window: u32, pub auto_window: bool, pub max_message: usize, pub max_frame: usize, pub max_metadata: usize, pub max_pending_opens: usize, pub max_opens_per_minute: u32, pub send_wait: Duration, pub open_wait: Duration, pub heartbeat: Option<Heartbeat> }  // non_exhaustive, Default
pub const fn Limits::largest_frame(&self) -> usize   // max_frame + 5: the longest frame of a message, what the channel under the mux has to take
pub struct Heartbeat { pub interval: Duration, pub misses: u32 }    // non_exhaustive; Heartbeat::new(interval, misses)
pub enum Side { Dialed, Answered }
pub enum Frame { Open { stream, protocol, metadata }, Data { stream, body }, More { stream, body }, Credit { stream, bytes }, Finish { stream }, Close { stream, reason, text }, Ping, Pong, Packed { stream, body } }  // non_exhaustive; Credit on stream 0 is the codings the sender unpacks, bit 0: raw deflate
pub enum CloseReason { Done, Refused, Broken, Superseded, Revoked }  // non_exhaustive
pub enum StreamEnd { PeerClosed, Refused(String), Broken, Superseded(String), Revoked(String), LinkLost(Failure) }  // non_exhaustive
pub enum LinkState { Up, Closed, Lost(Failure, SystemTime) }  // non_exhaustive
pub struct Incoming { pub protocol: String, pub metadata: Vec<u8>, pub stream: Stream<'c, C> }  // non_exhaustive
pub fn Frame::encode(&self) -> Vec<u8>
pub fn Frame::decode(bytes: &[u8]) -> Option<Frame>

pub fn Mux::run<R>(channel: &C, side: Side, limits: Limits, first: Option<Vec<u8>>, body: impl FnOnce(&Mux<'c, C>) -> R) -> R
pub fn Mux::start(channel: C, side: Side, limits: Limits, first: Option<Vec<u8>>) -> Mux<'static, C>   // owns the channel; C: 'static
pub fn Mux::open(&self, protocol: &str) -> Result<Stream<'c, C>, Failure>
pub fn Mux::open_with(&self, protocol: &str, metadata: &[u8]) -> Result<Stream<'c, C>, Failure>
pub fn Mux::accept(&self, timeout: Option<Duration>) -> Result<Option<Incoming<'c, C>>, Failure>
pub fn Mux::poll_accept(&self, context: &mut Context<'_>) -> Poll<Result<Option<Incoming<'c, C>>, Failure>>   // accept for a task: std alone, no thread, no runtime
pub async fn Mux::accept_async(&self) -> Result<Option<Incoming<'c, C>>, Failure>   // poll_accept as a future; no timeout of its own
pub fn Mux::link_state(&self) -> LinkState
pub fn Mux::usage(&self) -> Usage   // Clone, 'static, Send: for a holder that outlives the borrow of the mux
pub fn Usage::unused_since(&self) -> Option<Instant>   // None while a stream of either side is held here, accepted or not; one the peer ended counts until its handler lets it go
pub fn Mux::frame_over_limit(&self) -> Option<Error>    // Some(FrameOverLimit): the last frame refused for the channel's limit; also on Stream and LinkStream
pub struct EndSignal;                                // Clone, Debug; a stream's end, which a `finish` does not set
EndSignal::wait(&self, timeout: Option<Duration>) -> bool          // blocks; false when the timeout passes first
EndSignal::poll(&self, context: &mut Context<'_>) -> Poll<()>      // std alone; keeps the waker until the end
EndSignal::wait_async(&self).await                                  // dropping it removes its waker
impl Channel for Stream<'_, C>   // send, send_timeout, receive, close, wake, unwake, can_wake (true); closes on drop
pub enum StreamLife { Open, Draining, Gone }   // Draining: the peer closed in order, what it sent can still be read
pub trait LinkStream: Channel { fn life(&self) -> StreamLife; fn finish(&self) -> Result<(), Failure>; fn finished_by_peer(&self) -> bool /* default false */; fn grant(&self, bytes: u32) -> Result<u32, Failure> /* default Err(Unsupported) */; fn pack_from(&self, least: Option<usize>) /* default: nothing */; fn close_with(&self, reason: CloseReason, text: &str); fn end(&self) -> Option<StreamEnd> /* default None */; fn frame_over_limit(&self) -> Option<Error> /* default None */; fn end_signal(&self) -> Result<EndSignal, Failure> /* default Err(Unsupported): cannot tell */; fn closed_here(&self) -> Option<(CloseReason, String)> /* default None: what this side closed it with */; fn send_within(&self, message: &[u8], wait: Duration) -> Result<(), Failure> /* default send */; }   // what a service is given; implemented by Stream
pub fn Stream::try_send(&self, message: &[u8]) -> Result<(), Failure>    // NoProgress at once when full, uncharged
pub fn Stream::finish(&self) -> Result<(), Failure>                      // sends nothing more, goes on reading; the peer's receive answers None
pub fn Stream::close_with(&self, reason: CloseReason, text: &str)        // refused, superseded or revoked, saying why
pub fn Stream::end(&self) -> Option<StreamEnd>
pub fn Stream::frame_over_limit(&self) -> Option<Error>                  // Mux::frame_over_limit, for this stream's link
pub fn Stream::end_signal(&self) -> EndSignal                           // set when the stream or link ends, or the mux stops; already set for a stream already over
pub fn Stream::window(&self) -> u32                                       // what this side lets the peer have in flight: `Limits::window` at first
pub fn Stream::grant(&self, bytes: u32) -> Result<u32, Failure>          // widens it by `bytes`, capped at the larger of `max_window` and `window`; one credit frame; answers the new window; the stream's end as Err once it has ended
pub fn Stream::finished_by_peer(&self) -> bool                            // the peer sent `finish`; also on LinkStream (default false)
pub fn Stream::pack_from(&self, least: Option<usize>)                     // pack messages of at least `least` bytes from here on; None (at first) packs none; also on LinkStream
```

- `Mux::start` is the same mux owning its channel: it reads on a thread of its own and answers at once with a `Mux<'static, C>`, whose streams are `Stream<'static, C>` and outlive the `Mux` (which only `open` and `accept` need). The mux and its streams share the link; when the last of them is dropped the reader and the heartbeat are stopped and joined and the channel is closed, so nothing keeps running. Over `Sealed::owning` that close sends the seal's close record, so the peer reads the link ended in order.
- `Mux::run` reads the link for as long as `body` runs, on a thread of its own, and does not close the channel: when `body` returns it calls `Channel::wake` on it, which ends the reader's blocked `receive` at once on a channel whose `Channel::can_wake` is `true` (from any other the reader comes back every 100 ms to look, and stops then); a wake the reader did not take is cancelled by `run` itself with `Channel::unwake` before it returns, so the caller's next `receive` does not answer an early `Failure::Timeout`. `first` is a message already read, as when `starts_mux` looked at it.
- An idle link wakes nobody: over a channel whose `can_wake` is `true` (`StreamChannel`, `MuxChannel`, the WebSocket and WebTransport channels, a `Stream`, and `Sealed`, `Prefilled` or a `Box` over one of them) the reader waits without limit. A heartbeat, a `Sealed::with_check` and, under `serve`, a running stream's recheck still wake at their own interval. A channel of the host's own implements `wake`, `unwake` and `can_wake` together, and a wrapper forwards all three; without them its reader polls ten times a second.
- `Stream` as a `Channel` is woken by itself: `wake` ends a `receive` of that stream only, whatever carries the link, so a mux over a stream stops at once.
- `poll_accept` and `accept_async` take streams beside each other and beside `accept`: every waiter is woken for each stream, one takes it, and the link's end reaches all. Dropping an `accept_async` loses neither a stream nor another waiter's wake-up. A waker given to `poll_accept` is kept until the next stream or the end, so a task that may stop waiting uses `accept_async`.
- `Stream::send` waits up to `send_wait` for credit, then answers `Failure::NoProgress`, uncharged, so a caller may try again. `Channel::send_timeout(message, timeout)` waits up to `timeout` instead (`None`: as long as the stream lives), for credit and then for room on the link for the first part, and answers `Failure::Timeout`, uncharged and not sent, past it; a mux that has stopped answers at once. A stream refused, superseded or revoked answers `Failure::Permission`, one that broke its bounds `Failure::Protocol`, and a lost link the link's own failure; `Stream::end` says which.
- `Mux::open_with` (and `open`) waits up to `open_wait` (default 250 ms; zero refuses at once) for a stream to end when this side already holds `max_streams`, or `max_per_protocol` of that protocol, then answers `Failure::NoProgress`. Rust only: Dart and JavaScript refuse at once. Opens keep their order while one waits. On a link the peer has ended it answers `Failure::PathLost`.
- A stream the peer has ended does not count against `max_streams` and `max_per_protocol` when the peer opens another, though this side still holds it, up to `max_ended` of them (default 32; `maxEnded` in Dart and JavaScript): the peer stopped counting it when it closed it. So a host may hold `max_streams + max_ended` handlers. Past that an open is refused `over a limit`, so a peer opening and closing in a loop is still bounded.
- `receive` answers `None` for a peer that called `finish` and for a stream or link closed in order alike. `finished_by_peer` tells them apart: `false` after a `None` means what arrived may be part of what the peer meant to send. In JavaScript it is `stream.finishedByPeer`, in Dart `MuxStream.finishedByPeer`.
- Opens leave in id order whatever the thread count, and an open whose frame could not be sent leaves nothing in the stream table. In JavaScript and Dart `open` is one at a time for the same reason.
- Packed messages (feature `pack`). Off until a stream asks: `pack_from(Some(n))` packs each later message of `n` bytes or more, by itself, and it can change between messages. A packed message is its length, a u32 little-endian, then the message in raw deflate; it goes plain when those together are not shorter than the message, when the peer has not said it unpacks (nothing fails; what is sent before it says so is plain), and always without the feature. Every build decodes `packed`; a build without `pack` never says it unpacks.
- The window and credit count the bytes on the link, and a message is unpacked when `receive` takes it, so what waits unread stays packed. A length of 0 or over the receiver's `max_message` is refused before anything is unpacked, unpacking stops once it passes the length, and anything but exactly that many bytes makes `receive` answer `Failure::Protocol`: the stream is `Broken` and the peer is told; other streams go on. The sender's `max_message` holds for the message before packing. `join` and `forward` move messages as before: packed only if the stream they are sent on asks.
- Do not pack a message that holds a secret beside text someone else chose: the packed length tells them how much of their text matched it. What is compressed already (images, video, archives) gains nothing.
- A side says it unpacks with a `credit` on stream 0, which is no stream, `bytes` being the codings: the side that was connected to when its mux starts, the side that connected after its first `open` or answer, never as its first frame. A peer that does not know packed messages ignores it, as any credit for a stream it does not hold, and is sent no `packed`: there is nothing to set. A `packed` to a side that has not said it unpacks ends the link.
- The channel under a mux has to take `Limits::largest_frame()` bytes in one message, on both ends. A frame over the limit the channel reports (`Channel::capabilities`) is not sent: the send answers `Failure::Protocol`, the link and the stream stay up, and `frame_over_limit` gives `Error::FrameOverLimit { frame, limit }`. Over `Sealed` the limit it names is the longest message whose record fits the session's. A channel that reports no limit leaves only the failure. A peer that cannot read a frame this side sends ends the link with `Failure::Protocol` and names nothing there: compare its `capabilities().max_receive` with `largest_frame()`. A `Stream` carrying a mux reports its mux's `max_message`.
- A long message is cut into frames of `max_frame`, so another stream's message passes between its parts. Only the first part can be taken back: past that, a link that will not take the rest is lost.
- A stream delivers in order or fails, and never skips. Nothing is ordered across streams. Nothing replays: to survive a drop, reopen with your own cursor in `metadata`. Either side opens streams, whoever connected.
- `Limits::heartbeat` is off by default, and a zero interval or zero misses turns it off too. It loses a link only when nothing at all is heard, so a stream silent for hours is fine. `link_state` says when a link went; what that means is the host's to decide.
- Credit for what was read goes back in one frame once it reaches half the stream's window, or once a reader has found nothing to read for 2 ms (counted across calls, so a reader that polls with short timeouts counts too), so a request and its answer are two frames; Dart and JavaScript give it back at each message, and either kind of receiver works with any sender.
- `Limits::window` is the credit both sides assume at a stream's start (not negotiated), so keep it the same on both. A receiver that wants more on one stream grants it with `Stream::grant`: credit past what was read is already accepted by every sender (Rust, Dart, JavaScript, `agentic-peer`), so no peer needs to change. `max_window` bounds it (below `window` means `window`, so nothing grows by default). `auto_window` (off) grows a stream by itself: while data arrives it sends one `ping` at a time, and a stream that received over two thirds of its window before the `pong` doubles, up to `max_window`; it never shrinks. A grown stream can hold `max_window` unread, so set it to what each stream may cost in memory. Dart and JavaScript have `grant` and `maxWindow` (`stream.window`), not `auto_window`.
- In JavaScript and Dart the setting is `stream.packFrom` (a number or null) and `MuxStream.packFrom` (`int?`). A platform without the codec (a browser without `CompressionStream` or `DecompressionStream`) never says it unpacks, or packs nothing. Packing and unpacking are asynchronous in JavaScript and on the Dart web, and keep each stream's messages in order both ways without holding other streams; natively Dart packs on the calling isolate, inside `send`. A stream closed in order (`done`) while a message is still being packed sends it first.
- What one stream does wrong ends that stream. What no peer may send ends the link.
- A channel whose `receive` answers `Failure::Permission` (what `Sealed::with_check` does) says its peer may no longer be on the link: the mux closes every stream still open with `CloseReason::Revoked` before the link is lost, so the peer reads `StreamEnd::Revoked` and not a lost link. The owner closes the channel afterwards.
- A proof admits a peer to the link and grants no protocol. Deciding who may open what is the caller's: `accept`, then serve, or `close_with(CloseReason::Refused, why)`. `metadata` is kept nowhere, and is not a credential of the link's.

## `cabuya::ask`

One question and a finished answer over a stream, in Rust, JavaScript and Dart. Nothing of it is on the wire: the rules are in `docs/link.md`, "One question, one answer".

```rust
pub struct Limits { pub max_question: usize /*1 MiB*/, pub max_part: usize /*1 MiB*/, pub max_answer: usize /*4 MiB*/, pub timeout: Duration /*30 s*/, pub pack_from: Option<usize> /*None*/ }   // non_exhaustive, Default; Copy
pub fn ask<'c, C: Channel>(mux: &Mux<'c, C>, protocol: &str, metadata: &[u8], question: &[u8], limits: Limits) -> Result<Answer<'c, C>, Error>   // opens, sends the question, finishes
pub struct Answer<'c, C>;   // must_use; dropping it before the answer is whole closes the stream
Answer::next_part(&mut self) -> Result<Option<Vec<u8>>, Error>   // Ok(None) only when the server's finish arrived; an error is answered again after
Answer::read_all(self) -> Result<Vec<Vec<u8>>, Error>            // every remaining part, only of a whole answer
pub struct Answerer<'s>;    // must_use; dropping it without finishing closes the stream, which the asker reads as cut short
Answerer::read(stream: &'s dyn LinkStream, limits: Limits) -> Result<(Vec<u8>, Answerer<'s>), Error>   // the one question and its finish, under max_question and timeout; refuses on failure
Answerer::send(&self, part: &[u8]) -> Result<(), Error>
Answerer::finish(&mut self) -> Result<(), Error>                 // the answer is whole; closes the stream
Answerer::refuse(&mut self, text: &str)                          // before or after parts
Answerer::given_up(&self) -> bool                                // the stream ended before this side finished or refused: asker gone or link lost
Answerer::wait_given_up(&self, timeout: Option<Duration>) -> Result<bool, Failure>       // false on the timeout or once finished
Answerer::poll_given_up(&self, context: &mut Context<'_>) -> Poll<Result<bool, Failure>>
Answerer::given_up_async(&self).await -> Result<bool, Failure>
pub enum Limit { Question(usize), Part(usize), Answer(usize), Time(Duration) }           // non_exhaustive: which one, and its maximum
pub enum Error { Rejected(StreamEnd), CutShort(Option<StreamEnd>), Limit(Limit), BadQuestion, Channel(Failure) }   // non_exhaustive, Display, Error; Rejected is Refused, Superseded or Revoked, with the peer's words
```

- The words in `Error::Rejected` are the peer's: untrusted text.
- The question and each part are one mux message: never empty, at most `mux::Limits::max_message`. A send of an empty one is `Error::Channel(Failure::Protocol)`.
- The asker's time runs from the stream's opening to reading the end. There is no thread of its own: it is checked while the question is sent and at each read, so an `Answer` nobody reads stays open until it is read or dropped. A limit passed closes the stream.
- `Answerer::send` waits `mux::Limits::send_wait` for credit, as `Stream::send` does, then fails with `Error::Channel(Failure::NoProgress)`.
- The `wait_given_up` family answers `Failure::Unsupported` over a `LinkStream` that cannot tell (the trait's default `end_signal`).
- One asker message, no reconnect, no retry, bodies are bytes.
- `Limits::pack_from` packs what this side sends of the call, `mux::Stream::pack_from`'s way: the asker's question (`ask`) or the answering side's parts (`Answerer::read`; `None` leaves what the handler set on the stream). The other side asks for itself. `max_question`, `max_part` and `max_answer` count unpacked bytes.

```rust
let parts = ask(&mux, "echo/1", b"", b"hello", Limits::default())?.read_all()?;
// In a `link` handler, given `stream: &dyn LinkStream`:
let (question, mut reply) = Answerer::read(stream, Limits::default())?;
reply.send(&question)?;
reply.finish()?;
```

JavaScript (`cabuya/ask`; times in milliseconds, bodies `Uint8Array`):

```js
DEFAULT_LIMITS   // { maxQuestion, maxPart, maxAnswer, timeout: 30000 }
ask(mux, protocol, question, { metadata, limits, signal, packFrom }) -> Promise<answer>   // signal: an AbortSignal that gives up
answer.nextPart() -> Promise<Uint8Array | null>   // null only for a whole answer; one read at a time
answer.readAll() -> Promise<Uint8Array[]>
answer.cancel()
for await (const part of answer) {}                // leaving it early gives up
answer(stream, async (question, reply) => {}, { limits, packFrom }) -> Promise   // reads the question, runs the handler, closes the stream
reply.send(part); reply.finish(); reply.refuse(text)   // send and finish are async
reply.givenUp                                      // flag
reply.whenGivenUp                                  // Promise<boolean>: resolves when the stream ends
class AskError extends Error { kind: 'rejected'|'cut-short'|'limit'|'cancelled'|'bad-question'|'channel'; reason; text; limit; maximum }
```

Dart (`package:cabuya/cabuya.dart`):

```dart
const AskLimits({maxQuestion, maxPart, maxAnswer, timeout})
Future<Answer> ask(Mux mux, String protocol, Uint8List question, {Uint8List? metadata, AskLimits limits, int? packFrom})
Future<Uint8List?> Answer.nextPart()      // null only for a whole answer; one read at a time
Future<List<Uint8List>> Answer.readAll()
Stream<Uint8List> Answer.parts            // cancelling the subscription gives up
void Answer.cancel()
Future<T> answer<T>(MuxStream stream, FutureOr<T> Function(Uint8List question, Answerer reply) handler, {AskLimits limits, int? packFrom})
Answerer.send(part); Answerer.finish(); Answerer.refuse(text)
bool Answerer.givenUp; Future<bool> Answerer.whenGivenUp   // `.timeout(...)` for a bounded wait
final class AskError implements Exception { String kind; String? reason, text, limit; Object? maximum, cause; }
```

What carries a mux has to take its longest frame, `maxFrame` and 5 bytes of header: `largestFrame(limits)` from `cabuya/mux`, `MuxLimits.largestFrame` in Dart. A sealed session's limit counts records, so there it is that and what the session's method adds (17 bytes under `webcrypto`; under `noise` up to 38 per 65,518 bytes or part).

Both also have the stream's end alone: `stream.whenEnded` and `MuxStream.whenEnded`, which a `finish` does not complete.

## `cabuya::link`

```rust
pub const LINK_PROTOCOL: &str = "link/1";
pub fn instance() -> &'static str                // random per process
pub struct Accepted { pub peer: String, pub claims: BTreeMap<String, String>, pub protocol: String, pub metadata: Vec<u8> }  // non_exhaustive
pub type Handler = Box<dyn Fn(&dyn LinkStream, &Accepted) + Send + Sync>;
pub fn Services::with(self, protocol: &str, handler: Handler) -> Services   // Default
pub fn Services::offers(&self, protocol: &str) -> bool
pub fn Services::tokens(&self) -> impl Iterator<Item = &str>
pub struct Options { pub limits: Limits, pub recheck: Duration }  // non_exhaustive, Default: a second; at most every 10 ms
pub type Admission = Box<dyn Fn(&PeerRecord, &[u8]) -> Result<(), &'static str> + Send + Sync>;   // asked at open and while running
Services::with_admission(self, protocol: &str, handler: Handler, admission: Admission) -> Self
pub fn serve_with<'c, C: Channel>(channel: &'c C, side: Side, options: Options, first: Option<Vec<u8>>, peer: &str, host: &Host<'_>, opener: impl FnOnce(&Mux<'c, C>) + Send)
pub fn serve_with_terminal<'c, C: Channel>(channel: &'c C, side: Side, options: Options, first: Option<Vec<u8>>, peer: &str, host: &Host<'_>, opener: impl FnOnce(&Mux<'c, C>) + Send, terminal: impl FnOnce())   // serve_with, and terminal() once when the mux is terminal, before the wait for running handlers
pub struct Host<'a> { pub store: &'a dyn PeerStore, pub services: &'a Services, pub events: &'a dyn Events }
pub fn serve<C: Channel>(channel: &C, side: Side, options: Options, first: Option<Vec<u8>>, peer: &str, host: &Host<'_>)   // serve, serve_with: `channel` takes options.limits.largest_frame() bytes
pub struct Capabilities { pub instance: String, pub offers: Vec<String>, pub window: Option<u32>, pub max_frame: Option<usize> }  // non_exhaustive; window and max_frame are the other side's `Limits`, None from an older peer: a host reports a difference in `window`
pub fn capabilities<C: Channel>(mux: &Mux<'_, C>, wait: Duration) -> Result<Capabilities, Failure>
pub struct Prefilled<'a, C>;  // impl Channel; Prefilled::new(channel, first); wake, unwake and can_wake are the channel's
pub struct JoinOptions { pub poll: Duration, pub counts: Option<Arc<JoinCounts>>, pub idle: Option<Duration>, pub lasts: Option<Duration> }  // non_exhaustive, Default: poll 50 ms, the rest off
pub struct JoinCounts;   // Default; a_to_b() and b_to_a(): bytes delivered so far, readable from any thread while the join runs
pub struct Joined { pub a_to_b: u64, pub b_to_a: u64, pub end: JoinEnd }   // non_exhaustive
pub enum JoinEnd { Finished, A(StreamEnd), B(StreamEnd), Idle, Expired }   // non_exhaustive
pub fn join(a: &dyn LinkStream, b: &dyn LinkStream) -> Joined
pub fn join_with(a: &dyn LinkStream, b: &dyn LinkStream, options: &JoinOptions) -> Joined
```

`serve` runs one handler thread per stream, so a slow service holds up nothing, up to `Limits::max_streams` and, for streams the peer has already closed, `Limits::max_ended` more. Every open is decided against `PeerStore::get`, and every running stream again each `recheck`; with none running nothing is asked and the call only waits for the peer. A store error refuses, so nothing fails open. A taken-away grant closes the stream with `CloseReason::Revoked`, whose reason reaches the peer first. Call it after the proof, and close `channel` yourself afterwards.

`join` is for a host that holds two links (a gateway): it moves what one stream's peer sends to the other's, message by message and both ways, on the calling thread and one scoped thread, and returns when both directions have stopped, with both streams closed.

- A message is never split, joined, dropped or repeated, and at most one per direction is held outside the streams' windows, so a reader that stops reading stops the far writer. Idle, it blocks in `receive`, waking each `poll` to look at the other side.
- A peer's `finish` is passed on once what it sent has been delivered, and the other direction goes on; `Finished` is both. A close in order without `finish` is an end, passed on as `CloseReason::Done` after what was sent, so it never reads as a finish.
- Any other end closes the other stream with the same reason and text, and drops what was received and not yet delivered. A lost link closes it `Broken`, with the failure as text. A message the other link cannot carry (over its `max_message`) ends both as `Broken`, named as the stream that could not take it.
- `close_with` on either stream, from any thread, ends the join within `poll`, even while a send waits for credit, and closes the other stream with the same reason; `JoinEnd` then reads as the peer of the closed stream would read it (`Done` as `PeerClosed`).
- `idle` (no message received or delivered; a heartbeat or another stream's frame is not one) and `lasts` (a total from the start) close both with `CloseReason::Revoked` and a text that says which; `JoinEnd::Idle` or `Expired`. No new wire reason. Both off by default.
- When several things have happened by the time it looks, one is named: an end other than an orderly close (the first stream before the second), then `Finished`, then a limit, then an orderly close (first before second).
- It judges nothing and reads nothing: who may be joined to whom is the host's, and nothing is logged. `LinkStream` is `Send + Sync`, so a `&dyn LinkStream` goes to the second thread as it is. A panic in a stream's own methods stops the other direction, closes both `Broken` and goes on. Rust only: Dart and JavaScript have no `join`.
- The host in the middle sees every byte unless the two ends prove each other and encrypt end to end over the joined streams. The protocol name a peer asks for is an address, never a permission: decide it before opening the other stream.

```rust
// A gateway: accept a stream, decide, open the other link's stream, join.
let incoming = near.accept(wait)?.ok_or(Failure::Cancelled)?;
let Some(route) = routes.get(&incoming.protocol).filter(|_| may(&peer, &incoming.protocol)) else {
    incoming.stream.close_with(CloseReason::Refused, "not routed");
    return Ok(());
};
let onward = far.open_with(route, &incoming.metadata)?;
let joined = join(&incoming.stream, &onward);   // blocks until both directions end
```

## `cabuya::peers`

```rust
pub struct PeerRecord { pub peer: String, pub claims: BTreeMap<String, String>, pub grants: BTreeSet<String> }  // non_exhaustive, Default
pub fn PeerRecord::new(peer: &str) -> PeerRecord; pub fn PeerRecord::granting(self, protocol: &str) -> PeerRecord; pub fn PeerRecord::claiming(self, name: &str, value: &str) -> PeerRecord
pub trait PeerStore: Send + Sync { fn get(&self, peer: &str) -> Result<Option<PeerRecord>, Error>; fn put(&self, record: &PeerRecord) -> Result<(), Error>; fn remove(&self, peer: &str) -> Result<(), Error>; }
pub struct MemoryPeers;                              // Default; impl PeerStore
pub fn FilePeers::new(path: impl Into<PathBuf>) -> FilePeers   // impl PeerStore; read on every question, so a grant from another process counts at once
pub enum Event { LinkUp { peer }, LinkDown { peer }, Opened { peer, protocol }, Refused { peer, protocol }, Revoked { peer, protocol } }  // non_exhaustive; no payload, never a token or metadata
pub trait Events: Send + Sync { fn event(&self, event: &Event); }
pub struct NoEvents;                                 // impl Events
```

A host keeps peers in its own registry by implementing `PeerStore`, with no file or prompt involved. `claims` are set by the host and never interpreted here: derive who is speaking from them, not from anything a peer says. Only keys, peers and grants need to survive a restart.

## `cabuya::places` (feature `places`)

```rust
pub struct SeatLimits { pub total: usize, pub of_a_source: usize, pub ipv6_prefix: u8 }   // non_exhaustive, Describe, Default: 16, 4, 64; zero counts as one
pub fn SeatLimits::source(&self, address: IpAddr) -> IpAddr   // whom an address is counted for: IPv4 itself (also written as IPv6), an IPv6 network
pub struct Lobby<S>;    // Clone: the same lobby. S: Clone + Eq is where a connection comes from: an address, a process id
pub fn Lobby::new(limits: SeatLimits) -> Lobby<S>; pub const fn Lobby::limits(&self) -> &SeatLimits
pub fn Lobby::enter(&self, source: S, end: impl FnOnce() + Send + 'static) -> Seat<S>   // always seated; dropped, the seat is free

pub struct PlaceLimits { pub total: usize, pub of_a_peer: usize, pub strangers: usize, pub strangers_of_a_source: usize, pub idle: Option<Duration> }   // non_exhaustive, Describe, Default: 32, 4, 8, 2, None
pub struct Holder<P, S> { pub peer: P, pub known: bool, pub source: S }
pub struct Places<P, S>;   // Clone: the same places
pub fn Places::new(limits: PlaceLimits) -> Places<P, S>; pub const fn Places::limits(&self) -> &PlaceLimits
pub fn Places::enter(&self, holder: Holder<P, S>, end: impl FnOnce() + Send + 'static) -> Option<Place<P, S>>   // None: no room, and nothing was ended
pub fn Places::end_idle(&self) -> Option<Duration>   // ends what stood unused for `idle`; when to ask again, None without `idle`
pub fn Place::set_unused_since(&self, since: impl Fn() -> Option<Instant> + Send + 'static)   // Usage::unused_since of the link's mux
pub fn Place::set_known(&self, known: bool); pub fn Place::is_ended(&self) -> bool   // dropped, the place is free
// SeatLimits and PlaceLimits: non_defaults(&self) -> Vec<coqui_builder::NonDefault>
```

For a listener. A connection that proved nothing takes a seat, and drops it once its peer is proven; the link then takes a place. Neither type touches a channel: `end` is what closes the connection from elsewhere. It is called at most once, on the thread of whoever needs the room and with no lock held, and must not block.

- A full `Lobby` always seats the newcomer. When its source holds `of_a_source` seats, the one of them that waited longest ends; when `total` are taken, the one that waited longest of a source that holds the most.
- Full `Places` refuse the newcomer, unless `idle` is set: then the link unused the longest among those that count for the limit gives way. All limits are decided first, so a refused newcomer ends no link. A peer that is not `known` also counts against `strangers` and `strangers_of_a_source`, so keys made for the purpose take no place of the others.
- Until `set_unused_since` is called a link counts as used: it never gives way and `end_idle` leaves it.
- Whether a link is unused is asked when room is needed, so a stream that is on its way then ends with the link.

```rust
let seat = lobby.enter(lobby.limits().source(address.ip()), end_of(&connection));
let proven = prove(&proof, &channel, wait, session_message)?;
drop(seat);
let holder = Holder { peer: proven.peer, known: true, source: address.ip() };
let Some(place) = places.enter(holder, end_of(&connection)) else { return Ok(channel.close()) };
let sealed = Sealed::new(&channel, proven.session);
serve_with(&sealed, Side::Answered, options, None, &peer, &host, |mux| {
    let usage = mux.usage();
    place.set_unused_since(move || usage.unused_since());
});
```

## `cabuya::auth` (feature `sealed`)

```rust
pub const MAX_PROOF_MESSAGE: usize = 3072;
pub enum Method { WebCrypto, Noise }   // Copy, Eq, Hash, Display, FromStr ("webcrypto" | "noise", exactly); non_exhaustive
pub const Method::DEFAULT: Method;     // Noise: what a new identity gets when nothing names a method
pub const Method::ALL: [Method; 2];
pub const fn Method::name(self) -> &'static str
pub const fn Method::record_length(self, message: usize) -> usize   // the longest record: WebCrypto message + 17; Noise message + 38 per 65,518 bytes or part
pub fn Method::of_key(material: &KeyMaterial) -> Option<Method>

pub enum Identity { WebCrypto(coqui_peer_webcrypto::Identity), Noise(coqui_peer_noise::Identity) }   // Clone, From both; Debug shows method and id; non_exhaustive
pub fn Identity::generate(method: Method) -> Result<Identity, Error>
pub fn Identity::from_secret(method: Method, secret: &[u8; 32]) -> Result<Identity, Error>   // Noise only: the secret is the X25519 private key, so one secret is one id; WebCrypto is Error::Identity; Rust only, the bindings have none; the secret must be random bytes, never a password
// S: Storage + ?Sized (coqui_peer::storage)
pub fn Identity::read(storage: &S, name: &str) -> Result<Option<Identity>, Error>   // the key's type is its method; None: no record; never makes one
pub fn Identity::create(&self, storage: &S, name: &str) -> Result<bool, Error>      // Access::OwnerOnly; false, changing nothing, when a record is there
pub fn Identity::open_or_create(storage: &S, name: &str, method: Method) -> Result<Identity, Error>   // of concurrent callers one creates it, all get it; a key of another method there is refused, never replaced
pub fn Identity::of_method(self, method: Method) -> Result<Identity, Error>
pub const fn Identity::method(&self) -> Method
pub fn Identity::peer_id(&self) -> PeerId
pub fn Identity::key_material(&self) -> KeyMaterial

pub enum Trust { Pinned(BTreeSet<PeerId>), Store(TrustStore), Asked(Arc<Asking>) }   // Clone; Trust::pinned(ids), Trust::asked(f); non_exhaustive
pub type Asking = dyn Fn(&KeyMaterial, bool, Option<SocketAddr>) -> bool + Send + Sync;   // the proven key, whether this side answered, the connection's source; true admits
pub enum Proof { WebCrypto(WebCrypto), Noise(Noise) }            // Clone, From both; impl coqui_peer::Method: Handshake = ProofHandshake, Output = Session, Error = ProofError
pub fn Proof::builder(identity: Identity) -> ProofBuilder        // identity's method, neither role yet
pub fn Proof::handed(identity: Identity, peer: PeerId) -> Result<Proof, Error>   // both roles admit exactly `peer`: two programs handed secrets (`Identity::from_secret`) and each other's id; another key is refused as Error::Proof; `peer` equal to the identity's own id is Error::Proof; session keys stay fresh per handshake
impl ProofBuilder {                                              // Debug, not Clone; must_use
    pub fn responders(self, trust: Trust) -> ProofBuilder          // whom prove_out admits
    pub fn initiators(self, trust: Trust) -> ProofBuilder          // whom prove admits
    pub fn key_limit(self, bytes: u64) -> ProofBuilder             // WebCrypto's session limit, Noise's key limit; 2^38 by default, no floor
    pub fn rekey(self, rekey: bool) -> ProofBuilder                // Noise: on by default; WebCrypto refuses true at build, having no key change
    pub fn max_message(self, bytes: usize) -> ProofBuilder         // WebCrypto's handshake message limit; refused at build under Noise, whose messages have fixed lengths
    pub fn build(self) -> Result<Proof, Error>                     // Error::Proof for a setting the method does not have
}
pub const fn Proof::method(&self) -> Method
pub fn Proof::peer_id(&self) -> PeerId
pub fn Proof::non_defaults(&self) -> Vec<NonDefault>             // coqui_builder::NonDefault: value and default are Shown (prints `bool(false)`, `Duration(5s)`)
pub enum Session { WebCrypto(..), Noise(..) }                    // From both; method(), id(), export(label, out)
pub enum ProofError { WebCrypto(..), Noise(..) }                 // the method's own error

pub fn prove<M: coqui_peer::Method, C: Channel>(method: &M, channel: &C, limit: Duration, session_message: usize) -> Result<Established<<M::Handshake as Handshake>::Output>, Error>
pub fn prove_out<M: coqui_peer::Method, C: Channel>(method: &M, channel: &C, limit: Duration, session_message: usize) -> Result<Established<<M::Handshake as Handshake>::Output>, Error>
pub struct Sealed<'a, C>;   // impl Channel
pub fn Sealed::new(channel: &'a C, session: impl Into<Session>) -> Sealed<'a, C>   // a session of either method
pub fn Sealed::owning(channel: C, session: impl Into<Session>) -> Sealed<'static, C>   // owns it; a drop sends no close record, `close` does and closes it
pub const fn Sealed::method(&self) -> Method
pub fn Sealed::with_check(self, allowed: impl Fn() -> bool + Send + Sync + 'a) -> Sealed<'a, C>   // a check that cannot tell must say no; a failed check answers `Permission` from `receive` once with the channel still open, so a mux tells each stream `Revoked`, and closes it on the next call
pub const fn Sealed::with_check_every(self, recheck: Duration) -> Sealed<'a, C>                    // a second unless set; a waiting receive asks at most every 20 ms
```

`Trust::Asked` leaves the decision to the host, under either method: the closure runs once per handshake, only for a key whose proof held, and records nothing itself, so a host keeps its own accepted list and queues a proven stranger in the closure. `prove` passes `None` as the source.

An endpoint proves by one method, chosen when it is built: nothing on the wire names it and nothing negotiates it. A peer of the other method fails the handshake; the responder's `Error::OtherMethod` names both methods, from the shape of the first message (WebCrypto's is JSON, Noise's 32 bytes), and the side that connected sees only the connection end, as `Error::Channel`. A peer id is the hash of a key of one type, so only its own method proves it: store the method with the id, and never fall back on a failure.

Where an identity and a `TrustStore` are kept is the application's choice: records of its own `coqui_peer::storage::Storage` (a table, a key store), of `Memory`, or files with `Folder`, from coqui-peer's feature `folder`, which the library does not turn on. An identity's record is its PKCS#8 PEM text. A storage's own error arrives unchanged, kind and text, in `Error::Io`; a record that is a key of neither method is `Error::Identity`, never quoted.

```rust
let identity = Identity::open_or_create(&storage, "identity", Method::DEFAULT)?;   // the application's Storage
let (folder, name) = Folder::of_file(path)?;                                       // a key file a user names
let identity = Identity::read(&folder, &name)?;                                    // `folder.owner_only()` refuses one others have any access to
```

`prove` answers and `prove_out` connects, within `limit`, refusing a message over 3072 bytes, and set the channel's limit to `session_message` (the established session's message limit, not the proof's own 3072-byte bound) before the proof's last message goes out: size it with `Method::record_length`. It counts records, so under a mux it is at least `method.record_length(limits.largest_frame())` (`Proof::method`); 64 KiB is too small for the default `max_frame`. `Sealed::set_max_message(n)` sets the channel's to its method's `record_length(n)`, and `Sealed::capabilities` answers the channel's limits as the longest messages whose records fit them. `Sealed::send` answers `Failure::Protocol`, before sealing, for a message whose `record_length` is over what the channel beneath reports, so the link goes on. `Sealed` passes `wake`, `unwake` and `can_wake` to the channel beneath (a mux over it then waits without limit and closes at once), and asks its check while a `receive` waits, whatever its timeout. A record kept while the reader sleeps wakes the channel beneath so that the reader delivers it, which no caller of `receive` sees; so wake the `Sealed`, not the channel under it, to end a `receive`. Its `send_timeout` waits up to its timeout for room for a record kept from before (`Failure::Timeout`: this message not taken); a message once sealed is kept, as with `send`. Under Noise that is the worst case at any key limit the sender runs: 19 bytes per part of 65,518 bytes, and 19 more per part for a change of key in front of it (9,766 at 16 MiB), since a receiver cannot know the sender's limit.

## `cabuya::pairing` (feature `sealed`)

```rust
pub fn desk() -> Result<PairingDesk, Error>   // PIN runs only, coqui-peer's defaults
pub fn desk_with(options: PairingOptions, limits: DeskLimits) -> Result<PairingDesk, Error>   // PIN lifetime, attempts, alphabet, pending bounds; invitation and device stay off
pub fn respond<C: Channel>(channel: &C, identity: &Identity, store: &TrustStore, desk: &PairingDesk, source: Option<SocketAddr>, limit: Duration) -> Result<Paired, Error>
pub fn join<C: Channel>(channel: &C, identity: &Identity, pin: Pin, store: &TrustStore, limit: Duration) -> Result<Paired, Error>
pub const MARKER: &[u8];                  // what a joiner sends first on a listener that also takes proofs: not 32 bytes (Noise's first message), not JSON (WebCrypto's)
pub fn starts_pairing(first_message: &[u8]) -> bool   // first_message == MARKER
pub fn join_shared<C: Channel>(channel: &C, identity: &Identity, pin: Pin, store: &TrustStore, limit: Duration) -> Result<Paired, Error>   // MARKER, then join
pub struct PairingHost<'a> { pub identity: &'a Identity, pub store: &'a TrustStore, pub desk: &'a PairingDesk }   // Clone, Copy
pub enum Answered<T> { Paired(Paired), Proven(Established<T>) }   // non_exhaustive
pub struct Unanswered { pub pairing: bool, pub error: Error }   // non_exhaustive, Display, Error: pairing is true when the joiner sent MARKER, so a refusal of a pairing is never read as a failed proof
pub fn answer<M: coqui_peer::Method, C: Channel>(channel: &C, method: &M, session_message: usize, pairing: Option<PairingHost<'_>>, source: Option<SocketAddr>, limit: Duration) -> Result<Answered<..>, Unanswered>   // reads the first message: MARKER runs respond (None: the joiner is sent away unanswered), anything else prove(method, ..) with that message kept; limit bounds both
pub type Job<T> = Box<dyn FnOnce() -> Result<T, String> + Send>   // one accepted connection, paired on a thread of its own
pub struct Waiting { pub timeout: Duration, pub max_runs: usize, pub cancelled: Option<Arc<AtomicBool>> }   // non_exhaustive, Default: ten minutes, 16 runs at once, no cancel flag
pub enum Ended { Cancelled, TimedOut, PinSpent, Accept(String) }   // non_exhaustive, Display, Error
pub fn wait_for_pairing<T: Send + 'static>(desk: &PairingDesk, waiting: &Waiting, accept: impl FnMut() -> Result<Option<Job<T>>, String>, failed: impl FnMut(&str)) -> Result<T, Ended>   // the responder's loop
```

`wait_for_pairing` is the loop a listener runs after `desk.show_pin()`: `accept` returns `Ok(None)` within a moment when nothing came (the loop checks the clock and `cancelled` between calls) and `Err` to end the wait; each `Job` (normally `respond`, then whatever else the caller does with the paired key, its value is what the wait returns) runs on a thread of its own, so a connection that says nothing costs neither the PIN nor the wait; a job past `max_runs` is dropped unrun; `failed` hears each failed job's text and the wait goes on while the desk still shows a PIN, else `Ended::PinSpent`. It does not clear the PIN (`desk.clear_pin()`), and jobs still running when it returns go on to their ends.

A pairing and a proof begin with the same handshake message under both methods, so one listener tells them apart only by `MARKER`, sent first by `join_shared`; an unmarked `join` is for a listener that only pairs. A desk with no PIN shown refuses a joiner as one with none shown, and a wrong guess burns the PIN. PIN pairing over any channel in binary frames, with the PIN shown by the responder, by `identity`'s method: a joiner of the other method fails the handshake, and the responder's error names it. The key stored names its method, so the two then connect by it. A refusal's error says which: a wrong PIN, an expired one, a mode not offered. Under Noise, a joiner that proves itself and then says nothing is sent away as expired within `limit`, or Noise's own minute if that is sooner.

## `cabuya::forward` (feature `forward`)

`tcp/1`: one TCP connection per stream, in either direction. The widest capability there is, so a peer needs `tcp/1` and a grant `tcp/1:RULE` that matches the target: a token naming one target (an exact rule, as before) or a `Rule` pattern the operator wrote. A refusal happens before anything connects, and removing either grant ends running streams within `Options::recheck`.

```rust
pub const TCP_PROTOCOL: &str = "tcp/1";
pub struct BadTarget;                                 // the error of Target's FromStr; Display, Error
pub struct Target;                                    // FromStr, Display: HOST:PORT in one spelling; "localhost:80" is not "127.0.0.1:80"
Target::connect_within(&self, timeout: Duration) -> io::Result<TcpStream>   // each resolved address up to `timeout`; Err for zero
pub struct BadRule;                                   // the error of Rule's FromStr; Display, Error
pub struct Rule;                                      // Clone, Eq, Hash, FromStr, Display, From<&Target>: HOST:PORT, HOST = name | *.suffix | * | address | CIDR (IPv6 in brackets), PORT = N | A-B | *
Rule::matches(&self, target: &Target) -> bool         // nothing resolves: an address/network rule matches address targets only, a name rule name targets only, * both
Rule::grant_token(&self) -> String                    // "tcp/1:RULE"
Rule::from_grant_token(token: &str) -> Option<Rule>   // a target's token is that target's rule
pub fn grant_rule(record: PeerRecord, rule: &Rule) -> PeerRecord
pub struct Options { pub connect_timeout: Duration /*10 s*/, pub chunk: usize /*16 KiB*/, pub stalled: Duration /*30 s*/, pub idle_min: Duration /*1 ms*/, pub idle_max: Duration /*10 ms*/, pub watch: Duration /*50 ms*/, pub listen_poll: Duration /*50 ms*/ }   // non_exhaustive, Default = what pump, listen and serving use
Options::validate(&self) -> Result<(), BadOptions>    // zero durations or chunk, and idle_max < idle_min, are refused; nothing else is limited
pub struct BadOptions;                                // Display names the option; Error
pub fn serving_with(services: Services, options: Options) -> Result<Services, BadOptions>
pub fn pump_with<S: LinkStream + ?Sized>(stream: &S, connection: &TcpStream, options: &Options)   // invalid options refuse the stream
pub fn listen_with<C: Channel>(mux: &Mux<'_, C>, listener: &TcpListener, target: &Target, options: &Options) -> io::Result<()>   // InvalidInput for invalid options
Target::grant_token(&self) -> String                  // "tcp/1:HOST:PORT"
Target::from_grant_token(token: &str) -> Option<Target>
pub fn grant(record: PeerRecord, target: &Target) -> PeerRecord
pub fn serving(services: Services) -> Services        // adds tcp/1
pub fn connect<'c, C: Channel>(mux: &Mux<'c, C>, target: &Target) -> Result<Stream<'c, C>, Failure>
pub fn pump<S: LinkStream + ?Sized>(stream: &S, connection: &TcpStream)   // until both directions end; FIN maps to finish
pub fn listen<C: Channel>(mux: &Mux<'_, C>, listener: &TcpListener, target: &Target) -> io::Result<()>   // until the link ends
pub fn is_loopback(address: IpAddr) -> bool
```

A stream ended any way but in order resets the connection, so a cut-short transfer does not read as finished. `Sealed::send` answering `NoProgress` means that message was not taken: send it again.

Gotchas: whoever can connect to a `listen`er gets what this peer was granted, so bind it to loopback. `Limits::max_message` has to allow 16 KiB. A name is resolved by the side connecting, each time, so a grant on a name trusts that name's DNS.

## `cabuya::address` (feature `tcp`, `pipe`, `websocket`, `webtransport`, `serial` or `stdio`)

```rust
#[non_exhaustive] pub enum Carrier { Tcp, Pipe, WebSocket, WebTransport, Serial, Stdio }   // Copy, Ord, Hash, Display (its feature's name)
pub const Carrier::ALL: [Carrier; 6]; pub fn Carrier::of_scheme(scheme: &str) -> Option<Carrier>; pub const fn Carrier::is_built(self) -> bool; pub const fn Carrier::name(self) -> &'static str
pub struct Carriers;    // Copy; Default: every carrier but Serial and Stdio
pub const Carriers::NONE; pub fn Carriers::of(impl IntoIterator<Item = Carrier>) -> Carriers; pub const fn Carriers::and(self, Carrier) -> Carriers; pub const fn Carriers::has(self, Carrier) -> bool

pub struct Address;     // Clone, Eq, FromStr, Display; Display and Debug hide a command's arguments and a query
pub fn Address::parse(text: &str) -> Result<Address, AddressError>   // resolves and opens nothing
pub const fn Address::carrier(&self) -> Carrier; pub fn Address::as_str_with_secrets(&self) -> &str
pub const fn Address::place(&self) -> &Place; pub fn Address::pipe_name(&self, sockets: Option<&Path>) -> Result<PipeName, OpenError> /* pipe */
#[non_exhaustive] pub enum Place { Tcp { host: String, port: u16 }, PipeNamed(String), PipeAt(String), WebSocket(Url), WebTransport(Url), Serial { device: String, options: SerialOptions }, Command(Vec<String>) }   // each behind its carrier's feature; Debug hides a command's arguments and a query, the fields do not
pub fn split_command(line: &str) -> Result<Vec<String>, CommandError>   // stdio; the split of `stdio://`
#[non_exhaustive] pub enum AddressError { NoScheme, UnknownScheme(String), NotBuilt(Carrier), Malformed(String), Credentials, NoPort, Extra(&'static str), Serial(SerialError), Command(CommandError) }   // quotes at most the scheme

pub const UNPROVEN_MESSAGE: usize = 3072;
#[non_exhaustive] pub struct ChannelLimits { pub max_message: usize, pub read_ahead: usize, pub queued_bytes: usize, pub send: Duration, pub tcp_send_buffer: Option<usize>, pub tcp_receive_buffer: Option<usize> }   // Copy, Describe, Default: 3072, 1, 1 MiB, 10 s, None, None; non_defaults()
#[non_exhaustive] pub struct Opening { pub carriers: Carriers, pub within: Duration /* 10 s, for all of it */, pub limits: ChannelLimits, pub sockets: Option<PathBuf>, pub same_user: bool, pub trust: ServerTrust /* web */, pub mtu: Mtu /* webtransport */, pub fallback: Option<Address> /* both web carriers */ }   // Clone, Default
pub fn open(address: &Address, opening: &Opening) -> Result<Box<dyn Channel>, OpenError>   // the other end has proved NOTHING
pub fn reach(address: &Address, opening: &Opening) -> Result<Reached, OpenError>; #[non_exhaustive] pub struct Reached { pub channel: Box<dyn Channel>, pub at: Option<SocketAddr>, pub program: Option<OsIdentity> /* pipe */ }   // open, and who answered: `at` over TCP alone
pub fn own_streams(limits: &ChannelLimits) -> io::Result<Box<dyn Channel>>   // this process's own standard streams, for a program opened as stdio://
#[non_exhaustive] pub enum OpenError { NotTaken(Carrier), Unresolved(String), Settings(String), OtherUser, Failed(Vec<Tried>) }; pub fn OpenError::failure(&self) -> Failure
#[non_exhaustive] pub struct Tried { pub at: String, pub failure: Failure, pub why: String }

// with `sealed`
#[non_exhaustive] pub struct Proving { pub within: Duration /* 15 s */, pub session_message: usize, pub read_ahead: usize /* 16 */ }; pub const fn Proving::new(session_message: usize) -> Proving
pub fn connect(address: &Address, opening: &Opening, proof: &Proof, proving: &Proving) -> Result<Connected, ConnectError>
#[non_exhaustive] pub struct Connected { pub channel: Box<dyn Channel>, pub session: Session, pub peer: PeerId, pub at: Option<SocketAddr> /* as Reached::at */ }   // then Sealed::new(&channel, session) or Sealed::owning(channel, session)
#[non_exhaustive] pub enum ConnectError { NoTrust(Error), Open(OpenError), Proof(Error) }

// with `tcp`, `pipe`, `websocket`, `webtransport` or `serial`
#[non_exhaustive] pub struct Listening { pub carriers: Carriers, pub limits: ChannelLimits, pub sockets: Option<PathBuf>, pub socket_mode: Option<u32>, pub socket_group: Option<SocketGroup> /* pipe; Unix */, pub shared_folder: bool /* Unix */, pub remote_clients: bool, pub security_descriptor: Option<String> /* Windows, SDDL */, pub origins: Origins, pub certificate: Option<(PathBuf, PathBuf)>, pub made: MadeSettings /* webtransport */, pub mtu: Mtu /* webtransport */, pub poll: Duration /* 20 ms, not zero */, pub reopen: Duration /* serial; 250 ms */, pub absent_line: bool /* serial: wait for one that is not there yet */, pub told: Told }   // Clone, Default
#[non_exhaustive] pub enum Origins { None /* default */, These(Vec<String>), Any }
#[non_exhaustive] pub struct MadeSettings { pub keep: Option<(Arc<dyn Storage>, String)> /* coqui_peer::storage; the record's name */, pub valid_for: Duration /* 13 days */, pub backdate: Duration /* 1 h */ }   // Clone, Debug (shows no key), Default
pub fn Listener::bind(address: &Address, listening: &Listening) -> Result<Listener, ListenError>; pub const fn Listener::address(&self) -> &Address; pub fn Listener::certificate_hash(&self) -> Option<String>
pub fn Listener::accept(&self, wait: Duration) -> io::Result<Option<Arrival>>   // before the carrier's handshake; Err ends the listener
pub const fn Arrival::source(&self) -> Option<SocketAddr>; pub const fn Arrival::program(&self) -> Option<&OsIdentity> /* pipe */; pub fn Arrival::open(self) -> Result<Box<dyn Channel>, Failure>   // Cancelled once its Ender ended it
pub fn Arrival::ender(&self) -> Ender; pub fn Ender::end(&self)   // Ender: Clone. Ends the connection from any thread, before, during or after open; does not wait
#[non_exhaustive] pub enum ListenError { NotTaken(Carrier), OneEnd(Carrier), Settings(String), Bind(String) }
#[non_exhaustive] pub enum ListenEvent { NotTaken(String), OutOfResources(String), CertificateRenewed(String), CertificateNotMade(String), LineLost(String) /* not opened for 1 s; told once until it opens again */ }; pub fn Told::new(impl Fn(&ListenEvent) + Send + Sync + 'static) -> Told   // Default: nobody

// with `websocket` or `webtransport`
#[non_exhaustive] pub struct ServerTrust { pub roots: Vec<PathBuf>, pub pins: Vec<PeerId>, pub clock_skew: Duration }; pub fn ServerTrust::pin(&mut self, text: &str) -> Result<(), PinError>
// with `serial`
#[non_exhaustive] pub struct SerialOptions { pub baud: Option<u32>, pub data_bits, pub parity, pub stop_bits, pub flow_control }; pub fn SerialOptions::set(&mut self, key: &str, value: &str) -> Result<(), SerialError>; pub fn SerialOptions::or(self, fallback: Self) -> Self
```

`tcp://HOST:PORT`, `pipe://NAME`, `pipe:///PATH` and `unix:///PATH`, `ws://` and `wss://HOST[:PORT][/PATH]`, `webtransport://HOST:PORT[/PATH]`, `serial://PORT?baud=115200` (and `data_bits`, `parity`, `stop_bits`, `flow_control`), `stdio://PROGRAM ARGUMENT…` (quotes group, nothing is an escape, no shell). None takes a user or a password.

- `open` proves nothing: run a proof before anything else crosses, or use `connect`, which needs a proof that says whom it admits (`ProofBuilder::responders`) and refuses one that does not before it opens anything. Until then a channel takes messages of `UNPROVEN_MESSAGE` bytes, one read ahead; a host that opens a channel itself raises both once the peer is proven.
- `serial` opens a device and `stdio` starts a program, so an address that came from elsewhere reaches neither unless `carriers` names them. The check comes before any name is resolved.
- `pipe://NAME` on Unix is looked up in `sockets`, which the caller gives: nothing is read from the environment. Without it a name is `Settings`. A `socket_group` on Windows and a `security_descriptor` on Unix are refused, not left out. On Unix a socket in a folder that others can write to is refused unless `shared_folder`.
- Streams of bytes (TCP, pipe, `stdio`) carry each message after its length, `u32` big-endian; a serial line uses COBS with a check of each frame.
- Listening on a serial line opens it, and only when `carriers` names `Serial`. Nobody arrives there: `accept` hands its channel over once, at once, and again when that arrival and its channel are dropped, so silence on it is no failure and a time limit for the unproven does not suit it. A line that has not opened for a second is `LineLost`, whatever `wait` is, and the listener tries on. It rests for `reopen` (zero meaning the next look, `poll` later) after its last channel is dropped, and between two tries: opening discards what the last peer still sent, and what the next one sends before it is lost. `stdio` is `ListenError::OneEnd`.
- A page of a browser is let in only from an origin that `origins` lists. A program sends none and is not asked.
- `webtransport` without `certificate` makes its own and callers pin its hash. Give `made.keep` a storage and a record's name (`Some((Arc::new(storage), "certificate.pem".to_owned()))`; for a file, the two that `Folder::of_file(path)?` gives, with coqui-peer's `folder`), or the hash changes at every start; it changes anyway when `valid_for / 2` is left of the certificate by its own dates, and `Told` hears the new one. A record that is no certificate is written over. A storage that fails is `ListenError::Settings` from `bind`, and `CertificateNotMade` when renewing, where the old certificate goes on.
- `accept` returns before a TLS or WebSocket handshake: call `Arrival::open` on the connection's own thread. One connection that fails, and running out of descriptors, go to `Told` and the listener goes on. Over a WebSocket and WebTransport a listener that failed cannot be told from one bad connection: `accept` answers no error, and `NotTaken` comes again and again.
- A silent caller holds a thread and a socket until the handshake's limit. Give `Lobby::enter` the `end` of its `Ender`: `let ender = arrival.ender(); lobby.enter(source, move || ender.end())`.
- A `ws`, `wss` or `webtransport` listener serves every path, so an address to listen on has neither a path nor a query (`ListenError::Settings`).

## The `cabuya` program (feature `cli`)

`cargo install --git https://github.com/Boriken-Dev/cabuya --features cli`; the binary adds no library item. Global options: `--home DIR` (else `CABUYA_HOME`, else `%APPDATA%\cabuya` on Windows, `$XDG_CONFIG_HOME/cabuya` or `~/.config/cabuya`), `--method noise|webcrypto` (only for an identity that does not exist yet), `--grants FILE` (for `serve`, `pair`, `grant` and `revoke`; default `grants.json` in the folder). The folder holds `identity`, `served/` and `dialed/` (coqui-peer trust stores, each a `Folder` at its `peers/`), `grants.json` (`FilePeers`) and `hosts.json`.

```text
cabuya id                                           # prints "<peer id> <method>"; creates the identity
cabuya pair [--listen ADDR=tcp://0.0.0.0:7710] [--grant TOKEN]...    # prints listening/certificate (webtransport)/peer/pin lines, pairs one joiner, "paired <id>", exits 0
cabuya pair --join ADDR --name NAME [--pin PIN] [--at SERVE_ADDR] [--certificate HASH]   # no --pin: one line of stdin; prints "paired NAME <host id>", "this-peer <id>"
cabuya serve [--listen ADDR=tcp://0.0.0.0:7711] [--pair [--grant TOKEN]...]   # runs until stopped; events and refusals on stderr
cabuya grant PEER TOKEN...      # TOKEN: a protocol, or tcp/1:HOST:PORT (a Rule); the latter also grants tcp/1
cabuya revoke PEER [TOKEN...]   # no TOKEN: drops the peer's record and its key
cabuya connect HOST (TARGET | --stream PROTOCOL [--metadata TEXT])   # one stream on stdin/stdout; an ssh ProxyCommand
cabuya forward HOST --local [ADDR:]PORT=TARGET ...                   # prints "listening ADDR TARGET"; ends when the link does
cabuya hosts | cabuya forget NAME
```

An `ADDR` is one of [`address`](#cabuyaaddress), every carrier in it, or `HOST:PORT` for TCP; `pipe://NAME` on Unix is a socket in the folder's `sockets/`. `serial` and `stdio` are dialed only. `--certificate` pins what a `webtransport` or `wss` listener presents, and `hosts.json` keeps it. `serve` lets no page of a browser in and has no option for a certificate of its own, so it does not listen on `wss`.

Gotchas: a link is proved with the pinned key of the named host (`dialed/`), so a host that presents another key is refused. A proved channel takes the record of a full mux frame (`Limits::default().largest_frame()`). `serve` re-reads the grants file on every question and re-checks running streams each second, and a revoked key ends them (`Revoked`). A PIN lasts ten minutes and one attempt. Exit codes: 0 done, 2 any failure with its reason on stderr. One identity has one method, so a host of the other method needs another `--home`. The program does not reconnect. `serve` holds 16 connections that proved nothing, 4 from one address (`places::SeatLimits`), where a newcomer ends one that waited, and 64 links, 16 of one peer, where one more is refused.

## Errors

`cabuya::Error` (`#[non_exhaustive]`): `Channel(Failure)`, `Proof(String)`, `Identity(String)`, `Io(std::io::Error)` (the storage of an identity failed: its own error, unchanged), `FrameOverLimit { frame: usize, limit: usize }` (see `Mux::frame_over_limit`) and, with `sealed`, `OtherMethod { peer: Method, ours: Method }` (a responder seeing the other method's first message: report it as a method mismatch, never as a key to accept). A message never quotes a key's record.

## Gotchas

- A consumer's debug or test build encrypts many times slower than a release one: with `sealed`, its own workspace sets `opt-level = 3` for the cipher crates. The README's Installation has the lines to copy.
- A frame adds 5 bytes, so the link's own limit has to be at least `max_frame + 5` (`Limits::largest_frame()`), and a sealed session's at least the record of it. `Mux` blocks a thread: on Tokio, run it on `spawn_blocking`.
- A browser takes a self-signed certificate only for WebTransport with `serverCertificateHashes`.
- In a `Folder` a key file's permissions are set only on Unix; elsewhere it takes its directory's. Only `Folder::owner_only` checks them on reading, and the `cabuya` program does not ask for it.
- A link of `cabuya` and one of `agentic-peer` talk to each other: the protocol names (`link/1`, `tcp/1`) and the bytes of every frame both have are the same. Only `cabuya` packs messages: an `agentic-peer` ignores what `cabuya` says it unpacks and is sent plain ones.
