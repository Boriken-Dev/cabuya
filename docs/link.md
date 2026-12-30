# The link

A link is one proven, sealed connection between two peers, carrying named streams. This page is the wire, so any language can implement it. `vectors/mux.json` holds the frames as data, and every implementation runs them.

## Layers

| Layer | What it does | Where |
| --- | --- | --- |
| Transport | WebTransport or WebSocket: a channel a browser can open | `coqui-transport` channels; `coqui-transport-web` carries WebTransport and WebSocket |
| Proof | shows who holds a key, and seals every message after that with keys from the proof | a method of `coqui-peer` |
| Streams | this page | `cabuya` |
| Capabilities | any protocol, each its own messages | each protocol's own library |

A stream carries a protocol's messages unchanged. The link adds proof and streams, never a dialect.

## The proof's method

The proof is one of two methods, chosen per endpoint and never negotiated on a connection: [`noise`](https://github.com/Boriken-Dev/coqui-peer-noise), `Noise_XX_25519_AESGCM_SHA256` with PIN pairing in the browser, or [`webcrypto`](https://github.com/Boriken-Dev/coqui-peer-webcrypto), P-256, for a browser whose WebCrypto has no X25519. Nothing on the wire says which: a peer running the other method fails the handshake, and nothing falls back. A peer id is the hash of a key of one type, so it can be proved only by its own method, and a client that stores the method with the id cannot be talked into the other.

An identity is a key of one method, and is never used by the other. A new one is `noise`'s unless another is named; one that exists keeps its method, so a `webcrypto` peer paired before stays paired until a person moves it: a new `noise` identity, then pairing again, since a peer id names a key of one type. 
Each record of a session is longer than its message by what its method adds: 17 bytes under `webcrypto`; under `noise` 19 bytes for every 65,518 bytes of message or part of it, so 19 up to 65,518 and 4,883 at 16 MiB. A transport's frame limit is set from that length, never from the message's.

Under the streams, the message a record holds is one frame: at most one part of a stream's message and 5 bytes of header, so 65,541 bytes with the default 64 KiB part. Both ends' limits have to take the record of that, not of 64 KiB. Rust, JavaScript and Dart give the number (`Limits::largest_frame`, `largestFrame`, `MuxLimits.largestFrame`).

## Frames

Each message on the link is one frame:

| Bytes | Field |
| --- | --- |
| 1 | kind |
| 4 | stream id, little-endian |
| rest | body |

| Kind | Name | Body |
| --- | --- | --- |
| 0 | open | one byte, the token's length; a protocol token; metadata, the rest |
| 1 | data | the last or only part of a message, never empty |
| 2 | credit | a little-endian `u32`, never zero: bytes read; on stream 0, which is no stream, the codings this side unpacks (below) |
| 3 | close | one byte: 0 done, 1 refused, 2 broken, 3 superseded, 4 revoked; then a reason in UTF-8, at most 256 bytes, possibly empty |
| 4 | ping | none, on stream 0 |
| 5 | pong | none, on stream 0 |
| 6 | more | a part of a message, with more to come, never empty |
| 7 | finish | none: this side will send nothing more on the stream, and still reads |
| 8 | packed | the last or only part of a packed message, never empty (below) |

A receiver MUST treat anything else as a peer not speaking this, and end the link.

A **protocol token** is printable ASCII with no space, comma or equals sign, at most 64 bytes, so it can go in a DNS-SD record as it is: `files/1`, `rpc/1`, `tcp/1`, `dev.example.app/tether`. Tokens are open: a program may use its own, under a domain it controls, and a client ignores one it does not know.

## Streams

The side that connected uses odd ids and the other even ones, so the two never choose the same id. Ids only go up, so a stream that has ended cannot be opened again. An `open` with an id from the wrong side's range, or one not above the last, ends the link, so a sender puts its `open` frames on the link in the order it chose their ids, whatever threads open at once. Ids may skip: an `open` that could not be sent leaves a gap.

Either side may open a stream, whoever connected. The other either serves it or answers `close` with `refused`, because nobody serves that protocol there or this peer may not open it. A proof admits a peer to the link, and being admitted to the link grants no protocol.

**Metadata** on an `open` is opaque to the link, and for the side accepting it: a token, a session key, a resume cursor. It goes with one stream and is kept nowhere, so what rotates or belongs to one conversation stays out of the link's credentials.

A message may be cut into `more` frames and a last `data`, 64 KiB each by default, so a long one cannot hold other streams up for as long as it takes, and an interrupt passes between two parts of someone else's message. The parts of one message arrive in order, and only a whole message is delivered.

`finish` is half a close: a request answered on the same stream sends it after the request. The peer's reader then sees the end after what was sent, which tells a finished message from a truncated one, and it may go on answering. `data` or `more` after `finish` breaks the stream, and so does a `finish` in the middle of a message, after a `more` and before its `data`. `close` ends both directions.

A reader gets the same end of stream from a peer that sent `finish` and from a stream or link closed in order with no `finish`, so an implementation exposes whether `finish` arrived (`finished_by_peer`, `finishedByPeer`). A protocol that needs the whole of a message tells them apart: a close without `finish` may have cut the message short.

## Packed messages

A long message may cross the link packed with raw deflate (RFC 1951). The streams are where this is done: the records below them are sealed, and sealed bytes do not shrink.

**A `credit` on stream 0 says what a side unpacks.** No stream has id 0, so its number counts no bytes: it is a set of codings, one bit each, bit 0 raw deflate, and a receiver ignores the bits it does not know. It is never zero, as in any `credit`, so a side that unpacks nothing sends none. A side that unpacks sends it once, early, and a later one replaces the one before. The side that was connected to sends it when its mux starts. The side that connected never sends it as its first frame, by which a host tells a mux (below): it sends it right after its first `open`, or with its first answer to anything when it has opened nothing. A peer that does not know packed messages ignores this `credit`, as it ignores one for any stream it does not hold, and is sent no `packed`, so both kinds of peer can meet.

**A `packed` frame ends a message as `data` does**, and the parts of that message together, its `more` frames and the `packed`, are the message's own length, a `u32`, little-endian, and then the message in raw deflate. Each message is packed by itself: nothing is kept from one to the next. A side sends `packed` only once its peer has said it unpacks raw deflate, and waits for nothing: what it sends before then is plain. A `packed` that reaches a side that has not said it unpacks ends the link.

**The receiver keeps it packed until it is read.** The window and the credit count the bytes that crossed the link, the length's four among them, so a full window of packed messages nobody reads takes a window of memory, not what it unpacks to. It is unpacked when the application takes it. Fewer than five bytes, a length of 0 or a length over the receiver's largest message breaks the stream before anything is unpacked. Unpacking stops as soon as more than the length has come out, and the stream is broken (`close`, `broken`) unless exactly that many bytes came out; the other streams go on. The parts as they cross are bounded by the largest message too. A decompressor that may unpack all it is given before any of it can be read, as a browser's may, is given the stream a small piece at a time, so that it does stop.

A sender MUST send one whole deflate stream with nothing after it. A receiver MAY refuse bytes after the stream's end, or a stream that has given the whole length and has no end, and need not.

**Packing is off until the sending side asks**, stream by stream: every message of at least a size it names, which it may change between two messages. A message goes as `data` unless the four bytes of its length and its deflate are together shorter than it, and so does everything to a peer that has not said it unpacks, with no failure. `pack_from` in Rust (feature `pack`), `packFrom` in JavaScript and Dart. In a call (below) each side asks for what it sends.

**When not to pack.** A packed message is shorter where it repeats itself, and the sealed record shows its length. So a secret packed in one message with text somebody else chose, a token beside a search query, can be guessed by watching how short each guess makes it: send such a message plain. What is compressed already, images, video, audio and archives, gains nothing and costs the time.

## Delivery

A stream delivers in order or fails, and never skips. Nothing is ordered across streams, so what needs one order shares a stream, and what must overtake a full stream, such as an interrupt, takes its own.

**The link replays nothing.** A bounded window would mean silent loss after a long drop. A host that needs to survive one reopens a stream with its own cursor in the metadata.

Each way a stream ends is its own, so a host can tell what to do next: closed in order, refused, broken, superseded, revoked, or the link lost. `superseded` means a newer stream took this one's place, so the holder must not simply reopen it, and it is sent before the old stream closes.

## Heartbeat

Optional, off unless set, at link level. A side sends `ping` every interval, and `pong` answers any `ping`. A side that has heard nothing at all for its interval times its allowed misses treats the link as lost. A stream silent for hours is not affected, since a link with live peers answers whatever its streams are doing. Set the interval under a reverse proxy's read timeout, which it also keeps from closing an idle link.

## What a link offers

Any admitted peer may open `link/1`. The other side answers with one JSON message and finishes:

```json
{ "version": 1, "instance": "9f2c…", "peer": "sha256:…", "offers": ["files/1", "rpc/1"], "window": 1048576, "max_frame": 65536 }
```

`offers` is what this peer may open there now, which is authoritative where a DNS-SD record's `offers` is only a hint. `instance` is random per process, so a peer seeing a different one after a drop knows the other side restarted and lost what it held, as against a blip. `window` and `max_frame` are that side's initial window and largest frame, so a host can report a difference (see Flow control). A document always carries both, as whole numbers, `window` one that fits 32 bits: one without them, or with a value that is no such number, is refused.

A key is one entry in one store, so a new capability is a grant on that entry and never another pairing. Each open is decided against the grants, and each running stream again at an interval the host sets. A grant taken away ends its stream with `revoked`. A store that cannot be read refuses, so nothing fails open.

## One question, one answer

A call is a way of using one stream. It adds no frame and no mark in a message, so a peer that does the steps below by hand talks to one that uses a library's call layer (`cabuya::ask`, `cabuya/ask` in JavaScript, `ask` and `answer` in Dart). Every message on a stream is at least one byte, so the question and each part of an answer are too.

The **asker**:

1. opens a stream, with the protocol token and metadata as usual;
2. sends the question as one message, then `finish`, and sends no other message;
3. reads the answer: any number of messages, none included.

The **answering side**:

1. reads one message and then the asker's `finish`. No message, a second message or an end before the `finish` is no question. It limits the question's size and the time it waits for it, and refuses one past a limit;
2. sends the parts of the answer;
3. sends `finish`, then `close` with `done`. To refuse, before any part or after some, it sends `close` with `refused` and words saying why, and no `finish`. A handler that gives up for any other reason closes without `finish`.

**The answer is whole only once the answering side's `finish` has arrived**, after everything before it was read. Before that, every end is a failure:

| What ends the stream first | What the asker reports |
| --- | --- |
| `close` with `refused`, `superseded` or `revoked` | rejected, with the reason and its words, which are the peer's and untrusted |
| `close` with `done` or `broken` | cut short |
| the link closes, in order or not | cut short |

Parts read before a failure stay read. A link lost after the `finish` takes nothing from the answer, while a `close` with a reason that the asker meets before it has seen the end is still a rejection. An answer of no parts, finished, is a whole and empty one. An implementation must not let the plain way of reading an answer mistake a failure for its end: a `receive` that returns "no more" says so only when the `finish` arrived.

**Limits.** The asker limits one part, the whole answer and the time from the question to the end, and closes the stream when one is passed. Sizes are of the message, not of what it packed to. The defaults in every implementation are 1 MiB for a question, 1 MiB for a part, 4 MiB for an answer and 30 seconds.

**Giving up.** The asker gives up by closing the stream (`close`, `done`). The answering side, which may be working and sending nothing, watches for the stream's end, not only for what it reads: after the asker's `finish`, a read reports the end of the asker's messages at once and says nothing of what happens later. A lost link counts as giving up. Once the answer is whole the asker sends nothing: the answering side's `close` ends the stream.

Not part of a call: more than one message from the asker, going on after a lost link, and retrying.

## Joining two links

A host that holds two links, a gateway, can join a stream of one to a stream of the other with `cabuya::link::join`, so that what one peer sends the other receives, message by message and in order, both ways. The two ends run their own protocol over it and the host only moves the bytes. Nothing changes on either link's wire.

```rust
let incoming = near.accept(wait)?.ok_or(Failure::Cancelled)?;
let Some(route) = routes.get(&incoming.protocol).filter(|_| may(&peer, &incoming.protocol)) else {
    incoming.stream.close_with(CloseReason::Refused, "not routed");
    return Ok(());
};
let onward = far.open_with(route, &incoming.metadata)?;
let joined = join(&incoming.stream, &onward);
```

A message is never split, joined or dropped, and at most one per direction is held outside the streams' own windows, so a reader that stops reading stops the far writer. A `finish` crosses once what the peer sent has been delivered, and the other direction goes on. A stream that ends any other way closes the other with the same reason and text, and what had not yet been delivered is dropped, so a cut-short transfer is never read as a finished one; a lost link closes the other `broken`. The host can end a join by closing either stream, or set a time with no message (`idle`) or a total time (`lasts`), either of which closes both with `revoked` and a text that says which.

The host in the middle sees every byte, unless the two ends prove each other and encrypt end to end over the joined streams, which needs no key in the middle. The protocol name a peer asks for is an address, never a permission: the host decides who may be joined to what before it opens the other stream. Joining is Rust only; Dart and JavaScript have no equivalent.

## Forwarding TCP

`tcp/1` carries one TCP connection per stream. The opener puts the target in the stream's metadata as `HOST:PORT` in UTF-8, with an IPv6 address in brackets. The answering side compares it, spelled one way (a lowercase name, a shortened IPv6 address), against what this peer was granted: it needs `tcp/1` and a grant token `tcp/1:RULE` that matches the target. A rule is `HOST:PORT`: HOST is an exact name, `*.suffix` (any name under it, not the suffix itself), `*` (any target), an address or a CIDR network (`10.0.0.0/8`, `[fd00::]/8`), and PORT is `N`, `A-B` or `*`, so a token naming one target is a rule that matches only that target. Nothing is resolved when a rule is checked: an address or network rule matches only an address target, a name rule only a name target, and `*` both, so `localhost:80` and `127.0.0.1:80` are different targets and a grant on addresses has to name addresses. An IPv4-mapped IPv6 address is the IPv4 address it maps. and a name is resolved by the side that connects, so a grant on a name trusts that name's DNS. A host that ends in a number has to be a plain dotted quad, since resolvers read `010.0.0.1` and `2130706433` as addresses other than they look, and an unspecified address is refused.

A target is decided before anything connects, so a refusal says nothing about what is there. It is decided again while the stream runs, so removing either grant closes the stream with reason `revoked`. A granted target that cannot be reached closes it with reason `refused`.

A stream's data frames are the connection's bytes in order, with no framing of their own. `finish` is a FIN: each direction ends by itself, and a client that stops sending still gets its answer. A stream closed in order ends the connection once what it sent has been written. Ended any other way, or when its link goes, it resets the connection, so what was cut short does not read as finished, and a side whose connection fails closes the stream with reason `refused`. Either side may open, so a forward runs in either direction, and each side decides from its own grants.

## Flow control

Each direction of each stream starts with a window of credit, 1 MiB by default. Sending a message costs its size on the link in credit: for a packed one, its packed size. A sender MAY start a message only while its credit is above zero, so a message larger than the window still passes, one at a time. A receiver returns credit as the application reads, not as the link delivers. It MAY hold credit for bytes read back, as QUIC and HTTP/2 do, as long as it owes less than the stream's window: a sender then always has some credit once everything it sent has been read, which is all it needs to start a message. The Rust mux gives back what it owes once that reaches half the stream's window, or once the oldest of it has been owed for 2 ms while its reader calls `receive`. So a quick request answered on the same stream costs two frames, not four, a sender on a long path hears of room at most 2 ms later than with a frame for each message, and a peer whose streams start with a smaller window is never left waiting. Dart and JavaScript give it back at each message. A sender needs no change either way. A receiver ignores a `credit` for a stream it does not hold, such as one that crossed its `close` on the way, and one on stream 0 is no stream's credit (Packed messages).

The initial window is not negotiated: both sides start a stream from it, so it is one setting for a deployment. A receiver that wants a stream wider grants credit beyond what it has read, as one `credit` frame, and raises the window it holds that stream to by the same amount, so the check below uses it. A sender counts credit without a cap below 2^32 - 1, so every implementation already accepts it and the peer needs no change. How far a stream may grow is the receiver's own `max_window`, since the receiver pays the memory. A receiver may also grow a stream by itself: while data arrives with none outstanding it sends a `ping`, counts the bytes that arrive until the `pong`, and if that is over two thirds of the stream's window doubles it, up to `max_window`. One stream moves at most its window per round trip, so on a long path this is what lifts it.

So a stream whose reader has stopped stalls only itself, and a receiver holds at most its window and one message for each stream. A peer that sends past that loses that stream, with `close` and `broken`, and keeps the link. Credit is what every other stream depends on, so a frame the mux owes the peer is not dropped when the link is momentarily full.

## Telling a link from a plain message

After the proof, the side that connected speaks first. A first message whose first byte is 0 is an `open`, and the link has streams, so that side sends no `credit` on stream 0 before it. JSON never starts with a zero byte, so anything else is a peer speaking one JSON protocol directly, which keeps working. Nothing has to be agreed first, so this works through any proxy, on either transport, with no path to configure.

## Limits

A peer can make a mux hold no more than: 32 streams, 16 of one protocol, 8 opens nobody has accepted, 4 KiB of metadata on each, 600 opens a minute, and on each stream its window (up to `max_window` where it was widened) and one message of at most 16 MiB, which an unfinished message counts against. These are defaults, and each is a setting. An `open` past them is refused, not queued.

A frame adds 5 bytes, so the link's own largest message has to be 5 bytes larger than the largest frame.
