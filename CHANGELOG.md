# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Changed

- `coqui-peer-noise` is at revision e28e723: on ARM64 Windows a sealed link uses the processor's AES instructions, through Windows' own AES-GCM. Nothing on the wire changes.

### Fixed

- The `max_message` parameter of `prove`, `prove_out` and `answer` is now `session_message`: it limits the messages of the established session, not the proof's own frames, which `MAX_PROOF_MESSAGE` bounds.
- Closing a `Mux` no longer waits up to 100 ms for its reader: the mux calls `Channel::wake` on the channel when it stops, which ends the reader's blocked `receive` at once and leaves the channel open for reuse. A channel that does not implement `wake` (the default does nothing) is still noticed within the reader's 100 ms poll.
- Closing a `Mux` no longer waits up to 100 ms for its heartbeat: the heartbeat waits on the condition the close notifies. The heartbeat's interval and the wire are unchanged.

### Added

- `link::join`, `join_with`, `JoinOptions`, `JoinCounts`, `Joined` and `JoinEnd`: a gateway that holds two links joins a stream of one to a stream of the other and only moves the bytes, message by message and in order, both ways. At most one message a direction is held outside the streams' windows; a `finish` crosses once what was sent has been delivered; any other end closes the other stream with the same reason and text (a lost link as `Broken`); closing either stream from any thread ends the join within `poll`, even while a send waits for credit; `idle` and `lasts` (off by default) close both with `Revoked` and a text that says which. Bytes delivered are counted while it runs. `LinkStream` gains `end`, `closed_here` and `send_within`, each with a default. Rust only: Dart and JavaScript do not get it. Nothing on the wire changes.
- `auth::Identity::from_secret` and `auth::Proof::handed`: an identity made from 32 handed-in bytes (Noise: the X25519 private key, so one secret is one peer id) and the proof of two programs that each hold one and know the other's id, admitting that id in both roles and refusing any other key. Session keys are still fresh for each handshake. Rust only; the bindings have no equivalent. Nothing on the wire changes.
- `pairing::wait_for_pairing`, `Waiting`, `Job` and `Ended`: the responder's loop for a PIN already shown on a desk. It takes connections from a closure, pairs each on a thread of its own with at most `Waiting::max_runs` at once, reports each failed attempt, and returns the first pairing, ending early when cancelled, timed out, or the PIN is used up or expired. Nothing on the wire changes.
- `link::serve_with_terminal`: `serve_with` with a `terminal` closure called once when the mux reaches a terminal state, before the call waits for the stream handlers still running, so a host wakes work that does not read its stream and the wait is bounded. `serve_with` is it with a closure that does nothing; its behavior is unchanged.
- The `cabuya` program, behind the new feature `cli` (`sealed`, `forward` and `clap`): `pair` (a PIN, one joiner; `--join` on the other side), `serve` (listens, takes pairings with `--pair`, serves `tcp/1` to each peer by a grants file of its own), `grant` and `revoke`, `connect` (one stream on standard input and output, so it is an `ssh` `ProxyCommand`), `forward` (local ports onto targets the host reaches), `id`, `hosts` and `forget`. Identity, trust, grants and host names live in one per-user folder (`--home`, `CABUYA_HOME`). A link is length-prefixed messages (`u32` little-endian) over TCP. Nothing on the wire changes.
- `Limits::open_wait` (default 250 ms): `Mux::open` and `open_with` wait that long for a stream to end when this side holds `max_streams`, or `max_per_protocol` of that protocol, before answering `NoProgress`, so a caller that opens one short stream after another is not refused because its own closes are still in flight. Zero refuses at once, as before. Rust only; no frame changes.
- `pairing::answer`, `join_shared`, `MARKER`, `starts_pairing`, `Answered`, `Unanswered` and `PairingHost`: one responder for a listener that takes proofs and pairings. A pairing and a proof begin with the same handshake message under both methods, so a joiner of `join_shared` sends `MARKER` first and `answer` reads the first message and runs `respond` or `prove` by it. `join`, `respond` and `prove` are unchanged.
- `pairing::desk_with(options, limits)`: a desk with the PIN's lifetime, attempts, alphabet and the pending-run bounds set; `desk()` is `desk_with` of the defaults.
- A channel whose `receive` answers `Failure::Permission`, as a failed `Sealed::with_check` now does without closing the channel, makes the mux close every open stream with `CloseReason::Revoked` before the link is lost, so a peer revoked at the link reads `Revoked` and not a lost link. The owner closes the channel after the mux ends. Rust only: no frame changes.
- `mux::Stream::grant` and `Stream::window`, `Limits::max_window` and `Limits::auto_window`: a receiver widens one stream beyond the initial window with one credit frame, bounded by `max_window` (default: `window`, so nothing changes), and `auto_window` (off) doubles a stream that received over two thirds of its window between a `ping` and its `pong`. The `broken` check uses the stream's own window. No frame changes: senders already accept credit past what was read. `LinkStream::grant` has a default that answers `Unsupported`. Dart and JavaScript gain `grant`, `window` and `maxWindow`.
- `link/1` documents carry `window` and `max_frame`, and `link::Capabilities` has them as `Option`s, absent from an older peer, so a host can report that the two sides' initial windows differ.
- `forward::Rule`: a grant token `tcp/1:RULE` may match targets by pattern (an exact or `*.suffix` name, `*`, an address or a CIDR network, and a port, a range or `*`); a token naming one target behaves as before. Nothing resolves when a rule is checked, so a name target never matches an address or network rule. `grant_rule`, `Rule::matches`, `grant_token` and `from_grant_token`. `forward` now depends on `coqui-net-acl` for networks and port ranges.
- `forward::Options`, `pump_with`, `listen_with`, `serving_with` and `Target::connect_within`: the connect timeout, message size, stall time and polling intervals are settings with today's values as defaults; zero durations and chunk are refused by `Options::validate`.
- `auth::Trust::Asked` and `Trust::asked(closure)`: the host decides whether a proven key is admitted, under either method, once per handshake and never for a key whose proof failed, with the key, whether this side answered, and the source. It records nothing itself. coqui-peer-noise and coqui-peer-webcrypto are pinned at the revisions that carry the same variant.
- `mux`: named streams inside one link, with credit per stream, metadata on open, a distinct cause for every end, and an optional heartbeat, in Rust, Dart and JavaScript, on one set of vectors.
- `peers` and `link`: claims and grants per peer behind a `PeerStore` trait with audit events, and serving a link under them, failing closed, with a capability document and per-protocol admission.
- `auth` and `pairing` (feature `sealed`): Noise and WebCrypto identities, proof, the sealed channel, and PIN pairing over any channel.
- `forward` (feature `forward`): `tcp/1`, one TCP connection per stream in either direction, each target its own grant.
- The wire is the one `coqui-agentic-peer` speaks (`link/1`, `tcp/1`, every frame byte), so a link of either library talks to a link of the other; `tests/interop.rs` runs both ends under both proof methods.

### Changed

- `coqui-transport`, `coqui-peer`, `coqui-peer-noise`, `coqui-peer-webcrypto`, `coqui-net-acl` and `coqui-builder` are at revisions 0474d3d, 7749031, 4e11bf8, aeddc23, 7c06983 and 8b640c3.
- The project is renamed from `coqui-link` to `cabuya`: the repository is `Boriken-Dev/cabuya`, the crate and the JavaScript package are `cabuya` (`cabuya::` in Rust), the Dart package is `cabuya`, and `pairing::MARKER` is `cabuya/pairing/1`. A joiner and a listener of different names do not recognise each other's marker, so both sides move together. Frames, protocol names (`link/1`, `tcp/1`) and the vectors are unchanged. The test environment variables are `CABUYA_TEST_NODE`, `CABUYA_TEST_NOISE` and `CABUYA_SOURCE_VECTORS`.
- The VS Code remote server (`vscode/1` and `cabuya vscode`, listed under Added for a moment on the way to this release) is not part of Cabuya: it is `bohio remote vscode` and the `bohio-vscode/1` protocol in the Bohío repository (`Boriken-Dev/bohio`), which already runs programs and reaches files on a host under its own grants. Cabuya is the link only: its `tcp/1` still carries any connection, and `cabuya connect` is still an `ssh` `ProxyCommand`.
