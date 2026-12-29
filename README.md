# cabuya

[![Version](https://img.shields.io/crates/v/cabuya.svg)](https://crates.io/crates/cabuya)
[![Rust version](https://img.shields.io/crates/msrv/cabuya.svg)](https://crates.io/crates/cabuya)
[![License: MPL-2.0](https://img.shields.io/badge/license-MPL--2.0-blue.svg)](https://github.com/Boriken-Dev/cabuya/blob/main/LICENSE)
[![Docs](https://img.shields.io/docsrs/cabuya)](https://docs.rs/cabuya)
[![CI](https://img.shields.io/github/actions/workflow/status/Boriken-Dev/cabuya/test.yml)](https://github.com/Boriken-Dev/cabuya/actions/workflows/test.yml)

**One proven connection between two peers, and any number of named streams over it.** Pair once, prove who holds a key, then
run whatever protocols the application needs, each as a stream with its own flow control and its own grant. It adds no dialect:
a stream carries the application's own messages. See the [documentation](https://boriken-dev.github.io/cabuya/).

> **Status: alpha.** `0.0.0-alpha.0` is a pre-release: the API may change in any release before 1.0.

## Features

- **Streams** (`mux`): named channels inside one link with credit per stream, metadata on open, a distinct cause for every end,
  and an optional heartbeat. The same wire in Rust, Dart and JavaScript, on one set of vectors. A long message may cross
  packed with deflate, when the side sending it asks.
- **Serving** (`link`, `peers`): who may open what. A proof admits a peer and grants nothing; each open is decided against the
  peer's record, and each running stream again, so a grant taken away ends its stream. A store that cannot be read refuses.
- **Joining** (`link`): a gateway that holds two links joins a stream of one to a stream of the other with `join`, which only moves the bytes: message by message, both ways, with half-close and every end passed across.
- **Proof and pairing** (`auth`, `pairing`, feature `sealed`): Noise or WebCrypto identities, a sealed channel, and PIN
  pairing over any channel.
- **Limits for a listener** (`places`, feature `places`): seats for connections that proved nothing yet and places for the links
  of proven peers, counted by source and by peer, so none of them keeps the others out.
- **Forwarding** (`forward`, feature `forward`): one TCP connection per stream, in either direction, each target its own grant, or a rule (name, `*.suffix`, address or network, port range) the operator writes.

## Installation

```sh
cargo add cabuya --git https://github.com/Boriken-Dev/cabuya
```

| Feature | Adds | Default |
| --- | --- | --- |
| `sealed` | `auth` and `pairing`, with `coqui-peer`, `coqui-peer-noise` and `coqui-peer-webcrypto` | no |
| `forward` | `forward`, with `socket2` and `coqui-net-acl` | no |
| `places` | `places`, with `coqui-builder` | no |
| `tcp`, `pipe`, `websocket`, `webtransport`, `serial`, `stdio` | `address`, over that carrier: channels to and from an address | no |
| `cli` | the `cabuya` program (`sealed`, `forward`, `places`, every carrier and `clap`) | no |
| `pack` | messages packed with raw deflate, with `miniz_oxide` | no |

Without a feature the crate needs only `coqui-transport` and `serde_json`: a streams-only user carries no cryptography. A carrier brings
what it needs and no more: TLS and QUIC come with `websocket` and `webtransport` alone.

A debug or test build encrypts many times slower than a release one, enough for a busy link to run into its time limits. Cargo reads
profiles from your own workspace alone, so a project that uses `sealed` puts this in its `Cargo.toml`:

```toml
[profile.dev.package.coqui-peer-noise]
opt-level = 3
[profile.dev.package.aes]
opt-level = 3
[profile.dev.package.aes-gcm]
opt-level = 3
[profile.dev.package.cipher]
opt-level = 3
[profile.dev.package.ctr]
opt-level = 3
[profile.dev.package.ghash]
opt-level = 3
[profile.dev.package.hybrid-array]
opt-level = 3
[profile.dev.package.polyval]
opt-level = 3
[profile.dev.package.universal-hash]
opt-level = 3
```

## Quick start

Two ends of a channel, one stream opened and echoed:

```rust
use std::time::Duration;

use cabuya::mux::{Limits, Mux, Side};
use coqui_transport::frame::LengthPrefix;
use coqui_transport::{Channel, StreamChannelBuilder, memory};

let (one, other) = memory::pipe(1 << 16);
let channel = |stream| {
    StreamChannelBuilder::new()
        .codec(LengthPrefix::u32_be())
        .stream(stream)
        .build()
};
let (near, far) = (channel(one)?, channel(other)?);
let wait = Some(Duration::from_secs(5));

std::thread::scope(|scope| {
    scope.spawn(|| {
        Mux::run(&far, Side::Answered, Limits::default(), None, |mux| {
            if let Ok(Some(incoming)) = mux.accept(wait) {
                let message = incoming.stream.receive(wait).unwrap().unwrap();
                incoming.stream.send(&message).unwrap();
            }
        })
    });
    Mux::run(&near, Side::Dialed, Limits::default(), None, |mux| {
        let stream = mux.open("echo/1").unwrap();
        stream.send(b"hello").unwrap();
        assert_eq!(stream.receive(wait).unwrap().unwrap(), b"hello");
    });
});
# Ok::<(), Box<dyn std::error::Error>>(())
```

## The `cabuya` program

With the `cli` feature the crate builds `cabuya`: `pair` by PIN, `serve` a link under a grants file, `connect` one stream to standard input and output (an `ssh` `ProxyCommand`), and `forward` local ports to targets the host reaches. It listens and dials over TCP, a pipe, a WebSocket or WebTransport, by address. See [the program](https://boriken-dev.github.io/cabuya/cli/).

```sh
cabuya serve --pair --grant tcp/1:127.0.0.1:22      # on the machine to reach: prints a PIN
cabuya pair --join HOST:7711 --name box --pin PIN   # on this one
# in ~/.ssh/config: ProxyCommand cabuya connect box 127.0.0.1:22
```

## API overview

| Module | Purpose |
| --- | --- |
| `address` (a carrier) | opening and listening at `tcp://`, `pipe://`, `ws://`, `wss://`, `webtransport://`, `serial://` or `stdio://`, and connecting to a proven peer there |
| `mux` | named streams inside one link: frames, limits, flow control, ends |
| `link` | serving a link under grants, with a capability document and admission, and joining a stream of one link to a stream of another |
| `peers` | a peer's claims and grants, behind a store trait, and audit events |
| `auth` (`sealed`) | identities, kept in the application's storage, proof by Noise or WebCrypto, and the sealed channel |
| `pairing` (`sealed`) | PIN pairing over any channel |
| `places` (`places`) | how many connections and links a listener holds, and which one makes room |
| `forward` (`forward`) | `tcp/1`: a TCP connection per stream |

## Development

```sh
cargo fmt --all --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all-features
cargo test --no-default-features
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --all-features
(cd bindings/dart/cabuya && dart analyze && dart test)
(cd bindings/js && npm test)
```

`tests/interop.rs` and `tests/vectors.rs` run against `agentic-peer`, which speaks the same wire.

## License

MPL-2.0; see [LICENSE](https://github.com/Boriken-Dev/cabuya/blob/main/LICENSE).
