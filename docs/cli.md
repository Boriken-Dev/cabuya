# The `cabuya` program

`cabuya` pairs two machines by PIN, serves a link, and carries a named stream or a TCP port over it. It is the crate built with the `cli` feature:

```sh
cargo install --git https://github.com/Boriken-Dev/cabuya --features cli
```

## The folder

Every command works in one per-user folder: `--home DIR`, else `CABUYA_HOME`, else `%APPDATA%\cabuya` on Windows and `$XDG_CONFIG_HOME/cabuya` or `~/.config/cabuya` elsewhere. It holds:

| File | What |
| --- | --- |
| `identity` | this user's key. Made by the first command that needs it, by `--method noise` (the default) or `webcrypto`; it keeps its method |
| `served/` | the keys of the peers that may prove themselves to `serve`, added by `pair` |
| `dialed/` | the keys of the hosts this user dials, added by `pair --join` |
| `grants.json` | what each peer may open (`--grants FILE` names another); `serve` reads it on every question and re-checks running streams each second |
| `hosts.json` | the names of the hosts, with the peer id, the address of the `serve` that answers, and the hash of its certificate if one was given |
| `sockets/` | on Unix, the sockets of `pipe://NAME` |

A proof admits a peer and grants nothing: a paired peer opens only what the grants file gives it.

## Addresses

`--listen`, `--join` and `--at` take an address:

| Address | What |
| --- | --- |
| `HOST:PORT`, `tcp://HOST:PORT` | a TCP connection |
| `pipe://NAME` | a named pipe on Windows, a socket in `sockets/` elsewhere; `unix:///PATH` is a socket at a path |
| `ws://HOST:PORT[/PATH]` | a WebSocket; `wss://` is dialed, through a proxy that has the certificate |
| `webtransport://HOST:PORT` | WebTransport over QUIC, on UDP |
| `serial://PORT?baud=115200` | a serial line, dialed only |
| `stdio://PROGRAM ARGUMENT…` | a program that is started, its standard streams the connection, dialed only |

What proves who is there is the key the pairing kept, whatever carries the link. A `webtransport` listener makes its own certificate and prints `certificate sha256:…`: give that to the joiner as `--certificate`, or the system's roots decide. It makes another at each start and at half its life, so such a host is paired again, or its line in `hosts.json` changed.

Both ends have to be of the same build for now: the length before each message changed its byte order with the addresses.

## Pairing and serving

On the machine that will be reached:

```sh
cabuya serve --listen 0.0.0.0:7711 --pair --grant tcp/1:127.0.0.1:22
```

It prints `listening ADDRESS`, `peer ID`, and `pin 123456`. On the other machine:

```sh
cabuya pair --join HOST:7711 --name box --pin 123456
```

The first prints `paired ID` for the joiner, and the second `paired box ID`. The PIN is for one attempt: a wrong one burns it, and it lasts ten minutes. Without `--pin` the joiner reads one line from standard input. `--grant` grants the paired peer a protocol or `tcp/1:RULE` at once; `cabuya grant PEER TOKEN...` does it later, and `cabuya revoke PEER [TOKEN...]` takes grants away, or with none the peer's record and key, so it cannot connect again. A running stream of a revoked peer ends within a second, saying why.

`serve` holds at most 16 connections that have proved nothing yet, 4 of them from one address (a pipe's client has none, and counts only among the 16); one more ends the one that waited longest. A paired peer may hold 16 links, and all of them together 64; one more is refused. A peer may hold that many because each `connect` and `forward` a person runs makes a link of its own, and so does each `ssh` session through `connect`.

`cabuya pair` alone is the one-shot form: it listens, shows a PIN, pairs one joiner, and exits. Its `--join` side takes `--at ADDRESS` when `serve` listens somewhere else than where the pairing happened.

A `tcp/1:RULE` grant names a target (`127.0.0.1:22`) or a pattern: a name, `*.suffix`, an address or network, and a port or range.

## `connect`

```sh
cabuya connect box 127.0.0.1:22
```

opens a `tcp/1` stream to the target from the host's side and carries it on standard input and output. It ends 0 when the stream ends in order, and 2 with a reason on standard error when the host refused it, took the permission away, or the link was lost. `--stream PROTOCOL [--metadata TEXT]` carries any other named stream the same way.

That makes it an `ssh` `ProxyCommand`, which works in stock VS Code's Remote - SSH as well as in any client:

```text
Host box
    ProxyCommand cabuya connect box 127.0.0.1:22
```

## `forward`

```sh
cabuya forward box --local 8022=127.0.0.1:22 --local 0=db.lan:5432
```

listens on each local port (loopback unless an address is given, `0` picks one and prints it as `listening ADDRESS TARGET`) and opens a `tcp/1` stream per connection, until the link ends. It warns when an address is not loopback, since whoever connects there gets what this key was granted. It does not reconnect: a caller that wants that runs it again.

## The other commands

`cabuya id` prints this user's peer id and method. `cabuya hosts` lists the paired hosts, and `cabuya forget NAME` removes one.
