# `vscode/1`: the VS Code server over a link

`vscode/1` lets a paired peer make a machine install, start and reach the VS Code server on it, so an editor on one machine opens the folders of another with no SSH: the editor connects to a local port, and every connection becomes one stream of the link.

The grant is `vscode/1`. It is as wide as `tcp/1`: the stream makes the serving machine download an archive and run a program as the user who runs `cabuya serve`, and nothing narrower is claimed. Revoking the grant ends running streams within a second.

## The server

The server is Microsoft's (or VSCodium's), fetched from its owner and never carried by Cabuya. Its license terms (<https://aka.ms/vscode-server-license>) are accepted by the person: a start without `accept_license` is refused. The server must be the build of the editor that connects, by commit.

Measured against the real servers, as plain processes on one Linux x64 machine (loopback link, release build):

- **VS Code 1.149.1** (commit `b26542a094470aaf60ce086474e7ff20588b3d0f`). The archive is `https://update.code.visualstudio.com/commit:<COMMIT>/server-linux-x64/stable`, which redirects to `vscode.download.prss.microsoft.com`: a `.tar.gz` of 235,133,319 bytes holding one folder, `vscode-server-linux-x64/`, with `bin/code-server`, `node`, `out/`, `extensions/`, `node_modules/` and `product.json` (3,663 files, 643 MB unpacked). There is no `server.sh`. `https://update.code.visualstudio.com/api/update/server-linux-x64/stable/latest` answers the latest commit, its URL and its `sha256hash`, which matched the archive.
- **VSCodium 1.143.17232** (commit `c072cf642cbbadabefa22f39c58cc902a8b7427f`). The archive is the project's release asset `https://github.com/VSCodium/vscodium/releases/download/<VERSION>/vscodium-reh-linux-x64-<VERSION>.tar.gz` (89,902,243 bytes, with a `.sha256` file beside it), whose members start with `./` and which has no folder of its own; the program is `bin/codium-server` and the data folder `.vscodium-server`. It has no default address here: name it with `--url`.
- `product.json` names the program under `bin/` (`serverApplicationName`: `code-server`, `codium-server`) and the commit the server answers.
- `bin/<program> --start-server` takes `--host`, `--port` (0 picks one), `--socket-path`, `--connection-token-file` and `--accept-server-license-terms`, and the hidden `--enable-remote-auto-shutdown`. It prints `Extension host agent listening on PORT` (or the socket path), which is what the service waits for. `bin/code-server` is a shell script that starts `node`, so the server runs as two processes of one group.
- `GET /version` answers the commit without the token, as a chunked HTTP/1.1 response. `GET /vscode-remote-resource?path=FILE&tkn=TOKEN` answers 200 with the right token and 403 with a wrong one or none. The WebSocket upgrade answers `101` before any token is looked at: the editor's first protocol message carries it.
- A server nothing has connected to ends by itself about five minutes after it started (`--enable-remote-auto-shutdown`); a later start then runs a new one with a new token.
- Through the link, 127 MB of `node` came back in 0.51 to 0.69 s (183 to 247 MB/s) against 0.49 to 0.56 s direct; 20 sequential `GET /version` took 1.24 s through it and 0.29 s direct, so each new connection through a stream costs about 48 ms more than one made directly (the local listener looks for a connection every 50 ms, `forward::Options::listen_poll`).
- Installing: the host downloading from Microsoft took 14.8 s for download, unpack and start; the client uploading the same archive over the link took 12.8 s for upload, check, unpack and start, of which `tar` is 5.1 s and listing the archive first about 1.5 s. A start that finds the server running answers in 0.1 s with the same token.

## Requests

A stream opens with a JSON request as its metadata, and the service answers with one JSON message.

| Field | |
| --- | --- |
| `op` | `prepare`, `start` or `connect` |
| `commit` | the editor build's commit, hexadecimal |
| `quality`, `platform`, `arch`, `flavour` | `stable`, `linux`, `x64`, `vscode` unless named |
| `url`, `sha256`, `offline` | `prepare`: where the host downloads from, the archive's digest, do not download |
| `accept_license` | `start`: the person accepts the terms |

- **prepare** installs the server under `<root>/<flavour>-<quality>-<platform>-<arch>/<commit>` (found there if it is), by downloading it with `curl` and unpacking it with `tar`. If the host cannot download (or `offline`), it answers `upload`, and the client sends the archive as messages on the same stream and finishes it; the host checks the SHA-256 the request stated, and unpacks only a match into a folder renamed into place, so a folder that exists is a complete one. A member that is absolute or climbs out of the folder refuses the archive.
- **start** runs the server on a loopback port with a token the service makes, kept in a file only its user reads, and answers `port` and `token`. The server runs in a group of its own, so the end of `cabuya serve` does not end it, and a second start finds it again.
- **connect** pipes the stream to the server's port, one stream for each connection the editor makes. A host whose server is not running refuses it, with the reason.

## The program

`cabuya serve` offers `vscode/1` under `--vscode-root DIR` (default `vscode` in its folder). On the editor's machine,

```sh
cabuya vscode box --commit COMMIT --accept-license [--upload server.tar.gz | --offline] [--url URL] [--sha256 HEX]
```

prepares and starts the server on the host `box`, prints `prepared present|installed`, `token TOKEN` and `listening 127.0.0.1:PORT`, and carries each connection to that port to the server until the link ends, which it reports with exit status 2. The editor connects to the port with the token.
