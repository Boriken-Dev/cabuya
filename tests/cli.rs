//! The `cabuya` program, run as a person would run it: two homes, a pairing by PIN, `serve`, `connect` over standard input and output,
//! `forward`, and a grant taken away from a stream that is running.
#![allow(clippy::std_instead_of_core, clippy::std_instead_of_alloc)]

mod common;

use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdout, Command, Output, Stdio};
use std::sync::Arc;
use std::sync::mpsc::{Receiver, RecvTimeoutError, channel};
use std::thread;
use std::time::Duration;

use cabuya::address::{Address, Listener, Listening, Opening, open};
use cabuya::auth::{Identity, Proof, Sealed, Trust, prove_out};
use cabuya::forward;
use cabuya::mux::{Limits, Mux, Side};
use coqui_peer::storage::Folder;
use coqui_transport::Channel as _;

const PROGRAM: &str = env!("CARGO_BIN_EXE_cabuya");
const WAIT: Duration = Duration::from_secs(30);

/// A folder removed when the test ends.
struct Dir(PathBuf);

impl Dir {
    fn new(test: &str, name: &str) -> Self {
        let dir =
            std::env::temp_dir().join(format!("cabuya-cli-{test}-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A running program whose standard output is read a line at a time; it is killed when dropped.
struct Running {
    child: Child,
    lines: Receiver<String>,
}

impl Running {
    fn start(home: &Path, args: &[&str]) -> Self {
        let mut child = Command::new(PROGRAM)
            .arg("--home")
            .arg(home)
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let out: ChildStdout = child.stdout.take().unwrap();
        let (send, lines) = channel();
        thread::spawn(move || {
            for line in BufReader::new(out).lines().map_while(Result::ok) {
                if send.send(line).is_err() {
                    return;
                }
            }
        });
        Self { child, lines }
    }

    /// The value of the next line that starts with `key `.
    fn line(&self, key: &str) -> String {
        loop {
            match self.lines.recv_timeout(WAIT) {
                Ok(line) => {
                    if let Some(value) = line.strip_prefix(&format!("{key} ")) {
                        return value.to_owned();
                    }
                }
                Err(RecvTimeoutError::Timeout) => panic!("no `{key}` line within {WAIT:?}"),
                Err(RecvTimeoutError::Disconnected) => panic!("the program ended before `{key}`"),
            }
        }
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn cabuya(home: &Path, args: &[&str]) -> Output {
    Command::new(PROGRAM)
        .arg("--home")
        .arg(home)
        .args(args)
        .stdin(Stdio::null())
        .output()
        .unwrap()
}

/// A TCP server that answers each connection with what it sent, until the sender stops.
fn echo_server() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    thread::spawn(move || {
        for connection in listener.incoming() {
            let Ok(mut connection) = connection else {
                return;
            };
            thread::spawn(move || {
                let mut reader = connection.try_clone().unwrap();
                let mut buffer = [0_u8; 4096];
                while let Ok(read) = reader.read(&mut buffer) {
                    if read == 0 || connection.write_all(&buffer[..read]).is_err() {
                        break;
                    }
                }
                let _ = connection.shutdown(Shutdown::Write);
            });
        }
    });
    port
}

/// A remote that serves and takes a pairing, and a client paired with it as `box`, each in its own home.
struct Pair {
    /// Kept so the remote stays up for the test.
    _remote: Running,
    /// Where it listens.
    address: String,
    remote_home: Dir,
    client_home: Dir,
    client_id: String,
}

impl Pair {
    /// Where it listens, for a plain TCP connection.
    fn socket(&self) -> &str {
        self.address.split_once("://").unwrap().1
    }
}

fn paired(test: &str, grants: &[&str]) -> Pair {
    paired_over(test, "127.0.0.1:0", false, grants)
}

/// The same over the carrier of `listen`; with `certificate` the listener's own is given to the joiner by its hash.
fn paired_over(test: &str, listen: &str, certificate: bool, grants: &[&str]) -> Pair {
    let remote_home = Dir::new(test, "remote");
    let client_home = Dir::new(test, "client");
    let mut args = vec!["serve", "--listen", listen, "--pair"];
    for grant in grants {
        args.extend(["--grant", grant]);
    }
    let remote = Running::start(remote_home.path(), &args);
    let address = remote.line("listening");
    let hash = certificate.then(|| remote.line("certificate"));
    let pin = remote.line("pin");
    let mut join = vec!["pair", "--join", &address, "--name", "box", "--pin", &pin];
    if let Some(hash) = &hash {
        join.extend(["--certificate", hash]);
    }
    let joined = cabuya(client_home.path(), &join);
    assert!(
        joined.status.success(),
        "{}",
        String::from_utf8_lossy(&joined.stderr)
    );
    let client_id = String::from_utf8(joined.stdout)
        .unwrap()
        .lines()
        .find_map(|line| line.strip_prefix("this-peer ").map(str::to_owned))
        .unwrap();
    assert_eq!(remote.line("paired"), client_id);
    Pair {
        _remote: remote,
        address,
        remote_home,
        client_home,
        client_id,
    }
}

/// Runs `connect` with `input` on its standard input, ending it, and returns the program's result.
fn connect_with(home: &Path, args: &[&str], input: &[u8]) -> Output {
    let mut child = Command::new(PROGRAM)
        .arg("--home")
        .arg(home)
        .arg("connect")
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    stdin.write_all(input).unwrap();
    drop(stdin);
    child.wait_with_output().unwrap()
}

#[test]
fn connect_carries_standard_input_to_a_granted_target_and_back() {
    let _deadline = common::within(120);
    let port = echo_server();
    let target = format!("127.0.0.1:{port}");
    let grant = format!("tcp/1:{target}");
    let pair = paired("echo", &[&grant]);

    // More than one chunk and more than the stream's first window, so the credit has to flow both ways.
    let input: Vec<u8> = (0..300_000_u32).map(|n| (n % 251) as u8).collect();
    let output = connect_with(pair.client_home.path(), &["box", &target], &input);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(output.stdout, input, "what went in came back whole");

    let id = cabuya(pair.client_home.path(), &["id"]);
    assert!(String::from_utf8_lossy(&id.stdout).starts_with(&pair.client_id));
}

/// The same words from the pairing to the stream, whatever carries them.
fn carried_over(test: &str, listen: &str, certificate: bool) {
    let _deadline = common::within(120);
    let port = echo_server();
    let target = format!("127.0.0.1:{port}");
    let pair = paired_over(test, listen, certificate, &[&format!("tcp/1:{target}")]);
    let input: Vec<u8> = (0..300_000_u32).map(|n| (n % 251) as u8).collect();
    let output = connect_with(pair.client_home.path(), &["box", &target], &input);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(output.stdout, input);
}

#[test]
fn a_link_over_a_pipe() {
    let name = format!("cabuya-cli-{}", std::process::id());
    if cfg!(windows) {
        carried_over("pipe", &format!("pipe://{name}"), false);
    } else {
        // Each home has a folder of sockets of its own, so two of them meet at a path.
        let folder = Dir::new("pipe", "socket");
        let at = folder.path().join("cabuya.sock");
        carried_over("pipe", &format!("unix://{}", at.display()), false);
    }
}

#[test]
fn a_link_over_a_websocket() {
    carried_over("websocket", "ws://127.0.0.1:0", false);
}

#[test]
fn a_link_over_webtransport_to_a_certificate_known_by_its_hash() {
    carried_over("webtransport", "webtransport://127.0.0.1:0", true);
}

#[test]
fn a_target_that_was_not_granted_is_refused_and_says_so() {
    let _deadline = common::within(120);
    let (allowed, other) = (echo_server(), echo_server());
    let grant = format!("tcp/1:127.0.0.1:{allowed}");
    let pair = paired("refuse", &[&grant]);

    let target = format!("127.0.0.1:{other}");
    let output = connect_with(pair.client_home.path(), &["box", &target], b"hello");
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    let why = String::from_utf8_lossy(&output.stderr);
    assert!(why.contains("refused"), "{why}");

    let missing = connect_with(pair.client_home.path(), &["nobody", &target], b"");
    assert!(String::from_utf8_lossy(&missing.stderr).contains("no paired host"));
}

#[test]
fn a_grant_given_later_opens_what_was_refused() {
    let _deadline = common::within(120);
    let port = echo_server();
    let target = format!("127.0.0.1:{port}");
    let pair = paired("later", &[]);
    let refused = connect_with(pair.client_home.path(), &["box", &target], b"x");
    assert!(!refused.status.success());

    let granted = cabuya(
        pair.remote_home.path(),
        &["grant", &pair.client_id, &format!("tcp/1:{target}")],
    );
    assert!(
        granted.status.success(),
        "{}",
        String::from_utf8_lossy(&granted.stderr)
    );
    let output = connect_with(pair.client_home.path(), &["box", &target], b"now");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(output.stdout, b"now");
}

#[test]
fn a_revoked_peer_loses_its_running_stream_and_cannot_connect_again() {
    let _deadline = common::within(120);
    let port = echo_server();
    let target = format!("127.0.0.1:{port}");
    let pair = paired("revoke", &[&format!("tcp/1:{target}")]);

    let running = Running::start(pair.client_home.path(), &["connect", "box", &target]);
    let mut running = running;
    let mut stdin = running.child.stdin.take().unwrap();
    stdin.write_all(b"ping\n").unwrap();
    stdin.flush().unwrap();
    assert_eq!(running.lines.recv_timeout(WAIT).unwrap(), "ping");
    // Control: the stream stays up until the revocation.
    thread::sleep(Duration::from_millis(2500));
    assert!(running.child.try_wait().unwrap().is_none());

    let revoked = cabuya(pair.remote_home.path(), &["revoke", &pair.client_id]);
    assert!(
        revoked.status.success(),
        "{}",
        String::from_utf8_lossy(&revoked.stderr)
    );
    let status = (0..60)
        .find_map(|_| {
            thread::sleep(Duration::from_millis(250));
            running.child.try_wait().unwrap()
        })
        .expect("the stream ended once the peer was revoked");
    assert!(!status.success());
    let mut why = String::new();
    running
        .child
        .stderr
        .take()
        .unwrap()
        .read_to_string(&mut why)
        .unwrap();
    assert!(
        why.contains("took the permission away") || why.contains("link was lost"),
        "{why}"
    );

    let again = connect_with(pair.client_home.path(), &["box", &target], b"x");
    assert!(!again.status.success());
}

#[test]
fn forward_maps_a_local_port_onto_a_granted_target() {
    let _deadline = common::within(120);
    let port = echo_server();
    let target = format!("127.0.0.1:{port}");
    let pair = paired("forward", &[&format!("tcp/1:{target}")]);

    let mapping = format!("0={target}");
    let forwarding = Running::start(
        pair.client_home.path(),
        &["forward", "box", "--local", &mapping],
    );
    let listening = forwarding.line("listening");
    let local = listening.split(' ').next().unwrap();

    for message in [&b"first"[..], b"second connection"] {
        let mut connection = TcpStream::connect(local).unwrap();
        connection.set_read_timeout(Some(WAIT)).unwrap();
        connection.write_all(message).unwrap();
        connection.shutdown(Shutdown::Write).unwrap();
        let mut answer = Vec::new();
        connection.read_to_end(&mut answer).unwrap();
        assert_eq!(answer, message);
    }
    drop(forwarding);
}

/// The program sends only short messages itself, so this is a library peer: `serve` has to read a full mux frame.
#[test]
fn serve_takes_a_message_longer_than_one_mux_frame() {
    let _deadline = common::within(120);
    let port = echo_server();
    let target = format!("127.0.0.1:{port}");
    let pair = paired("long", &[&format!("tcp/1:{target}")]);

    let identity = Identity::read(&Folder::at(pair.client_home.path()), "identity")
        .unwrap()
        .unwrap();
    let host = cabuya(pair.remote_home.path(), &["id"]);
    let host = String::from_utf8(host.stdout).unwrap();
    let host = host.split_whitespace().next().unwrap().parse().unwrap();
    let proof = Proof::builder(identity)
        .responders(Trust::pinned([host]))
        .build()
        .unwrap();
    let address = Address::parse(&pair.address).unwrap();
    let channel = open(&address, &Opening::default()).unwrap();
    let limit = proof
        .method()
        .record_length(Limits::default().largest_frame());
    let session = prove_out(&proof, &channel, WAIT, limit).unwrap().session;

    let sealed = Sealed::new(&channel, session);
    Mux::run(&sealed, Side::Dialed, Limits::default(), None, |mux| {
        let stream = forward::connect(mux, &target.parse().unwrap()).unwrap();
        // A round trip first: `serve` has then set its limit, and no longer reads ahead of it.
        stream.send(b"short").unwrap();
        assert_eq!(stream.receive(Some(WAIT)).unwrap().unwrap(), b"short");
        let message = vec![9_u8; 200_000];
        stream.send(&message).unwrap();
        let mut answer = Vec::new();
        while answer.len() < message.len() {
            answer.extend(stream.receive(Some(WAIT)).unwrap().unwrap());
        }
        assert_eq!(answer, message);
    });
}

#[test]
fn a_wrong_pin_pairs_nothing() {
    let _deadline = common::within(120);
    let remote_home = Dir::new("wrongpin", "remote");
    let client_home = Dir::new("wrongpin", "client");
    let remote = Running::start(
        remote_home.path(),
        &["serve", "--listen", "127.0.0.1:0", "--pair"],
    );
    let address = remote.line("listening");
    let pin = remote.line("pin");
    let wrong = if pin == "000000" { "111111" } else { "000000" };

    let joined = cabuya(
        client_home.path(),
        &["pair", "--join", &address, "--name", "box", "--pin", wrong],
    );
    assert!(!joined.status.success());
    let hosts = cabuya(client_home.path(), &["hosts"]);
    assert!(hosts.stdout.is_empty());
    // The guess burned the PIN, so the right one no longer works either.
    let right = cabuya(
        client_home.path(),
        &["pair", "--join", &address, "--name", "box", "--pin", &pin],
    );
    assert!(!right.status.success());
}

#[test]
fn pair_waits_for_one_joiner_grants_it_and_ends() {
    let _deadline = common::within(120);
    let port = echo_server();
    let target = format!("127.0.0.1:{port}");
    let remote_home = Dir::new("oneshot", "remote");
    let client_home = Dir::new("oneshot", "client");
    let grant = format!("tcp/1:{target}");
    let mut waiting = Running::start(
        remote_home.path(),
        &["pair", "--listen", "127.0.0.1:0", "--grant", &grant],
    );
    let address = waiting.line("listening");
    let pin = waiting.line("pin");

    // `serve` is somewhere else than where the pairing happened.
    let serving = Running::start(remote_home.path(), &["serve", "--listen", "127.0.0.1:0"]);
    let served_at = serving.line("listening");
    let joined = cabuya(
        client_home.path(),
        &[
            "pair", "--join", &address, "--name", "box", "--pin", &pin, "--at", &served_at,
        ],
    );
    assert!(
        joined.status.success(),
        "{}",
        String::from_utf8_lossy(&joined.stderr)
    );
    waiting.line("paired");
    assert!(waiting.child.wait().unwrap().success());

    let hosts = String::from_utf8(cabuya(client_home.path(), &["hosts"]).stdout).unwrap();
    assert!(
        hosts.starts_with("box ") && hosts.trim_end().ends_with(&served_at),
        "{hosts}"
    );
    let output = connect_with(client_home.path(), &["box", &target], b"through serve");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(output.stdout, b"through serve");

    assert!(
        cabuya(client_home.path(), &["forget", "box"])
            .status
            .success()
    );
    assert!(cabuya(client_home.path(), &["hosts"]).stdout.is_empty());
}

#[test]
fn connections_that_prove_nothing_keep_no_paired_peer_out() {
    crowded("seats", "tcp://127.0.0.1:0");
}

#[test]
fn callers_that_say_nothing_to_a_websocket_keep_no_paired_peer_out() {
    crowded("silent", "ws://127.0.0.1:0");
}

fn crowded(test: &str, listen: &str) {
    let _deadline = common::within(120);
    let port = echo_server();
    let target = format!("127.0.0.1:{port}");
    let pair = paired_over(test, listen, false, &[&format!("tcp/1:{target}")]);

    let mut waiting: Vec<_> = (0..5)
        .map(|_| TcpStream::connect(pair.socket()).unwrap())
        .collect();
    // The fifth took the seat of the first, long before the time a proof or a handshake may take.
    waiting[0]
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    match waiting[0].read(&mut [0; 1]) {
        Ok(0) => {}
        Ok(read) => panic!("{read} bytes were sent to a peer that proved nothing"),
        Err(error) => assert!(
            !matches!(
                error.kind(),
                std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
            ),
            "the first connection still stands"
        ),
    }

    let done = connect_with(
        pair.client_home.path(),
        &["box", &target],
        b"in all the same",
    );
    assert!(
        done.status.success(),
        "{}",
        String::from_utf8_lossy(&done.stderr)
    );
    assert_eq!(done.stdout, b"in all the same");
}

/// A peer as its files name it: throwaway keys the program wrote when it kept them by path.
struct OldPeer {
    /// The SHA-256 of the public key, in hex.
    id: &'static str,
    /// The base64 of its files, without their armor, so that no source file holds a key block.
    private: &'static str,
    public: &'static str,
}

struct OldPair {
    method: &'static str,
    remote: OldPeer,
    client: OldPeer,
}

const OLD_PAIRS: [OldPair; 2] = [
    OldPair {
        method: "noise",
        remote: OldPeer {
            id: "a42bb155e2daa926cefa97d1b65d3480a7926f3312fa5ec6bc10c142a1c3fcfc",
            private: "MC4CAQAwBQYDK2VuBCIEID2fIp0ER3XaVHhmhWaFFsVcqLxupAHiKtfyCJ//+KCp",
            public: "MCowBQYDK2VuAyEAyjm9uyhoYeIMIRIQE+I5lAmRoz0G6lTckbltPLvhpkI=",
        },
        client: OldPeer {
            id: "49ac557eb92c8fd91c63124d597e984edb1372e7767906e21092bed688760775",
            private: "MC4CAQAwBQYDK2VuBCIEIDu9XqkDsRlxANc+kZEkufpjHonzoq+SfzL2UfYqKYlB",
            public: "MCowBQYDK2VuAyEAN48pfBTsF0umGmZEyKf4zhCRnFI04EEl/4e4R9V1Ah8=",
        },
    },
    OldPair {
        method: "webcrypto",
        remote: OldPeer {
            id: "7a093e6215750592bee20d9496ce4b4a968278dd9c4b7da3fa2fe5af9f951527",
            private: "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgFXe59Qbo0cfUe0U4\nSPrlosWONxd/lQruZV4ArXPAx1ahRANCAATAPsLbTyi72lIiaTRG0RMA7aT/r8Q7\nmP/6XZ+FZb4CSBb4YLWftULvCu5RMrxxEtSAhgo86DUW/jtOH955ELkP",
            public: "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEwD7C208ou9pSImk0RtETAO2k/6/E\nO5j/+l2fhWW+AkgW+GC1n7VC7wruUTK8cRLUgIYKPOg1Fv47Th/eeRC5Dw==",
        },
        client: OldPeer {
            id: "2a9574896835c1091ec139fdd7ebb69a5f2f2c587ad270f656e3a16aa3b6f301",
            private: "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgcE2mdYu5aAp67JVY\n6IZnoD9OGgidrd4TiSaWyKCRCaGhRANCAATttO0h2IJyPFOOHaPRbAuCnAu58Z+L\ngRfhcsxIecip94a/sUbkPHrz8rkTNdPVN4YA5E8RKqzOrm6y9aXKbHLT",
            public: "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE7bTtIdiCcjxTjh2j0WwLgpwLufGf\ni4EX4XLMSHnIqfeGv7FG5Dx68/K5EzXT1TeGAORPESqszq5usvWlymxy0w==",
        },
    },
];

fn armored(label: &str, body: &str) -> String {
    format!("-----BEGIN {label}-----\n{body}\n-----END {label}-----\n")
}

/// Writes `peer`'s identity, and the key of `other` in the trust store `store`, as the files they were.
fn write_old_home(home: &Path, method: &str, peer: &OldPeer, store: &str, other: &OldPeer) {
    std::fs::write(home.join("identity"), armored("PRIVATE KEY", peer.private)).unwrap();
    let peers = home.join(store).join("peers");
    std::fs::create_dir_all(peers.join("waiting")).unwrap();
    std::fs::create_dir_all(peers.join("accepted")).unwrap();
    std::fs::write(
        peers.join("accepted").join(format!("{}.pem", other.id)),
        format!("Method: {method}\n{}", armored("PUBLIC KEY", other.public)),
    )
    .unwrap();
}

#[test]
fn a_home_written_before_the_keys_were_in_a_storage_keeps_working() {
    let _deadline = common::within(120);
    let target = format!("127.0.0.1:{}", echo_server());
    for OldPair {
        method,
        remote,
        client,
    } in &OLD_PAIRS
    {
        let remote_home = Dir::new("old", &format!("{method}-remote"));
        let client_home = Dir::new("old", &format!("{method}-client"));
        write_old_home(remote_home.path(), method, remote, "served", client);
        write_old_home(client_home.path(), method, client, "dialed", remote);
        for (home, peer) in [(&remote_home, remote), (&client_home, client)] {
            let id = cabuya(home.path(), &["id"]);
            assert_eq!(
                String::from_utf8_lossy(&id.stdout).trim_end(),
                format!("sha256:{} {method}", peer.id)
            );
        }
        let client_id = format!("sha256:{}", client.id);
        std::fs::write(
            remote_home.path().join("grants.json"),
            format!(
                r#"{{"peers":{{"{client_id}":{{"claims":{{}},"grants":["tcp/1","tcp/1:{target}"]}}}}}}"#
            ),
        )
        .unwrap();

        let remote_run = Running::start(remote_home.path(), &["serve", "--listen", "127.0.0.1:0"]);
        std::fs::write(
            client_home.path().join("hosts.json"),
            format!(
                r#"{{"hosts":{{"box":{{"address":"{}","peer":"sha256:{}"}}}}}}"#,
                remote_run.line("listening"),
                remote.id
            ),
        )
        .unwrap();
        let output = connect_with(client_home.path(), &["box", &target], b"as before");
        assert_eq!(
            output.stdout,
            b"as before",
            "{method}: {}",
            String::from_utf8_lossy(&output.stderr)
        );

        // The key the client is known by is the file that was there, and taking it away shuts the client out.
        let served = remote_home
            .path()
            .join("served/peers/accepted")
            .join(format!("{}.pem", client.id));
        assert!(served.exists());
        assert!(
            cabuya(remote_home.path(), &["revoke", &client_id])
                .status
                .success()
        );
        assert!(!served.exists());
        let again = connect_with(client_home.path(), &["box", &target], b"x");
        assert!(!again.status.success(), "{method}");

        for (home, peer) in [(&remote_home, remote), (&client_home, client)] {
            assert_eq!(
                std::fs::read_to_string(home.path().join("identity")).unwrap(),
                armored("PRIVATE KEY", peer.private)
            );
        }
    }
}

#[test]
fn the_program_keeps_its_keys_in_the_files_it_always_has() {
    let _deadline = common::within(120);
    let pair = paired("files", &[]);
    let host = cabuya(pair.remote_home.path(), &["id"]);
    let host = String::from_utf8(host.stdout).unwrap();
    let file = |id: &str| format!("{}.pem", id.strip_prefix("sha256:").unwrap());
    let served = pair.remote_home.path().join("served/peers/accepted");
    assert!(served.join(file(&pair.client_id)).is_file());
    let dialed = pair.client_home.path().join("dialed/peers/accepted");
    assert!(
        dialed
            .join(file(host.split_whitespace().next().unwrap()))
            .is_file()
    );
    let identity = pair.client_home.path().join("identity");
    assert!(identity.is_file());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::metadata(&identity).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }
}

#[test]
fn an_identity_of_another_method_is_refused_and_stays() {
    let _deadline = common::within(120);
    let home = Dir::new("method", "home");
    assert!(
        cabuya(home.path(), &["id", "--method", "webcrypto"])
            .status
            .success()
    );
    let before = std::fs::read(home.path().join("identity")).unwrap();
    let refused = cabuya(home.path(), &["id", "--method", "noise"]);
    assert_eq!(refused.status.code(), Some(2));
    let why = String::from_utf8_lossy(&refused.stderr);
    assert!(why.contains("proves by webcrypto, not noise"), "{why}");
    assert_eq!(std::fs::read(home.path().join("identity")).unwrap(), before);
}

#[test]
fn a_home_that_cannot_be_written_says_why() {
    let _deadline = common::within(120);
    let dir = Dir::new("unwritable", "parent");
    // A file where the folder should be.
    let home = dir.path().join("home");
    std::fs::write(&home, b"").unwrap();
    let refused = cabuya(&home, &["id"]);
    assert_eq!(refused.status.code(), Some(2));
    let why = String::from_utf8_lossy(&refused.stderr);
    assert!(why.contains(&*home.to_string_lossy()), "{why}");
    // The system's own words, which differ by platform.
    assert!(why.contains("(os error "), "{why} gives no system error");
}

/// A listener's certificate as a file held it when it was written by path, and its key: a throwaway pair valid until 4096.
const OLD_CERTIFICATE: &str = "\
MIIBfTCCASKgAwIBAgIUJa3v99Jg3pWhrSb64P8400KqnzswCgYIKoZIzj0EAwIw\n\
FTETMBEGA1UEAwwKY29xdWktcGVlcjAgFw03NTAxMDEwMDAwMDBaGA80MDk2MDEw\n\
MTAwMDAwMFowFTETMBEGA1UEAwwKY29xdWktcGVlcjBZMBMGByqGSM49AgEGCCqG\n\
SM49AwEHA0IABNXjyytvFc4EQEwQvhXGgcbJ/bbDJXmaFipa0OExvgmWDUs6WMa3\n\
88p0SVPOTslVZ/3dgjIEuCJvlMDsY+q7gw+jTjBMMB0GA1UdEQQWMBSCEmNvcXVp\n\
LXBlZXIuaW52YWxpZDAdBgNVHQ4EFgQUmSpnzc/7cF6bdaLJxyqWlcKfv0AwDAYD\n\
VR0TAQH/BAIwADAKBggqhkjOPQQDAgNJADBGAiEA5fzBbg9KwaUgx3E/lVs5DDx3\n\
SM3PF29J6NUFI3hqXQQCIQCC7Xk0AMIMEXcLCovm2cDGy9os4DoA8P8jrsFnKo7w\n\
DQ==";
const OLD_CERTIFICATE_KEY: &str = "\
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgBkf285fHaGo0BqIK\n\
oGxCKzpHpNQAMwMQKQnnxlQQA8+hRANCAATV48srbxXOBEBMEL4VxoHGyf22wyV5\n\
mhYqWtDhMb4Jlg1LOljGt/PKdElTzk7JVWf93YIyBLgib5TA7GPqu4MP";
const OLD_CERTIFICATE_HASH: &str =
    "sha256:c276f67db2a634f039a684723cedbb0424d27385b0e1d01f42e20c3c31042d88";

#[test]
fn a_certificate_file_written_before_storages_keeps_its_hash() {
    let _deadline = common::within(120);
    let home = Dir::new("oldcertificate", "home");
    let file = home.path().join("made.pem");
    let written =
        armored("CERTIFICATE", OLD_CERTIFICATE) + &armored("PRIVATE KEY", OLD_CERTIFICATE_KEY);
    std::fs::write(&file, &written).unwrap();

    let (folder, name) = Folder::of_file(&file).unwrap();
    let mut listening = Listening::default();
    listening.made.keep = Some((Arc::new(folder), name));
    let address = Address::parse("webtransport://127.0.0.1:0").unwrap();
    for _ in 0..2 {
        let listener = Listener::bind(&address, &listening).unwrap();
        assert_eq!(
            listener.certificate_hash().as_deref(),
            Some(OLD_CERTIFICATE_HASH)
        );
    }
    assert_eq!(std::fs::read_to_string(&file).unwrap(), written);
}
