//! The `cabuya` program, run as a person would run it: two homes, a pairing by PIN, `serve`, `connect` over standard input and output,
//! `forward`, and a grant taken away from a stream that is running.
#![allow(clippy::std_instead_of_core, clippy::std_instead_of_alloc)]

mod common;

use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdout, Command, Output, Stdio};
use std::sync::mpsc::{Receiver, RecvTimeoutError, channel};
use std::thread;
use std::time::Duration;

use cabuya::address::{Address, Opening, open};
use cabuya::auth::{Proof, Sealed, Trust, prove_out, read_identity};
use cabuya::forward;
use cabuya::mux::{Limits, Mux, Side};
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

    let identity = read_identity(&pair.client_home.path().join("identity")).unwrap();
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
