//! `vscode/1` over a link in memory: a server installed from an uploaded or downloaded archive, started, found running again and
//! reached through streams, with a stand-in for the server that the editor's real one is measured against separately. Nothing here
//! leaves the machine: the download is from a loopback address.
#![allow(clippy::std_instead_of_core, clippy::std_instead_of_alloc)]

mod common;

use common::standin::{archive, stop_servers};

use std::fs;
use std::io::{Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

use coqui_transport::{Channel, Failure};

use cabuya::link::{Host, Options, Services, serve};
use cabuya::mux::{Limits, Mux, Side, StreamEnd};
use cabuya::peers::{MemoryPeers, NoEvents, PeerRecord, PeerStore as _};
use cabuya::vscode::{self, Config, Error, Op, Request, State};

const COMMIT: &str = "0123456789abcdef0123456789abcdef01234567";
const WAIT: Duration = Duration::from_secs(20);

/// One direction of a link in memory, which can be cut, so whichever side serves it sees the link end.
struct Wire {
    out: Mutex<Option<mpsc::Sender<Vec<u8>>>>,
    incoming: Mutex<mpsc::Receiver<Vec<u8>>>,
}

impl Wire {
    fn cut(&self) {
        self.out.lock().unwrap().take();
    }
}

impl Channel for Wire {
    fn send(&self, message: &[u8]) -> Result<(), Failure> {
        let out = self.out.lock().unwrap();
        let out = out.as_ref().ok_or(Failure::PathLost)?;
        out.send(message.to_vec()).map_err(|_| Failure::PathLost)
    }

    fn receive(&self, timeout: Option<Duration>) -> Result<Option<Vec<u8>>, Failure> {
        let incoming = self.incoming.lock().unwrap();
        match incoming.recv_timeout(timeout.unwrap_or(Duration::from_secs(5))) {
            Ok(message) => Ok(Some(message)),
            Err(mpsc::RecvTimeoutError::Timeout) => Err(Failure::Timeout),
            Err(mpsc::RecvTimeoutError::Disconnected) => Ok(None),
        }
    }

    fn close(&self) {}
}

struct CutOnDrop<'a>(&'a Wire, &'a Wire);

impl Drop for CutOnDrop<'_> {
    fn drop(&mut self) {
        self.0.cut();
        self.1.cut();
    }
}

fn wires() -> (Wire, Wire) {
    let (a_out, b_in) = mpsc::channel();
    let (b_out, a_in) = mpsc::channel();
    let wire = |out, incoming| Wire {
        out: Mutex::new(Some(out)),
        incoming: Mutex::new(incoming),
    };
    (wire(a_out, a_in), wire(b_out, b_in))
}

/// A folder of the test's own, removed with the servers started in it when the test ends.
struct Scratch(PathBuf);

impl Scratch {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("cabuya-vscode-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn root(&self) -> PathBuf {
        self.0.join("servers")
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        stop_servers(&self.root());
        thread::sleep(Duration::from_millis(200));
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn granted() -> MemoryPeers {
    let store = MemoryPeers::default();
    store
        .put(&PeerRecord::new("peer").granting(vscode::PROTOCOL))
        .unwrap();
    store
}

/// `body` on the dialing side of a link whose answering side serves `vscode/1` under `config`, deciding against `store`.
fn with_link(store: &MemoryPeers, config: Config, body: impl FnOnce(&Mux<'_, Wire>) + Send) {
    let (ours, theirs) = wires();
    let services = vscode::serving(Services::default(), config);
    let mut options = Options::default();
    options.recheck = Duration::from_millis(20);
    thread::scope(|scope| {
        let host = Host {
            store,
            services: &services,
            events: &NoEvents,
        };
        let answered = &theirs;
        let cut = CutOnDrop(&ours, &theirs);
        let serving =
            scope.spawn(move || serve(answered, Side::Answered, options, None, "peer", &host));
        Mux::run(&ours, Side::Dialed, Limits::default(), None, body);
        drop(cut);
        serving.join().unwrap();
    });
}

fn prepared(file: &Path) -> impl FnMut() -> std::io::Result<Box<dyn Read + Send>> {
    let file = file.to_owned();
    move || Ok(Box::new(fs::File::open(&file)?) as Box<dyn Read + Send>)
}

fn started(mux: &Mux<'_, Wire>) -> vscode::Reply {
    let mut request = Request::new(Op::Start, COMMIT);
    request.accept_license = true;
    vscode::start(mux, &request).unwrap()
}

#[test]
fn an_uploaded_server_is_installed_once_and_found_again() {
    let _deadline = common::within(120);
    let scratch = Scratch::new("upload");
    let (file, digest) = archive(&scratch.0, COMMIT);
    with_link(&granted(), Config::new(scratch.root()), |mux| {
        let mut request = Request::new(Op::Prepare, COMMIT);
        request.offline = true;
        request.sha256 = Some(digest.clone());
        let mut source = prepared(&file);
        let reply = vscode::prepare(mux, &request, Some(&mut source)).unwrap();
        assert_eq!(reply.state, State::Installed);
        // The second ask needs no archive, and none is sent.
        let again = vscode::prepare(mux, &request, None).unwrap();
        assert_eq!(again.state, State::Present);
    });
    let installed = scratch.root().join("vscode-stable-linux-x64").join(COMMIT);
    assert!(installed.join("product.json").is_file());
    assert!(installed.join("bin").is_dir());
    let left: Vec<_> = fs::read_dir(scratch.root().join(".incoming"))
        .unwrap()
        .flatten()
        .collect();
    assert!(
        left.is_empty(),
        "the received archive was left behind: {left:?}"
    );
}

#[test]
fn an_upload_with_the_wrong_digest_installs_nothing() {
    let _deadline = common::within(120);
    let scratch = Scratch::new("digest");
    let (file, digest) = archive(&scratch.0, COMMIT);
    let wrong = format!(
        "{}{}",
        &digest[..63],
        if digest.ends_with('0') { '1' } else { '0' }
    );
    with_link(&granted(), Config::new(scratch.root()), |mux| {
        let mut request = Request::new(Op::Prepare, COMMIT);
        request.offline = true;
        request.sha256 = Some(wrong);
        let mut source = prepared(&file);
        match vscode::prepare(mux, &request, Some(&mut source)) {
            Err(Error::Failed(why)) => assert!(why.contains("SHA-256"), "{why}"),
            other => panic!("{other:?}"),
        }
    });
    assert!(
        !scratch
            .root()
            .join("vscode-stable-linux-x64")
            .join(COMMIT)
            .exists()
    );
}

#[test]
fn an_offline_host_with_no_archive_to_send_says_so() {
    let _deadline = common::within(120);
    let scratch = Scratch::new("noarchive");
    with_link(&granted(), Config::new(scratch.root()), |mux| {
        let mut request = Request::new(Op::Prepare, COMMIT);
        request.offline = true;
        request.sha256 = Some("0".repeat(64));
        assert!(matches!(
            vscode::prepare(mux, &request, None),
            Err(Error::NoArchive)
        ));
        // Nor can the host take an upload it cannot check.
        request.sha256 = None;
        match vscode::prepare(mux, &request, None) {
            Err(Error::Failed(why)) => assert!(why.contains("SHA-256"), "{why}"),
            other => panic!("{other:?}"),
        }
    });
}

/// Serves `file` to each request on a loopback port, as the one place a server is downloaded from.
fn download_server(file: &Path) -> (String, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}/server.tar.gz", listener.local_addr().unwrap());
    let body = fs::read(file).unwrap();
    let handle = thread::spawn(move || {
        let (mut connection, _) = listener.accept().unwrap();
        let mut request = vec![0_u8; 4096];
        let _ = connection.read(&mut request);
        let _ = write!(
            connection,
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        let _ = connection.write_all(&body);
        let _ = connection.shutdown(Shutdown::Both);
    });
    (url, handle)
}

#[test]
fn a_host_that_can_download_the_server_does() {
    let _deadline = common::within(120);
    let scratch = Scratch::new("download");
    let (file, digest) = archive(&scratch.0, COMMIT);
    let (url, served) = download_server(&file);
    with_link(&granted(), Config::new(scratch.root()), |mux| {
        let mut request = Request::new(Op::Prepare, COMMIT);
        request.url = Some(url.clone());
        request.sha256 = Some(digest.clone());
        let reply = vscode::prepare(mux, &request, None).unwrap();
        assert_eq!(reply.state, State::Installed);
    });
    served.join().unwrap();
    assert!(
        scratch
            .root()
            .join("vscode-stable-linux-x64")
            .join(COMMIT)
            .join("product.json")
            .is_file()
    );
}

#[test]
fn a_download_that_fails_asks_for_the_archive_and_takes_it() {
    let _deadline = common::within(120);
    let scratch = Scratch::new("fallback");
    let (file, digest) = archive(&scratch.0, COMMIT);
    // A port nothing listens on.
    let closed = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    with_link(&granted(), Config::new(scratch.root()), |mux| {
        let mut request = Request::new(Op::Prepare, COMMIT);
        request.url = Some(format!("http://{closed}/server.tar.gz"));
        request.sha256 = Some(digest.clone());
        assert!(matches!(
            vscode::prepare(mux, &request, None),
            Err(Error::NoArchive)
        ));
        let mut source = prepared(&file);
        let reply = vscode::prepare(mux, &request, Some(&mut source)).unwrap();
        assert_eq!(reply.state, State::Installed);
    });
}

#[test]
fn a_started_server_is_reached_by_streams_and_found_running_again() {
    let _deadline = common::within(180);
    let scratch = Scratch::new("start");
    let (file, digest) = archive(&scratch.0, COMMIT);
    with_link(&granted(), Config::new(scratch.root()), |mux| {
        let mut request = Request::new(Op::Prepare, COMMIT);
        request.offline = true;
        request.sha256 = Some(digest.clone());
        let mut source = prepared(&file);
        vscode::prepare(mux, &request, Some(&mut source)).unwrap();

        // The license is the person's to accept.
        match vscode::start(mux, &Request::new(Op::Start, COMMIT)) {
            Err(Error::Failed(why)) => assert!(why.contains("license"), "{why}"),
            other => panic!("{other:?}"),
        }
        let first = started(mux);
        assert_eq!(first.state, State::Started);
        let (port, token) = (first.port.unwrap(), first.token.clone().unwrap());
        assert!(token.len() >= 32);
        // A second ask finds the same server, with the same token.
        let second = started(mux);
        assert_eq!((second.port, second.token), (Some(port), Some(token)));

        // Several connections, each its own stream, each answered by the server it reached.
        let connect = Request::new(Op::Connect, COMMIT);
        for round in 0..3 {
            let message = format!("hello {round} ").repeat(5000);
            let echoed = through(mux, &connect, message.as_bytes());
            assert_eq!(echoed, message.as_bytes());
            // The server answers /version with its commit, the way the editor asks.
            let text = through(
                mux,
                &connect,
                b"GET /version HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
            );
            let text = String::from_utf8_lossy(&text);
            assert!(text.contains(COMMIT), "{text}");
        }
    });
}

/// One connection of the editor's: `asked` goes in through a local port, a stream carries it to the server, and what the server
/// answers comes back.
fn through(mux: &Mux<'_, Wire>, request: &Request, asked: &[u8]) -> Vec<u8> {
    let local = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = local.local_addr().unwrap();
    thread::scope(|scope| {
        scope.spawn(|| {
            let (connection, _) = local.accept().unwrap();
            let stream = vscode::connect(mux, request).unwrap();
            cabuya::forward::pump(&stream, &connection);
        });
        let mut client = TcpStream::connect(address).unwrap();
        client.set_read_timeout(Some(WAIT)).unwrap();
        client.write_all(asked).unwrap();
        let mut answer = vec![0_u8; 0];
        // An echo answers as much as it was sent; the version answers once and closes.
        let mut buffer = vec![0_u8; 65536];
        while answer.len() < asked.len() || asked.starts_with(b"GET ") {
            match client.read(&mut buffer) {
                Ok(0) | Err(_) => break,
                Ok(read) => answer.extend_from_slice(&buffer[..read]),
            }
        }
        let _ = client.shutdown(Shutdown::Both);
        answer
    })
}

#[test]
fn a_connection_before_the_server_started_is_refused_with_a_reason() {
    let _deadline = common::within(120);
    let scratch = Scratch::new("notstarted");
    with_link(&granted(), Config::new(scratch.root()), |mux| {
        let stream = vscode::connect(mux, &Request::new(Op::Connect, COMMIT)).unwrap();
        assert!(matches!(stream.receive(Some(WAIT)), Ok(None) | Err(_)));
        match stream.end() {
            Some(StreamEnd::Refused(why)) => assert!(why.contains("not started"), "{why}"),
            other => panic!("{other:?}"),
        }
    });
}

#[test]
fn a_server_that_ends_at_once_is_reported_with_its_log() {
    let _deadline = common::within(120);
    let scratch = Scratch::new("crash");
    let (file, digest) = archive(&scratch.0, COMMIT);
    with_link(&granted(), Config::new(scratch.root()), |mux| {
        let mut request = Request::new(Op::Prepare, COMMIT);
        request.offline = true;
        request.sha256 = Some(digest.clone());
        let mut source = prepared(&file);
        vscode::prepare(mux, &request, Some(&mut source)).unwrap();
    });
    // The server is told to fail by the program name it is started under.
    let program = scratch
        .root()
        .join("vscode-stable-linux-x64")
        .join(COMMIT)
        .join("bin");
    let product = program.parent().unwrap().join("product.json");
    fs::write(
        &product,
        fs::read_to_string(&product)
            .unwrap()
            .replace("code-server", "no-such-program"),
    )
    .unwrap();
    with_link(&granted(), Config::new(scratch.root()), |mux| {
        let mut request = Request::new(Op::Start, COMMIT);
        request.accept_license = true;
        match vscode::start(mux, &request) {
            // A program that is not there fails to spawn, or, as a script of Windows, ends with the shell's complaint in the log.
            Err(Error::Failed(why)) => assert!(
                why.contains("could not start") || why.contains("before it listened"),
                "{why}"
            ),
            other => panic!("{other:?}"),
        }
    });
}

#[test]
fn a_key_that_was_not_granted_is_refused_and_a_grant_taken_away_ends_the_stream() {
    let _deadline = common::within(180);
    let scratch = Scratch::new("grants");
    let (file, digest) = archive(&scratch.0, COMMIT);
    // Not granted: the open is refused with a reason before the service sees it.
    let none = MemoryPeers::default();
    none.put(&PeerRecord::new("peer").granting("tcp/1"))
        .unwrap();
    with_link(
        &none,
        Config::new(scratch.root()),
        |mux| match vscode::start(mux, &Request::new(Op::Start, COMMIT)) {
            Err(Error::Ended(why)) => assert!(why.starts_with("refused"), "{why}"),
            other => panic!("{other:?}"),
        },
    );
    // Granted, then not: a running connection ends Revoked.
    let store = granted();
    with_link(&store, Config::new(scratch.root()), |mux| {
        let mut request = Request::new(Op::Prepare, COMMIT);
        request.offline = true;
        request.sha256 = Some(digest.clone());
        let mut source = prepared(&file);
        vscode::prepare(mux, &request, Some(&mut source)).unwrap();
        started(mux);
        let stream = vscode::connect(mux, &Request::new(Op::Connect, COMMIT)).unwrap();
        stream.send(b"ping").unwrap();
        assert_eq!(
            stream.receive(Some(WAIT)).unwrap().as_deref(),
            Some(&b"ping"[..])
        );
        store.put(&PeerRecord::new("peer")).unwrap();
        let end = loop {
            match stream.receive(Some(WAIT)) {
                Ok(Some(_)) => {}
                _ => break stream.end(),
            }
        };
        assert!(matches!(end, Some(StreamEnd::Revoked(_))), "{end:?}");
    });
}

#[test]
fn a_request_that_names_a_path_is_refused() {
    let _deadline = common::within(120);
    let scratch = Scratch::new("path");
    with_link(&granted(), Config::new(scratch.root()), |mux| {
        for commit in ["../../escape", "0123456 789"] {
            match vscode::start(mux, &Request::new(Op::Start, commit)) {
                Err(Error::Ended(why)) => assert!(why.starts_with("refused"), "{why}"),
                other => panic!("{commit}: {other:?}"),
            }
        }
    });
    assert!(!scratch.0.join("escape").exists());
}
