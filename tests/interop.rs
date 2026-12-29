//! A link of this crate on one end and a link of `agentic-peer` on the other, over an in-memory channel: both sides, both
//! proof methods, a stream opened each way, and a stream ended by a grant taken away and by an admission refusing. And
//! questions each way with the JavaScript call layer, plain and packed, over a child's standard streams.
#![allow(clippy::std_instead_of_core, clippy::std_instead_of_alloc)]

mod common;

use std::io::{Read, Write};
use std::path::Path;
use std::process::{Child, ChildStdin, Command, Stdio};
#[cfg(feature = "pack")]
use std::sync::atomic::AtomicUsize;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender, channel};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use cabuya::ask::{Answerer, Limits, ask};
use coqui_transport::frame::LengthPrefix;
use coqui_transport::{Channel, Failure, StreamChannel, StreamChannelBuilder, memory};
use coqui_transport_previous as previous;
use previous::Channel as _;

const WAIT: Option<Duration> = Some(Duration::from_secs(20));

fn channels() -> (StreamChannel, StreamChannel) {
    let (one, other) = memory::pipe(1 << 20);
    let build = |stream| {
        StreamChannelBuilder::new()
            .codec(LengthPrefix::u32_le())
            .max_message(1 << 20)
            .stream(stream)
            .build()
            .unwrap()
    };
    (build(one), build(other))
}

/// What the answering side reports about the stream it opened toward the dialer.
type Report = Sender<String>;

/// How the dialing side makes the answering side take a permission away.
struct Controls {
    blocked: Arc<AtomicBool>,
    revoke_grant: Sender<()>,
}

/// The channel as agentic-peer's copy of the transport crate sees it: the same calls, with its own `Failure`.
struct Previous<'a>(&'a StreamChannel);

/// The channel as this crate sees it, by the same shape as [`Previous`], so one macro runs both stacks.
struct Current<'a>(&'a StreamChannel);

fn older(failure: Failure) -> previous::Failure {
    match failure {
        Failure::Unsupported => previous::Failure::Unsupported,
        Failure::Timeout => previous::Failure::Timeout,
        Failure::PathLost => previous::Failure::PathLost,
        Failure::NoProgress => previous::Failure::NoProgress,
        Failure::Protocol => previous::Failure::Protocol,
        Failure::Permission => previous::Failure::Permission,
        _ => previous::Failure::Cancelled,
    }
}

impl previous::Channel for Previous<'_> {
    fn send(&self, message: &[u8]) -> Result<(), previous::Failure> {
        self.0.send(message).map_err(older)
    }

    fn receive(&self, timeout: Option<Duration>) -> Result<Option<Vec<u8>>, previous::Failure> {
        self.0.receive(timeout).map_err(older)
    }

    fn close(&self) {
        self.0.close();
    }
}

impl Channel for Current<'_> {
    fn send(&self, message: &[u8]) -> Result<(), Failure> {
        self.0.send(message)
    }

    fn receive(&self, timeout: Option<Duration>) -> Result<Option<Vec<u8>>, Failure> {
        self.0.receive(timeout)
    }

    fn close(&self) {
        self.0.close();
    }

    fn wake(&self) {
        self.0.wake();
    }
}

macro_rules! stack {
    ($name:ident, $krate:ident, $wrap:ident, $transport:ident, $limits:expr) => {
        mod $name {
            use super::*;
            use $krate::auth::{Identity, Method, Proof, Sealed, Trust, prove, prove_out};
            use $krate::link::{Host, Options, Services, serve_with};
            use $krate::mux::{Mux, Side, StreamEnd};
            use $krate::peers::{MemoryPeers, NoEvents, PeerRecord, PeerStore};
            use $transport::{Channel, Failure};

            pub struct Party {
                identity: Identity,
            }

            pub fn party(noise: bool) -> Party {
                let method = if noise {
                    Method::Noise
                } else {
                    Method::WebCrypto
                };
                Party {
                    identity: Identity::generate(method).unwrap(),
                }
            }

            pub fn id(party: &Party) -> String {
                party.identity.peer_id().to_string()
            }

            /// Proves the answerer, then opens streams to it and ends them one way and another.
            pub fn dial(
                channel: &StreamChannel,
                party: &Party,
                server: String,
                controls: &Controls,
            ) {
                let wrapped = $wrap(channel);
                let channel = &wrapped;
                let proof = Proof::builder(party.identity.clone())
                    .responders(Trust::pinned([server.parse().unwrap()]))
                    .build()
                    .unwrap();
                let done = prove_out(&proof, channel, Duration::from_secs(20), 1 << 16).unwrap();
                assert_eq!(done.peer.to_string(), server);
                let sealed = Sealed::new(channel, done.session);
                Mux::run(&sealed, Side::Dialed, $limits, None, |mux| {
                    let echo = mux.open("echo/1").unwrap();
                    echo.send(b"hello").unwrap();
                    assert_eq!(echo.receive(WAIT).unwrap().unwrap(), b"echo:hello");

                    // The answering side opens a stream toward this one.
                    let incoming = mux
                        .accept(WAIT)
                        .unwrap()
                        .expect("a stream from the answerer");
                    assert_eq!(incoming.protocol, "back/1");
                    assert_eq!(incoming.metadata, b"cursor=7");
                    let back = incoming.stream;
                    assert_eq!(back.receive(WAIT).unwrap().unwrap(), b"from the answerer");
                    back.send(b"ack").unwrap();

                    // An admission refusing takes a running stream away, and a new open is refused.
                    let gated = mux.open("gated/1").unwrap();
                    gated.send(b"one").unwrap();
                    assert_eq!(gated.receive(WAIT).unwrap().unwrap(), b"echo:one");
                    controls.blocked.store(true, Ordering::SeqCst);
                    assert_eq!(gated.receive(WAIT), Err(Failure::Permission));
                    assert!(matches!(gated.end(), Some(StreamEnd::Revoked(_))));
                    assert_eq!(
                        mux.open("gated/1").unwrap().receive(WAIT),
                        Err(Failure::Permission)
                    );

                    // A grant taken away ends its stream and leaves the others.
                    controls.revoke_grant.send(()).unwrap();
                    assert_eq!(echo.receive(WAIT), Err(Failure::Permission));
                    assert!(matches!(echo.end(), Some(StreamEnd::Revoked(_))));
                    assert_eq!(
                        mux.open("echo/1").unwrap().receive(WAIT),
                        Err(Failure::Permission)
                    );
                    back.send(b"still open").unwrap();
                });
            }

            /// Proves the dialer, serves what it is granted, and opens one stream toward it.
            pub fn answer(
                channel: &StreamChannel,
                party: &Party,
                client: String,
                blocked: Arc<AtomicBool>,
                revoke_grant: Receiver<()>,
                report: Report,
            ) {
                let wrapped = $wrap(channel);
                let channel = &wrapped;
                let proof = Proof::builder(party.identity.clone())
                    .initiators(Trust::pinned([client.parse().unwrap()]))
                    .build()
                    .unwrap();
                let done = prove(&proof, channel, Duration::from_secs(20), 1 << 16).unwrap();
                assert_eq!(done.peer.to_string(), client);
                let peer = client.clone();
                let sealed = Sealed::new(channel, done.session);
                let store = MemoryPeers::default();
                store
                    .put(
                        &PeerRecord::new(&peer)
                            .granting("echo/1")
                            .granting("gated/1"),
                    )
                    .unwrap();
                let echo = || -> $krate::link::Handler {
                    Box::new(|stream, _| {
                        while let Ok(Some(message)) = stream.receive(WAIT) {
                            let mut answer = b"echo:".to_vec();
                            answer.extend_from_slice(&message);
                            if stream.send(&answer).is_err() {
                                break;
                            }
                        }
                    })
                };
                let services = Services::default().with("echo/1", echo()).with_admission(
                    "gated/1",
                    echo(),
                    Box::new(move |_, _| {
                        if blocked.load(Ordering::SeqCst) {
                            Err("blocked")
                        } else {
                            Ok(())
                        }
                    }),
                );
                let mut options = Options::default();
                options.limits = $limits;
                options.recheck = Duration::from_millis(20);
                let (store_ref, peer_ref) = (&store, &peer);
                serve_with(
                    &sealed,
                    Side::Answered,
                    options,
                    None,
                    &peer,
                    &Host {
                        store: &store,
                        services: &services,
                        events: &NoEvents,
                    },
                    move |mux| {
                        let back = mux.open_with("back/1", b"cursor=7").unwrap();
                        back.send(b"from the answerer").unwrap();
                        report
                            .send(format!(
                                "{:?}",
                                back.receive(WAIT).map(|m| m.map(String::from_utf8))
                            ))
                            .unwrap();
                        if revoke_grant.recv_timeout(Duration::from_secs(30)).is_ok() {
                            store_ref
                                .put(&PeerRecord::new(peer_ref).granting("gated/1"))
                                .unwrap();
                        }
                        // The dialer's last message arrives on the stream this side opened.
                        report
                            .send(format!(
                                "{:?}",
                                back.receive(WAIT).map(|m| m.map(String::from_utf8))
                            ))
                            .unwrap();
                    },
                );
            }
        }
    };
}

/// This crate's limits for a link with `agentic-peer` as it is pinned, which was built before `takes` and ends a link on one.
fn towards_older() -> cabuya::mux::Limits {
    let mut limits = cabuya::mux::Limits::default();
    limits.takes_packed = false;
    limits
}

stack!(link_side, cabuya, Current, coqui_transport, towards_older());
stack!(
    peer_side,
    agentic_peer,
    Previous,
    previous,
    agentic_peer::mux::Limits::default()
);

/// One run of a link: `dial` and `answer` are each a different library's side.
fn run(
    dial: impl FnOnce(&StreamChannel, &Controls) + Send,
    answer: impl FnOnce(&StreamChannel, Arc<AtomicBool>, Receiver<()>, Report) + Send,
) {
    let (near, far) = channels();
    let blocked = Arc::new(AtomicBool::new(false));
    let (revoke_grant, revoke_seen) = channel();
    let (report, reports) = channel();
    let controls = Controls {
        blocked: Arc::clone(&blocked),
        revoke_grant,
    };
    thread::scope(|scope| {
        let answering = scope.spawn(|| answer(&far, blocked, revoke_seen, report));
        // A failed assertion on the dialing side must still end the link, or the answering side waits for it.
        let dialed =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| dial(&near, &controls)));
        near.close();
        if let Err(panic) = dialed {
            std::panic::resume_unwind(panic);
        }
        answering.join().unwrap();
    });
    assert_eq!(
        reports.recv().unwrap(),
        "Ok(Some(Ok(\"ack\")))",
        "the dialer answered the stream the answering side opened"
    );
    assert_eq!(
        reports.recv().unwrap(),
        "Ok(Some(Ok(\"still open\")))",
        "and that stream survived the revocations"
    );
}

#[test]
fn this_crate_dials_and_agentic_peer_answers_under_each_method() {
    let _deadline = common::within(90);
    for noise in [true, false] {
        let (dialer, answerer) = (link_side::party(noise), peer_side::party(noise));
        let (dialer_id, answerer_id) = (link_side::id(&dialer), peer_side::id(&answerer));
        run(
            |channel, controls| link_side::dial(channel, &dialer, answerer_id, controls),
            |channel, blocked, revoke, report| {
                peer_side::answer(channel, &answerer, dialer_id, blocked, revoke, report);
            },
        );
    }
}

#[test]
fn agentic_peer_dials_and_this_crate_answers_under_each_method() {
    let _deadline = common::within(90);
    for noise in [true, false] {
        let (dialer, answerer) = (peer_side::party(noise), link_side::party(noise));
        let (dialer_id, answerer_id) = (peer_side::id(&dialer), link_side::id(&answerer));
        run(
            |channel, controls| peer_side::dial(channel, &dialer, answerer_id, controls),
            |channel, blocked, revoke, report| {
                link_side::answer(channel, &answerer, dialer_id, blocked, revoke, report);
            },
        );
    }
}

#[test]
fn endpoints_of_different_methods_do_not_prove_in_either_direction() {
    let _deadline = common::within(90);
    use agentic_peer::auth as theirs;
    use cabuya::auth as ours;

    for (ours_noise, theirs_noise) in [(true, false), (false, true)] {
        let method = |noise| {
            if noise {
                ours::Method::Noise
            } else {
                ours::Method::WebCrypto
            }
        };
        let dialer = ours::Identity::generate(method(ours_noise)).unwrap();
        let answerer = theirs::Identity::generate(if theirs_noise {
            theirs::Method::Noise
        } else {
            theirs::Method::WebCrypto
        })
        .unwrap();
        let dialing = ours::Proof::builder(dialer.clone())
            .responders(ours::Trust::pinned([answerer
                .peer_id()
                .to_string()
                .parse()
                .unwrap()]))
            .build()
            .unwrap();
        let answering = theirs::Proof::builder(answerer.clone())
            .initiators(theirs::Trust::pinned([dialer
                .peer_id()
                .to_string()
                .parse()
                .unwrap()]))
            .build()
            .unwrap();
        let (near, far) = channels();
        thread::scope(|scope| {
            let answered = scope.spawn(|| {
                let outcome =
                    theirs::prove(&answering, &Previous(&far), Duration::from_secs(5), 1 << 16);
                far.close();
                outcome.is_err()
            });
            let dialed = ours::prove_out(&dialing, &near, Duration::from_secs(5), 1 << 16);
            near.close();
            assert!(dialed.is_err(), "a method is chosen per endpoint");
            assert!(answered.join().unwrap(), "and never negotiated");
        });
    }
}

/// Each side's messages, by number: sizes around and past a window of 8 bytes, so a message often begins on credit of one byte.
fn flow_message(at: usize) -> Vec<u8> {
    vec![u8::try_from(at % 251).unwrap(); [1, 3, 8, 5, 20, 2][at % 6]]
}

/// Over one stream, sends `count` messages on a thread of its own while reading the peer's `count`, then reads the peer's finish.
/// A send waiting out `send_wait` would be a stall, since each side gives credit back by its own rule.
macro_rules! talk {
    ($stream:expr, $count:expr) => {{
        let stream = $stream;
        thread::scope(|scope| {
            scope.spawn(|| {
                for at in 0..$count {
                    stream.send(&flow_message(at)).unwrap();
                }
                stream.finish().unwrap();
            });
            for at in 0..$count {
                assert_eq!(stream.receive(WAIT).unwrap().unwrap(), flow_message(at));
            }
            assert_eq!(stream.receive(WAIT), Ok(None));
        });
    }};
}

/// Flow control between this crate's mux, which gives credit back by half windows and when its reader goes quiet, and
/// agentic-peer's, which gives it back for each message read, over a window smaller than most messages: both send and read at once.
fn flow_both_ways(this_crate_dials: bool) {
    const COUNT: usize = 600;
    let (near, far) = channels();
    let ours_on = if this_crate_dials { &near } else { &far };
    let theirs_on = if this_crate_dials { &far } else { &near };
    let (ours, theirs) = (Current(ours_on), Previous(theirs_on));
    let mut our_limits = towards_older();
    our_limits.window = 8;
    our_limits.max_frame = 16;
    our_limits.send_wait = Duration::from_secs(10);
    let mut their_limits = agentic_peer::mux::Limits::default();
    their_limits.window = 8;
    their_limits.max_frame = 16;
    their_limits.send_wait = Duration::from_secs(10);
    let (our_side, their_side) = if this_crate_dials {
        (cabuya::mux::Side::Dialed, agentic_peer::mux::Side::Answered)
    } else {
        (cabuya::mux::Side::Answered, agentic_peer::mux::Side::Dialed)
    };
    thread::scope(|scope| {
        scope.spawn(|| {
            agentic_peer::mux::Mux::run(&theirs, their_side, their_limits, None, |mux| {
                let stream = if this_crate_dials {
                    mux.accept(WAIT).unwrap().unwrap().stream
                } else {
                    mux.open("flow/1").unwrap()
                };
                talk!(&stream, COUNT);
            });
        });
        cabuya::mux::Mux::run(&ours, our_side, our_limits, None, |mux| {
            let stream = if this_crate_dials {
                mux.open("flow/1").unwrap()
            } else {
                mux.accept(WAIT).unwrap().unwrap().stream
            };
            talk!(&stream, COUNT);
        });
    });
}

#[test]
fn credit_by_half_windows_meets_credit_for_each_message_both_ways_round() {
    let _deadline = common::within(90);
    flow_both_ways(true);
    flow_both_ways(false);
}

/// A child's standard streams as a link: each message is a little-endian `u32` length, then its bytes.
struct Streams {
    input: Mutex<ChildStdin>,
    output: Mutex<Receiver<Vec<u8>>>,
}

impl Channel for Streams {
    fn send(&self, message: &[u8]) -> Result<(), Failure> {
        let mut framed = u32::try_from(message.len()).unwrap().to_le_bytes().to_vec();
        framed.extend_from_slice(message);
        let mut input = self.input.lock().unwrap();
        input
            .write_all(&framed)
            .and_then(|()| input.flush())
            .map_err(|_| Failure::PathLost)
    }

    fn receive(&self, timeout: Option<Duration>) -> Result<Option<Vec<u8>>, Failure> {
        let output = self.output.lock().unwrap();
        match output.recv_timeout(timeout.unwrap_or(Duration::from_secs(20))) {
            Ok(message) => Ok(Some(message)),
            Err(RecvTimeoutError::Disconnected) => Ok(None),
            Err(RecvTimeoutError::Timeout) => Err(Failure::Timeout),
        }
    }

    fn close(&self) {}
}

/// A script of this folder under Node, with its standard streams as a link, and the thread reading them. `None`, having said
/// so, where there is no Node.
fn javascript(script: &str) -> Option<(Child, Streams, thread::JoinHandle<()>)> {
    let Some(node) = common::node() else {
        eprintln!("SKIPPED: needs Node 22 or later, on the path or named by CABUYA_TEST_NODE");
        return None;
    };
    let mut node = Command::new(node)
        .arg(
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("tests")
                .join(script),
        )
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdout = node.stdout.take().unwrap();
    let (messages, output) = channel();
    let reader = thread::spawn(move || {
        let mut length = [0; 4];
        while stdout.read_exact(&mut length).is_ok() {
            let mut message = vec![0; u32::from_le_bytes(length) as usize];
            if stdout.read_exact(&mut message).is_err() || messages.send(message).is_err() {
                return;
            }
        }
    });
    let link = Streams {
        input: Mutex::new(node.stdin.take().unwrap()),
        output: Mutex::new(output),
    };
    Some((node, link, reader))
}

#[test]
fn a_question_is_asked_and_answered_each_way_with_javascript() {
    let _deadline = common::within(90);
    let Some((mut node, link, reader)) = javascript("asked_and_answered.mjs") else {
        return;
    };
    let limits = cabuya::mux::Limits::default();
    cabuya::mux::Mux::run(&link, cabuya::mux::Side::Dialed, limits, None, |mux| {
        let call = Limits::default();
        let answer = ask(mux, "js/1", b"", b"from rust", call).unwrap();
        assert_eq!(
            answer.read_all().unwrap(),
            [b"javascript heard".to_vec(), b"from rust".to_vec()]
        );

        let incoming = mux
            .accept(WAIT)
            .unwrap()
            .expect("a question from the child");
        assert_eq!(incoming.protocol, "rust/1");
        assert_eq!(incoming.metadata, b"meta");
        let (question, mut reply) = Answerer::read(&incoming.stream, call).unwrap();
        assert_eq!(question, b"from javascript");
        reply.send(b"rust heard").unwrap();
        reply.send(&question).unwrap();
        reply.finish().unwrap();
        // The child leaves once it has read the whole answer.
        assert!(node.wait().unwrap().success());
    });
    reader.join().unwrap();
}

/// A link that counts the bytes of the messages it carries, each way.
#[cfg(feature = "pack")]
struct Carried {
    link: Streams,
    sent: AtomicUsize,
    received: AtomicUsize,
}

#[cfg(feature = "pack")]
impl Channel for Carried {
    fn send(&self, message: &[u8]) -> Result<(), Failure> {
        self.sent.fetch_add(message.len(), Ordering::Relaxed);
        self.link.send(message)
    }

    fn receive(&self, timeout: Option<Duration>) -> Result<Option<Vec<u8>>, Failure> {
        let message = self.link.receive(timeout)?;
        let length = message.as_ref().map_or(0, Vec::len);
        self.received.fetch_add(length, Ordering::Relaxed);
        Ok(message)
    }

    fn close(&self) {}
}

#[cfg(feature = "pack")]
#[test]
fn packed_messages_cross_to_javascript_and_back() {
    let _deadline = common::within(90);
    let Some((mut node, link, reader)) = javascript("packed_both_ways.mjs") else {
        return;
    };
    let link = Carried {
        link,
        sent: AtomicUsize::new(0),
        received: AtomicUsize::new(0),
    };
    let list: Vec<u8> = (0..4000)
        .flat_map(|id| format!("{{\"id\":{id},\"name\":\"entry {id}\"}},").into_bytes())
        .collect();
    let mut limits = cabuya::mux::Limits::default();
    limits.max_frame = 1024;
    let mut call = Limits::default();
    call.pack_from = Some(100);
    cabuya::mux::Mux::run(&link, cabuya::mux::Side::Dialed, limits, None, |mux| {
        for (protocol, asked) in [("rust/1", &b"the list"[..]), ("rust/2", &list)] {
            let incoming = mux
                .accept(WAIT)
                .unwrap()
                .expect("a question from the child");
            assert_eq!(incoming.protocol, protocol);
            let (question, mut reply) = Answerer::read(&incoming.stream, call).unwrap();
            assert_eq!(question, asked);
            reply.send(&list).unwrap();
            reply.finish().unwrap();
        }
        let answer = ask(mux, "js/1", b"", &list, call).unwrap();
        assert_eq!(answer.read_all().unwrap(), std::slice::from_ref(&list));
        assert!(node.wait().unwrap().success());
    });
    reader.join().unwrap();
    // Three copies of the list left and two came, each way in fewer bytes than one plain copy.
    let (sent, received) = (link.sent.into_inner(), link.received.into_inner());
    assert!(sent < list.len(), "{sent} sent for three of {}", list.len());
    assert!(
        received < list.len(),
        "{received} received for two of {}",
        list.len()
    );
}
