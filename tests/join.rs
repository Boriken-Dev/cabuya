//! `link::join`: a stream of one link joined to a stream of another, over two links in memory with a peer on each outer end.
#![allow(clippy::std_instead_of_core, clippy::std_instead_of_alloc)]

mod common;

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender, channel as queue};
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::thread;
use std::time::{Duration, Instant};

use cabuya::link::{JoinCounts, JoinEnd, JoinOptions, join, join_with};
use cabuya::mux::{CloseReason, Heartbeat, Limits, LinkStream, Mux, Side, Stream, StreamEnd};
use coqui_transport::{Channel, Failure};

const WAIT: Option<Duration> = Some(Duration::from_secs(10));
const POLL: Duration = Duration::from_millis(20);

/// A thread count means something only while no other test runs, so the one that counts threads holds this for writing.
static EXCLUSIVE: RwLock<()> = RwLock::new(());

/// One end of a link in memory, which can be told that its path is lost.
struct Wire {
    out: Sender<Vec<u8>>,
    incoming: Mutex<Receiver<Vec<u8>>>,
    lost: AtomicBool,
}

impl Wire {
    fn lose(&self) {
        self.lost.store(true, Ordering::SeqCst);
    }
}

impl Channel for Wire {
    fn send(&self, message: &[u8]) -> Result<(), Failure> {
        self.out
            .send(message.to_vec())
            .map_err(|_| Failure::PathLost)
    }

    fn receive(&self, timeout: Option<Duration>) -> Result<Option<Vec<u8>>, Failure> {
        if self.lost.load(Ordering::SeqCst) {
            return Err(Failure::PathLost);
        }
        let wait = timeout.unwrap_or(Duration::from_secs(5)).min(POLL);
        match self.incoming.lock().unwrap().recv_timeout(wait) {
            Ok(message) => Ok(Some(message)),
            Err(RecvTimeoutError::Timeout) => Err(Failure::Timeout),
            Err(RecvTimeoutError::Disconnected) => Ok(None),
        }
    }

    fn close(&self) {}
}

fn wires() -> (Wire, Wire) {
    let (a_out, b_in) = queue();
    let (b_out, a_in) = queue();
    let wire = |out, incoming| Wire {
        out,
        incoming: Mutex::new(incoming),
        lost: AtomicBool::new(false),
    };
    (wire(a_out, a_in), wire(b_out, b_in))
}

type S<'c> = Stream<'c, Wire>;
type M<'c> = Mux<'c, Wire>;

struct SetOnDrop<'a>(&'a AtomicBool);

impl Drop for SetOnDrop<'_> {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

/// Two links, `l1` between the first peer and the gateway and `l2` between the gateway and the second peer, each end running its
/// own mux. The peers keep their muxes until the gateway is done, so what they hold stays open as long as it runs.
fn links<P1, G, P2>(l1: Limits, l2: Limits, peer1: P1, gateway: G, peer2: P2)
where
    P1: FnOnce(&M<'_>) + Send,
    G: FnOnce(&M<'_>, &M<'_>, &Wire, &Wire),
    P2: FnOnce(&M<'_>) + Send,
{
    let _shared = EXCLUSIVE.read().unwrap_or_else(PoisonError::into_inner);
    rig(l1, l2, peer1, gateway, peer2);
}

fn rig<P1, G, P2>(l1: Limits, l2: Limits, peer1: P1, gateway: G, peer2: P2)
where
    P1: FnOnce(&M<'_>) + Send,
    G: FnOnce(&M<'_>, &M<'_>, &Wire, &Wire),
    P2: FnOnce(&M<'_>) + Send,
{
    let (p1, g1) = wires();
    let (g2, p2) = wires();
    let done = AtomicBool::new(false);
    let (p1, p2, g1, g2, done) = (&p1, &p2, &g1, &g2, &done);
    let hold = |done: &AtomicBool| {
        while !done.load(Ordering::SeqCst) {
            thread::sleep(Duration::from_millis(1));
        }
    };
    thread::scope(|scope| {
        scope.spawn(move || {
            Mux::run(p1, Side::Dialed, l1, None, |mux| {
                peer1(mux);
                hold(done);
            });
        });
        scope.spawn(move || {
            Mux::run(p2, Side::Answered, l2, None, |mux| {
                peer2(mux);
                hold(done);
            });
        });
        Mux::run(g1, Side::Answered, l1, None, |one| {
            Mux::run(g2, Side::Dialed, l2, None, |two| {
                let _done = SetOnDrop(done);
                gateway(one, two, g1, g2);
            });
        });
    });
}

/// One stream on each link: the first peer's, the gateway's two, and the second peer's.
fn streams<P1, G, P2>(l1: Limits, l2: Limits, peer1: P1, gateway: G, peer2: P2)
where
    P1: FnOnce(&S<'_>) + Send,
    G: FnOnce(&S<'_>, &S<'_>),
    P2: FnOnce(&S<'_>) + Send,
{
    links(
        l1,
        l2,
        |mux| peer1(&mux.open("x/1").unwrap()),
        |one, two, _, _| {
            let a = one.accept(WAIT).unwrap().unwrap().stream;
            let b = two.open("y/1").unwrap();
            gateway(&a, &b);
        },
        |mux| peer2(&mux.accept(WAIT).unwrap().unwrap().stream),
    );
}

fn small() -> Limits {
    let mut limits = Limits::default();
    limits.window = 32 * 1024;
    limits.max_window = 32 * 1024;
    limits.max_message = 16 * 1024;
    limits.max_frame = 4096;
    limits
}

fn quick() -> JoinOptions {
    let mut options = JoinOptions::default();
    options.poll = POLL;
    options
}

fn payload(tag: u8, index: usize, size: usize) -> Vec<u8> {
    (0..size)
        .map(|at| u8::try_from((at * 31 + index * 7 + usize::from(tag)) % 251).unwrap())
        .collect()
}

/// What a peer reads until its stream says it is over.
fn read_to_end(stream: &S<'_>) -> (Vec<Vec<u8>>, Result<(), Failure>) {
    let mut got = Vec::new();
    loop {
        match stream.receive(WAIT) {
            Ok(Some(message)) => got.push(message),
            Ok(None) => return (got, Ok(())),
            Err(failure) => return (got, Err(failure)),
        }
    }
}

/// How a stream ended, once it has.
fn ended(stream: &S<'_>) -> StreamEnd {
    let until = Instant::now() + Duration::from_secs(10);
    loop {
        if let Some(end) = stream.end() {
            return end;
        }
        assert!(Instant::now() < until, "the stream did not end");
        thread::sleep(Duration::from_millis(1));
    }
}

fn until(mut condition: impl FnMut() -> bool) {
    let until = Instant::now() + Duration::from_secs(10);
    while !condition() {
        assert!(Instant::now() < until, "the condition never held");
        thread::sleep(Duration::from_millis(1));
    }
}

fn indexed(index: u32, size: usize) -> Vec<u8> {
    let mut message = payload(9, index as usize, size);
    message[..4].copy_from_slice(&index.to_le_bytes());
    message
}

#[test]
fn messages_pass_both_ways_at_once_in_order_and_are_counted() {
    let _deadline = common::within(60);
    let sizes: Vec<usize> = [1, 2, 3, 100, 999, 4096, 5000, 16 * 1024]
        .into_iter()
        .cycle()
        .take(32)
        .collect();
    let total: u64 = sizes.iter().map(|&size| size as u64).sum();
    let peer = |tag: u8, sizes: Vec<usize>| {
        move |stream: &S<'_>| {
            let theirs = 3 - tag;
            thread::scope(|scope| {
                scope.spawn(|| {
                    for (index, &size) in sizes.iter().enumerate() {
                        stream.send(&payload(tag, index, size)).unwrap();
                    }
                    stream.finish().unwrap();
                });
                let (got, end) = read_to_end(stream);
                assert_eq!(end, Ok(()));
                assert!(stream.finished_by_peer());
                assert_eq!(got.len(), sizes.len());
                for (index, message) in got.iter().enumerate() {
                    assert_eq!(*message, payload(theirs, index, sizes[index]));
                }
            });
        }
    };
    streams(
        small(),
        small(),
        peer(1, sizes.clone()),
        |a, b| {
            let counts = Arc::new(JoinCounts::default());
            let mut options = quick();
            options.counts = Some(Arc::clone(&counts));
            let joined = join_with(a, b, &options);
            assert_eq!(joined.end, JoinEnd::Finished);
            assert_eq!((joined.a_to_b, joined.b_to_a), (total, total));
            assert_eq!((counts.a_to_b(), counts.b_to_a()), (total, total));
            assert_eq!(a.life_is_gone(), (true, true));
            assert_eq!(b.life_is_gone(), (true, true));
        },
        peer(2, sizes.clone()),
    );
}

/// What a joined stream looks like afterwards: closed here, and nothing left in its link's table.
trait Afterwards {
    fn life_is_gone(&self) -> (bool, bool);
}

impl Afterwards for S<'_> {
    fn life_is_gone(&self) -> (bool, bool) {
        (
            LinkStream::life(self) == cabuya::mux::StreamLife::Gone,
            LinkStream::closed_here(self).is_some(),
        )
    }
}

#[test]
fn a_reader_that_stops_stops_the_far_writer_and_it_goes_on_when_the_reader_does() {
    let _deadline = common::within(60);
    let window: u64 = 32 * 1024;
    let (stuck_tx, stuck_rx) = queue::<u32>();
    let (read_tx, read_rx) = queue::<()>();
    streams(
        small(),
        small(),
        move |stream| {
            let mut index = 0_u32;
            loop {
                match stream.send(&indexed(index, 1000)) {
                    Ok(()) => index += 1,
                    Err(Failure::NoProgress) => break,
                    Err(failure) => panic!("{failure}"),
                }
            }
            // Nothing more is taken while the far reader reads nothing, and the message that was not taken goes again.
            thread::sleep(Duration::from_millis(200));
            assert_eq!(stream.send(&indexed(index, 1000)), Err(Failure::NoProgress));
            stuck_tx.send(index).unwrap();
            read_rx.recv_timeout(Duration::from_secs(20)).unwrap();
            for next in index..index + 10 {
                stream.send(&indexed(next, 1000)).unwrap();
            }
            stream.finish().unwrap();
            let (_, end) = read_to_end(stream);
            assert_eq!(end, Ok(()));
        },
        |a, b| {
            let joined = join_with(a, b, &quick());
            assert_eq!(joined.end, JoinEnd::Finished);
        },
        move |stream| {
            let accepted = stuck_rx.recv_timeout(Duration::from_secs(20)).unwrap();
            // The two windows and one message in the join, and nothing else.
            let held = u64::from(accepted) * 1000;
            assert!(held >= window, "{held}");
            assert!(held <= 2 * window + 3000, "{held}");
            for index in 0..accepted {
                let message = stream.receive(WAIT).unwrap().unwrap();
                assert_eq!(message, indexed(index, 1000));
            }
            read_tx.send(()).unwrap();
            for index in accepted..accepted + 10 {
                let message = stream.receive(WAIT).unwrap().unwrap();
                assert_eq!(message, indexed(index, 1000));
            }
            stream.finish().unwrap();
            let (rest, end) = read_to_end(stream);
            assert_eq!((rest.len(), end), (0, Ok(())));
        },
    );
}

#[test]
fn a_finish_passes_across_and_the_other_direction_goes_on() {
    let _deadline = common::within(60);
    let running = AtomicBool::new(true);
    let running = &running;
    streams(
        small(),
        small(),
        |stream| {
            for index in 0..3 {
                stream.send(&payload(1, index, 700)).unwrap();
            }
            stream.finish().unwrap();
            let (got, end) = read_to_end(stream);
            assert_eq!((got.len(), end), (5, Ok(())));
            for (index, message) in got.iter().enumerate() {
                assert_eq!(*message, payload(2, index, 300));
            }
            assert!(stream.finished_by_peer());
        },
        |a, b| {
            let joined = join_with(a, b, &quick());
            running.store(false, Ordering::SeqCst);
            assert_eq!(joined.end, JoinEnd::Finished);
            assert_eq!((joined.a_to_b, joined.b_to_a), (3 * 700, 5 * 300));
        },
        |stream| {
            let (got, end) = read_to_end(stream);
            assert_eq!((got.len(), end), (3, Ok(())));
            assert!(stream.finished_by_peer());
            for index in 0..5 {
                thread::sleep(Duration::from_millis(40));
                // Its peer finished a while ago, and the join is still there for what this side sends.
                assert!(running.load(Ordering::SeqCst));
                stream.send(&payload(2, index, 300)).unwrap();
            }
            stream.finish().unwrap();
        },
    );
}

/// The end a peer of the far stream reads for each way a stream can end, and how the join names it.
fn each_end(
    first_closes: bool,
    reason: CloseReason,
    text: &'static str,
    expected: StreamEnd,
    sent: usize,
) {
    let closer = move |stream: &S<'_>| {
        for index in 0..sent {
            stream.send(&payload(5, index, 64)).unwrap();
        }
        stream.close_with(reason, text);
    };
    let far = {
        let expected = expected.clone();
        move |stream: &S<'_>| {
            let (got, end) = read_to_end(stream);
            if reason == CloseReason::Done {
                // Whatever was sent in order arrives, and the end says it was not a finish.
                assert_eq!((got.len(), end), (sent, Ok(())));
                assert!(!stream.finished_by_peer());
            } else {
                assert!(end.is_err(), "{end:?}");
            }
            assert_eq!(ended(stream), expected);
        }
    };
    let gateway = |a: &S<'_>, b: &S<'_>| {
        let joined = join_with(a, b, &quick());
        let want = if first_closes {
            JoinEnd::A(expected.clone())
        } else {
            JoinEnd::B(expected.clone())
        };
        assert_eq!(joined.end, want);
        assert_eq!(a.life_is_gone(), (true, true));
        assert_eq!(b.life_is_gone(), (true, true));
    };
    if first_closes {
        streams(small(), small(), closer, gateway, far);
    } else {
        streams(small(), small(), far, gateway, closer);
    }
}

#[test]
fn each_end_a_stream_can_have_passes_across_with_its_reason_and_text() {
    let _deadline = common::within(120);
    for first_closes in [true, false] {
        each_end(
            first_closes,
            CloseReason::Refused,
            "not here",
            StreamEnd::Refused("not here".to_owned()),
            0,
        );
        each_end(
            first_closes,
            CloseReason::Superseded,
            "a newer one",
            StreamEnd::Superseded("a newer one".to_owned()),
            0,
        );
        each_end(
            first_closes,
            CloseReason::Revoked,
            "signed out",
            StreamEnd::Revoked("signed out".to_owned()),
            0,
        );
        each_end(first_closes, CloseReason::Broken, "", StreamEnd::Broken, 0);
    }
}

#[test]
fn an_orderly_close_without_finish_is_an_end_after_what_was_sent() {
    let _deadline = common::within(60);
    for first_closes in [true, false] {
        each_end(
            first_closes,
            CloseReason::Done,
            "",
            StreamEnd::PeerClosed,
            5,
        );
    }
}

#[test]
fn a_lost_link_reads_as_cut_short_and_never_as_finished() {
    let _deadline = common::within(60);
    let (arrived_tx, arrived_rx) = queue::<()>();
    let (over_tx, over_rx) = queue::<()>();
    links(
        small(),
        small(),
        move |mux| {
            let stream = mux.open("x/1").unwrap();
            stream.send(b"before").unwrap();
            // Open until the join is over, so the lost link is the only end there is.
            over_rx.recv_timeout(Duration::from_secs(30)).unwrap();
        },
        move |one, two, first, _| {
            let a = one.accept(WAIT).unwrap().unwrap().stream;
            let b = two.open("y/1").unwrap();
            let joined = thread::scope(|scope| {
                scope.spawn(move || {
                    arrived_rx.recv_timeout(Duration::from_secs(30)).unwrap();
                    first.lose();
                });
                join_with(&a, &b, &quick())
            });
            over_tx.send(()).unwrap();
            assert_eq!(
                joined.end,
                JoinEnd::A(StreamEnd::LinkLost(Failure::PathLost))
            );
        },
        move |mux| {
            let stream = mux.accept(WAIT).unwrap().unwrap().stream;
            assert_eq!(stream.receive(WAIT), Ok(Some(b"before".to_vec())));
            arrived_tx.send(()).unwrap();
            let (got, end) = read_to_end(&stream);
            assert_eq!(got, Vec::<Vec<u8>>::new());
            assert_eq!(end, Err(Failure::Protocol));
            assert_eq!(ended(&stream), StreamEnd::Broken);
            assert!(!stream.finished_by_peer());
        },
    );
}

/// The host closes one of the two streams from another thread: both peers read `Revoked`, and the join is over within a bounded time.
fn host_closes(first: bool, blocked: bool) {
    let (stuck_tx, stuck_rx) = queue::<()>();
    // A send that waited for credit this long would hold the join up, so the join must not wait it.
    let mut limits_two = small();
    limits_two.send_wait = Duration::from_secs(30);
    let began = Instant::now();
    streams(
        small(),
        limits_two,
        move |stream| {
            if blocked {
                let mut index = 0;
                while stream.send(&indexed(index, 1000)).is_ok() {
                    index += 1;
                }
                stuck_tx.send(()).unwrap();
            }
            assert_eq!(ended(stream), StreamEnd::Revoked("signed out".to_owned()));
        },
        |a, b| {
            let closed_at = Mutex::new(None);
            let closed = &closed_at;
            let (joined, returned) = thread::scope(|scope| {
                scope.spawn(move || {
                    if blocked {
                        stuck_rx.recv_timeout(Duration::from_secs(20)).unwrap();
                        // The join is now waiting on the second peer's credit.
                        thread::sleep(Duration::from_millis(150));
                    } else {
                        thread::sleep(Duration::from_millis(100));
                    }
                    *closed.lock().unwrap() = Some(Instant::now());
                    let stream = if first { a } else { b };
                    stream.close_with(CloseReason::Revoked, "signed out");
                });
                let joined = join_with(a, b, &quick());
                (joined, Instant::now())
            });
            let closed_at = closed_at.lock().unwrap().unwrap();
            assert!(returned.duration_since(closed_at) < Duration::from_secs(1));
            let end = StreamEnd::Revoked("signed out".to_owned());
            assert_eq!(
                joined.end,
                if first {
                    JoinEnd::A(end)
                } else {
                    JoinEnd::B(end)
                }
            );
        },
        |stream| {
            assert_eq!(ended(stream), StreamEnd::Revoked("signed out".to_owned()));
        },
    );
    if blocked {
        // Nobody read on the far side, and the join still did not wait for its credit or for `send_wait`.
        assert!(began.elapsed() < Duration::from_secs(15));
    }
}

#[test]
fn the_host_closing_a_stream_ends_the_join_and_the_other_stream_the_same_way() {
    let _deadline = common::within(60);
    host_closes(true, false);
    host_closes(false, false);
}

#[test]
fn closing_either_stream_ends_a_send_blocked_on_credit_within_a_poll() {
    let _deadline = common::within(60);
    host_closes(true, true);
    host_closes(false, true);
}

const ROUNDS: usize = 20;

#[test]
fn both_ends_at_once_name_the_first_every_time_and_each_peer_sees_a_reason() {
    let _deadline = common::within(120);
    // Both ended by their peers before the join looks.
    let (gate_tx, gate_rx) = queue::<()>();
    links(
        small(),
        small(),
        move |mux| {
            for round in 0..ROUNDS {
                if round > 0 {
                    gate_rx.recv_timeout(Duration::from_secs(10)).unwrap();
                }
                mux.open("x/1")
                    .unwrap()
                    .close_with(CloseReason::Refused, "a");
            }
        },
        |one, two, _, _| {
            for _ in 0..ROUNDS {
                let a = one.accept(WAIT).unwrap().unwrap().stream;
                let b = two.open("y/1").unwrap();
                until(|| a.end().is_some() && b.end().is_some());
                let joined = join_with(&a, &b, &quick());
                assert_eq!(joined.end, JoinEnd::A(StreamEnd::Refused("a".to_owned())));
                let _ = gate_tx.send(());
            }
        },
        |mux| {
            for _ in 0..ROUNDS {
                let stream = mux.accept(WAIT).unwrap().unwrap().stream;
                stream.close_with(CloseReason::Superseded, "b");
            }
        },
    );
    // Both closed by the host, with different reasons, so each peer reads the reason of its own stream.
    links(
        small(),
        small(),
        |mux| {
            for _ in 0..ROUNDS {
                let stream = mux.open("x/1").unwrap();
                assert_eq!(ended(&stream), StreamEnd::Revoked("x".to_owned()));
            }
        },
        |one, two, _, _| {
            for _ in 0..ROUNDS {
                let a = one.accept(WAIT).unwrap().unwrap().stream;
                let b = two.open("y/1").unwrap();
                a.close_with(CloseReason::Revoked, "x");
                b.close_with(CloseReason::Superseded, "y");
                let joined = join_with(&a, &b, &quick());
                assert_eq!(joined.end, JoinEnd::A(StreamEnd::Revoked("x".to_owned())));
            }
        },
        |mux| {
            for _ in 0..ROUNDS {
                let stream = mux.accept(WAIT).unwrap().unwrap().stream;
                assert_eq!(ended(&stream), StreamEnd::Superseded("y".to_owned()));
            }
        },
    );
    // An orderly close and another end together: the other end is the one named, whichever stream it is.
    let (gate_tx, gate_rx) = queue::<()>();
    links(
        small(),
        small(),
        move |mux| {
            for round in 0..ROUNDS {
                if round > 0 {
                    gate_rx.recv_timeout(Duration::from_secs(10)).unwrap();
                }
                mux.open("x/1").unwrap().close();
            }
        },
        |one, two, _, _| {
            for _ in 0..ROUNDS {
                let a = one.accept(WAIT).unwrap().unwrap().stream;
                let b = two.open("y/1").unwrap();
                until(|| a.end().is_some() && b.end().is_some());
                let joined = join_with(&a, &b, &quick());
                assert_eq!(joined.end, JoinEnd::B(StreamEnd::Refused("r".to_owned())));
                let _ = gate_tx.send(());
            }
        },
        |mux| {
            for _ in 0..ROUNDS {
                let stream = mux.accept(WAIT).unwrap().unwrap().stream;
                stream.close_with(CloseReason::Refused, "r");
            }
        },
    );
    // Closed by the peers while the join runs: one of the two is named, and neither stream is left open.
    let (gate_tx, gate_rx) = queue::<()>();
    links(
        small(),
        small(),
        move |mux| {
            for round in 0..ROUNDS {
                if round > 0 {
                    gate_rx.recv_timeout(Duration::from_secs(10)).unwrap();
                }
                mux.open("x/1")
                    .unwrap()
                    .close_with(CloseReason::Refused, "a");
            }
        },
        |one, two, _, _| {
            for _ in 0..ROUNDS {
                let a = one.accept(WAIT).unwrap().unwrap().stream;
                let b = two.open("y/1").unwrap();
                let joined = join_with(&a, &b, &quick());
                assert!(
                    matches!(&joined.end, JoinEnd::A(StreamEnd::Refused(text)) if text == "a")
                        || matches!(&joined.end, JoinEnd::B(StreamEnd::Superseded(text)) if text == "b"),
                    "{:?}",
                    joined.end
                );
                assert_eq!(a.life_is_gone(), (true, true));
                assert_eq!(b.life_is_gone(), (true, true));
                let _ = gate_tx.send(());
            }
        },
        |mux| {
            for _ in 0..ROUNDS {
                let stream = mux.accept(WAIT).unwrap().unwrap().stream;
                stream.close_with(CloseReason::Superseded, "b");
            }
        },
    );
}

#[test]
fn the_counts_rise_while_the_join_runs_and_equal_the_result() {
    let _deadline = common::within(60);
    const MESSAGES: u64 = 20;
    let total = MESSAGES * 1000;
    let (rose_tx, rose_rx) = queue::<()>();
    streams(
        small(),
        small(),
        move |stream| {
            for index in 0..MESSAGES {
                if index == MESSAGES / 2 {
                    // The rest goes once the count was seen part way.
                    rose_rx.recv_timeout(Duration::from_secs(30)).unwrap();
                }
                stream.send(&payload(1, index as usize, 1000)).unwrap();
            }
            stream.finish().unwrap();
            assert_eq!(read_to_end(stream).1, Ok(()));
        },
        move |a, b| {
            let counts = Arc::new(JoinCounts::default());
            let mut options = quick();
            options.counts = Some(Arc::clone(&counts));
            let stop = AtomicBool::new(false);
            let (joined, rose) = thread::scope(|scope| {
                let (counts, stop) = (&counts, &stop);
                let watcher = scope.spawn(move || {
                    let mut rose = false;
                    let mut last = 0;
                    while !stop.load(Ordering::SeqCst) {
                        let now = counts.a_to_b();
                        assert!(now >= last);
                        last = now;
                        if !rose && now > 0 && now < total {
                            rose = true;
                            rose_tx.send(()).unwrap();
                        }
                        thread::sleep(Duration::from_millis(2));
                    }
                    rose
                });
                let joined = join_with(a, b, &options);
                stop.store(true, Ordering::SeqCst);
                (joined, watcher.join().unwrap())
            });
            assert!(rose, "the count was never seen part way");
            assert_eq!(joined.end, JoinEnd::Finished);
            assert_eq!((joined.a_to_b, joined.b_to_a), (total, 0));
            assert_eq!((counts.a_to_b(), counts.b_to_a()), (total, 0));
        },
        |stream| {
            stream.finish().unwrap();
            let (got, end) = read_to_end(stream);
            assert_eq!((got.len() as u64, end), (MESSAGES, Ok(())));
        },
    );
}

fn beating() -> Limits {
    let mut limits = small();
    // Often enough to pass between any two looks, and never the reason a link is lost here.
    limits.heartbeat = Some(Heartbeat::new(Duration::from_millis(20), 1500));
    limits
}

fn read_until_revoked(stream: &S<'_>, said: &str) -> usize {
    let (got, end) = read_to_end(stream);
    assert!(end.is_err(), "{end:?}");
    let StreamEnd::Revoked(text) = ended(stream) else {
        panic!("not revoked");
    };
    assert!(text.contains(said), "{text}");
    got.len()
}

#[test]
fn idle_fires_with_heartbeats_running_and_not_while_messages_pass_one_way() {
    let _deadline = common::within(60);
    // Heartbeats on both links are the only thing that passes.
    streams(
        beating(),
        beating(),
        |stream| {
            read_until_revoked(stream, "idle");
        },
        |a, b| {
            let mut options = quick();
            options.idle = Some(Duration::from_millis(300));
            let began = Instant::now();
            let joined = join_with(a, b, &options);
            assert_eq!(joined.end, JoinEnd::Idle);
            assert!(began.elapsed() >= Duration::from_millis(300));
        },
        |stream| {
            read_until_revoked(stream, "idle");
        },
    );
    // Messages one way only, for longer than the idle time, and then nothing.
    streams(
        beating(),
        beating(),
        |stream| {
            for index in 0..50 {
                stream.send(&payload(1, index, 100)).unwrap();
                thread::sleep(Duration::from_millis(50));
            }
            read_until_revoked(stream, "idle");
        },
        |a, b| {
            let mut options = quick();
            options.idle = Some(Duration::from_secs(2));
            let began = Instant::now();
            let joined = join_with(a, b, &options);
            assert_eq!(joined.end, JoinEnd::Idle);
            // Fifty messages 50 ms apart, longer than the idle time, and then the idle time.
            assert!(
                began.elapsed() >= Duration::from_millis(4400),
                "{:?}",
                began.elapsed()
            );
            assert_eq!((joined.a_to_b, joined.b_to_a), (5000, 0));
        },
        |stream| {
            assert_eq!(read_until_revoked(stream, "idle"), 50);
        },
    );
}

#[test]
fn lasts_fires_with_traffic_and_neither_limit_fires_when_off() {
    let _deadline = common::within(60);
    let busy = |tag: u8| {
        move |stream: &S<'_>| {
            thread::scope(|scope| {
                scope.spawn(|| {
                    read_until_revoked(stream, "time limit");
                });
                let mut index = 0;
                while stream.send(&payload(tag, index, 200)).is_ok() {
                    index += 1;
                    thread::sleep(Duration::from_millis(10));
                }
            });
        }
    };
    streams(
        beating(),
        beating(),
        busy(1),
        |a, b| {
            let mut options = quick();
            options.lasts = Some(Duration::from_secs(2));
            options.idle = Some(Duration::from_secs(30));
            let began = Instant::now();
            let joined = join_with(a, b, &options);
            assert_eq!(joined.end, JoinEnd::Expired);
            assert!(began.elapsed() >= Duration::from_secs(2));
            assert!(joined.a_to_b > 0 && joined.b_to_a > 0);
        },
        busy(2),
    );
    // Both off, with nothing but heartbeats for longer than the limits above: the join waits for its peers.
    streams(
        beating(),
        beating(),
        |stream| {
            thread::sleep(Duration::from_millis(700));
            stream.finish().unwrap();
            assert_eq!(read_to_end(stream).1, Ok(()));
        },
        |a, b| {
            let began = Instant::now();
            let joined = join(a, b);
            assert_eq!(joined.end, JoinEnd::Finished);
            assert!(began.elapsed() >= Duration::from_millis(500));
        },
        |stream| {
            stream.finish().unwrap();
            assert_eq!(read_to_end(stream).1, Ok(()));
        },
    );
}

#[cfg(any(target_os = "linux", windows))]
fn threads() -> Option<usize> {
    #[cfg(target_os = "linux")]
    {
        std::fs::read_dir("/proc/self/task")
            .ok()
            .map(Iterator::count)
    }
    #[cfg(windows)]
    {
        let script = format!("(Get-Process -Id {}).Threads.Count", std::process::id());
        let output = std::process::Command::new("powershell")
            .args(["-NoProfile", "-Command", &script])
            .output()
            .ok()?;
        String::from_utf8(output.stdout).ok()?.trim().parse().ok()
    }
}

#[cfg(not(any(target_os = "linux", windows)))]
fn threads() -> Option<usize> {
    None
}

#[test]
fn a_limit_past_any_clock_is_no_limit() {
    let _deadline = common::within(60);
    streams(
        small(),
        small(),
        |stream| {
            stream.finish().unwrap();
            assert_eq!(read_to_end(stream), (Vec::new(), Ok(())));
        },
        |a, b| {
            let mut options = quick();
            options.lasts = Some(Duration::MAX);
            options.idle = Some(Duration::MAX);
            assert_eq!(join_with(a, b, &options).end, JoinEnd::Finished);
        },
        |stream| {
            stream.finish().unwrap();
            assert_eq!(read_to_end(stream), (Vec::new(), Ok(())));
        },
    );
}

#[test]
fn many_short_joins_leave_no_thread_behind() {
    let _deadline = common::within(120);
    // Held for writing, so no other test is running and only the test threads waiting are left.
    let _alone = EXCLUSIVE.write().unwrap_or_else(PoisonError::into_inner);
    const WARM: usize = 3;
    const JOINS: usize = 60;
    let peer = |stream: &S<'_>| {
        stream.send(b"hello").unwrap();
        stream.finish().unwrap();
        let (got, end) = read_to_end(stream);
        assert_eq!((got.len(), end), (1, Ok(())));
    };
    rig(
        small(),
        small(),
        |mux| {
            for _ in 0..WARM + JOINS {
                peer(&mux.open("x/1").unwrap());
            }
        },
        |one, two, _, _| {
            let mut before = None;
            for round in 0..WARM + JOINS {
                if round == WARM {
                    before = threads();
                }
                let a = one.accept(WAIT).unwrap().unwrap().stream;
                let b = two.open("y/1").unwrap();
                assert_eq!(join_with(&a, &b, &quick()).end, JoinEnd::Finished);
            }
            let after = threads();
            let (Some(before), Some(after)) = (before, after) else {
                eprintln!("threads cannot be counted here: nothing was checked");
                return;
            };
            assert!(
                after <= before + 3,
                "{before} threads before, {after} after"
            );
        },
        |mux| {
            for _ in 0..WARM + JOINS {
                peer(&mux.accept(WAIT).unwrap().unwrap().stream);
            }
        },
    );
}

#[cfg(feature = "sealed")]
mod proved {
    use super::*;
    use cabuya::auth::{Identity, Method, Proof, Sealed, Trust, prove, prove_out};
    use cabuya::mux::StreamLife;

    /// A stream that remembers every message that went through it, as the host in the middle could.
    struct Tap<'a, 'c> {
        stream: &'a S<'c>,
        seen: Mutex<Vec<Vec<u8>>>,
    }

    impl Channel for Tap<'_, '_> {
        fn send(&self, message: &[u8]) -> Result<(), Failure> {
            self.seen.lock().unwrap().push(message.to_vec());
            self.stream.send(message)
        }

        fn receive(&self, timeout: Option<Duration>) -> Result<Option<Vec<u8>>, Failure> {
            let message = self.stream.receive(timeout)?;
            if let Some(message) = &message {
                self.seen.lock().unwrap().push(message.clone());
            }
            Ok(message)
        }

        fn close(&self) {
            Channel::close(self.stream);
        }
    }

    impl LinkStream for Tap<'_, '_> {
        fn life(&self) -> StreamLife {
            LinkStream::life(self.stream)
        }

        fn finish(&self) -> Result<(), Failure> {
            self.stream.finish()
        }

        fn finished_by_peer(&self) -> bool {
            self.stream.finished_by_peer()
        }

        fn close_with(&self, reason: CloseReason, text: &str) {
            self.stream.close_with(reason, text);
        }

        fn end(&self) -> Option<StreamEnd> {
            self.stream.end()
        }

        fn closed_here(&self) -> Option<(CloseReason, String)> {
            LinkStream::closed_here(self.stream)
        }

        fn send_within(&self, message: &[u8], wait: Duration) -> Result<(), Failure> {
            self.seen.lock().unwrap().push(message.to_vec());
            LinkStream::send_within(self.stream, message, wait)
        }
    }

    #[test]
    fn two_ends_prove_each_other_through_the_join_and_the_middle_needs_no_key() {
        let _deadline = common::within(120);
        let (first, second) = (
            Identity::generate(Method::Noise).unwrap(),
            Identity::generate(Method::Noise).unwrap(),
        );
        let dialing = Proof::builder(first.clone())
            .responders(Trust::pinned([second.peer_id()]))
            .build()
            .unwrap();
        let answering = Proof::builder(second.clone())
            .initiators(Trust::pinned([first.peer_id()]))
            .build()
            .unwrap();
        let limit = Duration::from_secs(20);
        let tap_seen = Mutex::new(Vec::new());
        streams(
            small(),
            small(),
            |stream| {
                let done = prove_out(&dialing, stream, limit, 4096).unwrap();
                assert_eq!(done.peer, second.peer_id());
                let sealed = Sealed::new(stream, done.session);
                sealed.send(b"a secret from the first").unwrap();
                assert_eq!(
                    sealed.receive(WAIT).unwrap().unwrap(),
                    b"a secret from the second"
                );
                stream.finish().unwrap();
                assert_eq!(read_to_end(stream).1, Ok(()));
            },
            |a, b| {
                let tap = Tap {
                    stream: a,
                    seen: Mutex::new(Vec::new()),
                };
                let joined = join_with(&tap, b, &quick());
                assert_eq!(joined.end, JoinEnd::Finished);
                *tap_seen.lock().unwrap() = tap.seen.into_inner().unwrap();
            },
            |stream| {
                let done = prove(&answering, stream, limit, 4096).unwrap();
                assert_eq!(done.peer, first.peer_id());
                let sealed = Sealed::new(stream, done.session);
                assert_eq!(
                    sealed.receive(WAIT).unwrap().unwrap(),
                    b"a secret from the first"
                );
                sealed.send(b"a secret from the second").unwrap();
                stream.finish().unwrap();
                assert_eq!(read_to_end(stream).1, Ok(()));
            },
        );
        // What the middle carried is the handshake and records, and none of it is the text.
        let seen = tap_seen.into_inner().unwrap();
        assert!(seen.len() >= 4, "{}", seen.len());
        for message in &seen {
            for secret in [&b"a secret from the first"[..], b"a secret from the second"] {
                assert!(!message.windows(secret.len()).any(|window| window == secret));
            }
        }
    }
}
