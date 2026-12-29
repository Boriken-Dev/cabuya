//! Packed messages over a link in memory that records every frame: what is packed and what goes plain, the limit while
//! unpacking, credit over packed bytes, and who may send a packed message to whom.
#![allow(clippy::std_instead_of_core, clippy::std_instead_of_alloc)]

mod common;

use std::sync::Mutex;
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender, channel};
use std::thread;
use std::time::{Duration, Instant};

use cabuya::ask::{self, Answerer, ask};
use cabuya::mux::{CloseReason, Frame, Limits, LinkState, Mux, Side, StreamEnd};
use coqui_transport::{Channel, Failure};
use miniz_oxide::deflate::compress_to_vec;

const WAIT: Option<Duration> = Some(Duration::from_secs(10));

/// One end of a link in memory, keeping what it sent.
struct Wire {
    out: Sender<Vec<u8>>,
    incoming: Mutex<Receiver<Vec<u8>>>,
    sent: Mutex<Vec<Frame>>,
    /// The bytes a second this end sends at, and when what it has sent will have left. `None` sends at once.
    pace: Option<(f64, Mutex<Instant>)>,
}

impl Wire {
    fn pair() -> (Self, Self) {
        let (a_out, b_in) = channel();
        let (b_out, a_in) = channel();
        let wire = |out, incoming| Self {
            out,
            incoming: Mutex::new(incoming),
            sent: Mutex::new(Vec::new()),
            pace: None,
        };
        (wire(a_out, a_in), wire(b_out, b_in))
    }

    fn sent(&self) -> Vec<Frame> {
        self.sent.lock().unwrap().clone()
    }

    /// The frames that carried a message, and the bytes they put on the link.
    fn carried(&self) -> (Vec<Frame>, usize) {
        let frames: Vec<Frame> = self
            .sent()
            .into_iter()
            .filter(|frame| body(frame).is_some())
            .collect();
        let bytes = frames.iter().filter_map(body).map(<[u8]>::len).sum();
        (frames, bytes)
    }

    /// The next frame from the other end, past its `takes`, for a peer played by hand.
    fn next(&self) -> Frame {
        loop {
            let message = self.receive(WAIT).unwrap().unwrap();
            match Frame::decode(&message).unwrap() {
                Frame::Takes { .. } => {}
                frame => return frame,
            }
        }
    }

    fn put(&self, frame: &Frame) {
        self.send(&frame.encode()).unwrap();
    }
}

fn body(frame: &Frame) -> Option<&[u8]> {
    match frame {
        Frame::Data { body, .. } | Frame::More { body, .. } | Frame::Packed { body, .. } => {
            Some(body)
        }
        _ => None,
    }
}

impl Channel for Wire {
    fn send(&self, message: &[u8]) -> Result<(), Failure> {
        self.sent
            .lock()
            .unwrap()
            .push(Frame::decode(message).unwrap());
        if let Some((rate, free)) = &self.pace {
            // Against a schedule, so that a late wake is not added to the next frame.
            let mut free = free.lock().unwrap();
            let length = u32::try_from(message.len()).unwrap();
            *free = (*free).max(Instant::now()) + Duration::from_secs_f64(f64::from(length) / rate);
            thread::sleep(free.saturating_duration_since(Instant::now()));
        }
        self.out
            .send(message.to_vec())
            .map_err(|_| Failure::PathLost)
    }

    fn receive(&self, timeout: Option<Duration>) -> Result<Option<Vec<u8>>, Failure> {
        let incoming = self.incoming.lock().unwrap();
        match incoming.recv_timeout(timeout.unwrap_or(Duration::from_secs(20))) {
            Ok(message) => Ok(Some(message)),
            Err(RecvTimeoutError::Timeout) => Err(Failure::Timeout),
            Err(RecvTimeoutError::Disconnected) => Ok(None),
        }
    }

    fn close(&self) {}
}

/// Runs both ends of a link at once.
fn both(
    wires: &(Wire, Wire),
    dialed_limits: Limits,
    answered_limits: Limits,
    dialed: impl FnOnce(&Mux<'_, Wire>) + Send,
    answered: impl FnOnce(&Mux<'_, Wire>) + Send,
) {
    thread::scope(|scope| {
        scope.spawn(|| Mux::run(&wires.0, Side::Dialed, dialed_limits, None, dialed));
        Mux::run(&wires.1, Side::Answered, answered_limits, None, answered);
    });
}

/// Bytes deflate cannot shorten.
fn noise(length: usize) -> Vec<u8> {
    let mut word = 0x9e37_79b9_u32;
    (0..length)
        .map(|_| {
            word ^= word << 13;
            word ^= word >> 17;
            word ^= word << 5;
            word.to_le_bytes()[0]
        })
        .collect()
}

/// A list of records, which packs well but not to nothing.
fn records(count: usize) -> Vec<u8> {
    (0..count)
        .map(|at| {
            format!(
                "{{\"number\":{at},\"name\":\"channel {}\"}}\n",
                at * 7919 % 1009
            )
        })
        .collect::<String>()
        .into_bytes()
}

/// What a `packed` frame of a whole message carries, when it says it holds `length` bytes and `stream` is its deflate.
fn saying(length: usize, stream: &[u8]) -> Vec<u8> {
    let mut body = u32::try_from(length).unwrap().to_le_bytes().to_vec();
    body.extend_from_slice(stream);
    body
}

/// `message` as a `packed` frame of it carries it.
fn packed_body(message: &[u8]) -> Vec<u8> {
    saying(message.len(), &compress_to_vec(message, 6))
}

/// Sends a greeting each way, so that each side has read the other's `takes`, which went before it.
fn greet<'c>(mux: &Mux<'c, Wire>, side: Side) -> cabuya::mux::Stream<'c, Wire> {
    match side {
        Side::Dialed => {
            let stream = mux.open("x").unwrap();
            stream.send(b"hello").unwrap();
            assert_eq!(stream.receive(WAIT).unwrap().unwrap(), b"hello");
            stream
        }
        Side::Answered => {
            let stream = mux.accept(WAIT).unwrap().unwrap().stream;
            assert_eq!(stream.receive(WAIT).unwrap().unwrap(), b"hello");
            stream.send(b"hello").unwrap();
            stream
        }
    }
}

#[test]
fn a_long_message_is_packed_cut_into_parts_and_kept_in_order_with_plain_ones() {
    let _deadline = common::within(60);
    let limits = {
        let mut limits = Limits::default();
        limits.max_frame = 1024;
        limits
    };
    let messages = [
        records(20_000),
        b"small".to_vec(),
        noise(3000),
        records(500),
        records(2),
    ];
    let wires = Wire::pair();
    both(
        &wires,
        limits,
        limits,
        |mux| {
            let stream = greet(mux, Side::Dialed);
            stream.pack_from(Some(1000));
            for message in &messages {
                stream.send(message).unwrap();
            }
            // Turned off between two messages, the next goes plain however long it is.
            stream.pack_from(None);
            stream.send(&records(500)).unwrap();
            stream.finish().unwrap();
            assert_eq!(stream.receive(WAIT), Ok(None));
        },
        |mux| {
            let stream = greet(mux, Side::Answered);
            for message in &messages {
                assert_eq!(&stream.receive(WAIT).unwrap().unwrap(), message);
            }
            assert_eq!(stream.receive(WAIT).unwrap().unwrap(), records(500));
            assert_eq!(stream.receive(WAIT), Ok(None));
            stream.finish().unwrap();
        },
    );
    let (frames, bytes) = wires.0.carried();
    // The greeting, then one last part a message: the two long lists packed, the others plain.
    let last: Vec<bool> = frames
        .iter()
        .filter_map(|frame| match frame {
            Frame::Data { .. } => Some(false),
            Frame::Packed { .. } => Some(true),
            _ => None,
        })
        .collect();
    assert_eq!(last, [false, true, false, false, true, false, false]);
    let more_before_the_first_packed = frames
        .iter()
        .skip(1)
        .take_while(|frame| matches!(frame, Frame::More { .. }))
        .count();
    assert!(
        more_before_the_first_packed > 10,
        "{more_before_the_first_packed}"
    );
    let plain: usize = messages.iter().map(Vec::len).sum::<usize>() + records(500).len() + 5;
    let packed_lists = records(20_000).len() + records(500).len();
    assert!(
        bytes < plain - packed_lists / 2,
        "{bytes} bytes on the link for {plain}"
    );
}

#[test]
fn a_peer_that_takes_nothing_gets_everything_plain() {
    let _deadline = common::within(60);
    let mut deaf = Limits::default();
    deaf.takes_packed = false;
    let wires = Wire::pair();
    both(
        &wires,
        Limits::default(),
        deaf,
        |mux| {
            let stream = greet(mux, Side::Dialed);
            stream.pack_from(Some(0));
            stream.send(&records(1000)).unwrap();
            assert_eq!(stream.receive(WAIT).unwrap().unwrap(), b"got it");
        },
        |mux| {
            let stream = greet(mux, Side::Answered);
            assert_eq!(stream.receive(WAIT).unwrap().unwrap(), records(1000));
            stream.send(b"got it").unwrap();
            assert_eq!(stream.receive(WAIT), Ok(None));
        },
    );
    assert!(
        !wires
            .0
            .sent()
            .iter()
            .any(|f| matches!(f, Frame::Packed { .. }))
    );
    assert!(
        !wires
            .1
            .sent()
            .iter()
            .any(|f| matches!(f, Frame::Takes { .. }))
    );
}

#[test]
fn the_side_that_connected_opens_first_and_says_what_it_takes_after() {
    let _deadline = common::within(60);
    let takes = Frame::Takes { codings: 1 };
    let wires = Wire::pair();
    both(
        &wires,
        Limits::default(),
        Limits::default(),
        |mux| {
            greet(mux, Side::Dialed);
        },
        |mux| {
            let stream = greet(mux, Side::Answered);
            assert_eq!(stream.receive(WAIT), Ok(None));
        },
    );
    let (dialed, answered) = (wires.0.sent(), wires.1.sent());
    assert!(matches!(dialed[0], Frame::Open { .. }), "{dialed:?}");
    assert_eq!(dialed[1], takes);
    assert_eq!(answered[0], takes);
    for sent in [&dialed, &answered] {
        assert_eq!(sent.iter().filter(|frame| **frame == takes).count(), 1);
    }

    // One that opens nothing says so after its first answer to anything.
    let wires = Wire::pair();
    both(
        &wires,
        Limits::default(),
        Limits::default(),
        |mux| {
            let stream = mux.accept(WAIT).unwrap().unwrap().stream;
            stream.send(b"an answer").unwrap();
            assert_eq!(stream.receive(WAIT), Ok(None));
        },
        |mux| {
            let stream = mux.open("back").unwrap();
            assert_eq!(stream.receive(WAIT).unwrap().unwrap(), b"an answer");
        },
    );
    let dialed = wires.0.sent();
    assert!(matches!(dialed[0], Frame::Data { .. }), "{dialed:?}");
    assert_eq!(dialed[1], takes);
}

/// Runs the answered side against frames from a peer that says it takes packed messages and opens two streams, then sends
/// `first` on stream 1. Stream 1 must break, the peer be told, and stream 3 go on.
fn breaks_only_its_stream(limits: Limits, first: &[u8]) {
    let (ours, theirs) = Wire::pair();
    let open = |stream| Frame::Open {
        stream,
        protocol: "x".to_owned(),
        metadata: Vec::new(),
    };
    theirs.put(&open(1));
    theirs.put(&open(3));
    Mux::run(&ours, Side::Answered, limits, None, |mux| {
        let bad = mux.accept(WAIT).unwrap().unwrap().stream;
        let good = mux.accept(WAIT).unwrap().unwrap().stream;
        theirs.put(&Frame::Packed {
            stream: 1,
            body: first.to_vec(),
        });
        assert_eq!(bad.receive(WAIT), Err(Failure::Protocol), "{first:?}");
        assert_eq!(bad.end(), Some(StreamEnd::Broken));
        assert_eq!(bad.receive(WAIT), Err(Failure::Protocol));
        assert_eq!(
            theirs.next(),
            Frame::Close {
                stream: 1,
                reason: CloseReason::Broken,
                text: String::new()
            }
        );
        theirs.put(&Frame::Packed {
            stream: 3,
            body: packed_body(b"still here"),
        });
        assert_eq!(good.receive(WAIT).unwrap().unwrap(), b"still here");
        assert_eq!(mux.link_state(), LinkState::Up);
    });
}

#[test]
fn what_does_not_unpack_to_a_message_within_the_limit_breaks_that_stream_alone() {
    let _deadline = common::within(60);
    let mut small = Limits::default();
    small.max_message = 64 * 1024;
    let message = records(100);
    let size = message.len();
    let whole = compress_to_vec(&message, 6);
    let refused = |body: &[u8]| breaks_only_its_stream(small, body);
    // A few KiB that hold 16 MiB: saying so, past the limit, and saying less than it holds.
    let bomb = compress_to_vec(&vec![0; 16 << 20], 6);
    assert!(bomb.len() < 20_000);
    refused(&saying(16 << 20, &bomb));
    refused(&saying(1000, &bomb));
    refused(&saying(64 * 1024, &bomb));
    // A length that is not the message's own, either way, none, and one past the limit.
    refused(&saying(size - 1, &whole));
    refused(&saying(size + 1, &whole));
    refused(&saying(0, &whole));
    refused(&saying(64 * 1024 + 1, &whole));
    // No deflate stream, a cut one, one with more after it, and fewer than five bytes.
    refused(&saying(8, &[0xff; 8]));
    refused(&saying(size, &whole[..whole.len() / 2]));
    refused(&saying(size, &whole[..whole.len() - 1]));
    refused(&saying(size, &[whole.as_slice(), &[0]].concat()));
    refused(&saying(1, &[3, 0]));
    refused(&[1, 0, 0, 0]);
    refused(&[1]);
}

#[test]
fn a_message_over_the_receivers_limit_breaks_the_stream_though_it_crossed_small() {
    let _deadline = common::within(60);
    let mut small = Limits::default();
    small.max_message = 64 * 1024;
    let wires = Wire::pair();
    both(
        &wires,
        Limits::default(),
        small,
        |mux| {
            let stream = greet(mux, Side::Dialed);
            stream.pack_from(Some(0));
            stream.send(&vec![0; 1 << 20]).unwrap();
            assert_eq!(stream.receive(WAIT), Err(Failure::Protocol));
            assert_eq!(stream.end(), Some(StreamEnd::Broken));
        },
        |mux| {
            let stream = greet(mux, Side::Answered);
            assert_eq!(stream.receive(WAIT), Err(Failure::Protocol));
        },
    );
    assert!(wires.0.carried().1 < 8192);
}

#[test]
fn a_window_of_packed_messages_nobody_reads_stops_the_sender_at_the_window() {
    let _deadline = common::within(60);
    let mut narrow = Limits::default();
    narrow.window = 4096;
    narrow.send_wait = Duration::from_millis(200);
    let message = vec![7; 64 * 1024];
    let each = packed_body(&message).len();
    let (accepted, taken) = channel();
    let taken = Mutex::new(taken);
    let wires = Wire::pair();
    both(
        &wires,
        narrow,
        narrow,
        |mux| {
            let stream = greet(mux, Side::Dialed);
            stream.pack_from(Some(0));
            let mut sent = 0_usize;
            while stream.send(&message).is_ok() {
                sent += 1;
                assert!(sent <= 4096, "the window never filled");
            }
            assert_eq!(stream.send(&message), Err(Failure::NoProgress));
            accepted.send(sent).unwrap();
            stream.finish().unwrap();
            assert_eq!(stream.receive(WAIT), Ok(None));
        },
        |mux| {
            let stream = greet(mux, Side::Answered);
            let sent: usize = taken.lock().unwrap().recv().unwrap();
            // Counted unpacked, one message would have filled the window.
            assert!(
                sent >= 4096 / each && sent <= 4096 / each + 2,
                "{sent} of {each}"
            );
            for _ in 0..sent {
                assert_eq!(stream.receive(WAIT).unwrap().unwrap(), message);
            }
            assert_eq!(stream.receive(WAIT), Ok(None));
            stream.finish().unwrap();
        },
    );
}

#[test]
fn a_packed_message_to_a_side_that_said_nothing_ends_the_link() {
    let _deadline = common::within(60);
    let open = Frame::Open {
        stream: 1,
        protocol: "x".to_owned(),
        metadata: Vec::new(),
    };
    let packed = |stream| Frame::Packed {
        stream,
        body: packed_body(b"hello"),
    };
    let ends = |mux: &Mux<'_, Wire>| {
        let until = Instant::now() + Duration::from_secs(5);
        while mux.link_state() == LinkState::Up {
            assert!(Instant::now() < until, "the link stayed up");
            thread::sleep(Duration::from_millis(5));
        }
        assert!(matches!(
            mux.link_state(),
            LinkState::Lost(Failure::Protocol, _)
        ));
    };
    // A side told to take none.
    let mut deaf = Limits::default();
    deaf.takes_packed = false;
    let (ours, theirs) = Wire::pair();
    theirs.put(&open);
    theirs.put(&packed(1));
    Mux::run(&ours, Side::Answered, deaf, None, ends);
    // A side that connected and has sent nothing yet, so it has not said it takes any.
    let (ours, theirs) = Wire::pair();
    let mut theirs_open = open.clone();
    if let Frame::Open { stream, .. } = &mut theirs_open {
        *stream = 2;
    }
    theirs.put(&theirs_open);
    theirs.put(&packed(2));
    Mux::run(&ours, Side::Dialed, Limits::default(), None, ends);
    assert!(ours.sent().is_empty());
}

#[test]
fn a_call_packs_its_question_and_its_parts_and_bounds_them_unpacked() {
    let _deadline = common::within(60);
    let question = records(2000);
    let part = records(3000);
    let mut packing = ask::Limits::default();
    packing.pack_from = Some(256);
    let wires = Wire::pair();
    both(
        &wires,
        Limits::default(),
        Limits::default(),
        |mux| {
            // The first call may leave before the peer's `takes` is read; the greeting waits for it.
            greet(mux, Side::Dialed);
            let answer = ask(mux, "list/1", b"", &question, packing).unwrap();
            assert_eq!(answer.read_all().unwrap(), [part.clone(), part.clone()]);
            let mut tight = packing;
            tight.max_part = part.len() - 1;
            let answer = ask(mux, "list/1", b"", &question, tight).unwrap();
            assert_eq!(
                answer.read_all(),
                Err(ask::Error::Limit(ask::Limit::Part(tight.max_part)))
            );
        },
        |mux| {
            greet(mux, Side::Answered);
            for round in 0..2 {
                let incoming = mux.accept(WAIT).unwrap().unwrap();
                let (heard, mut reply) = Answerer::read(&incoming.stream, packing).unwrap();
                assert_eq!(heard, question);
                reply.send(&part).unwrap();
                // The asker closes as soon as the first part is past its bound.
                let second = reply.send(&part).and_then(|()| reply.finish());
                assert!(second.is_ok() || round == 1);
            }
        },
    );
    for (side, message) in [(&wires.0, &question), (&wires.1, &part)] {
        let packed: Vec<usize> = side
            .sent()
            .iter()
            .filter_map(|frame| match frame {
                Frame::Packed { body, .. } => Some(body.len()),
                _ => None,
            })
            .collect();
        assert!(packed.len() >= 2, "{packed:?}");
        assert!(packed.iter().all(|&length| length < message.len() / 3));
    }
}

/// About 1.15 MB of made-up entries, as a long listing is.
fn entries() -> Vec<u8> {
    const GIVEN: [&str; 8] = [
        "Ana", "Luis", "Marta", "Pedro", "Sofia", "Diego", "Elena", "Jorge",
    ];
    const FAMILY: [&str; 8] = [
        "Rivera", "Soto", "Vega", "Ortiz", "Cruz", "Nieves", "Colon", "Marrero",
    ];
    const STREET: [&str; 6] = [
        "Calle Luna",
        "Calle Sol",
        "Avenida Central",
        "Camino Real",
        "Calle del Mar",
        "Paseo Verde",
    ];
    const TOWN: [&str; 6] = ["Ponce", "Caguas", "Arecibo", "Humacao", "Utuado", "Fajardo"];
    let mut word = 0x2545_f491_u32;
    let mut pick = move |bound: u32| {
        word ^= word << 13;
        word ^= word >> 17;
        word ^= word << 5;
        word % bound
    };
    let mut list = String::new();
    for id in 0.. {
        if list.len() >= 1_150_000 {
            break;
        }
        let name = format!("{} {}", GIVEN[pick(8) as usize], FAMILY[pick(8) as usize]);
        let address = format!(
            "{} {}, {}",
            pick(9999),
            STREET[pick(6) as usize],
            TOWN[pick(6) as usize]
        );
        list.push_str(&format!(
            "{{\"id\":{id},\"name\":\"{name}\",\"address\":\"{address}\",\"phone\":\"+1-787-555-{:04}\",\"balance\":{}.{:02},\"active\":{}}},\n",
            pick(10_000),
            pick(100_000),
            pick(100),
            pick(2) == 0,
        ));
    }
    list.into_bytes()
}

/// Sends `message` once over a link at `rate` bytes a second: the bytes its frames put on the link, and the time from the
/// send to the message being read.
fn carry(message: &[u8], least: Option<usize>, rate: Option<f64>) -> (usize, Duration) {
    let mut wires = Wire::pair();
    wires.0.pace = rate.map(|rate| (rate, Mutex::new(Instant::now())));
    let (started, start) = channel();
    let start = Mutex::new(start);
    let mut took = Duration::ZERO;
    both(
        &wires,
        Limits::default(),
        Limits::default(),
        |mux| {
            let stream = greet(mux, Side::Dialed);
            stream.pack_from(least);
            started.send(Instant::now()).unwrap();
            stream.send(message).unwrap();
            assert_eq!(stream.receive(WAIT), Ok(None));
        },
        |mux| {
            let stream = greet(mux, Side::Answered);
            let from = start.lock().unwrap().recv().unwrap();
            assert_eq!(stream.receive(WAIT).unwrap().unwrap(), message);
            took = from.elapsed();
        },
    );
    let (frames, bytes) = wires.0.carried();
    // The greeting is not part of it, and each frame has five bytes ahead of its body.
    (bytes - 5 + 5 * (frames.len() - 1), took)
}

/// Not a check: prints the bytes and the time of one long list, plain and packed. Run it with
/// `cargo test --release --features pack --test packed -- --ignored --nocapture`.
#[test]
#[ignore = "a measurement, not a check"]
fn what_packing_a_long_list_saves() {
    let list = entries();
    println!("a list of {} bytes", list.len());
    for (link, rate) in [
        ("in memory", None),
        ("held to 10 Mbit/s", Some(1_250_000.0)),
    ] {
        for (form, least) in [("plain", None), ("packed", Some(1024))] {
            let mut runs: Vec<(usize, Duration)> =
                (0..5).map(|_| carry(&list, least, rate)).collect();
            runs.sort_by_key(|run| run.1);
            let (bytes, took) = runs[2];
            println!("{link}, {form}: {bytes} bytes, median of 5 {took:?}");
        }
    }
}
