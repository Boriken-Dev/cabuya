//! Calls over in-memory links, through the same interfaces as a service.
#![allow(clippy::std_instead_of_core, clippy::std_instead_of_alloc)]

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Wake, Waker};
use std::thread;
use std::time::{Duration, Instant};

use cabuya::ask::{Answerer, Error, Limit, Limits, ask};
use cabuya::mux::{CloseReason, Incoming, Mux, Side, StreamEnd};
use coqui_transport::frame::LengthPrefix;
use coqui_transport::{Channel, StreamChannel, StreamChannelBuilder, memory};

const WAIT: Duration = Duration::from_secs(3);
const PROTOCOL: &str = "example/1";

fn channels() -> (StreamChannel, StreamChannel) {
    let (dialed, answered) = memory::pipe(1 << 20);
    let build = |stream| {
        StreamChannelBuilder::new()
            .codec(LengthPrefix::u32_le())
            .max_message(1024)
            .stream(stream)
            .build()
            .unwrap()
    };
    (build(dialed), build(answered))
}

fn pair(streams: usize) -> (Mux<'static, StreamChannel>, Mux<'static, StreamChannel>) {
    let (dialed, answered) = channels();
    let build = |channel, side| {
        let mut limits = cabuya::mux::Limits::default();
        limits.max_frame = 128;
        limits.max_streams = streams;
        limits.max_per_protocol = streams;
        limits.max_pending_opens = streams;
        Mux::start(channel, side, limits, None)
    };
    (build(dialed, Side::Dialed), build(answered, Side::Answered))
}

fn accept<'c, C: Channel>(mux: &Mux<'c, C>) -> Incoming<'c, C> {
    mux.accept(Some(WAIT)).unwrap().unwrap()
}

#[test]
fn answers_stream_and_collect_and_can_be_empty() {
    let (client, server) = pair(1);
    let large = vec![7; 8193];
    let served = [
        &[b"one".as_slice()][..],
        &[b"one".as_slice(), &large],
        &[],
        &[b"a".as_slice(), b"b"],
    ];
    thread::scope(|scope| {
        scope.spawn(|| {
            for parts in served {
                let incoming = accept(&server);
                assert_eq!(incoming.metadata, b"meta");
                let (question, mut answer) =
                    Answerer::read(&incoming.stream, Limits::default()).unwrap();
                assert_eq!(question, b"ask");
                for part in parts {
                    answer.send(part).unwrap();
                }
                answer.finish().unwrap();
                assert!(!answer.given_up());
                assert!(!answer.wait_given_up(None).unwrap());
            }
        });
        for (index, parts) in served.into_iter().enumerate() {
            let mut answer = ask(&client, PROTOCOL, b"meta", b"ask", Limits::default()).unwrap();
            if index == 1 {
                for part in parts {
                    assert_eq!(answer.next_part().unwrap().unwrap(), *part);
                }
                assert_eq!(answer.next_part().unwrap(), None);
            } else {
                assert_eq!(answer.read_all().unwrap(), parts);
            }
        }
    });
}

#[test]
fn rejections_preserve_words_after_parts_and_before_them() {
    let (client, server) = pair(1);
    thread::scope(|scope| {
        scope.spawn(|| {
            for (reason, parts) in [
                (CloseReason::Refused, 0),
                (CloseReason::Refused, 2),
                (CloseReason::Superseded, 2),
                (CloseReason::Revoked, 2),
            ] {
                let incoming = accept(&server);
                let (_, mut answer) = Answerer::read(&incoming.stream, Limits::default()).unwrap();
                for _ in 0..parts {
                    answer.send(b"part").unwrap();
                }
                if reason == CloseReason::Refused {
                    answer.refuse("some words");
                } else {
                    incoming.stream.close_with(reason, "some words");
                }
            }
        });
        for (end, parts) in [
            (StreamEnd::Refused("some words".into()), 0),
            (StreamEnd::Refused("some words".into()), 2),
            (StreamEnd::Superseded("some words".into()), 2),
            (StreamEnd::Revoked("some words".into()), 2),
        ] {
            let mut answer = ask(&client, PROTOCOL, b"", b"ask", Limits::default()).unwrap();
            for _ in 0..parts {
                assert_eq!(answer.next_part().unwrap().unwrap(), b"part");
            }
            let error = Error::Rejected(end);
            assert_eq!(answer.next_part(), Err(error.clone()));
            assert_eq!(answer.next_part(), Err(error));
        }
    });
}

#[test]
fn dropping_an_answerer_is_cut_short() {
    let (client, server) = pair(1);
    let answer = ask(&client, PROTOCOL, b"", b"ask", Limits::default()).unwrap();
    let incoming = accept(&server);
    let (_, answerer) = Answerer::read(&incoming.stream, Limits::default()).unwrap();
    drop(answerer);
    assert_eq!(
        answer.read_all(),
        Err(Error::CutShort(Some(StreamEnd::PeerClosed)))
    );
}

#[test]
fn broken_stream_and_lost_link_after_parts_are_cut_short() {
    for broken in [true, false] {
        let (near, far) = channels();
        Mux::run(&near, Side::Dialed, Default::default(), None, |client| {
            Mux::run(&far, Side::Answered, Default::default(), None, |server| {
                let mut answer = ask(client, PROTOCOL, b"", b"ask", Limits::default()).unwrap();
                let incoming = accept(server);
                let (_, answerer) = Answerer::read(&incoming.stream, Limits::default()).unwrap();
                for _ in 0..2 {
                    answerer.send(b"part").unwrap();
                }
                for _ in 0..2 {
                    assert_eq!(answer.next_part().unwrap().unwrap(), b"part");
                }
                let end = if broken {
                    incoming.stream.close_with(CloseReason::Broken, "");
                    StreamEnd::Broken
                } else {
                    far.send(&[255]).unwrap();
                    StreamEnd::LinkLost(coqui_transport::Failure::Protocol)
                };
                assert_eq!(answer.next_part(), Err(Error::CutShort(Some(end))));
            });
        });
    }
}

#[test]
fn answer_limits_close_the_stream_and_make_room_for_another_call() {
    let (client, server) = pair(1);
    for limit in [
        Limit::Part(3),
        Limit::Answer(7),
        Limit::Time(Duration::from_millis(80)),
    ] {
        let mut limits = Limits::default();
        match limit {
            Limit::Part(n) => limits.max_part = n,
            Limit::Answer(n) => limits.max_answer = n,
            Limit::Time(n) => limits.timeout = n,
            _ => unreachable!(),
        }
        let answer = ask(&client, PROTOCOL, b"", b"ask", limits).unwrap();
        let incoming = accept(&server);
        let (_, answerer) = Answerer::read(&incoming.stream, Limits::default()).unwrap();
        if !matches!(limit, Limit::Time(_)) {
            answerer.send(b"part").unwrap();
            if matches!(limit, Limit::Answer(_)) {
                answerer.send(b"part").unwrap();
            }
        }
        assert_eq!(answer.read_all(), Err(Error::Limit(limit)));
        assert!(answerer.wait_given_up(Some(WAIT)).unwrap());
        assert!(answerer.given_up());
        drop(answerer);

        let next = ask(&client, PROTOCOL, b"", b"again", Limits::default()).unwrap();
        let other = accept(&server);
        let (question, mut reply) = Answerer::read(&other.stream, Limits::default()).unwrap();
        assert_eq!(question, b"again");
        reply.finish().unwrap();
        assert!(next.read_all().unwrap().is_empty());
    }
}

#[test]
fn server_checks_size_count_and_time_before_working() {
    let (client, server) = pair(1);
    let mut limits = Limits::default();
    limits.max_question = 3;
    limits.timeout = Duration::from_millis(50);
    for (parts, finish, expected) in [
        (
            &[b"four".as_slice()][..],
            true,
            Error::Limit(Limit::Question(3)),
        ),
        (&[b"one".as_slice(), b"two"], true, Error::BadQuestion),
        (&[][..], true, Error::BadQuestion),
        (
            &[b"one".as_slice()][..],
            false,
            Error::Limit(Limit::Time(limits.timeout)),
        ),
    ] {
        let stream = client.open(PROTOCOL).unwrap();
        for part in parts {
            stream.send(part).unwrap();
        }
        if finish {
            stream.finish().unwrap();
        }
        let incoming = accept(&server);
        assert_eq!(
            Answerer::read(&incoming.stream, limits).unwrap_err(),
            expected
        );
        assert_eq!(
            stream.receive(Some(WAIT)),
            Err(coqui_transport::Failure::Permission)
        );
    }
}

#[derive(Default)]
struct Wakes(AtomicUsize);

impl Wake for Wakes {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

#[test]
fn giving_up_wakes_blocking_poll_and_async_waiters() {
    let (client, server) = pair(2);
    let answer = ask(&client, PROTOCOL, b"", b"ask", Limits::default()).unwrap();
    let incoming = accept(&server);
    let (_, answerer) = Answerer::read(&incoming.stream, Limits::default()).unwrap();

    let begin = Instant::now();
    assert!(
        !answerer
            .wait_given_up(Some(Duration::from_millis(30)))
            .unwrap()
    );
    assert!((Duration::from_millis(20)..WAIT).contains(&begin.elapsed()));
    assert!(!answerer.given_up());

    let count = Arc::new(Wakes::default());
    let waker = Waker::from(Arc::clone(&count));
    let mut cx = Context::from_waker(&waker);
    let mut future = core::pin::pin!(answerer.given_up_async());
    assert!(answerer.poll_given_up(&mut cx).is_pending());
    assert!(future.as_mut().poll(&mut cx).is_pending());
    let other = client.open(PROTOCOL).unwrap();
    let other_in = accept(&server);
    other.send(b"unrelated").unwrap();
    assert_eq!(
        other_in.stream.receive(Some(WAIT)).unwrap().unwrap(),
        b"unrelated"
    );
    drop(other);
    assert_eq!(count.0.load(Ordering::SeqCst), 0);

    thread::scope(|scope| {
        scope.spawn(move || drop(answer));
        assert!(answerer.wait_given_up(Some(WAIT)).unwrap());
    });
    assert!(answerer.given_up());
    assert_eq!(
        answerer.poll_given_up(&mut cx),
        std::task::Poll::Ready(Ok(true))
    );
    assert_eq!(
        future.as_mut().poll(&mut cx),
        std::task::Poll::Ready(Ok(true))
    );
}

#[test]
fn link_loss_wakes_a_server_that_is_still_working() {
    let (near, far) = channels();
    Mux::run(&near, Side::Dialed, Default::default(), None, |client| {
        Mux::run(&far, Side::Answered, Default::default(), None, |server| {
            let _answer = ask(client, PROTOCOL, b"", b"ask", Limits::default()).unwrap();
            let incoming = accept(server);
            let (_, answerer) = Answerer::read(&incoming.stream, Limits::default()).unwrap();
            thread::scope(|scope| {
                scope.spawn(|| near.send(&[255]).unwrap());
                assert!(answerer.wait_given_up(Some(WAIT)).unwrap());
            });
            assert!(answerer.given_up());
        });
    });
}

#[test]
fn simultaneous_calls_keep_their_parts_and_release_every_slot() {
    const CALLS: usize = 8;
    let (client, server) = pair(CALLS);
    for _ in 0..2 {
        thread::scope(|scope| {
            for byte in 0..u8::try_from(CALLS).unwrap() {
                let client = &client;
                scope.spawn(move || {
                    let answer = ask(client, PROTOCOL, b"", &[byte], Limits::default()).unwrap();
                    assert_eq!(answer.read_all().unwrap(), [vec![byte], vec![byte + 1]]);
                });
            }
            for _ in 0..CALLS {
                let incoming = accept(&server);
                scope.spawn(move || {
                    let (question, mut answer) =
                        Answerer::read(&incoming.stream, Limits::default()).unwrap();
                    answer.send(&question).unwrap();
                    answer.send(&[question[0] + 1]).unwrap();
                    answer.finish().unwrap();
                });
            }
        });
    }
}
