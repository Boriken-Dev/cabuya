//! A link on which nothing happens wakes nobody, and what the reader's poll did silently still happens: stopping, waking one
//! stream, and accepting without a thread.
#![allow(clippy::std_instead_of_core, clippy::std_instead_of_alloc)]

mod common;

use std::future::Future;
use std::pin::{Pin, pin};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Barrier, mpsc};
use std::task::{Context, Poll, Wake, Waker};
use std::thread;
use std::time::{Duration, Instant};

use cabuya::link::Prefilled;
use cabuya::mux::{Limits, Mux, Side, StreamEnd};
use coqui_transport::frame::LengthPrefix;
use coqui_transport::{Channel, Failure, StreamChannel, memory};

const WAIT: Option<Duration> = Some(Duration::from_secs(30));
/// How soon what is woken answers: generous for a loaded machine, a fraction of `WAIT`.
const PROMPT: Duration = Duration::from_secs(5);
/// How long a wait that nothing ends is watched.
const SHORT: Duration = Duration::from_millis(100);

/// A channel that counts how often its `receive` returns, can be made full, and can be woken or not.
struct Counted {
    inner: StreamChannel,
    begun: Arc<AtomicUsize>,
    returned: AtomicUsize,
    full: AtomicBool,
    wakes: bool,
}

impl Channel for Counted {
    fn send(&self, message: &[u8]) -> Result<(), Failure> {
        if self.full.load(Ordering::SeqCst) {
            return Err(Failure::NoProgress);
        }
        self.inner.send(message)
    }

    fn receive(&self, timeout: Option<Duration>) -> Result<Option<Vec<u8>>, Failure> {
        self.begun.fetch_add(1, Ordering::SeqCst);
        let next = self.inner.receive(timeout);
        self.returned.fetch_add(1, Ordering::SeqCst);
        next
    }

    fn close(&self) {
        self.inner.close();
    }

    fn wake(&self) {
        if self.wakes {
            self.inner.wake();
        }
    }

    fn unwake(&self) {
        self.inner.unwake();
    }

    fn can_wake(&self) -> bool {
        self.wakes
    }
}

fn counted(wakes: bool) -> (Counted, Counted) {
    let (one, other) = memory::pipe(1 << 16);
    let end = |stream| Counted {
        inner: StreamChannel::start(stream, LengthPrefix::u32_le()).unwrap(),
        begun: Arc::default(),
        returned: AtomicUsize::new(0),
        full: AtomicBool::new(false),
        wakes,
    };
    (end(one), end(other))
}

/// Waits until more than `before` receives have begun.
fn begins_after(begun: &AtomicUsize, before: usize) {
    while begun.load(Ordering::SeqCst) <= before {
        thread::yield_now();
    }
}

/// How often `channel` came back from `receive` in a second.
fn returns_in_a_second(channel: &Counted) -> usize {
    thread::sleep(SHORT);
    let before = channel.returned.load(Ordering::SeqCst);
    thread::sleep(Duration::from_secs(1));
    channel.returned.load(Ordering::SeqCst) - before
}

#[test]
fn the_reader_of_an_idle_link_never_comes_back_where_it_can_be_woken() {
    let _deadline = common::within(120);
    for wakes in [true, false] {
        let (ours, theirs) = counted(wakes);
        thread::scope(|scope| {
            scope.spawn(|| {
                Mux::run(&theirs, Side::Answered, Limits::default(), None, |mux| {
                    let incoming = mux.accept(WAIT).unwrap().unwrap();
                    assert_eq!(incoming.stream.receive(None), Ok(None));
                });
            });
            Mux::run(&ours, Side::Dialed, Limits::default(), None, |mux| {
                let _stream = mux.open("quiet").unwrap();
                let count = returns_in_a_second(&ours);
                println!("can be woken: {wakes}; returns in a second: {count}");
                // The channel that cannot be woken shows the count counts.
                assert_eq!(count == 0, wakes, "{count} returns in a second");
            });
        });
    }
}

#[test]
fn a_mux_stops_a_reader_that_waits_without_limit_and_leaves_no_wake_behind() {
    let _deadline = common::within(120);
    let (ours, theirs) = counted(true);
    for round in 0..150_u32 {
        let begun = ours.begun.load(Ordering::SeqCst);
        Mux::run(&ours, Side::Dialed, Limits::default(), None, |_| {
            // In one round of three the reader may not have begun to wait.
            if round % 3 != 0 {
                begins_after(&ours.begun, begun);
            }
            for _ in 0..(round % 50) * 50 {
                std::hint::spin_loop();
            }
        });
        let started = Instant::now();
        let nap = Duration::from_millis(5);
        assert_eq!(ours.receive(Some(nap)), Err(Failure::Timeout));
        assert!(
            started.elapsed() >= nap,
            "a wake was left behind in round {round}"
        );
    }
    theirs.send(b"after").unwrap();
    assert_eq!(ours.receive(WAIT).unwrap().unwrap(), b"after");
    for round in 0..50 {
        let (ours, _theirs) = counted(true);
        let begun = Arc::clone(&ours.begun);
        let mux = Mux::start(ours, Side::Dialed, Limits::default(), None);
        if round % 3 != 0 {
            begins_after(&begun, 0);
        }
        drop(mux);
    }
}

/// What `reader` holds, asked for beside a wake. A timeout says the message had not arrived, so it is asked for again; one every
/// time says a wake hides it.
fn held_beside_a_wake(reader: &dyn Channel) -> Vec<u8> {
    for nap in [50, 200, 1000, 5000] {
        thread::sleep(Duration::from_millis(nap));
        reader.wake();
        match reader.receive(WAIT) {
            Err(Failure::Timeout) => {}
            next => return next.unwrap().unwrap(),
        }
    }
    panic!("a wake hides a message that is held");
}

/// `Channel::wake`'s contract, on a reader whose peer is `writer`.
fn keeps_the_wake_contract(reader: &dyn Channel, writer: &dyn Channel) {
    const ROUNDS: u32 = 2000;
    assert!(reader.can_wake());
    let waits_out = || {
        let started = Instant::now();
        assert_eq!(reader.receive(Some(SHORT)), Err(Failure::Timeout));
        assert!(started.elapsed() >= SHORT.mul_f32(0.8), "ended early");
    };
    let (ended, ends) = mpsc::channel();
    thread::scope(|scope| {
        scope.spawn(move || {
            for _ in 0..ROUNDS {
                ended.send(reader.receive(None)).unwrap();
            }
        });
        for round in 0..ROUNDS {
            for _ in 0..(round % 50) * 20 {
                std::hint::spin_loop();
            }
            reader.wake();
            assert_eq!(ends.recv(), Ok(Err(Failure::Timeout)), "round {round}");
        }
    });
    waits_out();
    writer.send(b"held").unwrap();
    assert_eq!(held_beside_a_wake(reader), b"held");
    waits_out();
    reader.wake();
    reader.unwake();
    waits_out();
    writer.send(b"after").unwrap();
    assert_eq!(reader.receive(WAIT).unwrap().unwrap(), b"after");
}

/// Runs `ours` with a stream of one link and `theirs` with the other end of it.
fn over_a_stream(
    limits: Limits,
    ours: impl FnOnce(&Mux<'_, Counted>) + Send,
    theirs: impl FnOnce(&Mux<'_, Counted>) + Send,
) {
    let (one, other) = counted(true);
    thread::scope(|scope| {
        scope.spawn(|| Mux::run(&other, Side::Answered, limits, None, theirs));
        Mux::run(&one, Side::Dialed, limits, None, ours);
    });
}

#[test]
fn a_stream_is_woken_as_a_channel_of_its_own() {
    let _deadline = common::within(120);
    over_a_stream(
        Limits::default(),
        |mux| {
            let stream = mux.open("one").unwrap();
            let other = mux.open("other").unwrap();
            thread::scope(|scope| {
                let blocked = scope.spawn(|| other.receive(None));
                keeps_the_wake_contract(&stream, &Echoed(&stream));
                assert!(
                    !blocked.is_finished(),
                    "waking one stream ended another's receive"
                );
                other.send(b"now").unwrap();
                assert_eq!(blocked.join().unwrap().unwrap().unwrap(), b"now");
                let blocked = scope.spawn(|| stream.receive(None));
                thread::sleep(Duration::from_millis(20));
                stream.close();
                // Closed here, it is no stream any more.
                assert_eq!(blocked.join().unwrap(), Err(Failure::Protocol));
            });
        },
        |mux| echo(mux, 2),
    );
}

/// Sends through a stream whose peer sends everything back, so it stands for that peer.
struct Echoed<'a>(&'a dyn Channel);

impl Channel for Echoed<'_> {
    fn send(&self, message: &[u8]) -> Result<(), Failure> {
        self.0.send(message)
    }

    fn receive(&self, _: Option<Duration>) -> Result<Option<Vec<u8>>, Failure> {
        Err(Failure::Unsupported)
    }

    fn close(&self) {}
}

/// Sends back what each of the first `streams` brings, until they end.
fn echo(mux: &Mux<'_, Counted>, streams: usize) {
    thread::scope(|scope| {
        for _ in 0..streams {
            let stream = mux.accept(WAIT).unwrap().unwrap().stream;
            scope.spawn(move || {
                while let Ok(Some(message)) = stream.receive(WAIT) {
                    let _ = stream.send(&message);
                }
            });
        }
    });
}

#[test]
fn a_mux_over_a_stream_stops_at_once_and_leaves_the_stream_usable() {
    let _deadline = common::within(120);
    over_a_stream(
        Limits::default(),
        |mux| {
            let carrier = mux.open("inner").unwrap();
            for _ in 0..20 {
                let mut left = None;
                Mux::run(&carrier, Side::Dialed, Limits::default(), None, |_| {
                    thread::sleep(Duration::from_millis(5));
                    left = Some(Instant::now());
                });
                assert!(left.unwrap().elapsed() < PROMPT);
                let started = Instant::now();
                let nap = Duration::from_millis(5);
                assert_eq!(carrier.receive(Some(nap)), Err(Failure::Timeout));
                assert!(started.elapsed() >= nap, "a wake was left behind");
            }
            carrier.send(b"done").unwrap();
        },
        |mux| {
            let carrier = mux.accept(WAIT).unwrap().unwrap().stream;
            assert_eq!(carrier.receive(WAIT).unwrap().unwrap(), b"done");
        },
    );
}

#[test]
fn a_channel_with_a_message_in_front_passes_a_wake_on_and_its_message_spends_one() {
    let _deadline = common::within(120);
    let (ours, theirs) = counted(true);
    let prefilled = Prefilled::new(&ours, b"first".to_vec());
    prefilled.wake();
    assert_eq!(prefilled.receive(None).unwrap().unwrap(), b"first");
    let started = Instant::now();
    assert_eq!(prefilled.receive(Some(SHORT)), Err(Failure::Timeout));
    assert!(
        started.elapsed() >= SHORT.mul_f32(0.8),
        "the message left the wake"
    );
    keeps_the_wake_contract(&prefilled, &theirs);
    let (plain, _theirs) = counted(false);
    assert!(!Prefilled::new(&plain, Vec::new()).can_wake());
}

/// Runs a future on this thread.
fn block_on<F: Future>(future: F) -> F::Output {
    struct Unpark(thread::Thread);
    impl Wake for Unpark {
        fn wake(self: Arc<Self>) {
            self.0.unpark();
        }
    }
    let waker = Waker::from(Arc::new(Unpark(thread::current())));
    let mut future = pin!(future);
    loop {
        if let Poll::Ready(done) = future.as_mut().poll(&mut Context::from_waker(&waker)) {
            return done;
        }
        thread::park();
    }
}

/// A waker that counts, for polling by hand.
#[derive(Default)]
struct Counts(AtomicUsize);

impl Wake for Counts {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

impl Counts {
    fn new() -> (Arc<Self>, Waker) {
        let counts = Arc::new(Self::default());
        let waker = Waker::from(Arc::clone(&counts));
        (counts, waker)
    }

    fn woken(&self) -> usize {
        self.0.load(Ordering::SeqCst)
    }

    /// Waits until it has been woken `times`.
    fn reaches(&self, times: usize) {
        let started = Instant::now();
        while self.woken() < times {
            assert!(started.elapsed() < Duration::from_secs(30), "never woken");
            thread::sleep(Duration::from_millis(1));
        }
    }
}

fn many() -> Limits {
    let mut limits = Limits::default();
    limits.max_opens_per_minute = u32::MAX;
    limits
}

#[test]
fn each_stream_reaches_one_of_several_waiters_and_the_end_reaches_all() {
    const STREAMS: usize = 400;
    const TASKS: usize = 4;
    const THREADS: usize = 2;
    let _deadline = common::within(120);
    let (one, other) = counted(true);
    let taken = AtomicUsize::new(0);
    let ended = AtomicUsize::new(0);
    thread::scope(|scope| {
        scope.spawn(|| {
            Mux::run(&other, Side::Answered, many(), None, |mux| {
                let count = |next: Result<Option<_>, Failure>| {
                    let went_on = next.unwrap().is_some();
                    (if went_on { &taken } else { &ended }).fetch_add(1, Ordering::SeqCst);
                    went_on
                };
                thread::scope(|scope| {
                    for _ in 0..TASKS {
                        scope
                            .spawn(|| block_on(async { while count(mux.accept_async().await) {} }));
                    }
                    for _ in 0..THREADS {
                        scope.spawn(|| while count(mux.accept(None)) {});
                    }
                });
            });
        });
        Mux::run(&one, Side::Dialed, many(), None, |mux| {
            for _ in 0..STREAMS {
                // Accepted and dropped, so its end says someone took it.
                let stream = mux.open("short").unwrap();
                assert_eq!(stream.receive(WAIT), Ok(None));
                assert_eq!(stream.end(), Some(StreamEnd::PeerClosed));
            }
        });
        one.close();
    });
    assert_eq!(taken.load(Ordering::SeqCst), STREAMS);
    assert_eq!(ended.load(Ordering::SeqCst), TASKS + THREADS);
}

#[test]
fn a_dropped_accept_loses_no_stream_and_no_other_waiters_wake_up() {
    let _deadline = common::within(120);
    let (one, other) = counted(true);
    let ready = Barrier::new(2);
    thread::scope(|scope| {
        let (ready, one) = (&ready, &one);
        scope.spawn(move || {
            Mux::run(one, Side::Dialed, many(), None, |mux| {
                for _ in 0..200 {
                    ready.wait();
                    let stream = mux.open("one").unwrap();
                    assert_eq!(stream.receive(WAIT), Ok(None));
                }
            });
        });
        Mux::run(&other, Side::Answered, many(), None, |mux| {
            for _ in 0..200 {
                let ((first, first_waker), (second, second_waker)) = (Counts::new(), Counts::new());
                let mut leaving = Box::pin(mux.accept_async());
                let mut staying = Box::pin(mux.accept_async());
                assert!(polled(leaving.as_mut(), &first_waker).is_pending());
                assert!(polled(staying.as_mut(), &second_waker).is_pending());
                ready.wait();
                // Woken for the stream, the first goes away without looking.
                first.reaches(1);
                drop(leaving);
                second.reaches(1);
                let Poll::Ready(next) = polled(staying.as_mut(), &second_waker) else {
                    panic!("the stream went with the dropped future");
                };
                drop(next.unwrap().unwrap());
            }
        });
    });
}

fn polled<F: Future>(future: Pin<&mut F>, waker: &Waker) -> Poll<F::Output> {
    future.poll(&mut Context::from_waker(waker))
}

#[test]
fn a_waiter_is_kept_once_and_a_dropped_one_not_at_all() {
    let _deadline = common::within(120);
    let (one, other) = counted(true);
    let (counts, waker) = Counts::new();
    let held = || Arc::strong_count(&counts);
    let idle = held();
    let mux = Mux::start(one, Side::Dialed, Limits::default(), None);
    // Two futures of one task: the one that goes does not take the other's waker with it.
    let mut going = Box::pin(mux.accept_async());
    let mut staying = Box::pin(mux.accept_async());
    for _ in 0..10 {
        assert!(polled(going.as_mut(), &waker).is_pending());
        assert!(polled(staying.as_mut(), &waker).is_pending());
    }
    assert_eq!(held(), idle + 2);
    drop(going);
    assert_eq!(held(), idle + 1);
    for _ in 0..10 {
        assert!(
            mux.poll_accept(&mut Context::from_waker(&waker))
                .is_pending()
        );
    }
    assert_eq!(held(), idle + 2);
    let far = Mux::start(other, Side::Answered, Limits::default(), None);
    let _stream = far.open("one").unwrap();
    counts.reaches(2);
    assert_eq!(held(), idle, "a waker outlived its wake-up");
    assert!(polled(staying.as_mut(), &waker).is_ready());
    drop(staying);
    assert_eq!(held(), idle);
}

#[test]
fn a_lost_link_reaches_every_waiter() {
    let _deadline = common::within(120);
    let (one, other) = counted(true);
    let mux = Mux::start(one, Side::Dialed, Limits::default(), None);
    let ((first, first_waker), (second, second_waker)) = (Counts::new(), Counts::new());
    let mut waiting = Box::pin(mux.accept_async());
    assert!(polled(waiting.as_mut(), &first_waker).is_pending());
    let mut context = Context::from_waker(&second_waker);
    assert!(mux.poll_accept(&mut context).is_pending());
    // No frame of any peer.
    other.send(b"\xff").unwrap();
    first.reaches(1);
    second.reaches(1);
    let lost = |next: Poll<Result<Option<_>, Failure>>| {
        matches!(next, Poll::Ready(Err(Failure::Protocol)))
    };
    assert!(lost(polled(waiting.as_mut(), &first_waker)));
    assert!(lost(mux.poll_accept(&mut context)));
}

#[cfg(feature = "sealed")]
mod sealed {
    use super::*;
    use cabuya::auth::{Identity, Method, Proof, Sealed, Session, prove, prove_out};

    fn sessions(ours: &Counted, theirs: &Counted) -> (Session, Session) {
        let limit = Duration::from_secs(30);
        let (one, other) = (
            Identity::generate(Method::Noise).unwrap(),
            Identity::generate(Method::Noise).unwrap(),
        );
        let dialing = Proof::handed(one.clone(), other.peer_id()).unwrap();
        let answering = Proof::handed(other, one.peer_id()).unwrap();
        thread::scope(|scope| {
            let answer = scope.spawn(|| prove(&answering, theirs, limit, 1 << 20).unwrap().session);
            let dialed = prove_out(&dialing, ours, limit, 1 << 20).unwrap().session;
            (dialed, answer.join().unwrap())
        })
    }

    /// Sends one message while the link has no room, so the seal keeps its record, and gives the link room again.
    fn send_kept(link: &Counted, sealed: &dyn Channel, message: &[u8]) {
        link.full.store(true, Ordering::SeqCst);
        while sealed.send(message) == Err(Failure::NoProgress) {
            thread::sleep(Duration::from_micros(100));
            link.full.store(false, Ordering::SeqCst);
        }
        link.full.store(false, Ordering::SeqCst);
    }

    #[test]
    fn a_sealed_channel_keeps_the_wake_contract() {
        let _deadline = common::within(120);
        let (one, other) = counted(true);
        let (ours, theirs) = sessions(&one, &other);
        keeps_the_wake_contract(&Sealed::new(&one, ours), &Sealed::new(&other, theirs));
        let (one, other) = counted(false);
        let (ours, _) = sessions(&one, &other);
        assert!(!Sealed::new(&one, ours).can_wake());
    }

    /// Whether the link can be woken or not: a kept record leaves without another send, and nobody sees a timeout for it.
    #[test]
    fn a_record_kept_while_the_reader_sleeps_is_delivered_and_the_reader_goes_on() {
        let _deadline = common::within(240);
        for (wakes, rounds) in [(true, 300_u32), (false, 5)] {
            let (one, other) = counted(wakes);
            let (ours, theirs) = sessions(&one, &other);
            let (ours, theirs) = (Sealed::new(&one, ours), Sealed::new(&other, theirs));
            thread::scope(|scope| {
                let reader = scope.spawn(|| ours.receive(None));
                for round in 0..rounds {
                    if round % 3 == 0 {
                        thread::sleep(Duration::from_millis(1));
                    }
                    let message = round.to_le_bytes();
                    send_kept(&one, &ours, &message);
                    assert_eq!(
                        theirs.receive(Some(Duration::from_secs(10))),
                        Ok(Some(message.to_vec())),
                        "round {round}: the record stayed"
                    );
                }
                assert!(!reader.is_finished(), "the reader saw a timeout");
                theirs.send(b"last").unwrap();
                assert_eq!(reader.join().unwrap().unwrap().unwrap(), b"last");
            });
        }
    }

    #[test]
    fn a_wake_beside_a_kept_record_still_ends_the_receive_and_leaves_nothing_behind() {
        let _deadline = common::within(240);
        let (one, other) = counted(true);
        let (ours, theirs) = sessions(&one, &other);
        let (ours, theirs) = (Sealed::new(&one, ours), Sealed::new(&other, theirs));
        let start = Barrier::new(3);
        const ROUNDS: u32 = 500;
        thread::scope(|scope| {
            scope.spawn(|| {
                for round in 0..ROUNDS {
                    start.wait();
                    for _ in 0..(round % 40) * 20 {
                        std::hint::spin_loop();
                    }
                    send_kept(&one, &ours, &round.to_le_bytes());
                    start.wait();
                }
            });
            scope.spawn(|| {
                for round in 0..ROUNDS {
                    start.wait();
                    for _ in 0..(round % 23) * 40 {
                        std::hint::spin_loop();
                    }
                    ours.wake();
                    start.wait();
                }
            });
            for round in 0..ROUNDS {
                start.wait();
                // One wake, one timeout, however the kept record's own wake-up falls beside it.
                assert_eq!(ours.receive(None), Err(Failure::Timeout));
                start.wait();
                let started = Instant::now();
                let nap = Duration::from_millis(3);
                assert_eq!(ours.receive(Some(nap)), Err(Failure::Timeout));
                assert!(started.elapsed() >= nap, "round {round}: a second timeout");
            }
        });
        // Nor does the channel beneath keep one.
        let started = Instant::now();
        assert_eq!(one.receive(Some(SHORT)), Err(Failure::Timeout));
        assert!(started.elapsed() >= SHORT.mul_f32(0.8));
        for round in 0..ROUNDS {
            assert_eq!(theirs.receive(WAIT).unwrap().unwrap(), round.to_le_bytes());
        }
    }

    #[test]
    fn a_wake_cancelled_beside_a_kept_record_does_not_cancel_the_record() {
        let _deadline = common::within(240);
        let (one, other) = counted(true);
        let (ours, theirs) = sessions(&one, &other);
        let (ours, theirs) = (Sealed::new(&one, ours), Sealed::new(&other, theirs));
        let over = AtomicBool::new(false);
        thread::scope(|scope| {
            let reader = scope.spawn(|| ours.receive(None));
            scope.spawn(|| {
                while !over.load(Ordering::SeqCst) {
                    ours.unwake();
                    std::hint::spin_loop();
                }
            });
            let mut heard = 0;
            for round in 0..1000_u32 {
                send_kept(&one, &ours, &round.to_le_bytes());
                let next = theirs.receive(Some(Duration::from_secs(5)));
                heard += usize::from(next == Ok(Some(round.to_le_bytes().to_vec())));
                if next.is_err() {
                    break;
                }
            }
            over.store(true, Ordering::SeqCst);
            theirs.send(b"last").unwrap();
            assert_eq!(reader.join().unwrap().unwrap().unwrap(), b"last");
            assert_eq!(heard, 1000, "a record stayed");
        });
    }

    #[test]
    fn a_peer_removed_while_its_link_is_silent_is_told_and_an_unchecked_link_sleeps() {
        let _deadline = common::within(120);
        for checked in [true, false] {
            let (one, other) = counted(true);
            let (ours, theirs) = sessions(&one, &other);
            let allowed = AtomicBool::new(true);
            let mut ours = Sealed::new(&one, ours);
            if checked {
                ours = ours
                    .with_check(|| allowed.load(Ordering::SeqCst))
                    .with_check_every(Duration::from_millis(250));
            }
            let theirs = Sealed::new(&other, theirs);
            thread::scope(|scope| {
                scope.spawn(|| {
                    Mux::run(&theirs, Side::Answered, Limits::default(), None, |mux| {
                        let incoming = mux.accept(WAIT).unwrap().unwrap();
                        let ended = incoming.stream.receive(None);
                        if checked {
                            assert_eq!(ended, Err(Failure::Permission));
                            let end = incoming.stream.end();
                            assert!(matches!(end, Some(StreamEnd::Revoked(_))), "{end:?}");
                        }
                    });
                });
                Mux::run(&ours, Side::Dialed, Limits::default(), None, |mux| {
                    let stream = mux.open("quiet").unwrap();
                    let count = returns_in_a_second(&one);
                    println!("checked every 250 ms: {checked}; returns in a second: {count}");
                    // Once for each check, and never without one.
                    assert!(
                        if checked {
                            (1..=5).contains(&count)
                        } else {
                            count == 0
                        },
                        "{count}"
                    );
                    if checked {
                        allowed.store(false, Ordering::SeqCst);
                        assert_eq!(stream.receive(WAIT), Err(Failure::Permission));
                    }
                });
            });
        }
    }
}
