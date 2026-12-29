//! A channel limit just under the mux's longest frame, and one just large enough for it, over a proved link and over a bare one.
#![allow(clippy::std_instead_of_core, clippy::std_instead_of_alloc)]
// A function path is not general over the lifetime of a sealed channel, so those two calls take closures.
#![allow(clippy::redundant_closure)]

mod common;

use std::thread;
use std::time::Duration;

use cabuya::Error;
use cabuya::auth::{Identity, Method, Proof, Sealed, Trust, prove, prove_out};
use cabuya::mux::{Limits, LinkState, Mux, Side};
use coqui_transport::frame::LengthPrefix;
use coqui_transport::{Channel, Failure, StreamChannel, StreamChannelBuilder, memory};

const WAIT: Option<Duration> = Some(Duration::from_secs(30));
const PROVE: Duration = Duration::from_secs(30);
/// Three full frames of the default `max_frame` and part of another.
const LONG: usize = 200_000;

/// Both ends of a pipe, each taking messages of at most `max` bytes.
fn channels(max: usize) -> (StreamChannel, StreamChannel) {
    let (dialed, answered) = memory::pipe(1 << 20);
    let build = |stream| {
        StreamChannelBuilder::new()
            .codec(LengthPrefix::u32_le())
            .max_message(max)
            .stream(stream)
            .build()
            .unwrap()
    };
    (build(dialed), build(answered))
}

/// Opens a stream, lets `send` use it, and echoes back on the other side whatever arrives until the stream ends.
fn echoed<C: Channel>(dialed: &C, answered: &C, send: impl FnOnce(&Mux<'_, C>) + Send) {
    thread::scope(|scope| {
        scope.spawn(|| {
            Mux::run(answered, Side::Answered, Limits::default(), None, |mux| {
                let incoming = mux.accept(WAIT).unwrap().unwrap();
                while let Some(message) = incoming.stream.receive(WAIT).unwrap() {
                    incoming.stream.send(&message).unwrap();
                }
            });
        });
        Mux::run(dialed, Side::Dialed, Limits::default(), None, send);
    });
}

/// [`echoed`] over a link proved by `method`, both ends giving `session_message` as the session's limit.
fn echoed_proved(
    method: Method,
    session_message: usize,
    send: impl FnOnce(&Mux<'_, Sealed<'_, StreamChannel>>) + Send,
) {
    let dialer = Identity::generate(method).unwrap();
    let answerer = Identity::generate(method).unwrap();
    let dialing = Proof::builder(dialer.clone())
        .responders(Trust::pinned([answerer.peer_id()]))
        .build()
        .unwrap();
    let answering = Proof::builder(answerer)
        .initiators(Trust::pinned([dialer.peer_id()]))
        .build()
        .unwrap();
    let (near, far) = channels(1 << 20);
    let (dialed, answered) = thread::scope(|scope| {
        let answered = scope.spawn(|| prove(&answering, &far, PROVE, session_message).unwrap());
        let dialed = prove_out(&dialing, &near, PROVE, session_message).unwrap();
        (dialed.session, answered.join().unwrap().session)
    });
    echoed(
        &Sealed::new(&near, dialed),
        &Sealed::new(&far, answered),
        send,
    );
}

fn crosses<C: Channel>(mux: &Mux<'_, C>) {
    let stream = mux.open("echo/1").unwrap();
    let message = vec![7; LONG];
    stream.send(&message).unwrap();
    assert_eq!(stream.receive(WAIT), Ok(Some(message)));
    assert!(stream.frame_over_limit().is_none());
}

/// The long message is refused with both numbers, and the link and the stream go on.
fn is_refused_by_name<C: Channel>(mux: &Mux<'_, C>) {
    let largest = Limits::default().largest_frame();
    let stream = mux.open("echo/1").unwrap();
    assert!(mux.frame_over_limit().is_none());
    assert_eq!(stream.send(&vec![7; LONG]), Err(Failure::Protocol));
    for over in [stream.frame_over_limit(), mux.frame_over_limit()] {
        let Some(Error::FrameOverLimit { frame, limit }) = over else {
            panic!("the refused frame was not named: {over:?}");
        };
        assert_eq!((frame, limit), (largest, largest - 1));
    }
    let said = stream.frame_over_limit().unwrap().to_string();
    assert!(said.contains(&largest.to_string()), "{said}");
    assert!(said.contains(&(largest - 1).to_string()), "{said}");

    stream.send(b"after").unwrap();
    assert_eq!(stream.receive(WAIT), Ok(Some(b"after".to_vec())));
    assert_eq!(mux.link_state(), LinkState::Up);
}

#[test]
fn the_longest_frame_is_max_frame_and_its_header() {
    let limits = Limits::default();
    assert_eq!(limits.largest_frame(), limits.max_frame + 5);
}

#[test]
fn a_session_limit_of_the_longest_frames_record_carries_a_long_message() {
    let _deadline = common::within(120);
    for method in Method::ALL {
        let exact = method.record_length(Limits::default().largest_frame());
        echoed_proved(method, exact, |mux| crosses(mux));
    }
}

#[test]
fn a_session_limit_one_byte_too_small_names_both_numbers_and_keeps_the_link() {
    let _deadline = common::within(120);
    for method in Method::ALL {
        let short = method.record_length(Limits::default().largest_frame()) - 1;
        echoed_proved(method, short, |mux| is_refused_by_name(mux));
    }
}

#[test]
fn a_channel_with_no_session_is_named_the_same_way() {
    let _deadline = common::within(120);
    let largest = Limits::default().largest_frame();
    let (near, far) = channels(largest);
    echoed(&near, &far, crosses);
    let (near, far) = channels(largest - 1);
    echoed(&near, &far, is_refused_by_name);
}
