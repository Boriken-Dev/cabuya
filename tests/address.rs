//! Both ends of a channel by address, over each carrier this build has that needs nothing outside the process.
#![allow(clippy::std_instead_of_core, clippy::std_instead_of_alloc)]
#![cfg(any(
    feature = "tcp",
    feature = "pipe",
    feature = "websocket",
    feature = "webtransport"
))]

use std::time::{Duration, Instant};

#[cfg(any(feature = "websocket", feature = "webtransport"))]
use cabuya::address::ListenError;
#[cfg(any(feature = "tcp", feature = "pipe"))]
use cabuya::address::reach;
use cabuya::address::{Address, Listener, Listening, Opening, open};
#[cfg(any(feature = "tcp", all(feature = "websocket", feature = "webtransport")))]
use cabuya::address::{Carrier, Carriers, OpenError};
use coqui_transport::{Channel, Failure};

const WAIT: Duration = Duration::from_secs(20);

fn address(text: &str) -> Address {
    Address::parse(text).unwrap()
}

/// The next connection, whatever the listener let go before it.
fn arrives(listener: &Listener) -> cabuya::address::Arrival {
    let until = Instant::now() + WAIT;
    while Instant::now() < until {
        if let Some(arrival) = listener.accept(Duration::from_millis(200)).unwrap() {
            return arrival;
        }
    }
    panic!("nobody came to {listener:?}");
}

/// Opens the listener's address with `opening`, and has a message go each way.
fn talks(listener: &Listener, opening: &Opening) {
    std::thread::scope(|scope| {
        let answered = scope.spawn(|| {
            let channel = arrives(listener).open().unwrap();
            let asked = channel.receive(Some(WAIT)).unwrap().unwrap();
            channel.send(&[&asked[..], b" back"].concat()).unwrap();
            // Held until the other end has read it and gone.
            let _ = channel.receive(Some(WAIT));
        });
        let channel = open(listener.address(), opening).unwrap();
        channel.send(b"there and").unwrap();
        let answer = channel.receive(Some(WAIT)).unwrap().unwrap();
        assert_eq!(answer, b"there and back");
        channel.close();
        answered.join().unwrap();
    });
}

/// Ends one connection before it is opened here, and one after, each from outside; the caller hears of both.
fn ends(listener: &Listener, opening: &Opening) {
    std::thread::scope(|scope| {
        for opened in [false, true] {
            // A carrier without a handshake opens at the caller's side before anybody took it.
            let caller = scope.spawn(|| match open(listener.address(), opening) {
                Ok(channel) => !matches!(
                    channel.receive(Some(WAIT)),
                    Ok(Some(_)) | Err(Failure::Timeout)
                ),
                Err(_) => true,
            });
            let arrival = arrives(listener);
            let ender = arrival.ender();
            if opened {
                let channel = arrival.open().unwrap();
                let elsewhere = ender.clone();
                scope.spawn(move || elsewhere.end());
                let heard = channel.receive(Some(WAIT));
                assert!(
                    !matches!(heard, Ok(Some(_)) | Err(Failure::Timeout)),
                    "{heard:?}"
                );
            } else {
                ender.end();
                assert_eq!(arrival.open().map(|_| ()), Err(Failure::Cancelled));
            }
            assert!(caller.join().unwrap(), "the caller was not told");
            ender.end();
        }
    });
}

#[cfg(feature = "tcp")]
#[test]
fn tcp_goes_both_ways_and_says_which_port_it_got() {
    let listener = Listener::bind(&address("tcp://127.0.0.1:0"), &Listening::default()).unwrap();
    assert!(!listener.address().to_string().ends_with(":0"));
    assert_eq!(listener.certificate_hash(), None);
    talks(&listener, &Opening::default());
    ends(&listener, &Opening::default());
}

#[cfg(feature = "tcp")]
#[test]
fn nobody_there_is_told_with_each_place_that_was_tried() {
    let gone = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let at = gone.local_addr().unwrap();
    drop(gone);
    let mut opening = Opening::default();
    opening.within = Duration::from_secs(6);
    let OpenError::Failed(tried) = open(
        &address(&format!("tcp://localhost:{}", at.port())),
        &opening,
    )
    .map(|_| ())
    .unwrap_err() else {
        panic!("another error");
    };
    assert!(
        tried.iter().any(|tried| tried.at == at.to_string()),
        "{tried:?}"
    );
}

#[cfg(feature = "tcp")]
#[test]
fn a_carrier_the_caller_does_not_take_is_refused_before_its_name_is_looked_up() {
    let mut opening = Opening::default();
    opening.carriers = Carriers::NONE.and(Carrier::Pipe);
    let begun = Instant::now();
    let refused = open(&address("tcp://no-such-host.invalid:1"), &opening).map(|_| ());
    assert_eq!(refused, Err(OpenError::NotTaken(Carrier::Tcp)));
    assert!(begun.elapsed() < Duration::from_millis(500));
}

#[cfg(feature = "tcp")]
#[test]
fn a_message_over_the_unproven_limit_ends_the_channel() {
    let listener = Listener::bind(&address("tcp://127.0.0.1:0"), &Listening::default()).unwrap();
    let mut opening = Opening::default();
    opening.limits.max_message = 1 << 20;
    let sender = open(listener.address(), &opening).unwrap();
    let channel = arrives(&listener).open().unwrap();
    sender
        .send(&[7; cabuya::address::UNPROVEN_MESSAGE + 1])
        .unwrap();
    assert!(channel.receive(Some(WAIT)).is_err());
}

#[cfg(feature = "tcp")]
#[test]
fn a_name_says_which_of_its_addresses_was_reached() {
    let there = Listener::bind(&address("tcp://127.0.0.1:0"), &Listening::default()).unwrap();
    let text = there.address().to_string();
    let at = text.strip_prefix("tcp://").unwrap();
    let port = at.rsplit(':').next().unwrap();
    let reached = reach(
        &address(&format!("tcp://localhost:{port}")),
        &Opening::default(),
    )
    .unwrap();
    assert_eq!(reached.at, Some(at.parse().unwrap()));
}

#[cfg(feature = "tcp")]
#[test]
fn a_listener_that_would_look_without_a_pause_is_refused() {
    let mut listening = Listening::default();
    listening.poll = Duration::ZERO;
    let refused = Listener::bind(&address("tcp://127.0.0.1:0"), &listening).unwrap_err();
    assert!(refused.to_string().contains("`poll`"), "{refused}");
}

#[cfg(feature = "pipe")]
#[test]
fn who_may_come_to_a_pipe_is_said_in_the_system_s_own_way() {
    let name = format!("cabuya-shared-{}", std::process::id());
    let folder = std::env::temp_dir().join(&name);
    let at = address(&format!("pipe://{name}"));
    let mut listening = Listening::default();
    #[cfg(windows)]
    {
        let me = coqui_transport_pipe::current_user().unwrap();
        listening.security_descriptor = Some(format!("D:P(A;;GA;;;{me})"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
        std::fs::create_dir(&folder).unwrap();
        std::fs::set_permissions(&folder, std::fs::Permissions::from_mode(0o777)).unwrap();
        let group = folder.metadata().unwrap().gid();
        listening.sockets = Some(folder.clone());
        listening.socket_mode = Some(0o660);
        listening.socket_group = Some(coqui_transport_pipe::SocketGroup::Id(group));
        // Others could put a socket of their own in its place.
        assert!(Listener::bind(&at, &listening).is_err());
        listening.shared_folder = true;
    }
    let listener = Listener::bind(&at, &listening).unwrap();
    let path = at.pipe_name(listening.sockets.as_deref()).unwrap();
    assert!(path.path().to_string_lossy().contains(&name), "{path:?}");
    let mut opening = Opening::default();
    opening.sockets.clone_from(&listening.sockets);
    talks(&listener, &opening);
    let reached = reach(&at, &opening).unwrap();
    assert_eq!(reached.at, None);
    let program = reached.program.unwrap();
    assert_eq!(program.is_current_user().unwrap(), Some(true));
    drop(listener);

    // What the system does not have is refused, never left out in silence.
    #[cfg(windows)]
    {
        listening.socket_group = Some(coqui_transport_pipe::SocketGroup::Id(0));
    }
    #[cfg(unix)]
    {
        listening.security_descriptor = Some("D:P(A;;GA;;;WD)".to_owned());
    }
    let refused = Listener::bind(&at, &listening);
    if cfg!(unix) {
        std::fs::remove_dir_all(&folder).unwrap();
    }
    assert!(refused.is_err());
}

#[cfg(feature = "pipe")]
#[test]
fn a_pipe_goes_both_ways_and_says_whose_program_came() {
    let name = format!("cabuya-address-{}", std::process::id());
    let folder = std::env::temp_dir().join(&name);
    let mut listening = Listening::default();
    let mut opening = Opening::default();
    opening.same_user = true;
    if cfg!(unix) {
        std::fs::create_dir(&folder).unwrap();
        // Without the folder a name says nothing on Unix.
        assert!(Listener::bind(&address(&format!("pipe://{name}")), &listening).is_err());
        listening.sockets = Some(folder.clone());
        opening.sockets = Some(folder.clone());
    }
    let listener = Listener::bind(&address(&format!("pipe://{name}")), &listening).unwrap();
    talks(&listener, &opening);
    ends(&listener, &opening);

    let _held = open(listener.address(), &opening).unwrap();
    let arrival = arrives(&listener);
    assert_eq!(arrival.source(), None);
    assert_eq!(
        arrival.program().unwrap().is_current_user().unwrap(),
        Some(true)
    );
    drop(listener);
    if cfg!(unix) {
        std::fs::remove_dir_all(&folder).unwrap();
    }
}

#[cfg(feature = "websocket")]
mod websocket {
    use super::*;
    use std::io::{Read as _, Write as _};

    #[test]
    fn a_websocket_goes_both_ways() {
        let listener = Listener::bind(&address("ws://127.0.0.1:0"), &Listening::default()).unwrap();
        assert!(
            listener
                .address()
                .to_string()
                .starts_with("ws://127.0.0.1:")
        );
        talks(&listener, &Opening::default());
        ends(&listener, &Opening::default());
    }

    #[test]
    fn a_listener_has_no_path_since_it_serves_every_one() {
        for text in ["ws://127.0.0.1:0/link", "ws://127.0.0.1:0/?room=1"] {
            let refused = Listener::bind(&address(text), &Listening::default()).unwrap_err();
            assert!(matches!(refused, ListenError::Settings(_)), "{refused}");
            assert!(!refused.to_string().contains("room"), "{refused}");
        }
    }

    /// Callers that say nothing give their thread and socket back with their seat, long before the handshake's own 10 seconds.
    #[cfg(feature = "places")]
    #[test]
    fn a_silent_caller_that_loses_its_seat_is_gone_at_once() {
        use cabuya::places::{Lobby, SeatLimits};
        let lobby = Lobby::new(SeatLimits::default());
        let seats = lobby.limits().total;
        let listener = Listener::bind(&address("ws://127.0.0.1:0"), &Listening::default()).unwrap();
        let at = listener.address().to_string().replace("ws://", "");
        let begun = Instant::now();
        std::thread::scope(|scope| {
            let mut callers = Vec::new();
            let mut opened = Vec::new();
            for source in 0..seats + 4 {
                callers.push(std::net::TcpStream::connect(&at).unwrap());
                let arrival = arrives(&listener);
                let ender = arrival.ender();
                let seat = lobby.enter(source, move || ender.end());
                opened.push(scope.spawn(move || {
                    let answered = arrival.open().map(|_| ());
                    drop(seat);
                    answered
                }));
            }
            for (caller, opened) in callers.iter_mut().zip(opened.drain(..)).take(4) {
                caller
                    .set_read_timeout(Some(Duration::from_secs(5)))
                    .unwrap();
                let heard = caller.read(&mut [0; 1]);
                assert!(
                    !matches!(&heard, Err(error) if matches!(error.kind(), std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock)),
                    "a caller that lost its seat still stands"
                );
                assert_eq!(opened.join().unwrap(), Err(Failure::Cancelled));
            }
            assert!(
                begun.elapsed() < Duration::from_secs(8),
                "{:?}",
                begun.elapsed()
            );
            // The others still wait, and end with their callers.
            drop(callers);
        });
    }

    #[test]
    fn tls_needs_a_certificate_of_the_callers() {
        let error = Listener::bind(&address("wss://127.0.0.1:0"), &Listening::default());
        assert!(error.unwrap_err().to_string().contains("certificate"));
    }

    /// What a page of a browser gets: the status of its handshake.
    fn page(listener: &Listener) -> String {
        let at = listener.address().to_string().replace("ws://", "");
        std::thread::scope(|scope| {
            scope.spawn(|| drop(arrives(listener).open()));
            let mut browser = std::net::TcpStream::connect(&at).unwrap();
            browser.set_read_timeout(Some(WAIT)).unwrap();
            write!(
                browser,
                "GET / HTTP/1.1\r\nHost: {at}\r\nOrigin: https://page.example\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
                 Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
            )
            .unwrap();
            let mut answer = [0; 12];
            match browser.read_exact(&mut answer) {
                Ok(()) => String::from_utf8_lossy(&answer).into_owned(),
                Err(_) => "closed".to_owned(),
            }
        })
    }

    #[test]
    fn a_page_of_a_browser_is_let_in_only_from_an_origin_that_is_listed() {
        use cabuya::address::Origins;
        for (origins, let_in) in [
            (Origins::None, false),
            (Origins::These(Vec::new()), false),
            (
                Origins::These(vec!["https://other.example".to_owned()]),
                false,
            ),
            (
                Origins::These(vec!["https://page.example".to_owned()]),
                true,
            ),
            (Origins::Any, true),
        ] {
            let mut listening = Listening::default();
            listening.origins = origins.clone();
            let listener = Listener::bind(&address("ws://127.0.0.1:0"), &listening).unwrap();
            assert_eq!(page(&listener).ends_with("101"), let_in, "{origins:?}");
        }
    }
}

#[cfg(feature = "webtransport")]
mod webtransport {
    use super::*;

    #[test]
    fn webtransport_goes_both_ways_with_the_hash_of_the_certificate_it_made() {
        let listener = Listener::bind(
            &address("webtransport://127.0.0.1:0"),
            &Listening::default(),
        )
        .unwrap();
        let mut opening = Opening::default();
        opening
            .trust
            .pin(&listener.certificate_hash().unwrap())
            .unwrap();
        talks(&listener, &opening);
        ends(&listener, &opening);
        let path = Listener::bind(
            &address("webtransport://127.0.0.1:0/link"),
            &Listening::default(),
        );
        assert!(matches!(path, Err(ListenError::Settings(_))), "{path:?}");
    }

    #[test]
    fn a_certificate_nobody_vouches_for_is_refused_by_its_hash() {
        let listener = Listener::bind(
            &address("webtransport://127.0.0.1:0"),
            &Listening::default(),
        )
        .unwrap();
        let mut opening = Opening::default();
        opening
            .trust
            .pin(&format!("sha256:{}", "0".repeat(64)))
            .unwrap();
        let refused = std::thread::scope(|scope| {
            scope.spawn(|| drop(arrives(&listener).open()));
            open(listener.address(), &opening).map(|_| ()).unwrap_err()
        });
        assert_eq!(refused.failure(), coqui_transport::Failure::Certificate);
        assert!(
            refused
                .to_string()
                .contains(&listener.certificate_hash().unwrap()),
            "{refused}"
        );
    }

    #[cfg(feature = "websocket")]
    #[test]
    fn a_websocket_stands_in_where_no_packet_comes_back() {
        let nobody = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let listener = Listener::bind(&address("ws://127.0.0.1:0"), &Listening::default()).unwrap();
        let mut opening = Opening::default();
        opening.within = Duration::from_secs(8);
        opening.fallback = Some(listener.address().clone());
        let first = address(&format!("webtransport://{}", nobody.local_addr().unwrap()));
        std::thread::scope(|scope| {
            let came = scope.spawn(|| arrives(&listener).open().unwrap());
            let channel = open(&first, &opening).unwrap();
            let came = came.join().unwrap();
            channel.send(b"by the other way").unwrap();
            assert_eq!(
                came.receive(Some(WAIT)).unwrap().unwrap(),
                b"by the other way"
            );
        });
        opening.carriers = Carriers::NONE.and(Carrier::WebTransport);
        assert_eq!(
            open(&first, &opening).map(|_| ()),
            Err(OpenError::NotTaken(Carrier::WebSocket))
        );
    }
}

#[cfg(all(feature = "sealed", feature = "tcp"))]
mod proven {
    use super::*;
    use cabuya::address::{ConnectError, Proving, connect};
    use cabuya::auth::{Identity, Method, Proof, Trust, prove};
    use cabuya::mux::Limits;

    const METHOD: Method = Method::WebCrypto;

    fn answers(listener: &Listener, host: &Identity, guest: &Identity) -> bool {
        let proof = Proof::builder(host.clone())
            .initiators(Trust::pinned([guest.peer_id()]))
            .build()
            .unwrap();
        let channel = arrives(listener).open().unwrap();
        let longest = METHOD.record_length(Limits::default().largest_frame());
        prove(&proof, &channel, WAIT, longest).is_ok()
    }

    #[test]
    fn connecting_proves_the_peer_that_was_named_and_nobody_else() {
        let host = Identity::generate(METHOD).unwrap();
        let guest = Identity::generate(METHOD).unwrap();
        let stranger = Identity::generate(METHOD).unwrap();
        let listener =
            Listener::bind(&address("tcp://127.0.0.1:0"), &Listening::default()).unwrap();
        let proving = Proving::new(METHOD.record_length(Limits::default().largest_frame()));
        let to = |peer: &Identity| {
            let proof = Proof::builder(guest.clone())
                .responders(Trust::pinned([peer.peer_id()]))
                .build()
                .unwrap();
            std::thread::scope(|scope| {
                scope.spawn(|| answers(&listener, &host, &guest));
                connect(listener.address(), &Opening::default(), &proof, &proving)
            })
        };
        assert_eq!(to(&host).unwrap().peer, host.peer_id());
        assert!(matches!(to(&stranger), Err(ConnectError::Proof(_))));
    }

    #[test]
    fn a_proof_that_names_nobody_opens_nothing() {
        let guest = Identity::generate(METHOD).unwrap();
        let listener =
            Listener::bind(&address("tcp://127.0.0.1:0"), &Listening::default()).unwrap();
        let proof = Proof::builder(guest).build().unwrap();
        let refused = connect(
            listener.address(),
            &Opening::default(),
            &proof,
            &Proving::new(1 << 16),
        );
        assert!(
            matches!(refused, Err(ConnectError::NoTrust(_))),
            "{refused:?}"
        );
        assert!(
            listener
                .accept(Duration::from_millis(100))
                .unwrap()
                .is_none()
        );
    }
}
