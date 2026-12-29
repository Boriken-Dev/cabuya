//! `serve` and the listening side of `pair`: accept connections, take a pairing or a proof from each, and serve the link of a proven
//! peer what its record grants.

use std::net::IpAddr;
use std::path::Path;
use std::thread;
use std::time::{Duration, SystemTime};

use cabuya::address::{Arrival, Listener, Listening, Told};
use cabuya::auth::{Identity, Proof, Sealed, Trust};
use cabuya::link::{self, Host, Options, Services};
use cabuya::mux::Side;
use cabuya::pairing::{self, Answered, PairingHost};
use cabuya::peers::{Event, Events, FilePeers, PeerRecord, PeerStore as _};
use cabuya::places::{Holder, Lobby, PlaceLimits, Places, Seat, SeatLimits};
use coqui_peer::pair::PairingDesk;
use coqui_peer::{PeerId, TrustStore};
use coqui_transport::{Channel as _, Failure};

use crate::grants;
use crate::home::Home;
use crate::wire;

/// Where `serve` listens when it is not told.
pub const SERVE_ADDRESS: &str = "tcp://0.0.0.0:7711";
/// Where `pair` listens when it is not told.
pub const PAIR_ADDRESS: &str = "tcp://0.0.0.0:7710";
/// How long one look for a connection waits.
const LOOK: Duration = Duration::from_millis(500);

/// Writes what happens on a link to standard error: kinds and peer ids, never a message.
struct Log;

impl Events for Log {
    fn event(&self, event: &Event) {
        eprintln!("cabuya: {event:?}");
    }
}

/// What a listener holds that every connection shares.
struct Shared<'a> {
    identity: &'a Identity,
    served: &'a TrustStore,
    grants: &'a FilePeers,
    desk: &'a PairingDesk,
    pairing: bool,
    on_pairing: &'a [String],
    places: Places<PeerId, Source>,
}

/// Where a connection came from, as the limits count it: a pipe's client has no address, so each is a source of its own.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Source {
    From(IpAddr),
    Unknown(u64),
}

/// The links `serve` holds. A person's `connect` and `forward` each make one, and `ssh` one for each session through `connect`, so a
/// peer may have more than a program that keeps a single link would need.
fn places() -> Places<PeerId, Source> {
    let mut limits = PlaceLimits::default();
    limits.of_a_peer = 16;
    limits.total = 64;
    Places::new(limits)
}

/// The services a peer may open, each decided against its record.
pub fn services() -> Services {
    cabuya::forward::serving(Services::default())
}

/// Shows the desk's PIN where the operator reads it, and says how long it holds.
fn show_pin(desk: &PairingDesk) -> Result<(), String> {
    let shown = desk.show_pin().map_err(|error| error.to_string())?;
    let minutes = shown
        .expires
        .duration_since(SystemTime::now())
        .unwrap_or(Duration::ZERO)
        .as_secs()
        / 60;
    println!("pin {}", shown.pin.as_str());
    println!("pin-valid-minutes {minutes}");
    Ok(())
}

fn announce(listener: &Listener, identity: &Identity) {
    println!("listening {}", listener.address());
    if let Some(hash) = listener.certificate_hash() {
        println!("certificate {hash}");
    }
    println!("peer {}", identity.peer_id());
    flush();
}

fn flush() {
    use std::io::Write as _;
    let _ = std::io::stdout().flush();
}

/// Listens on `text`, where a page of a browser may not connect. What the listener lets go goes to standard error.
fn bind(home: &Path, text: &str) -> Result<Listener, String> {
    let address = wire::address(text)?;
    let mut listening = Listening::default();
    listening.sockets = wire::sockets(home);
    if let Some(folder) = &listening.sockets {
        std::fs::create_dir_all(folder)
            .map_err(|error| format!("the folder of sockets could not be made: {error}"))?;
    }
    listening.told = Told::new(|event| eprintln!("cabuya: {event:?}"));
    Listener::bind(&address, &listening).map_err(|error| format!("{address}: {error}"))
}

/// Records what a pairing grants the peer it admitted.
fn grant_paired(grants: &FilePeers, peer: PeerId, tokens: &[String]) -> Result<(), String> {
    if tokens.is_empty() {
        return Ok(());
    }
    grants::add(grants, peer, tokens)
}

/// Answers one connection, which holds `seat` until its peer is proven; the link of a proven peer runs here until it ends.
fn handle(
    arrival: Arrival,
    source: Source,
    seat: Option<Seat<Source>>,
    proof: &Proof,
    shared: &Shared<'_>,
) -> Outcome {
    let (from, ender) = (arrival.source(), arrival.ender());
    let channel = match arrival.open() {
        Ok(channel) => channel,
        Err(Failure::Cancelled) => {
            return Outcome::Failed("a connection gave its seat to a later one".to_owned());
        }
        Err(why) => return Outcome::Failed(format!("a connection was not opened: {why}")),
    };
    let channel = &channel;
    let host = shared.pairing.then_some(PairingHost {
        identity: shared.identity,
        store: shared.served,
        desk: shared.desk,
    });
    let outcome = match pairing::answer(
        channel,
        proof,
        wire::session_message(proof.method()),
        host,
        from,
        wire::PROOF_WITHIN,
    ) {
        Ok(Answered::Paired(paired)) => {
            let peer = paired.peer.id();
            match grant_paired(shared.grants, peer, shared.on_pairing) {
                Ok(()) => Outcome::Paired(peer),
                Err(why) => Outcome::Failed(why),
            }
        }
        Ok(Answered::Proven(done)) => {
            let (peer, accepted) = (done.peer, shared.served);
            drop(seat);
            // Only a peer that was paired is proven here, so none is a stranger.
            let holder = Holder {
                peer,
                known: true,
                source,
            };
            let Some(_place) = shared.places.enter(holder, move || ender.end()) else {
                channel.close();
                return Outcome::Failed(format!("{peer} was refused: too many links are open"));
            };
            let sealed =
                Sealed::new(channel, done.session).with_check(move || accepted.is_accepted(&peer));
            let host = Host {
                store: shared.grants,
                services: &services(),
                events: &Log,
            };
            link::serve(
                &sealed,
                Side::Answered,
                Options::default(),
                None,
                &peer.to_string(),
                &host,
            );
            Outcome::Served
        }
        Ok(_) => Outcome::Failed("an answer this program does not know".to_owned()),
        Err(unanswered) => Outcome::Refused {
            pairing: unanswered.pairing,
            why: unanswered.to_string(),
        },
    };
    channel.close();
    outcome
}

/// How one connection ended.
enum Outcome {
    Paired(PeerId),
    Served,
    /// A pairing or proof that failed; `pairing` says which.
    Refused {
        pairing: bool,
        why: String,
    },
    Failed(String),
}

/// `cabuya serve`: listens until it is stopped.
pub fn serve(
    home: &Home,
    method: Option<cabuya::auth::Method>,
    listen: &str,
    grants_file: Option<std::path::PathBuf>,
    pair: bool,
    on_pairing: &[String],
) -> Result<u8, String> {
    let identity = home.identity(method)?;
    let served = home.served()?;
    let grants = home.grants(grants_file);
    let desk = pairing::desk().map_err(|error| error.to_string())?;
    let proof = Proof::builder(identity.clone())
        .initiators(Trust::Store(served.clone()))
        .build()
        .map_err(|error| error.to_string())?;
    let listener = bind(home.dir(), listen)?;
    announce(&listener, &identity);
    if pair {
        show_pin(&desk)?;
        flush();
    }
    let shared = Shared {
        identity: &identity,
        served: &served,
        grants: &grants,
        desk: &desk,
        pairing: pair,
        on_pairing,
        places: places(),
    };
    let lobby = Lobby::new(SeatLimits::default());
    thread::scope(|scope| {
        let mut sources = Sources::default();
        loop {
            let arrival = match listener.accept(LOOK) {
                Ok(Some(arrival)) => arrival,
                Ok(None) => continue,
                Err(error) => {
                    // The links that run go on until they end, which the scope waits for.
                    eprintln!("cabuya: no more connections are taken");
                    return Err(format!("{}: {error}", listener.address()));
                }
            };
            let source = sources.of(&arrival, lobby.limits());
            let ender = arrival.ender();
            let seat = lobby.enter(source.clone(), move || ender.end());
            let (proof, shared) = (&proof, &shared);
            scope.spawn(
                move || match handle(arrival, source, Some(seat), proof, shared) {
                    Outcome::Paired(peer) => {
                        println!("paired {peer}");
                        flush();
                    }
                    Outcome::Served => {}
                    Outcome::Refused { pairing, why } => {
                        let what = if pairing { "pairing" } else { "proof" };
                        eprintln!("cabuya: a {what} was refused: {why}");
                    }
                    Outcome::Failed(why) => eprintln!("cabuya: {why}"),
                },
            );
        }
    })
}

/// Tells where each connection came from.
#[derive(Default)]
struct Sources {
    unknown: u64,
}

impl Sources {
    fn of(&mut self, arrival: &Arrival, limits: &SeatLimits) -> Source {
        match arrival.source() {
            Some(address) => Source::From(limits.source(address.ip())),
            None => {
                self.unknown += 1;
                Source::Unknown(self.unknown)
            }
        }
    }
}

/// `cabuya pair`: shows a PIN and waits for one peer to pair with it, then ends.
pub fn pair(
    home: &Home,
    method: Option<cabuya::auth::Method>,
    listen: &str,
    grants_file: Option<std::path::PathBuf>,
    on_pairing: &[String],
) -> Result<u8, String> {
    let identity = home.identity(method)?;
    let served = home.served()?;
    let grants = home.grants(grants_file);
    let desk = pairing::desk().map_err(|error| error.to_string())?;
    // This listener only pairs: a peer that proves itself is turned away, since the proof trusts nobody.
    let proof = Proof::builder(identity.clone())
        .initiators(Trust::pinned(Vec::<PeerId>::new()))
        .build()
        .map_err(|error| error.to_string())?;
    let listener = bind(home.dir(), listen)?;
    announce(&listener, &identity);
    show_pin(&desk)?;
    flush();
    let shared = Shared {
        identity: &identity,
        served: &served,
        grants: &grants,
        desk: &desk,
        pairing: true,
        on_pairing,
        places: places(),
    };
    let mut sources = Sources::default();
    loop {
        let Some(arrival) = listener
            .accept(LOOK)
            .map_err(|error| format!("{}: {error}", listener.address()))?
        else {
            continue;
        };
        let source = sources.of(&arrival, &SeatLimits::default());
        match handle(arrival, source, None, &proof, &shared) {
            Outcome::Paired(peer) => {
                println!("paired {peer}");
                flush();
                return Ok(0);
            }
            Outcome::Refused { pairing, why } => {
                eprintln!("cabuya: a connection was refused: {why}");
                if pairing && desk.shown_pin().is_none() {
                    return Err("the PIN is spent: run `cabuya pair` again".to_owned());
                }
            }
            Outcome::Failed(why) => eprintln!("cabuya: {why}"),
            Outcome::Served => {}
        }
    }
}

/// The record of `peer`, or an empty one.
pub fn record_of(grants: &FilePeers, peer: &str) -> Result<PeerRecord, String> {
    Ok(grants
        .get(peer)
        .map_err(|error| error.to_string())?
        .unwrap_or_else(|| PeerRecord::new(peer)))
}
