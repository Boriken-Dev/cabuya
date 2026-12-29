//! Where peers are: the addresses a person types, and dialing a paired host at one.

use std::path::{Path, PathBuf};
use std::time::Duration;

use cabuya::address::{
    Address, AddressError, Carrier, Carriers, Connected, Opening, Proving, connect,
};
use cabuya::auth::{Identity, Method, Proof, Trust};
use cabuya::mux::Limits;

use crate::home::Host;

/// The channel's limit once a peer is proven: the record of the longest frame this program's mux sends.
pub fn session_message(method: Method) -> usize {
    method.record_length(Limits::default().largest_frame())
}

/// How long a proof or a pairing may take.
pub const PROOF_WITHIN: Duration = Duration::from_secs(15);

/// Reads an address. `HOST:PORT` without a scheme is TCP.
pub fn address(text: &str) -> Result<Address, String> {
    let read = if text.contains("://") {
        Address::parse(text)
    } else {
        Address::parse(&format!("tcp://{text}"))
    };
    read.map_err(|error: AddressError| format!("an address could not be read: {error}"))
}

/// The folder a `pipe://NAME` is in on Unix, one of this user's own.
pub fn sockets(home: &Path) -> Option<PathBuf> {
    cfg!(unix).then(|| home.join("sockets"))
}

/// How an address is opened that this user typed or kept: a device or a program in it is their own choice.
pub fn opening(home: &Path, certificate: Option<&str>) -> Result<Opening, String> {
    let mut opening = Opening::default();
    opening.carriers = Carriers::of(Carrier::ALL);
    opening.sockets = sockets(home);
    if let Some(hash) = certificate {
        opening.trust.pin(hash).map_err(|error| error.to_string())?;
    }
    Ok(opening)
}

/// A connection to `host` that has proved its key to this side, as `identity`.
pub fn prove_peer(home: &Path, host: &Host, identity: &Identity) -> Result<Connected, String> {
    let at = address(&host.address)?;
    let proof = Proof::builder(identity.clone())
        .responders(Trust::pinned([host.peer]))
        .build()
        .map_err(|error| error.to_string())?;
    let mut proving = Proving::new(session_message(proof.method()));
    proving.within = PROOF_WITHIN;
    let opening = opening(home, host.certificate.as_deref())?;
    connect(&at, &opening, &proof, &proving).map_err(|error| format!("{at}: {error}"))
}
