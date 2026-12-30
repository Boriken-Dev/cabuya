//! A connection whose other end has proved who it is.

use core::fmt;
use core::time::Duration;

use coqui_peer::{Method as _, PeerId};
use coqui_transport::Channel;

use super::{Address, OpenError, Opening, Reached, reach};
use crate::Error;
use crate::auth::{Proof, Session, prove_out};

/// The proof's part of a connection.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct Proving {
    /// How long the proof may take, after the channel is open. Default 15 seconds.
    pub within: Duration,
    /// The longest message taken once the peer is proven: at least `method.record_length(limits.largest_frame())` under a mux.
    pub session_message: usize,
    /// Messages read ahead of the reader once the peer is proven. Default 16.
    pub read_ahead: usize,
}

impl Proving {
    /// The defaults, with the longest message of the session.
    #[must_use]
    pub const fn new(session_message: usize) -> Self {
        Self {
            within: Duration::from_secs(15),
            session_message,
            read_ahead: 16,
        }
    }
}

/// A channel to a proven peer, and the session to seal it with: `Sealed::new(&connected.channel, connected.session)`.
#[non_exhaustive]
pub struct Connected {
    /// The channel, still as it came from the carrier.
    pub channel: Box<dyn Channel>,
    /// The session the proof ended in.
    pub session: Session,
    /// Who is there.
    pub peer: PeerId,
    /// Where, as [`Reached::at`] says.
    pub at: Option<std::net::SocketAddr>,
}

impl fmt::Debug for Connected {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Connected")
            .field("peer", &self.peer)
            .field("at", &self.at)
            .field("session", &self.session)
            .finish_non_exhaustive()
    }
}

/// Why there is no connection to a proven peer.
#[derive(Debug)]
#[non_exhaustive]
pub enum ConnectError {
    /// The proof cannot be begun: it does not say whom it admits as the other end. Nothing was opened.
    NoTrust(Error),
    /// The address was not opened.
    Open(OpenError),
    /// The other end did not prove a key the proof admits. The channel is closed.
    Proof(Error),
}

impl fmt::Display for ConnectError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoTrust(error) => write!(f, "the proof does not say whom to admit: {error}"),
            Self::Open(error) => error.fmt(f),
            Self::Proof(error) => error.fmt(f),
        }
    }
}

impl core::error::Error for ConnectError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::NoTrust(error) | Self::Proof(error) => Some(error),
            Self::Open(error) => Some(error),
        }
    }
}

impl From<OpenError> for ConnectError {
    fn from(error: OpenError) -> Self {
        Self::Open(error)
    }
}

/// Opens `address` and has its other end prove itself to `proof`, whose [`responders`](crate::auth::ProofBuilder::responders) say
/// whom it admits: there is no way to admit anyone without saying so there.
///
/// # Errors
///
/// [`ConnectError`]. A proof that names no responders is refused before anything is opened.
pub fn connect(
    address: &Address,
    opening: &Opening,
    proof: &Proof,
    proving: &Proving,
) -> Result<Connected, ConnectError> {
    drop(
        proof
            .initiate()
            .map_err(|error| ConnectError::NoTrust(Error::Proof(error.to_string())))?,
    );
    let Reached { channel, at, .. } = reach(address, opening)?;
    match prove_out(proof, &channel, proving.within, proving.session_message) {
        Ok(done) => {
            // A channel that cannot bound what it reads ahead has no bound to raise.
            let _ = channel.set_pending(proving.read_ahead.max(1));
            Ok(Connected {
                channel,
                session: done.session,
                peer: done.peer,
                at,
            })
        }
        Err(error) => {
            channel.close();
            Err(ConnectError::Proof(error))
        }
    }
}
