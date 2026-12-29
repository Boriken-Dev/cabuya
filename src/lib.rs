#![doc = include_str!("../README.md")]
#![cfg_attr(docsrs, feature(doc_cfg))]
#![forbid(unsafe_code)]
#![allow(clippy::std_instead_of_core, clippy::std_instead_of_alloc)]

#[cfg(any(
    feature = "tcp",
    feature = "pipe",
    feature = "websocket",
    feature = "webtransport",
    feature = "serial",
    feature = "stdio"
))]
#[cfg_attr(
    docsrs,
    doc(cfg(any(
        feature = "tcp",
        feature = "pipe",
        feature = "websocket",
        feature = "webtransport",
        feature = "serial",
        feature = "stdio"
    )))
)]
pub mod address;
pub mod ask;
#[cfg(feature = "sealed")]
#[cfg_attr(docsrs, doc(cfg(feature = "sealed")))]
pub mod auth;
#[cfg(feature = "forward")]
#[cfg_attr(docsrs, doc(cfg(feature = "forward")))]
pub mod forward;
pub mod link;
pub mod mux;
#[cfg(feature = "sealed")]
#[cfg_attr(docsrs, doc(cfg(feature = "sealed")))]
pub mod pairing;
pub mod peers;
#[cfg(feature = "places")]
#[cfg_attr(docsrs, doc(cfg(feature = "places")))]
pub mod places;

#[cfg(test)]
mod deadline;

use core::fmt;

/// What went wrong on a link.
#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    /// The network channel failed.
    Channel(coqui_transport::Failure),
    /// A peer failed its identity proof, or its proof could not be completed.
    Proof(String),
    /// A key, or a record that should hold one, could not be used.
    Identity(String),
    /// The storage an identity is kept in failed: its own error, unchanged.
    Io(std::io::Error),
    /// The peer's first message shows it proves by another method than this endpoint, which never tries that one.
    #[cfg(feature = "sealed")]
    OtherMethod {
        /// The method the peer's message shows.
        peer: auth::Method,
        /// This endpoint's.
        ours: auth::Method,
    },
    /// A frame of the mux is over what the channel under it takes, so it was not sent. See [`mux::Mux::frame_over_limit`].
    FrameOverLimit {
        /// The frame's length.
        frame: usize,
        /// The longest message the channel says it takes. A sealed channel says what its records leave of the session's limit.
        limit: usize,
    },
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Channel(failure) => write!(f, "the channel failed: {failure}"),
            Self::Proof(why) => write!(f, "the peer was not proven: {why}"),
            Self::Identity(why) => write!(f, "the identity could not be used: {why}"),
            Self::Io(error) => write!(f, "the identity's storage failed: {error}"),
            #[cfg(feature = "sealed")]
            Self::OtherMethod { peer, ours } => write!(
                f,
                "the peer was not proven: the peer proves by {peer}, and this endpoint only by {ours}: a method is chosen per endpoint, never per connection"
            ),
            Self::FrameOverLimit { frame, limit } => write!(
                f,
                "a mux frame of {frame} bytes is over the channel's limit of {limit} bytes: the channel has to take Limits::largest_frame(), or Limits::max_frame has to be lower"
            ),
        }
    }
}

impl std::error::Error for Error {}

impl From<coqui_transport::Failure> for Error {
    fn from(failure: coqui_transport::Failure) -> Self {
        Self::Channel(failure)
    }
}

impl From<std::io::Error> for Error {
    fn from(error: std::io::Error) -> Self {
        Self::Io(error)
    }
}
