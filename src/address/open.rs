//! Opening a channel to an address.

use core::fmt;
use core::time::Duration;
use std::io;
#[cfg(feature = "tcp")]
use std::net::SocketAddr;
use std::path::PathBuf;
#[cfg(any(
    feature = "tcp",
    feature = "pipe",
    feature = "websocket",
    feature = "webtransport"
))]
use std::time::Instant;

use coqui_transport::frame::{Codec, LengthPrefix};
use coqui_transport::{Channel, Failure, Split, StreamChannel, StreamChannelBuilder};

use super::{Address, Carrier, Carriers, Place};

/// The longest message taken from a peer that has proved nothing yet: a proof's message fits.
pub const UNPROVEN_MESSAGE: usize = 3072;

/// What a channel holds before its other end proved anything. `connect` raises the message and the messages read ahead once it
/// has; a host that opens a channel itself does so with [`Channel::set_max_message`] and [`Channel::set_pending`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, coqui_builder::Describe)]
#[map(deny_unknown_fields)]
#[non_exhaustive]
pub struct ChannelLimits {
    /// The longest message taken. Default [`UNPROVEN_MESSAGE`].
    #[map(default = ChannelLimits::default().max_message)]
    pub max_message: usize,
    /// Messages read ahead of the reader. Default 1.
    #[map(default = ChannelLimits::default().read_ahead)]
    pub read_ahead: usize,
    /// Bytes that may wait to be sent. Default 1 MiB.
    #[map(default = ChannelLimits::default().queued_bytes)]
    pub queued_bytes: usize,
    /// How long the other end may take nothing of what is sent before the channel ends. Default 10 seconds.
    #[map(default = ChannelLimits::default().send)]
    pub send: Duration,
    /// The send buffer of a TCP socket, in bytes, set before it connects. Default none: the system sizes it, which is right unless
    /// the path holds more than that reaches.
    pub tcp_send_buffer: Option<usize>,
    /// The receive buffer of a TCP socket: see `tcp_send_buffer`.
    pub tcp_receive_buffer: Option<usize>,
}

impl Default for ChannelLimits {
    fn default() -> Self {
        Self {
            max_message: UNPROVEN_MESSAGE,
            read_ahead: 1,
            queued_bytes: 1024 * 1024,
            send: Duration::from_secs(10),
            tcp_send_buffer: None,
            tcp_receive_buffer: None,
        }
    }
}

impl ChannelLimits {
    /// Every limit that differs from its default, named by key path.
    #[must_use]
    pub fn non_defaults(&self) -> Vec<coqui_builder::NonDefault> {
        coqui_builder::non_defaults(self)
    }

    #[cfg(any(feature = "websocket", feature = "webtransport"))]
    pub(super) fn web(&self) -> coqui_transport_web::Limits {
        let mut limits = coqui_transport_web::Limits::default();
        limits.max_message = self.max_message.max(1);
        limits.pending = self.read_ahead.max(1);
        limits.queued_bytes = self.queued_bytes.max(1);
        limits.send = self.send;
        limits
    }

    /// Sets the buffers on a socket that is not connected yet, or that listens.
    #[cfg(feature = "tcp")]
    pub(super) fn tune(&self, socket: &socket2::Socket) -> io::Result<()> {
        if let Some(bytes) = self.tcp_send_buffer {
            socket.set_send_buffer_size(bytes)?;
        }
        if let Some(bytes) = self.tcp_receive_buffer {
            socket.set_recv_buffer_size(bytes)?;
        }
        Ok(())
    }
}

/// How an address is opened.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct Opening {
    /// The carriers taken, looked at before a name is resolved. Default [`Carriers::default`]: no serial line, no program.
    pub carriers: Carriers,
    /// The time for all of it: resolving the name, each of its addresses in turn, the carrier's own handshake. Default 10 seconds.
    pub within: Duration,
    /// What the channel holds.
    pub limits: ChannelLimits,
    /// The folder a `pipe://NAME` is looked up in on Unix, where each user has one of their own. Default none, and then a name is
    /// refused there; Windows has no such folder.
    pub sockets: Option<PathBuf>,
    /// Whether the program at the other end of a pipe must be of this process's own user. Default `false`: what follows on the
    /// channel proves who is there.
    pub same_user: bool,
    /// Which certificates a `wss` or `webtransport` address may present.
    #[cfg(any(feature = "websocket", feature = "webtransport"))]
    pub trust: super::ServerTrust,
    /// The packet sizes of a `webtransport` connection.
    #[cfg(feature = "webtransport")]
    pub mtu: coqui_transport_web::webtransport::Mtu,
    /// A `ws` or `wss` address tried when a `webtransport` one fails on the way there before anything crossed, as where UDP is
    /// blocked. A refused certificate never leads to it. A `ws` one is open to the path until the link's proof, and one on another
    /// host reaches that host: naming it is the choice.
    #[cfg(all(feature = "websocket", feature = "webtransport"))]
    pub fallback: Option<Address>,
}

impl Default for Opening {
    fn default() -> Self {
        Self {
            carriers: Carriers::default(),
            within: Duration::from_secs(10),
            limits: ChannelLimits::default(),
            sockets: None,
            same_user: false,
            #[cfg(any(feature = "websocket", feature = "webtransport"))]
            trust: super::ServerTrust::default(),
            #[cfg(feature = "webtransport")]
            mtu: coqui_transport_web::webtransport::Mtu::default(),
            #[cfg(all(feature = "websocket", feature = "webtransport"))]
            fallback: None,
        }
    }
}

/// One place that was tried and what came of it.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Tried {
    /// The place: an IP address and port, or the address itself where a carrier tries only one.
    pub at: String,
    /// What went wrong there.
    pub failure: Failure,
    /// The same in the system's or the carrier's own words.
    pub why: String,
}

impl fmt::Display for Tried {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.at, self.why)
    }
}

/// Why an address was not opened.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum OpenError {
    /// The caller does not take this carrier. Nothing was resolved or opened.
    NotTaken(Carrier),
    /// The host's name has no address, or could not be resolved in time.
    Unresolved(String),
    /// What the caller gave does not serve: a file of trusted certificates that cannot be read, no folder for a named socket.
    Settings(String),
    /// The program at the other end of the pipe is of another user, or the system does not say whose it is.
    OtherUser,
    /// Every place was tried in vain.
    Failed(Vec<Tried>),
}

impl OpenError {
    #[cfg(any(
        feature = "pipe",
        feature = "websocket",
        feature = "webtransport",
        feature = "serial",
        feature = "stdio"
    ))]
    fn at(address: &Address, failure: Failure, why: String) -> Self {
        Self::Failed(vec![Tried {
            at: address.to_string(),
            failure,
            why,
        }])
    }

    /// The failure a caller decides by, such as whether to try again: that of the last place tried.
    #[must_use]
    pub fn failure(&self) -> Failure {
        match self {
            Self::NotTaken(_) | Self::Settings(_) => Failure::Unsupported,
            Self::Unresolved(_) => Failure::PathLost,
            Self::OtherUser => Failure::Permission,
            Self::Failed(tried) => tried
                .last()
                .map_or(Failure::PathLost, |tried| tried.failure),
        }
    }
}

impl fmt::Display for OpenError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotTaken(carrier) => write!(f, "an address over `{carrier}` is not taken here"),
            Self::Unresolved(why) => write!(f, "the host was not found: {why}"),
            Self::Settings(why) => f.write_str(why),
            Self::OtherUser => {
                f.write_str("the program that listens there is not known to be this user's")
            }
            Self::Failed(tried) => {
                for (index, tried) in tried.iter().enumerate() {
                    if index > 0 {
                        f.write_str("; ")?;
                    }
                    tried.fmt(f)?;
                }
                Ok(())
            }
        }
    }
}

impl core::error::Error for OpenError {}

/// A channel, and where its other end is.
#[non_exhaustive]
pub struct Reached {
    /// The channel. **Its other end has proved nothing.**
    pub channel: Box<dyn Channel>,
    /// Which of a name's addresses answered, over TCP. `None` on every other carrier: the web ones do not tell.
    pub at: Option<std::net::SocketAddr>,
    /// The program at the other end of a pipe, as the system knows it; `None` when it does not say, and on another carrier.
    #[cfg(feature = "pipe")]
    pub program: Option<coqui_transport_pipe::OsIdentity>,
}

impl Reached {
    fn new(channel: Box<dyn Channel>) -> Self {
        Self {
            channel,
            at: None,
            #[cfg(feature = "pipe")]
            program: None,
        }
    }
}

impl fmt::Debug for Reached {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Reached")
            .field("at", &self.at)
            .finish_non_exhaustive()
    }
}

/// Opens a channel to `address`. **Its other end has proved nothing**: run a proof on it before anything else crosses, as `connect`
/// does.
///
/// # Errors
///
/// [`OpenError`], which names each place tried and what it answered.
pub fn open(address: &Address, opening: &Opening) -> Result<Box<dyn Channel>, OpenError> {
    reach(address, opening).map(|reached| reached.channel)
}

/// As [`open`], and says where the other end is.
///
/// # Errors
///
/// As [`open`].
pub fn reach(address: &Address, opening: &Opening) -> Result<Reached, OpenError> {
    if !opening.carriers.has(address.carrier) {
        return Err(OpenError::NotTaken(address.carrier));
    }
    #[cfg(any(
        feature = "tcp",
        feature = "pipe",
        feature = "websocket",
        feature = "webtransport"
    ))]
    let until = Instant::now() + opening.within;
    let opened: Result<Box<dyn Channel>, OpenError> = match &address.place {
        #[cfg(feature = "tcp")]
        Place::Tcp { host, port } => return tcp(host, *port, until, opening),
        #[cfg(feature = "pipe")]
        Place::PipeNamed(_) | Place::PipeAt(_) => return pipe(address, until, opening),
        #[cfg(feature = "websocket")]
        Place::WebSocket(url) => {
            use coqui_transport::Connector as _;
            let refusals = super::tls::Refusals::default();
            let dialer = web_socket(url, opening, &refusals)?;
            coqui_transport_web::websocket::Connector::new(dialer, url.clone())
                .connect(left(until))
                .map(|channel| Box::new(channel) as Box<dyn Channel>)
                .map_err(|failure| web_failed(address, failure, &refusals))
        }
        #[cfg(feature = "webtransport")]
        Place::WebTransport(url) => web_transport(address, url, until, opening),
        #[cfg(feature = "serial")]
        Place::Serial { device, options } => serial(device, options, &opening.limits)
            .map(boxed)
            .map_err(|error| io_failed(address, &error)),
        #[cfg(feature = "stdio")]
        Place::Command(command) => program(command, &opening.limits)
            .map(boxed)
            .map_err(|error| io_failed(address, &error)),
    };
    #[allow(unreachable_code)]
    opened.map(Reached::new)
}

/// This process's own standard input and output as a channel, for a program another one opens as `stdio://…`. Nothing else in the
/// process may write to standard output.
///
/// # Errors
///
/// That of starting the channel's threads.
pub fn own_streams(limits: &ChannelLimits) -> io::Result<Box<dyn Channel>> {
    stream(coqui_transport::stdio::current(), limits).map(boxed)
}

fn boxed(channel: StreamChannel) -> Box<dyn Channel> {
    Box::new(channel)
}

#[cfg(any(
    feature = "tcp",
    feature = "pipe",
    feature = "websocket",
    feature = "webtransport"
))]
fn left(until: Instant) -> Duration {
    until.saturating_duration_since(Instant::now())
}

fn framed<S: Split, C: Codec>(
    stream: S,
    codec: C,
    limits: &ChannelLimits,
) -> io::Result<StreamChannel> {
    StreamChannelBuilder::new()
        .codec(codec)
        .stream(stream)
        .max_message(limits.max_message.max(1))
        .pending(limits.read_ahead.max(1))
        .queued_bytes(limits.queued_bytes.max(1))
        .send_limit(limits.send)
        .build()
        .map_err(|error| io::Error::other(error.to_string()))
}

/// Messages over a stream of bytes, each after its length: four bytes, the most significant first.
pub(super) fn stream<S: Split>(stream: S, limits: &ChannelLimits) -> io::Result<StreamChannel> {
    framed(stream, LengthPrefix::u32_be(), limits)
}

#[cfg(any(
    feature = "tcp",
    feature = "pipe",
    feature = "serial",
    feature = "stdio"
))]
fn failure_of(error: &io::Error) -> Failure {
    match error.kind() {
        io::ErrorKind::PermissionDenied => Failure::Permission,
        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock => Failure::Timeout,
        io::ErrorKind::Unsupported => Failure::Unsupported,
        _ => Failure::PathLost,
    }
}

#[cfg(any(feature = "pipe", feature = "serial", feature = "stdio"))]
fn io_failed(address: &Address, error: &io::Error) -> OpenError {
    OpenError::at(address, failure_of(error), error.to_string())
}

/// The addresses of `host`, within the time left. The system's resolver cannot be given up, so it runs on a thread of its own.
#[cfg(feature = "tcp")]
fn resolved(host: &str, port: u16, until: Instant) -> Result<Vec<SocketAddr>, OpenError> {
    use std::net::{IpAddr, ToSocketAddrs as _};
    use std::sync::mpsc;
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(vec![SocketAddr::new(ip, port)]);
    }
    let (answer, answered) = mpsc::sync_channel(1);
    let name = host.to_owned();
    std::thread::Builder::new()
        .name("cabuya-resolve".to_owned())
        .spawn(move || {
            let found = (name.as_str(), port)
                .to_socket_addrs()
                .map(Iterator::collect::<Vec<_>>);
            let _ = answer.send(found);
        })
        .map_err(|error| OpenError::Unresolved(error.to_string()))?;
    match answered.recv_timeout(left(until)) {
        Ok(Ok(found)) if !found.is_empty() => Ok(found),
        Ok(Ok(_)) => Err(OpenError::Unresolved("it has no address".to_owned())),
        Ok(Err(error)) => Err(OpenError::Unresolved(error.to_string())),
        Err(_) => Err(OpenError::Unresolved(
            "the resolver did not answer in time".to_owned(),
        )),
    }
}

#[cfg(feature = "tcp")]
fn tcp(host: &str, port: u16, until: Instant, opening: &Opening) -> Result<Reached, OpenError> {
    let found = resolved(host, port, until)?;
    let mut tried = Vec::new();
    for (index, at) in found.iter().enumerate() {
        // A place that swallows every packet leaves the ones after it their share.
        let places = u32::try_from(found.len() - index).unwrap_or(u32::MAX);
        let share = left(until) / places;
        let opened = if share.is_zero() {
            Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "there was no time left for it",
            ))
        } else {
            tcp_at(*at, share, &opening.limits)
        };
        match opened {
            Ok(channel) => {
                return Ok(Reached {
                    at: Some(*at),
                    ..Reached::new(boxed(channel))
                });
            }
            Err(error) => tried.push(Tried {
                at: at.to_string(),
                failure: failure_of(&error),
                why: error.to_string(),
            }),
        }
    }
    Err(OpenError::Failed(tried))
}

#[cfg(feature = "tcp")]
fn tcp_at(at: SocketAddr, within: Duration, limits: &ChannelLimits) -> io::Result<StreamChannel> {
    use socket2::{Domain, Protocol, SockAddr, Socket, Type};
    let socket = Socket::new(Domain::for_address(at), Type::STREAM, Some(Protocol::TCP))?;
    // Before connecting: that is when a receive buffer counts for the window the connection opens with.
    limits.tune(&socket)?;
    socket.connect_timeout(&SockAddr::from(at), within)?;
    let connection = std::net::TcpStream::from(socket);
    // Connecting to a port of this machine nobody listens on can give the connection that same port, and so itself.
    if connection.local_addr()? == at {
        return Err(io::Error::new(
            io::ErrorKind::ConnectionRefused,
            "nobody listens there",
        ));
    }
    taken(connection, limits)
}

/// The channel over a TCP connection.
#[cfg(feature = "tcp")]
pub(super) fn taken(
    connection: std::net::TcpStream,
    limits: &ChannelLimits,
) -> io::Result<StreamChannel> {
    connection.set_nodelay(true)?;
    stream(connection, limits)
}

/// The pipe or socket an address names.
#[cfg(feature = "pipe")]
pub(super) fn pipe_name(
    place: &Place,
    sockets: Option<&std::path::Path>,
) -> Result<coqui_transport_pipe::PipeName, String> {
    use coqui_transport_pipe::PipeName;
    match (place, sockets) {
        (Place::PipeNamed(name), Some(folder)) => PipeName::named_in(folder, name),
        (Place::PipeNamed(name), None) if cfg!(windows) => PipeName::named(name),
        (Place::PipeNamed(_), None) => {
            return Err(
                "a socket given by name needs the folder this user's sockets are in".to_owned(),
            );
        }
        (Place::PipeAt(path), _) => PipeName::at(path),
        #[allow(unreachable_patterns)]
        _ => return Err("not a pipe".to_owned()),
    }
    .map_err(|error| error.to_string())
}

#[cfg(feature = "pipe")]
fn pipe(address: &Address, until: Instant, opening: &Opening) -> Result<Reached, OpenError> {
    use coqui_transport::Connector as _;
    let name =
        pipe_name(&address.place, opening.sockets.as_deref()).map_err(OpenError::Settings)?;
    let pipe = coqui_transport_pipe::Connector::new(name)
        .connect(left(until))
        .map_err(|error| io_failed(address, &io::Error::from(error)))?;
    let program = pipe.peer().ok();
    let is_ours = || {
        program
            .as_ref()
            .and_then(|program| program.is_current_user().ok()?)
    };
    if opening.same_user && is_ours() != Some(true) {
        return Err(OpenError::OtherUser);
    }
    stream(pipe, &opening.limits)
        .map(|channel| Reached {
            program,
            ..Reached::new(boxed(channel))
        })
        .map_err(|error| io_failed(address, &error))
}

#[cfg(any(feature = "websocket", feature = "webtransport"))]
fn web_failed(address: &Address, failure: Failure, refusals: &super::tls::Refusals) -> OpenError {
    let why = refusals
        .last()
        .filter(|_| failure == Failure::Certificate)
        .unwrap_or_else(|| failure.to_string());
    OpenError::at(address, failure, why)
}

#[cfg(feature = "websocket")]
fn web_socket(
    url: &url::Url,
    opening: &Opening,
    refusals: &super::tls::Refusals,
) -> Result<coqui_transport_web::websocket::Dialer, OpenError> {
    use coqui_transport_web::websocket::{Dialer, Frames};
    let mut builder = Dialer::builder();
    if url.scheme() == "wss" {
        builder = builder.tls(
            opening
                .trust
                .config(refusals)
                .map_err(OpenError::Settings)?,
        );
    }
    builder
        .frames(Frames::Binary)
        .limits(opening.limits.web())
        // The proof that follows is what the link relies on, not the carrier.
        .plain_beyond_loopback(true)
        .build()
        .map_err(|error| OpenError::Settings(error.to_string()))
}

#[cfg(feature = "webtransport")]
fn web_transport(
    address: &Address,
    url: &url::Url,
    until: Instant,
    opening: &Opening,
) -> Result<Box<dyn Channel>, OpenError> {
    use coqui_transport::Connector as _;
    use coqui_transport_web::webtransport::{ClientTrust, Connector, Dialer};
    // The carrier's own name for such an address is `https`.
    let https = url::Url::parse(&url.as_str().replacen("webtransport", "https", 1))
        .map_err(|error| OpenError::Settings(error.to_string()))?;
    let refusals = super::tls::Refusals::default();
    // A pin is held to by hash alone: `ClientTrust::Pinned` would add a browser's rules for the key and the dates.
    let config = opening
        .trust
        .config(&refusals)
        .map_err(OpenError::Settings)?;
    let dialer = Dialer::builder(ClientTrust::Config(config))
        .limits(opening.limits.web())
        .mtu(opening.mtu)
        .build()
        .map_err(|error| OpenError::Settings(error.to_string()))?;
    #[cfg(feature = "websocket")]
    if let Some(fallback) = &opening.fallback {
        return either(address, &https, dialer, fallback, until, opening, &refusals);
    }
    Connector::new(dialer, https)
        .connect(left(until))
        .map(|channel| Box::new(channel) as Box<dyn Channel>)
        .map_err(|failure| web_failed(address, failure, &refusals))
}

/// Dials whichever of the two carriers [`coqui_transport_web::connect`] asks for.
#[cfg(all(feature = "websocket", feature = "webtransport"))]
struct Both {
    websocket: coqui_transport_web::websocket::Dialer,
    webtransport: coqui_transport_web::webtransport::Dialer,
}

#[cfg(all(feature = "websocket", feature = "webtransport"))]
impl coqui_transport_web::Dialer for Both {
    type Connection = Box<dyn Channel>;

    fn dial(
        &mut self,
        kind: coqui_transport_web::Kind,
        endpoint: &url::Url,
        timeout: Duration,
    ) -> Result<Self::Connection, Failure> {
        Ok(match kind {
            coqui_transport_web::Kind::WebSocket => {
                Box::new(self.websocket.dial(kind, endpoint, timeout)?)
            }
            _ => Box::new(self.webtransport.dial(kind, endpoint, timeout)?),
        })
    }
}

/// WebTransport at `https`, or the WebSocket `fallback` when that fails on the way there.
#[cfg(all(feature = "websocket", feature = "webtransport"))]
fn either(
    address: &Address,
    https: &url::Url,
    webtransport: coqui_transport_web::webtransport::Dialer,
    fallback: &Address,
    until: Instant,
    opening: &Opening,
    refusals: &super::tls::Refusals,
) -> Result<Box<dyn Channel>, OpenError> {
    let Place::WebSocket(other) = &fallback.place else {
        return Err(OpenError::Settings(
            "what stands in for a `webtransport` address is a `ws` or `wss` one".to_owned(),
        ));
    };
    if !opening.carriers.has(Carrier::WebSocket) {
        return Err(OpenError::NotTaken(Carrier::WebSocket));
    }
    // The caller named the fallback, so a plain one and one on another host are what was asked for.
    let endpoints = coqui_transport_web::Endpoints::builder()
        .webtransport(https.as_str())
        .websocket(other.as_str())
        .allow_plain_websocket(other.scheme() == "ws")
        .require_same_host(https.host() == other.host())
        .build()
        .map_err(|error| {
            OpenError::Settings(format!("the two addresses do not go together: {error:?}"))
        })?;
    let mut both = Both {
        websocket: web_socket(other, opening, refusals)?,
        webtransport,
    };
    let mut none = coqui_transport_web::NoPreflight;
    coqui_transport_web::connect(&endpoints, &mut both, &mut none, left(until))
        // The caller proves the peer on it before anything else crosses.
        .map(coqui_transport_web::Unverified::into_verified)
        .map_err(|failure| web_failed(address, failure, refusals))
}

#[cfg(feature = "serial")]
pub(super) fn serial(
    device: &str,
    options: &super::SerialOptions,
    limits: &ChannelLimits,
) -> io::Result<StreamChannel> {
    use coqui_transport_serial::{Cobs, SerialBuilder};
    let mut builder = SerialBuilder::new().path(device);
    if let Some(baud) = options.baud {
        builder = builder.baud_rate(baud);
    }
    if let Some(bits) = options.data_bits {
        builder = builder.data_bits(bits);
    }
    if let Some(parity) = options.parity {
        builder = builder.parity(parity);
    }
    if let Some(stop) = options.stop_bits {
        builder = builder.stop_bits(stop);
    }
    if let Some(flow) = options.flow_control {
        builder = builder.flow_control(flow);
    }
    let port = builder
        .build()
        .map_err(|error| io::Error::other(error.to_string()))?;
    // Each frame has its check, so a damaged one is dropped and the link sees the gap.
    framed(port, Cobs::new(), limits)
}

/// Starts `command` directly, never through a shell. Its standard error is this process's, and its whole tree ends with the channel.
#[cfg(feature = "stdio")]
fn program(command: &[String], limits: &ChannelLimits) -> io::Result<StreamChannel> {
    use coqui_transport::process::{ErrorOutput, Launch, ProcessBuilder};
    let (program, arguments) = command
        .split_first()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "no program to start"))?;
    let process = ProcessBuilder::new()
        .launch(Launch::new(program).args(arguments))
        .stderr(ErrorOutput::Inherit)
        .build()
        .map_err(|error| io::Error::other(error.to_string()))?;
    stream(process, limits)
}
