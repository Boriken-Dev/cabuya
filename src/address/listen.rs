//! Taking the connections that come to an address.

use core::fmt;
use core::time::Duration;
use std::io;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};
use std::thread;

#[cfg(any(
    feature = "tcp",
    feature = "pipe",
    feature = "websocket",
    feature = "webtransport"
))]
use coqui_transport::ListenFault;
use coqui_transport::{Capabilities, Channel, Datagrams, Failure};

use super::{Address, Carrier, Carriers, ChannelLimits, Place};

/// How a listener is set up.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct Listening {
    /// The carriers taken. Default [`Carriers::default`], so a serial line only by name. A program is opened, never listened on.
    pub carriers: Carriers,
    /// What each channel holds.
    pub limits: ChannelLimits,
    /// The folder a `pipe://NAME` is made in on Unix: see [`Opening::sockets`](super::Opening::sockets).
    pub sockets: Option<PathBuf>,
    /// The mode of a Unix socket's file. Default none: this user alone, `0o600`.
    pub socket_mode: Option<u32>,
    /// The group of a Unix socket's file, which a `socket_mode` such as `0o660` lets in. Default none: the process's own. Windows has
    /// none, and refuses it.
    #[cfg(feature = "pipe")]
    pub socket_group: Option<coqui_transport_pipe::SocketGroup>,
    /// Whether a Unix socket may be made in a folder that others can write to, who could then put one of their own in its place.
    /// Default `false`.
    pub shared_folder: bool,
    /// Whether a named pipe takes clients from other machines, which Windows alone can. Default `false`.
    pub remote_clients: bool,
    /// Who may do what with a named pipe, as a security descriptor in SDDL. Default none: this user alone. Unix has none, and
    /// refuses it.
    pub security_descriptor: Option<String>,
    /// Which pages of a browser may connect over a WebSocket or WebTransport. A program sends no origin and is not asked.
    pub origins: Origins,
    /// PEM files with the certificate chain and with its key, needed for `wss`. For `webtransport` without them one is made.
    pub certificate: Option<(PathBuf, PathBuf)>,
    /// How the listener makes its own certificate for `webtransport`.
    #[cfg(feature = "webtransport")]
    pub made: super::MadeSettings,
    /// The packet sizes of `webtransport` connections.
    #[cfg(feature = "webtransport")]
    pub mtu: coqui_transport_web::webtransport::Mtu,
    /// How long a listener sleeps between two looks where the system does not wake it: for a connection over TCP, and for the end of a
    /// serial line's last channel. It is what a caller may wait, and how often an idle listener wakes. Default 20 milliseconds; zero
    /// is refused.
    pub poll: Duration,
    /// How long a serial line rests before it is opened again: from the look that finds its last channel dropped, and between two tries
    /// when it does not open. Opening discards what is in the line, so what the last peer still sent within this time is not read as the
    /// start of the next link, and what the next one sends within it is lost. Default 250 milliseconds; never less than `poll`.
    /// A line is told as lost at the first try a second or more after it began to fail, so a longer time tells it later.
    #[cfg(feature = "serial")]
    pub reopen: Duration,
    /// Whether a serial line that does not open yet is listened on all the same, and handed over once it does, as when its adapter is
    /// plugged in later. Default `false`: it is an error of [`Listener::bind`].
    #[cfg(feature = "serial")]
    pub absent_line: bool,
    /// Who is told what the listener let go.
    pub told: Told,
}

impl Default for Listening {
    fn default() -> Self {
        Self {
            carriers: Carriers::default(),
            limits: ChannelLimits::default(),
            sockets: None,
            socket_mode: None,
            #[cfg(feature = "pipe")]
            socket_group: None,
            shared_folder: false,
            remote_clients: false,
            security_descriptor: None,
            origins: Origins::default(),
            certificate: None,
            #[cfg(feature = "webtransport")]
            made: super::MadeSettings::default(),
            #[cfg(feature = "webtransport")]
            mtu: coqui_transport_web::webtransport::Mtu::default(),
            poll: Duration::from_millis(20),
            #[cfg(feature = "serial")]
            reopen: Duration::from_millis(250),
            #[cfg(feature = "serial")]
            absent_line: false,
            told: Told::default(),
        }
    }
}

/// Which pages of a browser may connect. Any page a person opens can try, also to a listener on their own machine.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum Origins {
    /// None.
    #[default]
    None,
    /// Those from these origins, each `scheme://host[:port]`. An empty list is none.
    These(Vec<String>),
    /// Any.
    Any,
}

impl Origins {
    #[cfg(any(feature = "websocket", feature = "webtransport"))]
    fn list(&self) -> Option<Vec<String>> {
        match self {
            // To the carrier no list is any origin, and an empty one none.
            Self::Any => None,
            Self::These(listed) => Some(listed.clone()),
            Self::None => Some(Vec::new()),
        }
    }
}

/// What a listener tells its host.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ListenEvent {
    /// One connection was let go before it was handed over, with the reason. The listener goes on.
    NotTaken(String),
    /// The process or the machine has no descriptor or memory left for another connection. The listener waits and goes on.
    OutOfResources(String),
    /// The certificate the listener made was replaced; its hash is now this one.
    CertificateRenewed(String),
    /// The certificate was due and another could not be made, for this reason. The old one goes on.
    CertificateNotMade(String),
    /// The serial line has not opened for a second, for this reason: it was unplugged, or another program holds it. The listener goes
    /// on trying and says so again only after the line has opened.
    LineLost(String),
}

/// Who hears a listener's events: nobody by default. It is called on the thread the event happened on and should not wait.
#[derive(Clone, Default)]
pub struct Told(Option<Arc<Hears>>);

type Hears = dyn Fn(&ListenEvent) + Send + Sync;

impl Told {
    /// `hears` gets every event.
    pub fn new(hears: impl Fn(&ListenEvent) + Send + Sync + 'static) -> Self {
        Self(Some(Arc::new(hears)))
    }

    pub(super) fn tell(&self, event: &ListenEvent) {
        if let Some(hears) = &self.0 {
            hears(event);
        }
    }
}

impl fmt::Debug for Told {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(if self.0.is_some() {
            "Told(..)"
        } else {
            "Told(nobody)"
        })
    }
}

/// Why an address is not listened on.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ListenError {
    /// The caller does not take this carrier.
    NotTaken(Carrier),
    /// This carrier has one other end: open it instead.
    OneEnd(Carrier),
    /// What the caller gave does not serve, such as a certificate that cannot be read.
    Settings(String),
    /// The address could not be taken, in the system's words.
    Bind(String),
}

impl fmt::Display for ListenError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotTaken(carrier) => write!(f, "an address over `{carrier}` is not taken here"),
            Self::OneEnd(carrier) => {
                write!(
                    f,
                    "`{carrier}` has one other end: it is opened, not listened on"
                )
            }
            Self::Settings(why) => f.write_str(why),
            Self::Bind(why) => write!(f, "the address could not be listened on: {why}"),
        }
    }
}

impl core::error::Error for ListenError {}

enum Bound {
    #[cfg(feature = "tcp")]
    Tcp(std::net::TcpListener),
    #[cfg(feature = "pipe")]
    Pipe(coqui_transport_pipe::Listener),
    #[cfg(feature = "websocket")]
    WebSocket(Box<coqui_transport_web::websocket::Listener>),
    #[cfg(feature = "webtransport")]
    WebTransport(
        Box<coqui_transport_web::webtransport::Listener>,
        Certificate,
    ),
    #[cfg(feature = "serial")]
    Serial(super::line::Line),
}

#[cfg(feature = "webtransport")]
enum Certificate {
    Given(String),
    Made(Arc<super::made::Made>),
}

/// An address that is listened on until this is dropped.
pub struct Listener {
    bound: Bound,
    address: Address,
    #[cfg(any(feature = "tcp", feature = "pipe"))]
    limits: ChannelLimits,
    #[cfg(feature = "tcp")]
    poll: Duration,
    told: Told,
}

impl fmt::Debug for Listener {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Listener")
            .field("address", &self.address)
            .finish_non_exhaustive()
    }
}

impl Listener {
    /// Listens on `address`. A port of 0 is one the system picks: [`address`](Self::address) then says which. A WebSocket or
    /// WebTransport listener serves whatever path a caller asks for, so an address with a path or a query is refused.
    ///
    /// A serial line has one other end and nobody arrives on it: it is opened here, and [`accept`](Self::accept) hands over its
    /// channel, one at a time.
    ///
    /// # Errors
    ///
    /// [`ListenError`].
    pub fn bind(address: &Address, listening: &Listening) -> Result<Self, ListenError> {
        let carrier = address.carrier;
        if !listening.carriers.has(carrier) {
            return Err(ListenError::NotTaken(carrier));
        }
        if listening.poll.is_zero() {
            return Err(ListenError::Settings(
                "`poll` is zero: a listener would look without a pause".to_owned(),
            ));
        }
        let (bound, address) = match &address.place {
            #[cfg(feature = "tcp")]
            Place::Tcp { host, port } => {
                let (listener, at) = tcp(host, *port, &listening.limits)
                    .map_err(|error| ListenError::Bind(error.to_string()))?;
                (Bound::Tcp(listener), at_socket("tcp", carrier, at)?)
            }
            #[cfg(feature = "pipe")]
            place @ (Place::PipeNamed(_) | Place::PipeAt(_)) => {
                let name = super::open::pipe_name(place, listening.sockets.as_deref())
                    .map_err(ListenError::Settings)?;
                let mut builder = coqui_transport_pipe::Listener::builder()
                    .name(name)
                    .remote_clients(listening.remote_clients);
                if let Some(mode) = listening.socket_mode {
                    builder = builder.socket_mode(mode);
                }
                if let Some(group) = &listening.socket_group {
                    builder = builder.socket_group(Some(group.clone()));
                }
                if listening.shared_folder {
                    builder = builder.shared_directory(true);
                }
                if let Some(descriptor) = &listening.security_descriptor {
                    builder = builder.security_descriptor(Some(descriptor.clone()));
                }
                let listener = builder
                    .build()
                    .map_err(|error| ListenError::Bind(error.to_string()))?;
                (Bound::Pipe(listener), address.clone())
            }
            #[cfg(feature = "websocket")]
            Place::WebSocket(url) => {
                use coqui_transport_web::websocket::{Frames, Listener, ServerTls};
                let tls = if url.scheme() == "wss" {
                    ServerTls::Config(
                        server_config(&given(listening, carrier)?)
                            .map_err(ListenError::Settings)?,
                    )
                } else {
                    ServerTls::Plain
                };
                let listener = Listener::builder(first(url)?, tls)
                    .limits(listening.limits.web())
                    .frames(Frames::Binary)
                    // The proof that follows is what the link relies on, not the carrier.
                    .plain_beyond_loopback(true)
                    .origins(listening.origins.list())
                    .build()
                    .map_err(|error| ListenError::Bind(error.to_string()))?;
                let at = listener
                    .local_addr()
                    .map_err(|failure| ListenError::Bind(failure.to_string()))?;
                (
                    Bound::WebSocket(Box::new(listener)),
                    at_socket(url.scheme(), carrier, at)?,
                )
            }
            #[cfg(feature = "webtransport")]
            Place::WebTransport(url) => {
                use coqui_transport_web::webtransport::{Listener, ServerTls};
                let (tls, certificate) = if listening.certificate.is_some() {
                    let identity = given(listening, carrier)?;
                    (
                        ServerTls::Config(server_config(&identity).map_err(ListenError::Settings)?),
                        Certificate::Given(identity.fingerprint().to_string()),
                    )
                } else {
                    let made = Arc::new(
                        super::made::Made::new(listening.made.clone(), listening.told.clone())
                            .map_err(ListenError::Settings)?,
                    );
                    let renewing = Arc::clone(&made);
                    (
                        ServerTls::per_connection(move |_, _| renewing.config()),
                        Certificate::Made(made),
                    )
                };
                let listener = Listener::builder(first(url)?, tls)
                    .limits(listening.limits.web())
                    .mtu(listening.mtu)
                    .origins(listening.origins.list())
                    .build()
                    .map_err(|error| ListenError::Bind(error.to_string()))?;
                let at = at_socket("webtransport", carrier, listener.local_addr())?;
                (Bound::WebTransport(Box::new(listener), certificate), at)
            }
            #[cfg(feature = "serial")]
            Place::Serial { device, options } => {
                let (device, options, limits) = (device.clone(), *options, listening.limits);
                let line = super::line::Line::new(
                    listening.poll,
                    listening.reopen,
                    listening.absent_line,
                    move || {
                        super::open::serial(&device, &options, &limits)
                            .map(|channel| Box::new(channel) as Box<dyn Channel>)
                    },
                )
                .map_err(|error| ListenError::Bind(error.to_string()))?;
                (Bound::Serial(line), address.clone())
            }
            #[allow(unreachable_patterns)]
            _ => return Err(ListenError::OneEnd(carrier)),
        };
        Ok(Self {
            bound,
            address,
            #[cfg(any(feature = "tcp", feature = "pipe"))]
            limits: listening.limits,
            #[cfg(feature = "tcp")]
            poll: listening.poll,
            told: listening.told.clone(),
        })
    }

    /// The address it listens on, with the port it got.
    #[must_use]
    pub const fn address(&self) -> &Address {
        &self.address
    }

    /// The hash of the certificate a `webtransport` listener presents, for callers to pin; `None` on another carrier.
    #[must_use]
    pub fn certificate_hash(&self) -> Option<String> {
        match &self.bound {
            #[cfg(feature = "webtransport")]
            Bound::WebTransport(_, Certificate::Given(hash)) => Some(hash.clone()),
            #[cfg(feature = "webtransport")]
            Bound::WebTransport(_, Certificate::Made(made)) => Some(made.hash()),
            #[allow(unreachable_patterns)]
            _ => None,
        }
    }

    /// The next connection, or `None` when none came within `wait` or one was let go. It returns before the carrier's own handshake,
    /// so a slow caller holds up nobody else: run [`Arrival::open`] on the connection's own thread.
    ///
    /// A serial line comes once, whether or not anybody is at its other end, and again when the last [`Arrival`] and the channel it
    /// opened are dropped. Silence on it is no failure: it only means that nobody asks yet.
    ///
    /// # Errors
    ///
    /// The listener's own failure, which ends it. One connection that goes wrong, and running out of descriptors or memory, are
    /// told and gone on from. A `webtransport` listener ends when its UDP socket fails, and does not tell a lack of descriptors or
    /// memory.
    pub fn accept(&self, wait: Duration) -> io::Result<Option<Arrival>> {
        match &self.bound {
            #[cfg(feature = "tcp")]
            Bound::Tcp(listener) => {
                let until = std::time::Instant::now() + wait;
                loop {
                    match listener.accept() {
                        Ok((connection, source)) => {
                            let channel = connection
                                .set_nonblocking(false)
                                .and_then(|()| super::open::taken(connection, &self.limits));
                            return Ok(self.ready(channel, Some(source)));
                        }
                        Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                            let left = until.saturating_duration_since(std::time::Instant::now());
                            if left.is_zero() {
                                return Ok(None);
                            }
                            thread::sleep(left.min(self.poll));
                        }
                        Err(error) => return self.went_wrong(error, wait),
                    }
                }
            }
            #[cfg(feature = "pipe")]
            Bound::Pipe(listener) => match listener.accept_timeout(Some(wait)) {
                Ok(connection) => {
                    let program = connection.peer().ok();
                    let arrived = self.ready(super::open::stream(connection, &self.limits), None);
                    Ok(arrived.map(|arrived| Arrival { program, ..arrived }))
                }
                Err(coqui_transport_pipe::Error::TimedOut) => Ok(None),
                Err(error) => self.went_wrong(error.into(), wait),
            },
            #[cfg(feature = "websocket")]
            Bound::WebSocket(listener) => match listener.next(Some(wait)) {
                Ok(pending) => Ok(pending.map(|pending| {
                    Arrival::from_web(
                        pending.peer_addr(),
                        pending.canceller(),
                        Step::WebSocket(Box::new(pending)),
                    )
                })),
                Err(error) => self.let_go(error, wait),
            },
            #[cfg(feature = "webtransport")]
            Bound::WebTransport(listener, _) => match listener.next(Some(wait)) {
                Ok(pending) => Ok(pending.map(|pending| {
                    Arrival::from_web(
                        pending.peer_addr(),
                        pending.canceller(),
                        Step::WebTransport(Box::new(pending)),
                    )
                })),
                Err(error) => self.let_go(error, wait),
            },
            #[cfg(feature = "serial")]
            Bound::Serial(line) => Ok(match line.next(wait) {
                Ok(channel) => channel.map(|channel| Arrival::opened(channel, None)),
                Err(error) => {
                    self.told.tell(&ListenEvent::LineLost(error.to_string()));
                    None
                }
            }),
        }
    }

    #[cfg(any(feature = "tcp", feature = "pipe"))]
    fn ready(
        &self,
        channel: io::Result<coqui_transport::StreamChannel>,
        source: Option<SocketAddr>,
    ) -> Option<Arrival> {
        match channel {
            Ok(channel) => Some(Arrival::opened(Arc::new(Box::new(channel)), source)),
            Err(error) => {
                self.told.tell(&ListenEvent::NotTaken(error.to_string()));
                None
            }
        }
    }

    /// What a web listener gave no connection for: the carrier says whose failure it is.
    #[cfg(any(feature = "websocket", feature = "webtransport"))]
    fn let_go(
        &self,
        error: coqui_transport_web::ListenError,
        wait: Duration,
    ) -> io::Result<Option<Arrival>> {
        self.faulted(error.fault, io::Error::other(error), wait)
    }

    #[cfg(any(feature = "tcp", feature = "pipe"))]
    fn went_wrong(&self, error: io::Error, wait: Duration) -> io::Result<Option<Arrival>> {
        self.faulted(ListenFault::of(&error), error, wait)
    }

    #[cfg(any(
        feature = "tcp",
        feature = "pipe",
        feature = "websocket",
        feature = "webtransport"
    ))]
    fn faulted(
        &self,
        fault: ListenFault,
        error: io::Error,
        wait: Duration,
    ) -> io::Result<Option<Arrival>> {
        match fault {
            ListenFault::Connection => {
                self.told.tell(&ListenEvent::NotTaken(error.to_string()));
                Ok(None)
            }
            ListenFault::Resources => {
                self.told
                    .tell(&ListenEvent::OutOfResources(error.to_string()));
                // The connection stays in the queue, so asking again at once would only spin.
                thread::sleep(wait);
                Ok(None)
            }
            ListenFault::Listener => Err(error),
        }
    }
}

/// A connection that came in, before its carrier's own handshake.
///
/// A caller that goes silent holds a thread and a socket until the handshake's limit. A host that bounds how many wait ends one with
/// its [`ender`](Self::ender), which is what the `end` of a seat in `places::Lobby::enter` calls.
pub struct Arrival {
    source: Option<SocketAddr>,
    #[cfg(feature = "pipe")]
    program: Option<coqui_transport_pipe::OsIdentity>,
    step: Step,
    ender: Ender,
}

enum Step {
    #[cfg(any(feature = "tcp", feature = "pipe", feature = "serial"))]
    Ready(Arc<Box<dyn Channel>>),
    #[cfg(feature = "websocket")]
    WebSocket(Box<coqui_transport_web::websocket::Pending>),
    #[cfg(feature = "webtransport")]
    WebTransport(Box<coqui_transport_web::webtransport::Pending>),
}

/// Ends one connection that came in, from any thread and at any time: before its handshake, while that runs, and once it is open.
/// From [`Arrival::ender`]; a clone ends the same connection.
#[derive(Clone)]
pub struct Ender(Arc<Mutex<Stage>>);

enum Stage {
    #[cfg(any(feature = "websocket", feature = "webtransport"))]
    Waiting(coqui_transport_web::Cancel),
    Open(Weak<Box<dyn Channel>>),
    Ended,
}

impl Ender {
    fn new(stage: Stage) -> Self {
        Self(Arc::new(Mutex::new(stage)))
    }

    fn stage(&self) -> MutexGuard<'_, Stage> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Ends the connection and does not wait for it. [`Arrival::open`] then answers [`Failure::Cancelled`], and a channel it gave
    /// before is closed. Again, or once the connection is gone, it does nothing.
    pub fn end(&self) {
        let stage = core::mem::replace(&mut *self.stage(), Stage::Ended);
        match stage {
            #[cfg(any(feature = "websocket", feature = "webtransport"))]
            Stage::Waiting(handshake) => {
                handshake.cancel();
            }
            Stage::Open(channel) => {
                let Some(channel) = channel.upgrade() else {
                    return;
                };
                // Closing waits for what was sent.
                let closing = Arc::clone(&channel);
                if thread::Builder::new()
                    .spawn(move || closing.close())
                    .is_err()
                {
                    channel.close();
                }
            }
            Stage::Ended => {}
        }
    }
}

impl fmt::Debug for Ender {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match *self.stage() {
            #[cfg(any(feature = "websocket", feature = "webtransport"))]
            Stage::Waiting(_) => "Ender(waiting)",
            Stage::Open(_) => "Ender(open)",
            Stage::Ended => "Ender(ended)",
        })
    }
}

/// An opened channel that its [`Ender`] can reach. It gives every call on.
struct Held(Arc<Box<dyn Channel>>);

impl Channel for Held {
    fn send(&self, message: &[u8]) -> Result<(), Failure> {
        self.0.send(message)
    }

    fn receive(&self, timeout: Option<Duration>) -> Result<Option<Vec<u8>>, Failure> {
        self.0.receive(timeout)
    }

    fn close(&self) {
        self.0.close();
    }

    fn wake(&self) {
        self.0.wake();
    }

    fn unwake(&self) {
        self.0.unwake();
    }

    fn can_wake(&self) -> bool {
        self.0.can_wake()
    }

    fn set_max_message(&self, bytes: usize) {
        self.0.set_max_message(bytes);
    }

    fn set_max_receive(&self, bytes: usize) {
        self.0.set_max_receive(bytes);
    }

    fn set_max_receive_after(&self, messages: usize, bytes: usize) -> Result<(), Failure> {
        self.0.set_max_receive_after(messages, bytes)
    }

    fn set_pending(&self, messages: usize) -> Result<(), Failure> {
        self.0.set_pending(messages)
    }

    fn set_max_send(&self, bytes: usize) {
        self.0.set_max_send(bytes);
    }

    fn send_timeout(&self, message: &[u8], timeout: Option<Duration>) -> Result<(), Failure> {
        self.0.send_timeout(message, timeout)
    }

    fn datagrams(&self) -> Option<&dyn Datagrams> {
        self.0.datagrams()
    }

    fn peer_certificates(&self) -> Option<&[Vec<u8>]> {
        self.0.peer_certificates()
    }

    fn capabilities(&self) -> Capabilities {
        self.0.capabilities()
    }

    fn is_closed(&self) -> bool {
        self.0.is_closed()
    }
}

impl fmt::Debug for Arrival {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Arrival")
            .field("source", &self.source)
            .finish_non_exhaustive()
    }
}

impl Arrival {
    /// One whose carrier has no handshake.
    #[cfg(any(feature = "tcp", feature = "pipe", feature = "serial"))]
    fn opened(channel: Arc<Box<dyn Channel>>, source: Option<SocketAddr>) -> Self {
        Self {
            source,
            #[cfg(feature = "pipe")]
            program: None,
            ender: Ender::new(Stage::Open(Arc::downgrade(&channel))),
            step: Step::Ready(channel),
        }
    }

    #[cfg(any(feature = "websocket", feature = "webtransport"))]
    fn from_web(source: SocketAddr, handshake: coqui_transport_web::Cancel, step: Step) -> Self {
        Self {
            source: Some(source),
            #[cfg(feature = "pipe")]
            program: None,
            step,
            ender: Ender::new(Stage::Waiting(handshake)),
        }
    }

    /// Where it came from; `None` for a pipe, whose clients have no address, and for a serial line.
    #[must_use]
    pub const fn source(&self) -> Option<SocketAddr> {
        self.source
    }

    /// The program at the other end of a pipe, as the system knows it; `None` when it does not say, and on another carrier.
    #[cfg(feature = "pipe")]
    #[cfg_attr(docsrs, doc(cfg(feature = "pipe")))]
    #[must_use]
    pub const fn program(&self) -> Option<&coqui_transport_pipe::OsIdentity> {
        self.program.as_ref()
    }

    /// What ends this connection from another thread, now or once it is open.
    #[must_use]
    pub fn ender(&self) -> Ender {
        self.ender.clone()
    }

    /// Finishes the carrier's handshake, within its own limit. **The other end has proved nothing yet.**
    ///
    /// # Errors
    ///
    /// [`Failure::Cancelled`] once its [`Ender`] ended it; otherwise the handshake's failure.
    pub fn open(self) -> Result<Box<dyn Channel>, Failure> {
        // A build with one kind of carrier has one kind of step.
        #[allow(clippy::infallible_destructuring_match)]
        let channel: Arc<Box<dyn Channel>> = match self.step {
            #[cfg(any(feature = "tcp", feature = "pipe", feature = "serial"))]
            Step::Ready(channel) => channel,
            #[cfg(feature = "websocket")]
            Step::WebSocket(pending) => Arc::new(Box::new(pending.handshake()?)),
            #[cfg(feature = "webtransport")]
            Step::WebTransport(pending) => Arc::new(Box::new(pending.handshake()?)),
        };
        let mut stage = self.ender.stage();
        if matches!(*stage, Stage::Ended) {
            drop(stage);
            channel.close();
            return Err(Failure::Cancelled);
        }
        *stage = Stage::Open(Arc::downgrade(&channel));
        drop(stage);
        Ok(Box::new(Held(channel)))
    }
}

#[cfg(any(feature = "tcp", feature = "websocket", feature = "webtransport"))]
fn at_socket(scheme: &str, carrier: Carrier, at: SocketAddr) -> Result<Address, ListenError> {
    Address::at_socket(scheme, carrier, at).map_err(|error| ListenError::Bind(error.to_string()))
}

/// Listens on the first of the host's addresses that can be.
#[cfg(feature = "tcp")]
fn tcp(
    host: &str,
    port: u16,
    limits: &ChannelLimits,
) -> io::Result<(std::net::TcpListener, SocketAddr)> {
    use socket2::{Domain, Protocol, Socket, Type};
    use std::net::ToSocketAddrs as _;
    let mut last = io::Error::new(io::ErrorKind::NotFound, "the host has no address");
    for at in (host, port).to_socket_addrs()? {
        let listen = || {
            let socket = Socket::new(Domain::for_address(at), Type::STREAM, Some(Protocol::TCP))?;
            // On Unix a port whose old connections still fade away can be taken again; on Windows it would share a live one.
            #[cfg(unix)]
            socket.set_reuse_address(true)?;
            // Before listening: a connection opens with the listener's receive window.
            limits.tune(&socket)?;
            socket.bind(&at.into())?;
            socket.listen(128)?;
            socket.set_nonblocking(true)?;
            let listener = std::net::TcpListener::from(socket);
            let at = listener.local_addr()?;
            Ok((listener, at))
        };
        match listen() {
            Ok(bound) => return Ok(bound),
            Err(error) => last = error,
        }
    }
    Err(last)
}

#[cfg(any(feature = "websocket", feature = "webtransport"))]
fn first(url: &url::Url) -> Result<SocketAddr, ListenError> {
    if !matches!(url.path(), "" | "/") || url.query().is_some() {
        return Err(ListenError::Settings(
            "a listener serves every path: its address has no path and no query".to_owned(),
        ));
    }
    url.socket_addrs(|| None)
        .map_err(|error| ListenError::Bind(error.to_string()))?
        .into_iter()
        .next()
        .ok_or_else(|| ListenError::Bind("the host has no address".to_owned()))
}

/// The certificate and key the caller gave.
#[cfg(any(feature = "websocket", feature = "webtransport"))]
fn given(listening: &Listening, carrier: Carrier) -> Result<coqui_peer_tls::Identity, ListenError> {
    let Some((chain, key)) = &listening.certificate else {
        return Err(ListenError::Settings(format!(
            "a listener over `{carrier}` with TLS needs a certificate and its key"
        )));
    };
    let read = |path: &PathBuf| {
        std::fs::read_to_string(path)
            .map_err(|error| ListenError::Settings(format!("{}: {error}", path.display())))
    };
    let pem = format!("{}\n{}", read(chain)?, read(key)?);
    coqui_peer_tls::Identity::from_pem_chain(&pem).map_err(|_| {
        ListenError::Settings(format!(
            "{} and {} do not hold a certificate chain and the key of its first certificate",
            chain.display(),
            key.display()
        ))
    })
}

#[cfg(any(feature = "websocket", feature = "webtransport"))]
pub(super) fn server_config(
    identity: &coqui_peer_tls::Identity,
) -> Result<Arc<rustls::ServerConfig>, String> {
    coqui_peer_tls::ServerBuilder::new()
        .identity(identity)
        .client_auth(coqui_peer_tls::ClientAuth::None)
        .build()
        .map(|built| Arc::new(built.config))
        .map_err(|error| error.to_string())
}

#[cfg(all(test, any(feature = "tcp", feature = "websocket")))]
mod tests {
    use super::*;
    use std::sync::mpsc;
    use std::time::Instant;

    const SHORT: Duration = Duration::from_millis(50);
    const LONG: Duration = Duration::from_secs(60);

    /// A listener on `address`, and what it tells.
    fn listening(address: &str, carrier: Carrier) -> (Listener, mpsc::Receiver<ListenEvent>) {
        let (tell, told) = mpsc::channel();
        let listening = Listening {
            carriers: Carriers::of([carrier]),
            told: Told::new(move |event| drop(tell.send(event.clone()))),
            ..Listening::default()
        };
        let address = Address::parse(address).unwrap();
        (Listener::bind(&address, &listening).unwrap(), told)
    }

    #[cfg(feature = "tcp")]
    #[test]
    fn running_out_of_descriptors_is_waited_out_and_a_bad_listener_is_not() {
        let (listener, told) = listening("tcp://127.0.0.1:0", Carrier::Tcp);
        let number = if cfg!(windows) { 10024 } else { 24 };
        let begun = Instant::now();
        let full = listener.went_wrong(io::Error::from_raw_os_error(number), SHORT);
        assert!(full.unwrap().is_none());
        assert!(begun.elapsed() >= SHORT);
        assert!(matches!(
            told.try_recv(),
            Ok(ListenEvent::OutOfResources(_))
        ));

        let begun = Instant::now();
        let aborted = listener.went_wrong(io::ErrorKind::ConnectionAborted.into(), LONG);
        assert!(aborted.unwrap().is_none());
        assert!(begun.elapsed() < LONG / 2);
        assert!(matches!(told.try_recv(), Ok(ListenEvent::NotTaken(_))));

        let bad = listener.went_wrong(io::ErrorKind::InvalidInput.into(), LONG);
        assert_eq!(bad.unwrap_err().kind(), io::ErrorKind::InvalidInput);
        assert!(told.try_recv().is_err());
    }

    /// What a web listener's `next` answers for `fault`.
    #[cfg(feature = "websocket")]
    fn web(fault: ListenFault) -> coqui_transport_web::ListenError {
        coqui_transport_web::ListenError {
            fault,
            failure: Failure::PathLost,
        }
    }

    #[cfg(feature = "websocket")]
    #[test]
    fn a_web_connection_that_was_not_taken_is_told_and_gone_on_from_at_once() {
        let (listener, told) = listening("ws://127.0.0.1:0", Carrier::WebSocket);
        let begun = Instant::now();
        let gone = listener.let_go(web(ListenFault::Connection), LONG);
        assert!(gone.unwrap().is_none());
        assert!(begun.elapsed() < LONG / 2);
        assert!(matches!(told.try_recv(), Ok(ListenEvent::NotTaken(_))));
        // Nothing coming is no event.
        assert!(listener.accept(SHORT).unwrap().is_none());
        assert!(told.try_recv().is_err());
    }

    #[cfg(feature = "websocket")]
    #[test]
    fn a_web_listener_out_of_descriptors_is_told_and_waited_out() {
        let (listener, told) = listening("ws://127.0.0.1:0", Carrier::WebSocket);
        let begun = Instant::now();
        let full = listener.let_go(web(ListenFault::Resources), SHORT);
        assert!(full.unwrap().is_none());
        assert!(begun.elapsed() >= SHORT);
        assert!(matches!(
            told.try_recv(),
            Ok(ListenEvent::OutOfResources(_))
        ));
    }

    #[cfg(feature = "websocket")]
    #[test]
    fn a_web_listener_that_failed_ends_with_an_error() {
        let (listener, told) = listening("ws://127.0.0.1:0", Carrier::WebSocket);
        let ended = listener
            .let_go(web(ListenFault::Listener), LONG)
            .unwrap_err();
        let within = ended
            .get_ref()
            .and_then(|error| error.downcast_ref::<coqui_transport_web::ListenError>());
        assert_eq!(within, Some(&web(ListenFault::Listener)));
        assert!(told.try_recv().is_err());
    }
}

#[cfg(all(test, feature = "serial"))]
mod line_tests {
    use super::*;
    use coqui_transport::memory;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::mpsc;

    /// A line that is there at the tries `there` says, counted from 0, and the far ends of those that opened.
    #[allow(clippy::type_complexity)]
    fn line(
        reopen: Duration,
        absent: bool,
        there: impl Fn(usize) -> bool + Send + Sync + 'static,
    ) -> (
        Listener,
        Arc<Mutex<Vec<memory::Stream>>>,
        mpsc::Receiver<ListenEvent>,
    ) {
        let plugged = Arc::new(Mutex::new(Vec::new()));
        let far = Arc::clone(&plugged);
        let tries = AtomicUsize::new(0);
        let line = super::super::line::Line::new(SOON, reopen, absent, move || {
            if !there(tries.fetch_add(1, Ordering::Relaxed)) {
                return Err(io::Error::other("it was pulled out"));
            }
            let (near, other) = memory::pipe(1 << 12);
            far.lock().unwrap().push(other);
            super::super::open::stream(near, &ChannelLimits::default())
                .map(|channel| Box::new(channel) as Box<dyn Channel>)
        });
        let (tell, told) = mpsc::channel();
        let listener = Listener {
            bound: Bound::Serial(line.unwrap()),
            address: Address::parse("serial://COM3").unwrap(),
            #[cfg(any(feature = "tcp", feature = "pipe"))]
            limits: ChannelLimits::default(),
            #[cfg(feature = "tcp")]
            poll: SOON,
            told: Told::new(move |event| drop(tell.send(event.clone()))),
        };
        (listener, plugged, told)
    }

    const SOON: Duration = Duration::from_millis(1);
    const REOPEN: Duration = Duration::from_millis(250);
    const LONG: Duration = Duration::from_secs(60);

    #[test]
    fn a_line_is_handed_over_once_at_a_time_and_opened_again() {
        let (listener, plugged, _told) = line(REOPEN, false, |_| true);
        let first = listener.accept(SOON).unwrap().expect("the line");
        assert!(first.source().is_none());
        assert!(listener.accept(SOON).unwrap().is_none(), "not opened yet");
        let channel = first.open().unwrap();
        assert!(listener.accept(SOON).unwrap().is_none(), "it is in use");
        drop(channel);

        let second = listener.accept(LONG).unwrap().expect("it is free again");
        assert_eq!(plugged.lock().unwrap().len(), 2);
        let ender = second.ender();
        let channel = second.open().unwrap();
        ender.end();
        assert!(
            !matches!(channel.receive(Some(LONG)), Ok(Some(_))),
            "it was ended"
        );
    }

    #[test]
    fn a_line_that_opens_at_the_second_try_is_not_told_as_lost() {
        let (listener, _plugged, told) = line(REOPEN, false, |number| number != 1);
        drop(listener.accept(SOON).unwrap().expect("the line"));
        assert!(listener.accept(LONG).unwrap().is_some());
        assert!(told.try_recv().is_err());
    }

    #[test]
    fn a_line_that_stays_away_is_told_once_long_before_the_wait_is_over() {
        let (listener, _plugged, told) = line(REOPEN, false, |number| number == 0);
        drop(listener.accept(SOON).unwrap().expect("the line"));
        let begun = std::time::Instant::now();
        assert!(listener.accept(LONG).unwrap().is_none());
        assert!(begun.elapsed() < LONG / 2);
        assert_eq!(
            told.try_recv(),
            Ok(ListenEvent::LineLost("it was pulled out".to_owned()))
        );
        assert!(
            listener
                .accept(Duration::from_millis(1500))
                .unwrap()
                .is_none()
        );
        assert!(told.try_recv().is_err(), "it is told once");
    }

    #[test]
    fn a_line_rests_after_its_last_user_however_long_that_had_it() {
        let (listener, plugged, _told) = line(REOPEN, false, |_| true);
        let first = listener.accept(SOON).unwrap().expect("the line");
        std::thread::sleep(REOPEN * 2);
        drop(first);
        let free = std::time::Instant::now();
        assert!(listener.accept(SOON).unwrap().is_none());
        assert_eq!(plugged.lock().unwrap().len(), 1, "not opened at once");
        assert!(listener.accept(LONG).unwrap().is_some());
        assert!(free.elapsed() >= REOPEN);
    }

    #[test]
    fn a_line_that_ends_at_once_is_not_opened_without_a_pause() {
        let begun = std::time::Instant::now();
        let (listener, plugged, _told) = line(REOPEN, false, |_| true);
        for _ in 0..3 {
            drop(listener.accept(LONG).unwrap().expect("the line"));
        }
        assert_eq!(plugged.lock().unwrap().len(), 3);
        assert!(begun.elapsed() >= REOPEN * 2);
    }

    #[test]
    fn a_line_that_is_not_there_yet_is_waited_for_when_the_caller_says_so() {
        let (listener, _plugged, told) = line(REOPEN, true, |number| number > 5);
        assert!(listener.accept(LONG).unwrap().is_none());
        assert!(matches!(told.try_recv(), Ok(ListenEvent::LineLost(_))));
        assert!(listener.accept(LONG).unwrap().is_some(), "plugged in");
        assert!(told.try_recv().is_err());
    }

    #[test]
    fn a_line_with_no_time_between_two_openings_is_opened_at_the_next_look() {
        let (listener, _plugged, _told) = line(Duration::ZERO, false, |_| true);
        drop(listener.accept(SOON).unwrap().expect("the line"));
        let begun = std::time::Instant::now();
        assert!(listener.accept(LONG).unwrap().is_some());
        assert!(begun.elapsed() < LONG / 2);
    }

    #[test]
    fn a_line_is_listened_on_only_when_the_caller_names_it_and_it_is_there() {
        let address = Address::parse("serial://no-such-line-here").unwrap();
        let mut listening = Listening::default();
        assert!(matches!(
            Listener::bind(&address, &listening),
            Err(ListenError::NotTaken(Carrier::Serial))
        ));
        listening.carriers = Carriers::of([Carrier::Serial]);
        assert!(matches!(
            Listener::bind(&address, &listening),
            Err(ListenError::Bind(_))
        ));
        listening.absent_line = true;
        assert!(Listener::bind(&address, &listening).is_ok());
    }
}
