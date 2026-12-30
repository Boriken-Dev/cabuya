//! Where a peer is, as text, and a channel to it.
//!
//! An [`Address`] names a carrier and a place on it; [`open`] gives the channel there, whose other end has proved nothing yet, and
//! a [`Listener`] takes the connections that come to one. What runs on the channel is the same for every carrier.
//!
//! | Address | Carrier | Feature |
//! | --- | --- | --- |
//! | `tcp://HOST:PORT` | a TCP connection | `tcp` |
//! | `pipe://NAME`, `pipe:///PATH`, `unix:///PATH` | a named pipe on Windows, a Unix socket elsewhere | `pipe` |
//! | `ws://HOST[:PORT][/PATH]`, `wss://…` | a WebSocket, over TLS for `wss` | `websocket` |
//! | `webtransport://HOST:PORT[/PATH]` | WebTransport over QUIC (UDP), always TLS | `webtransport` |
//! | `serial://PORT?baud=115200` | a serial line, each frame with its check | `serial` |
//! | `stdio://PROGRAM ARGUMENT…` | a program started here, its standard streams the channel | `stdio` |
//!
//! Nothing here reads the environment: trust, limits and the folder of sockets are arguments. Nothing is logged: a [`Listener`] tells
//! its host what it let go.

use core::fmt;
use core::str::FromStr;

use guamo::connection::ConnectionString;
use guamo::dialect::{Dialect, HostRule, OptionKind, RestValue, Standard, Undeclared};

#[cfg(feature = "sealed")]
mod connect;
#[cfg(feature = "serial")]
mod line;
#[cfg(any(
    feature = "tcp",
    feature = "pipe",
    feature = "websocket",
    feature = "webtransport",
    feature = "serial"
))]
mod listen;
#[cfg(feature = "webtransport")]
mod made;
mod open;
#[cfg(feature = "serial")]
mod serial;
#[cfg(any(feature = "websocket", feature = "webtransport"))]
mod tls;

#[cfg(feature = "sealed")]
#[cfg_attr(docsrs, doc(cfg(feature = "sealed")))]
pub use connect::{ConnectError, Connected, Proving, connect};
#[cfg(any(
    feature = "tcp",
    feature = "pipe",
    feature = "websocket",
    feature = "webtransport",
    feature = "serial"
))]
pub use listen::{Arrival, Ender, ListenError, ListenEvent, Listener, Listening, Origins, Told};
#[cfg(feature = "webtransport")]
#[cfg_attr(docsrs, doc(cfg(feature = "webtransport")))]
pub use made::MadeSettings;
pub use open::{
    ChannelLimits, OpenError, Opening, Reached, Tried, UNPROVEN_MESSAGE, open, own_streams, reach,
};
#[cfg(feature = "serial")]
#[cfg_attr(docsrs, doc(cfg(feature = "serial")))]
pub use serial::{SerialError, SerialOptions};
#[cfg(any(feature = "websocket", feature = "webtransport"))]
#[cfg_attr(docsrs, doc(cfg(any(feature = "websocket", feature = "webtransport"))))]
pub use tls::{PinError, ServerTrust};

/// What carries the messages.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum Carrier {
    /// A TCP connection.
    Tcp,
    /// A named pipe or a Unix socket.
    Pipe,
    /// A WebSocket, with or without TLS.
    WebSocket,
    /// WebTransport over QUIC.
    WebTransport,
    /// A serial line.
    Serial,
    /// The standard streams of a program started here.
    Stdio,
}

impl Carrier {
    /// Every carrier there is.
    pub const ALL: [Self; 6] = [
        Self::Tcp,
        Self::Pipe,
        Self::WebSocket,
        Self::WebTransport,
        Self::Serial,
        Self::Stdio,
    ];

    /// The carrier an address that begins `scheme://` names, compared without case.
    #[must_use]
    pub fn of_scheme(scheme: &str) -> Option<Self> {
        Some(match scheme.to_ascii_lowercase().as_str() {
            "tcp" => Self::Tcp,
            "pipe" | "unix" => Self::Pipe,
            "ws" | "wss" => Self::WebSocket,
            "webtransport" => Self::WebTransport,
            "serial" => Self::Serial,
            "stdio" => Self::Stdio,
            _ => return None,
        })
    }

    /// Whether this build has it.
    #[must_use]
    pub const fn is_built(self) -> bool {
        match self {
            Self::Tcp => cfg!(feature = "tcp"),
            Self::Pipe => cfg!(feature = "pipe"),
            Self::WebSocket => cfg!(feature = "websocket"),
            Self::WebTransport => cfg!(feature = "webtransport"),
            Self::Serial => cfg!(feature = "serial"),
            Self::Stdio => cfg!(feature = "stdio"),
        }
    }

    /// Its name, which is the feature that builds it.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Pipe => "pipe",
            Self::WebSocket => "websocket",
            Self::WebTransport => "webtransport",
            Self::Serial => "serial",
            Self::Stdio => "stdio",
        }
    }
}

impl fmt::Display for Carrier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// The carriers a caller accepts. An address from elsewhere (a file, a message) then reaches nothing the caller did not mean.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Carriers(u8);

impl Carriers {
    /// None.
    pub const NONE: Self = Self(0);

    /// These.
    #[must_use]
    pub fn of(carriers: impl IntoIterator<Item = Carrier>) -> Self {
        carriers.into_iter().fold(Self::NONE, Self::and)
    }

    /// These and `carrier`.
    #[must_use]
    pub const fn and(self, carrier: Carrier) -> Self {
        Self(self.0 | 1 << carrier as u8)
    }

    /// Whether `carrier` is one of them.
    #[must_use]
    pub const fn has(self, carrier: Carrier) -> bool {
        self.0 & (1 << carrier as u8) != 0
    }
}

/// Every carrier but `serial`, which opens a device, and `stdio`, which starts a program: those are accepted only by name.
impl Default for Carriers {
    fn default() -> Self {
        Self::of([
            Carrier::Tcp,
            Carrier::Pipe,
            Carrier::WebSocket,
            Carrier::WebTransport,
        ])
    }
}

/// Why a text is not an address. It never quotes more of the text than its scheme.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum AddressError {
    /// It does not begin `scheme:`.
    NoScheme,
    /// The scheme is none of those above. A caller that reads others too goes on from here.
    UnknownScheme(String),
    /// The scheme is known, and this build is without the carrier's feature.
    NotBuilt(Carrier),
    /// It does not have the shape of its kind; the text says where.
    Malformed(String),
    /// It holds a user or a password. None of these carriers takes one, and an address is shown and logged as it stands.
    Credentials,
    /// It names no port, and its carrier has no usual one.
    NoPort,
    /// It holds a part its carrier has no use for.
    Extra(&'static str),
    /// A setting of a serial line cannot be read.
    #[cfg(feature = "serial")]
    #[cfg_attr(docsrs, doc(cfg(feature = "serial")))]
    Serial(SerialError),
    /// The command after `stdio://` cannot be read.
    #[cfg(feature = "stdio")]
    #[cfg_attr(docsrs, doc(cfg(feature = "stdio")))]
    Command(CommandError),
}

impl fmt::Display for AddressError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoScheme => {
                f.write_str("the address does not begin with a scheme, such as `tcp://`")
            }
            Self::UnknownScheme(scheme) => write!(
                f,
                "`{scheme}` is no carrier: an address begins tcp, pipe, unix, ws, wss, webtransport, serial or stdio"
            ),
            Self::NotBuilt(carrier) => {
                write!(f, "this program was built without the carrier `{carrier}`")
            }
            Self::Malformed(why) => write!(f, "the address cannot be read: {why}"),
            Self::Credentials => f.write_str("an address holds no user and no password"),
            Self::NoPort => f.write_str("the address names no port"),
            Self::Extra(what) => write!(f, "an address of this kind has no {what}"),
            #[cfg(feature = "serial")]
            Self::Serial(why) => why.fmt(f),
            #[cfg(feature = "stdio")]
            Self::Command(why) => why.fmt(f),
        }
    }
}

impl core::error::Error for AddressError {}

/// Why a command line could not be split. It never quotes the line.
#[cfg(feature = "stdio")]
#[cfg_attr(docsrs, doc(cfg(feature = "stdio")))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum CommandError {
    /// A quote in it is not closed.
    UnclosedQuote,
    /// It names no program.
    Empty,
}

#[cfg(feature = "stdio")]
impl fmt::Display for CommandError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::UnclosedQuote => "a quote in the command is not closed",
            Self::Empty => "the command names no program",
        })
    }
}

#[cfg(feature = "stdio")]
impl core::error::Error for CommandError {}

/// What an address names on its carrier, for a caller that does something else with it than open it: carry it through another
/// peer, or look whether it is there. Each stands behind its carrier's feature. `Debug` hides what [`Address`] hides.
#[derive(Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Place {
    /// A TCP port of a host.
    #[cfg(feature = "tcp")]
    #[cfg_attr(docsrs, doc(cfg(feature = "tcp")))]
    Tcp {
        /// A name or an IP address, without brackets. A name is not resolved yet.
        host: String,
        /// The port.
        port: u16,
    },
    /// A name, looked up among this user's pipes, or in the folder the caller gives.
    #[cfg(feature = "pipe")]
    #[cfg_attr(docsrs, doc(cfg(feature = "pipe")))]
    PipeNamed(String),
    /// The path of a pipe or a Unix socket.
    #[cfg(feature = "pipe")]
    #[cfg_attr(docsrs, doc(cfg(feature = "pipe")))]
    PipeAt(String),
    /// A `ws` or `wss` URL. Its query may be a secret.
    #[cfg(feature = "websocket")]
    #[cfg_attr(docsrs, doc(cfg(feature = "websocket")))]
    WebSocket(url::Url),
    /// A `webtransport` URL, with a port. Its query may be a secret.
    #[cfg(feature = "webtransport")]
    #[cfg_attr(docsrs, doc(cfg(feature = "webtransport")))]
    WebTransport(url::Url),
    /// A serial line.
    #[cfg(feature = "serial")]
    #[cfg_attr(docsrs, doc(cfg(feature = "serial")))]
    Serial {
        /// A path on Unix, a name such as `COM3` on Windows.
        device: String,
        /// The settings the address gives.
        options: SerialOptions,
    },
    /// A program and its arguments, which may hold a secret.
    #[cfg(feature = "stdio")]
    #[cfg_attr(docsrs, doc(cfg(feature = "stdio")))]
    Command(Vec<String>),
}

impl fmt::Debug for Place {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            #[cfg(feature = "tcp")]
            Self::Tcp { host, port } => write!(f, "Tcp({host}, {port})"),
            #[cfg(feature = "pipe")]
            Self::PipeNamed(name) => write!(f, "PipeNamed({name})"),
            #[cfg(feature = "pipe")]
            Self::PipeAt(path) => write!(f, "PipeAt({path})"),
            #[cfg(feature = "websocket")]
            Self::WebSocket(url) => web(f, "WebSocket", url),
            #[cfg(feature = "webtransport")]
            Self::WebTransport(url) => web(f, "WebTransport", url),
            #[cfg(feature = "serial")]
            Self::Serial { device, options } => write!(f, "Serial({device}, {options:?})"),
            #[cfg(feature = "stdio")]
            Self::Command(command) => write!(
                f,
                "Command({}, ..)",
                command.first().map_or("", String::as_str)
            ),
        }
    }
}

#[cfg(any(feature = "websocket", feature = "webtransport"))]
fn web(f: &mut fmt::Formatter<'_>, name: &str, url: &url::Url) -> fmt::Result {
    let mut shown = url.clone();
    if url.query().is_some() {
        shown.set_query(Some("***"));
    }
    write!(f, "{name}({shown})")
}

/// Where a peer is. Reading one resolves no name and opens nothing.
///
/// `Display` gives back what was read, but for what may be a secret: the arguments of a command, and the query of a web address.
#[derive(Clone, PartialEq, Eq)]
pub struct Address {
    text: ConnectionString,
    carrier: Carrier,
    place: Place,
}

impl Address {
    /// Reads `text`.
    ///
    /// # Errors
    ///
    /// [`AddressError`], with [`AddressError::UnknownScheme`] for a text another reader may still know.
    pub fn parse(text: &str) -> Result<Self, AddressError> {
        let scheme = guamo::scheme_of(text)
            .ok_or(AddressError::NoScheme)?
            .to_ascii_lowercase();
        let carrier = Carrier::of_scheme(&scheme)
            .ok_or_else(|| AddressError::UnknownScheme(scheme.clone()))?;
        if !carrier.is_built() {
            return Err(AddressError::NotBuilt(carrier));
        }
        let dialect: &dyn Dialect = match carrier {
            Carrier::Pipe => &Local,
            Carrier::Serial => &Line,
            Carrier::Stdio => &Command,
            Carrier::Tcp | Carrier::WebSocket | Carrier::WebTransport => &Standard,
        };
        Self::read(
            ConnectionString::parse(text, dialect)
                .map_err(|error| AddressError::Malformed(error.to_string()))?,
            carrier,
        )
    }

    fn read(text: ConnectionString, carrier: Carrier) -> Result<Self, AddressError> {
        if text.user().is_some() || text.password().is_some() {
            return Err(AddressError::Credentials);
        }
        if text.fragment().is_some() {
            return Err(AddressError::Extra("fragment (`#`)"));
        }
        let place = match carrier {
            #[cfg(feature = "tcp")]
            Carrier::Tcp => {
                bare(&text)?;
                let (host, port) = host_and_port(&text)?;
                Place::Tcp { host, port }
            }
            #[cfg(feature = "pipe")]
            Carrier::Pipe => {
                no_query(&text)?;
                match place_name(&text)? {
                    (name, false) if !name.contains('\\') => Place::PipeNamed(name),
                    (path, _) => Place::PipeAt(path),
                }
            }
            #[cfg(feature = "websocket")]
            Carrier::WebSocket => {
                let url = web_url(&text)?;
                if url.port_or_known_default().is_none() {
                    return Err(AddressError::NoPort);
                }
                Place::WebSocket(url)
            }
            #[cfg(feature = "webtransport")]
            Carrier::WebTransport => {
                let url = web_url(&text)?;
                if url.port().is_none() {
                    return Err(AddressError::NoPort);
                }
                Place::WebTransport(url)
            }
            #[cfg(feature = "serial")]
            Carrier::Serial => {
                let mut options = SerialOptions::default();
                for pair in text.options() {
                    options
                        .set(pair.key(), pair.value().unwrap_or_default())
                        .map_err(AddressError::Serial)?;
                }
                Place::Serial {
                    device: place_name(&text)?.0,
                    options,
                }
            }
            #[cfg(feature = "stdio")]
            Carrier::Stdio => {
                let command = text.rest();
                Place::Command(
                    split_command(command.strip_prefix("//").unwrap_or(command))
                        .map_err(AddressError::Command)?,
                )
            }
            #[allow(unreachable_patterns)]
            other => return Err(AddressError::NotBuilt(other)),
        };
        Ok(Self {
            text,
            carrier,
            place,
        })
    }

    /// The address of a socket of this machine, as `scheme://IP:PORT`.
    #[cfg(any(feature = "tcp", feature = "websocket", feature = "webtransport"))]
    fn at_socket(
        scheme: &str,
        carrier: Carrier,
        socket: std::net::SocketAddr,
    ) -> Result<Self, AddressError> {
        let text = ConnectionString::builder(scheme)
            .host(&socket.ip().to_string(), Some(socket.port()))
            .build(&Standard)
            .map_err(|error| AddressError::Malformed(error.to_string()))?;
        Self::read(text, carrier)
    }

    /// What carries the messages there.
    #[must_use]
    pub const fn carrier(&self) -> Carrier {
        self.carrier
    }

    /// What it names there. It holds what `Display` hides: a command's arguments, and the query of a web address.
    #[must_use]
    pub const fn place(&self) -> &Place {
        &self.place
    }

    /// The pipe or socket it names, for a caller that sets up its own end of one: `sockets` is the folder a name is looked up in on
    /// Unix, as in [`Opening::sockets`].
    ///
    /// # Errors
    ///
    /// [`OpenError::NotTaken`] for an address of another carrier, [`OpenError::Settings`] for a name that does not serve, or has no
    /// folder.
    #[cfg(feature = "pipe")]
    #[cfg_attr(docsrs, doc(cfg(feature = "pipe")))]
    pub fn pipe_name(
        &self,
        sockets: Option<&std::path::Path>,
    ) -> Result<coqui_transport_pipe::PipeName, OpenError> {
        if self.carrier != Carrier::Pipe {
            return Err(OpenError::NotTaken(self.carrier));
        }
        open::pipe_name(&self.place, sockets).map_err(OpenError::Settings)
    }

    /// The text as it was read, with a command's arguments and a query that `Display` hides. Do not log it.
    #[must_use]
    pub fn as_str_with_secrets(&self) -> &str {
        self.text.as_str_with_secrets()
    }
}

impl FromStr for Address {
    type Err = AddressError;

    fn from_str(text: &str) -> Result<Self, AddressError> {
        Self::parse(text)
    }
}

impl fmt::Display for Address {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.text.fmt(f)
    }
}

impl fmt::Debug for Address {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Address({self})")
    }
}

/// `pipe` and `unix`: a name, or a path with no host before it.
struct Local;

impl Dialect for Local {
    fn host(&self) -> HostRule {
        HostRule::UnlessPath
    }
}

/// `serial`: a device, and the settings of its line.
struct Line;

impl Dialect for Line {
    fn host(&self) -> HostRule {
        HostRule::UnlessPath
    }

    fn option(&self, key: &str) -> OptionKind {
        match key {
            "baud" | "data_bits" | "parity" | "stop_bits" | "flow_control" => OptionKind::Plain,
            _ => OptionKind::Undeclared,
        }
    }

    fn undeclared(&self) -> Undeclared {
        Undeclared::Refuse
    }
}

/// `stdio`: everything after the scheme is a command line, shown up to its first argument.
struct Command;

impl Dialect for Command {
    fn owns_rest(&self, _rest: &str) -> bool {
        true
    }

    fn hidden_in_rest(&self, rest: &str) -> Vec<RestValue> {
        rest.find(char::is_whitespace)
            .filter(|at| at + 1 < rest.len())
            .map(|at| RestValue::new("arguments", at + 1..rest.len()))
            .into_iter()
            .collect()
    }
}

#[cfg(feature = "tcp")]
fn bare(text: &ConnectionString) -> Result<(), AddressError> {
    if !matches!(text.path_as_written(), "" | "/") {
        return Err(AddressError::Extra("path"));
    }
    no_query(text)
}

#[cfg(any(feature = "tcp", feature = "pipe"))]
fn no_query(text: &ConnectionString) -> Result<(), AddressError> {
    match text.query() {
        Some(_) => Err(AddressError::Extra("query (`?`)")),
        None => Ok(()),
    }
}

#[cfg(feature = "tcp")]
fn host_and_port(text: &ConnectionString) -> Result<(String, u16), AddressError> {
    let host = text.host().ok_or(AddressError::NoPort)?;
    let port = host.port().ok_or(AddressError::NoPort)?;
    Ok((host.name().into_owned(), port))
}

/// The name or the path of what is on this machine, and whether it is a path.
#[cfg(any(feature = "pipe", feature = "serial"))]
fn place_name(text: &ConnectionString) -> Result<(String, bool), AddressError> {
    let path = text.path();
    match text.host().filter(|host| !host.as_written().is_empty()) {
        None => Ok((path.into_owned(), true)),
        Some(_) if !path.is_empty() => Err(AddressError::Extra("path after its name")),
        Some(host) if host.port().is_some() => Err(AddressError::Extra("port")),
        Some(host) => Ok((host.name().into_owned(), false)),
    }
}

#[cfg(any(feature = "websocket", feature = "webtransport"))]
fn web_url(text: &ConnectionString) -> Result<url::Url, AddressError> {
    url::Url::parse(text.as_str_with_secrets())
        .map_err(|error| AddressError::Malformed(error.to_string()))
}

/// Splits a command line into its program and arguments: spaces separate them, `"` or `'` groups (the quote is dropped), and nothing
/// is an escape, so a Windows path stays as written.
///
/// # Errors
///
/// [`CommandError`] for a line that names no program, or a quote that is not closed.
#[cfg(feature = "stdio")]
#[cfg_attr(docsrs, doc(cfg(feature = "stdio")))]
pub fn split_command(line: &str) -> Result<Vec<String>, CommandError> {
    let mut arguments = Vec::new();
    let mut current = String::new();
    let mut started = false;
    let mut quote: Option<char> = None;
    for character in line.chars() {
        match (quote, character) {
            (Some(open), c) if c == open => quote = None,
            (Some(_), c) => current.push(c),
            (None, '"' | '\'') => {
                quote = Some(character);
                started = true;
            }
            (None, c) if c.is_whitespace() => {
                if started {
                    arguments.push(core::mem::take(&mut current));
                    started = false;
                }
            }
            (None, c) => {
                current.push(c);
                started = true;
            }
        }
    }
    if quote.is_some() {
        return Err(CommandError::UnclosedQuote);
    }
    if started {
        arguments.push(current);
    }
    if arguments.first().is_none_or(String::is_empty) {
        return Err(CommandError::Empty);
    }
    Ok(arguments)
}

#[cfg(test)]
mod tests;
