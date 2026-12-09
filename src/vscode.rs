//! `vscode/1`: the VS Code server of a machine, prepared, started and reached through streams of a link.
//!
//! A peer granted `vscode/1` may make the serving machine download (or be sent) a VS Code server build and run it as the user who
//! runs the service, so the grant is as wide as `tcp/1`: nothing narrower is claimed. Each stream opens with a [`Request`] as its
//! metadata and is one of three operations:
//!
//! - [`Op::Prepare`]: the server of one commit is installed, or found installed. The service downloads it itself unless the request
//!   says it is offline or the download fails; it then answers [`State::Upload`], and the client sends the archive on the same
//!   stream and finishes it, with the SHA-256 the request stated checked before anything is unpacked.
//! - [`Op::Start`]: the server is started on a loopback port with a connection token made here and kept in a file only its user
//!   reads, or the one already running for that commit is found. The answer carries the port and the token.
//! - [`Op::Connect`]: the stream becomes a byte pipe to that server's port, one stream per connection VS Code makes.
//!
//! The server is Microsoft's (or VSCodium's), fetched from its owner and never bundled here: its license terms are accepted by the
//! person, which a start states with `accept_license`. The service needs `curl` and `tar` on the machine it serves.

use std::fs;
use std::io::{self, Read, Write as _};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use coqui_transport::{Channel, Failure};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use crate::forward::{self, Options as PumpOptions};
use crate::link::{Accepted, Services};
use crate::mux::{CloseReason, LinkState, LinkStream, Mux, Stream, StreamEnd};

/// The protocol token, and the grant that allows it.
pub const PROTOCOL: &str = "vscode/1";

const FILE_STATE: &str = "cabuya-server.json";
const FILE_TOKEN: &str = "cabuya-token";
const FILE_LOG: &str = "cabuya-server.log";
/// Under the link's own message bound, which a proof leaves at 64 KiB for the whole link.
const UPLOAD_CHUNK: usize = 16 * 1024;

/// What a stream asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Op {
    /// Install the server of a commit, or find it installed.
    Prepare,
    /// Start it, or find it running.
    Start,
    /// Pipe the stream to the running server.
    Connect,
}

/// The metadata every `vscode/1` stream opens with, as JSON (at most the link's `Limits::max_metadata`, 4096 bytes by default).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Request {
    /// What is asked.
    pub op: Op,
    /// The commit of the client's build: the server must be the same one. Hexadecimal.
    pub commit: String,
    /// `stable` (default), `insiders` or `exploration`.
    #[serde(default = "default_quality")]
    pub quality: String,
    /// The remote's operating system, in the editor's spelling: `linux` (default), `darwin`, `alpine`, `win32`.
    #[serde(default = "default_platform")]
    pub platform: String,
    /// `x64` (default), `arm64` or `armhf`.
    #[serde(default = "default_arch")]
    pub arch: String,
    /// `vscode` (default) or `vscodium`.
    #[serde(default = "default_flavour")]
    pub flavour: String,
    /// Prepare: the address the service downloads the archive from, `http` or `https`. Default for `vscode`: Microsoft's update
    /// service. VSCodium has no default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    /// Prepare: the archive's SHA-256, lowercase hexadecimal. Checked when the service downloads it, and required to upload it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    /// Prepare: do not download; ask for the archive at once.
    #[serde(default, skip_serializing_if = "is_false")]
    pub offline: bool,
    /// Start: the person accepts the server's license terms.
    #[serde(default, skip_serializing_if = "is_false")]
    pub accept_license: bool,
}

fn is_false(value: &bool) -> bool {
    !*value
}

fn default_quality() -> String {
    "stable".to_owned()
}

fn default_platform() -> String {
    "linux".to_owned()
}

fn default_arch() -> String {
    "x64".to_owned()
}

fn default_flavour() -> String {
    "vscode".to_owned()
}

impl Request {
    /// A request for `op` on `commit`, for the stable VS Code server of Linux on x64.
    #[must_use]
    pub fn new(op: Op, commit: &str) -> Self {
        Self {
            op,
            commit: commit.to_owned(),
            quality: default_quality(),
            platform: default_platform(),
            arch: default_arch(),
            flavour: default_flavour(),
            url: None,
            sha256: None,
            offline: false,
            accept_license: false,
        }
    }

    /// Every field that becomes part of a path or a command line is spelled narrowly, so a peer cannot name a folder or a flag.
    fn validate(&self) -> Result<(), &'static str> {
        let word = |text: &str| {
            !text.is_empty()
                && text.len() <= 16
                && text
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
        };
        if !(7..=64).contains(&self.commit.len())
            || !self.commit.bytes().all(|byte| byte.is_ascii_hexdigit())
        {
            return Err("the commit is not a hexadecimal commit id");
        }
        if !(word(&self.quality) && word(&self.platform) && word(&self.arch) && word(&self.flavour))
        {
            return Err(
                "the quality, platform, architecture or flavour is not a plain lowercase word",
            );
        }
        if let Some(sha256) = &self.sha256
            && !(sha256.len() == 64 && sha256.bytes().all(|byte| byte.is_ascii_hexdigit()))
        {
            return Err("the SHA-256 is not 64 hexadecimal digits");
        }
        if let Some(url) = &self.url
            && !(url.starts_with("https://") || url.starts_with("http://"))
        {
            return Err("the download address is not an http or https address");
        }
        Ok(())
    }
}

/// What an operation came to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum State {
    /// Prepare: the server was already installed.
    Present,
    /// Prepare: the server was installed by this operation.
    Installed,
    /// Prepare: the service could not or was told not to download; send the archive on this stream and finish it.
    Upload,
    /// Start: the server runs, and `port` and `token` say how to reach it.
    Started,
    /// The operation failed; `error` says why.
    Failed,
}

/// The service's answer, one message on the stream.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Reply {
    /// What came of it.
    pub state: State,
    /// Why it failed, or why a download did not do and an upload is asked for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// Start: the loopback port the server listens on.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    /// Start: the connection token the editor passes to the server.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token: Option<String>,
}

impl Reply {
    fn of(state: State) -> Self {
        Self {
            state,
            error: None,
            port: None,
            token: None,
        }
    }

    fn failed(why: impl Into<String>) -> Self {
        Self {
            error: Some(why.into()),
            ..Self::of(State::Failed)
        }
    }
}

/// What the service runs with. Every field may be changed after [`Config::new`].
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct Config {
    /// The folder the servers are installed under, one folder per flavour, quality, platform, architecture and commit.
    pub root: PathBuf,
    /// The program that downloads: `curl`.
    pub curl: PathBuf,
    /// The program that unpacks a `.tar.gz`: `tar`.
    pub tar: PathBuf,
    /// How long a started server has to say which port it listens on. Default 60 s.
    pub start_wait: Duration,
    /// The bounds and intervals of the byte pipe to the server.
    pub pump: PumpOptions,
}

impl Config {
    /// The defaults, with servers installed under `root`.
    #[must_use]
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self {
            root: root.into(),
            curl: PathBuf::from("curl"),
            tar: PathBuf::from("tar"),
            start_wait: Duration::from_secs(60),
            pump: PumpOptions::default(),
        }
    }
}

/// What a started server leaves in its folder, so a later start finds it again.
#[derive(Serialize, Deserialize)]
struct Recorded {
    port: u16,
    /// The process that was started, which leads the group the server runs in.
    pid: u32,
}

struct Remote {
    config: Config,
    /// One install or start at a time: two streams asking for the same commit must not unpack into one folder.
    working: Mutex<()>,
}

/// `services`, also serving `vscode/1` under `config`.
#[must_use]
pub fn serving(services: Services, config: Config) -> Services {
    let remote = Arc::new(Remote {
        config,
        working: Mutex::new(()),
    });
    services.with(
        PROTOCOL,
        Box::new(move |stream, accepted| remote.handle(stream, accepted)),
    )
}

impl Remote {
    fn handle(&self, stream: &dyn LinkStream, accepted: &Accepted) {
        let request = match serde_json::from_slice::<Request>(&accepted.metadata) {
            Ok(request) => request,
            Err(_) => {
                stream.close_with(CloseReason::Refused, "that is not a vscode/1 request");
                return;
            }
        };
        if let Err(why) = request.validate() {
            stream.close_with(CloseReason::Refused, why);
            return;
        }
        match request.op {
            Op::Prepare => self.prepare(stream, &request),
            Op::Start => self.start(stream, &request),
            Op::Connect => self.connect(stream, &request),
        }
    }

    fn dir(&self, request: &Request) -> PathBuf {
        self.config
            .root
            .join(format!(
                "{}-{}-{}-{}",
                request.flavour, request.quality, request.platform, request.arch
            ))
            .join(&request.commit)
    }

    fn prepare(&self, stream: &dyn LinkStream, request: &Request) {
        let _working = self.working.lock().unwrap_or_else(PoisonError::into_inner);
        let dir = self.dir(request);
        if dir.join("product.json").is_file() {
            send(stream, &Reply::of(State::Present));
            return;
        }
        let mut why = None;
        if !request.offline {
            match self.download(request, &dir) {
                Ok(()) => {
                    send(stream, &Reply::of(State::Installed));
                    return;
                }
                Err(error) => why = Some(error),
            }
        }
        let Some(wanted) = &request.sha256 else {
            send(
                stream,
                &Reply::failed(format!(
                    "{}the archive cannot be uploaded without its SHA-256",
                    why.map(|error| format!("{error}; ")).unwrap_or_default()
                )),
            );
            return;
        };
        send(
            stream,
            &Reply {
                error: why,
                ..Reply::of(State::Upload)
            },
        );
        let reply = match self.receive_archive(stream, request, &dir, wanted) {
            Ok(()) => Reply::of(State::Installed),
            Err(error) => Reply::failed(error),
        };
        send(stream, &reply);
    }

    /// The archive's place while it is fetched or sent, in a folder of its own beside the servers.
    fn incoming(&self, request: &Request) -> io::Result<PathBuf> {
        let folder = self.config.root.join(".incoming");
        fs::create_dir_all(&folder)?;
        Ok(folder.join(format!("{}-{}.tar.gz", request.commit, token()?)))
    }

    fn download(&self, request: &Request, dir: &Path) -> Result<(), String> {
        let url = match (&request.url, request.flavour.as_str()) {
            (Some(url), _) => url.clone(),
            (None, "vscode") => format!(
                "https://update.code.visualstudio.com/commit:{}/server-{}-{}/{}",
                request.commit, request.platform, request.arch, request.quality
            ),
            (None, flavour) => return Err(format!("no download address is known for {flavour}")),
        };
        let archive = self.incoming(request).map_err(|error| error.to_string())?;
        let outcome = (|| {
            let output = Command::new(&self.config.curl)
                .args([
                    "--fail",
                    "--silent",
                    "--show-error",
                    "--location",
                    "--connect-timeout",
                    "20",
                    "--retry",
                    "2",
                    "--proto",
                    "=http,https",
                    "--output",
                ])
                .arg(&archive)
                .arg(&url)
                .stdin(Stdio::null())
                .output()
                .map_err(|error| format!("curl could not run: {error}"))?;
            if !output.status.success() {
                return Err(format!(
                    "the download failed: {}",
                    String::from_utf8_lossy(&output.stderr).trim()
                ));
            }
            if let Some(wanted) = &request.sha256 {
                let got = sha256_of(&archive).map_err(|error| error.to_string())?;
                if !got.eq_ignore_ascii_case(wanted) {
                    return Err(format!(
                        "the download's SHA-256 is {got}, not the {wanted} that was stated"
                    ));
                }
            }
            self.unpack(&archive, dir)
        })();
        let _ = fs::remove_file(&archive);
        outcome
    }

    fn receive_archive(
        &self,
        stream: &dyn LinkStream,
        request: &Request,
        dir: &Path,
        wanted: &str,
    ) -> Result<(), String> {
        let archive = self.incoming(request).map_err(|error| error.to_string())?;
        let outcome = (|| {
            let mut file = fs::File::create(&archive).map_err(|error| error.to_string())?;
            let mut hash = Sha256::new();
            loop {
                match stream.receive(None) {
                    Ok(Some(chunk)) => {
                        hash.update(&chunk);
                        file.write_all(&chunk).map_err(|error| error.to_string())?;
                    }
                    Ok(None) if stream.finished_by_peer() => break,
                    Ok(None) | Err(_) => {
                        return Err("the upload ended before it was finished".to_owned());
                    }
                }
            }
            file.flush().map_err(|error| error.to_string())?;
            drop(file);
            let got = hex(&hash.finalize());
            if !got.eq_ignore_ascii_case(wanted) {
                return Err(format!(
                    "the upload's SHA-256 is {got}, not the {wanted} that was stated"
                ));
            }
            self.unpack(&archive, dir)
        })();
        let _ = fs::remove_file(&archive);
        outcome
    }

    /// Unpacks `archive` beside `dir` and renames it into place, so a folder that exists is a complete one. The archive's top folder
    /// is dropped; a member that is absolute or climbs out is refused before anything is written.
    fn unpack(&self, archive: &Path, dir: &Path) -> Result<(), String> {
        let listed = Command::new(&self.config.tar)
            .arg("-tzf")
            .arg(archive)
            .stdin(Stdio::null())
            .output()
            .map_err(|error| format!("tar could not run: {error}"))?;
        if !listed.status.success() {
            return Err(format!(
                "the archive cannot be read: {}",
                String::from_utf8_lossy(&listed.stderr).trim()
            ));
        }
        let names = String::from_utf8_lossy(&listed.stdout);
        if names.lines().any(escapes) {
            return Err("the archive names a path outside its folder".to_owned());
        }
        let parent = dir
            .parent()
            .ok_or_else(|| "the install folder has no parent".to_owned())?;
        fs::create_dir_all(parent).map_err(|error| error.to_string())?;
        let partial = parent.join(format!(
            ".partial-{}",
            token().map_err(|error| error.to_string())?
        ));
        fs::create_dir_all(&partial).map_err(|error| error.to_string())?;
        let outcome = (|| {
            let unpacked = Command::new(&self.config.tar)
                .arg("-xzf")
                .arg(archive)
                .arg("-C")
                .arg(&partial)
                .args(["--strip-components=1", "--no-same-owner"])
                .stdin(Stdio::null())
                .output()
                .map_err(|error| format!("tar could not run: {error}"))?;
            if !unpacked.status.success() {
                return Err(format!(
                    "the archive could not be unpacked: {}",
                    String::from_utf8_lossy(&unpacked.stderr).trim()
                ));
            }
            if !partial.join("product.json").is_file() {
                return Err(
                    "the archive is not a VS Code server: it has no product.json".to_owned(),
                );
            }
            fs::rename(&partial, dir).map_err(|error| error.to_string())
        })();
        if outcome.is_err() {
            let _ = fs::remove_dir_all(&partial);
        }
        outcome
    }

    fn start(&self, stream: &dyn LinkStream, request: &Request) {
        let reply = match self.started(request) {
            Ok(reply) => reply,
            Err(why) => Reply::failed(why),
        };
        send(stream, &reply);
    }

    fn started(&self, request: &Request) -> Result<Reply, String> {
        if !request.accept_license {
            return Err(
                "the server's license terms were not accepted (https://aka.ms/vscode-server-license)"
                    .to_owned(),
            );
        }
        let _working = self.working.lock().unwrap_or_else(PoisonError::into_inner);
        let dir = self.dir(request);
        if !dir.join("product.json").is_file() {
            return Err("the server is not installed: prepare it first".to_owned());
        }
        let token = fs::read_to_string(dir.join(FILE_TOKEN))
            .ok()
            .map(|text| text.trim().to_owned())
            .filter(|text| !text.is_empty());
        if let (Some(token), Some(recorded)) = (&token, read_state(&dir))
            && answers(recorded.port, &request.commit)
        {
            return Ok(Reply {
                port: Some(recorded.port),
                token: Some(token.clone()),
                ..Reply::of(State::Started)
            });
        }
        let token = token_file(&dir).map_err(|error| error.to_string())?;
        let (port, pid) = self.launch(&dir)?;
        fs::write(
            dir.join(FILE_STATE),
            serde_json::to_vec(&Recorded { port, pid }).map_err(|error| error.to_string())?,
        )
        .map_err(|error| error.to_string())?;
        Ok(Reply {
            port: Some(port),
            token: Some(token),
            ..Reply::of(State::Started)
        })
    }

    /// Runs the server detached in a group of its own, so the end of this service does not end it, and waits for the line in
    /// its log that names the port.
    fn launch(&self, dir: &Path) -> Result<(u16, u32), String> {
        let name = server_program(dir)?;
        let log_path = dir.join(FILE_LOG);
        let log = fs::File::create(&log_path).map_err(|error| error.to_string())?;
        let mut command = Command::new(dir.join("bin").join(name));
        command
            .args(["--start-server", "--host", "127.0.0.1", "--port", "0"])
            .arg("--connection-token-file")
            .arg(dir.join(FILE_TOKEN))
            .args([
                "--accept-server-license-terms",
                "--enable-remote-auto-shutdown",
                "--telemetry-level",
                "off",
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::from(
                log.try_clone().map_err(|error| error.to_string())?,
            ))
            .stderr(Stdio::from(log));
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt as _;
            command.process_group(0);
        }
        let mut child = command
            .spawn()
            .map_err(|error| format!("the server could not start: {error}"))?;
        let pid = child.id();
        let until = Instant::now() + self.config.start_wait;
        let port = loop {
            if let Some(port) = fs::read_to_string(&log_path)
                .ok()
                .as_deref()
                .and_then(listening_port)
            {
                break port;
            }
            if let Ok(Some(status)) = child.try_wait() {
                return Err(format!(
                    "the server ended ({status}) before it listened: {}",
                    tail(&log_path)
                ));
            }
            if Instant::now() >= until {
                let _ = child.kill();
                return Err(format!(
                    "the server did not say its port within {:?}: {}",
                    self.config.start_wait,
                    tail(&log_path)
                ));
            }
            thread::sleep(Duration::from_millis(100));
        };
        // Reaped when it ends, so a long-running service leaves no zombie.
        thread::spawn(move || {
            let _ = child.wait();
        });
        Ok((port, pid))
    }

    fn connect(&self, stream: &dyn LinkStream, request: &Request) {
        let dir = self.dir(request);
        let Some(recorded) = read_state(&dir) else {
            stream.close_with(CloseReason::Refused, "the server is not started");
            return;
        };
        match TcpStream::connect_timeout(&loopback(recorded.port), Duration::from_secs(5)) {
            Ok(connection) => forward::pump_with(stream, &connection, &self.config.pump),
            Err(_) => stream.close_with(CloseReason::Refused, "the server is not running"),
        }
    }
}

fn send(stream: &dyn LinkStream, reply: &Reply) {
    if let Ok(bytes) = serde_json::to_vec(reply) {
        let _ = stream.send(&bytes);
    }
}

fn loopback(port: u16) -> SocketAddr {
    SocketAddr::from((Ipv4Addr::LOCALHOST, port))
}

fn read_state(dir: &Path) -> Option<Recorded> {
    serde_json::from_slice(&fs::read(dir.join(FILE_STATE)).ok()?).ok()
}

/// Whether an archive member's name is absolute or climbs out of the folder it is unpacked into.
fn escapes(name: &str) -> bool {
    name.starts_with('/')
        || name.starts_with('\\')
        || name.split(['/', '\\']).any(|part| part == "..")
        || name.as_bytes().get(1) == Some(&b':')
}

/// The port in the server's `Extension host agent listening on PORT` line.
fn listening_port(log: &str) -> Option<u16> {
    log.lines().find_map(|line| {
        let (_, rest) = line.split_once("listening on ")?;
        rest.trim().parse().ok()
    })
}

/// The last lines of the server's log, for an error a person reads.
fn tail(path: &Path) -> String {
    let text = fs::read_to_string(path).unwrap_or_default();
    let lines: Vec<&str> = text
        .lines()
        .filter(|line| !line.trim().is_empty())
        .collect();
    let from = lines.len().saturating_sub(8);
    lines[from..].join(" | ")
}

/// The program under `bin/` that starts the server: `serverApplicationName` of its `product.json`.
fn server_program(dir: &Path) -> Result<String, String> {
    #[derive(Deserialize)]
    struct Product {
        #[serde(rename = "serverApplicationName")]
        name: String,
    }
    let product: Product = serde_json::from_slice(
        &fs::read(dir.join("product.json")).map_err(|error| error.to_string())?,
    )
    .map_err(|_| "the server's product.json names no serverApplicationName".to_owned())?;
    if product.name.is_empty()
        || !product
            .name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
    {
        return Err("the server's program name is not a plain name".to_owned());
    }
    Ok(if cfg!(windows) {
        format!("{}.cmd", product.name)
    } else {
        product.name
    })
}

/// Whether something on `port` is this commit's server: its `/version` answers the commit.
fn answers(port: u16, commit: &str) -> bool {
    let Ok(mut connection) = TcpStream::connect_timeout(&loopback(port), Duration::from_secs(2))
    else {
        return false;
    };
    let _ = connection.set_read_timeout(Some(Duration::from_secs(3)));
    // HTTP/1.0, so the answer is not chunked and the connection ends with it.
    let sent = connection.write_all(b"GET /version HTTP/1.0\r\nHost: localhost\r\n\r\n");
    let mut body = Vec::new();
    let _ = connection.take(4096).read_to_end(&mut body);
    sent.is_ok() && String::from_utf8_lossy(&body).contains(commit)
}

fn token() -> io::Result<String> {
    let mut bytes = [0_u8; 24];
    getrandom::fill(&mut bytes).map_err(|error| io::Error::other(error.to_string()))?;
    Ok(hex(&bytes))
}

/// Makes the connection token file, readable by its user only, and returns the token.
fn token_file(dir: &Path) -> io::Result<String> {
    let token = token()?;
    let path = dir.join(FILE_TOKEN);
    let _ = fs::remove_file(&path);
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    options.open(&path)?.write_all(token.as_bytes())?;
    Ok(token)
}

fn hex(bytes: &[u8]) -> String {
    use core::fmt::Write as _;
    bytes.iter().fold(String::new(), |mut text, byte| {
        let _ = write!(text, "{byte:02x}");
        text
    })
}

fn sha256_of(path: &Path) -> io::Result<String> {
    let mut file = fs::File::open(path)?;
    let mut hash = Sha256::new();
    let mut buffer = vec![0_u8; 256 * 1024];
    loop {
        match file.read(&mut buffer)? {
            0 => return Ok(hex(&hash.finalize())),
            read => hash.update(&buffer[..read]),
        }
    }
}

/// Why an operation did not come to what was asked.
#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    /// The link or the stream failed.
    Link(Failure),
    /// The stream was ended by the service, with its reason: a refusal (`vscode/1` not granted, a request it does not accept) or a
    /// revocation.
    Ended(String),
    /// The service answered that the operation failed.
    Failed(String),
    /// The service asked for the archive and none was given.
    NoArchive,
    /// The archive could not be read.
    Io(io::Error),
    /// The service answered something this client does not understand.
    Answer(String),
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Link(failure) => write!(f, "the link failed: {failure}"),
            Self::Ended(why) => write!(f, "the host ended the stream: {why}"),
            Self::Failed(why) => write!(f, "the host could not do it: {why}"),
            Self::NoArchive => write!(
                f,
                "the host could not download the server and no archive was given to send"
            ),
            Self::Io(error) => write!(f, "the archive could not be read: {error}"),
            Self::Answer(why) => write!(f, "the host's answer is not understood: {why}"),
        }
    }
}

impl std::error::Error for Error {}

/// The words of a stream's end, for [`Error::Ended`].
fn ended(end: Option<StreamEnd>) -> Error {
    match end {
        Some(StreamEnd::Refused(why)) => Error::Ended(format!("refused: {why}")),
        Some(StreamEnd::Revoked(why)) => {
            Error::Ended(format!("the permission was taken away: {why}"))
        }
        Some(StreamEnd::Superseded(why)) => Error::Ended(format!("superseded: {why}")),
        Some(StreamEnd::LinkLost(lost)) => Error::Link(lost),
        Some(StreamEnd::Broken) => Error::Ended("the stream broke the link's rules".to_owned()),
        Some(StreamEnd::PeerClosed) | None => {
            Error::Ended("the host closed the stream without an answer".to_owned())
        }
    }
}

fn open<'c, C: Channel>(mux: &Mux<'c, C>, request: &Request) -> Result<Stream<'c, C>, Error> {
    let metadata = serde_json::to_vec(request).map_err(|error| Error::Answer(error.to_string()))?;
    mux.open_with(PROTOCOL, &metadata).map_err(Error::Link)
}

fn answer<C: Channel>(stream: &Stream<'_, C>) -> Result<Reply, Error> {
    match stream.receive(None) {
        Ok(Some(bytes)) => {
            serde_json::from_slice(&bytes).map_err(|error| Error::Answer(error.to_string()))
        }
        Ok(None) => Err(ended(stream.end())),
        Err(failure) => match stream.end() {
            Some(end) => Err(ended(Some(end))),
            None => Err(Error::Link(failure)),
        },
    }
}

fn succeeded(reply: Reply) -> Result<Reply, Error> {
    match reply.state {
        State::Failed => Err(Error::Failed(reply.error.unwrap_or_default())),
        _ => Ok(reply),
    }
}

/// Where an archive to upload comes from, asked for only when the service cannot download the server itself.
pub type Archive<'a> = &'a mut dyn FnMut() -> io::Result<Box<dyn Read + Send>>;

/// Installs the server of `request.commit` on the host, or finds it installed: [`State::Present`] or [`State::Installed`]. When the
/// host cannot download it, `archive` makes the `.tar.gz` to send, whose SHA-256 `request.sha256` must state.
///
/// # Errors
///
/// [`Error`]: the host refused (`vscode/1` not granted to this key), the operation failed there, or no `archive` was given for an
/// upload the host asked for.
pub fn prepare<C: Channel>(
    mux: &Mux<'_, C>,
    request: &Request,
    archive: Option<Archive<'_>>,
) -> Result<Reply, Error> {
    let stream = open(mux, request)?;
    let reply = succeeded(answer(&stream)?)?;
    if reply.state != State::Upload {
        return Ok(reply);
    }
    let Some(archive) = archive else {
        let _ = stream.finish();
        return Err(Error::NoArchive);
    };
    let mut source = archive().map_err(Error::Io)?;
    let mut buffer = vec![0_u8; UPLOAD_CHUNK];
    loop {
        let read = source.read(&mut buffer).map_err(Error::Io)?;
        if read == 0 {
            break;
        }
        loop {
            match stream.send(&buffer[..read]) {
                Ok(()) => break,
                Err(Failure::NoProgress) => thread::sleep(Duration::from_millis(1)),
                Err(failure) => {
                    return Err(match stream.end() {
                        Some(end) => ended(Some(end)),
                        None => Error::Link(failure),
                    });
                }
            }
        }
    }
    stream.finish().map_err(Error::Link)?;
    succeeded(answer(&stream)?)
}

/// Starts the server on the host, or finds it running: the answer's `port` and `token`. `request.accept_license` must be true.
///
/// # Errors
///
/// As [`prepare`].
pub fn start<C: Channel>(mux: &Mux<'_, C>, request: &Request) -> Result<Reply, Error> {
    let stream = open(mux, request)?;
    succeeded(answer(&stream)?)
}

/// A stream piped to the host's running server: one connection of the editor's.
///
/// # Errors
///
/// [`Error::Link`] when the stream could not be opened. The host's refusal (the server is not running) is read from the stream's
/// end.
pub fn connect<'c, C: Channel>(
    mux: &Mux<'c, C>,
    request: &Request,
) -> Result<Stream<'c, C>, Error> {
    open(mux, request)
}

/// Accepts connections on `listener` and pipes each to the host's server by its own `connect` stream, until the link ends.
///
/// # Errors
///
/// An error of the listener other than there being nothing to accept.
pub fn listen<C: Channel>(
    mux: &Mux<'_, C>,
    listener: &TcpListener,
    request: &Request,
    options: &PumpOptions,
) -> io::Result<()> {
    options
        .validate()
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
    listener.set_nonblocking(true)?;
    thread::scope(|scope| {
        loop {
            if mux.link_state() != LinkState::Up {
                return Ok(());
            }
            match listener.accept() {
                Ok((connection, _)) => {
                    scope.spawn(move || {
                        if connection.set_nonblocking(false).is_err() {
                            return;
                        }
                        if let Ok(stream) = connect(mux, request) {
                            forward::pump_with(&stream, &connection, options);
                        }
                    });
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    thread::sleep(options.listen_poll);
                }
                Err(error) if error.kind() == io::ErrorKind::ConnectionAborted => {}
                Err(error) => return Err(error),
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_member_that_leaves_its_folder_is_refused() {
        for bad in [
            "/etc/passwd",
            "../x",
            "a/../../x",
            "a\\..\\x",
            "C:/x",
            "\\x",
        ] {
            assert!(escapes(bad), "{bad}");
        }
        for good in [
            "vscode-server-linux-x64/",
            "vscode-server-linux-x64/out/a..b.js",
        ] {
            assert!(!escapes(good), "{good}");
        }
    }

    #[test]
    fn the_listening_line_gives_the_port() {
        let log = "*\n* License\nServer bound to 127.0.0.1:40123\nExtension host agent listening on 40123\n";
        assert_eq!(listening_port(log), Some(40123));
        assert_eq!(listening_port("Server bound to /a/sock\n"), None);
    }

    #[test]
    fn a_request_names_no_path_or_flag() {
        let ok = Request::new(Op::Start, "b26542a094470aaf60ce086474e7ff20588b3d0f");
        assert!(ok.validate().is_ok());
        for commit in ["", "abc", "../../etc", "b26542a0 94470aaf60ce", "-x-x-x-x"] {
            assert!(
                Request::new(Op::Start, commit).validate().is_err(),
                "{commit}"
            );
        }
        for (field, value) in [
            ("quality", "../x"),
            ("flavour", "a b"),
            ("arch", "X64"),
            ("platform", ""),
        ] {
            let mut request = ok.clone();
            match field {
                "quality" => request.quality = value.to_owned(),
                "flavour" => request.flavour = value.to_owned(),
                "arch" => request.arch = value.to_owned(),
                _ => request.platform = value.to_owned(),
            }
            assert!(request.validate().is_err(), "{field}={value}");
        }
        let mut request = ok.clone();
        request.url = Some("file:///etc/passwd".to_owned());
        assert!(request.validate().is_err());
        request.url = Some("--output=/x".to_owned());
        assert!(request.validate().is_err());
        request.url = Some("https://example.org/a".to_owned());
        request.sha256 = Some("zz".to_owned());
        assert!(request.validate().is_err());
    }

    #[test]
    fn a_request_is_json_with_its_defaults_left_out() {
        let text = r#"{"op":"prepare","commit":"b26542a094470aaf60ce086474e7ff20588b3d0f"}"#;
        let request: Request = serde_json::from_str(text).unwrap();
        assert_eq!(
            request,
            Request::new(Op::Prepare, "b26542a094470aaf60ce086474e7ff20588b3d0f")
        );
        let sent = serde_json::to_string(&request).unwrap();
        assert!(!sent.contains("offline") && !sent.contains("url"), "{sent}");
    }
}
