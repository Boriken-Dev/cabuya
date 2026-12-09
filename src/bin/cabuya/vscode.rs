//! `vscode`: prepare and start the VS Code server on a paired host, then listen on a local port that reaches it, for as long as the
//! link lasts. The editor's extension runs this and connects the editor to the port it prints.

use std::fs::File;
use std::io::{Read, Write as _};
use std::net::TcpListener;
use std::path::PathBuf;

use cabuya::forward;
use cabuya::vscode::{self, Op, Request};
use clap::Args;
use sha2::{Digest as _, Sha256};

use crate::dial;
use crate::home::Home;

#[derive(Args, Debug)]
pub struct VscodeArgs {
    /// A paired host, by name or peer id.
    host: String,
    /// The commit of the editor build that will connect: the server must be that build.
    #[arg(long)]
    commit: String,
    /// `stable` (default), `insiders` or `exploration`.
    #[arg(long, default_value = "stable")]
    quality: String,
    /// The host's operating system in the editor's spelling: `linux` (default), `darwin`, `alpine` or `win32`.
    #[arg(long, default_value = "linux")]
    platform: String,
    /// The host's architecture: `x64` (default), `arm64` or `armhf`.
    #[arg(long, default_value = "x64")]
    arch: String,
    /// `vscode` (default) or `vscodium`.
    #[arg(long, default_value = "vscode")]
    flavour: String,
    /// Where the host downloads the server from; default for `vscode`: Microsoft's update service.
    #[arg(long)]
    url: Option<String>,
    /// The archive's SHA-256, checked wherever the archive comes from; worked out from `--upload` when that is given.
    #[arg(long)]
    sha256: Option<String>,
    /// A server archive (`.tar.gz`) to send to the host instead of its downloading one; the host does not try to download.
    #[arg(long, value_name = "FILE")]
    upload: Option<PathBuf>,
    /// The host does not download, and asks for the archive if it has not the server.
    #[arg(long)]
    offline: bool,
    /// The person accepts the server's license terms (https://aka.ms/vscode-server-license).
    #[arg(long)]
    accept_license: bool,
    /// Where the editor connects: the address and port to listen on here. Port 0 picks one.
    #[arg(long, value_name = "ADDRESS", default_value = "127.0.0.1:0")]
    local: String,
}

fn sha256_of(path: &PathBuf) -> Result<String, String> {
    let mut file = File::open(path).map_err(|error| format!("{}: {error}", path.display()))?;
    let mut hash = Sha256::new();
    let mut buffer = vec![0_u8; 256 * 1024];
    loop {
        match file.read(&mut buffer).map_err(|error| error.to_string())? {
            0 => break,
            read => hash.update(&buffer[..read]),
        }
    }
    Ok(hash
        .finalize()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect())
}

fn state_name(state: vscode::State) -> &'static str {
    match state {
        vscode::State::Present => "present",
        vscode::State::Installed => "installed",
        vscode::State::Upload => "upload",
        vscode::State::Started => "started",
        _ => "failed",
    }
}

/// `cabuya vscode`: prints `prepared present|installed`, `token TOKEN` and `listening ADDRESS`, then carries each connection to the
/// local address to the server until the link ends.
pub fn run(
    home: &Home,
    method: Option<cabuya::auth::Method>,
    args: &VscodeArgs,
) -> Result<u8, String> {
    let host = home.host(&args.host)?;
    let listener = TcpListener::bind(&args.local)
        .map_err(|error| format!("cannot listen on {}: {error}", args.local))?;
    let address = listener.local_addr().map_err(|error| error.to_string())?;
    if !forward::is_loopback(address.ip()) {
        eprintln!(
            "cabuya: {address} is not loopback: whoever connects to it reaches the server, and the token is printed"
        );
    }
    let sha256 = match (&args.sha256, &args.upload) {
        (Some(sha256), _) => Some(sha256.clone()),
        (None, Some(file)) => Some(sha256_of(file)?),
        (None, None) => None,
    };
    let shape = |op| {
        let mut request = Request::new(op, &args.commit);
        request.quality.clone_from(&args.quality);
        request.platform.clone_from(&args.platform);
        request.arch.clone_from(&args.arch);
        request.flavour.clone_from(&args.flavour);
        request
    };
    let mut prepare = shape(Op::Prepare);
    prepare.url.clone_from(&args.url);
    prepare.sha256 = sha256;
    prepare.offline = args.offline || args.upload.is_some();
    let mut start = shape(Op::Start);
    start.accept_license = args.accept_license;
    let connect = shape(Op::Connect);
    dial::linked(home, method, &host, |mux| {
        let mut open = args.upload.as_ref().map(|file| {
            let file = file.clone();
            move || -> std::io::Result<Box<dyn Read + Send>> { Ok(Box::new(File::open(&file)?)) }
        });
        let archive: Option<vscode::Archive<'_>> = open.as_mut().map(|open| open as _);
        let prepared =
            vscode::prepare(mux, &prepare, archive).map_err(|error| error.to_string())?;
        println!("prepared {}", state_name(prepared.state));
        let started = vscode::start(mux, &start).map_err(|error| error.to_string())?;
        println!("token {}", started.token.unwrap_or_default());
        println!("listening {address}");
        let _ = std::io::stdout().flush();
        vscode::listen(mux, &listener, &connect, &forward::Options::default())
            .map_err(|error| error.to_string())?;
        Err::<u8, String>(format!("the link ended: {:?}", mux.link_state()))
    })?
}
