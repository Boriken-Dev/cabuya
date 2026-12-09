//! A stand-in for the VS Code server, for the tests of `vscode/1`: it takes the server's flags, listens on a loopback port, prints the
//! line the real server prints, answers `GET /version` with the commit its `product.json` names, and echoes everything else.
#![allow(clippy::std_instead_of_core, clippy::std_instead_of_alloc)]

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::thread;

fn commit() -> String {
    let product = std::env::current_exe()
        .ok()
        .and_then(|exe| std::fs::read_to_string(product_path(&exe)).ok())
        .unwrap_or_default();
    product
        .split("\"commit\"")
        .nth(1)
        .and_then(|rest| rest.split('"').nth(1))
        .unwrap_or("unknown")
        .to_owned()
}

/// `product.json` of the folder the server was installed in: `bin/code-server` is a copy of this program, or a script that runs it
/// with `STAND_IN_PRODUCT` naming the file.
fn product_path(exe: &std::path::Path) -> PathBuf {
    if let Some(path) = std::env::var_os("STAND_IN_PRODUCT") {
        return PathBuf::from(path);
    }
    exe.parent()
        .and_then(std::path::Path::parent)
        .map(|dir| dir.join("product.json"))
        .unwrap_or_default()
}

fn serve(mut connection: TcpStream, commit: &str) {
    let mut first = [0_u8; 12];
    if connection.peek(&mut first).is_ok_and(|read| read >= 12) && &first == b"GET /version" {
        let mut request = vec![0_u8; 4096];
        let _ = connection.read(&mut request);
        let _ = write!(
            connection,
            "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nConnection: close\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n{commit}\r\n0\r\n\r\n",
            commit.len()
        );
        return;
    }
    let mut buffer = [0_u8; 8192];
    while let Ok(read) = connection.read(&mut buffer) {
        if read == 0 || connection.write_all(&buffer[..read]).is_err() {
            return;
        }
    }
}

fn main() {
    let arguments: Vec<String> = std::env::args().collect();
    if arguments.iter().any(|argument| argument == "--fail") {
        eprintln!("the stand-in was told to fail");
        std::process::exit(3);
    }
    if !arguments
        .iter()
        .any(|argument| argument == "--start-server")
    {
        eprintln!("no --start-server");
        std::process::exit(2);
    }
    if let Some(at) = arguments
        .iter()
        .position(|argument| argument == "--connection-token-file")
    {
        let token = arguments
            .get(at + 1)
            .and_then(|path| std::fs::read_to_string(path).ok());
        if token.is_none_or(|text| text.trim().is_empty()) {
            eprintln!("the token file is empty");
            std::process::exit(2);
        }
    }
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().expect("address").port();
    println!("Extension host agent listening on {port}");
    let _ = std::io::stdout().flush();
    let commit = commit();
    for connection in listener.incoming().flatten() {
        let commit = commit.clone();
        thread::spawn(move || serve(connection, &commit));
    }
}
