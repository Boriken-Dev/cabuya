//! The stand-in for the VS Code server and an archive that holds it, for the tests of `vscode/1`.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

/// Where cargo put the stand-in server, which `cargo test` builds beside the tests (`cargo build --example vscode_server` before a
/// run of one test). Cargo keeps the test programs in different folders by version, so every folder above this one is tried.
pub fn stand_in() -> PathBuf {
    let name = format!("vscode_server{}", std::env::consts::EXE_SUFFIX);
    let tests = std::env::current_exe().unwrap();
    let found = tests
        .ancestors()
        .map(|folder| folder.join("examples").join(&name))
        .find(|candidate| candidate.is_file());
    found.unwrap_or_else(|| {
        panic!(
            "build the stand-in first: cargo build --example vscode_server (looked above {tests:?})"
        )
    })
}

/// A `.tar.gz` of a server folder under a top folder, as Microsoft's is, with the stand-in as its program. Returns its bytes' path
/// and SHA-256.
pub fn archive(dir: &Path, commit: &str) -> (PathBuf, String) {
    let stage = dir.join("stage");
    let top = stage.join("vscode-server-linux-x64");
    let bin = top.join("bin");
    fs::create_dir_all(&bin).unwrap();
    fs::write(
        top.join("product.json"),
        format!(r#"{{"serverApplicationName":"code-server","commit":"{commit}"}}"#),
    )
    .unwrap();
    fs::copy(
        stand_in(),
        bin.join(format!("code-server{}", std::env::consts::EXE_SUFFIX)),
    )
    .unwrap();
    if cfg!(windows) {
        fs::write(
            bin.join("code-server.cmd"),
            "@\"%~dp0code-server.exe\" %*\r\n",
        )
        .unwrap();
    }
    let archive = dir.join("server.tar.gz");
    let made = Command::new("tar")
        .arg("-czf")
        .arg(&archive)
        .arg("-C")
        .arg(&stage)
        .arg("vscode-server-linux-x64")
        .output()
        .unwrap();
    assert!(
        made.status.success(),
        "{}",
        String::from_utf8_lossy(&made.stderr)
    );
    let digest = sha256(&archive);
    (archive, digest)
}

/// The SHA-256 of a file, by the system's own tool, so the test does not use the code it checks.
pub fn sha256(path: &Path) -> String {
    let output = if cfg!(windows) {
        Command::new("certutil")
            .arg("-hashfile")
            .arg(path)
            .arg("SHA256")
            .output()
            .unwrap()
    } else if cfg!(target_os = "macos") {
        Command::new("shasum")
            .args(["-a", "256"])
            .arg(path)
            .output()
            .unwrap()
    } else {
        Command::new("sha256sum").arg(path).output().unwrap()
    };
    let text = String::from_utf8_lossy(&output.stdout).to_string();
    let line = if cfg!(windows) {
        text.lines().nth(1).unwrap().replace(' ', "")
    } else {
        text.split_whitespace().next().unwrap().to_owned()
    };
    line.to_lowercase()
}

/// Ends each server started under `root`, by the pid the service wrote beside it.
pub fn stop_servers(root: &Path) {
    let Ok(kinds) = fs::read_dir(root) else {
        return;
    };
    for kind in kinds.flatten() {
        for commit in fs::read_dir(kind.path()).into_iter().flatten().flatten() {
            let Ok(text) = fs::read_to_string(commit.path().join("cabuya-server.json")) else {
                continue;
            };
            let Some(pid) = text
                .split("\"pid\":")
                .nth(1)
                .map(|rest| rest.trim_end_matches(['}', ' ', '\n']).to_owned())
            else {
                continue;
            };
            let _ = if cfg!(windows) {
                // The recorded process is the script's shell, and the server is its child: end the tree.
                Command::new("taskkill")
                    .args(["/PID", &pid, "/T", "/F"])
                    .output()
            } else {
                Command::new("kill").arg(&pid).output()
            };
        }
    }
}
