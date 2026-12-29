//! The certificate a WebTransport listener makes for itself, for callers that hold to its hash.

use core::time::Duration;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Instant, SystemTime};

use coqui_peer_tls::Identity;

use super::listen::{ListenEvent, Told, server_config};

/// How a listener makes its own certificate. A caller holds to its hash, so the hash is told ([`ListenEvent`]) when it changes.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct MadeSettings {
    /// The file it is kept in, with its key, so that a restart keeps the hash. Default none: another one at every start.
    pub keep: Option<PathBuf>,
    /// How long it is valid. At half of that it is replaced. Default 13 days: a browser takes one by its hash for at most 14.
    pub valid_for: Duration,
    /// How far before now it begins, for callers whose clock is behind. Default one hour.
    pub backdate: Duration,
}

impl Default for MadeSettings {
    fn default() -> Self {
        Self {
            keep: None,
            valid_for: Duration::from_secs(13 * 24 * 3600),
            backdate: Duration::from_secs(3600),
        }
    }
}

/// The certificate in use, replaced by the first connection after half its life.
#[derive(Debug)]
pub(super) struct Made {
    settings: MadeSettings,
    told: Told,
    current: Mutex<Current>,
}

#[derive(Debug)]
struct Current {
    config: Arc<rustls::ServerConfig>,
    hash: String,
    renew_at: Instant,
}

impl Made {
    pub(super) fn new(settings: MadeSettings, told: Told) -> Result<Self, String> {
        let current = match settings
            .keep
            .as_deref()
            .and_then(|path| kept(path, &settings))
        {
            Some(current) => current,
            None => make(&settings)?,
        };
        Ok(Self {
            settings,
            told,
            current: Mutex::new(current),
        })
    }

    /// The configuration for the next connection. When a new certificate cannot be made the old one goes on.
    pub(super) fn config(&self) -> Arc<rustls::ServerConfig> {
        let mut current = self.current.lock().unwrap_or_else(PoisonError::into_inner);
        if Instant::now() < current.renew_at {
            return Arc::clone(&current.config);
        }
        let event = match make(&self.settings) {
            Ok(made) => {
                *current = made;
                ListenEvent::CertificateRenewed(current.hash.clone())
            }
            Err(why) => ListenEvent::CertificateNotMade(why),
        };
        let config = Arc::clone(&current.config);
        // The host may ask for the hash from what it is told.
        drop(current);
        self.told.tell(&event);
        config
    }

    pub(super) fn hash(&self) -> String {
        self.current
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .hash
            .clone()
    }
}

/// The certificate in the file, while it is in the first half of its life. Its age is the file's.
fn kept(path: &Path, settings: &MadeSettings) -> Option<Current> {
    let identity = Identity::read(path).ok()??;
    let written = std::fs::metadata(path)
        .and_then(|file| file.modified())
        .ok()?;
    let left = (written + settings.valid_for / 2)
        .duration_since(SystemTime::now())
        .ok()?
        // A clock that was set back does not make it last longer.
        .min(settings.valid_for / 2);
    current(&identity, left).ok()
}

fn current(identity: &Identity, left: Duration) -> Result<Current, String> {
    Ok(Current {
        config: server_config(identity)?,
        hash: identity.fingerprint().to_string(),
        renew_at: Instant::now() + left,
    })
}

fn make(settings: &MadeSettings) -> Result<Current, String> {
    let identity = Identity::builder()
        .not_before(SystemTime::now() - settings.backdate)
        .valid_for(settings.valid_for + settings.backdate)
        .generate()
        .map_err(|error| format!("a certificate cannot be made: {error}"))?;
    if let Some(path) = &settings.keep {
        let cannot = |error: &dyn core::fmt::Display| {
            format!(
                "{}: the certificate cannot be kept: {error}",
                path.display()
            )
        };
        // Written whole beside it, then put in its place: a stop in between leaves the old one.
        let part = path.with_extension("part");
        let _ = std::fs::remove_file(&part);
        identity.write_new(&part).map_err(|error| cannot(&error))?;
        std::fs::rename(&part, path).map_err(|error| cannot(&error))?;
    }
    current(&identity, settings.valid_for / 2)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_kept_certificate_outlives_its_listener_and_is_replaced_at_half_its_life() {
        let folder = std::env::temp_dir().join(format!("cabuya-made-{}", std::process::id()));
        let path = folder.join("made.pem");
        let mut settings = MadeSettings {
            keep: Some(path.clone()),
            ..MadeSettings::default()
        };
        let first = Made::new(settings.clone(), Told::default()).unwrap();
        let again = Made::new(settings.clone(), Told::default()).unwrap();
        assert_eq!(first.hash(), again.hash());

        settings.valid_for = Duration::ZERO;
        let heard = Arc::new(Mutex::new(Vec::new()));
        let hears = Arc::clone(&heard);
        let old = Made::new(
            settings,
            Told::new(move |event| hears.lock().unwrap().push(format!("{event:?}"))),
        )
        .unwrap();
        let before = old.hash();
        assert_ne!(before, first.hash());
        old.config();
        assert_ne!(old.hash(), before);
        assert!(heard.lock().unwrap()[0].contains(&old.hash()));
        std::fs::remove_file(&path).unwrap();
        std::fs::remove_dir(&folder).unwrap();
    }
}
