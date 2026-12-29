//! Which certificate the other end of a `wss` or `webtransport` address may present, and why one was refused.

use core::fmt;
use core::time::Duration;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError};

use coqui_peer::PeerId;
use coqui_peer_tls::{ClientBuilder, PeerServerVerifier, Pins, Policy, Roots, ServerAuth, Trust};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{CertificateError, DigitallySignedStruct, SignatureScheme};

/// Which certificates are accepted. The link's own proof says who the peer is; this decides only whether the carrier's handshake
/// succeeds.
///
/// With nothing set the system's roots decide. Files of roots replace the system's; a pin accepts the certificate it names, whatever
/// that one's name and issuer. With both, either will do.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct ServerTrust {
    /// PEM files whose certificates are the trusted roots, instead of the system's.
    pub roots: Vec<PathBuf>,
    /// The certificates trusted as they are, by the SHA-256 of each.
    pub pins: Vec<PeerId>,
    /// How far a certificate's dates may be off this machine's clock and still count. Default zero, and then a certificate made just
    /// now on a machine whose clock is ahead is refused until this one gets there.
    pub clock_skew: Duration,
}

impl ServerTrust {
    /// Adds a pin written `sha256:` and 64 hex digits, as [`Listener::certificate_hash`](super::Listener::certificate_hash) gives it.
    ///
    /// # Errors
    ///
    /// [`PinError`] for anything else.
    pub fn pin(&mut self, text: &str) -> Result<(), PinError> {
        let pin = text
            .trim()
            .parse::<PeerId>()
            .ok()
            .filter(|pin| pin.to_string().starts_with("sha256:"))
            .ok_or(PinError)?;
        self.pins.push(pin);
        Ok(())
    }

    pub(super) fn config(&self, refusals: &Refusals) -> Result<Arc<rustls::ClientConfig>, String> {
        let roots = if self.roots.is_empty() {
            Roots::platform()
        } else {
            let mut bundle = String::new();
            for path in &self.roots {
                bundle.push_str(
                    &std::fs::read_to_string(path)
                        .map_err(|error| format!("{}: {error}", path.display()))?,
                );
                bundle.push('\n');
            }
            Roots::bundle_pem(bundle)
        };
        let pins = || Pins::fixed(self.pins.iter().copied());
        let trust = match (self.pins.is_empty(), self.roots.is_empty()) {
            (true, _) => Trust::Roots(roots),
            (false, true) => Trust::Pinned(pins()),
            (false, false) => Trust::PinnedOrRoots {
                pins: pins(),
                roots,
            },
        };
        let checked = Checked {
            inner: PeerServerVerifier::new(&trust, &Policy::default())
                .map_err(|error| error.to_string())?,
            skew: self.clock_skew,
            refusals: refusals.clone(),
        };
        ClientBuilder::new()
            .server(ServerAuth::Verifier(Arc::new(checked)))
            .build()
            .map(|built| Arc::new(built.config))
            .map_err(|error| error.to_string())
    }
}

/// The text is not `sha256:` and 64 hex digits. It is not quoted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct PinError;

impl fmt::Display for PinError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a certificate's hash is written `sha256:` and 64 hex digits")
    }
}

impl core::error::Error for PinError {}

/// Why the last certificate of one opening was refused.
#[derive(Debug, Clone, Default)]
pub(super) struct Refusals(Arc<Mutex<Option<String>>>);

impl Refusals {
    pub(super) fn last(&self) -> Option<String> {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn record(&self, why: String) {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner) = Some(why);
    }
}

/// Verifies as `inner` does, but judges a certificate that is not valid yet, or no longer, at the time `skew` off.
#[derive(Debug)]
struct Checked {
    inner: Arc<dyn ServerCertVerifier>,
    skew: Duration,
    refusals: Refusals,
}

impl ServerCertVerifier for Checked {
    fn verify_server_cert(
        &self,
        certificate: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let check = |at: UnixTime| {
            self.inner
                .verify_server_cert(certificate, intermediates, name, ocsp_response, at)
        };
        let error = match check(now) {
            Ok(verified) => return Ok(verified),
            Err(error) => error,
        };
        let moved = match dates(&error) {
            Some(Dates::Early(_)) => Some(now.as_secs().saturating_add(self.skew.as_secs())),
            Some(Dates::Late(_)) => Some(now.as_secs().saturating_sub(self.skew.as_secs())),
            None => None,
        };
        if let Some(at) = moved.filter(|_| !self.skew.is_zero())
            && let Ok(verified) = check(UnixTime::since_unix_epoch(Duration::from_secs(at)))
        {
            return Ok(verified);
        }
        self.refusals
            .record(refusal(&error, certificate.as_ref(), now.as_secs()));
        Err(error)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signed: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner
            .verify_tls12_signature(message, certificate, signed)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signed: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner
            .verify_tls13_signature(message, certificate, signed)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }

    fn requires_raw_public_keys(&self) -> bool {
        self.inner.requires_raw_public_keys()
    }
}

/// A refusal over dates, with the date in seconds since the epoch when the verifier told it.
enum Dates {
    Early(Option<u64>),
    Late(Option<u64>),
}

fn dates(error: &rustls::Error) -> Option<Dates> {
    let rustls::Error::InvalidCertificate(error) = error else {
        return None;
    };
    Some(match error {
        CertificateError::NotValidYet => Dates::Early(None),
        CertificateError::NotValidYetContext { not_before, .. } => {
            Dates::Early(Some(not_before.as_secs()))
        }
        CertificateError::Expired => Dates::Late(None),
        CertificateError::ExpiredContext { not_after, .. } => {
            Dates::Late(Some(not_after.as_secs()))
        }
        _ => return None,
    })
}

/// Names the certificate by its hash, so that a pin taken from another one shows.
fn refusal(error: &rustls::Error, certificate: &[u8], now: u64) -> String {
    let hash = PeerId::of(certificate);
    match dates(error) {
        Some(Dates::Early(from)) => format!(
            "the certificate {hash} is not valid yet{}: set the clock, wait, or allow for clocks that differ",
            from.map_or_else(String::new, |from| {
                format!(
                    ", for another {} s by this machine's clock",
                    from.saturating_sub(now)
                )
            })
        ),
        Some(Dates::Late(until)) => format!(
            "the certificate {hash} has expired{}: it has to be renewed, unless this machine's clock is ahead",
            until.map_or_else(String::new, |until| {
                format!(
                    ", {} s ago by this machine's clock",
                    now.saturating_sub(until)
                )
            })
        ),
        None => format!("the certificate {hash} is not trusted ({error})"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_pin_is_a_sha256_and_its_error_quotes_nothing() {
        let mut trust = ServerTrust::default();
        let hash = PeerId::of(b"certificate").to_string();
        trust.pin(&format!(" {hash}\n")).unwrap();
        assert_eq!(trust.pins, [hash.parse().unwrap()]);
        for wrong in ["", "sha256:12", "md5:00", "my-password"] {
            let error = trust.pin(wrong).unwrap_err().to_string();
            assert!(wrong.is_empty() || !error.contains(wrong), "{error}");
        }
    }

    #[test]
    fn a_refusal_over_dates_says_by_how_much() {
        let early = rustls::Error::InvalidCertificate(CertificateError::NotValidYetContext {
            time: UnixTime::since_unix_epoch(Duration::from_secs(1000)),
            not_before: UnixTime::since_unix_epoch(Duration::from_secs(1030)),
        });
        let said = refusal(&early, b"certificate", 1000);
        assert!(said.contains("another 30 s"), "{said}");
        assert!(said.contains(&PeerId::of(b"certificate").to_string()));
        let late = rustls::Error::InvalidCertificate(CertificateError::Expired);
        assert!(refusal(&late, b"certificate", 1000).contains("has expired:"));
    }
}
