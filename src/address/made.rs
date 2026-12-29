//! The certificate a WebTransport listener makes for itself, for callers that hold to its hash.

use core::time::Duration;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Instant, SystemTime};

use coqui_peer::storage::{Access, Storage};
use coqui_peer_tls::{Identity, PeerError};
use zeroize::Zeroizing;

use super::listen::{ListenEvent, Told, server_config};

/// How a listener makes its own certificate. A caller holds to its hash, so the hash is told ([`ListenEvent`]) when it changes.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct MadeSettings {
    /// The storage it is kept in, with its key, and the name of its record there, so that a restart keeps the hash. Default none:
    /// another one at every start.
    pub keep: Option<(Arc<dyn Storage>, String)>,
    /// How long it is valid. When half of that is left it is replaced, one that was kept too. Default 13 days: a browser takes one by its hash for at most 14.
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
    identity: Identity,
    /// Half a life from when this process took it: a clock that was set back does not make it last longer.
    renew_at: Instant,
}

impl Current {
    fn new(identity: Identity, settings: &MadeSettings) -> Result<Self, String> {
        Ok(Self {
            config: server_config(&identity)?,
            identity,
            renew_at: Instant::now() + settings.valid_for / 2,
        })
    }

    fn is_due(&self, settings: &MadeSettings) -> bool {
        Instant::now() >= self.renew_at || self.identity.renew_before(settings.valid_for / 2)
    }

    fn hash(&self) -> String {
        self.identity.fingerprint().to_string()
    }
}

impl Made {
    pub(super) fn new(settings: MadeSettings, told: Told) -> Result<Self, String> {
        let current = match kept(&settings)? {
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
        if !current.is_due(&self.settings) {
            return Arc::clone(&current.config);
        }
        let event = match make(&self.settings) {
            Ok(made) => {
                *current = made;
                ListenEvent::CertificateRenewed(current.hash())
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
            .hash()
    }
}

/// The certificate in the storage, while more than half its life is left by its own dates; `None` for a record that is no certificate.
fn kept(settings: &MadeSettings) -> Result<Option<Current>, String> {
    let Some((storage, name)) = &settings.keep else {
        return Ok(None);
    };
    match Identity::read(storage, name) {
        Ok(Some(identity)) if !identity.renew_before(settings.valid_for / 2) => {
            Ok(Current::new(identity, settings).ok())
        }
        // Nobody knows what the record holds, so it is not written over.
        Err(PeerError::Io(error)) => {
            Err(format!("{name}: the certificate cannot be read: {error}"))
        }
        _ => Ok(None),
    }
}

fn make(settings: &MadeSettings) -> Result<Current, String> {
    let cannot = |error| format!("a certificate cannot be made: {error}");
    let identity = Identity::builder()
        .not_before(SystemTime::now() - settings.backdate)
        .valid_for(settings.valid_for + settings.backdate)
        .generate()
        .map_err(cannot)?;
    if let Some((storage, name)) = &settings.keep {
        let record = Zeroizing::new(identity.to_pem().map_err(cannot)?);
        storage
            .replace(name, record.as_bytes(), Access::OwnerOnly)
            .map_err(|error| format!("{name}: the certificate cannot be kept: {error}"))?;
    }
    Current::new(identity, settings)
}

#[cfg(test)]
mod tests {
    use std::io;
    use std::sync::atomic::{AtomicBool, Ordering};

    use coqui_peer::storage::Memory;

    use super::*;

    const NAME: &str = "certificate.pem";
    const DAY: Duration = Duration::from_secs(24 * 3600);

    fn kept_in(storage: impl Storage + 'static) -> MadeSettings {
        MadeSettings {
            keep: Some((Arc::new(storage), NAME.to_owned())),
            ..MadeSettings::default()
        }
    }

    /// Writes a certificate that `settings` would have made `age` ago, and answers its hash.
    fn made_before(storage: &Memory, settings: &MadeSettings, age: Duration) -> String {
        let identity = Identity::builder()
            .not_before(SystemTime::now() - age - settings.backdate)
            .valid_for(settings.valid_for + settings.backdate)
            .generate()
            .unwrap();
        let pem = identity.to_pem().unwrap();
        storage
            .replace(NAME, pem.as_bytes(), Access::OwnerOnly)
            .unwrap();
        identity.fingerprint().to_string()
    }

    fn hash_in(storage: &Memory) -> String {
        let identity = Identity::read(storage, NAME).unwrap().unwrap();
        identity.fingerprint().to_string()
    }

    /// What a listener was told, as text.
    fn hearing() -> (Told, Arc<Mutex<Vec<String>>>) {
        let heard = Arc::new(Mutex::new(Vec::new()));
        let hears = Arc::clone(&heard);
        let told = Told::new(move |event| hears.lock().unwrap().push(format!("{event:?}")));
        (told, heard)
    }

    /// A storage that fails while it is locked, and counts nothing else.
    #[derive(Default, Clone)]
    struct Locking(Memory, Arc<AtomicBool>);

    impl Locking {
        fn open(&self) -> io::Result<&Memory> {
            if self.1.load(Ordering::SeqCst) {
                return Err(io::Error::other("the key store is locked"));
            }
            Ok(&self.0)
        }
    }

    impl Storage for Locking {
        fn read(&self, name: &str) -> io::Result<Option<Zeroizing<Vec<u8>>>> {
            self.open()?.read(name)
        }
        fn create(&self, name: &str, contents: &[u8], access: Access) -> io::Result<bool> {
            self.open()?.create(name, contents, access)
        }
        fn replace(&self, name: &str, contents: &[u8], access: Access) -> io::Result<()> {
            assert_eq!(access, Access::OwnerOnly);
            self.open()?.replace(name, contents, access)
        }
        fn take(&self, name: &str) -> io::Result<Option<Zeroizing<Vec<u8>>>> {
            self.open()?.take(name)
        }
        fn list(&self, section: &str) -> io::Result<Vec<String>> {
            self.open()?.list(section)
        }
    }

    #[test]
    fn a_kept_certificate_outlives_its_listener() {
        let records = Memory::default();
        let first = Made::new(kept_in(records.clone()), Told::default()).unwrap();
        let again = Made::new(kept_in(records.clone()), Told::default()).unwrap();
        assert_eq!(first.hash(), again.hash());
        assert_eq!(first.hash(), hash_in(&records));
        let alone = Made::new(MadeSettings::default(), Told::default()).unwrap();
        assert_ne!(alone.hash(), first.hash());
    }

    /// The record was written this moment in both cases: only the certificate says how old it is.
    #[test]
    fn its_age_is_the_certificates_own() {
        let records = Memory::default();
        let mut settings = kept_in(records.clone());
        // Longer than what is left of a life: were it counted as life, neither case would come out as it does.
        settings.backdate = 10 * DAY;
        let half = settings.valid_for / 2;

        let young = made_before(&records, &settings, half - DAY / 24);
        let made = Made::new(settings.clone(), Told::default()).unwrap();
        assert_eq!(made.hash(), young);
        made.config();
        assert_eq!(made.hash(), young);

        let old = made_before(&records, &settings, half + DAY / 24);
        let made = Made::new(settings, Told::default()).unwrap();
        assert_ne!(made.hash(), old);
        assert_eq!(made.hash(), hash_in(&records));
    }

    #[test]
    fn a_clock_that_was_set_back_does_not_make_it_last_longer() {
        let records = Memory::default();
        let settings = kept_in(records.clone());
        let ahead = Identity::builder()
            .not_before(SystemTime::now() + 100 * DAY)
            .valid_for(settings.valid_for)
            .generate()
            .unwrap();
        let pem = ahead.to_pem().unwrap();
        records
            .replace(NAME, pem.as_bytes(), Access::OwnerOnly)
            .unwrap();
        let made = Made::new(settings.clone(), Told::default()).unwrap();
        assert_eq!(made.hash(), ahead.fingerprint().to_string());
        let renew_at = made.current.lock().unwrap().renew_at;
        assert!(renew_at <= Instant::now() + settings.valid_for / 2);
        made.current.lock().unwrap().renew_at = Instant::now();
        made.config();
        assert_ne!(made.hash(), ahead.fingerprint().to_string());
    }

    #[test]
    fn it_is_replaced_at_half_its_life_and_the_new_hash_is_told() {
        let records = Memory::default();
        let mut settings = kept_in(records.clone());
        settings.valid_for = Duration::ZERO;
        let (told, heard) = hearing();
        let made = Made::new(settings, told).unwrap();
        let before = made.hash();
        made.config();
        assert_ne!(made.hash(), before);
        assert_eq!(made.hash(), hash_in(&records));
        assert_eq!(
            *heard.lock().unwrap(),
            [format!("CertificateRenewed({:?})", made.hash())]
        );
    }

    #[test]
    fn a_record_that_is_no_certificate_is_made_anew() {
        for record in [&b"not a certificate"[..], b"", &[0xff, 0xfe]] {
            let records = Memory::default();
            records.replace(NAME, record, Access::OwnerOnly).unwrap();
            let made = Made::new(kept_in(records.clone()), Told::default()).unwrap();
            assert_eq!(made.hash(), hash_in(&records));
        }
    }

    #[test]
    fn a_storage_that_fails_says_so_and_loses_nothing() {
        let storage = Locking::default();
        let settings = kept_in(storage.clone());
        let old = made_before(&storage.0, &settings, settings.valid_for / 4);
        let (told, heard) = hearing();
        let made = Made::new(settings.clone(), told).unwrap();

        storage.1.store(true, Ordering::SeqCst);
        let Err(why) = Made::new(settings, Told::default()) else {
            panic!("a locked storage gave a certificate");
        };
        assert_eq!(
            why,
            "certificate.pem: the certificate cannot be read: the key store is locked"
        );

        made.current.lock().unwrap().renew_at = Instant::now();
        made.config();
        assert_eq!(made.hash(), old);
        assert_eq!(hash_in(&storage.0), old);
        let said = heard.lock().unwrap().join(" ");
        assert!(
            said.starts_with("CertificateNotMade") && said.contains("the key store is locked"),
            "{said}"
        );

        storage.1.store(false, Ordering::SeqCst);
        made.config();
        assert_ne!(made.hash(), old);
        assert_eq!(made.hash(), hash_in(&storage.0));
    }

    #[test]
    fn debug_shows_no_key() {
        let records = Memory::default();
        let made = Made::new(kept_in(records.clone()), Told::default()).unwrap();
        let record = records.read(NAME).unwrap().unwrap();
        let text = core::str::from_utf8(&record).unwrap();
        let key = text.split("PRIVATE KEY-----").nth(1).unwrap();
        let shown = format!("{:?} {made:?}", made.settings);
        assert!(shown.contains(NAME));
        for line in key.lines().filter(|line| line.len() > 20) {
            assert!(!shown.contains(line));
        }
    }
}
