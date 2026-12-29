//! An identity in the application's storage: read, created once and never replaced, one for all who open it together, of one method,
//! and with the storage's own error where the storage fails.
#![allow(clippy::std_instead_of_core, clippy::std_instead_of_alloc)]

use std::io;
use std::sync::{Barrier, Mutex};
use std::thread;

use cabuya::Error;
use cabuya::auth::{Identity, Method};
use coqui_peer::storage::{Access, Memory, Storage};
use zeroize::Zeroizing;

const NAME: &str = "identity";

/// Hands every call on, keeps what access a record was created with, and fails when told to.
#[derive(Default)]
struct Watched {
    records: Memory,
    created: Mutex<Vec<Access>>,
    fail_reads: bool,
    fail_creates: bool,
}

fn locked() -> io::Error {
    io::Error::new(io::ErrorKind::ResourceBusy, "the key store is locked")
}

impl Storage for Watched {
    fn read(&self, name: &str) -> io::Result<Option<Zeroizing<Vec<u8>>>> {
        if self.fail_reads {
            return Err(locked());
        }
        self.records.read(name)
    }
    fn create(&self, name: &str, contents: &[u8], access: Access) -> io::Result<bool> {
        if self.fail_creates {
            return Err(locked());
        }
        self.created.lock().unwrap().push(access);
        self.records.create(name, contents, access)
    }
    fn replace(&self, _: &str, _: &[u8], _: Access) -> io::Result<()> {
        panic!("an identity is never replaced")
    }
    fn take(&self, _: &str) -> io::Result<Option<Zeroizing<Vec<u8>>>> {
        panic!("an identity is never taken")
    }
    fn list(&self, section: &str) -> io::Result<Vec<String>> {
        self.records.list(section)
    }
}

fn other(method: Method) -> Method {
    Method::ALL.into_iter().find(|m| *m != method).unwrap()
}

#[test]
fn reading_finds_what_was_created_and_never_makes_one() {
    for method in Method::ALL {
        let storage = Watched::default();
        assert!(Identity::read(&storage, NAME).unwrap().is_none());
        assert!(storage.records.read(NAME).unwrap().is_none());

        let identity = Identity::generate(method).unwrap();
        assert!(identity.create(&storage, NAME).unwrap());
        let read = Identity::read(&storage, NAME).unwrap().unwrap();
        assert_eq!(
            (read.method(), read.peer_id()),
            (method, identity.peer_id())
        );
        assert_eq!(Method::of_key(&read.key_material()), Some(method));
        assert_eq!(*storage.created.lock().unwrap(), [Access::OwnerOnly]);
    }
}

#[test]
fn the_record_is_the_one_the_methods_own_crate_keeps() {
    let storage = Memory::default();
    let noise = coqui_peer_noise::Identity::generate().unwrap();
    let webcrypto = coqui_peer_webcrypto::Identity::generate().unwrap();
    assert!(noise.create(&storage, "noise").unwrap());
    assert!(webcrypto.create(&storage, "webcrypto").unwrap());
    for (name, identity) in [
        ("noise", Identity::from(noise)),
        ("webcrypto", webcrypto.into()),
    ] {
        let read = Identity::read(&storage, name).unwrap().unwrap();
        assert_eq!(read.peer_id(), identity.peer_id());
        assert!(identity.create(&storage, "again").unwrap());
        assert_eq!(storage.take("again").unwrap(), storage.read(name).unwrap());
    }
}

#[test]
fn a_record_that_is_there_is_not_replaced_and_is_not_an_error() {
    let storage: &dyn Storage = &Watched::default();
    let first = Identity::generate(Method::Noise).unwrap();
    assert!(first.create(storage, NAME).unwrap());
    let before = storage.read(NAME).unwrap();
    for method in Method::ALL {
        let identity = Identity::generate(method).unwrap();
        assert!(!identity.create(storage, NAME).unwrap());
    }
    assert_eq!(storage.read(NAME).unwrap(), before);
}

#[test]
fn opening_makes_an_identity_once_and_never_one_for_the_other_method() {
    for method in Method::ALL {
        let storage = Watched::default();
        let made = Identity::open_or_create(&storage, "keys/identity", method).unwrap();
        assert_eq!(made.method(), method);
        let again = Identity::open_or_create(&storage, "keys/identity", method).unwrap();
        assert_eq!(again.peer_id(), made.peer_id());

        let before = storage.read("keys/identity").unwrap();
        let other = other(method);
        let Err(Error::Identity(why)) = Identity::open_or_create(&storage, "keys/identity", other)
        else {
            panic!("a {method} key served {other}");
        };
        assert!(
            why.contains(&format!("proves by {method}, not {other}")),
            "{why}"
        );
        assert_eq!(storage.read("keys/identity").unwrap(), before);
        assert_eq!(*storage.created.lock().unwrap(), [Access::OwnerOnly]);
    }
}

#[test]
fn concurrent_callers_open_one_identity() {
    const CALLERS: usize = 8;
    let storage = Memory::default();
    let together = Barrier::new(CALLERS);
    let ids: Vec<_> = thread::scope(|scope| {
        let callers: Vec<_> = (0..CALLERS)
            .map(|_| {
                scope.spawn(|| {
                    together.wait();
                    Identity::open_or_create(&storage, NAME, Method::Noise)
                        .unwrap()
                        .peer_id()
                })
            })
            .collect();
        callers
            .into_iter()
            .map(|caller| caller.join().unwrap())
            .collect()
    });
    let kept = Identity::read(&storage, NAME).unwrap().unwrap().peer_id();
    assert_eq!(ids, [kept; CALLERS]);
}

#[test]
fn a_storages_error_reaches_the_caller_unchanged() {
    let reads = Watched {
        fail_reads: true,
        ..Watched::default()
    };
    let creates = Watched {
        fail_creates: true,
        ..Watched::default()
    };
    for method in Method::ALL {
        for error in [
            Identity::read(&reads, NAME).unwrap_err(),
            Identity::open_or_create(&reads, NAME, method).unwrap_err(),
            Identity::open_or_create(&creates, NAME, method).unwrap_err(),
            Identity::generate(method)
                .unwrap()
                .create(&creates, NAME)
                .unwrap_err(),
        ] {
            assert!(
                error.to_string().ends_with("the key store is locked"),
                "{error}"
            );
            let Error::Io(error) = error else {
                panic!("not the storage's error: {error:?}")
            };
            assert_eq!(error.kind(), io::ErrorKind::ResourceBusy);
            assert_eq!(error.to_string(), "the key store is locked");
        }
    }
}

#[test]
fn a_record_of_neither_method_is_refused_unquoted_and_left_as_it_is() {
    let armored = |body: &str| {
        let label = "PRIVATE KEY";
        format!("-----BEGIN {label}-----\n{body}\n-----END {label}-----\n").into_bytes()
    };
    let records = [
        b"".to_vec(),
        b"quoted secret".to_vec(),
        b"\xff\xfequoted secret".to_vec(),
        armored("quoted secret"),
        armored("QUOTEDSECRET"),
    ];
    for record in records {
        let storage = Memory::default();
        assert!(storage.create(NAME, &record, Access::OwnerOnly).unwrap());
        for refused in [
            Identity::read(&storage, NAME).map(drop),
            Identity::open_or_create(&storage, NAME, Method::Noise).map(drop),
            Identity::open_or_create(&storage, NAME, Method::WebCrypto).map(drop),
        ] {
            let Err(error @ Error::Identity(_)) = refused else {
                panic!("{refused:?}")
            };
            let shown = format!("{error} {error:?}").to_lowercase();
            assert!(!shown.contains("quoted"), "{shown}");
        }
        assert_eq!(storage.read(NAME).unwrap().unwrap()[..], record[..]);
    }
}

#[test]
fn an_identity_with_no_private_key_creates_no_record() {
    let storage = Memory::default();
    let public = *coqui_peer_noise::Identity::generate().unwrap().public_key();
    let identity: Identity = coqui_peer_noise::Identity::from_public_key(&public)
        .unwrap()
        .into();
    assert!(matches!(
        identity.create(&storage, NAME),
        Err(Error::Identity(_))
    ));
    assert!(storage.read(NAME).unwrap().is_none());
}
