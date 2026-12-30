//! This crate against the JavaScript package, over a child's standard streams: questions each way through both call
//! layers, plain and packed.
#![allow(clippy::std_instead_of_core, clippy::std_instead_of_alloc)]

mod common;

use std::io::{Read, Write};
use std::path::Path;
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::Mutex;
#[cfg(feature = "pack")]
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, channel};
use std::thread;
use std::time::Duration;

use cabuya::ask::{Answerer, Limits, ask};
use coqui_transport::{Channel, Failure};

const WAIT: Option<Duration> = Some(Duration::from_secs(20));

/// A child's standard streams as a link: each message is a little-endian `u32` length, then its bytes.
struct Streams {
    input: Mutex<ChildStdin>,
    output: Mutex<Receiver<Vec<u8>>>,
}

impl Channel for Streams {
    fn send(&self, message: &[u8]) -> Result<(), Failure> {
        let mut framed = u32::try_from(message.len()).unwrap().to_le_bytes().to_vec();
        framed.extend_from_slice(message);
        let mut input = self.input.lock().unwrap();
        input
            .write_all(&framed)
            .and_then(|()| input.flush())
            .map_err(|_| Failure::PathLost)
    }

    fn receive(&self, timeout: Option<Duration>) -> Result<Option<Vec<u8>>, Failure> {
        let output = self.output.lock().unwrap();
        match output.recv_timeout(timeout.unwrap_or(Duration::from_secs(20))) {
            Ok(message) => Ok(Some(message)),
            Err(RecvTimeoutError::Disconnected) => Ok(None),
            Err(RecvTimeoutError::Timeout) => Err(Failure::Timeout),
        }
    }

    fn close(&self) {}
}

/// A script of this folder under Node, with its standard streams as a link, and the thread reading them. `None`, having said
/// so, where there is no Node.
fn javascript(script: &str) -> Option<(Child, Streams, thread::JoinHandle<()>)> {
    let Some(node) = common::node() else {
        eprintln!("SKIPPED: needs Node 22 or later, on the path or named by CABUYA_TEST_NODE");
        return None;
    };
    let mut node = Command::new(node)
        .arg(
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("tests")
                .join(script),
        )
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdout = node.stdout.take().unwrap();
    let (messages, output) = channel();
    let reader = thread::spawn(move || {
        let mut length = [0; 4];
        while stdout.read_exact(&mut length).is_ok() {
            let mut message = vec![0; u32::from_le_bytes(length) as usize];
            if stdout.read_exact(&mut message).is_err() || messages.send(message).is_err() {
                return;
            }
        }
    });
    let link = Streams {
        input: Mutex::new(node.stdin.take().unwrap()),
        output: Mutex::new(output),
    };
    Some((node, link, reader))
}

#[test]
fn a_question_is_asked_and_answered_each_way_with_javascript() {
    let _deadline = common::within(90);
    let Some((mut node, link, reader)) = javascript("asked_and_answered.mjs") else {
        return;
    };
    let limits = cabuya::mux::Limits::default();
    cabuya::mux::Mux::run(&link, cabuya::mux::Side::Dialed, limits, None, |mux| {
        let call = Limits::default();
        let answer = ask(mux, "js/1", b"", b"from rust", call).unwrap();
        assert_eq!(
            answer.read_all().unwrap(),
            [b"javascript heard".to_vec(), b"from rust".to_vec()]
        );

        let incoming = mux
            .accept(WAIT)
            .unwrap()
            .expect("a question from the child");
        assert_eq!(incoming.protocol, "rust/1");
        assert_eq!(incoming.metadata, b"meta");
        let (question, mut reply) = Answerer::read(&incoming.stream, call).unwrap();
        assert_eq!(question, b"from javascript");
        reply.send(b"rust heard").unwrap();
        reply.send(&question).unwrap();
        reply.finish().unwrap();
        // The child leaves once it has read the whole answer.
        assert!(node.wait().unwrap().success());
    });
    reader.join().unwrap();
}

/// A link that counts the bytes of the messages it carries, each way.
#[cfg(feature = "pack")]
struct Carried {
    link: Streams,
    sent: AtomicUsize,
    received: AtomicUsize,
}

#[cfg(feature = "pack")]
impl Channel for Carried {
    fn send(&self, message: &[u8]) -> Result<(), Failure> {
        self.sent.fetch_add(message.len(), Ordering::Relaxed);
        self.link.send(message)
    }

    fn receive(&self, timeout: Option<Duration>) -> Result<Option<Vec<u8>>, Failure> {
        let message = self.link.receive(timeout)?;
        let length = message.as_ref().map_or(0, Vec::len);
        self.received.fetch_add(length, Ordering::Relaxed);
        Ok(message)
    }

    fn close(&self) {}
}

#[cfg(feature = "pack")]
#[test]
fn packed_messages_cross_to_javascript_and_back() {
    let _deadline = common::within(90);
    let Some((mut node, link, reader)) = javascript("packed_both_ways.mjs") else {
        return;
    };
    let link = Carried {
        link,
        sent: AtomicUsize::new(0),
        received: AtomicUsize::new(0),
    };
    let list: Vec<u8> = (0..4000)
        .flat_map(|id| format!("{{\"id\":{id},\"name\":\"entry {id}\"}},").into_bytes())
        .collect();
    let mut limits = cabuya::mux::Limits::default();
    limits.max_frame = 1024;
    let mut call = Limits::default();
    call.pack_from = Some(100);
    cabuya::mux::Mux::run(&link, cabuya::mux::Side::Dialed, limits, None, |mux| {
        for (protocol, asked) in [("rust/1", &b"the list"[..]), ("rust/2", &list)] {
            let incoming = mux
                .accept(WAIT)
                .unwrap()
                .expect("a question from the child");
            assert_eq!(incoming.protocol, protocol);
            let (question, mut reply) = Answerer::read(&incoming.stream, call).unwrap();
            assert_eq!(question, asked);
            reply.send(&list).unwrap();
            reply.finish().unwrap();
        }
        let answer = ask(mux, "js/1", b"", &list, call).unwrap();
        assert_eq!(answer.read_all().unwrap(), std::slice::from_ref(&list));
        assert!(node.wait().unwrap().success());
    });
    reader.join().unwrap();
    // Three copies of the list left and two came, each way in fewer bytes than one plain copy.
    let (sent, received) = (link.sent.into_inner(), link.received.into_inner());
    assert!(sent < list.len(), "{sent} sent for three of {}", list.len());
    assert!(
        received < list.len(),
        "{received} received for two of {}",
        list.len()
    );
}
