//! A channel to a program started here. The program is this file again, so it has no test harness writing to the same stream.
#![allow(clippy::std_instead_of_core, clippy::std_instead_of_alloc)]

use std::time::{Duration, Instant};

use cabuya::address::{
    Address, Carrier, Carriers, ChannelLimits, OpenError, Opening, open, own_streams,
};
use coqui_transport::Channel;

const WAIT: Duration = Duration::from_secs(20);

fn main() {
    if std::env::args().nth(1).as_deref() == Some("answer") {
        let word = std::env::args().nth(2).unwrap();
        let channel = own_streams(&ChannelLimits::default()).unwrap();
        while let Ok(Some(asked)) = channel.receive(Some(WAIT)) {
            channel
                .send(&[&asked[..], word.as_bytes()].concat())
                .unwrap();
        }
        return;
    }
    a_program_is_started_only_when_that_is_taken();
    a_program_that_is_not_there_is_told();
    println!("test result: ok. 2 passed");
}

fn a_program_is_started_only_when_that_is_taken() {
    let program = std::env::current_exe().unwrap();
    let to = Address::parse(&format!(
        "stdio://'{}' answer ' two words'",
        program.display()
    ))
    .unwrap();
    let mut opening = Opening::default();
    assert_eq!(
        open(&to, &opening).map(|_| ()),
        Err(OpenError::NotTaken(Carrier::Stdio))
    );

    opening.carriers = Carriers::NONE.and(Carrier::Stdio);
    let channel = open(&to, &opening).unwrap();
    channel.send(b"back:").unwrap();
    assert_eq!(
        channel.receive(Some(WAIT)).unwrap().unwrap(),
        b"back: two words"
    );
    let begun = Instant::now();
    channel.close();
    assert!(begun.elapsed() < WAIT);
}

fn a_program_that_is_not_there_is_told() {
    let mut opening = Opening::default();
    opening.carriers = Carriers::NONE.and(Carrier::Stdio);
    let to = Address::parse("stdio://no-such-program-anywhere --password=hunter2").unwrap();
    let refused = open(&to, &opening).map(|_| ()).unwrap_err().to_string();
    assert!(!refused.contains("hunter2"), "{refused}");
}
