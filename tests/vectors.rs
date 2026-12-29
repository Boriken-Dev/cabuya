//! The frame vectors are the wire: this crate decodes every valid vector to a frame that encodes back to its bytes, and
//! refuses every invalid one. So does the pinned `agentic-peer`, which speaks the same wire, for the frames it has: it was
//! built before `takes` (8) and `packed` (9).
#![allow(clippy::std_instead_of_core, clippy::std_instead_of_alloc)]

const VECTORS: &str = include_str!("../vectors/mux.json");

fn hex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&text[at..at + 2], 16).unwrap())
        .collect()
}

fn vectors(key: &str) -> Vec<(String, Vec<u8>)> {
    let document: serde_json::Value = serde_json::from_str(VECTORS).unwrap();
    document[key]
        .as_array()
        .unwrap()
        .iter()
        .map(|vector| {
            (
                vector["name"].as_str().unwrap().to_owned(),
                hex(vector["hex"].as_str().unwrap()),
            )
        })
        .collect()
}

/// The first kind the pinned `agentic-peer` does not have.
const TAKES: u8 = 8;

#[test]
fn every_valid_vector_round_trips_in_this_crate_and_in_agentic_peer() {
    let valid = vectors("frames");
    assert!(!valid.is_empty());
    for (name, bytes) in &valid {
        let ours = cabuya::mux::Frame::decode(bytes).unwrap_or_else(|| panic!("{name}"));
        assert_eq!(&ours.encode(), bytes, "{name}");
        if bytes[0] >= TAKES {
            assert!(agentic_peer::mux::Frame::decode(bytes).is_none(), "{name}");
            continue;
        }
        let theirs = agentic_peer::mux::Frame::decode(bytes).unwrap_or_else(|| panic!("{name}"));
        assert_eq!(&theirs.encode(), bytes, "{name}");
    }
}

#[test]
fn every_invalid_vector_is_refused_by_both() {
    let invalid = vectors("invalid");
    assert!(!invalid.is_empty());
    for (name, bytes) in &invalid {
        assert!(cabuya::mux::Frame::decode(bytes).is_none(), "{name}");
        assert!(agentic_peer::mux::Frame::decode(bytes).is_none(), "{name}");
    }
}

/// With `CABUYA_SOURCE_VECTORS` naming the other library's `vectors/mux.json`, every frame in it, valid or invalid, is here
/// too, with the same bytes: this file only adds to it.
#[test]
fn the_other_librarys_vectors_are_all_here() {
    let Some(path) = std::env::var_os("CABUYA_SOURCE_VECTORS") else {
        eprintln!("SKIPPED: CABUYA_SOURCE_VECTORS names no file");
        return;
    };
    let theirs: serde_json::Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    for key in ["frames", "invalid"] {
        let ours = vectors(key);
        for vector in theirs[key].as_array().unwrap() {
            let bytes = hex(vector["hex"].as_str().unwrap());
            assert!(ours.iter().any(|(_, held)| *held == bytes), "{vector}");
        }
    }
}
