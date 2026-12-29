//! Packing one message: its own length as a u32, little-endian, then the message in raw deflate (RFC 1951). Each message is
//! packed by itself, so nothing of one is in another's dictionary. Without the `pack` feature nothing is packed, and this side
//! never says it unpacks, so no packed message may reach it.

/// Whether this build can unpack, and so may say it takes packed messages.
pub(super) const UNPACKS: bool = cfg!(feature = "pack");

/// `message` as it crosses the link packed, or `None` when that would not make it smaller.
#[cfg(feature = "pack")]
pub(super) fn pack(message: &[u8]) -> Option<Vec<u8>> {
    let mut packed = u32::try_from(message.len()).ok()?.to_le_bytes().to_vec();
    // zlib's own default level, which a browser's and Dart's packers use too.
    packed.append(&mut miniz_oxide::deflate::compress_to_vec(message, 6));
    (packed.len() < message.len()).then_some(packed)
}

/// The message `packed` holds: its length, of 1 to `max` bytes, then one deflate stream with nothing after it that unpacks to
/// exactly that many. The buffer grows as bytes come out, never past the length and one byte, so what a small frame claims to
/// hold is not allocated for it.
///
/// # Errors
///
/// How many bytes had been unpacked when it was found to be anything else.
#[cfg(feature = "pack")]
pub(super) fn unpack(packed: &[u8], max: usize) -> Result<Vec<u8>, usize> {
    use miniz_oxide::inflate::TINFLStatus;
    use miniz_oxide::inflate::core::{DecompressorOxide, decompress, inflate_flags};

    let (length, deflate) = packed.split_first_chunk().ok_or(0_usize)?;
    let length = usize::try_from(u32::from_le_bytes(*length)).map_err(|_| 0_usize)?;
    if deflate.is_empty() || !(1..=max).contains(&length) {
        return Err(0);
    }
    // One byte of room past the length tells a stream of that size from a longer one.
    let most = length.saturating_add(1);
    let mut state = Box::<DecompressorOxide>::default();
    let mut message = vec![0; deflate.len().saturating_mul(4).max(1024).min(most)];
    let (mut read, mut written) = (0, 0);
    loop {
        let (status, took, made) = decompress(
            &mut state,
            &deflate[read..],
            &mut message,
            written,
            inflate_flags::TINFL_FLAG_USING_NON_WRAPPING_OUTPUT_BUF,
        );
        read += took;
        written += made;
        match status {
            TINFLStatus::Done if read == deflate.len() && written == length => {
                message.truncate(written);
                return Ok(message);
            }
            TINFLStatus::HasMoreOutput if message.len() < most => {
                message.resize(message.len().saturating_mul(2).min(most), 0);
            }
            _ => return Err(written),
        }
    }
}

#[cfg(not(feature = "pack"))]
pub(super) fn pack(_message: &[u8]) -> Option<Vec<u8>> {
    None
}

#[cfg(not(feature = "pack"))]
pub(super) fn unpack(_packed: &[u8], _max: usize) -> Result<Vec<u8>, usize> {
    Err(0)
}

#[cfg(all(test, feature = "pack"))]
mod tests {
    use super::*;

    /// A packed message that says it holds `length` bytes and whose deflate stream is `deflate`.
    fn saying(length: usize, deflate: &[u8]) -> Vec<u8> {
        let mut packed = u32::try_from(length).unwrap().to_le_bytes().to_vec();
        packed.extend_from_slice(deflate);
        packed
    }

    fn deflated(message: &[u8]) -> Vec<u8> {
        miniz_oxide::deflate::compress_to_vec(message, 6)
    }

    #[test]
    fn what_is_packed_unpacks_whole_up_to_the_limit_and_no_further() {
        // Sizes around the first buffer and around where it doubles.
        for size in [1, 2, 1023, 1024, 1025, 4096, 70_000] {
            let message: Vec<u8> = (0..size)
                .map(|at| u8::try_from(at / 7 % 5).unwrap())
                .collect();
            let packed = saying(size, &deflated(&message));
            assert_eq!(unpack(&packed, size), Ok(message.clone()), "{size}");
            assert_eq!(unpack(&packed, usize::MAX), Ok(message), "{size}");
            // Over the limit by what it says, so nothing of it is unpacked.
            assert_eq!(unpack(&packed, size - 1), Err(0), "{size}");
        }
    }

    #[test]
    fn a_length_that_is_not_the_streams_own_is_refused() {
        let stream = deflated(&b"hello ".repeat(100));
        assert!(unpack(&saying(600, &stream), 1000).is_ok());
        // Unpacking stops one byte past what was said.
        assert_eq!(unpack(&saying(599, &stream), 1000), Err(600));
        assert_eq!(unpack(&saying(10, &stream), 1000), Err(11));
        assert_eq!(unpack(&saying(601, &stream), 1000), Err(600));
        assert_eq!(unpack(&saying(0, &stream), 1000), Err(0));
        assert_eq!(unpack(&saying(1001, &stream), 1000), Err(0));
        // Fewer than five bytes, though the last says there is nothing to come.
        for short in 0..5 {
            assert_eq!(unpack(&saying(1, &[3])[..short], 1000), Err(0), "{short}");
        }
    }

    #[test]
    fn unpacking_stops_at_the_limit_and_leaves_the_rest_packed() {
        let bomb = deflated(&vec![0; 16 << 20]);
        assert!(bomb.len() < 20_000, "{}", bomb.len());
        let max = 64 * 1024;
        // No more than the length it claims and one byte were ever unpacked, of 16 MiB.
        assert_eq!(unpack(&saying(max, &bomb), max), Err(max + 1));
        assert_eq!(unpack(&saying(100, &bomb), max), Err(101));
        assert_eq!(unpack(&saying(16 << 20, &bomb), max), Err(0));
    }

    #[test]
    fn what_is_not_one_whole_deflate_stream_is_refused() {
        let whole = deflated(&b"hello ".repeat(100));
        for cut in 0..whole.len() {
            assert!(
                unpack(&saying(600, &whole[..cut]), 600).is_err(),
                "cut at {cut}"
            );
        }
        for after in [vec![0], vec![1, 2, 3], whole.clone()] {
            let mut trailed = whole.clone();
            trailed.extend_from_slice(&after);
            assert!(unpack(&saying(600, &trailed), 2000).is_err(), "{after:?}");
        }
        assert!(unpack(&saying(600, &[0xff; 8]), 600).is_err());
        // A whole stream of nothing under a length of one.
        assert!(unpack(&saying(1, &[3, 0]), 600).is_err());
    }

    #[test]
    fn a_message_is_packed_only_when_its_length_and_stream_are_shorter_than_it() {
        // A xorshift's bytes, which deflate cannot shorten.
        let mut word = 0x9e37_79b9_u32;
        let noise: Vec<u8> = (0..4096)
            .map(|_| {
                word ^= word << 13;
                word ^= word >> 17;
                word ^= word << 5;
                word.to_le_bytes()[0]
            })
            .collect();
        assert_eq!(pack(&noise), None);
        // Short runs, among them some whose stream is shorter than they are and not by four bytes.
        let mut by_the_length = 0;
        for size in 1..32 {
            let message = vec![7; size];
            let stream = deflated(&message).len();
            assert_eq!(pack(&message).is_some(), 4 + stream < size, "{size}");
            by_the_length += usize::from(stream < size && 4 + stream >= size);
        }
        assert!(by_the_length > 0);
        let packed = pack(&[7; 4096]).unwrap();
        assert!(packed.len() < 68);
        assert_eq!(packed[..4], 4096_u32.to_le_bytes());
    }
}
