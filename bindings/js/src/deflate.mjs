// Packing one message: its own length as a u32, little-endian, then the message in the platform's raw deflate (RFC 1951).
const FORMAT = 'deflate-raw';
/** The bytes of the length ahead of the deflate stream. */
const LENGTH = 4;
/**
 * How much a DecompressionStream is given at a time. Some unpack all of a write before any of it can be read, so this bounds
 * what is made past a message's length: deflate expands about a thousand times at most, so about 1 MiB.
 */
const PIECE = 1024;

function supported(name) {
  try {
    new globalThis[name](FORMAT);
    return true;
  } catch {
    return false;
  }
}

/** Whether this platform can pack. */
export const canPack = () => supported('CompressionStream');

/** Whether this platform can unpack. */
export const canUnpack = () => supported('DecompressionStream');

/**
 * What a compression stream makes of `bytes`, or null once it has made more than `max`. It is written `piece` bytes at a time,
 * each taken before the next is given.
 */
async function through(stream, bytes, max, piece) {
  const writer = stream.writable.getWriter();
  // Not awaited: a write ends only as the other side is read. A failure reaches the reader too.
  (async () => {
    for (let at = 0; at < bytes.length; at += piece) await writer.write(bytes.subarray(at, at + piece));
    await writer.close();
  })().catch(() => {});
  const reader = stream.readable.getReader();
  const parts = [];
  let size = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    size += value.length;
    if (size > max) {
      reader.cancel().catch(() => {});
      return null;
    }
    parts.push(value);
  }
  const whole = new Uint8Array(size);
  let at = 0;
  for (const part of parts) {
    whole.set(part, at);
    at += part.length;
  }
  return whole;
}

/** `message`, which is not empty, as it crosses the link packed. That may be longer than it was. */
export async function deflate(message) {
  const stream = await through(new CompressionStream(FORMAT), message, Infinity, message.length);
  const packed = new Uint8Array(LENGTH + stream.length);
  new DataView(packed.buffer).setUint32(0, message.length, true);
  packed.set(stream, LENGTH);
  return packed;
}

/** The message `packed` holds, of exactly the length it says and at most `max` bytes, or null. */
export async function inflate(packed, max) {
  if (packed.length <= LENGTH) return null;
  const length = new DataView(packed.buffer, packed.byteOffset).getUint32(0, true);
  if (length === 0 || length > max) return null;
  try {
    const message = await through(new DecompressionStream(FORMAT), packed.subarray(LENGTH), length, PIECE);
    return message?.length === length ? message : null;
  } catch {
    return null;
  }
}
