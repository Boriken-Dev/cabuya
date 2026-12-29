// A link over this process's standard streams, for the interoperability tests: each message is a little-endian u32 length,
// then the message.
import { createMux } from '../bindings/js/src/mux.mjs';

export function stdioMux(options) {
  let held = Buffer.alloc(0);
  let listen;
  let closed;
  const mux = createMux({
    send: (message) => {
      const length = Buffer.alloc(4);
      length.writeUInt32LE(message.length, 0);
      process.stdout.write(Buffer.concat([length, message]));
    },
    onMessage: (fn) => { listen = fn; },
    onClose: (fn) => { closed = fn; },
  }, options);
  process.stdin.on('data', (chunk) => {
    held = Buffer.concat([held, chunk]);
    while (held.length >= 4 && held.length >= 4 + held.readUInt32LE(0)) {
      const end = 4 + held.readUInt32LE(0);
      listen(new Uint8Array(held.subarray(4, end)));
      held = held.subarray(end);
    }
  });
  process.stdin.on('end', () => closed());
  return mux;
}
