// The JavaScript call layer as the peer of a Rust one, for the interoperability test. Frames on standard input and output
// are a little-endian u32 length, then one message of the link. It answers one question, then asks one, and exits 0 when
// both came out as expected.
import assert from 'node:assert/strict';

import { answer, ask } from '../bindings/js/src/ask.mjs';
import { createMux } from '../bindings/js/src/mux.mjs';

let held = Buffer.alloc(0);
let listen;
let closed;
const link = {
  send: (message) => {
    const length = Buffer.alloc(4);
    length.writeUInt32LE(message.length, 0);
    process.stdout.write(Buffer.concat([length, message]));
  },
  onMessage: (fn) => { listen = fn; },
  onClose: (fn) => { closed = fn; },
};
const mux = createMux(link, { side: 'answered' });
process.stdin.on('data', (chunk) => {
  held = Buffer.concat([held, chunk]);
  while (held.length >= 4 && held.length >= 4 + held.readUInt32LE(0)) {
    const end = 4 + held.readUInt32LE(0);
    listen(new Uint8Array(held.subarray(4, end)));
    held = held.subarray(end);
  }
});
process.stdin.on('end', () => closed());

const bytes = (text) => new TextEncoder().encode(text);
const text = (part) => new TextDecoder().decode(part);

await answer(await mux.accept(), async (question, reply) => {
  await reply.send(bytes('javascript heard'));
  await reply.send(question);
  await reply.finish();
});

const reply = await ask(mux, 'rust/1', bytes('from javascript'), { metadata: bytes('meta') });
assert.deepEqual((await reply.readAll()).map(text), ['rust heard', 'from javascript']);
process.stdin.destroy();
