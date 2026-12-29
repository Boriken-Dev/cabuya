// The JavaScript call layer as the peer of a Rust one, for the interoperability test, over its standard streams. It answers
// one question, then asks one, and exits 0 when both came out as expected.
import assert from 'node:assert/strict';

import { answer, ask } from '../bindings/js/src/ask.mjs';
import { stdioMux } from './stdio_link.mjs';

const mux = stdioMux({ side: 'answered' });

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
