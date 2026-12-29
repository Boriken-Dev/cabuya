// Packed messages between the JavaScript mux and a Rust one, over its standard streams. The list comes from Rust, goes back as
// a question, and is then returned as an answer, each packed by the side sending it. It exits 0 when it kept its bytes.
import assert from 'node:assert/strict';

import { answer, ask } from '../bindings/js/src/ask.mjs';
import { stdioMux } from './stdio_link.mjs';

const mux = stdioMux({ side: 'answered', limits: { maxFrame: 1024 } });

// What Rust unpacks arrives ahead of this answer, so the next question can be packed.
const [list] = await (await ask(mux, 'rust/1', new TextEncoder().encode('the list'))).readAll();

assert.deepEqual(await (await ask(mux, 'rust/2', list, { packFrom: 100 })).readAll(), [list]);

await answer(await mux.accept(), async (question, reply) => {
  assert.deepEqual(question, list);
  await reply.send(question);
  await reply.finish();
}, { packFrom: 100 });
process.stdin.destroy();
