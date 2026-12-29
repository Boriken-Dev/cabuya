import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { test } from 'node:test';
import { deflateRawSync } from 'node:zlib';

import { ask, answer } from '../src/ask.mjs';
import { createMux, decodeFrame, encodeFrame } from '../src/mux.mjs';

const text = (bytes) => new TextDecoder().decode(bytes);
const bytesOf = (string) => new TextEncoder().encode(string);
const within = (promise, ms = 5000) => Promise.race([promise, new Promise((_, reject) => setTimeout(() => reject(new Error('timed out')), ms).unref())]);
/** Long enough for what was sent in memory to arrive. */
const settled = () => new Promise((resolve) => setTimeout(resolve, 20));

/** A list of records, as a long answer is: it packs to a fraction of itself. */
const listing = (entries) => bytesOf(JSON.stringify(Array.from({ length: entries }, (_, id) => ({ id, name: `entry ${id}`, kind: 'contact', active: id % 3 === 0 }))));

/** What a packed frame of a whole message carries, when it says it holds `length` bytes and `stream` is its deflate. */
function saying(length, stream) {
  const body = new Uint8Array(4 + stream.length);
  new DataView(body.buffer).setUint32(0, length, true);
  body.set(stream, 4);
  return body;
}

/** `message` as a packed frame of it carries it. */
const packedBody = (message) => saying(message.length, deflateRawSync(message));

/** Two ends in memory, delivering in order on later turns, each keeping what it sent. */
function pair() {
  const end = () => ({ peer: null, listen: null, sent: [] });
  const a = end();
  const b = end();
  a.peer = b;
  b.peer = a;
  const link = (self) => ({
    send: async (message) => {
      self.sent.push(message);
      setImmediate(() => self.peer.listen?.(message));
    },
    onMessage: (listen) => {
      self.listen = listen;
    },
    onClose: () => {},
  });
  const bytes = (self) => self.sent.reduce((sum, message) => sum + message.length, 0);
  /** Each frame's kind, a credit on stream 0 named for what it says. */
  const kinds = (self) => self.sent.map(decodeFrame).map((frame) => (frame.kind === 'credit' && frame.stream === 0 ? 'unpacks' : frame.kind));
  return { a, b, dialed: link(a), answered: link(b), bytes, kinds };
}

async function joined(client = {}, server = {}) {
  const ends = pair();
  const dialed = createMux(ends.dialed, { side: 'dialed', limits: client });
  const answered = createMux(ends.answered, { side: 'answered', limits: server });
  const stream = await dialed.open('x');
  const incoming = await within(answered.accept());
  await settled();
  return { ...ends, client: dialed, server: answered, stream, incoming };
}

/** A peer by hand, against a real mux on the answering side. */
function against(limits = {}, side = 'answered') {
  const sent = [];
  let listen;
  const mux = createMux({
    send: async (message) => sent.push(decodeFrame(message)),
    onMessage: (handler) => {
      listen = handler;
    },
    onClose: () => {},
  }, { side, limits });
  return { mux, sent, frame: (frame) => listen(encodeFrame(frame)) };
}

/** Runs `body` with a global replaced. */
async function replacing(name, value, body) {
  const real = globalThis[name];
  globalThis[name] = value;
  try {
    return await body(real);
  } finally {
    globalThis[name] = real;
  }
}

test('long messages cross packed, in parts and in order with plain ones', async () => {
  const { a, b, stream, incoming, bytes } = await joined({ maxFrame: 1024 }, { maxFrame: 1024 });
  const long = listing(2000);
  const noise = new Uint8Array(randomBytes(5000));
  const before = bytes(a);
  stream.packFrom = 200;
  const sends = [stream.send(long), stream.send('short'), stream.send(noise)];
  stream.packFrom = null;
  sends.push(stream.send(long));
  stream.packFrom = 200;
  sends.push(stream.send(long), stream.finish());
  await within(Promise.all(sends));
  for (const expected of [long, bytesOf('short'), noise, long, long]) assert.deepEqual(await within(incoming.receive()), expected);
  assert.equal(await within(incoming.receive()), null);
  assert.equal(incoming.finishedByPeer, true);
  const ends = a.sent.map((message) => decodeFrame(message).kind).filter((kind) => kind === 'data' || kind === 'packed');
  assert.deepEqual(ends, ['packed', 'data', 'data', 'data', 'packed'], 'the short one, the one that would not shrink and the one not asked for are plain');
  assert.ok(a.sent.map(decodeFrame).some((frame, at, all) => frame.kind === 'packed' && all[at - 1].kind === 'more'), 'a packed message is cut into parts too');
  const carried = bytes(a) - before;
  assert.ok(carried < long.length + noise.length + long.length / 2, `${carried} bytes for three of ${long.length} and one of ${noise.length}`);
  assert.ok(b.sent.every((message) => decodeFrame(message).kind !== 'packed'), 'the other side asked for nothing');
});

test('a message goes plain unless its length and its deflate are shorter than it', async () => {
  const { a, stream, incoming, kinds } = await joined();
  stream.packFrom = 1;
  const message = new Uint8Array(8).fill(7);
  const deflated = deflateRawSync(message).length;
  assert.ok(deflated < message.length && 4 + deflated >= message.length, `${deflated}`);
  await stream.send(message);
  assert.deepEqual(await within(incoming.receive()), message);
  assert.ok(!kinds(a).includes('packed'));
  const longer = new Uint8Array(64).fill(7);
  await stream.send(longer);
  assert.deepEqual(await within(incoming.receive()), longer);
  assert.deepEqual(decodeFrame(a.sent.at(-1)).body.subarray(0, 4), Uint8Array.of(64, 0, 0, 0));
});

test('a peer that never says it unpacks is sent everything plain, and nothing fails', async () => {
  for (const side of ['answered', 'dialed']) {
    const { mux, sent, frame } = against({}, side);
    let stream;
    if (side === 'answered') {
      frame({ kind: 'open', stream: 1, protocol: 'x' });
      stream = await mux.accept();
    } else {
      stream = await mux.open('x');
    }
    // Credit on the stream itself says nothing about what the peer unpacks.
    frame({ kind: 'credit', stream: 1, bytes: 1 });
    stream.packFrom = 1;
    await within(stream.send(listing(100)));
    assert.deepEqual(sent.find((item) => item.kind === 'data').body, listing(100), side);
    assert.ok(!sent.some((item) => item.kind === 'packed'), side);
    assert.equal(stream.ended, null, side);
  }
});

test('a platform without the streams announces nothing and packs nothing', async () => {
  await replacing('DecompressionStream', undefined, async () => {
    await replacing('CompressionStream', undefined, async () => {
      const { a, b, stream, incoming, kinds } = await joined();
      stream.packFrom = 1;
      await stream.send(listing(10));
      await within(incoming.receive());
      assert.ok(![...kinds(a), ...kinds(b)].some((kind) => kind === 'unpacks' || kind === 'packed'));
    });
  });
});

test('the side that connected opens before it says what it unpacks', async () => {
  const { a, b, kinds } = await joined();
  assert.deepEqual(kinds(a).slice(0, 2), ['open', 'unpacks']);
  assert.equal(kinds(b)[0], 'unpacks');
  assert.equal(kinds(a).filter((kind) => kind === 'unpacks').length, 1);

  const quiet = pair();
  const client = createMux(quiet.dialed, { side: 'dialed', limits: { heartbeat: { interval: 5, misses: 100 } } });
  const server = createMux(quiet.answered, { side: 'answered' });
  await settled();
  assert.ok(!quiet.kinds(quiet.a).includes('unpacks'), 'a ping is no answer');
  const opened = await server.open('x');
  await opened.send('hello');
  await within((await within(client.accept())).receive());
  await settled();
  assert.ok(quiet.kinds(quiet.a).includes('unpacks'), 'a side that opens none says it with its first answer');
});

test('a slow packing holds its own stream in order, and no other', async () => {
  const { client, server, stream, incoming } = await joined();
  const other = await client.open('y');
  const theirs = await within(server.accept());
  let release;
  const gate = new Promise((resolve) => {
    release = resolve;
  });
  const Real = globalThis.CompressionStream;
  class Gated {
    constructor(format) {
      const real = new Real(format);
      this.writable = real.writable;
      this.readable = real.readable.pipeThrough(new TransformStream({ flush: () => gate }));
    }
  }
  await replacing('CompressionStream', Gated, async () => {
    stream.packFrom = 100;
    const sends = [stream.send(listing(100)), stream.send('after'), stream.finish()];
    await other.send('not held');
    assert.equal(text(await within(theirs.receive())), 'not held');
    release();
    await within(Promise.all(sends));
    assert.deepEqual(await within(incoming.receive()), listing(100));
    assert.equal(text(await within(incoming.receive())), 'after');
    assert.equal(await within(incoming.receive()), null);
  });
});

test('what trySend took goes before an orderly close, and as it was then', async () => {
  const { stream, incoming, kinds, a } = await joined();
  stream.packFrom = 1;
  const buffer = listing(50);
  assert.equal(stream.trySend(buffer), true);
  buffer.fill(0);
  stream.close();
  assert.deepEqual(await within(incoming.receive()), listing(50));
  assert.equal(await within(incoming.receive()), null);
  assert.deepEqual(kinds(a).filter((kind) => kind === 'packed' || kind === 'close'), ['packed', 'close']);
});

test('a refusal drops what was still being packed', async () => {
  const { stream, incoming, kinds, a } = await joined();
  stream.packFrom = 1;
  const sending = stream.send(listing(50));
  stream.close('refused', 'no');
  await assert.rejects(within(sending), { name: 'StreamEnded' });
  await assert.rejects(within(incoming.receive()), { reason: 'refused' });
  assert.ok(!kinds(a).includes('packed'));
});

test('messages are read in the order they came, whatever unpacking takes', async () => {
  const { stream, incoming } = await joined();
  stream.packFrom = 100;
  await stream.send(listing(3000));
  await stream.send('plain');
  await settled();
  const order = [];
  await within(Promise.all([
    incoming.receive().then((message) => order.push(message.length)),
    incoming.receive().then((message) => order.push(message.length)),
  ]));
  assert.deepEqual(order, [listing(3000).length, 5]);
});

test('a window of packed messages nobody reads is held packed, and the sender stops at it', async () => {
  const { a, stream, incoming } = await joined({ window: 1024 }, { window: 1024 });
  const message = new Uint8Array(64 * 1024).fill(7);
  stream.packFrom = 1;
  let sent = 0;
  const sender = (async () => {
    for (; sent < 1000; sent += 1) await stream.send(message);
  })();
  sender.catch(() => {});
  await new Promise((resolve) => setTimeout(resolve, 500));
  const packed = a.sent.map(decodeFrame).filter((frame) => frame.kind === 'packed');
  const each = packed[0].body.length;
  assert.ok(each < 200, `${each}`);
  assert.equal(sent, Math.ceil(1024 / each), 'credit counts what crossed the link');
  assert.equal(incoming.held, sent * each);
  assert.ok(incoming.incoming.every((entry) => entry.packed && entry.bytes.length === each), 'nothing is unpacked before it is read');
  assert.equal((await within(incoming.receive())).length, message.length);
  stream.close('revoked');
});

/** A stand-in for DecompressionStream that counts what it is given and what is read out of it. */
function counted(Real, seen) {
  return class {
    constructor(format) {
      seen.started += 1;
      const real = new Real(format);
      const writer = real.writable.getWriter();
      const reader = real.readable.getReader();
      this.writable = {
        getWriter: () => ({
          write: (chunk) => {
            seen.given += chunk.length;
            return writer.write(chunk);
          },
          close: () => writer.close(),
        }),
      };
      this.readable = {
        getReader: () => ({
          read: async () => {
            const item = await reader.read();
            seen.made += item.value?.length ?? 0;
            return item;
          },
          cancel: () => reader.cancel(),
        }),
      };
    }
  };
}

test('a bomb breaks its stream, unpacking stopped early, and the others go on', async () => {
  const max = 256 * 1024;
  const size = 128 * 1024 * 1024;
  const bomb = deflateRawSync(new Uint8Array(size), { level: 9 });
  // Small enough to arrive, so it is the unpacking that has to stop it.
  assert.ok(bomb.length < max, `${bomb.length}`);
  // It says what it holds, past the limit, and the platform never sees it; or it says less, and is stopped on the way.
  for (const [length, starts] of [[size, 0], [1000, 1], [max, 1]]) {
    const { mux, sent, frame } = against({ maxMessage: max });
    frame({ kind: 'open', stream: 1, protocol: 'x' });
    frame({ kind: 'open', stream: 3, protocol: 'x' });
    frame({ kind: 'packed', stream: 1, body: saying(length, bomb) });
    const broken = await mux.accept();
    const other = await mux.accept();
    const seen = { started: 0, given: 0, made: 0 };
    await replacing('DecompressionStream', counted(globalThis.DecompressionStream, seen), async () => {
      await assert.rejects(within(broken.receive()), { reason: 'broken' }, `${length}`);
    });
    assert.equal(seen.started, starts, `${length}`);
    assert.ok(seen.given < bomb.length / 4, `${seen.given} of ${bomb.length} given`);
    assert.ok(seen.made <= length + 64 * 1024, `${seen.made} made for ${length}`);
    await assert.rejects(broken.receive(), { reason: 'broken' });
    assert.ok(sent.some((item) => item.kind === 'close' && item.stream === 1 && item.reason === 'broken'));
    frame({ kind: 'data', stream: 3, body: bytesOf('still here') });
    assert.equal(text(await within(other.receive())), 'still here');
    assert.deepEqual(mux.linkState(), { up: true });
  }
});

test('what does not unpack to the length it says breaks its stream', async () => {
  const message = listing(20);
  const whole = new Uint8Array(deflateRawSync(message));
  const cases = {
    garbage: saying(8, Uint8Array.of(0xff, 0xff, 0xff, 0xff)),
    cut: saying(message.length, whole.subarray(0, whole.length >> 1)),
    'longer than it says': saying(message.length - 1, whole),
    'shorter than it says': saying(message.length + 1, whole),
    'a length of nothing': saying(0, whole),
    'a length over the limit': saying(16 * 1024 * 1024 + 1, whole),
    'nothing under a length of one': saying(1, Uint8Array.of(3, 0)),
    'no deflate': Uint8Array.of(1, 0, 0, 0),
    'no length': Uint8Array.of(1),
  };
  for (const [name, body] of Object.entries(cases)) {
    const { mux, frame } = against();
    frame({ kind: 'open', stream: 1, protocol: 'x' });
    frame({ kind: 'packed', stream: 1, body });
    await assert.rejects(within((await mux.accept()).receive()), { reason: 'broken' }, name);
    assert.deepEqual(mux.linkState(), { up: true }, name);
  }
});

test('a message over the receiver limit breaks its stream, also one the peer has closed', async () => {
  const { a, stream, incoming } = await joined({}, { maxMessage: 1000 });
  stream.packFrom = 1;
  await stream.send(new Uint8Array(1001));
  stream.close();
  await settled();
  assert.ok(a.sent.map(decodeFrame).some((frame) => frame.kind === 'packed'));
  await assert.rejects(within(incoming.receive()), { reason: 'broken' });
  await assert.rejects(within(incoming.receive()), { reason: 'broken' });
});

test('a packed frame to a side that said nothing ends the link', async () => {
  const body = packedBody(bytesOf('hello'));
  // One that cannot unpack, and one that has not yet said it can.
  const deaf = await replacing('DecompressionStream', undefined, async () => against());
  for (const { mux, frame } of [deaf, against({}, 'dialed')]) {
    frame({ kind: 'packed', stream: 1, body });
    assert.equal(mux.linkState().why, 'protocol');
  }
});

test('a call packs its question and its parts when each side asks, and limits count unpacked bytes', async () => {
  const ends = pair();
  const client = createMux(ends.dialed, { side: 'dialed' });
  const server = createMux(ends.answered, { side: 'answered' });
  await settled();
  const question = listing(200);
  const part = listing(500);
  const serve = async () => {
    for (;;) {
      const stream = await server.accept();
      if (stream === null) return;
      answer(stream, async (asked, reply) => {
        assert.deepEqual(asked, question);
        await reply.send(part);
        await reply.send(part);
        await reply.finish();
      }, { packFrom: 100 }).catch(() => {});
    }
  };
  serve();
  const parts = await within((await ask(client, 'x', question, { packFrom: 100 })).readAll());
  assert.deepEqual(parts, [part, part]);
  assert.ok(ends.bytes(ends.a) < question.length / 2, `${ends.bytes(ends.a)} for ${question.length}`);
  assert.ok(ends.bytes(ends.b) < part.length / 2, `${ends.bytes(ends.b)} for two of ${part.length}`);
  for (const [limits, limit] of [[{ maxPart: part.length - 1 }, 'maxPart'], [{ maxAnswer: 2 * part.length - 1 }, 'maxAnswer']]) {
    const call = await ask(client, 'x', question, { limits, packFrom: 100 });
    await assert.rejects(within(call.readAll()), { kind: 'limit', limit });
  }
});
