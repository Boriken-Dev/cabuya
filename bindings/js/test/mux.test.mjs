import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';

import { StreamEnded, createMux, decodeFrame, encodeFrame, largestFrame, startsMux, validProtocol } from '../src/mux.mjs';

const vectors = JSON.parse(readFileSync(new URL('../../../vectors/mux.json', import.meta.url), 'utf8'));
const unhex = (text) => Uint8Array.from(text.match(/../g) ?? [], (pair) => parseInt(pair, 16));
const text = (bytes) => new TextDecoder().decode(bytes);

test('the vectors are the wire', () => {
  for (const vector of vectors.frames) {
    const bytes = unhex(vector.hex);
    const frame = decodeFrame(bytes);
    assert.ok(frame, vector.name);
    assert.equal(frame.kind, vector.kind);
    assert.equal(frame.stream ?? 0, vector.stream ?? 0);
    if (vector.protocol !== undefined) assert.equal(frame.protocol, vector.protocol);
    if (vector.kind === 'open') assert.deepEqual([...frame.metadata], [...unhex(vector.metadata ?? '')]);
    if (vector.kind === 'close') assert.equal(frame.text, vector.text ?? '');
    if (vector.body !== undefined) assert.deepEqual([...frame.body], [...unhex(vector.body)]);
    if (vector.bytes !== undefined) assert.equal(frame.bytes, vector.bytes);
    if (vector.reason !== undefined) assert.equal(frame.reason, vector.reason);
    assert.deepEqual([...encodeFrame(frame)], [...bytes], vector.name);
  }
  for (const vector of vectors.invalid) assert.equal(decodeFrame(unhex(vector.hex)), null, vector.name);
});

test('the decoder takes any bytes without throwing, and what it takes encodes back to them', () => {
  let seed = 12345;
  const next = () => (seed = (seed * 1103515245 + 12345) & 0x7fffffff);
  for (let round = 0; round < 20000; round += 1) {
    const bytes = Uint8Array.from({ length: next() % 16 }, () => (round % 2 === 0 ? next() % 5 : next() % 256));
    const frame = decodeFrame(bytes);
    if (frame !== null) assert.deepEqual([...encodeFrame(frame)], [...bytes]);
  }
});

test('a first message opening a mux is told from plain ACP', () => {
  assert.equal(startsMux(encodeFrame({ kind: 'open', stream: 1, protocol: 'acp/1' })), true);
  assert.equal(startsMux(new TextEncoder().encode('{"jsonrpc":"2.0"}')), false);
  assert.equal(startsMux(new Uint8Array()), false);
});

test('a protocol token can go in a record as it is', () => {
  for (const good of ['acp/1', 'a2a/1', 'mcp', 'tcp/1', 'org.example/tether']) assert.ok(validProtocol(good), good);
  for (const bad of ['', 'a b', 'a,b', 'a=b', 'é', 'x'.repeat(65), 7]) assert.ok(!validProtocol(bad), String(bad));
});

/** Two ends in memory, delivering in order on later turns. */
function pair() {
  const end = () => ({ peer: null, listen: null, closeListen: null, sent: [] });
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
    onClose: (listen) => {
      self.closeListen = listen;
    },
  });
  return { a, b, dialed: link(a), answered: link(b) };
}

const within = (promise, ms = 2000) => Promise.race([promise, new Promise((_, reject) => setTimeout(() => reject(new Error('timed out')), ms))]);

test('two protocols run at once, each on its own stream', async () => {
  const { dialed, answered } = pair();
  const client = createMux(dialed, { side: 'dialed' });
  const server = createMux(answered, { side: 'answered' });
  const acp = await client.open('acp/1');
  const mcp = await client.open('mcp');
  await acp.send('to acp');
  await mcp.send('to mcp');
  const first = await within(server.accept());
  const second = await within(server.accept());
  assert.deepEqual([first.protocol, second.protocol], ['acp/1', 'mcp']);
  assert.equal(text(await within(first.receive())), 'to acp');
  assert.equal(text(await within(second.receive())), 'to mcp');
  await first.send('acp says');
  assert.equal(text(await within(acp.receive())), 'acp says');
});

test('a stream that stops reading holds up only itself', async () => {
  const { dialed, answered } = pair();
  const client = createMux(dialed, { side: 'dialed', limits: { window: 16 } });
  const server = createMux(answered, { side: 'answered', limits: { window: 16 } });
  const stuck = await client.open('stuck');
  const live = await client.open('live');
  const serverStuck = await within(server.accept());
  const serverLive = await within(server.accept());
  await stuck.send(new Uint8Array(32));
  let released = false;
  const waiting = stuck.send(new Uint8Array(8)).then(() => {
    released = true;
  });
  for (let round = 0; round < 50; round += 1) {
    await live.send(new Uint8Array(8).fill(round));
    assert.equal((await within(serverLive.receive()))[0], round);
  }
  assert.equal(released, false, 'the stuck stream has no credit');
  await within(serverStuck.receive());
  await within(waiting);
  assert.equal(released, true, 'reading gives credit back');
});

test('a widened stream carries more than the initial window, and a grant past maxWindow is capped', async () => {
  const { dialed, answered } = pair();
  const client = createMux(dialed, { side: 'dialed', limits: { window: 16 } });
  const server = createMux(answered, { side: 'answered', limits: { window: 16, maxWindow: 64 } });
  const stream = await client.open('bulk');
  const incoming = await within(server.accept());
  assert.equal(incoming.window, 16);
  assert.equal(await incoming.grant(1000), 64);
  assert.equal(await incoming.grant(1), 64);
  await incoming.send('ready');
  assert.equal(text(await within(stream.receive())), 'ready');
  for (let sent = 0; sent < 4; sent += 1) assert.equal(stream.trySend(new Uint8Array(16)), true);
  assert.equal(stream.trySend(new Uint8Array(16)), false);
  for (let read = 0; read < 4; read += 1) assert.equal((await within(incoming.receive())).length, 16);
  assert.equal(incoming.ended, null);
});

test('metadata reaches the side accepting, and each cause arrives as itself', async () => {
  for (const reason of ['refused', 'superseded', 'revoked']) {
    const { dialed, answered } = pair();
    const client = createMux(dialed, { side: 'dialed' });
    const server = createMux(answered, { side: 'answered' });
    const stream = await client.open('x', Uint8Array.of(42));
    const incoming = await within(server.accept());
    assert.deepEqual([...incoming.metadata], [42]);
    incoming.close(reason, 'because');
    await assert.rejects(within(stream.receive()), (error) => error instanceof StreamEnded && error.reason === reason && error.text === 'because');
  }
});

test('finishing ends one direction, and the answer still comes back', async () => {
  const { dialed, answered } = pair();
  const client = createMux(dialed, { side: 'dialed' });
  const server = createMux(answered, { side: 'answered' });
  const stream = await client.open('a2a/1');
  await stream.send('request');
  await stream.finish();
  await assert.rejects(stream.send('more'), RangeError);
  const incoming = await within(server.accept());
  assert.equal(text(await within(incoming.receive())), 'request');
  assert.equal(await within(incoming.receive()), null, 'finished, not truncated');
  await incoming.send('answer');
  incoming.close();
  assert.equal(text(await within(stream.receive())), 'answer');
  assert.equal(await within(stream.receive()), null);
});

test('a long message arrives whole, cut into frames', async () => {
  const { a, dialed, answered } = pair();
  const client = createMux(dialed, { side: 'dialed', limits: { maxFrame: 1024 } });
  const server = createMux(answered, { side: 'answered', limits: { maxFrame: 1024 } });
  const stream = await client.open('long');
  await stream.send(new Uint8Array(4096 + 10).fill(9));
  const incoming = await within(server.accept());
  const message = await within(incoming.receive());
  assert.equal(message.length, 4106);
  assert.ok(message.every((byte) => byte === 9));
  const kinds = a.sent.map((frame) => decodeFrame(frame).kind);
  assert.deepEqual(kinds, ['open', 'credit', 'more', 'more', 'more', 'more', 'data']);
  assert.equal(decodeFrame(a.sent[1]).stream, 0, 'what this side unpacks, not credit');
  assert.equal(Math.max(...a.sent.map((frame) => frame.length)), largestFrame({ maxFrame: 1024 }), 'what the link has to take');
  assert.equal(largestFrame(), 64 * 1024 + 5);
  assert.equal(await Promise.race([incoming.receive(), Promise.resolve('nothing yet')]), 'nothing yet');
});

test('parts past the largest message end the stream before they are held, and data after finish breaks it', async () => {
  const first = against({ maxMessage: 8 });
  first.frame({ kind: 'open', stream: 1, protocol: 'x' });
  first.frame({ kind: 'more', stream: 1, body: new Uint8Array(5) });
  first.frame({ kind: 'more', stream: 1, body: new Uint8Array(5) });
  await assert.rejects((await first.mux.accept()).receive(), (error) => error.reason === 'broken');
  const second = against();
  second.frame({ kind: 'open', stream: 1, protocol: 'x' });
  second.frame({ kind: 'finish', stream: 1 });
  second.frame({ kind: 'data', stream: 1, body: new Uint8Array(1) });
  await assert.rejects((await second.mux.accept()).receive(), (error) => error.reason === 'broken');
});

test('either side opens streams, whoever connected', async () => {
  const { dialed, answered } = pair();
  const client = createMux(dialed, { side: 'dialed' });
  const server = createMux(answered, { side: 'answered' });
  const stream = await server.open('org.example/tether');
  await stream.send('from the side that answered');
  const incoming = await within(client.accept());
  assert.equal(incoming.protocol, 'org.example/tether');
  assert.equal(text(await within(incoming.receive())), 'from the side that answered');
});

test('trySend says full at once, and a link answering pings is not lost for a silent stream', async () => {
  const { dialed, answered } = pair();
  const heartbeat = { interval: 20, misses: 3 };
  const client = createMux(dialed, { side: 'dialed', limits: { window: 8, heartbeat } });
  const server = createMux(answered, { side: 'answered', limits: { window: 8, heartbeat } });
  const stream = await client.open('quiet');
  await within(server.accept());
  assert.equal(stream.trySend(new Uint8Array(8)), true);
  assert.equal(stream.trySend(new Uint8Array(1)), false);
  await new Promise((resolve) => setTimeout(resolve, 150));
  assert.equal(client.linkState().up, true);
});

test('a link gone silent is lost, and every stream hears why', async () => {
  const mux = createMux({ send: async () => {}, onMessage: () => {}, onClose: () => {} }, { side: 'dialed', limits: { heartbeat: { interval: 10, misses: 2 } } });
  const stream = await mux.open('x');
  await assert.rejects(within(stream.receive()), (error) => error.reason === 'link-lost');
  assert.equal(mux.linkState().up, false);
  assert.ok(mux.linkState().at instanceof Date);
});

test('a refusal reaches the opener as a refusal, and the link goes on', async () => {
  const { dialed, answered } = pair();
  const client = createMux(dialed, { side: 'dialed' });
  const server = createMux(answered, { side: 'answered' });
  const a2a = await client.open('a2a/1');
  (await within(server.accept())).close('refused');
  await assert.rejects(within(a2a.receive()), (error) => error instanceof StreamEnded && error.reason === 'refused');
  const acp = await client.open('acp/1');
  const other = await within(server.accept());
  await other.send('still here');
  assert.equal(text(await within(acp.receive())), 'still here');
});

/** A hostile peer, by frames, against a real mux. What the mux says it unpacks is left out of `sent`. */
function against(limits = {}) {
  const sent = [];
  let listen;
  let onClose;
  const mux = createMux({
    send: async (message) => {
      const frame = decodeFrame(message);
      if (frame.kind !== 'credit' || frame.stream !== 0) sent.push(frame);
    },
    onMessage: (handler) => {
      listen = handler;
    },
    onClose: (handler) => {
      onClose = handler;
    },
  }, { side: 'answered', limits });
  return { mux, sent, close: () => onClose(), frame: (frame) => listen(encodeFrame(frame)) };
}

test('a peer ignoring credit loses that stream and not the link', async () => {
  const { mux, sent, frame } = against({ window: 8 });
  frame({ kind: 'open', stream: 1, protocol: 'x' });
  frame({ kind: 'open', stream: 3, protocol: 'x' });
  frame({ kind: 'data', stream: 1, body: new Uint8Array(8) });
  frame({ kind: 'data', stream: 1, body: new Uint8Array(8) });
  frame({ kind: 'data', stream: 3, body: new Uint8Array(1) });
  const first = await mux.accept();
  const second = await mux.accept();
  await assert.rejects(first.receive(), (error) => error.reason === 'broken');
  assert.equal((await second.receive()).length, 1);
  assert.deepEqual(sent.find((item) => item.kind === 'close'), { kind: 'close', stream: 1, reason: 'broken', text: '' });
});

test('a credit on stream 0 changes no stream\'s credit', async () => {
  const { mux, sent, frame } = against({ window: 8 });
  frame({ kind: 'open', stream: 1, protocol: 'x' });
  frame({ kind: 'open', stream: 3, protocol: 'x' });
  const streams = [await mux.accept(), await mux.accept()];
  for (const stream of streams) assert.equal(stream.trySend(new Uint8Array(8)), true);
  frame({ kind: 'credit', stream: 0, bytes: 0xffffffff });
  for (const stream of streams) {
    assert.equal(stream.trySend(new Uint8Array(1)), false);
    assert.equal(stream.window, 8);
    assert.equal(stream.ended, null);
  }
  assert.equal(mux.linkState().up, true);
  assert.deepEqual(sent.map((item) => item.kind), ['data', 'data']);
});

test('a widened stream is not broken by a peer that uses the credit', async () => {
  const { mux, sent, frame } = against({ window: 8, maxWindow: 24 });
  frame({ kind: 'open', stream: 1, protocol: 'x' });
  frame({ kind: 'data', stream: 1, body: new Uint8Array(8) });
  const stream = await mux.accept();
  assert.equal(await stream.grant(16), 24);
  assert.deepEqual(sent.at(-1), { kind: 'credit', stream: 1, bytes: 16 });
  frame({ kind: 'data', stream: 1, body: new Uint8Array(8) });
  frame({ kind: 'data', stream: 1, body: new Uint8Array(8) });
  for (let read = 0; read < 3; read += 1) assert.equal((await stream.receive()).length, 8);
  assert.equal(stream.ended, null);
});

test('a message over the limit ends its stream', async () => {
  const { mux, frame } = against({ maxMessage: 8 });
  frame({ kind: 'open', stream: 1, protocol: 'x' });
  frame({ kind: 'data', stream: 1, body: new Uint8Array(9) });
  await assert.rejects((await mux.accept()).receive(), (error) => error.reason === 'broken');
});

test('opens past the limits are refused and held for nobody', async () => {
  const { mux, sent, frame } = against({ maxPendingOpens: 2 });
  for (const stream of [1, 3, 5]) frame({ kind: 'open', stream, protocol: 'x' });
  assert.deepEqual(sent, [{ kind: 'close', stream: 5, reason: 'refused', text: 'over a limit' }]);
  assert.ok(await mux.accept());
  assert.ok(await mux.accept());
});

test('a stream the peer ended makes room before this side closes it, up to a bound', async () => {
  const refused = (stream) => ({ kind: 'close', stream, reason: 'refused', text: 'over a limit' });
  const openAndClose = (frame, stream) => {
    frame({ kind: 'open', stream, protocol: 'x' });
    frame({ kind: 'close', stream, reason: 'done', text: '' });
  };
  for (const limits of [{ maxStreams: 1, maxEnded: 2 }, { maxPerProtocol: 1, maxEnded: 2 }]) {
    const { mux, sent, frame } = against(limits);
    openAndClose(frame, 1);
    openAndClose(frame, 3);
    openAndClose(frame, 5);
    assert.deepEqual(sent, []);
    // One may be open and two ended be held; the third ended one takes the open one's place.
    frame({ kind: 'open', stream: 7, protocol: 'x' });
    assert.deepEqual(sent, [refused(7)]);
    (await mux.accept()).close();
    frame({ kind: 'open', stream: 9, protocol: 'x' });
    assert.equal(sent.length, 1);
  }
  const { sent, frame } = against({ maxStreams: 1, maxEnded: 0 });
  openAndClose(frame, 1);
  frame({ kind: 'open', stream: 3, protocol: 'x' });
  assert.deepEqual(sent, [refused(3)]);
});

test('a frame no peer may send ends the link', async () => {
  for (const frames of [[2], [1, 1], [3, 1]]) {
    const { mux, frame } = against();
    for (const stream of frames) frame({ kind: 'open', stream, protocol: 'x' });
    while ((await within(mux.accept())) !== null);
    await assert.rejects(mux.open('y'), (error) => error.reason === 'protocol');
  }
});

test('a closed link ends every stream, and data for an ended stream is ignored', async () => {
  const { mux, close, frame } = against();
  frame({ kind: 'open', stream: 1, protocol: 'x' });
  const stream = await mux.accept();
  frame({ kind: 'data', stream: 1, body: new Uint8Array(1) });
  close();
  assert.equal((await stream.receive()).length, 1, 'what arrived before is still read');
  assert.equal(await stream.receive(), null);
  assert.equal(await mux.accept(), null);
  frame({ kind: 'data', stream: 9, body: new Uint8Array(1) });
});

/** Two ends whose sends each take a different time, as a link doing work before it writes does. */
function jittery() {
  const { a, b, dialed, answered } = pair();
  let turn = 0;
  const slow = (self, link) => ({
    ...link,
    send: async (message) => {
      turn += 1;
      await new Promise((resolve) => setTimeout(resolve, (turn * 7) % 5));
      self.peer.listen?.(message);
    },
  });
  return { dialed: slow(a, dialed), answered: slow(b, answered) };
}

test('streams opened at once are opened in order, whatever the link takes to send each', async () => {
  for (let round = 0; round < 4; round += 1) {
    const { dialed, answered } = jittery();
    const client = createMux(dialed, { side: 'dialed', limits: { maxPendingOpens: 12 } });
    const server = createMux(answered, { side: 'answered', limits: { maxPendingOpens: 12 } });
    const opened = await within(Promise.all(Array.from({ length: 12 }, () => client.open('a2a/1'))));
    for (const stream of opened) await stream.send('hello');
    for (let count = 0; count < 12; count += 1) {
      const incoming = await within(server.accept());
      assert.equal(text(await within(incoming.receive())), 'hello');
    }
    assert.equal(server.linkState().up, true);
  }
});

test('an open the link cannot send leaves no stream behind', async () => {
  const { dialed } = pair();
  const failing = { ...dialed, send: async () => { throw new Error('link down'); } };
  const client = createMux(failing, { side: 'dialed', limits: { maxStreams: 1 } });
  await assert.rejects(client.open('a2a/1'), /link down/);
  await assert.rejects(client.open('a2a/1'), /link down/, 'the table has room again, so it is the send that fails and not the limit');
});

test('a null from receive says whether the peer finished or the stream was only closed', async () => {
  const { dialed, answered } = pair();
  const client = createMux(dialed, { side: 'dialed' });
  const server = createMux(answered, { side: 'answered' });
  const finished = await client.open('a2a/1');
  const closed = await client.open('a2a/1');
  const theirFinished = await within(server.accept());
  const theirClosed = await within(server.accept());
  assert.equal(theirFinished.finishedByPeer, false);
  await finished.send('request');
  await closed.send('request');
  await within(theirFinished.receive());
  await within(theirClosed.receive());
  await theirFinished.send('whole');
  await theirFinished.finish();
  await theirClosed.send('part');
  theirClosed.close();
  assert.equal(text(await within(finished.receive())), 'whole');
  assert.equal(await within(finished.receive()), null);
  assert.equal(finished.finishedByPeer, true);
  assert.equal(text(await within(closed.receive())), 'part');
  assert.equal(await within(closed.receive()), null);
  assert.equal(closed.finishedByPeer, false);
});
