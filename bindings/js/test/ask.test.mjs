import assert from 'node:assert/strict';
import { test } from 'node:test';
import { setTimeout as delay } from 'node:timers/promises';

import { ask, answer, AskError } from 'cabuya/ask';
import { createMux, decodeFrame } from 'cabuya/mux';

const bytes = (text) => new TextEncoder().encode(text);
const text = (part) => new TextDecoder().decode(part);
const protocol = 'example/1';

function pair(count = 1) {
  const senders = [];
  const listeners = [];
  const closing = [];
  const frames = [[], []];
  const ends = ['dialed', 'answered'].map((side, i) => createMux({
    onMessage: (listen) => { listeners[i] = listen; },
    onClose: (close) => { closing[i] = close; },
    send: async (body) => {
      frames[i].push(decodeFrame(body));
      await senders[i]?.(body);
      setImmediate(() => listeners[1 - i](body));
    },
  }, { side, limits: { maxStreams: count, maxPerProtocol: count, maxPendingOpens: count, maxFrame: 128 } }));
  return { client: ends[0], server: ends[1], senders, frames, lose: () => closing.forEach((close) => close()),
    breakLink: () => listeners.forEach((listen) => listen(Uint8Array.of(255))) };
}

const mode = (kind, props = {}) => (error) => {
  assert.ok(error instanceof AskError);
  assert.equal(error.kind, kind);
  for (const [key, value] of Object.entries(props)) assert.equal(error[key], value);
  return true;
};

test('finished answers stream or collect, including fragmented parts and no parts', { timeout: 3000 }, async () => {
  const { client, server, frames } = pair();
  const large = new Uint8Array(8193).fill(7);
  for (const [parts, streamed] of [[[bytes('one')], false], [[bytes('one'), large], true], [[], false], [[bytes('a'), bytes('b')], false]]) {
    const controller = new AbortController();
    const reply = await ask(client, protocol, bytes('ask'), { metadata: bytes('meta'), signal: controller.signal });
    const stream = await server.accept();
    assert.deepEqual(stream.metadata, bytes('meta'));
    const served = answer(stream, async (question, response) => {
      assert.equal(text(question), 'ask');
      const cancelled = response.whenGivenUp;
      for (const part of parts) await response.send(part);
      await response.finish();
      assert.equal(response.givenUp, false);
      assert.equal(await cancelled, false);
    });
    if (streamed) {
      const actual = [];
      for await (const part of reply) actual.push(part);
      assert.deepEqual(actual, parts);
    } else {
      assert.deepEqual(await reply.readAll(), parts);
    }
    controller.abort();
    reply.cancel();
    await served;
  }
  assert.ok(frames[1].some((frame) => frame.kind === 'more'));
  assert.ok(!frames[0].some((frame) => frame.kind === 'close'));
});

test('rejections before and after parts preserve their words and preceding parts', { timeout: 3000 }, async () => {
  const { client, server } = pair();
  for (const [reason, count] of [['refused', 0], ['refused', 2], ['superseded', 2], ['revoked', 2]]) {
    const reply = await ask(client, protocol, bytes('ask'));
    const stream = await server.accept();
    const served = answer(stream, async (_, response) => {
      for (let i = 0; i < count; i += 1) await response.send(bytes(`part ${i}`));
      if (reason === 'refused') response.refuse('the words');
      else stream.close(reason, 'the words');
    });
    for (let i = 0; i < count; i += 1) assert.equal(text(await reply.nextPart()), `part ${i}`);
    await assert.rejects(reply.nextPart(), mode('rejected', { reason, text: 'the words' }));
    await assert.rejects(reply.readAll(), mode('rejected', { reason, text: 'the words' }));
    await served;
  }
});

test('a handler leaving without finish cuts the answer short', { timeout: 3000 }, async () => {
  const { client, server } = pair();
  const reply = await ask(client, protocol, bytes('ask'));
  const served = answer(await server.accept(), () => {});
  await assert.rejects(reply.readAll(), mode('cut-short'));
  await served;
});

test('a lost link and a broken stream cut the answer short after two parts', { timeout: 3000 }, async () => {
  for (const broken of [false, true]) {
    const { client, server, breakLink } = pair();
    const reply = await ask(client, protocol, bytes('ask'));
    const stream = await server.accept();
    const served = answer(stream, async (_, response) => {
      await response.send(bytes('one'));
      await response.send(bytes('two'));
      assert.ok(await response.whenGivenUp);
    });
    assert.equal(text(await reply.nextPart()), 'one');
    assert.equal(text(await reply.nextPart()), 'two');
    if (broken) stream.close('broken');
    else breakLink();
    await assert.rejects(reply.nextPart(), mode('cut-short'));
    await served;
  }
});

test('answer limits close the stream and leave room for the next question', { timeout: 3000 }, async () => {
  const { client, server } = pair();
  for (const [limit, maximum] of [['maxPart', 3], ['maxAnswer', 7], ['timeout', 70]]) {
    const reply = await ask(client, protocol, bytes('ask'), { limits: { [limit]: maximum } });
    const served = answer(await server.accept(), async (_, response) => {
      if (limit !== 'timeout') await response.send(bytes('part'));
      if (limit === 'maxAnswer') await response.send(bytes('part'));
      assert.ok(await response.whenGivenUp);
      assert.ok(response.givenUp);
    });
    await assert.rejects(reply.readAll(), mode('limit', { limit, maximum }));
    await served;
    const next = await ask(client, protocol, bytes('again'));
    const nextServed = answer(await server.accept(), async (question, response) => {
      assert.equal(text(question), 'again');
      await response.finish();
    });
    assert.deepEqual(await next.readAll(), []);
    await nextServed;
  }
});

test('the server bounds the question and requires exactly one finished message', { timeout: 3000 }, async () => {
  const { client, server } = pair();
  const limits = { maxQuestion: 3, timeout: 50 };
  for (const [parts, finish, expected] of [
    [['four'], true, mode('limit', { limit: 'maxQuestion', maximum: 3 })],
    [['one', 'two'], true, mode('bad-question')],
    [[], true, mode('bad-question')],
    [['one'], false, mode('limit', { limit: 'timeout', maximum: 50 })],
  ]) {
    const stream = await client.open(protocol);
    for (const part of parts) await stream.send(bytes(part));
    if (finish) await stream.finish();
    await assert.rejects(answer(await server.accept(), () => assert.fail('invalid question reached the handler'), { limits }), expected);
    await assert.rejects(stream.receive(), { reason: 'refused' });
    stream.close();
  }
});

test('abort and link loss wake a working server; an idle wait can time out', { timeout: 3000 }, async () => {
  for (const method of ['abort', 'cancel', 'loss']) {
    const { client, server, lose } = pair();
    const signal = new AbortController();
    const reply = await ask(client, protocol, bytes('ask'), { signal: signal.signal });
    const ready = Promise.withResolvers();
    const served = answer(await server.accept(), async (_, response) => {
      const ended = response.whenGivenUp;
      assert.equal(await Promise.race([ended, delay(25, 'waiting')]), 'waiting');
      assert.ok(!response.givenUp);
      ready.resolve();
      assert.ok(await ended);
      assert.ok(response.givenUp);
    });
    const failed = assert.rejects(reply.nextPart(), mode(method === 'loss' ? 'cut-short' : 'cancelled'));
    await ready.promise;
    if (method === 'abort') signal.abort();
    else if (method === 'cancel') reply.cancel();
    else lose();
    await Promise.all([failed, served]);
  }
});

test('breaking out of async iteration cancels the outstanding answer', { timeout: 3000 }, async () => {
  const { client, server } = pair();
  const reply = await ask(client, protocol, bytes('ask'));
  const served = answer(await server.accept(), async (_, response) => {
    await response.send(bytes('one'));
    assert.ok(await response.whenGivenUp);
  });
  for await (const part of reply) {
    assert.equal(text(part), 'one');
    break;
  }
  await served;
  await assert.rejects(reply.nextPart(), mode('cancelled'));
});

test('abort closes even when the opening frame has not been delivered yet', { timeout: 3000 }, async () => {
  const { client, server, senders } = pair();
  const gate = Promise.withResolvers();
  const started = Promise.withResolvers();
  senders[0] = (body) => {
    if (decodeFrame(body).kind !== 'open') return;
    started.resolve();
    return gate.promise;
  };
  const controller = new AbortController();
  const pending = assert.rejects(ask(client, protocol, bytes('ask'), { signal: controller.signal }), mode('cancelled'));
  await started.promise;
  controller.abort();
  await pending;
  gate.resolve();
  const opened = await server.accept();
  await opened.whenEnded;
  assert.equal(await opened.receive(), null);
  assert.equal(opened.finishedByPeer, false);
  opened.close();
});

test('concurrent calls do not mix and release every slot', { timeout: 3000 }, async () => {
  const count = 8;
  const { client, server } = pair(count);
  for (let round = 0; round < 2; round += 1) {
    const serving = Array.from({ length: count }, async () => answer(await server.accept(), async (question, response) => {
      await response.send(question);
      await response.send(Uint8Array.of(question[0] + 1));
      await response.finish();
    }));
    const asking = Array.from({ length: count }, async (_, i) => {
      const reply = await ask(client, protocol, Uint8Array.of(i));
      assert.deepEqual(await reply.readAll(), [Uint8Array.of(i), Uint8Array.of(i + 1)]);
    });
    await Promise.all([...asking, ...serving]);
  }
});
