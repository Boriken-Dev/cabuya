/** One question and a finished answer over a mux stream. */
import { StreamEnded } from './mux.mjs';

export const DEFAULT_LIMITS = Object.freeze({
  maxQuestion: 1024 * 1024,
  maxPart: 1024 * 1024,
  maxAnswer: 4 * 1024 * 1024,
  timeout: 30_000,
});

/** Call failure. A rejection's `text` is untrusted text from the peer. */
export class AskError extends Error {
  constructor(kind, { reason, text, limit, maximum, cause } = {}) {
    const message = {
      rejected: `the call was ${reason}`,
      'cut-short': 'the call was cut short',
      limit: `the call exceeded ${limit} (${maximum})`,
      cancelled: 'the call was cancelled',
      'bad-question': 'expected exactly one question message',
      channel: 'the channel failed',
    }[kind];
    super(message, { cause });
    this.name = 'AskError';
    Object.assign(this, { kind, reason, text, limit, maximum });
  }
}

const limitError = (limit, maximum) => new AskError('limit', { limit, maximum });

function limitsWith(options) {
  const limits = { ...DEFAULT_LIMITS, ...options };
  for (const name of Object.keys(DEFAULT_LIMITS)) {
    const value = limits[name];
    if (!Number.isSafeInteger(value) || value < 0 || (name === 'timeout' && value > 0x7fffffff)) {
      throw new RangeError(`invalid ${name}`);
    }
  }
  return limits;
}

function ended(reason, text, cause) {
  const kind = ['refused', 'superseded', 'revoked'].includes(reason) ? 'rejected' : 'cut-short';
  return new AskError(kind, { reason, text, cause });
}

function sendError(error, stream) {
  if (error instanceof AskError) return error;
  if (error instanceof StreamEnded) return ended(error.reason, error.text, error);
  if (stream?.ended != null) return ended(stream.ended, stream.endedText, error);
  return new AskError('channel', { cause: error });
}

async function receive(stream) {
  let part;
  try {
    part = await stream.receive();
  } catch (error) {
    // A link lost after the peer's finish takes nothing from what it finished.
    if (stream.finishedByPeer && error instanceof StreamEnded && error.reason === stream.mux.ended) return null;
    throw sendError(error, stream);
  }
  if (part !== null || stream.finishedByPeer) return part;
  throw ended(stream.ended, stream.endedText);
}

class Budget {
  constructor(timeout, signal, onFailure) {
    this.timeout = timeout;
    this.signal = signal;
    this.onFailure = onFailure;
    this.abort = () => this.fail(new AskError('cancelled', { cause: signal?.reason }));
    if (signal?.aborted) this.abort();
    else signal?.addEventListener('abort', this.abort, { once: true });
  }

  start() {
    this.until = performance.now() + this.timeout;
    this.timer = setTimeout(() => this.fail(limitError('timeout', this.timeout)), this.timeout);
  }

  check() {
    if (performance.now() >= this.until) this.fail(limitError('timeout', this.timeout));
    if (this.error) throw this.error;
  }

  stop() {
    clearTimeout(this.timer);
    this.signal?.removeEventListener('abort', this.abort);
    this.stopped = true;
  }

  fail(error) {
    if (this.stopped) return;
    this.error = error;
    this.stop();
    this.interrupt?.(error);
    this.onFailure(error);
  }

  async step(operation) {
    this.check();
    if (this.interrupt) throw new TypeError('a call already has a pending operation');
    const interrupted = new Promise((_, reject) => { this.interrupt = reject; });
    try {
      const value = await Promise.race([interrupted, Promise.resolve().then(() => {
        this.check();
        return operation();
      })]);
      this.check();
      return value;
    } finally {
      this.interrupt = undefined;
    }
  }
}

/**
 * Opens a stream, sends one Uint8Array, and finishes the sending half. `timeout` is in milliseconds from the open.
 * `packFrom` is the stream's, for the question: the answering side asks for itself.
 * The returned answer provides `nextPart()`, `readAll()`, `cancel()`, and async iteration. Use one reader at a time.
 * For example, `const parts = await (await ask(mux, 'echo/1', bytes)).readAll()` collects a finished answer.
 */
export async function ask(mux, protocol, question, { metadata, limits: options, signal, packFrom = null } = {}) {
  const limits = limitsWith(options);
  let stream;
  const budget = new Budget(limits.timeout, signal, () => stream?.close());
  try {
    await budget.step(async () => {
      stream = await mux.open(protocol, metadata);
      stream.packFrom = packFrom;
      if (budget.error) stream.close();
    });
    budget.start();
    await budget.step(() => stream.send(question));
    await budget.step(() => stream.finish());
    return new Answer(stream, limits, budget);
  } catch (error) {
    const failure = sendError(error, stream);
    budget.fail(failure);
    throw failure;
  }
}

class Answer {
  #bytes = 0;
  #whole = false;
  #reading = false;

  constructor(stream, limits, budget) {
    this.stream = stream;
    this.limits = limits;
    this.budget = budget;
  }

  async nextPart() {
    if (this.#whole) return null;
    if (this.#reading) throw new TypeError('a read is already pending');
    this.#reading = true;
    try {
      const part = await this.budget.step(() => receive(this.stream));
      if (part === null) {
        this.#whole = true;
        this.budget.stop();
        this.stream.release();
      } else {
        if (part.length > this.limits.maxPart) throw limitError('maxPart', this.limits.maxPart);
        if (part.length > this.limits.maxAnswer - this.#bytes) throw limitError('maxAnswer', this.limits.maxAnswer);
        this.#bytes += part.length;
      }
      return part;
    } catch (error) {
      this.budget.fail(error);
      throw error;
    } finally {
      this.#reading = false;
    }
  }

  async readAll() {
    const parts = [];
    for await (const part of this) parts.push(part);
    return parts;
  }

  cancel() {
    this.budget.abort();
  }

  [Symbol.asyncIterator]() {
    return {
      next: async () => {
        const value = await this.nextPart();
        return value === null ? { done: true } : { value, done: false };
      },
      return: async () => {
        this.cancel();
        return { done: true };
      },
    };
  }
}

/**
 * Reads exactly one bounded question and its finish from an accepted stream, then calls `handler(question, reply)`.
 * Await `reply.send(part)` for each part, then `reply.finish()`, or call `reply.refuse(text)`. Returning closes the stream.
 * `reply.givenUp` is a flag. `reply.whenGivenUp` resolves with that flag on termination, including link loss.
 * `packFrom` sets the stream's, for the parts; without it the stream keeps what it had.
 */
export async function answer(stream, handler, { limits: options, packFrom } = {}) {
  if (packFrom !== undefined) stream.packFrom = packFrom;
  const reply = new Answerer(stream);
  try {
    const limits = limitsWith(options);
    const budget = new Budget(limits.timeout, undefined, (error) => reply.refuse(error.message));
    budget.start();
    let question;
    try {
      question = await budget.step(() => receive(stream));
      if (question === null) throw new AskError('bad-question');
      if (question.length > limits.maxQuestion) throw limitError('maxQuestion', limits.maxQuestion);
      if (await budget.step(() => receive(stream)) !== null) throw new AskError('bad-question');
    } catch (error) {
      budget.fail(error);
      throw error;
    } finally {
      budget.stop();
    }
    return await handler(question, reply);
  } finally {
    stream.close();
  }
}

class Answerer {
  #settled = false;

  constructor(stream) {
    this.stream = stream;
  }

  async send(part) {
    try { await this.stream.send(part); }
    catch (error) { throw sendError(error, this.stream); }
  }

  async finish() {
    try { await this.stream.finish(); }
    catch (error) { throw sendError(error, this.stream); }
    this.#settled = true;
    this.stream.close();
  }

  refuse(text) {
    this.#settled = true;
    this.stream.close('refused', text);
  }

  get givenUp() {
    return !this.#settled && this.stream.ended !== null;
  }

  get whenGivenUp() {
    return this.stream.whenEnded.then(() => this.givenUp);
  }
}
