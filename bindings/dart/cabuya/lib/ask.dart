part of 'cabuya.dart';

/// Byte bounds and a deadline for one question and answer.
final class AskLimits {
  const AskLimits({
    this.maxQuestion = 1024 * 1024,
    this.maxPart = 1024 * 1024,
    this.maxAnswer = 4 * 1024 * 1024,
    this.timeout = const Duration(seconds: 30),
  });

  final int maxQuestion;
  final int maxPart;
  final int maxAnswer;
  final Duration timeout;

  void _validate() {
    if (maxQuestion < 0 || maxPart < 0 || maxAnswer < 0 || timeout.isNegative) {
      throw ArgumentError('call limits must be non-negative');
    }
  }
}

/// A call failure. For a rejection, [text] is untrusted text from the peer.
final class AskError implements Exception {
  const AskError._(
    this.kind, {
    this.reason,
    this.text,
    this.limit,
    this.maximum,
    this.cause,
  });

  /// `rejected`, `cut-short`, `limit`, `cancelled`, `bad-question`, or `channel`.
  final String kind;
  final String? reason;
  final String? text;
  final String? limit;

  /// The configured byte count or duration when [kind] is `limit`.
  final Object? maximum;
  final Object? cause;

  @override
  String toString() => switch (kind) {
    'rejected' => 'the call was $reason',
    'cut-short' => 'the call was cut short',
    'limit' => 'the call exceeded $limit ($maximum)',
    'cancelled' => 'the call was cancelled',
    'bad-question' => 'expected exactly one question message',
    _ => 'the channel failed',
  };
}

AskError _callLimit(String limit, Object maximum) =>
    AskError._('limit', limit: limit, maximum: maximum);

AskError _callEnd(String? reason, String text, [Object? cause]) => AskError._(
  switch (reason) {
    'refused' || 'superseded' || 'revoked' => 'rejected',
    _ => 'cut-short',
  },
  reason: reason,
  text: text,
  cause: cause,
);

AskError _callFailure(Object error, MuxStream? stream) {
  if (error is AskError) return error;
  if (error is StreamEnded) return _callEnd(error.reason, error.text, error);
  if (stream != null && stream._ended != null) {
    return _callEnd(stream._ended, stream._endedText, error);
  }
  return AskError._('channel', cause: error);
}

Future<Uint8List?> _readCall(MuxStream stream) async {
  final Uint8List? part;
  try {
    part = await stream.receive();
  } on StreamEnded catch (error) {
    if (stream.finishedByPeer && stream._mux.ended == error.reason) return null;
    throw _callEnd(error.reason, error.text, error);
  }
  if (part != null || stream.finishedByPeer) return part;
  throw _callEnd(stream._ended, stream._endedText);
}

final class _CallBudget {
  _CallBudget(this.timeout, this.onFailure) {
    _timer = Timer(timeout, _expire);
  }

  final Duration timeout;
  final void Function(AskError) onFailure;
  final Stopwatch _clock = Stopwatch()..start();
  late final Timer _timer;
  AskError? _error;
  bool _stopped = false;
  void Function(AskError)? _interrupt;

  void _expire() => fail(_callLimit('timeout', timeout));

  void stop() {
    _stopped = true;
    _timer.cancel();
    _clock.stop();
  }

  void fail(AskError error) {
    if (_stopped) return;
    _error = error;
    stop();
    _interrupt?.call(error);
    onFailure(error);
  }

  void _check() {
    if (_clock.elapsed >= timeout) _expire();
    if (_error case final error?) throw error;
  }

  Future<T> step<T>(Future<T> Function() operation) async {
    _check();
    final interrupted = Completer<T>();
    _interrupt = interrupted.completeError;
    try {
      final value = await Future.any([
        interrupted.future,
        Future.sync(operation),
      ]);
      _check();
      return value;
    } finally {
      _interrupt = null;
    }
  }
}

/// Opens [protocol] with [metadata], sends one question, and finishes sending.
/// [packFrom] is the stream's [MuxStream.packFrom], for the question: the answering side asks for itself.
/// The deadline starts after the open. For example:
///
/// ```dart
/// final reply = await ask(mux, 'echo/1', bytes);
/// final parts = await reply.readAll();
/// ```
Future<Answer> ask(
  Mux mux,
  String protocol,
  Uint8List question, {
  Uint8List? metadata,
  AskLimits limits = const AskLimits(),
  int? packFrom,
}) async {
  limits._validate();
  final MuxStream stream;
  try {
    stream = await mux.open(protocol, metadata);
  } catch (error) {
    throw _callFailure(error, null);
  }
  stream.packFrom = packFrom;
  final budget = _CallBudget(limits.timeout, (_) => stream.close());
  try {
    await budget.step(() => stream.send(question));
    await budget.step(stream.finish);
    return Answer._(stream, limits, budget);
  } catch (error) {
    final failure = _callFailure(error, stream);
    budget.fail(failure);
    throw failure;
  }
}

/// The reading half of a call. Use one reader at a time.
final class Answer {
  Answer._(this._stream, this._limits, this._budget);

  final MuxStream _stream;
  final AskLimits _limits;
  final _CallBudget _budget;
  int _bytes = 0;
  bool _whole = false;
  bool _reading = false;

  /// Reads one part. `null` certifies a finished answer, including an empty one.
  Future<Uint8List?> nextPart() async {
    if (_whole) return null;
    if (_reading) throw StateError('a read is already pending');
    _reading = true;
    try {
      final part = await _budget.step(() => _readCall(_stream));
      if (part == null) {
        _whole = true;
        _budget.stop();
        _stream._release();
      } else {
        if (part.length > _limits.maxPart) {
          throw _callLimit('maxPart', _limits.maxPart);
        }
        if (part.length > _limits.maxAnswer - _bytes) {
          throw _callLimit('maxAnswer', _limits.maxAnswer);
        }
        _bytes += part.length;
      }
      return part;
    } on AskError catch (error) {
      _budget.fail(error);
      rethrow;
    } finally {
      _reading = false;
    }
  }

  /// Collects the remaining parts and returns them only on a finished answer.
  Future<List<Uint8List>> readAll() async => [
    await for (final part in parts) part,
  ];

  /// Gives up on an outstanding answer and closes its stream.
  void cancel() => _budget.fail(const AskError._('cancelled'));

  /// Streams the remaining parts. Cancelling the subscription gives up on the call.
  Stream<Uint8List> get parts {
    late final StreamController<Uint8List> controller;
    var pumping = false;
    var cancelled = false;
    Future<void> pump() async {
      if (pumping) return;
      pumping = true;
      try {
        while (!cancelled && !controller.isPaused) {
          final part = await nextPart();
          if (cancelled) return;
          if (part == null) {
            unawaited(controller.close());
            return;
          }
          controller.add(part);
        }
      } catch (error, stack) {
        if (!cancelled) {
          controller.addError(error, stack);
          unawaited(controller.close());
        }
      } finally {
        pumping = false;
      }
    }

    controller = StreamController<Uint8List>(
      onListen: pump,
      onResume: pump,
      onCancel: () {
        cancelled = true;
        cancel();
      },
    );
    return controller.stream;
  }
}

/// Reads a bounded question and its finish, invokes [handler], and closes the stream when the handler leaves.
/// [packFrom] sets the stream's [MuxStream.packFrom], for the parts; without it the stream keeps what it had.
Future<T> answer<T>(
  MuxStream stream,
  FutureOr<T> Function(Uint8List question, Answerer reply) handler, {
  AskLimits limits = const AskLimits(),
  int? packFrom,
}) async {
  if (packFrom != null) stream.packFrom = packFrom;
  final reply = Answerer._(stream);
  try {
    limits._validate();
    final budget = _CallBudget(
      limits.timeout,
      (error) => reply.refuse(error.toString()),
    );
    final Uint8List question;
    try {
      final first = await budget.step(() => _readCall(stream));
      if (first == null) throw const AskError._('bad-question');
      if (first.length > limits.maxQuestion) {
        throw _callLimit('maxQuestion', limits.maxQuestion);
      }
      if (await budget.step(() => _readCall(stream)) != null) {
        throw const AskError._('bad-question');
      }
      question = first;
    } on AskError catch (error) {
      budget.fail(error);
      rethrow;
    } finally {
      budget.stop();
    }
    return await handler(question, reply);
  } finally {
    stream.close();
  }
}

/// The sending half of a server's call.
final class Answerer {
  Answerer._(this._stream);

  final MuxStream _stream;
  bool _settled = false;

  /// Sends one part as a mux message.
  Future<void> send(Uint8List part) async {
    try {
      await _stream.send(part);
    } catch (error) {
      throw _callFailure(error, _stream);
    }
  }

  /// Marks the answer whole and closes the stream.
  Future<void> finish() async {
    try {
      await _stream.finish();
    } catch (error) {
      throw _callFailure(error, _stream);
    }
    _settled = true;
    _stream.close();
  }

  /// Refuses the call with words, including after sending parts.
  void refuse(String text) {
    _settled = true;
    _stream.close(CloseReason.refused, text);
  }

  /// Whether the stream ended while work was outstanding, including loss of the link.
  bool get givenUp => !_settled && _stream._ended != null;

  /// Completes with [givenUp] when the stream ends. Use `Future.timeout` for a bounded wait.
  Future<bool> get whenGivenUp async {
    await _stream.whenEnded;
    return givenUp;
  }
}
