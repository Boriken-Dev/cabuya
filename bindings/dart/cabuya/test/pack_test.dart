// Packed messages. Nothing here needs dart:io, so it also runs on the web: `dart test -p chrome` or `-p node`.
import 'dart:async';
import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';

import 'package:cabuya/cabuya.dart';
import 'package:cabuya/src/pack.dart' as pack;
import 'package:test/test.dart';

const _wait = Duration(seconds: 10);

Uint8List _bytes(String text) => Uint8List.fromList(utf8.encode(text));

/// A list of records, as a long answer is: it packs to a fraction of itself.
Uint8List _listing(int entries) => _bytes(
  jsonEncode([
    for (var id = 0; id < entries; id++)
      {'id': id, 'name': 'entry $id', 'kind': 'contact', 'active': id % 3 == 0},
  ]),
);

Uint8List _noise(int length) {
  final random = Random(length);
  return Uint8List.fromList(
    List.generate(length, (_) => random.nextInt(256), growable: false),
  );
}

/// [message] as a packed frame of it carries it.
Future<Uint8List> _packed(Uint8List message) async =>
    (await pack.deflate(message))!;

/// The deflate stream of [message], without the length ahead of it.
Future<Uint8List> _deflated(Uint8List message) async =>
    Uint8List.sublistView(await _packed(message), 4);

/// What a packed frame of a whole message carries, when it says it holds [length] bytes and [stream] is its deflate.
Uint8List _saying(int length, List<int> stream) {
  final body = Uint8List(4 + stream.length)
    ..setRange(4, 4 + stream.length, stream);
  ByteData.sublistView(body).setUint32(0, length, Endian.little);
  return body;
}

/// Long enough for what was sent in memory to arrive.
Future<void> _settled() =>
    Future<void>.delayed(const Duration(milliseconds: 50));

/// One side of a link in memory, keeping what it sent.
final class _End {
  final incoming = StreamController<Uint8List>();
  final List<Uint8List> sent = [];

  Mux mux(_End peer, Side side, [MuxLimits limits = const MuxLimits()]) => Mux(
    incoming: incoming.stream,
    send: (message) async {
      sent.add(message);
      peer.incoming.add(message);
    },
    side: side,
    limits: limits,
  );

  int get bytes => sent.fold(0, (sum, message) => sum + message.length);
  Iterable<Frame> get frames => sent.map((message) => Frame.decode(message)!);

  /// Each frame's kind, a credit on stream 0 named for what it says.
  List<Type> get kinds => [
    for (final frame in frames)
      frame is CreditFrame && frame.stream == 0 ? _Unpacks : frame.runtimeType,
  ];
}

/// Stands in a list of kinds for a credit on stream 0.
abstract final class _Unpacks {}

/// A link with one stream open on it, and each side's say of what it unpacks arrived.
Future<
  ({
    _End a,
    _End b,
    Mux client,
    Mux server,
    MuxStream stream,
    MuxStream incoming,
  })
>
_joined({
  MuxLimits client = const MuxLimits(),
  MuxLimits server = const MuxLimits(),
}) async {
  final a = _End();
  final b = _End();
  final dialed = a.mux(b, Side.dialed, client);
  final answered = b.mux(a, Side.answered, server);
  final stream = await dialed.open('x');
  final incoming = (await answered.accept().timeout(_wait))!;
  await _settled();
  return (
    a: a,
    b: b,
    client: dialed,
    server: answered,
    stream: stream,
    incoming: incoming,
  );
}

/// A peer by hand, against a real mux.
final class _Against {
  _Against({MuxLimits limits = const MuxLimits(), Side side = Side.answered}) {
    mux = Mux(
      incoming: _in.stream,
      send: (message) async => sent.add(Frame.decode(message)!),
      side: side,
      limits: limits,
    );
  }
  final _in = StreamController<Uint8List>();
  final List<Frame> sent = [];
  late final Mux mux;
  void frame(Frame frame) => _in.add(frame.encode());
}

Matcher _ended(String reason) =>
    throwsA(isA<StreamEnded>().having((e) => e.reason, 'reason', reason));

void main() {
  test(
    'long messages cross packed, in parts and in order with plain ones',
    () async {
      const limits = MuxLimits(maxFrame: 1024);
      final (:a, :b, :stream, :incoming, client: _, server: _) = await _joined(
        client: limits,
        server: limits,
      );
      final long = _listing(2000);
      final noise = _noise(5000);
      final before = a.bytes;
      stream.packFrom = 200;
      final sends = [
        stream.send(long),
        stream.send(_bytes('short')),
        stream.send(noise),
      ];
      stream.packFrom = null;
      sends.add(stream.send(long));
      stream.packFrom = 200;
      sends
        ..add(stream.send(long))
        ..add(stream.finish());
      await Future.wait(sends).timeout(_wait);
      for (final expected in [long, _bytes('short'), noise, long, long]) {
        expect(await incoming.receive().timeout(_wait), expected);
      }
      expect(await incoming.receive().timeout(_wait), isNull);
      expect(incoming.finishedByPeer, isTrue);
      final frames = a.frames.toList();
      expect(
        [
          for (final frame in frames)
            if (frame is DataFrame || frame is PackedFrame) frame.runtimeType,
        ],
        [PackedFrame, DataFrame, DataFrame, DataFrame, PackedFrame],
        reason:
            'the short one, the one that would not shrink and the one not asked for are plain',
      );
      expect(
        frames.indexed.any(
          (at) => at.$2 is PackedFrame && frames[at.$1 - 1] is MoreFrame,
        ),
        isTrue,
        reason: 'a packed message is cut into parts too',
      );
      expect(
        a.bytes - before,
        lessThan(long.length + noise.length + long.length ~/ 2),
      );
      expect(b.frames.whereType<PackedFrame>(), isEmpty);
    },
  );

  test(
    'a message goes plain unless its length and its deflate are shorter than it',
    () async {
      final (:a, :stream, :incoming, b: _, client: _, server: _) =
          await _joined();
      stream.packFrom = 1;
      final message = Uint8List(8)..fillRange(0, 8, 7);
      final deflated = (await _deflated(message)).length;
      expect(deflated, lessThan(message.length));
      expect(4 + deflated, greaterThanOrEqualTo(message.length));
      await stream.send(message);
      expect(await incoming.receive().timeout(_wait), message);
      expect(a.kinds, isNot(contains(PackedFrame)));
      final longer = Uint8List(64)..fillRange(0, 64, 7);
      await stream.send(longer);
      expect(await incoming.receive().timeout(_wait), longer);
      expect(a.frames.whereType<PackedFrame>().single.body.sublist(0, 4), [
        64,
        0,
        0,
        0,
      ]);
    },
  );

  test('a peer that never says it unpacks is sent everything plain', () async {
    for (final side in Side.values) {
      final peer = _Against(side: side);
      final MuxStream stream;
      if (side == Side.answered) {
        peer.frame(OpenFrame(1, 'x'));
        stream = (await peer.mux.accept().timeout(_wait))!;
      } else {
        stream = await peer.mux.open('x');
      }
      // Credit on the stream itself says nothing about what the peer unpacks.
      peer.frame(const CreditFrame(1, 1));
      await _settled();
      stream.packFrom = 1;
      await stream.send(_listing(100)).timeout(_wait);
      expect(
        peer.sent.whereType<DataFrame>().single.body,
        _listing(100),
        reason: '$side',
      );
      expect(peer.sent.whereType<PackedFrame>(), isEmpty, reason: '$side');
      expect(peer.mux.ended, isNull, reason: '$side');
    }
  });

  test(
    'the side that connected opens before it says what it unpacks',
    () async {
      final (:a, :b, client: _, server: _, stream: _, incoming: _) =
          await _joined();
      expect(a.kinds.take(2), [OpenFrame, _Unpacks]);
      expect(b.kinds.first, _Unpacks);
      expect(a.kinds.where((kind) => kind == _Unpacks), hasLength(1));

      final quiet = _End();
      final other = _End();
      final client = quiet.mux(
        other,
        Side.dialed,
        const MuxLimits(heartbeat: Heartbeat(Duration(milliseconds: 5), 1000)),
      );
      final server = other.mux(quiet, Side.answered);
      await _settled();
      expect(
        quiet.kinds,
        isNot(contains(_Unpacks)),
        reason: 'a ping is no answer',
      );
      final opened = await server.open('x');
      await opened.send(_bytes('hello'));
      await (await client.accept().timeout(_wait))!.receive().timeout(_wait);
      await _settled();
      expect(
        quiet.kinds,
        contains(_Unpacks),
        reason: 'a side that opens none says it with its first answer',
      );
      await client.close();
    },
  );

  test('packing one stream does not hold another', () async {
    final (:client, :server, :stream, :incoming, a: _, b: _) = await _joined();
    final other = await client.open('y');
    final theirs = (await server.accept().timeout(_wait))!;
    final order = <String>[];
    stream.packFrom = 100;
    final long = _listing(100000);
    final reads = Future.wait([
      incoming.receive().then((_) => order.add('long')),
      theirs.receive().then((_) => order.add('short')),
    ]);
    await Future.wait([stream.send(long), other.send(_bytes('not held'))]);
    await reads.timeout(_wait);
    expect(order, ['short', 'long']);
  }, testOn: 'browser || node');

  test(
    'what trySend took goes before an orderly close, and as it was then',
    () async {
      final (:a, :stream, :incoming, b: _, client: _, server: _) =
          await _joined();
      stream.packFrom = 1;
      final buffer = _listing(50);
      expect(stream.trySend(buffer), isTrue);
      buffer.fillRange(0, buffer.length, 0);
      stream.close();
      expect(await incoming.receive().timeout(_wait), _listing(50));
      expect(await incoming.receive().timeout(_wait), isNull);
      expect(
        [
          for (final kind in a.kinds)
            if (kind == PackedFrame || kind == CloseFrame) kind,
        ],
        [PackedFrame, CloseFrame],
      );
    },
  );

  test('messages are read in the order they came', () async {
    final (:stream, :incoming, a: _, b: _, client: _, server: _) =
        await _joined();
    stream.packFrom = 100;
    await stream.send(_listing(3000));
    await stream.send(_bytes('plain'));
    await _settled();
    final order = <int>[];
    await Future.wait([
      incoming.receive().then((message) => order.add(message!.length)),
      incoming.receive().then((message) => order.add(message!.length)),
    ]).timeout(_wait);
    expect(order, [_listing(3000).length, 5]);
  });

  test(
    'a window of packed messages nobody reads is held, and the sender stops at it',
    () async {
      const limits = MuxLimits(window: 1024);
      final (:a, :stream, :incoming, b: _, client: _, server: _) =
          await _joined(client: limits, server: limits);
      final message = Uint8List(64 * 1024)..fillRange(0, 64 * 1024, 7);
      stream.packFrom = 1;
      var sent = 0;
      unawaited(
        () async {
          for (; sent < 1000; sent++) {
            await stream.send(message);
          }
        }().catchError((Object _) {}),
      );
      await Future<void>.delayed(const Duration(milliseconds: 500));
      final each = a.frames.whereType<PackedFrame>().first.body.length;
      expect(each, lessThan(200));
      expect(
        sent,
        (1024 / each).ceil(),
        reason: 'credit counts what crossed the link',
      );
      expect((await incoming.receive().timeout(_wait))!.length, message.length);
      stream.close(CloseReason.revoked);
    },
  );

  test(
    'credit that comes back while a stream is below zero leaves it below zero',
    () async {
      const limits = MuxLimits(window: 8);
      final (:stream, :incoming, a: _, b: _, client: _, server: _) =
          await _joined(client: limits, server: limits);
      expect(stream.trySend(Uint8List(4)), isTrue);
      expect(stream.trySend(Uint8List(4096)), isTrue);
      expect((await incoming.receive().timeout(_wait))!.length, 4);
      await _settled();
      expect(stream.trySend(Uint8List(1)), isFalse);
      expect((await incoming.receive().timeout(_wait))!.length, 4096);
      await _settled();
      // All of it read, the credit is the window again and no more.
      expect(stream.trySend(Uint8List(8)), isTrue);
      expect(stream.trySend(Uint8List(1)), isFalse);
    },
  );

  test('a bomb breaks its stream and others go on', () async {
    const max = 64 * 1024;
    const size = 8 * 1024 * 1024;
    final bomb = await _deflated(Uint8List(size));
    // Small enough to arrive, so it is the unpacking that has to stop it.
    expect(bomb.length, lessThan(16 * 1024));
    // It says what it holds, past the limit, or it says less.
    for (final length in [size, 1000, max]) {
      final peer = _Against(limits: const MuxLimits(maxMessage: max));
      peer
        ..frame(OpenFrame(1, 'x'))
        ..frame(OpenFrame(3, 'x'))
        ..frame(PackedFrame(1, _saying(length, bomb)));
      final broken = (await peer.mux.accept().timeout(_wait))!;
      final other = (await peer.mux.accept().timeout(_wait))!;
      await _settled();
      await expectLater(broken.receive().timeout(_wait), _ended('broken'));
      await expectLater(broken.receive().timeout(_wait), _ended('broken'));
      final told = peer.sent.whereType<CloseFrame>().single;
      expect([told.stream, told.reason], [1, CloseReason.broken]);
      peer.frame(DataFrame(3, _bytes('still here')));
      expect(await other.receive().timeout(_wait), _bytes('still here'));
      expect(peer.mux.ended, isNull);
    }
  });

  test(
    'what does not unpack to the length it says breaks its stream',
    () async {
      final message = _listing(20);
      final whole = await _deflated(message);
      final cases = {
        'garbage': _saying(8, [0xff, 0xff, 0xff, 0xff]),
        'cut': _saying(
          message.length,
          Uint8List.sublistView(whole, 0, whole.length >> 1),
        ),
        'longer than it says': _saying(message.length - 1, whole),
        'shorter than it says': _saying(message.length + 1, whole),
        'a length of nothing': _saying(0, whole),
        'a length over the limit': _saying(16 * 1024 * 1024 + 1, whole),
        'nothing under a length of one': _saying(1, [3, 0]),
        'no deflate': Uint8List.fromList([1, 0, 0, 0]),
        'no length': Uint8List.fromList([1]),
      };
      for (final MapEntry(key: name, value: body) in cases.entries) {
        final peer = _Against();
        peer
          ..frame(OpenFrame(1, 'x'))
          ..frame(PackedFrame(1, body));
        final stream = (await peer.mux.accept().timeout(_wait))!;
        await _settled();
        await expectLater(
          stream.receive().timeout(_wait),
          _ended('broken'),
          reason: name,
        );
        expect(peer.mux.ended, isNull, reason: name);
      }
    },
  );

  test(
    'a message over the receiver limit breaks its stream, also one the peer has closed',
    () async {
      final (:a, :stream, :incoming, b: _, client: _, server: _) =
          await _joined(server: const MuxLimits(maxMessage: 1000));
      stream.packFrom = 1;
      await stream.send(Uint8List(1001));
      stream.close();
      await _settled();
      expect(a.kinds, contains(PackedFrame));
      await expectLater(incoming.receive().timeout(_wait), _ended('broken'));
      await expectLater(incoming.receive().timeout(_wait), _ended('broken'));
    },
  );

  test('a packed frame to a side that said nothing ends the link', () async {
    final body = await _packed(_bytes('hello'));
    // The side that connected has not said it until it opens.
    final peer = _Against(side: Side.dialed);
    peer.frame(PackedFrame(1, body));
    await _settled();
    expect(peer.mux.ended, 'protocol');
  });

  test(
    'a call packs its question and its parts, and limits count unpacked bytes',
    () async {
      final a = _End();
      final b = _End();
      final client = a.mux(b, Side.dialed);
      final server = b.mux(a, Side.answered);
      await _settled();
      final question = _listing(200);
      final part = _listing(500);
      unawaited(() async {
        for (;;) {
          final stream = await server.accept();
          if (stream == null) return;
          unawaited(
            answer(stream, (asked, reply) async {
              expect(asked, question);
              await reply.send(part);
              await reply.send(part);
              await reply.finish();
            }, packFrom: 100).catchError((Object _) {}),
          );
        }
      }());
      final reply = await ask(client, 'x', question, packFrom: 100);
      expect(await reply.readAll().timeout(_wait), [part, part]);
      expect(a.bytes, lessThan(question.length ~/ 2));
      expect(b.bytes, lessThan(part.length ~/ 2));
      for (final (limits, limit) in [
        (AskLimits(maxPart: part.length - 1), 'maxPart'),
        (AskLimits(maxAnswer: 2 * part.length - 1), 'maxAnswer'),
      ]) {
        final call = await ask(
          client,
          'x',
          question,
          limits: limits,
          packFrom: 100,
        );
        await expectLater(
          call.readAll().timeout(_wait),
          throwsA(isA<AskError>().having((e) => e.limit, 'limit', limit)),
        );
      }
    },
  );
}
