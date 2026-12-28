@TestOn('vm')
library;

import 'dart:async';
import 'dart:convert';
import 'dart:typed_data';

import 'package:cabuya/cabuya.dart';
import 'package:test/test.dart';

Uint8List _bytes(String text) => Uint8List.fromList(utf8.encode(text));
String _text(Uint8List part) => utf8.decode(part);

const _protocol = 'example/1';

/// A client and a server in memory, with the frames each sent and ways to end the link.
final class _Pair {
  _Pair([int count = 1]) {
    final limits = MuxLimits(
      maxStreams: count,
      maxPerProtocol: count,
      maxPendingOpens: count,
      maxFrame: 128,
    );
    Mux end(int me, Side side) => Mux(
      incoming: _in[me].stream,
      send: (message) async {
        sent[me].add(Frame.decode(message)!);
        if (!_in[1 - me].isClosed) _in[1 - me].add(message);
      },
      side: side,
      limits: limits,
    );
    client = end(0, Side.dialed);
    server = end(1, Side.answered);
  }

  final _in = [StreamController<Uint8List>(), StreamController<Uint8List>()];
  final List<List<Frame>> sent = [[], []];
  late final Mux client;
  late final Mux server;

  void lose() {
    for (final end in _in) {
      unawaited(end.close());
    }
  }

  /// A message no peer may send, to both ends.
  void breakLink() {
    for (final end in _in) {
      end.add(Uint8List.fromList([255]));
    }
  }

  Future<MuxStream> accept() async => (await server.accept())!;
}

Matcher _fails(
  String kind, {
  String? reason,
  String? text,
  String? limit,
  Object? maximum,
}) {
  var error = isA<AskError>().having((e) => e.kind, 'kind', kind);
  if (reason != null) error = error.having((e) => e.reason, 'reason', reason);
  if (text != null) error = error.having((e) => e.text, 'text', text);
  if (limit != null) error = error.having((e) => e.limit, 'limit', limit);
  if (maximum != null) {
    error = error.having((e) => e.maximum, 'maximum', maximum);
  }
  return throwsA(error);
}

void main() {
  group('a call', () {
    test(
      'is answered part by part or all at once, empty and fragmented included',
      () async {
        final pair = _Pair();
        final large = Uint8List(8193)..fillRange(0, 8193, 7);
        final served = [
          [_bytes('one')],
          [_bytes('one'), large],
          <Uint8List>[],
          [_bytes('a'), _bytes('b')],
        ];
        for (final (index, parts) in served.indexed) {
          final reply = await ask(
            pair.client,
            _protocol,
            _bytes('ask'),
            metadata: _bytes('meta'),
          );
          final stream = await pair.accept();
          expect(stream.metadata, _bytes('meta'));
          final serving = answer(stream, (question, response) async {
            expect(_text(question), 'ask');
            final gaveUp = response.whenGivenUp;
            for (final part in parts) {
              await response.send(part);
            }
            await response.finish();
            expect(response.givenUp, isFalse);
            expect(await gaveUp, isFalse);
          });
          if (index == 1) {
            for (final part in parts) {
              expect(await reply.nextPart(), part);
            }
            expect(await reply.nextPart(), isNull);
          } else {
            expect(await reply.readAll(), parts);
          }
          reply.cancel();
          expect(await reply.nextPart(), isNull);
          await serving;
        }
        expect(pair.sent[1].whereType<MoreFrame>(), isNotEmpty);
        expect(pair.sent[0].whereType<CloseFrame>(), isEmpty);
      },
    );

    test(
      'rejected before or after parts keeps the words and the parts read',
      () async {
        final pair = _Pair();
        for (final (reason, count) in [
          (CloseReason.refused, 0),
          (CloseReason.refused, 2),
          (CloseReason.superseded, 2),
          (CloseReason.revoked, 2),
        ]) {
          final reply = await ask(pair.client, _protocol, _bytes('ask'));
          final stream = await pair.accept();
          final serving = answer(stream, (_, response) async {
            for (var i = 0; i < count; i++) {
              await response.send(_bytes('part $i'));
            }
            if (reason == CloseReason.refused) {
              response.refuse('the words');
            } else {
              stream.close(reason, 'the words');
            }
          });
          for (var i = 0; i < count; i++) {
            expect(_text((await reply.nextPart())!), 'part $i');
          }
          final rejected = _fails(
            'rejected',
            reason: reason.name,
            text: 'the words',
          );
          await expectLater(reply.nextPart(), rejected);
          await expectLater(reply.readAll(), rejected);
          await serving;
        }
      },
    );

    test('left by its handler without finish is cut short', () async {
      final pair = _Pair();
      final reply = await ask(pair.client, _protocol, _bytes('ask'));
      final serving = answer(await pair.accept(), (_, _) {});
      await expectLater(reply.readAll(), _fails('cut-short'));
      await serving;
    });

    test(
      'on a link lost or a stream broken after two parts is cut short',
      () async {
        for (final way in ['lose', 'breakLink', 'broken']) {
          final pair = _Pair();
          final reply = await ask(pair.client, _protocol, _bytes('ask'));
          final stream = await pair.accept();
          final serving = answer(stream, (_, response) async {
            await response.send(_bytes('one'));
            await response.send(_bytes('two'));
            expect(await response.whenGivenUp, isTrue);
          });
          expect(_text((await reply.nextPart())!), 'one');
          expect(_text((await reply.nextPart())!), 'two');
          switch (way) {
            case 'lose':
              pair.lose();
            case 'breakLink':
              pair.breakLink();
            default:
              stream.close(CloseReason.broken);
          }
          await expectLater(reply.nextPart(), _fails('cut-short'), reason: way);
          await serving;
        }
      },
    );

    test(
      'past a limit closes its stream and leaves room for the next',
      () async {
        final pair = _Pair();
        for (final (limits, name, maximum) in [
          (const AskLimits(maxPart: 3), 'maxPart', 3),
          (const AskLimits(maxAnswer: 7), 'maxAnswer', 7),
          (
            const AskLimits(timeout: Duration(milliseconds: 70)),
            'timeout',
            const Duration(milliseconds: 70),
          ),
        ]) {
          final reply = await ask(
            pair.client,
            _protocol,
            _bytes('ask'),
            limits: limits,
          );
          final serving = answer(await pair.accept(), (_, response) async {
            if (name != 'timeout') await response.send(_bytes('part'));
            if (name == 'maxAnswer') await response.send(_bytes('part'));
            expect(await response.whenGivenUp, isTrue);
            expect(response.givenUp, isTrue);
          });
          await expectLater(
            reply.readAll(),
            _fails('limit', limit: name, maximum: maximum),
          );
          await serving;
          final next = await ask(pair.client, _protocol, _bytes('again'));
          final nextServing = answer(await pair.accept(), (
            question,
            response,
          ) async {
            expect(_text(question), 'again');
            await response.finish();
          });
          expect(await next.readAll(), isEmpty);
          await nextServing;
        }
      },
    );

    test(
      'has its question bounded and read as exactly one finished message',
      () async {
        final pair = _Pair();
        const limits = AskLimits(
          maxQuestion: 3,
          timeout: Duration(milliseconds: 50),
        );
        for (final (parts, finish, expected) in [
          (['four'], true, _fails('limit', limit: 'maxQuestion', maximum: 3)),
          (['one', 'two'], true, _fails('bad-question')),
          (<String>[], true, _fails('bad-question')),
          (
            ['one'],
            false,
            _fails(
              'limit',
              limit: 'timeout',
              maximum: const Duration(milliseconds: 50),
            ),
          ),
        ]) {
          final stream = await pair.client.open(_protocol);
          for (final part in parts) {
            await stream.send(_bytes(part));
          }
          if (finish) await stream.finish();
          await expectLater(
            answer(
              await pair.accept(),
              (_, _) => fail('an invalid question reached the handler'),
              limits: limits,
            ),
            expected,
          );
          await expectLater(
            stream.receive(),
            throwsA(
              isA<StreamEnded>().having((e) => e.reason, 'reason', 'refused'),
            ),
          );
          stream.close();
        }
      },
    );

    test(
      'given up wakes a server that is still working, and an idle wait times out',
      () async {
        for (final way in ['cancel', 'subscription', 'lose']) {
          final pair = _Pair();
          final reply = await ask(pair.client, _protocol, _bytes('ask'));
          final ready = Completer<void>();
          final serving = answer(await pair.accept(), (_, response) async {
            await expectLater(
              response.whenGivenUp.timeout(const Duration(milliseconds: 25)),
              throwsA(isA<TimeoutException>()),
            );
            expect(response.givenUp, isFalse);
            ready.complete();
            expect(await response.whenGivenUp, isTrue);
            expect(response.givenUp, isTrue);
          });
          final subscription = way == 'subscription'
              ? reply.parts.listen((_) => fail('no part was sent'))
              : null;
          final failed = way == 'subscription'
              ? Future<void>.value()
              : expectLater(
                  reply.nextPart(),
                  _fails(way == 'lose' ? 'cut-short' : 'cancelled'),
                );
          await ready.future;
          if (subscription != null) {
            await subscription.cancel();
          } else if (way == 'cancel') {
            reply.cancel();
          } else {
            pair.lose();
          }
          await failed;
          await serving;
        }
      },
    );

    test('left in the middle of an await for is given up', () async {
      final pair = _Pair();
      final reply = await ask(pair.client, _protocol, _bytes('ask'));
      final serving = answer(await pair.accept(), (_, response) async {
        await response.send(_bytes('one'));
        expect(await response.whenGivenUp, isTrue);
      });
      await for (final part in reply.parts) {
        expect(_text(part), 'one');
        break;
      }
      await serving;
      await expectLater(reply.nextPart(), _fails('cancelled'));
    });

    test(
      'runs beside many others without mixing and frees every slot',
      () async {
        const count = 8;
        final pair = _Pair(count);
        for (var round = 0; round < 2; round++) {
          final serving = [
            for (var i = 0; i < count; i++)
              pair.accept().then(
                (stream) => answer(stream, (question, response) async {
                  await response.send(question);
                  await response.send(Uint8List.fromList([question[0] + 1]));
                  await response.finish();
                }),
              ),
          ];
          final asking = [
            for (var i = 0; i < count; i++)
              () async {
                final reply = await ask(
                  pair.client,
                  _protocol,
                  Uint8List.fromList([i]),
                );
                expect(await reply.readAll(), [
                  [i],
                  [i + 1],
                ]);
              }(),
          ];
          await Future.wait([...asking, ...serving]);
        }
      },
    );
  }, timeout: const Timeout(Duration(seconds: 10)));
}
