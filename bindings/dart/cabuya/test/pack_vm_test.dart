// That unpacking a bomb stops early natively, seen in the process's memory.
@TestOn('vm')
library;

import 'dart:io';
import 'dart:typed_data';

import 'package:cabuya/src/pack.dart' as pack;
import 'package:test/test.dart';

/// A packed message that says it holds [length] bytes and whose deflate stream unpacks to [size] zeros. It is made a chunk at a
/// time, so that making it does not itself take that much memory.
Uint8List _bomb(int length, int size) {
  final filter = RawZLibFilter.deflateFilter(raw: true);
  final out = BytesBuilder();
  out.add(
    (ByteData(4)..setUint32(0, length, Endian.little)).buffer.asUint8List(),
  );
  void drain({required bool end}) {
    for (
      var chunk = filter.processed(flush: false, end: end);
      chunk != null;
      chunk = filter.processed(flush: false, end: end)
    ) {
      out.add(chunk);
    }
  }

  final zeros = Uint8List(1 << 20);
  for (var made = 0; made < size; made += zeros.length) {
    filter.process(zeros, 0, zeros.length);
    drain(end: false);
  }
  drain(end: true);
  return out.takeBytes();
}

void main() {
  test('a bomb that says it is small is not unpacked past that', () async {
    final bomb = _bomb(1000, 1 << 30);
    expect(bomb.length, lessThan(2 << 20));
    final before = ProcessInfo.maxRss;
    expect(await pack.inflate(bomb, 16 << 20), isNull);
    // Unpacked whole it is 1 GiB.
    expect(ProcessInfo.maxRss - before, lessThan(256 << 20));
  });
}
