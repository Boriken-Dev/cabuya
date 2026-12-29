// That unpacking a bomb stops early on the web, seen in how much of it the platform's stream was given:
// `dart test -p chrome` or `-p node`.
@TestOn('browser || node')
library;

import 'dart:js_interop';
import 'dart:js_interop_unsafe';
import 'dart:typed_data';

import 'package:cabuya/src/pack.dart' as pack;
import 'package:test/test.dart';

/// Puts a DecompressionStream in the platform's place that counts the bytes it is given.
const String _counting = '''
(() => {
  const Real = globalThis.DecompressionStream;
  const seen = { given: 0, restore: () => { globalThis.DecompressionStream = Real; } };
  globalThis.cabuyaUnpacking = seen;
  globalThis.DecompressionStream = class {
    constructor(format) {
      const real = new Real(format);
      const writer = real.writable.getWriter();
      this.readable = real.readable;
      this.writable = { getWriter: () => ({
        write: (chunk) => { seen.given += chunk.length; return writer.write(chunk); },
        close: () => writer.close(),
      }) };
    }
  };
})()
''';

extension type _Seen._(JSObject _) implements JSObject {
  external int get given;
  external void restore();
}

void main() {
  test('a bomb that says it is small is not unpacked past that', () async {
    final bomb = (await pack.deflate(Uint8List(64 << 20)))!;
    ByteData.sublistView(bomb).setUint32(0, 1000, Endian.little);
    globalContext.callMethod('eval'.toJS, _counting.toJS);
    final seen = globalContext.getProperty<_Seen>('cabuyaUnpacking'.toJS);
    addTearDown(() => seen.restore());
    expect(await pack.inflate(bomb, 16 << 20), isNull);
    expect(seen.given, greaterThan(0));
    expect(seen.given, lessThan(bomb.length ~/ 2));
  });
}
