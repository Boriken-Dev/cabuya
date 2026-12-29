// Raw deflate on the web, through the platform's compression streams, which are asynchronous.
import 'dart:js_interop';
import 'dart:js_interop_unsafe';
import 'dart:math';
import 'dart:typed_data';

const String _format = 'deflate-raw';

/// How much a DecompressionStream is given at a time. Some unpack all of a write before any of it can be read, so this bounds
/// what is made past a message's length: deflate expands about a thousand times at most, so about 1 MiB.
const int _piece = 1024;

@JS('CompressionStream')
extension type _Compression._(JSObject _) implements _Transform {
  external factory _Compression(String format);
}

@JS('DecompressionStream')
extension type _Decompression._(JSObject _) implements _Transform {
  external factory _Decompression(String format);
}

extension type _Transform._(JSObject _) implements JSObject {
  external _Writable get writable;
  external _Readable get readable;
}

extension type _Writable._(JSObject _) implements JSObject {
  external _Writer getWriter();
}

extension type _Writer._(JSObject _) implements JSObject {
  external JSPromise<JSAny?> write(JSUint8Array chunk);
  external JSPromise<JSAny?> close();
}

extension type _Readable._(JSObject _) implements JSObject {
  external _Reader getReader();
}

extension type _Reader._(JSObject _) implements JSObject {
  external JSPromise<_Read> read();
  external JSPromise<JSAny?> cancel();
}

extension type _Read._(JSObject _) implements JSObject {
  external bool get done;
  external JSUint8Array? get value;
}

bool _supported(String name, _Transform Function() make) {
  if (!globalContext.has(name)) return false;
  try {
    make();
    return true;
  } catch (_) {
    return false;
  }
}

bool get canPack =>
    _supported('CompressionStream', () => _Compression(_format));
bool get canUnpack =>
    _supported('DecompressionStream', () => _Decompression(_format));

/// What [stream] makes of [bytes], or null once it has made more than [max], or failed. It is written [piece] bytes at a time,
/// each taken before the next is given.
Future<Uint8List?> _through(
  _Transform stream,
  Uint8List bytes,
  int max,
  int piece,
) async {
  try {
    final writer = stream.writable.getWriter();
    Future<void> feed() async {
      for (var at = 0; at < bytes.length; at += piece) {
        final end = min(at + piece, bytes.length);
        await writer.write(Uint8List.sublistView(bytes, at, end).toJS).toDart;
      }
      await writer.close().toDart;
    }

    // Not awaited: a write ends only as the other side is read. A failure reaches the reader too.
    feed().ignore();
    final reader = stream.readable.getReader();
    final out = BytesBuilder(copy: false);
    for (;;) {
      final read = await reader.read().toDart;
      if (read.done) return out.takeBytes();
      final chunk = read.value!.toDart;
      if (out.length + chunk.length > max) {
        reader.cancel().toDart.ignore();
        return null;
      }
      out.add(chunk);
    }
  } catch (_) {
    return null;
  }
}

/// [bytes] packed, or null when the platform would not.
Future<Uint8List?> deflate(Uint8List bytes) =>
    _through(_Compression(_format), bytes, 0x7fffffff, max(1, bytes.length));

/// The [size] bytes that [bytes] unpack to, or null.
Future<Uint8List?> inflate(Uint8List bytes, int size) async {
  final out = await _through(_Decompression(_format), bytes, size, _piece);
  return out?.length == size ? out : null;
}
