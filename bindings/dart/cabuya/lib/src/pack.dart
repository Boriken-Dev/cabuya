// Packing one message: its own length as a u32, little-endian, then the message in the platform's raw deflate (RFC 1951),
// dart:io's natively and the browser's compression streams on the web.
import 'dart:async';
import 'dart:typed_data';

import 'codec_io.dart' if (dart.library.js_interop) 'codec_web.dart' as codec;

/// The bytes of the length ahead of the deflate stream.
const int _length = 4;

/// Whether this platform can pack.
bool get canPack => codec.canPack;

/// Whether this platform can unpack.
bool get canUnpack => codec.canUnpack;

/// [message] as it crosses the link packed, which may be longer than it was, or null when it was not packed.
FutureOr<Uint8List?> deflate(Uint8List message) {
  Uint8List? withLength(Uint8List? stream) {
    if (stream == null) return null;
    final packed = Uint8List(_length + stream.length)
      ..setRange(_length, _length + stream.length, stream);
    ByteData.sublistView(packed).setUint32(0, message.length, Endian.little);
    return packed;
  }

  final FutureOr<Uint8List?> made = codec.deflate(message);
  return made is Future<Uint8List?> ? made.then(withLength) : withLength(made);
}

/// The message [packed] holds, of exactly the length it says and at most [max] bytes, or null.
FutureOr<Uint8List?> inflate(Uint8List packed, int max) {
  if (packed.length <= _length) return null;
  final length = ByteData.sublistView(packed).getUint32(0, Endian.little);
  if (length == 0 || length > max) return null;
  return codec.inflate(Uint8List.sublistView(packed, _length), length);
}
