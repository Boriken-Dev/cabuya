// Raw deflate natively, through dart:io's zlib, which answers at once.
import 'dart:io';
import 'dart:typed_data';

bool get canPack => true;
bool get canUnpack => true;

/// [bytes] packed, or null when zlib would not.
Uint8List? deflate(Uint8List bytes) {
  try {
    final packed = ZLibCodec(raw: true).encode(bytes);
    return packed is Uint8List ? packed : Uint8List.fromList(packed);
  } on Exception {
    return null;
  }
}

/// The [size] bytes that [bytes] unpack to, or null. It is checked chunk by chunk, so that no more than one chunk past [size]
/// is made.
Uint8List? inflate(Uint8List bytes, int size) {
  try {
    final filter = RawZLibFilter.inflateFilter(raw: true);
    filter.process(bytes, 0, bytes.length);
    final out = BytesBuilder();
    for (
      var chunk = filter.processed();
      chunk != null;
      chunk = filter.processed()
    ) {
      if (out.length + chunk.length > size) return null;
      out.add(chunk);
    }
    return out.length == size ? out.takeBytes() : null;
  } on Exception {
    return null;
  }
}
