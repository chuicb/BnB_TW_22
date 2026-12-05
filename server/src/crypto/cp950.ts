import iconv from "iconv-lite";

/**
 * Encode JavaScript UTF-16 string into Taiwan CP950 (Big5) bytes without NUL terminator.
 */
export function encodeCp950(text: string): Uint8Array {
  if (!text) return new Uint8Array(0);
  const buf = iconv.encode(text, "cp950");
  return new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength);
}

/**
 * Decode Taiwan CP950 (Big5) bytes into JavaScript UTF-16 string, stripping trailing NUL if present.
 */
export function decodeCp950(bytes: Uint8Array): string {
  if (bytes.length === 0) return "";
  let end = bytes.length;
  while (end > 0 && bytes[end - 1] === 0) {
    end--;
  }
  if (end === 0) return "";
  return iconv.decode(Buffer.from(bytes.buffer, bytes.byteOffset, end), "cp950");
}
