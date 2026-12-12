/**
 * The `ssi1` resource container, verified against the four files that actually ship.
 *
 * Two different checksums live in this format and they are easy to confuse:
 *   * the dword at offset 4 covers `bytes[8:]` — the *encoded* stream, used only as a
 *     corruption check when a file is opened;
 *   * the "version hash" the client compares against its cached copy is the Adler-32 of the
 *     *decoded* payload (`sub_6984C0` stores it at `+20`), i.e. a different number entirely.
 *
 * Every expected value below was measured once from the shipped file. Nothing here is
 * re-derived by running the decoder and then asserted against itself, so a wrong constant in
 * the shared implementation fails here instead of agreeing with itself.
 */
import { describe, expect, test } from 'bun:test';
import { adler32Bnb, ssi1Decode, smartstreamDecodeInner } from '../src/wire/smartstream.ts';

const read = (name: string): Uint8Array =>
  new Uint8Array(require('fs').readFileSync(new URL(`../../${name}`, import.meta.url).pathname));

interface SsiFile {
  readonly fileBytes: number;
  readonly innerBytes: number;
  /** Adler-32 of the stored dword-4 region, i.e. `adler32(bytes[8:])`. */
  readonly streamChecksum: number;
  /** Adler-32 of the decoded payload — the value S->C 16 / 189 / 200 must carry. */
  readonly versionHash: number;
}

/**
 * Measured from the shipped files. `filterstr` / `esfn` sizes are the small ones on purpose:
 * a container bug that only shows up on multi-megabyte payloads would be invisible in a
 * fixture, and these are the real bytes the client reads.
 */
const FILES: Readonly<Record<string, SsiFile>> = {
  'csysstr.ssd': { fileBytes: 82_481, innerBytes: 226_599, streamChecksum: 0xc240d0ce, versionHash: 0x4c234ff1 },
  'filterstr.ssd': { fileBytes: 173, innerBytes: 410, streamChecksum: 0x76064a25, versionHash: 0xbdb356fc },
  'esfn.ssd': { fileBytes: 39, innerBytes: 25, streamChecksum: 0x4f120754, versionHash: 0x491e0722 },
  'stringtable.ini': { fileBytes: 3961, innerBytes: 9801, streamChecksum: 0x4463b8c9, versionHash: 0x7e604d13 },
};

describe('ssi1 resource container', () => {
  for (const [name, want] of Object.entries(FILES)) {
    test(`${name}: both checksums reproduce`, () => {
      const blob = read(name);
      expect(blob.length).toBe(want.fileBytes);
      expect(String.fromCharCode(...blob.subarray(0, 4))).toBe('ssi1');

      // Offset-4 dword covers the encoded stream.
      const stored = new DataView(blob.buffer, blob.byteOffset).getUint32(4, true);
      expect(stored).toBe(want.streamChecksum);
      expect(adler32Bnb(0, blob.subarray(8))).toBe(want.streamChecksum);

      // ...and the decoded payload has a *different* Adler-32, which is the version hash.
      const payload = ssi1Decode(blob);
      expect(payload.length).toBe(want.innerBytes);
      expect(adler32Bnb(0, payload)).toBe(want.versionHash);
      expect(want.versionHash).not.toBe(want.streamChecksum);
    });
  }

  test('a corrupted stream is rejected instead of decoded', () => {
    const original = read('filterstr.ssd');
    const blob = original.slice();
    // Flip a byte inside the stream, past the 8-byte header. The index must be an integer:
    // a fractional index does not throw, it quietly writes a non-index property and leaves the
    // array untouched, which would have made this test pass a file it never corrupted.
    const at = 8 + Math.floor((blob.length - 8) / 2);
    blob[at]! ^= 0xff;
    expect(blob[at]).not.toBe(original[at]);
    expect(() => ssi1Decode(blob)).toThrow(/Adler-32 mismatch/);
  });

  test('the checksum field is what `verify` controls, not the payload', () => {
    // Corrupting the stored dword instead of the stream separates the two concerns: the payload
    // is still perfectly decodable, so `verify = false` must return correct data while
    // `verify = true` must reject it. This is the assertion that actually pins down what the
    // flag means -- corrupting the stream itself would make both paths throw for an
    // unrelated reason (deflate failure), which would hide a broken `verify`.
    const original = read('filterstr.ssd');
    const expectedPayload = ssi1Decode(original);

    const blob = original.slice();
    blob[4]! ^= 0xff;

    expect(() => ssi1Decode(blob)).toThrow(/Adler-32 mismatch/);
    expect(ssi1Decode(blob, false)).toEqual(expectedPayload);
  });

  test('every file uses the 0x18 SmartStream magic after the ssi1 header', () => {
    for (const name of Object.keys(FILES)) {
      const inner = read(name).subarray(8);
      expect(inner[0]).toBe(0x18);
      // `bodyLen` counts the flag byte plus the rest, so the stream is exactly `bodyLen` long.
      expect(smartstreamDecodeInner(inner).payload.length).toBe(FILES[name]!.innerBytes);
    }
  });
});
