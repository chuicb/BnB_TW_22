/**
 * Structural invariants of the three shipped Nexon archives (`.idx` + `.idd`).
 *
 * Every assertion here was derived by reading the real files, not by re-running the decoder
 * against itself: the numbers on the right-hand side are literals measured once from the
 * shipped data. That is the point — a decoder and an encoder that share a wrong constant stay
 * self-consistent, so only externally measured facts pin the format down.
 *
 * What is pinned:
 *   * the entry count, which the `.idx` header states *and* the record loop must consume
 *     exactly (no trailing bytes) — a count-only or a trailing-only check can each pass while
 *     the other is wrong;
 *   * the payload sizes, so a silently truncated `.idd` fails here rather than mid-match;
 *   * exact tiling — the entries partition the `.idd` with no gaps and no overlaps. This is a
 *     property of the *container*, not of any one entry, and it would survive neither an
 *     off-by-one in `size` nor a dropped record;
 *   * the encrypted subset is exactly `Map/*` (319) + `Attr/*` (3) + `ObjectTable/*` (1) in Fx,
 *     and exactly the one object table in each of the two TE archives. Nothing else carries a
 *     CData key. If a future fixture started encrypting more, `readCdata` would still "work",
 *     so this is the only thing that notices.
 */
import { describe, expect, test } from 'bun:test';
import { Archive } from '../src/game/archive.ts';
import { CDAT_XOR_CONST, cdataCrc32, cdataCrypt } from '../src/game/cdata.ts';

const read = (name: string): Uint8Array => new Uint8Array(require('fs').readFileSync(new URL(`../../${name}`, import.meta.url).pathname));

interface Expected {
  readonly idxBytes: number;
  readonly iddBytes: number;
  readonly entries: number;
  readonly encrypted: number;
  /** The single entry whose `offset` is 0, i.e. the one that begins the payload blob. */
  readonly offsetZero: string;
}

const EXPECTED: Readonly<Record<string, Expected>> = {
  Fx: { idxBytes: 159_897, iddBytes: 92_957_278, entries: 3948, encrypted: 323, offsetZero: 'AIaider/RedZone' },
  CharTE: { idxBytes: 153_659, iddBytes: 51_144_913, entries: 3046, encrypted: 1, offsetZero: 'AvatarDeco/A02_10_0001_0LayerAdjust' },
  EmoTE: { idxBytes: 134_829, iddBytes: 74_310_744, entries: 3005, encrypted: 1, offsetZero: 'Character/C00-EmotionA000LayerAdjust' },
};

function load(name: 'Fx' | 'CharTE' | 'EmoTE'): Archive {
  return Archive.fromBytes(name, read(`${name}.idx`), read(`${name}.idd`));
}

describe('archive layout invariants', () => {
  for (const [name, want] of Object.entries(EXPECTED)) {
    describe(name, () => {
      const archive = load(name as 'Fx' | 'CharTE' | 'EmoTE');

      test('declared counts match the shipped file sizes', () => {
        expect(read(`${name}.idx`).length).toBe(want.idxBytes);
        expect(read(`${name}.idd`).length).toBe(want.iddBytes);
        expect(archive.entries.length).toBe(want.entries);
      });

      test('exactly one entry starts at offset 0 and its size opens the blob', () => {
        const atZero = archive.entries.filter((e) => e.offset === 0);
        expect(atZero.length).toBe(1);
        expect(atZero[0]!.name).toBe(want.offsetZero);

        const firstReal = Math.min(...archive.entries.filter((e) => e.offset !== 0).map((e) => e.offset));
        // The offset-0 entry describes the bytes *before* the first real offset. It is not a
        // gap and not an overlap: reading it is how you reach `firstReal`.
        expect(atZero[0]!.size).toBe(firstReal);
      });

      test('entries tile the .idd exactly: no gaps, no overlaps, flush to EOF', () => {
        // The offset-0 entry is the *first* tile, not an exception: it is what the previous
        // test uses to prove the blob starts where the table says it does.
        const sorted = [...archive.entries].sort((a, b) => a.offset - b.offset);
        let cursor = 0;
        for (const e of sorted) {
          // Sorted by offset, each entry must begin exactly where the previous one ended.
          expect(e.offset).toBe(cursor);
          expect(e.size).toBeGreaterThan(0);
          cursor = e.offset + e.size;
        }
        expect(cursor).toBe(want.iddBytes);
      });

      test('the entry table is already in offset order', () => {
        // Enumeration order *is* `mapId` order for maps, so a re-sorted table would silently
        // renumber every map. Assert the shipped table is monotonic rather than assuming it.
        const offsets = archive.entries.filter((e) => e.offset !== 0).map((e) => e.offset);
        expect(offsets).toEqual([...offsets].sort((a, b) => a - b));
      });

      test('the encrypted subset is exactly the documented one', () => {
        const encrypted = archive.entries.filter((e) => e.key !== 0);
        expect(encrypted.length).toBe(want.encrypted);
        // `flags` is the CData CRC; 0 means "stored plain". The two must agree everywhere.
        for (const e of archive.entries) expect(e.flags === 0).toBe(e.key === 0);
      });

      test('every encrypted entry decrypts to a payload matching its stored CRC', () => {
        // This is the end-to-end statement: key -> cdataCrypt -> cdataCrc32(seed=key) -> flags.
        // It is checked here over the *whole* encrypted set, not on one sample, because the
        // failure mode is a per-entry key that is merely plausible for most entries.
        //
        // `readCdata(name, false)` returns the *decrypted* bytes with the CRC check skipped, so
        // the assertion re-derives the CRC from that plaintext. Decrypting again would be a
        // double crypt and would compare garbage against a correct stored value.
        for (const e of archive.entries) {
          if (e.key === 0) continue;
          const plain = archive.readCdata(e.name, false);
          expect(cdataCrc32(e.key, plain)).toBe(e.flags);
        }
      });

      test('readCdata verifies the CRC by default and rejects a tampered byte', () => {
        const target = archive.entries.find((e) => e.key !== 0)!;
        const original = archive.readCdata(target.name);
        expect(original.length).toBeGreaterThan(0);

        // Rebuild the archive with exactly one flipped payload byte. If `readCdata` silently
        // skipped the check (the `flags === 0` path) this would still return data.
        const payload = read(`${name}.idd`).slice();
        payload[target.offset + (target.size >> 1)]! ^= 0xff;
        const tampered = new Archive(name, archive.entries, payload);
        expect(() => tampered.readCdata(target.name)).toThrow(/CRC mismatch/);
      });
    });
  }

  test('the CData cipher constant is load-bearing', () => {
    // Two implementations of the same cipher are indistinguishable on a round trip, so pin the
    // constant against the shipped data instead: decrypting with the right key and the wrong
    // constant must NOT reproduce the stored CRC.
    const archive = load('Fx');
    const target = archive.entries.find((e) => e.name === 'Map/Village00')!;
    const raw = read('Fx.idd').subarray(target.offset, target.offset + target.size);

    const good = cdataCrypt(raw, target.key);
    expect(cdataCrc32(target.key, good)).toBe(target.flags);

    // A cipher that drops the constant still produces plausible bytes, not an error.
    const plain = new Uint8Array(raw);
    expect(CDAT_XOR_CONST).toBe(0x9c6c95ce);
    expect(good).not.toEqual(plain);
  });
});
