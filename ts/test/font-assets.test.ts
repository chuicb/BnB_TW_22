/**
 * Font assets (`.fft`) — client-only, but documented so the asset inventory is closed.
 *
 * The server never opens these files, so there is no production code under test here. What is
 * tested is the *claim* in the spec: that the shipped files match the header arithmetic the
 * client uses (`sub_676700`), and that the set of fonts the client actually loads is exactly
 * the four `CxUni*` names. Both facts are cheap to re-measure and expensive to get wrong in a
 * document, which is why they live in a test rather than only in prose.
 *
 * `CxDefault.fft` ships but is referenced nowhere in `CA.exe.c` — it is dead data, and its
 * bytes do not fit the header layout at all. Asserting that keeps the "5 files, 4 used"
 * statement honest instead of looking like an oversight.
 */
import { describe, expect, test } from 'bun:test';

const read = (name: string): Uint8Array =>
  new Uint8Array(require('fs').readFileSync(new URL(`../../${name}`, import.meta.url).pathname));

const u32 = (b: Uint8Array, at: number): number =>
  (b[at]! | (b[at + 1]! << 8) | (b[at + 2]! << 16) | (b[at + 3]! << 24)) >>> 0;

interface FontHeader {
  readonly count: number;
  readonly cellWidth: number;
  readonly cellHeight: number;
  readonly pad: number;
}

function header(b: Uint8Array): FontHeader {
  return { count: u32(b, 8), cellWidth: u32(b, 12), cellHeight: u32(b, 16), pad: u32(b, 28) };
}

/** The two glyph planes `sub_676700` reads, in bytes. */
function planeBytes(h: FontHeader): { alpha: number; mask: number; total: number } {
  const alpha = h.count * (h.pad + 1);
  // stride = ceil(((w + 2) * (h + 2)) / 8); each glyph row is padded by one byte.
  const stride = Math.ceil(((h.cellWidth + 2) * (h.cellHeight + 2)) / 8);
  const mask = h.count * (stride + 1);
  return { alpha, mask, total: alpha + mask };
}

/** The four fonts `CA.exe.c:535791-535792` loads. */
const LOADED = ['CxUni.fft', 'CxUniBold.fft', 'CxUniGulim.fft', 'CxUniGulimBold.fft'];

describe('font assets', () => {
  for (const name of LOADED) {
    test(`${name}: body size is exactly the two glyph planes`, () => {
      const blob = read(name);
      const h = header(blob);
      expect(h).toEqual({ count: 65535, cellWidth: 12, cellHeight: 12, pad: 18 });

      const planes = planeBytes(h);
      expect(planes.alpha).toBe(1_245_165);
      expect(planes.mask).toBe(1_703_910);
      // 32-byte header, then both planes, and nothing left over. An off-by-one in either
      // stride shows up as a non-zero remainder rather than as a plausible-looking number.
      expect(blob.length).toBe(32 + planes.total);
      expect(planes.total).toBe(2_949_075);
    });
  }

  test('only four .fft names appear in the client, and CxDefault is not one of them', () => {
    // The exe's string table holds the four loaded names. `CxDefault.fft` exists on disk but
    // the executable never names it, so loading it would be inventing behaviour.
    const exe = read('CA.exe');
    const ascii = Buffer.from(exe).toString('latin1');
    for (const name of LOADED) expect(ascii.includes(name)).toBe(true);
    expect(ascii.includes('CxDefault')).toBe(false);
  });

  test('CxDefault.fft does not fit the header layout', () => {
    // Documented as dead data. If someone ever "fixed" the parser to accept it, this fails and
    // forces a decision instead of silently widening the format.
    const blob = read('CxDefault.fft');
    expect(blob.length).toBe(278_144);
    const h = header(blob);
    expect(h.count).toBe(133_955_584);
    expect(planeBytes(h).total).not.toBe(blob.length - 32);
  });
});
