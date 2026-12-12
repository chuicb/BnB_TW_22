import { expect, test } from 'bun:test';
import { decodeCp950, PacketReader, PacketWriter, toCp950Bytes } from '../src/wire/packet.ts';

test('all BMP characters use the Python CP950 canonical encoding or replacement', () => {
  const script = `import json
m = {}
for n in range(65536):
    try: m[n] = chr(n).encode('cp950').hex()
    except UnicodeEncodeError: pass
print(json.dumps(m))`;
  const proc = Bun.spawnSync(['python3', '-c', script], { stdout: 'pipe', stderr: 'pipe' });
  if (proc.exitCode !== 0) throw new Error(proc.stderr.toString());
  const expected = JSON.parse(proc.stdout.toString()) as Record<string, string>;
  expect(Object.keys(expected).length).toBeGreaterThan(13000);
  const differences: string[] = [];
  for (let code = 0; code <= 0xffff; code++) {
    const got = Buffer.from(toCp950Bytes(String.fromCharCode(code))).toString('hex');
    const want = expected[String(code)] ?? '3f';
    if (got !== want && differences.length < 30) differences.push(`U+${code.toString(16)}: ${got} != ${want}`);
  }
  expect(differences).toEqual([]);
}, 20000);

test('all one- and two-byte sequences decode like Python CP950 replacement mode', () => {
  const script = `import json
print(json.dumps([bytes([a]).decode('cp950', 'replace') for a in range(256)] +
    [bytes([a,b]).decode('cp950', 'replace') for a in range(256) for b in range(256)]))`;
  const proc = Bun.spawnSync(['python3', '-c', script], { stdout: 'pipe', stderr: 'pipe' });
  if (proc.exitCode !== 0) throw new Error(proc.stderr.toString());
  const expected = JSON.parse(proc.stdout.toString()) as string[];
  expect(expected.length).toBe(256 + 65536);
  const differences: string[] = [];
  for (let first = 0; first < 256; first++) {
    const single = decodeCp950(Uint8Array.of(first));
    if (single !== expected[first] && differences.length < 20) differences.push(`single ${first.toString(16)}`);
    for (let second = 0; second < 256; second++) {
      const got = decodeCp950(Uint8Array.of(first, second));
      if (got !== expected[256 + first * 256 + second] && differences.length < 20) {
        differences.push(`${first.toString(16)} ${second.toString(16)}: ${JSON.stringify(got)} != ${JSON.stringify(expected[256 + first * 256 + second])}`);
      }
    }
  }
  expect(differences).toEqual([]);
}, 20000);


test('canonical aliases flow through packets and respect byte-length boundaries', () => {
  expect(Buffer.from(toCp950Bytes('£╭')).toString('hex')).toBe('a247a27e');
  expect(Buffer.from(toCp950Bytes('£╭', 3)).toString('hex')).toBe('a247');
  expect(Buffer.from(toCp950Bytes('😀')).toString('hex')).toBe('3f');
  for (const mode of [0, 1, 2, 3]) {
    const body = new PacketWriter(16, mode).string('£╭').body();
    const reader = new PacketReader(body.subarray(2), mode);
    // CP950 is intentionally not bijective: the £ alias decodes as full-width ￡.
    expect(reader.string()).toBe('￡╭');
    expect(reader.remaining).toBe(0);
  }
});
