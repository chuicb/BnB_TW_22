/**
 * The generated artefacts must still be reproducible from their generators.
 *
 * Two files in `src/` say "GENERATED ... do not edit by hand" and a third
 * (`test/oracle-vectors.json`) is the cross-implementation golden; the `udp-relay-*` pair is
 * the same idea one level up -- a golden produced by *executing* the reference relay. Nothing was checking that
 * claim. §135 found the consequence: `tools/gen_opcodes_ts.py` still emitted the *pre-§131*
 * tail, so re-running the documented command (`bun run opcodes`) silently reverted two
 * deliberate fixes -- `OPCODE_COUNT` back to a hand-typed literal and `isDocumented` deleted
 * outright. The suite stayed green, because `expect(OPCODE_COUNT).toBe(OPCODES.length)` is
 * satisfied by the literal `299` exactly as well as by `OPCODES.length`, and `isDocumented`
 * has no caller to break.
 *
 * That is the §135 defect shape in its purest form: **a generated file is a claim that
 * regeneration is a no-op, and a claim with no test is a comment.** Here the claim is checked
 * by actually running each generator and comparing bytes -- incremental cost ~250 ms total.
 *
 * Note the direction that matters. These tests fail when the *generator* drifts from the
 * *committed output*. They do not compare against a second copy of the expected text, so they
 * cannot be satisfied by editing both.
 */
import { describe, expect, test } from 'bun:test';
import { readFileSync } from 'node:fs';

const ROOT = new URL('../../', import.meta.url).pathname;

/** Run one tool and return its stdout, failing the test on a non-zero exit. */
function runTool(rel: string): string {
  const proc = Bun.spawnSync(['python3', `${ROOT}/tools/${rel}`], {
    stdout: 'pipe',
    stderr: 'pipe',
  });
  if (proc.exitCode !== 0) {
    throw new Error(`${rel} exited ${proc.exitCode}: ${proc.stderr.toString()}`);
  }
  return proc.stdout.toString();
}

describe('the generated files still match their generators', () => {
  test('re-running gen_opcodes_ts.py reproduces ts/src/protocol/opcodes.ts byte for byte', () => {
    const before = readFileSync(`${ROOT}/ts/src/protocol/opcodes.ts`, 'utf8');
    const out = runTool('gen_opcodes_ts.py');
    const after = readFileSync(`${ROOT}/ts/src/protocol/opcodes.ts`, 'utf8');
    expect(after).toBe(before);
    // The generator reports what it wrote; pin the counts so a silent truncation of
    // protocol/opcodes.json cannot pass this test by regenerating a shorter file.
    expect(out).toContain('299 opcodes (181 c2s, 233 s2c)');
  });

  test('re-running gen_cp950.py reproduces ts/src/wire/cp950-table.ts byte for byte', () => {
    const before = readFileSync(`${ROOT}/ts/src/wire/cp950-table.ts`, 'utf8');
    const out = runTool('gen_cp950.py');
    const after = readFileSync(`${ROOT}/ts/src/wire/cp950-table.ts`, 'utf8');
    expect(after).toBe(before);
    expect(out).toContain('13752 pairs');
  });

  test('re-running gen_oracle_vectors.py reproduces ts/test/oracle-vectors.json', () => {
    const before = readFileSync(`${ROOT}/ts/test/oracle-vectors.json`, 'utf8');
    runTool('gen_oracle_vectors.py');
    const after = readFileSync(`${ROOT}/ts/test/oracle-vectors.json`, 'utf8');
    expect(after).toBe(before);
  });

  test('re-running gen_udp_vectors.py reproduces the relay goldens', () => {
    // These two files are the *output of running the reference relay*, not a table written by
    // hand, so a difference here means either the oracle moved or the golden was hand-edited.
    // Both are defects; the test cannot tell which, and does not need to.
    const before = readFileSync(`${ROOT}/ts/test/udp-relay-vectors.json`, 'utf8');
    const beforeScen = readFileSync(`${ROOT}/ts/test/udp-relay-scenarios.json`, 'utf8');
    const out = runTool('gen_udp_vectors.py');
    expect(readFileSync(`${ROOT}/ts/test/udp-relay-vectors.json`, 'utf8')).toBe(before);
    expect(readFileSync(`${ROOT}/ts/test/udp-relay-scenarios.json`, 'utf8')).toBe(beforeScen);
    // Pin the count so a scenario cannot be dropped from the table to make a failure go away.
    // Read from the file rather than hardcoded: the number moves whenever a scenario is added
    // for a new defect (43 -> 45 in §139.37), and a literal here turns "someone added coverage"
    // into a red test that has to be silenced by editing the same literal -- which is exactly
    // how the count stops being a guard.
    const count = Object.keys(JSON.parse(beforeScen) as Record<string, unknown>).length;
    expect(count).toBeGreaterThanOrEqual(43);
    expect(out).toContain(`(${count} scenarios)`);
  });

  test('the generated opcode table keeps the two fixes a literal would quietly undo', () => {
    // Positive control for the test above: these two assertions are what regeneration would
    // have destroyed. If someone "simplifies" the generator back to a literal, the byte
    // comparison fires; if someone makes the file non-generated, this fires.
    const src = readFileSync(`${ROOT}/ts/src/protocol/opcodes.ts`, 'utf8');
    expect(src).toContain('export const OPCODE_COUNT: number = OPCODES.length;');
    expect(src).toContain('export function isDocumented(op: number): boolean {');
    expect(src).not.toContain('export const OPCODE_COUNT = 299;');
  });
});
