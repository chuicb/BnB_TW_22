import { describe, expect, test } from 'bun:test';
import { OPCODES, OPCODE_COUNT, isDocumented } from '../src/protocol/opcodes.ts';

describe('opcode table membership is not an array index', () => {
  test('every documented opcode, including sparse high numbers, is recognized', () => {
    expect(OPCODES.some(entry => entry.op >= OPCODE_COUNT)).toBe(true);
    expect(isDocumented(301)).toBe(true);
    expect(isDocumented(338)).toBe(true);
    for (const entry of OPCODES) expect(isDocumented(entry.op)).toBe(true);
  });

  test('holes and non-opcodes remain unrecognized', () => {
    for (const value of [-1, 30, 39, 339, 1.5, NaN, Infinity]) {
      expect(isDocumented(value)).toBe(false);
    }
  });
});
