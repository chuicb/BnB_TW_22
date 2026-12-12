import { expect, test, spyOn } from 'bun:test';
import * as zlib from 'node:zlib';
import { smartstreamDecodeInner, smartstreamEncodeInner } from '../src/wire/smartstream.ts';

const payload = new Uint8Array(100_000).fill(97);

test('compressed SmartStream rejects an invalid zlib Adler trailer', () => {
  const inner = smartstreamEncodeInner(payload);
  expect(inner[5]).toBe(1);
  inner[inner.length - 1]! ^= 1;
  expect(() => smartstreamDecodeInner(inner)).toThrow();
});

test('compressed SmartStream rejects trailing bytes inside the declared body', () => {
  const original = smartstreamEncodeInner(payload);
  const inner = Uint8Array.from([...original, 0, 0, 0, 0]);
  new DataView(inner.buffer).setUint32(1, inner.length - 5, true);
  expect(() => smartstreamDecodeInner(inner)).toThrow();
});

test('declared small raw length cannot cause an unbounded inflation', () => {
  const inner = smartstreamEncodeInner(payload);
  new DataView(inner.buffer).setUint32(6, 1, true);
  const spy = spyOn(zlib, 'inflateSync');
  try {
    expect(() => smartstreamDecodeInner(inner)).toThrow();
    expect(spy).toHaveBeenCalledTimes(1);
    expect((spy.mock.calls[0]![1] as { maxOutputLength: number }).maxOutputLength).toBe(1);
  } finally { spy.mockRestore(); }
});
