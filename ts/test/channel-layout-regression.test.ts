/** Client sub_5D3D3F: u16 count, u32-length string, u16, u8, u8,
 * u16, u8, u8, u8, u8, u16, u16.  No round-trip-derived fixtures. */
import { describe, expect, test } from 'bun:test';
import { BnbServer } from '../src/server/bnb-server.ts';
import { decodeChannelList, encodeChannelList } from '../src/wire/channel-list.ts';

describe('channel2 client-read layout', () => {
  const bytes = Uint8Array.from([
    1, 0, 2, 0, 0, 0, 65, 66, // count, u32 string length, AB
    0, 0, 0, 120, 0x9a, 0xbc, // f37900, f41996, capacity, world
    0, 240, 0, 0, 0, 0, 0, 0, // f46092, population, f48144, f52240, f56336, f60432
  ]);
  const record = { name: 'AB', capacity: 120, world: 0xbc9a, population: 240 };
  test('writes the exact independently specified bytes', () => {
    expect(encodeChannelList([record])).toEqual(bytes);
  });
  test('reads the independently specified bytes', () => {
    expect(decodeChannelList(bytes)).toEqual([record]);
  });
  test('bad server configuration fails before listening', () => {
    const cfg = { loginPort: 0, channelPort: 0, redirectIp: '127.0.0.1' };
    expect(() => new BnbServer({ ...cfg, channelCapacity: 256 })).toThrow(/capacity/);
    expect(() => new BnbServer({ ...cfg, channels: [{ name: 'x', world: 65536, capacity: 1 }] })).toThrow(/world/);
    expect(() => new BnbServer({ ...cfg, channels: Array.from({ length: 65 }, () => ({ name: 'x', world: 1, capacity: 1 })) })).toThrow(/channels/);
  });
  test('rejects truncated and trailing data rather than inventing fields', () => {
    for (let n = 0; n < bytes.length; n++) expect(() => decodeChannelList(bytes.subarray(0, n))).toThrow();
    expect(() => decodeChannelList(Uint8Array.from([...bytes, 1]))).toThrow();
  });
  test('refuses out-of-range u8 capacity and population instead of silently wrapping', () => {
    expect(() => encodeChannelList([{ ...record, capacity: 256 }])).toThrow();
    expect(() => encodeChannelList([{ ...record, population: 256 }])).toThrow();
    expect(() => encodeChannelList([{ ...record, world: 65536 }])).toThrow();
  });
});
