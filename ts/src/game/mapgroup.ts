/**
 * `Attr/MapGroup`: the table `sub_4DDB1E` walks when the chief names a map in C->S 93.
 *
 * The layout is `u32 nGroups` followed by, per group, a name and a list of map names -- all
 * length-prefixed `u32` strings. It is the only way to turn the wire's
 * `(mapGroupIdx, mapSubIdx)` pair into an actual map, which is why C->S 93 cannot be honoured
 * without it: the client sends indices, not names.
 */
import { LEReader, ResourceFormatError } from './cdata.ts';

export interface MapGroup {
  readonly index: number;
  readonly name: string;
  /** Map names (`Map/<name>` entry names) in the order the client indexes them. */
  readonly mapNames: readonly string[];
}

/** Guards against a corrupt table asking for a gigabyte of strings. */
const MAX_GROUPS = 256;
const MAX_MAPS_PER_GROUP = 4096;

export function parseMapGroups(payload: Uint8Array): MapGroup[] {
  const r = new LEReader(payload);
  const readStr = (): string => {
    const n = r.u32();
    if (n > r.remaining) {
      throw new ResourceFormatError(`MapGroup: string underflow (${n}B at ${r.pos})`);
    }
    const raw = r.take(n);
    const zero = raw.indexOf(0);
    const bytes = zero < 0 ? raw : raw.subarray(0, zero);
    return new TextDecoder('utf-8', { fatal: false }).decode(bytes);
  };

  const count = r.u32();
  if (count > MAX_GROUPS) {
    throw new ResourceFormatError(`MapGroup: implausible group count ${count}`);
  }
  const groups: MapGroup[] = [];
  for (let index = 0; index < count; index += 1) {
    const name = readStr();
    const mapCount = r.u32();
    if (mapCount > MAX_MAPS_PER_GROUP) {
      throw new ResourceFormatError(`MapGroup ${name}: implausible map count ${mapCount}`);
    }
    const mapNames: string[] = [];
    for (let i = 0; i < mapCount; i += 1) mapNames.push(readStr());
    groups.push({ index, name, mapNames });
  }
  return groups;
}
