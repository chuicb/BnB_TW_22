import {
  SmartStreamReader,
  buildMultiSvrSmartStream,
  parseSsdFile,
  type MultiSvrEndpoint,
  type MultiSvrGroup,
} from "./smart-stream.ts";

export interface MultisvrGroupEntry {
  groupId: number;
  groupName: string;
  groupDesc: string;
  endpoints: Array<{ ip: string; port: number }>;
}

/**
 * Generates a complete `"ssi1"` `.ssd` file matching `CA.exe` `0x005D782C` (`multisvr.ssd`).
 */
export function buildMultisvrSsdBytes(groups: MultisvrGroupEntry[]): Uint8Array {
  const rawGroups: MultiSvrGroup[] = groups.map((g) => ({
    name: g.groupName,
    desc: g.groupDesc,
    flag: g.groupId,
  }));
  const rawServers: MultiSvrEndpoint[] = [];
  groups.forEach((g, gIdx) => {
    for (const ep of g.endpoints) {
      rawServers.push({ ip: ep.ip, port: ep.port, groupIndex: gIdx });
    }
  });
  return buildMultiSvrSmartStream(rawGroups, rawServers, 0).toSsdFile(false);
}

/** Default single-group file used by the CLI and admin download, not the
 * separately generated game cache (which intentionally has different labels). */
export function buildDefaultMultisvrSsdBytes(ip: string, port: number): Uint8Array {
  return buildMultisvrSsdBytes([{
    groupId: 1,
    groupName: "台灣爆爆王主區",
    groupDesc: "BnB Taiwan v22 Playable Server",
    endpoints: [{ ip, port }],
  }]);
}

export function parseMultisvrSsdBytes(ssdBytes: Uint8Array): MultisvrGroupEntry[] {
  const { inner } = parseSsdFile(ssdBytes);
  const r = new SmartStreamReader(inner);
  const groupCount = r.readU8();
  const out: MultisvrGroupEntry[] = [];
  for (let i = 0; i < groupCount; i++) {
    const groupName = r.readStrLE();
    const groupDesc = r.readStrLE();
    const groupId = r.readU32LE();
    out.push({ groupId, groupName, groupDesc, endpoints: [] });
  }
  const serverCount = r.readU16LE();
  for (let s = 0; s < serverCount; s++) {
    const inAddr = r.readU32LE();
    const port = r.readU16LE();
    const groupIdx = r.readU8();
    const ip = `${inAddr & 0xff}.${(inAddr >>> 8) & 0xff}.${(inAddr >>> 16) & 0xff}.${(inAddr >>> 24) & 0xff}`;
    out[groupIdx]?.endpoints.push({ ip, port });
  }
  return out;
}
