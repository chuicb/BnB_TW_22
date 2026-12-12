/** CLI Stage B resources. The one-server multisvr is synthetic, not retail policy. */
import { isIpv4 } from '../protocol/ip.ts';
import { toCp950Bytes } from '../wire/packet.ts';
import { adler32Bnb, resourceVersion, smartstreamEncodeInner, MAX_SMARTSTREAM_RAW_BYTES } from '../wire/smartstream.ts';
import { MAX_FRAME_BYTES } from '../wire/constants.ts';
import { loadSsiPayload } from './assets.ts';
import type { StageBResources } from './handshake.ts';

/** sub_5D782C: u8 count; two u32-length CP950 strings and u32; u16 count;
 * server IPv4 bytes, LE u16 port, u8 flag; u8 default group. */
export function syntheticMultisvr(ip: string, port: number): Uint8Array {
  if (!isIpv4(ip)) throw new Error(`invalid multisvr IPv4 address: ${ip}`);
  if (!Number.isInteger(port) || port < 1 || port > 65535) throw new RangeError('multisvr port must be in 1..65535');
  const key = toCp950Bytes('Default');
  const name = toCp950Bytes('爆爆王');
  const parts: number[] = [];
  const u16 = (v: number) => { parts.push(v & 255, (v >>> 8) & 255); };
  const u32 = (v: number) => { parts.push(v & 255, (v >>> 8) & 255, (v >>> 16) & 255, (v >>> 24) & 255); };
  const str = (b: Uint8Array) => { u32(b.length); for (const c of b) parts.push(c); };
  parts.push(1); str(key); str(name); u32(0);
  u16(1); for (const octet of ip.split('.')) parts.push(Number(octet));
  u16(port); parts.push(8, 0);
  return Uint8Array.from(parts);
}

export class DefaultStageBResources implements StageBResources {
  readonly payloads = new Map<number, Uint8Array>();
  readonly versions = new Map<number, number>();

  constructor(root: string, private readonly loginIp: string, log: (message: string) => void) {
    if (!isIpv4(loginIp)) throw new Error(`invalid multisvr IPv4 address: ${loginIp}`);
    for (const [op, name] of [[189, 'fxdynimginfo.ssd'], [2, 'csysstr.ssd'], [53, 'filterstr.ssd']] as const) {
      const data = loadSsiPayload(root, name); // invalid containers fail startup; missing files are explicit
      if (data === null) {
        log(`Stage B resource ${name} missing in ${root}; S->C ${op} hasUpdate=0`);
        continue;
      }
      if (data.length > MAX_SMARTSTREAM_RAW_BYTES) throw new RangeError(`Stage B resource ${name} exceeds raw limit`);
      const inner = smartstreamEncodeInner(data);
      // Normal mode 3 frame: 7-byte overhead + 2-byte opcode + u8 + u32 outer length.
      if (inner.length + 14 > MAX_FRAME_BYTES) throw new RangeError(`Stage B resource ${name} exceeds frame limit`);
      this.payloads.set(op, data);
      if (op !== 53) this.versions.set(op, adler32Bnb(0, inner.subarray(5)));
    }
  }

  /** Call after binding login; port 0 is replaced by the actual listening port. */
  setLoginPort(port: number): void {
    const data = syntheticMultisvr(this.loginIp, port);
    this.payloads.set(1, data);
    this.versions.set(1, resourceVersion(data));
  }
}
