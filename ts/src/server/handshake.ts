/**
 * Stage A / Stage B handshake.
 *
 * Stage A is the only exchange on the connect channel: the server sends S->C 0 carrying a
 * freshly issued keyA, and from that point every frame on the socket uses mode 2 (C->S) and
 * mode 3 (S->C). The client learns keyA from this frame -- it is not negotiated.
 *
 * Stage B is the resource-version exchange: the client sends its four version hashes in
 * C->S 0 and the server replies 189/2/1/53, each with `hasUpdate` and, when the client's
 * hash differs, a COSmartStream payload. The order is fixed and matters: the client applies
 * them in sequence and 53 has no client-side version field.
 *
 * RE: sub_5D86DD (Stage A), sub_5A1E40 (Stage B client hello), sub_5D00B9 / sub_5D7E8E /
 * sub_5C8BE3 (resource replies), sub_6999F0(conn, 3) (switch RX to mode 3 afterwards).
 */
import { PacketWriter } from '../wire/packet.ts';
import { S2C_MODE } from './session.ts';
import type { Session } from './session.ts';

/** The four Stage B resources, in the order the client requires them. */
export const STAGE_B_ORDER = [189, 2, 1, 53] as const;

export interface StageBResources {
  /** Decompressed payload for each opcode; missing entries are sent as hasUpdate=0. */
  readonly payloads: ReadonlyMap<number, Uint8Array>;
  /** Version hash the server claims for each opcode (compared to the client's). */
  readonly versions: ReadonlyMap<number, number>;
}

/**
 * Build and send S->C 0 (connect, mode 0).
 *
 * Layout from sub_5D86DD:
 *   u8 status, i16 a3, i16 a4, u32 newKeyA, string msg, u8 extFlag
 *
 * `status` 0 means accepted. The two i16 fields are unused by the TW client but are part
 * of the struct, so they cannot be omitted.
 */
export function sendStageA(session: Session, keyA: number): void {
  session.crypto.setKeyA(keyA);
  const w = new PacketWriter(0, 0, true);
  w.u8(0).i16(0).i16(0).u32(keyA).string('').u8(0);
  session.send(w);
}

/**
 * Reply to C->S 0 (Stage B client hello) with the four resource frames.
 *
 * `force` mirrors the reference's --force-resource-sync: send the payload even when the
 * client's hash matches, which is useful against a client whose local cache is stale but
 * whose reported hash is current.
 */
export function replyStageB(
  session: Session,
  clientVersions: readonly number[],
  resources: StageBResources,
  force: boolean,
): void {
  STAGE_B_ORDER.forEach((op, index) => {
    const clientVer = op === 53 ? undefined : clientVersions[index];
    const payload = resources.payloads.get(op);
    const need = payload !== undefined && (force || clientVer === undefined || clientVer !== resources.versions.get(op));
    const w = new PacketWriter(op, S2C_MODE).u8(need ? 1 : 0);
    if (need) w.smartstream(payload!);
    session.send(w);
  });
}
