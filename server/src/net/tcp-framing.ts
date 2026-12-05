import { TW_CONSTANTS } from "../config.ts";
import { C2S_PACKET_DEGREE, INITIAL_PACKET_SEQUENCE, PACKET_SEQUENCE_STEP, S2C_PACKET_DEGREE } from "./frame-constants.ts";
import {
  buildConnectHandshakeFrame,
  buildShopConnectHandshakeFrame,
  encodePacketFrame,
  PacketReader,
  PacketWriter,
  tryDecodePacketFrame,
  type EncryptDegree,
} from "../crypto/packet-io.ts";

/**
 * Server-side CPacketSocket State Machine (mirrors CA.exe CClientSocket @ 0x005789C0)
 *
 * Sequence lifecycle:
 *  1. On TCP accept:
 *     - Server initializes `s2cSeq = 40`, `c2sSeq = 40`, `step = 3`, `keyIdx = 0`.
 *     - Server immediately sends `CSendPacketConnect` (`Degree 0` Connect frame at `seq = 40`),
 *       and advances `s2cSeq` (`40 -> 43`)!
 *  2. All subsequent S->C packets:
 *     - Sent with `Degree 3`, `seq = s2cSeq`, advancing `s2cSeq += 3`.
 *  3. All incoming C->S packets:
 *     - Decoded with `Degree 2`, `seq = c2sSeq`, advancing `c2sSeq += 3`.
 */
export class ServerPacketCodec {
  public keyIdx = 0;
  /** Tracks CA.exe's `*(this + 13)` (client RX seq, used for S->C packets) */
  public s2cSeq = INITIAL_PACKET_SEQUENCE;
  /** Tracks CA.exe's `*(this + 14)` (client TX seq, used for C->S packets) */
  public c2sSeq = INITIAL_PACKET_SEQUENCE;
  public readonly step = PACKET_SEQUENCE_STEP;
  public s2cDegree: EncryptDegree = S2C_PACKET_DEGREE;
  public c2sDegree: EncryptDegree = C2S_PACKET_DEGREE;

  private rxBuffer = new Uint8Array(0);

  createHandshake(serverIp: string, mode: "main" | "shop" = "main"): Uint8Array {
    const frame =
      mode === "shop"
        ? buildShopConnectHandshakeFrame(serverIp, TW_CONSTANTS.CLIENT_VERSION, TW_CONSTANTS.CLIENT_VERSION, this.keyIdx, this.s2cSeq)
        : buildConnectHandshakeFrame(serverIp, TW_CONSTANTS.CLIENT_VERSION, TW_CONSTANTS.CLIENT_VERSION, this.keyIdx, this.s2cSeq);
    this.s2cSeq = (this.s2cSeq + this.step) | 0;
    return frame;
  }

  encodeS2C(writer: PacketWriter): Uint8Array {
    const frame = encodePacketFrame(writer, this.keyIdx, this.s2cSeq, "S2C");
    this.s2cSeq = (this.s2cSeq + this.step) | 0;
    return frame;
  }

  feedData(chunk: Uint8Array): Array<{ opcode: number; reader: PacketReader }> {
    if (chunk.length > 0) {
      const merged = new Uint8Array(this.rxBuffer.length + chunk.length);
      merged.set(this.rxBuffer, 0);
      merged.set(chunk, this.rxBuffer.length);
      this.rxBuffer = merged;
    }

    const decoded: Array<{ opcode: number; reader: PacketReader }> = [];
    while (this.rxBuffer.length >= 4) {
      const res = tryDecodePacketFrame(
        this.rxBuffer,
        this.c2sDegree,
        this.keyIdx,
        this.c2sSeq,
        "C2S"
      );
      if (!res) break;
      this.rxBuffer = this.rxBuffer.subarray(res.consumed);
      this.c2sSeq = (this.c2sSeq + this.step) | 0;
      decoded.push({ opcode: res.opcode, reader: res.reader });
    }
    return decoded;
  }
}
