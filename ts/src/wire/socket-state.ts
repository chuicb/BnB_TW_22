/**
 * CClientSocket / CPacketSocket connection state -- sub_699A70 / sub_699A90 / sub_699AB0.
 *
 * Every frame on a connection carries a one-byte "check byte" at offset 0 that is a
 * function of the running counter for that direction and of keyA. The client and server
 * therefore keep two independent counters, and they advance by `step` per frame.
 *
 * Client defaults (CClientSocket ctor 0x5789C0): k0=0x66, k1=0xC0, k2=0xE7,
 * ctrR=40, ctrS=40, stepR=3, stepS=3.
 *
 * Direction naming below is from the *server's* point of view when `isServer` is true:
 *   ctrS  frames we send      (matches the client's ctrR, uses k0 in its recv formula)
 *   ctrR  frames we receive   (matches the client's ctrS, uses k1 in its recv formula)
 *
 * keyA is chosen by the server in Stage A (sub_5D86DD writes it into S->C 0) and the
 * client learns it from the first server frame it parses (sub_699AB0 else-branch).
 */
import { MASK32 } from './constants.ts';

export class SocketCipherState {
  readonly isServer: boolean;
  /** Recv-side key byte 0 (client default 0x66). */
  k0 = 0x66;
  /** Send-side key byte 1 (client default 0xC0). */
  k1 = 0xc0;
  /** Shared additive key byte 2 (client default 0xE7). */
  k2 = 0xe7;
  ctrR = 40;
  ctrS = 40;
  stepR = 3;
  stepS = 3;
  keyA = 0;
  /** A client must learn keyA from the first server frame; a server starts synced. */
  synced: boolean;
  /** Mode-0 opcode substitution tables (BSS zero in the TW normal-mode-2 flow). */
  opEncTable: Uint8Array | null = null;
  opDecTable: Uint8Array | null = null;

  constructor(isServer = false) {
    this.isServer = isServer;
    this.synced = isServer;
  }

  setKeyA(keyA: number): void {
    this.keyA = keyA & 0xff;
    this.synced = true;
  }

  /** The check byte to write on the next frame we send. */
  sendCheckByte(): number {
    if (this.isServer) {
      if (this.ctrS !== 0) {
        return ((this.keyA + this.k2) ^ (this.k0 + this.ctrS)) & 0xff;
      }
      return this.k0 & 0xff;
    }
    if (this.stepS !== 0 && this.ctrS !== 0) {
      return ((this.keyA + this.k2) ^ (this.k1 + this.ctrS)) & 0xff;
    }
    return this.k1 & 0xff;
  }

  /** The check byte we require on the next frame we receive. */
  expectedRecvCheckByte(): number {
    if (this.isServer) {
      if (this.stepS !== 0 && this.ctrR !== 0) {
        return ((this.keyA + this.k2) ^ (this.k1 + this.ctrR)) & 0xff;
      }
      return this.k1 & 0xff;
    }
    if (this.stepR !== 0 && this.ctrR !== 0) {
      return ((this.keyA + this.k2) ^ (this.k0 + this.ctrR)) & 0xff;
    }
    return this.k0 & 0xff;
  }

  advanceSend(): void {
    this.ctrS = (this.ctrS + this.stepS) & MASK32;
  }

  advanceRecv(): void {
    this.ctrR = (this.ctrR + this.stepR) & MASK32;
  }
}
