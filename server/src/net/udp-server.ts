import { ipv4ToHostLongBE } from "../config.ts";
import { classifyUdpDatagram, DEFAULT_UDP_DATAGRAM_MODE, validateUdpDatagramMode, type UdpDatagramMode } from "./udp-framing.ts";

export interface UdpPeerEndpoint {
  uid: number;
  address: string;
  port: number;
  lastSeenMs: number;
  roomKey: string | null; // `${channelId}:${roomNo}`
}

// Keep the existing public imports working while the framing and dispatch
// rules are tested independently of socket and world state.
export { decodeMtUdpFrame, encodeMtUdpFrame, MAX_MTUDP_INNER_BYTES } from "./udp-framing.ts";
export type { MtUdpChecksumMode } from "./udp-framing.ts";

export interface UdpMovementUpdate {
  senderUid: number;
  roomKey: string | null;
  slotIdx: number;
  pixelX: number;
  pixelY: number;
}

export class MtUdpRelayServer {
  public readonly port: number;
  public readonly name: string;
  public readonly datagramMode: UdpDatagramMode;
  private socket: Bun.udp.Socket<"buffer"> | null = null;
  public readonly peersByUid = new Map<number, UdpPeerEndpoint>();
  public readonly uidByAddrKey = new Map<string, number>();
  public totalPacketsIn = 0;
  public totalPacketsOut = 0;
  public totalSyncObjPacketsIn = 0;
  private getRoomPeerUids: (uid: number) => number[];
  private onMovementSync?: (upd: UdpMovementUpdate) => void;
  private resolveSenderUid?: (remoteAddr: string, senderSlot: number) => number;

  constructor(
    name: string,
    port: number,
    getRoomPeerUids: (uid: number) => number[],
    onMovementSync?: (upd: UdpMovementUpdate) => void,
    resolveSenderUid?: (remoteAddr: string, senderSlot: number) => number,
    options: { datagramMode?: UdpDatagramMode } = {},
  ) {
    this.name = name;
    this.port = port;
    this.datagramMode = validateUdpDatagramMode(options.datagramMode ?? DEFAULT_UDP_DATAGRAM_MODE);
    this.getRoomPeerUids = getRoomPeerUids;
    this.onMovementSync = onMovementSync;
    this.resolveSenderUid = resolveSenderUid;
  }

  public async start(hostname = "0.0.0.0"): Promise<void> {
    this.socket = await Bun.udpSocket({
      hostname,
      port: this.port,
      binaryType: "buffer",
      socket: {
        data: (sock, buf, remotePort, remoteAddr) => {
          this.handleDatagram(sock, buf, remotePort, remoteAddr);
        },
      },
    });
  }

  public get boundPort(): number {
    return this.socket?.port ?? this.port;
  }

  public bindPlayerRoom(uid: number, roomKey: string | null): void {
    const existing = this.peersByUid.get(uid);
    if (existing) {
      existing.roomKey = roomKey;
    } else {
      this.peersByUid.set(uid, {
        uid,
        address: "",
        port: 0,
        lastSeenMs: Date.now(),
        roomKey,
      });
    }
  }

  public registerPeerEndpoint(uid: number, address: string, port: number): void {
    const now = Date.now();
    const prev = this.peersByUid.get(uid);
    if (prev) {
      const previousKey = `${prev.address}:${prev.port}`;
      // Multiple UIDs can share one endpoint. Only remove an index entry if
      // it still points to this UID; never erase a newer claimant's mapping.
      if (this.uidByAddrKey.get(previousKey) === uid) this.uidByAddrKey.delete(previousKey);
    }
    this.peersByUid.set(uid, {
      uid,
      address,
      port,
      lastSeenMs: now,
      roomKey: prev?.roomKey ?? null,
    });
    this.uidByAddrKey.set(`${address}:${port}`, uid);
  }

  /** Forget one session's endpoint without disturbing another UID sharing it. */
  public removePeer(uid: number): void {
    const peer = this.peersByUid.get(uid);
    if (!peer) return;
    const key = `${peer.address}:${peer.port}`;
    if (this.uidByAddrKey.get(key) === uid) this.uidByAddrKey.delete(key);
    this.peersByUid.delete(uid);
  }

  private parseCGameStageUdpMovement(senderUid: number, roomKey: string | null, inner: Uint8Array): void {
    // CUDPPeerManBase (`0x005EC943` -> `CGameStage::OnUDPPacket` `0x004ECF93` `udpOp = 0..4`):
    // inner = [0x01, u8 sender_slot, u16_BE udp_op, ...]
    if (inner.length < 4 || inner[0] !== 0x01) return;
    const dv = new DataView(inner.buffer, inner.byteOffset, inner.byteLength);
    const udpOp = dv.getUint16(2, false);
    if (udpOp === 4) {
      // op 4 (`0x0057928D` -> `0x0057A288` -> `0x00579EA0` `CSyncGameObject` P2P state):
      // `[0x01, senderSlot, u16_BE(4), u8 matchKey, u16_BE syncObjId, raw(20)]`
      this.totalSyncObjPacketsIn++;
      return;
    }
    if (!this.onMovementSync) return;
    if (udpOp === 0 && inner.length >= 10) {
      // Supports both `0x004ECF93` packed `u32_LE` (`[u8 key, u32_LE packedPos, u8 seq]`) and `[u8 slot, u8 dir, u16_BE px, u16_BE py]`
      const rawSlot = inner[4]!;
      const bePx = dv.getUint16(6, false);
      const bePy = dv.getUint16(8, false);
      if (rawSlot < 8 && bePx <= 800 && bePy <= 700) {
        this.onMovementSync({ senderUid, roomKey, slotIdx: rawSlot, pixelX: bePx, pixelY: bePy });
      } else {
        const packed = dv.getUint32(5, true);
        const slotIdx = packed & 0x0f;
        const px = (packed >>> 4) & 0x3ff;
        const py = (packed >>> 14) & 0x3ff;
        this.onMovementSync({ senderUid, roomKey, slotIdx, pixelX: px, pixelY: py });
      }
    } else if (udpOp === 1 && inner.length >= 12) {
      // op 1 (`0x004ECF93`, `13B` payload): `[u16_BE(1), u8 slotOrKey, ...]`
      if (inner.length >= 15) {
        const slotIdx = inner[5]! & 0x0f;
        const px = dv.getUint16(8, false);
        const py = dv.getUint16(10, false);
        this.onMovementSync({ senderUid, roomKey, slotIdx, pixelX: px, pixelY: py });
      } else {
        const slotIdx = inner[4]! & 0x0f;
        const px = dv.getUint16(8, false);
        const py = dv.getUint16(10, false);
        this.onMovementSync({ senderUid, roomKey, slotIdx, pixelX: px, pixelY: py });
      }
    } else if (udpOp === 2 && inner.length >= 11) {
      // op 2 (`0x004E8FDD` -> `0x004ECF93`): `[0x01, senderSlot, u16_BE(2), u8 key, u8 ((sub<<4)|slot), u8 dir, u16_BE px, u16_BE py]`
      const slotIdx = inner[5]! & 0x0f;
      const px = dv.getUint16(7, false);
      const py = dv.getUint16(9, false);
      this.onMovementSync({ senderUid, roomKey, slotIdx, pixelX: px, pixelY: py });
    } else if (udpOp === 3 && inner.length >= 28) {
      // op 3 (`0x004E9554` -> `0x004ECF93` 20Hz packed movement + 16B path history):
      // `[0x01, senderSlot, u16_BE(3), u8 xorKey, u32_LE v28, raw(16) path, u8 b1, u8 b2, u8 seq]`
      const v28 = dv.getUint32(5, true);
      const slotIdx = v28 & 0x0f;
      const px = (v28 >>> 4) & 0x3ff;
      const py = (v28 >>> 14) & 0x3ff;
      this.onMovementSync({ senderUid, roomKey, slotIdx, pixelX: px, pixelY: py });
    }
  }

  private handleDatagram(
    sock: Bun.udp.Socket<"buffer">,
    buf: Buffer,
    remotePort: number,
    remoteAddr: string,
  ): void {
    this.totalPacketsIn++;
    if (buf.length < 2) return;

    const u8Buf = new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength);
    const addrKey = `${remoteAddr}:${remotePort}`;

    // Compat formats overlap with malformed MTUDP frames. Frame-only skips
    // fallbacks, but neither mode authenticates a sender.
    const packet = classifyUdpDatagram(u8Buf, this.datagramMode);
    if (!packet) return;
    if (packet.kind === "mtudp") {
      const mtInner = packet.inner;
      // Two-byte server probes op 2/5; actual login or ladder effects are unverified.
      // Echo the received frame verbatim (client or legacy checksum).
      if (mtInner.length === 2 && mtInner[0] === 0x00 && (mtInner[1] === 0x02 || mtInner[1] === 0x05)) {
        sock.send(buf, remotePort, remoteAddr);
        this.totalPacketsOut++;
        return;
      }

      // Case 1B: CUDPPeerManBase P2P / Room Relay frame (`0x005EC943`)
      let senderUid = this.uidByAddrKey.get(addrKey) ?? 0;
      if (senderUid === 0 && mtInner.length >= 4 && mtInner[0] === 0x01 && this.resolveSenderUid) {
        const guessedUid = this.resolveSenderUid(remoteAddr, mtInner[1]! & 0x07);
        if (guessedUid > 0) {
          this.registerPeerEndpoint(guessedUid, remoteAddr, remotePort);
          senderUid = guessedUid;
        }
      }
      if (senderUid > 0) {
        const ep = this.peersByUid.get(senderUid);
        if (ep) ep.lastSeenMs = Date.now();
        this.parseCGameStageUdpMovement(senderUid, ep?.roomKey ?? null, mtInner);

        this.sendToRoomPeers(sock, senderUid, buf);
      }
      return;
    }

    if (packet.kind === "legacy-relay") {
      // Unlike this legacy header-before-frame format, the reviewed client
      // 0x005EC374 puts its 8-byte header inside the MTUDP payload.
      const { sourceUid, destinationUid, inner } = packet;
      if (sourceUid > 0) {
        this.registerPeerEndpoint(sourceUid, remoteAddr, remotePort);
        const srcEp = this.peersByUid.get(sourceUid);
        this.parseCGameStageUdpMovement(sourceUid, srcEp?.roomKey ?? null, inner);
      }
      if (destinationUid > 0) {
        const dstEp = this.peersByUid.get(destinationUid);
        if (dstEp && dstEp.port > 0 && dstEp.address) {
          sock.send(buf.subarray(8), dstEp.port, dstEp.address);
          this.totalPacketsOut++;
        }
      } else if (sourceUid > 0) {
        this.sendToRoomPeers(sock, sourceUid, buf.subarray(8));
      }
      return;
    }

    if (packet.kind === "legacy-bind") {
      // Legacy raw probe [u8(2), u32_LE uid, ...]; UID is not authenticated.
      const { uid } = packet;
      if (uid > 0) this.registerPeerEndpoint(uid, remoteAddr, remotePort);
      const reply = Buffer.allocUnsafe(11);
      reply[0] = 2;
      reply.writeUInt32LE(uid, 1);
      reply.writeUInt32BE(ipv4ToHostLongBE(remoteAddr.includes(":") ? "127.0.0.1" : remoteAddr), 5);
      reply.writeUInt16BE(remotePort & 0xffff, 9);
      sock.send(reply, remotePort, remoteAddr);
      this.totalPacketsOut++;
      return;
    }

    // Legacy raw relay [u8(5), u32_LE senderUid, ...payload].
    if (packet.uid > 0) {
      this.registerPeerEndpoint(packet.uid, remoteAddr, remotePort);
      this.sendToRoomPeers(sock, packet.uid, buf);
    }
  }

  private sendToRoomPeers(sock: Bun.udp.Socket<"buffer">, senderUid: number, data: Buffer): void {
    for (const targetUid of this.getRoomPeerUids(senderUid)) {
      if (targetUid === senderUid) continue;
      const target = this.peersByUid.get(targetUid);
      if (target && target.port > 0 && target.address) {
        sock.send(data, target.port, target.address);
        this.totalPacketsOut++;
      }
    }
  }

  public stop(): void {
    if (this.socket) {
      this.socket.close();
      this.socket = null;
    }
  }
}
