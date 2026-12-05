import { TW_CONSTANTS } from "../config.ts";
import { C2S_PACKET_DEGREE, INITIAL_PACKET_SEQUENCE, PACKET_SEQUENCE_STEP, S2C_PACKET_DEGREE } from "./frame-constants.ts";
import { KEY_STR_SEEDS } from "../crypto/cipher.ts";
import {
  PacketReader,
  PacketWriter,
  encodePacketFrame,
  parseConnectHandshakeFrame,
  tryDecodePacketFrame,
} from "../crypto/packet-io.ts";

export interface DecodedServerPacket {
  opcode: number;
  reader: PacketReader;
}

/**
 * Test-client counterpart of `ServerPacketCodec` (`CA.exe` `CClientSocket` @ `0x005789C0`):
 *  - Receives `CSendPacketConnect` (`Degree 0` at `s2cSeq = 40 -> 43`), sets `keyIdx` & `rxDegree = 3`.
 *  - Encodes `C->S` frames at `Degree 2` (`c2sSeq = 40, step = +3`) via `encodePacketFrame`.
 *  - Decodes `S->C` frames at `Degree 3` (`s2cSeq = 43, step = +3`) via `tryDecodePacketFrame`.
 */
export class ClientPacketCodec {
  public keyIdx = 0;
  public c2sSeq = INITIAL_PACKET_SEQUENCE;
  public s2cSeq = INITIAL_PACKET_SEQUENCE;
  public connected = false;
  public serverIp = "";
  public serverMajorVer = 0;
  private rxBuf: Uint8Array = new Uint8Array(0);

  public encodeClientPacket(writer: PacketWriter): Uint8Array {
    // Degree 0 stores unencrypted typed fields. Without their schema it cannot
    // be converted to degree 2 by scrambling the entire payload as raw bytes.
    if (writer.degree === 0) throw new Error("Cannot convert a degree 0 writer to C2S without its field schema");
    // Client C->S packets always use Degree 2 (`sub_695E20`)
    const d2Writer =
      writer.degree === C2S_PACKET_DEGREE
        ? writer
        : (() => {
            // Re-encode if caller constructed default Degree-3 PacketWriter:
            const r = new PacketReader(writer.toPayloadBytes(), writer.degree);
            const rawAll = r.readRaw(r.remaining);
            const w2 = new PacketWriter(undefined, C2S_PACKET_DEGREE);
            w2.writeRaw(rawAll);
            return w2;
          })();
    const frame = encodePacketFrame(d2Writer, this.keyIdx, this.c2sSeq, "C2S");
    this.c2sSeq = (this.c2sSeq + PACKET_SEQUENCE_STEP) | 0;
    return frame;
  }

  public pushServerChunk(chunk: Uint8Array): DecodedServerPacket[] {
    if (chunk.length > 0) {
      const merged = new Uint8Array(this.rxBuf.length + chunk.length);
      merged.set(this.rxBuf, 0);
      merged.set(chunk, this.rxBuf.length);
      this.rxBuf = merged;
    }

    const out: DecodedServerPacket[] = [];
    while (this.rxBuf.length >= 3) {
      if (!this.connected) {
        const hs = parseConnectHandshakeFrame(this.rxBuf, this.s2cSeq);
        if (!hs) break;
        this.rxBuf = this.rxBuf.subarray(hs.consumed);
        this.s2cSeq = (this.s2cSeq + PACKET_SEQUENCE_STEP) | 0;
        this.keyIdx = hs.newKeyIdx;
        this.serverIp = hs.serverIp;
        this.serverMajorVer = hs.majorVer;
        this.connected = true;
        continue;
      }

      if (this.rxBuf.length < 7) break;
      const res = tryDecodePacketFrame(this.rxBuf, S2C_PACKET_DEGREE, this.keyIdx, this.s2cSeq, "S2C");
      if (!res) break;
      this.rxBuf = this.rxBuf.subarray(res.consumed);
      this.s2cSeq = (this.s2cSeq + PACKET_SEQUENCE_STEP) | 0;
      out.push({ opcode: res.opcode, reader: res.reader });
    }
    return out;
  }
}

export function newC2SPacket(opcode: number): PacketWriter {
  return new PacketWriter(opcode, C2S_PACKET_DEGREE);
}

export class SimulatedBnbClient {
  public codec = new ClientPacketCodec();
  private socket: Bun.Socket<undefined> | null = null;
  private inbox: DecodedServerPacket[] = [];
  private waiters: Array<() => void> = [];

  public async connect(host: string, port: number): Promise<void> {
    this.codec = new ClientPacketCodec();
    this.inbox = [];
    await new Promise<void>((resolve, reject) => {
      Bun.connect({
        hostname: host,
        port,
        socket: {
          open: (sock) => {
            this.socket = sock;
          },
          data: (_sock, data) => {
            const pkts = this.codec.pushServerChunk(new Uint8Array(data));
            if (pkts.length > 0) {
              this.inbox.push(...pkts);
            }
            for (const w of this.waiters.splice(0)) w();
            if (this.codec.connected) resolve();
          },
          error: (_sock, err) => reject(err),
          close: () => {
            for (const w of this.waiters.splice(0)) w();
          },
        },
      }).catch(reject);
    });
  }

  public send(writer: PacketWriter): void {
    if (!this.socket) throw new Error("Socket not connected");
    this.socket.write(this.codec.encodeClientPacket(writer));
  }

  public async waitForOpcode(targetOpcode: number, timeoutMs = 4000): Promise<PacketReader> {
    const deadline = Date.now() + timeoutMs;
    while (Date.now() < deadline) {
      const idx = this.inbox.findIndex((p) => p.opcode === targetOpcode);
      if (idx >= 0) {
        const [found] = this.inbox.splice(idx, 1);
        return found!.reader;
      }
      await this.waitForData(Math.min(30, Math.max(0, deadline - Date.now())));
    }
    throw new Error(
      `Timed out waiting for S->C ${targetOpcode} (inbox: [${this.inbox.map((p) => p.opcode).join(",")}])`,
    );
  }

  private waitForData(timeoutMs: number): Promise<void> {
    return new Promise<void>((resolve) => {
      const wake = () => {
        clearTimeout(timer);
        const index = this.waiters.indexOf(wake);
        if (index !== -1) this.waiters.splice(index, 1);
        resolve();
      };
      const timer = setTimeout(wake, timeoutMs);
      this.waiters.push(wake);
    });
  }

  public clearOpcode(targetOpcode: number): void {
    this.inbox = this.inbox.filter((p) => p.opcode !== targetOpcode);
  }

  public close(): void {
    try {
      this.socket?.end();
    } catch {
      // ignore
    }
    this.socket = null;
  }
}

export async function runLiveTwoPlayerBotMatch(
  host: string,
  gatewayPort: number,
  channelPort: number,
  ssdHashes: { dynImg: number; csysstr: number; multisvr: number; filterstr: number },
): Promise<{ ok: boolean; winner: string; roomNo: number }> {
  const p1 = new SimulatedBnbClient();
  const p2 = new SimulatedBnbClient();
  const tag = Math.floor(1000 + Math.random() * 9000);
  const name1 = `藍寶${tag}`;
  const name2 = `睏寶${tag}`;

  try {
    const loginAndEnterChannel = async (client: SimulatedBnbClient, loginId: string) => {
      await client.connect(host, gatewayPort);
      const p0 = newC2SPacket(0);
      p0.writeU32(ssdHashes.dynImg);
      p0.writeU32(ssdHashes.csysstr);
      p0.writeU32(ssdHashes.multisvr);
      p0.writeU32(ssdHashes.filterstr);
      client.send(p0);
      await client.waitForOpcode(53);

      // C->S 2: Classic 1P Password Login (`0x005D8BD8`)
      const p2Login = newC2SPacket(2);
      p2Login.writeU8(1);
      p2Login.writeKeyStr(loginId, KEY_STR_SEEDS.LOGIN_ID);
      p2Login.writeKeyStr("pass1234", KEY_STR_SEEDS.LOGIN_PW);
      p2Login.writeZeros(16);
      p2Login.writeU32(TW_CONSTANTS.PE_CRC_TEXT_DISK);
      client.send(p2Login);

      // Parse S->C 4 (`0x00566E08`)
      const r4 = await client.waitForOpcode(4);
      r4.readU8(); // result = 0
      r4.readU16(); // authMask
      r4.readU8(); // cnt = 1
      r4.readU32(); // wins
      r4.readU32(); // draws
      r4.readU32(); // losses
      const accountUid = r4.readU32(); // stored as the first C->S 6 u32 by the reviewed client path
      const resolvedNick = r4.readStr();
      r4.readU8(); // sex
      const sessionKey = r4.readU32();

      const p9 = newC2SPacket(9);
      client.send(p9);
      await client.waitForOpcode(10);

      const p10 = newC2SPacket(10);
      p10.writeU32(0); // channel index 0
      client.send(p10);
      await client.waitForOpcode(7);
      client.close();

      // Reconnect to Channel TCP (`3840`) & send C->S 6 (`0x005D893D`)
      await client.connect(host, channelPort);
      const p6 = newC2SPacket(6);
      p6.writeU8(1);
      p6.writeStr(resolvedNick);
      p6.writeU32(accountUid);
      p6.writeU32(sessionKey);
      p6.writeU8(0);
      p6.writeU32(TW_CONSTANTS.PE_CRC_SECTIONS_DISK);
      p6.writeU32(TW_CONSTANTS.PE_CRC_TEXT_DISK);
      client.send(p6);
      await client.waitForOpcode(13);
    };

    await loginAndEnterChannel(p1, name1);
    await loginAndEnterChannel(p2, name2);

    const c75 = newC2SPacket(75);
    c75.writeStr("台灣爆爆王對戰房");
    c75.writeStr("");
    c75.writeU8(0);
    c75.writeU8(8);
    for (let i = 0; i < 8; i++) c75.writeU8(0);
    p1.send(c75);
    await p1.waitForOpcode(79);

    p2.send(newC2SPacket(78));
    const r80 = await p2.waitForOpcode(80);
    r80.readU8();
    const p2Slot = r80.readU8();
    const roomNo = r80.readU16() + 1;

    const c90 = newC2SPacket(90);
    c90.writeU8((p2Slot << 4) | 1);
    p2.send(c90);
    await p1.waitForOpcode(104);

    // Host Start Match (`C->S 86` 5-byte `0x004D5B2F`)
    const c86 = newC2SPacket(86);
    c86.writeU8(1);
    c86.writeU32(0);
    p1.send(c86);
    await p1.waitForOpcode(113);
    await p2.waitForOpcode(113);

    p1.send(newC2SPacket(108));
    p2.send(newC2SPacket(108));
    await p1.waitForOpcode(135);
    await p2.waitForOpcode(135);

    const c107 = newC2SPacket(107);
    c107.writeU8(0);
    c107.writeU32(0);
    c107.writeU8(5);
    c107.writeU8(5);
    c107.writeU8(2);
    c107.writeU8(0);
    p1.send(c107);
    await p1.waitForOpcode(138);
    await p2.waitForOpcode(138);

    const trapPkt = newC2SPacket(113);
    trapPkt.writeU8((0x2 << 4) | p2Slot);
    trapPkt.writeU16(220);
    trapPkt.writeU16(220);
    trapPkt.writeU32(0);
    trapPkt.writeU32(4500);
    p2.send(trapPkt);
    await p1.waitForOpcode(144);

    const killPkt = newC2SPacket(113);
    killPkt.writeU8((0x4 << 4) | p2Slot);
    killPkt.writeU16(220);
    killPkt.writeU16(220);
    killPkt.writeU8(0);
    p2.send(killPkt);

    await p1.waitForOpcode(148);
    await p2.waitForOpcode(148);

    return { ok: true, winner: name1, roomNo };
  } finally {
    p1.close();
    p2.close();
  }
}
