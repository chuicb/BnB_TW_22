import type { PacketReader } from "../crypto/packet-io.ts";
import type { PlayerSession, WorldState } from "../models/world-state.ts";
import { getCatalogOpcode } from "../protocol/catalog.ts";
import { handleAuthPacket } from "./auth-handler.ts";
import { handleGamePacket } from "./game-handler.ts";
import { handleLobbyPacket } from "./lobby-handler.ts";
import { handleRoomPacket } from "./room-handler.ts";
import { handleShopAndSocialPacket } from "./shop-social-handler.ts";

export class PacketRouter {
  // This counts dispatch attempts, including unhandled packets and failures.
  public totalPacketsHandled = 0;
  public unhandledOpcodes = new Map<number, number>();
  public failedOpcodes = new Map<number, number>();

  public dispatch(session: PlayerSession, opcode: number, reader: PacketReader, world: WorldState): void {
    if (session.disconnectRequested) return;
    this.totalPacketsHandled++;
    try {
      if (handleAuthPacket(session, opcode, reader, world)) return;
      if (handleLobbyPacket(session, opcode, reader, world)) return;
      if (handleRoomPacket(session, opcode, reader, world)) return;
      if (handleGamePacket(session, opcode, reader, world)) return;
      if (handleShopAndSocialPacket(session, opcode, reader, world)) return;

      this.unhandledOpcodes.set(opcode, (this.unhandledOpcodes.get(opcode) ?? 0) + 1);
    } catch (err) {
      this.failedOpcodes.set(opcode, (this.failedOpcodes.get(opcode) ?? 0) + 1);
      const entry = getCatalogOpcode("C2S", opcode);
      const label = entry ? `${entry.key} ${entry.name}` : "unknown";
      console.error(
        `[PacketRouter] Error handling C->S ${opcode} (${label}) for session#${session.sessionId} (${session.remoteIp}):`,
        err,
      );
    }
  }
}
