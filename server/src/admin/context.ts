import type { AssetManager } from "../assets/asset-manager.ts";
import type { ServerConfig } from "../config.ts";
import type { GameDatabase } from "../db/database.ts";
import type { PacketRouter } from "../handlers/packet-router.ts";
import type { WorldState } from "../models/world-state.ts";
import type { MtUdpRelayServer } from "../net/udp-server.ts";

/** Live server dependencies required by the admin HTTP handlers. */
export interface AdminContext {
  readonly config: ServerConfig;
  readonly assets: AssetManager;
  readonly db: GameDatabase;
  readonly world: WorldState;
  readonly router: PacketRouter;
  readonly loginTcp: { readonly port: number } | null;
  readonly channelTcp: { readonly port: number } | null;
  readonly shopTcp: { readonly port: number } | null;
  readonly loginUdp: Pick<MtUdpRelayServer, "boundPort" | "totalPacketsOut"> | null;
  readonly channelUdp: Pick<MtUdpRelayServer, "boundPort" | "totalPacketsOut"> | null;
  readonly httpServer: { readonly port: number | undefined } | null;
}

export type CorsHeaders = Readonly<Record<string, string>>;

/** Existing permissive policy; this is not authentication or an access control. */
export const ADMIN_CORS_HEADERS: CorsHeaders = Object.freeze({
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type",
});
