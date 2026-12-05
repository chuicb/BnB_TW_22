import { resolve } from "node:path";
import { isIP } from "node:net";
import { DEFAULT_UDP_DATAGRAM_MODE, validateUdpDatagramMode, type UdpDatagramMode } from "./net/udp-framing.ts";

export interface ChannelDefinition {
  id: number;
  name: string;
  category: number;
  maxUsers: number;
  minLv: number;
  maxLv: number;
}

export interface ServerConfig {
  /** Bind address for all TCP/UDP/HTTP listeners (default: 0.0.0.0) */
  bindHost: string;
  /** Public IPv4 advertised to CA.exe in multisvr.ssd, S->C 7, and S->C 135 */
  publicIp: string;
  /** Gateway / Login TCP port (CA.exe default: 3838) */
  gatewayTcpPort: number;
  /** Gateway MTUDP echo port (default: 3839) */
  gatewayUdpPort: number;
  /** Dedicated Channel TCP port (redirected via S->C 7, default: 3840) */
  channelTcpPort: number;
  /** Channel MTUDP echo + P2P Relay UDP port (default: 3841) */
  channelUdpPort: number;
  /** UDP classification policy for both listeners; does not authenticate senders. */
  udpDatagramMode: UdpDatagramMode;
  /** Shop / Guild secondary socket TCP port (default: 3850) */
  guildTcpPort: number;
  /** Live Web Admin & Telemetry HTTP dashboard port (-1 disables; default: -1) */
  adminHttpPort: number;
  /** Root directory containing CA.exe, Fx.idx/Fx.idd, *.ssd */
  clientRootDir: string;
  /** SQLite database file path */
  sqlitePath: string;
  /** Whether to auto-register unknown accounts on login */
  autoRegister: boolean;
  /** Enforce PE CRC32 verification when C->S 6 carries PE fields */
  strictPeCrc: boolean;
  /** Experimental: require a one-time full-form token batch for initial C->S 6 only. */
  strictChannelHandoff: boolean;
  /** Configured Taiwan channels */
  channels: ChannelDefinition[];
}

export const TW_CONSTANTS = {
  NATION_CODE: 8,
  CLIENT_VERSION: 22,
  PE_CRC_TEXT_DISK: 0x573479b4,
  PE_CRC_SECTIONS_DISK: 0x84d8653c,
  PE_CRC_HEADER: 0x3a05fcb7,
  PE_CRC_TEXT_RAM: 0x1f00d138,
  SSD_ADLER_CSYSSTR: 0xe734d04f,
  SSD_ADLER_FILTERSTR: 0x000e496d,
  SSD_ADLER_ESFN: 0x491e0722,
  PACK_SEED_FX: 0x719cab30,
  PACK_SEED_CHAR_EMO: 0x05b201fc,
} as const;

export const DEFAULT_TW_CHANNELS: ChannelDefinition[] = [
  { id: 1, name: "新手歡樂頻道 1", category: 1, maxUsers: 200, minLv: 1, maxLv: 30 },
  { id: 2, name: "自由對戰頻道 1", category: 0, maxUsers: 250, minLv: 1, maxLv: 99 },
  { id: 3, name: "自由對戰頻道 2", category: 0, maxUsers: 250, minLv: 1, maxLv: 99 },
  { id: 4, name: "高手天梯頻道", category: 2, maxUsers: 200, minLv: 5, maxLv: 99 },
];

/**
 * Convert dotted IPv4 string ("127.0.0.1") into `in_addr.S_addr` u32 LE integer
 * as read by `multisvr.ssd` (`inet_ntoa((in_addr)val)` -> `127.0.0.1` = `0x0100007F`).
 */
export function ipv4ToInAddrLE(ip: string): number {
  const parts = ip.split(".").map((x) => Number.parseInt(x, 10) & 0xff);
  const [a = 127, b = 0, c = 0, d = 1] = parts;
  return (a | (b << 8) | (c << 16) | (d << 24)) >>> 0;
}

/**
 * Convert dotted IPv4 string ("127.0.0.1") into host-order u32 BE integer
 * as expected by `S->C 7` and `S->C 135` (`htonl(hostlong)` -> `127.0.0.1` = `0x7F000001`).
 */
export function ipv4ToHostLongBE(ip: string): number {
  const parts = ip.split(".").map((x) => Number.parseInt(x, 10) & 0xff);
  const [a = 127, b = 0, c = 0, d = 1] = parts;
  return (((a << 24) | (b << 16) | (c << 8) | d) >>> 0);
}

/** Operational defaults are separate from fixed, client-specific wire constants. */
export const SERVER_DEFAULTS = Object.freeze({
  bindHost: "0.0.0.0",
  publicIp: "127.0.0.1",
  gatewayTcpPort: 3838,
  channelTcpPort: 3840,
  guildTcpPort: 3850,
  adminHttpPort: -1,
});

export function validatePublicIpv4(ip: string): string {
  if (isIP(ip) !== 4) throw new Error(`Expected an IPv4 address, got: ${ip}`);
  return ip;
}

/** Port 0 requests an ephemeral listener. Only the HTTP listener accepts -1 (disabled). */
export function validatePort(
  value: number,
  name: string,
  options: { allowDisabled?: boolean; allowEphemeral?: boolean } = {},
): number {
  const min = options.allowDisabled ? -1 : options.allowEphemeral ? 0 : 1;
  if (!Number.isInteger(value) || value < min || value > 65535) {
    throw new Error(`${name} must be an integer between ${min} and 65535`);
  }
  return value;
}

function envPort(value: string | undefined, name: string, fallback: number): number {
  if (value === undefined) return fallback;
  if (!/^-?\d+$/.test(value)) throw new Error(`${name} must be an integer port`);
  return Number(value);
}

function envBoolean(value: string | undefined, name: string, fallback: boolean): boolean {
  if (value === undefined) return fallback;
  if (value === "true" || value === "1") return true;
  if (value === "false" || value === "0") return false;
  throw new Error(`${name} must be true, false, 1, or 0`);
}

/** Overrides take precedence over environment, then the documented defaults. */
export function createDefaultConfig(
  overrides: Partial<ServerConfig> = {},
  env: NodeJS.ProcessEnv = process.env,
): ServerConfig {
  const readPort = (
    override: number | undefined,
    envName: string,
    configName: string,
    fallback: number,
    options: { allowDisabled?: boolean; allowEphemeral?: boolean } = { allowEphemeral: true },
  ) => validatePort(override ?? envPort(env[envName], envName, fallback), configName, options);

  const gatewayTcpPort = readPort(overrides.gatewayTcpPort, "BNB_GATEWAY_PORT", "gatewayTcpPort", SERVER_DEFAULTS.gatewayTcpPort);
  const channelTcpPort = readPort(overrides.channelTcpPort, "BNB_CHANNEL_PORT", "channelTcpPort", SERVER_DEFAULTS.channelTcpPort);
  const defaultGatewayUdp = gatewayTcpPort === 0 ? 0 : gatewayTcpPort + 1;
  const defaultChannelUdp = channelTcpPort === 0 ? 0 : channelTcpPort + 1;
  const bindHost = overrides.bindHost ?? env.BNB_BIND_HOST ?? SERVER_DEFAULTS.bindHost;
  if (!bindHost.trim()) throw new Error("bindHost must not be empty");
  return {
    bindHost,
    publicIp: validatePublicIpv4(overrides.publicIp ?? env.BNB_PUBLIC_IP ?? SERVER_DEFAULTS.publicIp),
    gatewayTcpPort,
    gatewayUdpPort: readPort(overrides.gatewayUdpPort, "BNB_GATEWAY_UDP_PORT", "gatewayUdpPort", defaultGatewayUdp),
    channelTcpPort,
    channelUdpPort: readPort(overrides.channelUdpPort, "BNB_CHANNEL_UDP_PORT", "channelUdpPort", defaultChannelUdp),
    udpDatagramMode: validateUdpDatagramMode(overrides.udpDatagramMode ?? env.BNB_UDP_DATAGRAM_MODE ?? DEFAULT_UDP_DATAGRAM_MODE),
    guildTcpPort: readPort(overrides.guildTcpPort, "BNB_GUILD_PORT", "guildTcpPort", SERVER_DEFAULTS.guildTcpPort),
    adminHttpPort: readPort(overrides.adminHttpPort, "BNB_ADMIN_PORT", "adminHttpPort", SERVER_DEFAULTS.adminHttpPort, { allowDisabled: true }),
    clientRootDir: overrides.clientRootDir ?? (env.BNB_CLIENT_ROOT_DIR ? resolve(env.BNB_CLIENT_ROOT_DIR) : resolve(import.meta.dir, "../..")),
    sqlitePath: overrides.sqlitePath ?? (env.BNB_SQLITE_PATH ? (env.BNB_SQLITE_PATH === ":memory:" ? ":memory:" : resolve(env.BNB_SQLITE_PATH)) : resolve(import.meta.dir, "../data/bnb_tw22.sqlite")),
    autoRegister: overrides.autoRegister ?? envBoolean(env.BNB_AUTO_REGISTER, "BNB_AUTO_REGISTER", true),
    strictPeCrc: overrides.strictPeCrc ?? envBoolean(env.BNB_STRICT_PE_CRC, "BNB_STRICT_PE_CRC", false),
    strictChannelHandoff: overrides.strictChannelHandoff ?? envBoolean(env.BNB_STRICT_CHANNEL_HANDOFF, "BNB_STRICT_CHANNEL_HANDOFF", false),
    channels: overrides.channels ?? DEFAULT_TW_CHANNELS.map((c) => ({ ...c })),
  };
}
