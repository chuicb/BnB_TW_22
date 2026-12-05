import rawCatalog from "./opcode-catalog.json";

/**
 * Source-derived working names and evidence, not official names or proof of
 * client compatibility. See OPCODE_CATALOG.md and regenerate with npm run catalog.
 *
 * Opcode number spaces and packet contexts must not be mixed. These helpers
 * do not inspect or consume packet bytes, route packets, or establish access
 * control. In particular, an S2C opcode may have different layouts by stage.
 */
type DeepReadonly<T> = T extends (...args: never[]) => unknown ? T
  : T extends readonly (infer Item)[] ? readonly DeepReadonly<Item>[]
  : T extends object ? { readonly [K in keyof T]: DeepReadonly<T[K]> }
  : T;

export type OpcodeNamespace = "C2S" | "S2C" | "UDP_P2P" | "UDP_SERVER_PROBE";
export type TcpDirection = "C2S" | "S2C";
export type C2SCatalogEntry = DeepReadonly<(typeof rawCatalog.c2s)[number]>;
export type S2CCatalogEntry = DeepReadonly<(typeof rawCatalog.s2c)[number]>;
export type UdpP2PCatalogEntry = DeepReadonly<(typeof rawCatalog.udpP2p)[number]>;
export type UdpProbeCatalogEntry = DeepReadonly<(typeof rawCatalog.udpServerProbe)[number]>;
export type CatalogOpcode = C2SCatalogEntry | S2CCatalogEntry | UdpP2PCatalogEntry | UdpProbeCatalogEntry;
export type CatalogSubcommand = DeepReadonly<(typeof rawCatalog.subcommands)[number]>;

// Freeze the source and its nested evidence so a consumer cannot invalidate the
// indexes or mutate the JSON served to other callers at runtime.
function deepFreeze(value: unknown): void {
  if (value === null || typeof value !== "object" || Object.isFrozen(value)) return;
  for (const child of Object.values(value)) deepFreeze(child);
  Object.freeze(value);
}
deepFreeze(rawCatalog);

/** The same generated data served by GET /api/protocol/catalog. */
export const opcodeCatalog: DeepReadonly<typeof rawCatalog> = rawCatalog;

const opcodeIndexes = {
  C2S: new Map(opcodeCatalog.c2s.map(entry => [entry.opcode, entry])),
  S2C: new Map(opcodeCatalog.s2c.map(entry => [entry.opcode, entry])),
  UDP_P2P: new Map(opcodeCatalog.udpP2p.map(entry => [entry.opcode, entry])),
  UDP_SERVER_PROBE: new Map(opcodeCatalog.udpServerProbe.map(entry => [entry.opcode, entry])),
} as const;

const subcommandIndex = new Map<string, CatalogSubcommand[]>();
for (const entry of opcodeCatalog.subcommands) {
  const key = `${entry.direction}:${entry.opcode}`;
  const entries = subcommandIndex.get(key);
  if (entries) entries.push(entry);
  else subcommandIndex.set(key, [entry]);
}
for (const entries of subcommandIndex.values()) Object.freeze(entries);
const NO_SUBCOMMANDS: readonly CatalogSubcommand[] = Object.freeze([]);

export function isOpcodeNamespace(value: string): value is OpcodeNamespace {
  return value === "C2S" || value === "S2C" || value === "UDP_P2P" || value === "UDP_SERVER_PROBE";
}

/** Returns undefined for unknown values; a catalog entry does not prove dispatch or support. */
export function getCatalogOpcode(namespace: "C2S", opcode: number): C2SCatalogEntry | undefined;
export function getCatalogOpcode(namespace: "S2C", opcode: number): S2CCatalogEntry | undefined;
export function getCatalogOpcode(namespace: "UDP_P2P", opcode: number): UdpP2PCatalogEntry | undefined;
export function getCatalogOpcode(namespace: "UDP_SERVER_PROBE", opcode: number): UdpProbeCatalogEntry | undefined;
export function getCatalogOpcode(namespace: OpcodeNamespace, opcode: number): CatalogOpcode | undefined;
export function getCatalogOpcode(namespace: OpcodeNamespace, opcode: number): CatalogOpcode | undefined {
  if (!isOpcodeNamespace(namespace) || !Number.isInteger(opcode) || opcode < 0 || opcode > 0xffff) return undefined;
  return opcodeIndexes[namespace].get(opcode);
}

/** Lists only curated subcommands; an empty result does not mean no subcommands exist. */
export function getCatalogSubcommands(direction: TcpDirection, opcode: number): readonly CatalogSubcommand[] {
  if (!Number.isInteger(opcode) || opcode < 0 || opcode > 0xffff) return NO_SUBCOMMANDS;
  return subcommandIndex.get(`${direction}:${opcode}`) ?? NO_SUBCOMMANDS;
}

/**
 * Match a value already decoded by the caller for an explicit selector/context.
 * Returns all matching records (including ranges); never picks an arbitrary
 * winner or infers the stage, wire layout, or selector from packet contents.
 * selectorMax represents the documented/assumed selector width, not validation
 * of a packet; the C2S 119 width in particular is still inferred.
 */
export function matchCatalogSubcommands(
  direction: TcpDirection,
  opcode: number,
  selectorId: string,
  value: number,
): readonly CatalogSubcommand[] {
  if (!Number.isSafeInteger(value) || value < 0) return NO_SUBCOMMANDS;
  return getCatalogSubcommands(direction, opcode).filter(entry =>
    entry.selectorId === selectorId && value <= entry.selectorMax &&
    (entry.operator === "eq" ? value === entry.value : entry.operator === "gte" && value >= entry.value),
  );
}

/**
 * Observed server-side exchange action values, not a complete client protocol.
 * The client also sends action 5 from a dialog, which the server does not
 * specially handle; see the generated catalog before changing behavior.
 */
export const ServerExchangeAction = {
  RESET: 0,
  CANCEL_LOCK: 1,
  CONFIRM: 2,
  SUBMIT_OFFER: 3,
  ERROR_NOTICE: 255,
} as const;
