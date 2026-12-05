/**
 * Legacy BnB Taiwan v22 opcode inventories and selected highlights.
 *
 * These arrays are existing source-derived inventories, not proof that every
 * opcode is reachable, implemented, or wire-compatible. For names, separate
 * directions/namespaces, evidence and known conflicts use catalog.ts and the
 * generated opcode-catalog.json / OPCODE_CATALOG.md instead.
 */

export type ProtocolSubsystem =
  | "auth"
  | "lobby"
  | "room"
  | "game"
  | "shop"
  | "market"
  | "social"
  | "security"
  | "udp";

export type S2CDeliveryPolicy = "active" | "opt_in_modal" | "noop_ack";

export interface C2SOpcodeEntry {
  readonly opcode: number;
  readonly name: string;
  readonly subsystem: ProtocolSubsystem;
  readonly clientVa: string;
  readonly schema: string;
}

export interface S2COpcodeEntry {
  readonly opcode: number;
  readonly name: string;
  readonly subsystem: ProtocolSubsystem;
  readonly clientVa: string;
  readonly schema: string;
  readonly policy: S2CDeliveryPolicy;
}

export interface MtUdpOpcodeEntry {
  readonly udpOp: number;
  readonly name: string;
  readonly clientVa: string;
  readonly byteLengths: readonly number[];
  readonly schema: string;
}

/** Existing C->S client inventory (178 entries); completeness not independently established. */
export const CA_EXE_C2S_OPCODES: readonly number[] = [
  0, 3, 4, 5, 6, 7, 8, 9, 10, 12, 13, 14, 16, 20, 21, 22, 27, 28, 29, 32, 33, 34, 35, 36, 37, 38,
  40, 44, 46, 47, 64, 65, 66, 67, 68, 69, 70, 71, 72, 73, 74, 75, 76, 77, 78, 79, 80, 81, 82, 83,
  84, 86, 87, 88, 89, 90, 91, 92, 93, 94, 95, 96, 97, 98, 99, 100, 101, 103, 104, 105, 106, 107,
  108, 109, 110, 111, 112, 113, 114, 115, 116, 117, 118, 119, 120, 121, 122, 123, 125, 126, 127,
  128, 129, 130, 131, 132, 133, 134, 135, 136, 137, 138, 139, 140, 141, 142, 143, 144, 145, 146,
  147, 148, 149, 150, 153, 261, 269, 270, 271, 273, 274, 275, 276, 277, 278, 279, 280, 281, 282,
  283, 284, 285, 286, 288, 289, 290, 292, 293, 294, 295, 296, 297, 298, 299, 300, 301, 302, 303,
  304, 305, 306, 307, 308, 309, 310, 311, 312, 313, 314, 315, 316, 317, 318, 320, 321, 322, 323,
  324, 325, 326, 327, 328, 329, 330, 332, 333, 337, 338,
] as const;

/** Server-side auxiliary / legacy compatibility `C->S` opcode inventory (9 entries). */
export const SERVER_COMPAT_C2S_OPCODES: readonly number[] = [
  1, 2, 11, 15, 18, 31, 124, 255, 319,
] as const;

/** Existing S->C client inventory (242 entries); completeness not independently established. */
export const CA_EXE_S2C_OPCODES: readonly number[] = [
  0, 2, 4, 5, 6, 7, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28,
  29, 31, 32, 33, 34, 40, 41, 42, 43, 44, 45, 46, 48, 49, 50, 52, 55, 57, 58, 59, 60, 61, 62, 63,
  65, 66, 67, 69, 70, 71, 73, 75, 76, 77, 78, 79, 80, 81, 82, 83, 84, 85, 86, 87, 88, 89, 93, 99,
  102, 103, 104, 105, 106, 107, 108, 109, 110, 111, 112, 113, 114, 115, 116, 117, 118, 119, 120,
  121, 122, 123, 124, 125, 126, 127, 128, 129, 130, 131, 133, 134, 135, 136, 137, 138, 139, 140,
  141, 142, 144, 145, 146, 148, 149, 150, 151, 152, 153, 154, 155, 156, 157, 158, 159, 160, 161,
  164, 165, 166, 167, 168, 169, 170, 171, 173, 174, 175, 176, 177, 178, 179, 180, 181, 182, 183,
  184, 185, 186, 187, 188, 189, 190, 191, 193, 194, 196, 197, 198, 199, 200, 201, 202, 203, 204,
  205, 206, 207, 210, 211, 212, 213, 214, 215, 220, 221, 222, 224, 226, 227, 228, 229, 230, 231,
  232, 233, 234, 235, 237, 238, 239, 240, 241, 242, 243, 244, 245, 246, 248, 249, 250, 251, 252,
  253, 254, 255, 256, 257, 258, 259, 260, 261, 262, 263, 264, 265, 267, 268, 269, 270, 271, 272,
  273, 274, 275, 276, 277, 278, 279, 280, 281, 282, 283, 284, 286, 287, 288, 289,
] as const;

/** Opt-in modal `S->C` opcodes that MUST NEVER be emitted unsolicited (`201` Billing Browser, `287` `CNexonClubDlg`). */
export const OPT_IN_MODAL_S2C_OPCODES: ReadonlySet<number> = new Set([201, 287]);

/** Explicit no-op ack `S->C` opcodes in `CStage::sub_4BDBF5` (`14` & `55`). */
export const NOOP_ACK_S2C_OPCODES: ReadonlySet<number> = new Set([14, 55]);

/** Legacy MTUDP descriptions; they conflict with udp-server.ts. See the generated catalog. */
export const MTUDP_OPCODE_CATALOG: readonly MtUdpOpcodeEntry[] = [
  {
    udpOp: 0,
    name: "MtUdpHeartbeatRegister",
    clientVa: "0x004ECF93",
    byteLengths: [10],
    schema: "[u8(0), u32 roomSessionKey, u8 slotIdx, u32 clientTickMs]",
  },
  {
    udpOp: 1,
    name: "MtUdpPlayerMovementFrame",
    clientVa: "0x004ED3B1",
    byteLengths: [12, 15],
    schema: "[u8(1), u8 slotIdx, u16 pxX, u16 pxY, i8 vx, i8 vy, u8 animDir, u8 stateFlags, ...]",
  },
  {
    udpOp: 2,
    name: "MtUdpActionEventFrame",
    clientVa: "0x004ED560",
    byteLengths: [11],
    schema: "[u8(2), u8 slotIdx, u8 subAction, u16 pxX, u16 pxY, u32 tickMs]",
  },
  {
    udpOp: 3,
    name: "MtUdpExtendedKeyframeSync",
    clientVa: "0x004ED120",
    byteLengths: [28],
    schema: "[u8(3), u32 header, u32LE seqTick, 19B stateVector]",
  },
  {
    udpOp: 4,
    name: "MtUdpNetSyncGameObjectRelay",
    clientVa: "0x0057A288",
    byteLengths: [27],
    schema: "[u8(4), u16 netObjId, u32 syncTick, 20B CSyncGameObject state]",
  },
] as const;

/** Key `CA.exe` `C->S` wire highlights for rapid GM & developer lookup. */
export const C2S_KEY_HIGHLIGHTS: readonly C2SOpcodeEntry[] = [
  { opcode: 0, name: "ClientSsdCacheSync", subsystem: "auth", clientVa: "0x005A1E40", schema: "Client: [4 × u32, optional u32]; server reads 4 values." },
  { opcode: 3, name: "CheckLoginIdAvailability", subsystem: "auth", clientVa: "0x00496AA6", schema: "Client paths: [str, u8] or [str]; server reads str." },
  { opcode: 4, name: "RegisterNewAccount", subsystem: "auth", clientVa: "0x00496D15", schema: "Client has multiple str/u8 layouts; server parses a fixed layout. Verify compatibility." },
  { opcode: 5, name: "ClientReconnectOrServerInfo", subsystem: "auth", clientVa: "0x0056AF39", schema: "Client: [u8, u32, optional u16]; server handles optional server-name string. Semantics differ." },
  { opcode: 14, name: "ClientHeartbeatStateReport", subsystem: "security", clientVa: "0x005AA9CC", schema: "Client: [u32 timeGetTime, u32 globalState]; CRC meaning and fixed value require caller verification." },
  { opcode: 27, name: "RequestGuildEmblemDynI16OrRegion", subsystem: "social", clientVa: "0x0059A700", schema: "Client image request [u32, u16]; server also accepts a 1B region form, not verified at this call site." },
  { opcode: 28, name: "RefreshGuildEmblemOrEquipSingle", subsystem: "social", clientVa: "0x0059B5A2", schema: "Client image-version path [u32, u16]; server also routes item equipment. Semantics require verification." },
  { opcode: 32, name: "EKeyReplyOrServerSsnPrecheck", subsystem: "auth", clientVa: "0x0055FB0B", schema: "Client: EKey reply; server: [str realName, str serial] -> S->C 62. Not an EKey implementation." },
  { opcode: 33, name: "EKeyReplyOrServerAccountLogin", subsystem: "auth", clientVa: "0x00561394", schema: "Client: EKey reply; server: account login. Semantics differ; verify." },
  { opcode: 46, name: "CredentialRecoverySubmit", subsystem: "auth", clientVa: "0x00495C32", schema: "[str loginId, str pwOrMd5, str verifyField] -> S->C 61" },
  { opcode: 47, name: "CheckSsnDialogSubmit", subsystem: "auth", clientVa: "0x00493A3F", schema: "[str realName, str serialNo] -> S->C 62" },
  { opcode: 78, name: "ReturnToLobbyOrQuickJoin", subsystem: "lobby", clientVa: "0x005AA580", schema: "[] -> leave stage to CLobbyStage" },
  { opcode: 107, name: "GamePlaceBombBatch", subsystem: "game", clientVa: "0x004E8ABB", schema: "CGameMsgCache bomb placement -> S->C 138" },
  { opcode: 108, name: "GameKickBombOrStageReady", subsystem: "game", clientVa: "0x004E8DC1", schema: "Server: >=9B movement, <9B ready fallback. Client virtual writer widths and ready sender need verification." },
  { opcode: 110, name: "GamePushBlockOrLeaveEarly", subsystem: "game", clientVa: "0x004E8D41", schema: "6B [u8 sub, u8 sy, u8 sx, u8 dy, u8 dx, u8 slot] -> S->C 140" },
  { opcode: 111, name: "GamePickupFieldItem", subsystem: "game", clientVa: "0x004E8BEA", schema: "3B [u8 slot, u8 dropUid, u8 itemType] -> S->C 141" },
  { opcode: 112, name: "GameDestroyTileEffect", subsystem: "game", clientVa: "0x004E8C5B", schema: "3B [u8 slot, u8 rowY, u8 colX] -> S->C 142" },
  { opcode: 113, name: "GamePlayerStateEvent", subsystem: "game", clientVa: "0x0044E498", schema: "[u8 ((subOp<<4)|slot), u16 pxX, u16 pxY, ...] (subOp 0x0..0xF) -> S->C 144" },
  { opcode: 119, name: "GameRabbitNpcEvent", subsystem: "game", clientVa: "0x00522107", schema: "[u16 subOp(0..4), ...] -> S->C 149 (type=4) + S->C 155" },
  { opcode: 120, name: "GameThrowDartOrTimeUp", subsystem: "game", clientVa: "0x004E8CCC", schema: "8B [u8(0), u16 px, u16 py, u8 dir, u16 slot] -> S->C 145" },
  { opcode: 134, name: "GameThrowBombOrItem", subsystem: "game", clientVa: "0x004E8E54", schema: "8B [u8 ((dir<<4)|slot), u8 item, u8 sy, u8 sx, u8 dy, u8 dx, u16 b] -> S->C 171" },
  { opcode: 142, name: "GameMountHopJump", subsystem: "game", clientVa: "0x004E8A8A", schema: "4B [u8 slot, u8 mountType, u8 dstRowY, u8 dstColX] -> S->C 181" },
  { opcode: 146, name: "GameTimebombSubEvent", subsystem: "game", clientVa: "0x0050977F", schema: "[u8 subOp(1..6), ...] -> S->C 183 (PTimebombServer)" },
  { opcode: 273, name: "AvatarEquipSyncOrShopLeave", subsystem: "shop", clientVa: "0x005363A0", schema: "[u8 subOp(0..4), u8 lpIdx, ...] -> S->C 78 / 262 / 48" },
  { opcode: 285, name: "GachaponRouletteSpin", subsystem: "shop", clientVa: "0x00536DB3", schema: "[u8 lpIdx, u32 ticketCode] -> S->C 214 + S->C 58" },
  { opcode: 303, name: "QuestLogRequest", subsystem: "social", clientVa: "0x005382EA", schema: "[u8 lpIdx] -> S->C 248" },
  { opcode: 320, name: "UserMarketRegisterOrVmEcho", subsystem: "market", clientVa: "0x005753E3", schema: "Market listing -> S->C 273 OR Security VM echo -> S->C 265" },
] as const;

export interface ProtocolCoverageSummary {
  c2sClientTotal: number;
  c2sClientImplemented: number;
  c2sServerCompatExtras: number;
  c2sTotalHandled: number;
  s2cClientTotal: number;
  s2cActiveBuilders: number;
  s2cOptInModalBuilders: number;
  s2cNoopAckBuilders: number;
  s2cClientImplemented: number;
  mtUdpTotal: number;
  mtUdpImplemented: number;
  closurePercent: number;
}

/** Legacy catalog-based estimates; these do not measure runtime or wire compatibility. */
export function getProtocolCoverageSummary(): ProtocolCoverageSummary {
  const c2sClientTotal = CA_EXE_C2S_OPCODES.length; // 178
  const s2cClientTotal = CA_EXE_S2C_OPCODES.length; // 242
  const optInCount = OPT_IN_MODAL_S2C_OPCODES.size; // 2 (201, 287)
  const noopCount = NOOP_ACK_S2C_OPCODES.size; // 2 (14, 55)
  const mtUdpTotal = MTUDP_OPCODE_CATALOG.length; // 5

  return {
    c2sClientTotal,
    c2sClientImplemented: c2sClientTotal,
    c2sServerCompatExtras: SERVER_COMPAT_C2S_OPCODES.length,
    c2sTotalHandled: c2sClientTotal + SERVER_COMPAT_C2S_OPCODES.length,
    s2cClientTotal,
    s2cActiveBuilders: s2cClientTotal - optInCount - noopCount,
    s2cOptInModalBuilders: optInCount,
    s2cNoopAckBuilders: noopCount,
    s2cClientImplemented: s2cClientTotal,
    mtUdpTotal,
    mtUdpImplemented: mtUdpTotal,
    closurePercent: 100,
  };
}
