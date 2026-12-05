import { describe, expect, mock, spyOn, test } from "bun:test";
import { PacketReader, PacketWriter } from "../src/crypto/packet-io.ts";
import { PacketRouter } from "../src/handlers/packet-router.ts";
import { StageId } from "../src/models/types.ts";
import type { PlayerSession, WorldState } from "../src/models/world-state.ts";

describe("packet dispatch diagnostics", () => {
  test("counts handled, unhandled and failed dispatches separately", () => {
    const router = new PacketRouter();
    const world = {} as WorldState;
    const session = {
      sessionId: 1,
      remoteIp: "127.0.0.1",
      channelId: 0,
      roomNo: 0,
      primaryAccount: null,
    } as unknown as PlayerSession;
    const reader = () => new PacketReader(new Uint8Array());

    // The chat handler recognizes this opcode even though this session is not logged in.
    router.dispatch(session, 21, reader(), world);
    expect(router.totalPacketsHandled).toBe(1);
    expect(router.unhandledOpcodes.size).toBe(0);
    expect(router.failedOpcodes.size).toBe(0);

    router.dispatch(session, 65535, reader(), world);
    router.dispatch(session, 65535, reader(), world);
    expect(router.unhandledOpcodes.get(65535)).toBe(2);
    expect(router.failedOpcodes.size).toBe(0);

    const brokenSession = {
      sessionId: 2,
      remoteIp: "127.0.0.1",
      get primaryAccount(): never { throw new Error("simulated handler failure"); },
    } as unknown as PlayerSession;
    const log = spyOn(console, "error").mockImplementation(() => {});
    try {
      router.dispatch(brokenSession, 21, reader(), world);
      router.dispatch(brokenSession, 21, reader(), world);
      expect(router.failedOpcodes.get(21)).toBe(2);
      expect(router.unhandledOpcodes.has(21)).toBe(false);
      expect(log).toHaveBeenCalledTimes(2);
      expect(router.totalPacketsHandled).toBe(5);
    } finally {
      log.mockRestore();
    }
  });
});

test("C2S 104 moderation is disabled for all senders and command forms", () => {
  const room = { roomUid: 42, roomNo: 1, title: "protected", password: "secret", slots: [] };
  const channel = new Map([[1, room]]);
  const broadcastRoom = mock(() => {});
  const broadcastLobby = mock(() => {});
  const removeSessionFromRoom = mock(() => {});
  const world = {
    roomsByChannel: new Map([[1, channel]]), sessions: new Map(),
    broadcastRoom, broadcastLobby, removeSessionFromRoom,
  } as unknown as WorldState;
  const router = new PacketRouter();
  for (const authenticated of [false, true]) {
    const sendPacket = mock((_packet: PacketWriter) => {});
    const session = {
      sessionId: 1, remoteIp: "127.0.0.1", channelId: 1, roomNo: 0,
      stageId: StageId.Lobby, primaryAccount: authenticated ? { uid: 5 } : null, sendPacket,
    } as unknown as PlayerSession;
    for (const command of [0, 1, 2, 255]) {
      const writer = new PacketWriter(undefined, 0);
      writer.writeU16(0).writeU32(42).writeU8(command);
      const reader = new PacketReader(writer.toPayloadBytes(), 0);
      router.dispatch(session, 104, reader, world);
      expect(reader.remaining).toBe(7);
    }
    router.dispatch(session, 104, new PacketReader(new Uint8Array(), 0), world);
    expect(sendPacket).not.toHaveBeenCalled();
  }
  expect(room.title).toBe("protected");
  expect(room.password).toBe("secret");
  expect(channel.get(1)).toBe(room);
  expect(broadcastRoom).not.toHaveBeenCalled();
  expect(broadcastLobby).not.toHaveBeenCalled();
  expect(removeSessionFromRoom).not.toHaveBeenCalled();
  expect(router.failedOpcodes.size).toBe(0);
  expect(router.unhandledOpcodes.size).toBe(0);
});

test("disabled /win does not settle an active match", () => {
  const room = { slots: [{ sessionId: 1, slotIdx: 0 }], match: { finished: false, players: new Map([[0, { slotIdx: 0, team: 2 }]]) } };
  const settleMatch = mock(() => {});
  const sendPacket = mock((_packet: PacketWriter) => {});
  const world = { roomsByChannel: new Map([[1, new Map([[1, room]])]]), settleMatch } as unknown as WorldState;
  const session = { sessionId: 1, remoteIp: "127.0.0.1", channelId: 1, roomNo: 1, stageId: StageId.Game,
    primaryAccount: { uid: 1, nickname: "Tester" }, sendPacket } as unknown as PlayerSession;
  const writer = new PacketWriter(undefined, 0);
  writer.writeU16(0).writeU32(0).writeStr("/win").writeU8(0);
  const router = new PacketRouter();
  router.dispatch(session, 21, new PacketReader(writer.toPayloadBytes(), 0), world);
  expect(settleMatch).not.toHaveBeenCalled();
  expect(room.match.finished).toBe(false);
  expect(sendPacket).toHaveBeenCalledTimes(1);
  expect(router.failedOpcodes.size).toBe(0);
});

test("room-changing and global diagnostic commands are inert even inside a room", () => {
  const match = { finished: false, players: new Map([[0, { slotIdx: 0, team: 1, alive: true, trapped: true }]]) };
  const room = { inGame: true, mapId: 1, isGuildWar: false, isSuperRoom: false, ghostMode: false,
    airplaneEvent: false, slots: [{ sessionId: 1, slotIdx: 0, isHost: true, user: { uid: 1 } }], match };
  const mutate = mock(() => { throw new Error("unexpected state mutation"); });
  const sendPacket = mock((_packet: PacketWriter) => {});
  const world = { roomsByChannel: new Map([[1, new Map([[1, room]])]]),
    broadcastRoom: mutate, broadcastServerNotice: mutate, broadcastMegaphone: mutate, broadcastColoredNotice: mutate,
    triggerBonusStage: mutate, returnFromBonusStage: mutate, advanceNextStage: mutate, addAiBotToRoom: mutate,
    triggerAirplaneSupplyDrop: mutate, triggerClusterDrop: mutate, syncMatchTimer: mutate, syncFloorRle: mutate,
    settleMatch: mutate, db: { addCurrency: mutate, grantUserItem: mutate }, sessions: new Map(),
  } as unknown as WorldState;
  const session = { sessionId: 1, remoteIp: "127.0.0.1", channelId: 1, roomNo: 1, stageId: StageId.Game,
    primaryAccount: { uid: 1, nickname: "Tester" }, sendPacket } as unknown as PlayerSession;
  const router = new PacketRouter();
  const commands = ["/notice", "/lucci", "/cash", "/item", "/win", "/megaphone", "/loud", "/map", "/heal", "/bonus",
    "/returnstage", "/nextstage", "/addbot", "/guildwar", "/superroom", "/airplane", "/ghost", "/rgbnotice",
    "/zzang", "/clusterdrop", "/timersync", "/floorrle", "/jackpot"];
  for (const cmd of commands) {
    const packet = new PacketWriter(undefined, 0);
    packet.writeU16(0).writeU32(0).writeStr(cmd + " 1").writeU8(0);
    router.dispatch(session, 21, new PacketReader(packet.toPayloadBytes(), 0), world);
  }
  expect(sendPacket).toHaveBeenCalledTimes(commands.length);
  expect(mutate).not.toHaveBeenCalled();
  expect(room.mapId).toBe(1);
  expect(room.isGuildWar).toBe(false);
  expect(room.isSuperRoom).toBe(false);
  expect(room.ghostMode).toBe(false);
  expect(room.airplaneEvent).toBe(false);
  expect(match.players.get(0)!.trapped).toBe(true);
  expect(match.finished).toBe(false);
  expect(router.failedOpcodes.size).toBe(0);
});

test("ladder queue and cancellation require an occupied host slot owned by the session", () => {
  const room = { inGame: false, slots: [
    { sessionId: 1, slotIdx: 0, isHost: true, user: { uid: 1 } },
    { sessionId: 2, slotIdx: 1, isHost: false, user: { uid: 2 } },
  ] };
  const enqueue = mock(() => ({ paired: false, hostRoom: room }));
  const cancel = mock(() => {});
  const world = { roomsByChannel: new Map([[1, new Map([[1, room]])]]), enqueueLadderRoom: enqueue,
    cancelLadderRoom: cancel } as unknown as WorldState;
  const router = new PacketRouter();
  const sendPacket = mock((_packet: PacketWriter) => {});
  const session = { sessionId: 2, remoteIp: "127.0.0.1", channelId: 1, roomNo: 1, stageId: StageId.Prepare,
    primaryAccount: { uid: 2, nickname: "Tester" }, sendPacket } as unknown as PlayerSession;
  const send = (command: string) => {
    const packet = new PacketWriter(undefined, 0);
    packet.writeU16(0).writeU32(0).writeStr(command).writeU8(0);
    router.dispatch(session, 21, new PacketReader(packet.toPayloadBytes(), 0), world);
  };
  send("/ladder"); send("/laddercancel");
  expect(enqueue).not.toHaveBeenCalled(); expect(cancel).not.toHaveBeenCalled();
  // Represent the host with a new fixture; PlayerSession IDs are immutable.
  const host = { ...session, sessionId: 1 } as PlayerSession;
  for (const command of ["/ladder", "/laddercancel"]) {
    const packet = new PacketWriter(undefined, 0);
    packet.writeU16(0).writeU32(0).writeStr(command).writeU8(0);
    router.dispatch(host, 21, new PacketReader(packet.toPayloadBytes(), 0), world);
  }
  expect(enqueue).toHaveBeenCalledTimes(1); expect(cancel).toHaveBeenCalledTimes(1);
  expect(router.failedOpcodes.size).toBe(0);
});

describe("C->S 117 stage-dependent routing and monster damage validation", () => {
  function fixture() {
    const router = new PacketRouter();
    const monster = { monsterUid: 7, alive: true };
    const player = { slotIdx: 0 };
    const room = {
      slots: [{ sessionId: 1, slotIdx: 0 }],
      match: {
        finished: false,
        players: new Map([[0, player]]),
        monsters: new Map([[7, monster]]),
      },
    };
    const broadcastRoom = mock((_room: unknown, _packet: PacketWriter) => {});
    const applyMonsterDamage = mock((_room: unknown, _mon: unknown, _damage: number, _player: unknown) => {});
    const world = {
      roomsByChannel: new Map([[1, new Map([[1, room]])]]),
      broadcastRoom,
      applyMonsterDamage,
    } as unknown as WorldState;
    const session = {
      sessionId: 1,
      remoteIp: "127.0.0.1",
      channelId: 1,
      roomNo: 1,
      stageId: StageId.Prepare,
      primaryAccount: { nickname: "Tester" },
    } as unknown as PlayerSession;
    return { router, world, session, room, monster, player, broadcastRoom, applyMonsterDamage };
  }

  function payload(write: (p: PacketWriter) => void): PacketReader {
    const p = new PacketWriter(undefined, 0);
    write(p);
    return new PacketReader(p.toPayloadBytes(), 0);
  }

  test("routes prepare macro chat while ignoring unimplemented game-stage 117", () => {
    const f = fixture();
    f.router.dispatch(f.session, 117, payload(p => p.writeU16(2).writeU16(0).writeStr("Hello")), f.world);
    expect(f.broadcastRoom).toHaveBeenCalledTimes(1);
    const sent = f.broadcastRoom.mock.calls[0]![1];
    const decoded = new PacketReader(sent.toPayloadBytes(), 3);
    expect(decoded.readU16()).toBe(21);
    expect(decoded.readStr()).toBe("Tester : Hello");
    expect(f.applyMonsterDamage).not.toHaveBeenCalled();

    f.session.stageId = StageId.Game;
    f.router.dispatch(f.session, 117, payload(p => p.writeU16(7).writeU16(0)), f.world);
    expect(f.broadcastRoom).toHaveBeenCalledTimes(1);
    expect(f.applyMonsterDamage).not.toHaveBeenCalled();
    expect([...f.router.failedOpcodes]).toEqual([]);
    expect([...f.router.unhandledOpcodes]).toEqual([]);
  });

  test("115 and 116 ignore truncated payloads and nonexistent monster IDs", () => {
    const f = fixture();
    f.session.stageId = StageId.Game;
    for (const opcode of [115, 116]) {
      const valid = (uid: number) => payload(p => {
        if (opcode === 116) p.writeU8(uid); else p.writeU16(uid);
        p.writeU16(0);
      });
      const bytes = opcode === 116 ? 3 : 4;
      for (let len = 0; len < bytes; len++) {
        f.router.dispatch(f.session, opcode, new PacketReader(new Uint8Array(len), 0), f.world);
      }
      f.router.dispatch(f.session, opcode, valid(99), f.world);
      expect(f.applyMonsterDamage).not.toHaveBeenCalled();
      f.router.dispatch(f.session, opcode, valid(7), f.world);
      expect(f.applyMonsterDamage).toHaveBeenCalledTimes(1);
      f.applyMonsterDamage.mockClear();
    }
    expect([...f.router.failedOpcodes]).toEqual([]);
    expect([...f.router.unhandledOpcodes]).toEqual([]);
  });

  test("client-shaped in-game 117 script events do not cause damage", () => {
    const f = fixture();
    f.session.stageId = StageId.Game;
    for (const event of [0, 1, 2, 8, 9, 10]) {
      const reader = payload(p => {
        p.writeU16(7).writeU16(event);
        if (event === 0) p.writeStr("script text");
        else if (event === 1) p.writeU8(42);
        else if (event === 2) p.writeU32(123).writeU16(6).writeU16(10).writeU16(20);
        else p.writeU16(10).writeU16(20);
      });
      const size = reader.remaining;
      f.router.dispatch(f.session, 117, reader, f.world);
      expect(f.applyMonsterDamage).not.toHaveBeenCalled();
      expect(reader.remaining).toBe(size);
    }
    expect([...f.router.failedOpcodes]).toEqual([]);
    expect([...f.router.unhandledOpcodes]).toEqual([]);
  });

  test("115 and 116 accept only exact slots owned by the sender, including 2P", () => {
    const f = fixture();
    f.session.stageId = StageId.Game;
    const otherPlayer = { slotIdx: 2 };
    const secondLocal = { slotIdx: 3 };
    f.room.slots.push({ sessionId: 2, slotIdx: 2 }, { sessionId: 1, slotIdx: 3 }, { sessionId: 1, slotIdx: 4 });
    f.room.match.players.set(2, otherPlayer);
    f.room.match.players.set(3, secondLocal);
    for (const opcode of [115, 116]) {
      const hit = (slot: number) => payload(p => {
        if (opcode === 116) p.writeU8(7); else p.writeU16(7);
        p.writeU16(slot);
      });
      for (const slot of [2, 4, 15, 16, 0x100]) {
        f.router.dispatch(f.session, opcode, hit(slot), f.world);
        expect(f.applyMonsterDamage).not.toHaveBeenCalled();
      }
      for (const [slot, credited] of [[0, f.player], [3, secondLocal]] as const) {
        f.router.dispatch(f.session, opcode, hit(slot), f.world);
        expect(f.applyMonsterDamage).toHaveBeenCalledTimes(1);
        expect(f.applyMonsterDamage).toHaveBeenCalledWith(f.room, f.monster, 1, credited);
        f.applyMonsterDamage.mockClear();
      }
      f.room.slots = f.room.slots.filter(slot => slot.sessionId !== f.session.sessionId);
      f.router.dispatch(f.session, opcode, hit(0), f.world);
      expect(f.applyMonsterDamage).not.toHaveBeenCalled();
      f.room.slots.push({ sessionId: 1, slotIdx: 0 }, { sessionId: 1, slotIdx: 3 }, { sessionId: 1, slotIdx: 4 });
    }
    expect([...f.router.failedOpcodes]).toEqual([]);
  });

  test("monster hits outside the game stage or after match completion do nothing", () => {
    const f = fixture();
    const hit = () => payload(p => p.writeU16(7).writeU16(0));
    f.router.dispatch(f.session, 115, hit(), f.world);
    f.session.stageId = StageId.Game;
    f.room.match.finished = true;
    f.router.dispatch(f.session, 115, hit(), f.world);
    expect(f.applyMonsterDamage).not.toHaveBeenCalled();
    expect([...f.router.failedOpcodes]).toEqual([]);
  });
});
