/**
 * Server-side MTUDP relay.
 *
 * The game does not run a central game server for match traffic: the client hole-punches
 * between peers and sends game frames directly to other players. This server exists for the
 * case where that fails (symmetric NAT), and for attributing endpoints.
 *
 * The hard part is not forwarding -- it is deciding *who* an unbound datagram came from.
 * A raw frame carries no identity: type 0 (hole punch) is `[0, flag, targetSlot]` where
 * byte 1 is a flag and not the sender slot, and type 4 (keepalive) is a single byte. Four
 * attribution paths exist, in priority order:
 *
 *   1. the endpoint is already bound -> it is that member (with a spoof check when the
 *      frame also names a slot);
 *   2. an 8-byte relay prefix names the sender uid, and that uid belongs to a member on
 *      the same IP as the datagram;
 *   3. a type-1 action frame names its sender slot authoritatively, and exactly one unbound
 *      member on this IP holds that slot;
 *   4. complement elimination: a client never hole-punches its own slot, so for an unbound
 *      endpoint the set of slots it punched *excludes* its own. If every real client punches
 *      every other occupied slot -- which they do at round start -- then
 *      `occupied - punched` leaves exactly one slot. Each bind shrinks the unbound pool, so
 *      the remaining endpoints can then resolve, cascading.
 *
 * Path 4 is why punches are cached per endpoint instead of dropped: an unresolvable punch
 * today may become decidable after a neighbouring endpoint binds.
 */
import {
  RELAY_PREFIX_BYTES,
  UDP_TYPE,
  udpDecodeDatagram,
  udpEncodeFrame,
  splitRelayPrefix,
} from '../wire/udp.ts';
import { PacketCodecError } from '../wire/errors.ts';

/** An IPv4 endpoint. `port` is the port we actually saw, not the one advertised in S->C 135. */
export interface Endpoint {
  readonly ip: string;
  readonly port: number;
}

/** The part of a room member the relay needs. Kept structural so the relay has no room import. */
export interface RelayMember {
  readonly uid: number;
  readonly slot: number;
  readonly peerIp: string;
  udpAddr: Endpoint | null;
}

/** The part of a room the relay needs. */
export interface RelayRoom {
  readonly roomNo: number;
  readonly started: boolean;
  readonly members: ReadonlyMap<number, RelayMember>;
}

export interface RelayHost {
  /** Rooms that may carry relay traffic. Only started rooms are considered. */
  relayRooms(): Iterable<RelayRoom>;
  /** Send a datagram to an endpoint. */
  sendUdp(target: Endpoint, datagram: Uint8Array): void;
  /** Log a dropped/rejected datagram. */
  onDrop?(reason: string, endpoint: Endpoint): void;
  /**
   * A peer reported its position over UDP.
   *
   * The relay carries the authoritative position too, not only the action stream: the reference
   * decodes inner op 0/1/2 and writes `room.player_pos[sender.slot]`. Since every proximity rule
   * reads that map -- placement distance, push adjacency, dart origin, drill, scatter, rescue
   * reach, kill credit -- leaving it to TCP 113 alone means every one of those is computed from
   * a position that stops updating whenever the relay is carrying the movement.
   *
   * Optional so a relay built for tests keeps compiling; a host that omits it simply does not
   * track positions, which is the pre-existing behaviour.
   */
  onPosition?(room: RelayRoom, slot: number, px: number, py: number): void;
}

export interface RelayStats {
  readonly received: number;
  readonly forwarded: number;
  readonly dropped: number;
  readonly bound: number;
}

/**
 * Cap on cached unattributed endpoints. Each entry is a handful of bytes, but an attacker
 * spraying datagrams from random source ports would otherwise grow the map without bound;
 * the oldest quarter is evicted, which costs at most a lost hole punch.
 *
 * 256 is the reference's own `MAX_PENDING_PUNCH`, not a number chosen here. It had been 4096 --
 * sixteen times the bound the oracle enforces -- with the paragraph above reading as though the
 * value had been reasoned about. A bound that looks justified because it is documented is the
 * easiest kind to leave wrong.
 */
const MAX_PENDING_PUNCH = 256;

export class MtudpRelay {
  /** sender uid -> { targetSlot -> already-framed punch }, replayed when a peer binds. */
  private readonly lastPunch = new Map<number, Map<number, Uint8Array>>();
  /** endpoint -> { targetSlot -> already-framed punch } seen before the sender was identified. */
  private readonly pendingPunch = new Map<string, Map<number, Uint8Array>>();
  private readonly boundByAddr = new Map<string, RelayMember>();
  private counters = { received: 0, forwarded: 0, dropped: 0, bound: 0 };

  constructor(private readonly host: RelayHost) {}

  get stats(): RelayStats {
    return { ...this.counters };
  }

  /** Endpoint key. IPv4 literals only -- the client addresses peers by dotted quad. */
  private static key(addr: Endpoint): string {
    return `${addr.ip}:${addr.port}`;
  }

  private startedRooms(): RelayRoom[] {
    const rooms: RelayRoom[] = [];
    for (const room of this.host.relayRooms()) if (room.started) rooms.push(room);
    return rooms;
  }

  /**
   * Exact bound-endpoint match only. Never infers an unbound candidate: a type-0 punch has
   * no trustworthy sender, and guessing would deliver someone's input to the wrong player.
   */
  private findBound(addr: Endpoint, senderSlot: number | null): RelayMember | null {
    return this.lookupBound(addr, senderSlot).member;
  }

  /**
   * Bound-member lookup that distinguishes "no member" from "spoof rejected".
   *
   * The distinction is load-bearing. `findBound` returning null used to mean "unbound", and
   * `findSender` responded by trying the next attribution path -- so a frame from an
   * already-bound endpoint that claimed *another* member's slot was logged as a spoof and
   * then attributed to the member whose slot it claimed, binding the attacker's endpoint to
   * the victim. Reproduced: alice bound on 10.0.0.1:4000 sent a type-1 frame naming carol's
   * slot 2, and carol ended up with `udpAddr = 10.0.0.1:4000`. A spoof rejection must be
   * terminal, which is what the reference's `return None, None` does (`emu_server.py:794`).
   */
  private lookupBound(
    addr: Endpoint,
    senderSlot: number | null,
  ): { member: RelayMember | null; spoofed: boolean } {
    const bound = this.boundByAddr.get(MtudpRelay.key(addr));
    if (bound === undefined) return { member: null, spoofed: false };
    if (senderSlot !== null && bound.slot !== senderSlot) return { member: null, spoofed: true };
    return { member: bound, spoofed: false };
  }

  /**
   * Attribution for an unbound or ambiguous endpoint. Returns `null` when the sender is
   * ambiguous -- the caller then caches punches rather than dropping them, because a bind
   * elsewhere may make them decidable.
   */
  private findSender(
    addr: Endpoint,
    senderSlot: number | null,
    senderUid: number | null,
    excludeSlot: number | null = null,
  ): RelayMember | null {
    // 1) already bound. A *rejected* claim (bound endpoint naming someone else's slot) ends
    //    attribution here: continuing would attribute the frame to the member whose slot was
    //    claimed and bind the attacker's endpoint to that victim.
    const bound = this.lookupBound(addr, senderSlot);
    if (bound.spoofed) {
      this.drop(`spoofed slot ${senderSlot} from a bound endpoint`, addr);
      return null;
    }
    if (bound.member !== null) return bound.member;

    // 2) explicit uid from the 8-byte relay prefix, or 3) a type-1 slot claim.
    for (const room of this.startedRooms()) {
      if (senderUid !== null) {
        const byUid = this.memberByUid(room, senderUid, addr.ip);
        if (byUid !== null) {
          if (senderSlot !== null && byUid.slot !== senderSlot) return null;
          return byUid;
        }
      }
      if (senderSlot !== null) {
        const bySlot = this.memberBySlot(room, senderSlot, addr.ip);
        if (bySlot !== null) return bySlot;
      }
    }

    // 4) complement elimination: occupied slots minus the slots this endpoint punched, and
    //    minus the slot this very punch addressed -- a client never hole-punches itself.
    const seen = new Set<number>(this.pendingPunch.get(MtudpRelay.key(addr))?.keys() ?? []);
    if (excludeSlot !== null) seen.add(excludeSlot);
    for (const room of this.startedRooms()) {
      const candidates: RelayMember[] = [];
      for (const member of room.members.values()) {
        if (member.udpAddr === null && member.peerIp === addr.ip && !seen.has(member.slot)) {
          candidates.push(member);
        }
      }
      if (candidates.length === 1) return candidates[0]!;
      if (candidates.length > 1) return null; // room known, sender still ambiguous
    }
    return null;
  }

  private memberByUid(room: RelayRoom, uid: number, ip: string): RelayMember | null {
    for (const member of room.members.values()) {
      if (member.uid === uid && member.peerIp === ip) return member;
    }
    return null;
  }

  /**
   * The member holding `slot`, when a *prefix-less* type-1 frame claims it.
   *
   * Unbound only, and that restriction is the reference's: step 2's slot branch is
   * `member.slot == sender_slot and member.udp_addr is None and member.peer_ip == addr[0]`
   * (`emu_server.py:817-820`). A moved endpoint arriving without the 8-byte prefix therefore
   * stays unattributable -- there is no slot to trust and no uid to match, and guessing would
   * deliver one player's input to another.
   *
   * Rebinding after a NAT remap goes through a *different* path: the 8-byte relay prefix,
   * whose uid branch (`member.uid == sender_uid and member.peer_ip == addr[0]`) does NOT
   * require an unbound member, so a known uid arriving from a new port is attributed and
   * rebound. Making this function accept bound members instead would have attributed
   * prefix-less traffic the reference drops, and would have removed the guard that keeps
   * `findSender`'s spoof rejection from falling through (see `lookupBound`).
   */
  private memberBySlot(room: RelayRoom, slot: number, ip: string): RelayMember | null {
    for (const member of room.members.values()) {
      if (member.slot === slot && member.udpAddr === null && member.peerIp === ip) return member;
    }
    return null;
  }

  /**
   * Bind an endpoint to a member, rebinding when the endpoint has *changed*.
   *
   * The reference does not treat a bind as permanent: every type-1 branch is
   * `newly_bound = sender.udp_addr is None; if sender.udp_addr != addr: self._bind(...)`
   * (`emu_server.py:1014-1016`). A NAT that remaps the source port mid-match -- which is
   * ordinary behaviour for a rebinding timer, and certain across a relay switch -- therefore
   * moves the member to the new endpoint.
   *
   * This used to `return` as soon as `udpAddr !== null`, and the consequence was worse than a
   * stale port: once the endpoint moved, the *new* address matched nothing, `memberBySlot`
   * refuses bound members by design, and the next type-1 action frame was dropped as
   * "unattributable" -- so the player's input stopped for the rest of the match while every
   * other rule kept running. Reproduced before the fix (§136).
   *
   * Rebinding must also clear the old address's index entry: `findBound` is keyed by address,
   * and leaving the stale key would let a *different* peer later arriving on that port be
   * attributed to this member (the same spoof shape `pruneMember` exists to prevent).
   */
  private bind(member: RelayMember, addr: Endpoint): void {
    const previous = member.udpAddr;
    const nextKey = MtudpRelay.key(addr);
    if (previous !== null) {
      const prevKey = MtudpRelay.key(previous);
      if (prevKey === nextKey) return; // same endpoint: nothing to do
      // Only drop the old key if it still points at this member; another member could have
      // taken the address in between and must not be unindexed.
      if (this.boundByAddr.get(prevKey) === member) this.boundByAddr.delete(prevKey);
    }
    member.udpAddr = addr;
    this.boundByAddr.set(nextKey, member);
    this.counters = { ...this.counters, bound: this.counters.bound + 1 };
  }

  /**
   * Handle one datagram.
   *
   * Malformed datagrams are dropped whole: a partial frame batch would desynchronise the
   * absolute-position parser, and the client does not retransmit individual frames.
   */
  receive(data: Uint8Array, addr: Endpoint): void {
    this.counters = { ...this.counters, received: this.counters.received + 1 };
    let frames: Uint8Array[];
    try {
      frames = udpDecodeDatagram(data);
    } catch (err) {
      if (err instanceof PacketCodecError) {
        this.drop(`malformed datagram: ${err.message}`, addr);
        return;
      }
      throw err;
    }
    for (const raw of frames) if (raw.length > 0) this.receiveFrame(raw, addr);
  }

  private receiveFrame(raw: Uint8Array, addr: Endpoint): void {
    let senderUid: number | null = null;
    let targetUid: number | null = null;
    let inner = raw;

    const split = splitRelayPrefix(raw);
    if (split.header !== null) {
      const bound = this.findBound(addr, null);
      if (bound !== null) {
        // A bound endpoint may only claim its own uid; anything else is a same-NAT spoof.
        if (split.header.senderUid !== bound.uid) {
          this.drop(`prefixed uid spoof: claimed ${split.header.senderUid}, bound ${bound.uid}`, addr);
          return;
        }
        senderUid = split.header.senderUid;
        targetUid = split.header.targetUid;
        inner = split.inner;
      } else if (this.uidOnIp(split.header.senderUid, addr.ip)) {
        senderUid = split.header.senderUid;
        targetUid = split.header.targetUid;
        inner = split.inner;
      }
      // else: a raw frame whose byte 8 merely happens to be 0/1/4 -- keep it intact.
    }
    if (inner.length === 0) return;

    const ptype = inner[0]!;
    if (ptype === UDP_TYPE.keepalive) {
      const sender = this.findSender(addr, null, senderUid);
      if (sender !== null) this.bindIfUnbound(sender, addr);
      return;
    }
    if (ptype === UDP_TYPE.punch) {
      if (inner.length < 3) {
        this.drop('short punch frame', addr);
        return;
      }
      this.handlePunch(inner, addr, senderUid, targetUid);
      return;
    }
    if (ptype === UDP_TYPE.action) this.handleAction(inner, addr, senderUid, targetUid);
    else this.drop(`unknown frame type ${ptype}`, addr);
  }

  private handlePunch(inner: Uint8Array, addr: Endpoint, senderUid: number | null, targetUid: number | null): void {
    const targetSlot = inner[2]!;
    const framed = udpEncodeFrame(inner);
    const boundSender = this.findBound(addr, null);
    if (boundSender !== null) {
      if (targetUid !== null && !this.validTarget(boundSender, targetUid)) {
        this.drop(`punch with bad target uid ${targetUid}`, addr);
        return;
      }
      this.deliverPunch(boundSender, framed, targetSlot);
      return;
    }
    // Unidentified sender: cache the punch against the endpoint so complement elimination
    // can use it, then try to resolve now.
    const key = MtudpRelay.key(addr);
    let punches = this.pendingPunch.get(key);
    if (punches === undefined) {
      if (this.pendingPunch.size >= MAX_PENDING_PUNCH) {
        const evict = Math.max(1, MAX_PENDING_PUNCH >> 2);
        let n = 0;
        for (const stale of this.pendingPunch.keys()) {
          this.pendingPunch.delete(stale);
          if (++n >= evict) break;
        }
      }
      punches = new Map<number, Uint8Array>();
      this.pendingPunch.set(key, punches);
    }
    punches.set(targetSlot, framed);
    const sender = this.findSender(addr, null, senderUid, targetSlot);
    if (sender !== null) this.bindIfUnbound(sender, addr);
    else this.resolvePending(addr.ip);
  }

  private handleAction(inner: Uint8Array, addr: Endpoint, senderUid: number | null, targetUid: number | null): void {
    if (inner.length < 2) {
      this.drop('short action frame', addr);
      return;
    }
    const senderSlot = inner[1]!;
    const sender = this.findSender(addr, senderSlot, senderUid);
    if (sender === null) {
      this.drop(`unattributable action from slot ${senderSlot}`, addr);
      return;
    }
    this.bindIfUnbound(sender, addr);
    this.trackPosition(sender, inner);
    this.forward(sender, inner, targetUid);
  }

  /**
   * Decode the position out of a UDP action frame, when it carries one.
   *
   * The frame is `u8 type @0, u8 senderSlot @1, u16BE op @2, payload @4` -- so the opcode is a
   * *word*, and the sender slot is the byte before it. Reading `inner[1]` here would silently
   * treat the slot as the opcode. Each layout then starts at its own offset:
   *
   *   op 0 (sub_4E9399): u8 slot, u32LE packed;  x = (raw>>4)&0x3FF, y = (raw>>14)&0x3FF
   *   op 1 (sub_4E9399): u8 localSlot, u8 slot, u8 attr, u8 f8, u16BE x @8,  u16BE y @10
   *   op 2 (sub_4E8FDD): u8 localSlot, u8 slotAttr, u8 f8,       u16BE x @7,  u16BE y @9
   *
   * Only 0/1/2 carry a position; every other action is forwarded untouched. A short frame is
   * skipped rather than read past its end.
   */
  private trackPosition(member: RelayMember, inner: Uint8Array): void {
    const onPosition = this.host.onPosition;
    if (onPosition === undefined || inner.length < 4) return;
    const op = (inner[2]! << 8) | inner[3]!;
    let px: number;
    let py: number;
    if (op === 0 && inner.length >= 9) {
      const raw = (inner[5]! | (inner[6]! << 8) | (inner[7]! << 16) | (inner[8]! << 24)) >>> 0;
      px = (raw >>> 4) & 0x3ff;
      py = (raw >>> 14) & 0x3ff;
    } else if (op === 1 && inner.length >= 12) {
      px = (inner[8]! << 8) | inner[9]!;
      py = (inner[10]! << 8) | inner[11]!;
    } else if (op === 2 && inner.length >= 11) {
      px = (inner[7]! << 8) | inner[8]!;
      py = (inner[9]! << 8) | inner[10]!;
    } else {
      return;
    }
    for (const room of this.startedRooms()) {
      let mine = false;
      for (const m of room.members.values()) if (m === member) mine = true;
      if (!mine) continue;
      onPosition(room, member.slot, px, py);
      return;
    }
  }

  /**
   * Bind, or move the binding when the endpoint changed.
   *
   * The old version returned early for an already-bound member, which is right for an
   * unchanged endpoint and wrong for a moved one: the reference re-binds on
   * `sender.udp_addr != addr` and treats only `sender.udp_addr is None` as "newly bound".
   * The two are different flags there, and they drive different work:
   *
   *   newly_bound -> replay the punches others cached for this member, and cascade complement
   *                  elimination over the newly-known endpoint.
   *   rebind      -> nothing of that: the member was already reachable, so no other peer is
   *                  waiting on this bind, and no unbound pool shrank.
   *
   * But **committing the punches cached against this address is not conditional on either**.
   * The reference performs it for every attributable frame, before the `newly_bound` block
   * (`emu_server.py:996-1000`), so a punch cached before a remap is still delivered by the
   * frame that moves the endpoint. Skipping it on the rebind path silently dropped that punch
   * -- the client's hole punch for this round simply never arrived, with no drop log (§136).
   */
  private bindIfUnbound(member: RelayMember, addr: Endpoint): void {
    const newlyBound = member.udpAddr === null;
    if (!newlyBound && MtudpRelay.key(member.udpAddr!) === MtudpRelay.key(addr)) return;
    this.bind(member, addr);
    this.commitPunches(member, addr);
    if (!newlyBound) return;
    this.replayPunchesTo(member, addr);
    this.resolvePending(addr.ip);
  }

  /**
   * A recipient token must name *another* member of the sender's own room; 0 means broadcast.
   *
   * Zero must be accepted here: the client leaves the field clear for unfocused traffic, so
   * treating it as an unknown recipient silently drops the common case.
   */
  private validTarget(sender: RelayMember, targetUid: number): boolean {
    if (targetUid === 0) return true;
    for (const room of this.startedRooms()) {
      let same = false;
      for (const member of room.members.values()) if (member === sender) same = true;
      if (!same) continue;
      for (const member of room.members.values()) {
        if (member !== sender && member.uid === targetUid) return true;
      }
      return false;
    }
    return false;
  }

  /**
   * Deliver a punch to its addressed slot.
   *
   * Always cached in `lastPunch` first: a punch sent to a peer that has not bound yet would
   * otherwise be lost, and hole punching is only effective if both directions open.
   */
  private deliverPunch(sender: RelayMember, framed: Uint8Array, targetSlot: number): void {
    let cache = this.lastPunch.get(sender.uid);
    if (cache === undefined) {
      cache = new Map<number, Uint8Array>();
      this.lastPunch.set(sender.uid, cache);
    }
    cache.set(targetSlot, framed);
    const target = this.findBySlotInSameRoom(sender, targetSlot);
    if (target !== null && target !== sender) {
      // Cache above unconditionally, deliver only if the target can already receive. A peer
      // that has not bound yet gets this punch replayed on bind (`replayPunchesTo`).
      if (target.udpAddr !== null) {
        this.host.sendUdp(target.udpAddr, framed);
        this.counters = { ...this.counters, forwarded: this.counters.forwarded + 1 };
      }
      return;
    }
    // No such slot, or the punch addressed the sender's own slot: the reference falls through
    // to a broadcast (`_deliver_punch`, emu_server.py:846-849, else-branch -> `_forward(None)`)
    // rather than dropping the datagram. Two reachable cases:
    //   * a client punches a slot the room does not have (stale roster from a leaver), and
    //   * a client punches its own slot, which is how it probes whether the relay will end up
    //     hairpinning its traffic.
    // Silently discarding both told such a client nothing at all, so it kept retrying against
    // a relay that had already given up on it (§136).
    this.forward(sender, framed, null);
  }

  private findBySlotInSameRoom(sender: RelayMember, slot: number): RelayMember | null {
    for (const room of this.startedRooms()) {
      let same = false;
      for (const member of room.members.values()) if (member === sender) same = true;
      if (!same) continue;
      return room.members.get(slot) ?? null;
    }
    return null;
  }

  /**
   * Retry every cached endpoint on an IP after one of them binds.
   *
   * Each bind removes a candidate from the unbound pool, so endpoints that were ambiguous a
   * moment ago may now resolve uniquely. Looping is required because one resolution can make
   * the next one decidable.
   */
  private resolvePending(ip: string): void {
    let progressed = true;
    while (progressed) {
      progressed = false;
      for (const key of [...this.pendingPunch.keys()]) {
        if (!key.startsWith(`${ip}:`)) continue;
        const addr = MtudpRelay.parseKey(key);
        const sender = this.findSender(addr, null, null);
        if (sender === null) continue;
        this.bindIfUnbound(sender, addr);
        progressed = true;
      }
    }
  }

  private static parseKey(key: string): Endpoint {
    const idx = key.lastIndexOf(':');
    return { ip: key.slice(0, idx), port: Number(key.slice(idx + 1)) };
  }

  /** Resolve every cached punch of an endpoint now that its identity is known. */
  private commitPunches(sender: RelayMember, addr: Endpoint): void {
    const punches = this.pendingPunch.get(MtudpRelay.key(addr));
    this.pendingPunch.delete(MtudpRelay.key(addr));
    if (punches === undefined) return;
    for (const [targetSlot, framed] of punches) this.deliverPunch(sender, framed, targetSlot);
  }

  /** Replay the punches *other* peers addressed to this member's slot, now that it can receive. */
  private replayPunchesTo(member: RelayMember, addr: Endpoint): void {
    for (const [uid, cache] of this.lastPunch) {
      if (uid === member.uid) continue;
      const cached = cache.get(member.slot);
      if (cached !== undefined) {
        this.host.sendUdp(addr, cached);
        this.counters = { ...this.counters, forwarded: this.counters.forwarded + 1 };
      }
    }
  }

  /** Forward an action frame to its recipient(s) in the sender's room. */
  private forward(sender: RelayMember, inner: Uint8Array, targetUid: number | null): void {
    for (const room of this.startedRooms()) {
      let same = false;
      for (const member of room.members.values()) if (member === sender) same = true;
      if (!same) continue;
      const framed = udpEncodeFrame(inner);
      for (const member of room.members.values()) {
        if (member === sender) continue;
        if (targetUid !== null && member.uid !== targetUid) continue;
        if (member.udpAddr === null) continue; // will hole-punch later; the client resends state
        this.host.sendUdp(member.udpAddr, framed);
        this.counters = { ...this.counters, forwarded: this.counters.forwarded + 1 };
      }
      return;
    }
    this.drop('action from a member with no started room', {
      ip: sender.peerIp,
      port: 0,
    });
  }

  /** Drop all cached state for a departing member, plus same-IP unbound endpoints. */
  pruneMember(member: RelayMember): void {
    this.lastPunch.delete(member.uid);
    if (member.udpAddr !== null) {
      this.boundByAddr.delete(MtudpRelay.key(member.udpAddr));
      this.pendingPunch.delete(MtudpRelay.key(member.udpAddr));
    }
    // Every endpoint on the same IP is now less resolvable, not more: cached punches for
    // them were collected against a slot set that no longer exists.
    for (const key of [...this.pendingPunch.keys()]) {
      if (key.startsWith(`${member.peerIp}:`)) this.pendingPunch.delete(key);
    }
    member.udpAddr = null;
  }

  private uidOnIp(uid: number, ip: string): boolean {
    for (const room of this.startedRooms()) {
      for (const member of room.members.values()) if (member.uid === uid && member.peerIp === ip) return true;
    }
    return false;
  }

  private drop(reason: string, addr: Endpoint): void {
    this.counters = { ...this.counters, dropped: this.counters.dropped + 1 };
    this.host.onDrop?.(reason, addr);
  }
}

export { RELAY_PREFIX_BYTES };
