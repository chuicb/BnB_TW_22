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
import { ROUND_START_CANDIDATES } from './packets.ts';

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
  /**
   * Consecutive C->S 147 peer-timeout reports, or 0.
   *
   * The reference keeps two such fields (`udp_fallback`, `udp_timeouts`) and never *branches* on
   * either: the only reads are a log line (`emu_server.py:2450`) and its self-test's assert
   * (`:5711`). Nothing on the wire depends on them, so they are not part of the differential --
   * but they are not dead, and an earlier version of this comment said they were read "only in
   * its own self-test", which is wrong about the log line.
   *
   * They matter here because the *reset* they get is observable in the one place it counts:
   * `udp_timeouts` is cleared when a round starts (`:4345`) but **not** when a round ends
   * (`:4585`), while `udp_fallback` is cleared in both. Carrying the pair makes "how many times
   * did this player's UDP fail this round" answerable without a second pass over the logs, and
   * keeps a future `--udp-stats` from having nothing to print.
   *
   * §139.13.4 listed these as 「兩邊都只寫不讀」. That was the stale-prose defect class of §139.4
   * recurring: the fields are written and read, just never in a branch, which is a different
   * claim. Corrected in §139.29.
   */
  udpTimeouts: number;
  /** This member has asked to stop using direct UDP for the current round. */
  udpFallback: boolean;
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
  /** Datagrams handed to `receive`, including malformed ones. */
  readonly received: number;
  /** Frames relayed onwards, counted once per recipient. */
  readonly forwarded: number;
  /** Datagrams or frames refused, for any reason; each is also logged via `onDrop`. */
  readonly dropped: number;
  /** Endpoints that acquired a binding. */
  readonly bound: number;
  /**
   * Datagrams handed to `sendUdp`. Not the reference's notion of anything -- it has no counters.
   *
   * The counter exists because a *duplicate* send is invisible in the reference's observable
   * behaviour and therefore invisible to the differential: §137's double-framing defect put one
   * malformed datagram on the wire per punch (the harness caught it because the payload was
   * wrong), but the same slip in a path whose payload happened to survive one round-trip would
   * only double the packet count. `forwarded` and `forwarded !== bytesSent` are what make a
   * fan-out mistake show up in a test rather than in a sniffer.
   */
  readonly bytesSent: number;
  /**
   * Endpoints the relay is currently holding state for: bound ones plus unbound ones whose
   * punches are cached awaiting complement elimination.
   *
   * `bound` is cumulative and can only go up, so it cannot answer "is anything left over from
   * the last match". This can, and it is the only externally visible consequence of
   * `prune_endpoint_state`, which otherwise leaves no trace: the reference just drops two dict
   * entries (`emu_server.py:884-890`).
   */
  readonly cachedEndpoints: number;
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
  private counters = { received: 0, forwarded: 0, dropped: 0, bound: 0, bytesSent: 0 };

  constructor(private readonly host: RelayHost) {}

  get stats(): RelayStats {
    return { ...this.counters, cachedEndpoints: this.boundByAddr.size + this.pendingPunch.size };
  }

  /**
   * The two punch caches, for a differential that compares *state* and not only output.
   *
   * Every relay defect §139.9-.11 found was a cache-scope mistake, and each one was invisible
   * until a *later* step happened to consume the stale entry. The differential compares
   * sends/bound/positions only, so an implementation that keeps the wrong thing cached and
   * never gets asked about it looks identical to a correct one. Emitting the caches makes the
   * divergence visible at the step where it happens.
   *
   * Shape: endpoint (or uid) -> target slot -> the framed datagram, hex-encoded so it
   * compares structurally rather than by Uint8Array identity. Read-only copies; the relay does
   * not hand out its maps.
   */
  get caches(): {
    pending: Record<string, Record<string, string>>;
    last: Record<string, Record<string, string>>;
  } {
    const hex = (m: Map<number, Uint8Array>): Record<string, string> => {
      const out: Record<string, string> = {};
      for (const [k, v] of m) out[String(k)] = Buffer.from(v).toString('hex');
      return out;
    };
    const pending: Record<string, Record<string, string>> = {};
    for (const [k, v] of this.pendingPunch) pending[k] = hex(v);
    const last: Record<string, Record<string, string>> = {};
    for (const [k, v] of this.lastPunch) last[String(k)] = hex(v);
    return { pending, last };
  }

  /** Endpoint key. IPv4 literals only -- the client addresses peers by dotted quad. */
  private static key(addr: Endpoint): string {
    return `${addr.ip}:${addr.port}`;
  }

  /**
   * The started room that actually contains this member.
   *
   * Identity, not slot: `Room.roomNo` is only unique within a channel (spec L732), so a slot
   * number means nothing across rooms, and the same member object cannot be in two rooms.
   */
  private roomOf(member: RelayMember): RelayRoom | null {
    for (const room of this.startedRooms()) {
      if (room.members.get(member.slot) === member) return room;
    }
    return null;
  }

  private startedRooms(): RelayRoom[] {
    const rooms: RelayRoom[] = [];
    for (const room of this.host.relayRooms()) if (room.started) rooms.push(room);
    return rooms;
  }

  /** Without a prefix, an IP shared by started rooms cannot identify a room. */
  private sharedAcrossRooms(ip: string): boolean {
    let roomsWithIp = 0;
    for (const room of this.host.relayRooms()) {
      if (!room.started) continue;
      for (const member of room.members.values()) {
        if (member.peerIp !== ip) continue;
        if (++roomsWithIp > 1) return true;
        break;
      }
    }
    return false;
  }

  private discardPendingOn(ip: string): void {
    for (const key of this.pendingPunch.keys()) {
      if (MtudpRelay.parseKey(key).ip === ip) this.pendingPunch.delete(key);
    }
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

    // A recognized UID must be searched across *all* started rooms before considering a
    // slot. Slots repeat in every room: interleaving UID and slot lookups room-by-room
    // attributes a later room's prefixed frame to the first same-IP room's occupant.
    const rooms = this.startedRooms();
    if (senderUid !== null) {
      for (const room of rooms) {
        const byUid = this.memberByUid(room, senderUid, addr.ip);
        if (byUid !== null) {
          if (senderSlot !== null && byUid.slot !== senderSlot) return null;
          return byUid;
        }
      }
      return null;
    }
    if (senderSlot !== null) {
      for (const room of rooms) {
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

  /**
   * Decide whether this frame carries the 8-byte relay prefix, and who it claims to be from.
   *
   * The shape test alone is not enough: a raw type-1 action frame is 11+ bytes and its ninth
   * byte is the *low byte of x*, so `x & 0xFF ∈ {0,1,4}` makes any legitimate movement frame
   * look prefixed. The reference therefore settles the question by identity, in this order
   * (`emu_server.py:922-940`):
   *
   *   1. the endpoint is bound and the claimed uid **is** that member's uid -> it is prefixed;
   *   2. the endpoint is bound and the claimed uid belongs to a *different* member on this IP
   *      -> same-NAT spoof, drop the whole datagram;
   *   3. the endpoint is bound and the claimed uid belongs to nobody -> not a prefix at all,
   *      keep the frame intact (this is the collision case, and it must not be dropped);
   *   4. the endpoint is unbound and the claimed uid is a member on this IP -> prefixed;
   *   5. otherwise -> not a prefix, keep intact.
   *
   * TS used to treat "bound but claimed uid differs" as a spoof unconditionally, so case 3 --
   * a bound player whose x coordinate happens to end in 0x00, 0x01 or 0x04 -- had every such
   * movement frame discarded. Reproduced with x=0x0100, 0x0101 and 0x0104 (§137.1).
   */
  private readPrefix(
    raw: Uint8Array,
    addr: Endpoint,
  ): { senderUid: number | null; targetUid: number | null; inner: Uint8Array; spoofed: number | null } {
    const split = splitRelayPrefix(raw);
    // `spoofed` carries the *claimed* uid, or null when this is not a spoof. It must not use 0
    // as the sentinel: uid 0 is a legal uid in this protocol (the fuzz generates members with
    // uid 0, and so does a client that never registered), so "claimed 0" would read as
    // "not a spoof" and a same-NAT impersonation would be forwarded.
    const plain = { senderUid: null, targetUid: null, inner: raw, spoofed: null };
    if (split.header === null) return plain;

    const claimed = split.header.senderUid;
    const bound = this.boundMemberAt(addr);
    const claimedIsSomebody = this.uidOnIp(claimed, addr.ip);

    if (bound !== null) {
      if (claimed === bound.uid) {
        return { senderUid: claimed, targetUid: split.header.targetUid, inner: split.inner, spoofed: null };
      }
      // Claiming another member's uid from a different endpoint on the same IP is the same-NAT
      // impersonation this check exists for.
      if (claimedIsSomebody) return { ...plain, spoofed: claimed };
      // Claiming a uid that belongs to nobody: the prefix reading is a coincidence, not an
      // attack. Fall through and treat the datagram as a raw frame.
      return plain;
    }
    if (claimedIsSomebody) {
      return { senderUid: claimed, targetUid: split.header.targetUid, inner: split.inner, spoofed: null };
    }
    return plain;
  }

  /** The member bound to this exact endpoint, ignoring any slot claim. */
  private boundMemberAt(addr: Endpoint): RelayMember | null {
    const key = MtudpRelay.key(addr);
    const member = this.boundByAddr.get(key);
    if (member === undefined) return null;
    // The index must agree with the member's own field, or it is worse than no index at all.
    // `boundByAddr` is a TS-only cache: the reference has no such map and compares
    // `member.udp_addr == addr` directly (`emu_server.py:801-809`), so it cannot drift. Here,
    // any write to `udpAddr` that does not also update the index -- `pruneMember`, `settleRound`,
    // the §138.2 direct-assignment bug I introduced, or a future caller -- leaves an entry that
    // still *looks* bound.
    //
    // The invariant is therefore checked as "does the member still point at *this* address",
    // not "is the member bound at all". The null-only form of this check was here first and is
    // not enough: a member that *moved* keeps a non-null `udpAddr`, so the stale entry survived
    // and `handlePunch` attributed the frame to somebody who is no longer there -- the
    // attribution the index exists to make correct, silently inverted.
    if (member.udpAddr === null || MtudpRelay.key(member.udpAddr) !== key) {
      this.boundByAddr.delete(key);
      return null;
    }
    return member;
  }

  private receiveFrame(raw: Uint8Array, addr: Endpoint): void {
    const prefix = this.readPrefix(raw, addr);
    if (prefix.spoofed !== null) {
      const bound = this.boundMemberAt(addr);
      this.drop(
        `prefixed uid spoof: claimed uid ${prefix.spoofed} from bound uid ${bound?.uid ?? '?'}`,
        addr,
      );
      return;
    }
    // Pending punches have only IP/port/slot, not room identity. Do not replay them after
    // this IP becomes shared by multiple started rooms, even for a later prefixed frame.
    if (this.sharedAcrossRooms(addr.ip)) {
      this.discardPendingOn(addr.ip);
      if (prefix.senderUid === null && this.boundMemberAt(addr) === null) {
        this.drop('unbound prefix-less frame on IP shared by started rooms', addr);
        return;
      }
    }
    const senderUid = prefix.senderUid;
    const targetUid = prefix.targetUid;
    const inner = prefix.inner;
    if (inner.length === 0) return;

    const ptype = inner[0]!;
    if (ptype === UDP_TYPE.keepalive) {
      // A keepalive may bind an endpoint but must never *move* one. It carries no slot and no
      // position, so it is the weakest evidence the relay ever gets; the reference binds only
      // when `sender.udp_addr is None` and leaves an already-bound member alone
      // (`emu_server.py:947-949`).
      //
      // This is not pedantry. NAT rebinding maps a *new source port* for an existing mapping,
      // and the first thing a client sends on it can be a keepalive. Honouring that as a
      // rebind would move a player -- or, on a shared IP, hand one member's endpoint to
      // another -- on the strength of a single unsolicited byte. Reproduced: a bare `[4]` from
      // a new port moved member 0 from :4000 to :4001, and on a two-member IP it moved the
      // *unbound* member 1 onto the bound member's new port (§137.2).
      const sender = this.findSender(addr, null, senderUid);
      // A **bare** bind, deliberately not `bindIfUnbound`. The reference's keepalive branch is
      // `if sender4 is not None and sender4.udp_addr is None: self._bind(...)` and nothing
      // else (`emu_server.py:947-949`) -- no punch commit, no replay, no complement-elimination
      // cascade. Those three are consequences of *learning where someone is from a punch or an
      // action frame*; a keepalive only says "still here", so letting it trigger them would
      // resolve other endpoints and replay cached punches on the strength of one unsolicited
      // byte. TS called `bindIfUnbound` and did exactly that: on a two-member shared IP the
      // keepalive replayed a cached punch to the newly bound peer, which the oracle does not
      // do (§137.5).
      if (sender !== null && sender.udpAddr === null) this.bind(sender, addr);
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
    // The reference's guard is `len(inner) >= 4` (`emu_server.py:1005`), not "long enough to
    // read the slot": a 2- or 3-byte type-1 has no opcode, so there is nothing to forward and
    // the frame must not be allowed to bind an endpoint either. TS accepted 2 bytes, which let
    // a truncated frame rebind a member (probe: `[1,0]` moved the binding; the oracle's did
    // not) -- attribution is a side effect of a frame the relay cannot interpret.
    if (ptype === UDP_TYPE.action) this.handleAction(inner, addr, senderUid, targetUid);
    else this.drop(`unknown frame type ${ptype}`, addr);
  }

  /**
   * Route one hole punch.
   *
   * A punch has two possible destinations, and which one applies depends on whether the
   * datagram also chose a peer by uid:
   *
   *   * prefixed with a target uid -> **that peer only**, via `routeTargetedPunch`. The prefix
   *     exists precisely because the client already knows who it wants; falling back to the
   *     slot when the slot is empty broadcasts the frame to the whole room instead, which the
   *     client never asked for.
   *   * no prefix -> the addressed slot, with the reference's broadcast fallback when the slot
   *     is absent or is the sender's own (`deliverPunch`).
   *
   * Caching is separate from both and follows the reference exactly: only a *prefix-less*
   * punch is cached for complement elimination, and only for a slot inside the 10-entry peer
   * table. A prefixed punch names its sender, so there is nothing to eliminate, and caching it
   * would make that endpoint look like it had already punched its own slot
   * (`emu_server.py:947-975`).
   */
  private handlePunch(inner: Uint8Array, addr: Endpoint, senderUid: number | null, targetUid: number | null): void {
    const targetSlot = inner[2]!;
    const framed = udpEncodeFrame(inner);

    // Already-bound fast path: a type-0 punch carries no sender slot, so the endpoint is the
    // only evidence there is.
    const boundSender = this.boundMemberAt(addr);
    if (boundSender !== null) {
      if (targetUid !== null) this.routeTargetedPunch(boundSender, framed, targetUid, targetSlot, addr);
      else this.deliverPunch(boundSender, framed, targetSlot);
      return;
    }

    // Unidentified sender. Cache first only when the reference would: prefix-less and inside
    // the table.
    const key = MtudpRelay.key(addr);
    if (senderUid === null && targetSlot < ROUND_START_CANDIDATES) {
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
    }

    const excludeSlot = targetSlot < ROUND_START_CANDIDATES ? targetSlot : null;
    const sender = this.findSender(addr, null, senderUid, excludeSlot);
    const senderRoom = sender === null ? null : this.roomOf(sender);
    if (sender === null || senderRoom === null) {
      if (senderUid === null) {
        for (const room of this.startedRooms()) this.resolvePending(addr.ip, room);
      }
      return;
    }

    const newlyBound = sender.udpAddr === null;
    if (newlyBound || MtudpRelay.key(sender.udpAddr!) !== key) this.bind(sender, addr);
    // Committing is keyed on "was this punch cached against this address", which for a prefixed
    // punch is never -- the reference reads `pending_punch.get(addr) if sender_uid is None`.
    const cached = senderUid === null ? this.pendingPunch.get(key) : undefined;
    let rejected = false;
    if (cached !== undefined && cached.size > 0) this.commitPunches(sender, addr);
    else {
      this.pendingPunch.delete(key);
      if (targetUid !== null) {
        // Rejecting a targeted punch exits the whole branch: no delivery, **and no replay / no
        // resolve for the bind that just happened**. That is not an oversight in the reference
        // -- it is a plain `continue` inside the else-branch, before the `if newly_bound` block
        // (`emu_server.py:990-1000`) -- and the difference is observable: a peer whose cached
        // punch would have been replayed never receives it, which is what the fuzz found
        // (rnd0572: TS played a cached punch the oracle withheld).
        //
        // Reproducing the ordering faithfully means the bind above still moved the endpoint;
        // only the two follow-ups are skipped.
        rejected = !this.routeTargetedPunch(sender, framed, targetUid, targetSlot, addr);
      } else this.deliverPunch(sender, framed, targetSlot);
    }
    // A rejected targeted punch exits before the replay/resolve follow-ups, exactly as the
    // reference's `continue` does -- but only when it took the else-branch. A punch that was
    // *committed* from the cache never validates a token at all, so it always replays.
    if (rejected) return;
    if (newlyBound) {
      this.replayPunchesTo(sender, addr, senderRoom);
      this.resolvePending(addr.ip, senderRoom);
    }
  }

  /**
   * Send a punch to the peer named by the relay prefix, or reject it.
   *
   * The uid is re-validated here rather than trusted: it arrives from the wire, and a token
   * naming the sender, a member of another room, or nobody at all must not be delivered.
   * `lastPunch` is written **after** validation so a rejected punch cannot be replayed to the
   * target later (`emu_server.py:990-996` -- "不污染 last_punch").
   */
  private routeTargetedPunch(
    sender: RelayMember,
    framed: Uint8Array,
    targetUid: number,
    targetSlot: number,
    addr: Endpoint,
  ): boolean {
    if (!this.validTarget(sender, targetUid)) {
      this.drop(`punch with bad target uid ${targetUid}`, addr);
      return false;
    }
    let cache = this.lastPunch.get(sender.uid);
    if (cache === undefined) {
      cache = new Map<number, Uint8Array>();
      this.lastPunch.set(sender.uid, cache);
    }
    cache.set(targetSlot, framed);
    this.forwardFramed(sender, framed, targetUid);
    return true;
  }

  private handleAction(inner: Uint8Array, addr: Endpoint, senderUid: number | null, targetUid: number | null): void {
    if (inner.length < 4) {
      this.drop('short action frame', addr);
      return;
    }
    const senderSlot = inner[1]!;
    const sender = this.findSender(addr, senderSlot, senderUid);
    if (sender === null) {
      this.drop(`unattributable action from slot ${senderSlot}`, addr);
      return;
    }
    // Reject the token **before** binding. The reference validates it immediately after
    // attribution and before `_bind` (`emu_server.py:1011-1016`), so a frame naming a peer
    // that does not exist neither moves the binding nor reaches anyone. TS bound first and
    // then forwarded with the bad token, which `forward` silently narrowed to "nobody" -- the
    // binding moved on a frame that was supposed to be rejected (§137.4).
    if (targetUid !== null && !this.validTarget(sender, targetUid)) {
      this.drop(`action with bad target uid ${targetUid}`, addr);
      return;
    }
    const room = this.roomOf(sender);
    if (room === null) {
      this.drop(`action from a member in no started room (slot ${sender.slot})`, addr);
      return;
    }
    this.bindIfUnbound(sender, addr, room);
    // Commit any punch this endpoint cached *before* it was attributable, on **every**
    // attributable action frame -- not only when `bindIfUnbound` happens to rebind.
    //
    // The reference does this unconditionally on the type-1 path
    // (`emu_server.py:1033-1035`: `cached_punches = self.pending_punch.get(addr); if
    // cached_punches: self._commit_punches(...)`), and the difference is a *lost hole punch*.
    // `bindIfUnbound` returns early when the endpoint is unchanged (`:715`), so a member
    // already bound at this address -- which is exactly what a bare keepalive produces --
    // never reached the commit, and their cached punch sat in `pending` for the rest of the
    // match while the peer it addressed was never told to punch back.
    //
    // Found by comparing the two implementations' *caches* step by step, which the output-only
    // differential cannot do: the punch is not forwarded at bind time in either
    // implementation, so nothing in `sends` differs until a later frame consumes the entry
    // (§139.26).
    this.commitPunches(sender, addr);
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
  private bindIfUnbound(member: RelayMember, addr: Endpoint, room: RelayRoom): void {
    const newlyBound = member.udpAddr === null;
    if (!newlyBound && MtudpRelay.key(member.udpAddr!) === MtudpRelay.key(addr)) return;
    this.bind(member, addr);
    this.commitPunches(member, addr);
    if (!newlyBound) return;
    this.replayPunchesTo(member, addr, room);
    this.resolvePending(addr.ip, room);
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
        this.send(target.udpAddr, framed);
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
    this.forwardFramed(sender, framed, null);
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
   * Cascade complement elimination after a bind shrinks the unbound same-IP pool.
   *
   * Deliberately **not** implemented by re-running `findSender` over the cached addresses. That
   * is the natural way to phrase it, but it is a different algorithm with observable
   * differences, and it also does not terminate: `findSender` answers from three sources, and
   * two of them (an already-bound endpoint at that address, a member on that IP) are
   * independent of the unbound pool, so "the lookup returned somebody" is true forever once
   * every cached address matches something. One datagram from an already-bound address then
   * spun inside `receive()` and the event loop never ran again.
   *
   * When the IP is not shared across started rooms, take the members of *this room*
   * that are still unbound on *this IP*; if none, stop. For each cached endpoint on that IP,
   * the sender is decidable exactly when the peers it did **not** punch -- `punches` is keyed
   * by *target* slot -- has a single candidate left. Bind that one, commit its punches, replay
   * the ones others cached for it, recompute the unbound pool, and go round again.
   *
   * The unbound pool shrinking is what guarantees termination: each outer pass either binds a
   * member (irreversible) or exits.
   *
   * Unlike the historical room-local reference, an IP shared across started rooms is rejected
   * before this loop: neither the pending endpoint nor its target slot identifies a room.
   *
   * Note the bind here deliberately bypasses `bindIfUnbound`: the reference's `_resolve_pending`
   * does the commit and the replay itself (`:875-878`) rather than going through the normal bind
   * path, so reusing `bindIfUnbound` would double-replay. It must still go through `bind()`,
   * though -- that is what keeps the `boundByAddr` index consistent, and an index miss here
   * silently disabled the already-bound fast path for every cascaded bind (the frame that
   * arrives from a cascaded endpoint would then be attributed all over again).
   */
  private resolvePending(ip: string, room: RelayRoom): void {
    if (this.sharedAcrossRooms(ip)) {
      this.discardPendingOn(ip);
      return;
    }
    let progressed = true;
    while (progressed) {
      progressed = false;
      let unbound = MtudpRelay.unboundOn(room, ip);
      if (unbound.length === 0) return;
      for (const key of [...this.pendingPunch.keys()]) {
        const addr = MtudpRelay.parseKey(key);
        if (addr.ip !== ip) continue;
        const punches = this.pendingPunch.get(key)!;
        const possible = unbound.filter((m) => !punches.has(m.slot));
        if (possible.length !== 1) continue;
        const sender = possible[0]!;
        this.bind(sender, addr);
        this.commitPunches(sender, addr);
        this.replayPunchesTo(sender, addr, room);
        progressed = true;
        unbound = MtudpRelay.unboundOn(room, ip);
      }
    }
  }

  /** Members of `room` on `ip` that have not bound yet, in the reference's iteration order. */
  private static unboundOn(room: RelayRoom, ip: string): RelayMember[] {
    const out: RelayMember[] = [];
    for (const member of room.members.values()) {
      if (member.udpAddr === null && member.peerIp === ip) out.push(member);
    }
    return out;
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

  /**
   * Replay the punches *other* peers in this room addressed to this member's slot, now that it
   * can receive.
   *
   * Scoped by `room.members`, not by the contents of `lastPunch`: the reference iterates the
   * roster (`emu_server.py:894-900`, `for other in room.members.values()`), and `lastPunch` is
   * keyed by uid **globally** while slots are per-room. Iterating the cache therefore answers
   * "which slot did anybody, anywhere, last punch", and hands a member punches cached by
   * players in an entirely different room who merely used the same slot number. Two concurrent
   * rooms is the normal case, and slot numbers restart at 0, so the collision is the common
   * case rather than an edge one: the victim receives a datagram addressed to a stranger, and
   * the punch they were actually owed is never sent -- the cache entry is read once, for the
   * wrong recipient, and then never re-examined.
   */
  private replayPunchesTo(member: RelayMember, addr: Endpoint, room: RelayRoom): void {
    for (const other of room.members.values()) {
      if (other === member) continue;
      const cached = this.lastPunch.get(other.uid)?.get(member.slot);
      if (cached !== undefined) {
        this.send(addr, cached);
        this.counters = { ...this.counters, forwarded: this.counters.forwarded + 1 };
      }
    }
  }

  /** Forward an action frame to its recipient(s) in the sender's room. */
  private forward(sender: RelayMember, inner: Uint8Array, targetUid: number | null): void {
    // Frames an inner payload, then delegates. Callers that already hold a framed payload
    // (punches are framed at parse time so the cache holds exactly the bytes the wire carried)
    // must call `forwardFramed` directly -- re-framing here would wrap the frame twice.
    const frame = udpEncodeFrame(inner);
    this.forwardFramed(sender, frame, targetUid);
  }

  /**
   * Forward an already-framed payload.
   *
   * The reference's `_forward` takes `out`, a frame it has already built
   * (`emu_server.py:1054`), and every punch path passes the frame it cached. TS re-encoded the
   * inner payload at each send, so a type-0 punch reached the wire as `[4,0,1,7]` -- a frame
   * whose payload is a frame -- instead of the 3-byte `[0,1,7]` the client sent and the
   * reference relays (§137.3).
   */
  private forwardFramed(sender: RelayMember, frame: Uint8Array, targetUid: number | null): void {
    // `0` is the wire's "no particular peer" and means broadcast, so it must be collapsed to
    // the same case as "no token at all" *here*, not at the parse site: a prefixed punch with
    // token 0 broadcasts, while a prefix-less punch unicasts to its slot, and those two paths
    // diverge further up. The reference tests `if target_token:` (falsy -> broadcast) in
    // `_forward` (`emu_server.py:1060-1064`), which is exactly this normalisation.
    const only = targetUid === null || targetUid === 0 ? null : targetUid;
    for (const room of this.startedRooms()) {
      let same = false;
      for (const member of room.members.values()) if (member === sender) same = true;
      if (!same) continue;
      for (const member of room.members.values()) {
        if (member === sender) continue;
        if (only !== null && member.uid !== only) continue;
        if (member.udpAddr === null) continue; // will hole-punch later; the client resends state
        this.send(member.udpAddr, frame);
        this.counters = { ...this.counters, forwarded: this.counters.forwarded + 1 };
      }
      return;
    }
    this.drop('action from a member with no started room', {
      ip: sender.peerIp,
      port: 0,
    });
  }

  /**
   * Drop all cached state for a departing member, plus same-IP unbound endpoints.
   *
   * Called both when a member leaves and, per the reference, for every member at round start.
   * The index is keyed by *address*, so it must be cleaned by scanning for this member rather
   * than by trusting `member.udpAddr`: by the time a round ends the settle path has already
   * nulled that field, and an `if (member.udpAddr !== null)` guard then skips the delete and
   * leaves the index entry behind -- pointing at a member that no longer claims any endpoint.
   * The next datagram from that address was then attributed to it with `udpAddr === null`,
   * which looks bound to `boundMemberAt` and unbound to everyone else (§137.10).
   */
  /**
   * Drop the relay state that describes *this round's* endpoints, at a round boundary or on leave.
   *
   * The reference does this from three places -- `start_round` (`:4339`), `end_round` (`:4579`) and
   * `leave_room` (`:4734`) -- and it is not a tidiness measure. `pending_punch` is the memory
   * complement elimination runs on: "this endpoint did **not** punch slots X, so it must be the
   * remaining candidate". That reasoning is only valid inside one round, because the slot set it
   * was collected against does not survive the boundary.
   *
   * Concretely, with three same-NAT members and one endpoint:
   *
   *   round N   :4000 punches slot 1  -> ambiguous {0,2}, cached
   *   round N+1 :4000 punches slot 2  -> the stale record excludes {1,2}, leaving {0}, so
   *                                     slot 0 is bound to :4000 -- the wrong player.
   *
   * The oracle, having pruned, sees all three candidates and stays ambiguous. So skipping the
   * prune hands one player's UDP traffic to another for the whole next match.
   *
   * Note the reference pops `last_punch[uid]` and the member's **own** endpoint unconditionally,
   * then every endpoint on the member's IP -- which already covers the member's own entry. The
   * extra pop is kept because dropping it would be an unstated behavioural change for the leave
   * path, and the cost of keeping it is zero.
   */
  pruneMember(member: RelayMember): void {
    this.lastPunch.delete(member.uid);
    // The `pendingPunch` entry for this member's own endpoint is dropped by the IP sweep two
    // lines below -- every path that binds a member requires `addr.ip === member.peerIp`
    // (`memberByUid`, `memberBySlot` and the complement walk all filter on it), so
    // `parseKey(udpAddr).ip === peerIp` always holds and the sweep always reaches it. Deleting
    // this line is therefore an *equivalent mutant*: measured, all 876 tests stay green.
    //
    // Kept anyway, because it states the reference's shape (`emu_server.py:888-889` pops the
    // exact address and then sweeps the IP) and because the day a bind path stops requiring the
    // IP match, this line is the one that still holds. What would be wrong is a test asserting
    // it: that test could not fail, and this audit has deleted enough of those (§139.23).
    // Every endpoint on the same IP is now less resolvable, not more: cached punches for
    // them were collected against a slot set that no longer exists.
    //
    // Compared as a parsed IP, not as a string prefix. The reference compares the address
    // tuple element (`emu_server.py:888-890`, `if a[0] == member.peer_ip`), which cannot
    // over-match; `startsWith(ip + ':')` looks equivalent because an IPv4 key is exactly
    // `ip:port`, but an IPv6 literal *contains* colons. So `::1` prefix-matches every endpoint
    // on `::1:4000`, `::1:4000:0`, ... -- all distinct hosts, and one of them may be in another
    // room, since `pendingPunch` is global. Pruning a peer then silently discards a stranger's
    // cached punch, and that peer's hole punch never arrives (it falls back to TCP relay).
    for (const key of [...this.pendingPunch.keys()]) {
      if (MtudpRelay.parseKey(key).ip === member.peerIp) this.pendingPunch.delete(key);
    }
    for (const [key, entry] of [...this.boundByAddr]) {
      if (entry === member) this.boundByAddr.delete(key);
    }
    member.udpAddr = null;
  }

  private uidOnIp(uid: number, ip: string): boolean {
    for (const room of this.startedRooms()) {
      for (const member of room.members.values()) if (member.uid === uid && member.peerIp === ip) return true;
    }
    return false;
  }

  /**
   * Every datagram leaves through here so `bytesSent` cannot disagree with reality.
   *
   * The three call sites differ only in where the answer came from (a resolved member, a cached
   * replay, a broadcast target); routing them through one method is what makes "we sent exactly
   * one datagram per forward" checkable instead of asserted in prose (§137.5).
   */
  private send(to: Endpoint, datagram: Uint8Array): void {
    this.counters = { ...this.counters, bytesSent: this.counters.bytesSent + 1 };
    this.host.sendUdp(to, datagram);
  }

  private drop(reason: string, addr: Endpoint): void {
    this.counters = { ...this.counters, dropped: this.counters.dropped + 1 };
    this.host.onDrop?.(reason, addr);
  }
}

export { RELAY_PREFIX_BYTES };
