#!/usr/bin/env python3
"""Emit MTUDP relay vectors by *running* the reference relay, for the TS port's tests.

Writes ts/test/udp-relay-vectors.json, plus tools/udp_relay_scenarios.py (the scenario table).

Why this exists
---------------
§136 audited `mtudp.ts` by reading it against `MtodpRelayProtocol` and pronounced it clean.
§137 then drove the *actual* Python class with stub rooms and compared the bytes each side put
on the wire for 101 datagram scripts: nine behaviours differed, including two that silently
killed all traffic for a subset of players.

Reading two implementations side by side finds the things you think to look for. Running both
over the same inputs finds the rest. So the scenario table is the durable artifact and this
script is what turns it into a golden file the TS tests can assert against:

    python3 tools/gen_udp_vectors.py            # rewrite the golden
    python3 tools/gen_udp_vectors.py --check    # exit 1 if the golden is stale

`--check` is what `generated.test.ts` uses, so the vectors cannot drift from the oracle: the
test re-runs this script and byte-compares the result (§131's "GENERATED is a claim that
re-running is a no-op -- a claim never executed is just a comment").

Each scenario declares members and a list of steps; each step is one or more datagrams from one
source endpoint. The recorded trace is what the reference actually sent, plus the resulting
binding table and authoritative positions. Nothing here is derived from the TS implementation.
"""
from __future__ import annotations

import argparse
import json
import os
import struct
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "server"))

import bnb_codec as bc  # noqa: E402
import emu_server as es  # noqa: E402

OUT = os.path.join(ROOT, "ts", "test", "udp-relay-vectors.json")
SCEN = os.path.join(ROOT, "ts", "test", "udp-relay-scenarios.json")


# --------------------------------------------------------------------------- stubs
class _Transport:
    """Captures `sendto` instead of touching a socket."""

    def __init__(self) -> None:
        self.sent: list = []

    def sendto(self, data: bytes, addr) -> None:  # noqa: D401 - asyncio API name
        self.sent.append((bytes(data), tuple(addr)))

    def get_protocol(self):  # pragma: no cover - only reached by unrelated paths
        return None


class _StubSession:
    """Only the fields `MtudpRelayProtocol` reads."""

    def __init__(self, uid: int, slot: int, peer_ip: str) -> None:
        self.uid = uid
        self.slot = slot
        self.peer_ip = peer_ip
        self.udp_addr = None
        self.nick = f"u{uid}"
        self.udp_fallback = False
        self.udp_timeouts = 0
        self.closed = False
        self.room_id = 1


class _StubRoom:
    def __init__(self) -> None:
        self.room_id = 1
        self.started = True
        self.members: dict = {}
        self.relay_links: set = set()
        self.player_pos: dict = {}
        self.dead_slots: set = set()

    def cell_of_px(self, px: int, py: int):
        return (py // 40, px // 40)


class _StubServer:
    def __init__(self) -> None:
        self.rooms: dict = {}
        self.udp_port = 9000
        self.redirect_ip = "127.0.0.1"


def _build(spec: dict):
    room = _StubRoom()
    srv = _StubServer()
    srv.rooms[1] = room
    sessions = {}
    for uid, slot, ip in spec["members"]:
        sess = _StubSession(uid, slot, ip)
        room.members[slot] = sess
        sessions[slot] = sess
    proto = es.MtudpRelayProtocol(srv)
    proto.connection_made(_Transport())
    return proto, sessions, room


# ----------------------------------------------------------------------- scenarios
def P(my: int, peer: int, inner_hex: str) -> str:
    return (struct.pack(">II", my, peer) + bytes.fromhex(inner_hex)).hex()


def action_op2(slot: int, x: int, y: int, attr: int = 0) -> str:
    return (
        bytes([1, slot]) + struct.pack(">H", 2) + bytes([slot, 0, attr]) + struct.pack(">HH", x, y)
    ).hex()


def action_op1(slot: int, x: int, y: int) -> str:
    return (
        bytes([1, slot])
        + struct.pack(">H", 1)
        + bytes([slot, slot, 0, 0])
        + struct.pack(">HH", x, y)
        + bytes([0, 0, 0])
    ).hex()


def action_op0(slot: int, x: int, y: int, act: int = 0) -> str:
    packed = (slot | (x << 4) | (y << 14) | (act << 24)) & 0xFFFFFFFF
    return (bytes([1, slot]) + struct.pack(">H", 0) + bytes([slot]) + struct.pack("<I", packed)).hex()


PUNCH = lambda tgt: bytes([0, 1, tgt]).hex()  # noqa: E731
KA = "04"

TWO = [(11, 0, "10.0.0.1"), (22, 1, "10.0.0.2")]
THREE_SAME = [(11, 0, "10.0.0.1"), (22, 1, "10.0.0.1"), (33, 2, "10.0.0.1")]
THREE = [(11, 0, "10.0.0.1"), (22, 1, "10.0.0.2"), (33, 2, "10.0.0.3")]


def _bind(members) -> list:
    """Bind every member with a prefix-less punch mesh from its own endpoint."""
    steps = []
    for i, (_uid, slot, ip) in enumerate(members):
        targets = [m[1] for m in members if m[1] != slot]
        steps.append({"from": (ip, 4000 + i), "frames": [PUNCH(t) for t in targets]})
    return steps


def scenarios() -> dict:
    scen: dict = {}

    def S(name, members, steps):
        scen[name] = {"members": members, "steps": steps}

    # --- the two defects this sweep was written to reproduce -------------------------
    # A bound player whose x coordinate ends in 0x00/0x01/0x04: byte 8 then looks like a
    # frame type, and the prefix must be dismissed by *identity*, not by shape.
    S("byte8_collision", TWO, _bind(TWO) + [
        {"from": ("10.0.0.1", 4000), "frames": [action_op2(0, 0x0100, 100)]},
        {"from": ("10.0.0.1", 4000), "frames": [action_op2(0, 0x0101, 100)]},
        {"from": ("10.0.0.1", 4000), "frames": [action_op2(0, 0x0104, 100)]},
        {"from": ("10.0.0.1", 4000), "frames": [action_op2(0, 0x02FF, 100)]},
    ])
    # A keepalive from a new port must not move an existing binding.
    S("keepalive_rebind", TWO, _bind(TWO) + [
        {"from": ("10.0.0.1", 4001), "frames": [KA]},
        {"from": ("10.0.0.1", 4002), "frames": [P(11, 0, KA)]},
    ])
    # ...but it may bind a member that has none, and must not replay punches while doing it.
    S("ka_bind_no_replay", [(11, 0, "10.0.0.1"), (22, 1, "10.0.0.1")], [
        {"from": ("10.0.0.1", 4000), "frames": [PUNCH(1)]},
        {"from": ("10.0.0.1", 4001), "frames": [KA]},
    ])
    # Punches are relayed as the frame the client sent.
    S("punch_absent_slot", TWO, _bind(TWO) + [
        {"from": ("10.0.0.1", 4000), "frames": [PUNCH(7)]},
    ])
    S("punch_own_slot", TWO, _bind(TWO) + [
        {"from": ("10.0.0.1", 4000), "frames": [PUNCH(0)]},
    ])
    # Token 0 is broadcast.
    S("target_zero_broadcast", THREE, _bind(THREE) + [
        {"from": ("10.0.0.1", 4000), "frames": [P(11, 0, action_op2(0, 300, 100))]},
    ])
    # A short type-1 neither binds nor forwards.
    S("action_len_guard", TWO, [
        {"from": ("10.0.0.1", 4000), "frames": [bytes([1] * n).hex()]} for n in (1, 2, 3)
    ] + [{"from": ("10.0.0.1", 4000), "frames": [bytes([1, 0, 0, 2]).hex()]}])
    # Invalid target tokens are rejected before binding.
    S("target_invalid", TWO, [
        {"from": ("10.0.0.1", 4000), "frames": [P(11, t, action_op2(0, 300, 100))]} for t in (999, 11)
    ])

    # --- attribution ---------------------------------------------------------------
    S("punch_both", TWO, _bind(TWO))
    S("rebind_prefix", TWO, _bind(TWO) + [
        {"from": ("10.0.0.1", 4001), "frames": [P(11, 22, action_op2(0, 300, 100))]},
    ])
    S("rebind_noprefix", TWO, _bind(TWO) + [
        {"from": ("10.0.0.1", 4001), "frames": [action_op2(0, 300, 100)]},
    ])
    S("spoof_slot", [(11, 0, "10.0.0.1"), (33, 2, "10.0.0.1")], [
        {"from": ("10.0.0.1", 4000), "frames": [PUNCH(2)]},
        {"from": ("10.0.0.1", 4000), "frames": [action_op2(2, 300, 100)]},
    ])
    S("spoof_prefix_uid", TWO, _bind(TWO) + [
        {"from": ("10.0.0.1", 4000), "frames": [P(22, 0, action_op2(0, 300, 100))]},
    ])
    for tag, uid in (("self", 11), ("peer", 22), ("nobody", 777), ("zero", 0)):
        S(f"prefix_uid_{tag}", THREE, _bind(THREE) + [
            {"from": ("10.0.0.1", 4000), "frames": [P(uid, 0, action_op2(0, 300, 100))]},
        ])
    S("complement3", THREE_SAME, [
        {"from": ("10.0.0.1", 4000), "frames": [PUNCH(1)]},
        {"from": ("10.0.0.1", 4000), "frames": [PUNCH(2)]},
    ])
    S("complement_ambiguous", THREE_SAME, [
        {"from": ("10.0.0.1", 4000), "frames": [PUNCH(2)]},
    ])
    S("four_fullmesh", [(11, 0, "10.0.0.1"), (22, 1, "10.0.0.2"), (33, 2, "10.0.0.1"),
                        (44, 3, "10.0.0.3")],
      _bind([(11, 0, "10.0.0.1"), (22, 1, "10.0.0.2"), (33, 2, "10.0.0.1"), (44, 3, "10.0.0.3")]))

    # --- complement-elimination cascade -----------------------------------------------
    # `_resolve_pending` (`emu_server.py:862-883`) is the one part of attribution that is a
    # *loop*: binding one endpoint shrinks the unbound pool, which can make a second cached
    # endpoint unambiguous, and so on. It is easy to write a version that resolves one level and
    # stops, and the scenario that catches it needs a resolution chain, not a single step.
    #
    # Three members on one IP, each punching one slot so nobody is ever the unique candidate.
    THREE_ONEIP = [(11, 0, "10.0.0.1"), (22, 1, "10.0.0.1"), (33, 2, "10.0.0.1")]
    S("cascade_one_ip", THREE_ONEIP, [
        # :4000 punches slot 1 -> candidates {0,2}, ambiguous, cached.
        {"from": ("10.0.0.1", 4000), "frames": [PUNCH(1)]},
        # :4001 punches slot 2 -> candidates {0,1}, cached.
        {"from": ("10.0.0.1", 4001), "frames": [PUNCH(2)]},
        # :4002 punches slot 0 AND 1 -> seen {0,1}, leaving {2}; binds slot 2 and cascades.
        {"from": ("10.0.0.1", 4002), "frames": [PUNCH(0), PUNCH(1)]},
    ])
    # Two of the three reveal themselves by uid, so the remaining cached endpoint becomes the
    # unique candidate and the cascade has to reach it without any punch from its own port.
    S("cascade_via_uid", THREE_ONEIP, [
        {"from": ("10.0.0.1", 4000), "frames": [PUNCH(1)]},
        {"from": ("10.0.0.1", 4001), "frames": [P(22, 0, action_op2(1, 300, 100))]},
        {"from": ("10.0.0.1", 4002), "frames": [P(33, 0, action_op2(2, 300, 100))]},
    ])
    # Four on one IP: two cached, then a bind that leaves exactly one ambiguity at a time.
    S("cascade_four", [(11, 0, "10.0.0.1"), (22, 1, "10.0.0.1"), (33, 2, "10.0.0.1"),
                       (44, 3, "10.0.0.1")], [
        {"from": ("10.0.0.1", 4000), "frames": [PUNCH(1)]},
        {"from": ("10.0.0.1", 4001), "frames": [PUNCH(0)]},
        {"from": ("10.0.0.1", 4002), "frames": [PUNCH(0), PUNCH(1)]},
        {"from": ("10.0.0.1", 4003), "frames": [PUNCH(0)]},
    ])
    # Punching every occupied slot but one identifies the sender even with no other evidence.
    S("cascade_exhaustive", THREE_ONEIP, [
        {"from": ("10.0.0.1", 4000), "frames": [PUNCH(1), PUNCH(2)]},
    ])
    # A punch at a slot nobody occupies excludes nobody, so it must not resolve anything.
    S("cascade_absent_slot", THREE_ONEIP, [
        {"from": ("10.0.0.1", 4000), "frames": [PUNCH(7)]},
        {"from": ("10.0.0.1", 4001), "frames": [PUNCH(7)]},
    ])

    # A bound endpoint that names a *different* member's slot: the reference rejects the frame
    # at the exact-endpoint step (`emu_server.py:806-808`) rather than re-attributing it to the
    # slot it claimed. That is what stops one member's endpoint from writing another's position.
    S("bound_claims_other_slot", TWO, _bind(TWO) + [
        {"from": ("10.0.0.1", 4000), "frames": [action_op2(1, 900, 100)]},
        {"from": ("10.0.0.1", 4000), "frames": [action_op2(0, 300, 100)]},
    ])
    # Same rule on the prefix path: a wrong slot next to a correct uid.
    S("bound_prefix_bad_slot", TWO, _bind(TWO) + [
        {"from": ("10.0.0.1", 4000), "frames": [P(11, 0, action_op2(1, 900, 100))]},
    ])
    # Punches carry no slot, so a bound endpoint is identified by address alone even when the
    # punch addresses a slot that is its own.
    S("bound_punch_self_slot", TWO, _bind(TWO) + [
        {"from": ("10.0.0.1", 4000), "frames": [PUNCH(0)]},
    ])

    # --- positions -----------------------------------------------------------------
    S("positions", TWO, _bind(TWO) + [
        {"from": ("10.0.0.1", 4000), "frames": [action_op2(0, 300, 100)]},
        {"from": ("10.0.0.1", 4000), "frames": [action_op1(0, 320, 140)]},
        {"from": ("10.0.0.1", 4000), "frames": [action_op0(0, 360, 180)]},
    ])

    # --- frame shapes --------------------------------------------------------------
    S("punch_short", TWO, [
        {"from": ("10.0.0.1", 4000), "frames": [h]} for h in ("00", "0001", "000101")
    ])
    S("unknown_types", TWO, [
        {"from": ("10.0.0.1", 4000), "frames": [h]} for h in ("02", "ff")
    ])
    S("multiframe", TWO, [
        {"from": ("10.0.0.1", 4000), "frames": [PUNCH(1), action_op2(0, 300, 100), KA]},
    ])
    S("punch_flag_ignored", TWO, _bind(TWO) + [
        {"from": ("10.0.0.1", 4000), "frames": [bytes([0, f, 1]).hex()]} for f in (0, 1, 2, 255)
    ])

    # --- §138: found by a 600-scenario random sweep, not by reading --------------------
    #
    # 1. `_resolve_pending` must terminate. The reference recomputes the *unbound same-IP pool*
    #    each pass and returns the moment it is empty (`emu_server.py:864-866`); the TS port
    #    retried attribution per cached address instead and counted "attribution answered" as
    #    progress. Attribution also answers from an already-bound endpoint and from a member on
    #    that IP, neither of which the loop can change -- so once every cached address matched
    #    something, `progressed` stayed true forever and the event loop never ran again.
    #
    #    This is the delta-minimised input from the sweep: one datagram from an endpoint that is
    #    already bound, after a bind that leaves a member resolvable. The whole server hangs on
    #    it -- no timer fires, no other player is served. A test that hangs is a test that
    #    fails, which is what makes this catchable at all.
    S("resolve_pending_terminates", [(0, 0, "10.0.0.1"), (122, 1, "10.0.0.1")], [
        {"from": ("10.0.0.2", 4001), "frames": ["00000309000003090002ff"]},
        {"from": ("10.0.0.1", 4000), "frames": ["0000000000000000000101"]},
        {"from": ("10.0.0.2", 4000), "frames": ["01000009000000024601ea"]},
        {"from": ("10.0.0.1", 4002), "frames": ["000101", "01000009000000019e0168"]},
        {"from": ("10.0.0.2", 4000), "frames": ["000001"]},
        {"from": ("10.0.0.1", 4002), "frames": ["0000007a0000007a04", "0000007a0000007a0000ff"]},
        {"from": ("10.0.0.1", 4001),
         "frames": ["000003090000007a0100000900000002010145", "000003090000007a0002ff"]},
    ])
    # 2. The cascade must bind the member whose cached endpoint becomes unique, and it must do
    #    so *with* the address index updated -- a cascade that wrote `udp_addr` directly left the
    #    endpoint invisible to the already-bound fast path, so the next frame from it was
    #    attributed from scratch and lost (rnd0402).
    S("cascade_then_bound_fastpath", THREE_ONEIP, [
        {"from": ("10.0.0.1", 4002), "frames": [PUNCH(1)]},
        {"from": ("10.0.0.1", 4001), "frames": [P(22, 0, action_op2(1, 300, 100))]},
        {"from": ("10.0.0.1", 4000), "frames": [PUNCH(2)]},
        # Slot 2 was bound by the cascade above; this frame must reach it as a *bound* sender.
        {"from": ("10.0.0.1", 4002), "frames": [PUNCH(1)]},
    ])
    # 3. A spoofed slot claim of **0**. `spoofed` is carried as the claimed uid, so a 0 sentinel
    #    for "not a spoof" made "claimed uid 0" indistinguishable from "no claim", and the frame
    #    was forwarded as though the endpoint owned slot 0. uid 0 is a legal uid.
    S("spoof_prefix_uid_zero", [(0, 0, "10.0.0.1"), (111, 1, "10.0.0.1"), (222, 2, "10.0.0.1")], [
        # uid 0 binds at :4000 by claiming itself.
        {"from": ("10.0.0.1", 4000), "frames": [P(0, 0, PUNCH(1))]},
        # uid 222 binds at :4002 the same way.
        {"from": ("10.0.0.1", 4002), "frames": [P(222, 0, PUNCH(1))]},
        # :4002 now claims uid **0** -- a uid bound to a different endpoint on the same IP.
        # The claim must be rejected as an impersonation; a 0-valued "not a spoof" sentinel
        # makes it indistinguishable from no claim and forwards it instead.
        {"from": ("10.0.0.1", 4002), "frames": [P(0, 0, PUNCH(1))]},
    ])
    # 4. A targeted punch naming the sender's own uid is invalid (`_valid_target_token` excludes
    #    `m is sender`). Rejecting it exits before the replay/`resolve_pending` follow-ups,
    #    because the reference uses a plain `continue` (`emu_server.py:990-1000`) -- so a peer
    #    whose cached punch would have been replayed does not get it.
    S("punch_target_self_skips_replay", THREE_ONEIP, [
        {"from": ("10.0.0.1", 4001), "frames": [PUNCH(0)]},
        {"from": ("10.0.0.1", 4002), "frames": [PUNCH(0), PUNCH(1)]},
        # Self-targeted punch from :4000, which has a punch cached for it from :4001.
        {"from": ("10.0.0.1", 4000), "frames": [P(11, 11, PUNCH(1))]},
    ])
    return scen


# --------------------------------------------------------------------------- runner
def run(spec: dict) -> dict:
    proto, sessions, room = _build(spec)
    trace = []
    for step in spec["steps"]:
        proto.transport.sent.clear()
        for frame_hex in step["frames"]:
            # Encode first: the reference's `udp_decode_datagram` is the symmetric inverse, so
            # going through it here proves the framing under test is the one on the wire.
            wire = bc.udp_encode_frame(bytes.fromhex(frame_hex))
            assert bc.udp_decode_datagram(wire)[0] == bytes.fromhex(frame_hex)
            proto.datagram_received(wire, step["from"])
        trace.append({
            "sends": [list(a) for a in (a for _d, a in proto.transport.sent)],
            "payloads": [
                bc.udp_decode_datagram(d)[0].hex() for d, _a in proto.transport.sent
            ],
        })
    return {
        "trace": trace,
        "bound": {
            str(k): (list(v.udp_addr) if v.udp_addr else None)
            for k, v in sorted(sessions.items())
        },
        "positions": {str(k): list(v) for k, v in sorted(room.player_pos.items())},
    }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true",
                    help="exit 1 if the on-disk golden differs from what this script emits")
    args = ap.parse_args()

    scen = scenarios()
    # The scenario table ships too: the TS test replays it, so a scenario cannot be silently
    # dropped from the replayer while its golden keeps passing.
    scen_text = json.dumps(scen, separators=(",", ":"), sort_keys=True)
    doc = {
        "_comment": "Generated by tools/gen_udp_vectors.py from server/emu_server.py. Do not edit.",
        "scenarios": {name: run(spec) for name, spec in scen.items()},
    }
    text = json.dumps(doc, separators=(",", ":"), sort_keys=True)

    if args.check:
        try:
            with open(OUT, encoding="utf-8") as f:
                have = f.read()
        except FileNotFoundError:
            print(f"MISSING {OUT}; run tools/gen_udp_vectors.py", file=sys.stderr)
            return 1
        if have != text:
            print(f"STALE {OUT}; run tools/gen_udp_vectors.py", file=sys.stderr)
            return 1
        with open(SCEN, encoding="utf-8") as f:
            if f.read() != scen_text:
                print(f"STALE {SCEN}; run tools/gen_udp_vectors.py", file=sys.stderr)
                return 1
        print(f"OK {OUT} ({len(scen)} scenarios)")
        return 0

    os.makedirs(os.path.dirname(OUT), exist_ok=True)
    with open(OUT, "w", encoding="utf-8") as f:
        f.write(text)
    with open(SCEN, "w", encoding="utf-8") as f:
        f.write(scen_text)
    print(f"wrote {OUT} ({len(scen)} scenarios)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
