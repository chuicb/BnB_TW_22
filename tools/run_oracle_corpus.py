#!/usr/bin/env python3
"""Run the shipped 701-scenario corpus against the ORACLE, emitting a trace document.

This is the oracle half of the "differential: 0/701" figure. It lived only in scratch
directories until §139.54, which meant the audit's most-quoted number could not be
re-derived from a clean checkout: 656 of the 701 scenarios existed only in `/tmp`.

The harness below drives the real `MtudpRelayProtocol.datagram_received` with stub
rooms/sessions/transport, so every probe is a plain function call into the oracle's own
datagram path -- no sockets, no timing, fully deterministic.

Usage:
    python3 tools/run_oracle_corpus.py --out /tmp/oracle.json
    python3 tools/run_ts_corpus.ts --out /tmp/ts.json          # bun
    python3 tools/diff_udp_traces.py /tmp/oracle.json /tmp/ts.json --quiet
"""
from __future__ import annotations

import argparse
import json
import logging
import os
import sys

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(REPO, "server"))

import bnb_codec as bc  # noqa: E402
import emu_server as es  # noqa: E402

DEFAULT_CORPUS = os.path.join(REPO, "ts", "test", "corpus", "udp-corpus.json")


class Transport:
    def __init__(self) -> None:
        self.sent: list[tuple[bytes, tuple]] = []

    def sendto(self, data: bytes, addr: tuple) -> None:
        self.sent.append((bytes(data), tuple(addr)))

    def get_protocol(self):
        return None


class StubSession:
    def __init__(self, uid: int, slot: int, peer_ip: str) -> None:
        self.uid, self.slot, self.peer_ip = uid, slot, peer_ip
        self.udp_addr = None
        self.nick = f"u{uid}"
        self.udp_fallback = False
        self.udp_timeouts = 0
        self.closed = False
        self.room_id = 1


class StubRoom:
    def __init__(self, rid: int = 1, started: bool = True) -> None:
        self.room_id, self.started = rid, started
        self.members: dict = {}
        self.relay_links: set = set()
        self.player_pos: dict = {}
        self.dead_slots: set = set()

    def cell_of_px(self, px: int, py: int) -> tuple[int, int]:
        return (py // 40, px // 40)


class StubServer:
    def __init__(self) -> None:
        self.rooms: dict = {}
        self.udp_port = 9000
        self.redirect_ip = "127.0.0.1"


def run(spec: dict) -> dict:
    """Drive one scenario; return its trace, bindings and positions."""
    room = StubRoom()
    srv = StubServer()
    srv.rooms[room.room_id] = room
    sess = {}
    for uid, slot, ip in spec["members"]:
        s = StubSession(uid, slot, ip)
        room.members[slot] = s
        sess[slot] = s
    proto = es.MtudpRelayProtocol(srv)
    proto.connection_made(Transport())

    trace = []
    for step in spec["steps"]:
        proto.transport.sent.clear()
        # Each entry in `frames` is one datagram carrying one frame, exactly as the TS
        # runner drives it. `step["frames"]` is already a list of *inner* payload hex.
        for frame_hex in step["frames"]:
            proto.datagram_received(
                bc.udp_encode_frame(bytes.fromhex(frame_hex)),
                tuple(step["from"]),
            )
        trace.append({
            "sends": [list(a) for _d, a in proto.transport.sent],
            "payloads": [bc.udp_decode_datagram(d)[0].hex() for d, _a in proto.transport.sent],
            # Cache state. These two are what make a cache-scope mistake visible before a
            # later frame consumes the stale entry -- the shape §139.9-.11 and §139.26 had.
            "pending": {
                "%s:%d" % (k[0], k[1]): {str(kk): v.hex() for kk, v in dict(vv).items()}
                for k, vv in proto.pending_punch.items()
            },
            "last": {
                str(k): {str(kk): v.hex() for kk, v in dict(vv).items()}
                for k, vv in proto.last_punch.items()
            },
        })

    return {
        "trace": trace,
        "bound": {str(k): (list(v.udp_addr) if v.udp_addr else None)
                  for k, v in sorted(sess.items())},
        "positions": {str(k): list(v) for k, v in sorted(room.player_pos.items())},
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--out", default="/tmp/oracle_corpus.json")
    ap.add_argument("--corpus", default=DEFAULT_CORPUS)
    args = ap.parse_args(argv)

    logging.basicConfig(stream=sys.stderr, level=logging.CRITICAL)
    with open(args.corpus, encoding="utf-8") as fh:
        doc = json.load(fh)
    corpus = doc.get("scenarios", doc)

    out = {name: run(spec) for name, spec in corpus.items()}

    with open(args.out, "w", encoding="utf-8") as fh:
        json.dump(out, fh)
    print(f"wrote {args.out} ({len(out)} scenarios)", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
