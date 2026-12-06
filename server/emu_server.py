"""
BnB TW — Reference Asyncio Server Skeleton
==========================================
Demonstrates the exact wire state machine verified against CA.exe:
  1. Stage A: server -> client Connect packet (u8 op) carrying newKeyA.
  2. Stage B: client -> server Normal mode 2 op 0 (4 x u32 versions);
     server replies op 189 (SmartStream), op 2, op 1, op 53.
  3. Login:   client -> server op 31 (account list EncStrings) and/or op 11 (web GI= token);
     server replies op 4 (login result; code 0 + channel list + TW Feat(9) block).
  4. Select:  client -> server op 14 (ping) / channel select -> server op 7 redirect.

Run:
    python3 server/emu_server.py --host 0.0.0.0 --port 8510

Self-test against an in-process protocol client:
    python3 server/emu_server.py --self-test
"""
from __future__ import annotations

import argparse
import asyncio
import json
import logging
import os
import random
import struct
import sys
from dataclasses import dataclass, field
from typing import Optional

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import bnb_codec as bc
import bnb_resources as br

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LOG = logging.getLogger("bnb.emu")


def load_opcode_db() -> dict:
    path = os.path.join(REPO_ROOT, "protocol", "opcodes.json")
    if os.path.exists(path):
        with open(path, "r", encoding="utf-8") as fp:
            return json.load(fp).get("opcodes", {})
    return {}


OPCODES = load_opcode_db()


@dataclass
class Session:
    writer: asyncio.StreamWriter
    peer: str
    crypto: bc.SocketCipherState = field(default_factory=lambda: bc.SocketCipherState(is_server=True))
    rx_buf: bytearray = field(default_factory=bytearray)
    phase: str = "stage_a_connect"
    accounts: list = field(default_factory=list)
    logged_in: bool = False
    s2c_mode: int = 3  # sub_5D86DD calls CPacketSocket::sub_6999F0(3) after Stage A

    def send_body(self, body: bytes, mode: int = 2, is_connect: bool = False) -> None:
        frame = bc.build_frame(body, mode, self.crypto, is_connect=is_connect)
        op = body[0] if is_connect else struct.unpack_from(">H", body, 0)[0]
        LOG.info("[%s] S->C op=%d (0x%02X) mode=%d %s ctrS_next=%d len=%d",
                 self.peer, op, op, mode, "connect" if is_connect else "normal",
                 self.crypto.ctr_s, len(frame))
        self.writer.write(frame)

    def send_packet(self, w: bc.PacketWriter) -> None:
        self.send_body(w.body(), w.mode, w.is_connect)


class BnBServer:
    def __init__(self, redirect_ip: str = "127.0.0.1", redirect_port: int = 8520,
                 login_ip: str = "127.0.0.1", login_port: int = 8510,
                 force_resource_sync: bool = True):
        self.redirect_ip = redirect_ip
        self.redirect_port = redirect_port
        self.force_resource_sync = force_resource_sync
        # Preload Stage-B resource payloads (decompressed CISmartStream contents).
        self.resources = {
            189: br.load_local_payload("fxdynimginfo.ssd"),   # sub_49E093
            2: br.load_local_payload("csysstr.ssd"),          # sub_5D00B9 -> sub_5CFE6C
            1: br.encode_multisvr(                             # sub_5D7E8E -> sub_5D782C
                groups=[{"key": "Default", "name": "爆爆王", "attr": 0}],
                servers=[{"ip": login_ip, "port": login_port, "flag": 8}],
                default_group=0,
            ),
            53: br.load_local_payload("filterstr.ssd"),       # sub_5C8BE3 -> sub_5C89D7
        }
        # C->S op 0 order: [fxdynimginfo(189), csysstr(2), multisvr(1), clientBuild]
        self.resource_versions = {
            189: br.resource_version(self.resources[189]) if self.resources[189] is not None else 0,
            2: br.resource_version(self.resources[2]) if self.resources[2] is not None else 0,
            1: br.resource_version(self.resources[1]),
        }

    async def handle_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        peername = writer.get_extra_info("peername")
        peer = f"{peername[0]}:{peername[1]}" if peername else "?"
        sess = Session(writer=writer, peer=peer)
        LOG.info("[%s] connected", peer)
        try:
            await self.send_stage_a(sess)
            while not reader.at_eof():
                data = await reader.read(4096)
                if not data:
                    break
                sess.rx_buf += data
                await self.drain_frames(sess)
        except (bc.PacketCodecError, ConnectionError, asyncio.IncompleteReadError) as exc:
            LOG.warning("[%s] connection/protocol error: %s", peer, exc)
        except Exception:
            LOG.exception("[%s] unhandled server error; closing connection", peer)
        finally:
            LOG.info("[%s] disconnected", peer)
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass

    async def send_stage_a(self, sess: Session) -> None:
        """sub_5D86DD (Connect S->C): u8 status, i16 a3, i16 a4, u32 newKeyA, str msg.
        Sent in Connect mode 0 (plain) so the client can bootstrap keyA from check byte,
        or mode 2 if the server expects encrypted connect frames. Mode 0 avoids needing
        a pre-shared ctr seed before keyA is known; CA.exe accepts mode 0..3 per socket config.
        """
        key_a = random.randint(1, 255)
        sess.crypto.set_key_a(key_a)
        w = bc.PacketWriter(0, mode=0, is_connect=True)
        w.u8(0).i16(0).i16(0).u32(key_a).string("").u8(0)  # trailing extFlag=0 (no ext block)
        sess.send_packet(w)
        sess.phase = "stage_b_normal"

    async def drain_frames(self, sess: Session) -> None:
        is_connect = sess.phase == "stage_a_connect"
        while True:
            total = bc.peek_frame_length(bytes(sess.rx_buf[:16]), 2 if not is_connect else 0, is_connect)
            if total is None:
                return
            if len(sess.rx_buf) < total:
                return
            frame = bytes(sess.rx_buf[:total])
            del sess.rx_buf[:total]
            mode = 2
            pkt = bc.parse_frame(frame, mode, sess.crypto, is_connect=is_connect)
            LOG.info("[%s] C->S op=%d (0x%02X) ctr=%d payload=%dB", sess.peer, pkt.opcode, pkt.opcode, pkt.ctr, len(pkt.payload))
            await self.dispatch(sess, pkt)

    async def dispatch(self, sess: Session, pkt: bc.DecodedPacket) -> None:
        op = pkt.opcode
        r = bc.PacketReader(pkt.payload, pkt.mode)
        if op == 0 and sess.phase == "stage_b_normal":
            vers = [r.u32() for _ in range(4)]
            LOG.info("[%s] Stage B ClientHello versions=%s", sess.peer, [hex(v) for v in vers])
            # Stage B resource sync: each of 189 / 2 / 1 / 53 is `u8 hasUpdate` [+ smartstream].
            for s2c_op, client_ver in ((189, vers[0]), (2, vers[1]), (1, vers[2]), (53, None)):
                payload = self.resources.get(s2c_op)
                need = payload is not None and (
                    self.force_resource_sync
                    or client_ver is None
                    or client_ver != self.resource_versions.get(s2c_op)
                )
                m = sess.s2c_mode
                w = bc.PacketWriter(s2c_op, m).u8(1 if need else 0)
                if need and payload is not None:
                    w.smartstream(payload)
                LOG.info("[%s] Stage B sync op=%d hasUpdate=%d (%s)",
                         sess.peer, s2c_op, int(need),
                         f"{len(payload)}B" if payload is not None else "no local file")
                sess.send_packet(w)
            sess.phase = "login"
            return

        if op == 31:
            count = r.u8()
            sess.accounts = []
            for _ in range(min(count, 2)):
                acct = r.encstring_bytes(0x11223344).decode("cp950", errors="replace")
                secret = r.encstring_bytes(0x44332211).decode("cp950", errors="replace")
                sess.accounts.append(acct)
                LOG.info("[%s] op31 account=%r secret_len=%d", sess.peer, acct, len(secret))
            return

        if op == 11:
            gi_blob = r.encstring_bytes(0x11223344).decode("cp950", errors="replace")
            token = r.encstring_bytes(0xAABBCCDD).decode("cp950", errors="replace")
            mac16 = r.raw(16)
            login_flag = r.u32()
            LOG.info("[%s] op11 web-auth gi=%r token=%r mac=%s flag=%d",
                     sess.peer, gi_blob, token, mac16.hex(), login_flag)
            if not sess.accounts:
                sess.accounts = [token or "webuser"]
            await self.send_login_success(sess)
            return

        if op == 9:
            val = r.u32()
            LOG.info("[%s] op9 post-login enter select (0x%08X)", sess.peer, val)
            return

        if op == 14:
            t_ms = r.u32()
            ctr = r.u32()
            LOG.debug("[%s] ping t=%d ctr=%d", sess.peer, t_ms, ctr)
            return

        if op == 7:
            # Channel select variant (if string payload) -> redirect via S->C 7
            if sess.logged_in and r.remaining:
                target = r.string()
                LOG.info("[%s] channel select %r -> redirect", sess.peer, target)
                ip_u32 = struct.unpack(">I", bytes(int(x) for x in self.redirect_ip.split(".")))[0]
                w = bc.PacketWriter(7, sess.s2c_mode)
                w.u8(1)          # success (any code not in {0,2,4,5,11})
                w.u8(0)          # world/server type
                w.u32(1)         # channel id (low 16 bits used)
                w.u32(ip_u32)    # game server IP (network-order dword as read by client)
                w.u16(self.redirect_port)
                sess.send_packet(w)
                return

        info = OPCODES.get(str(op))
        if info:
            names = [e["name"] for e in info.get("c2s", [])] + [e["name"] for e in info.get("s2c", [])]
            LOG.info("[%s] op %d known in DB as %s (raw payload=%s)",
                     sess.peer, op, names, pkt.payload.hex())
        else:
            LOG.info("[%s] unhandled op %d payload=%s", sess.peer, op, pkt.payload.hex())

    async def send_login_success(self, sess: Session) -> None:
        """S->C op 4 (sub_567400 -> sub_566E08) for TW (Feat(6)=F, Feat(9)=T, Region(KR)=F)."""
        if not sess.accounts:
            sess.accounts = ["player1"]
        n_acct = len(sess.accounts)
        sess.logged_in = True
        # Allow explicit failure injection for testing via account name
        if sess.accounts[0] == "badpass":
            sess.send_packet(bc.PacketWriter(4, sess.s2c_mode).u8(1))
            return
        if sess.accounts[0] == "dup":
            sess.send_packet(bc.PacketWriter(4, sess.s2c_mode).u8(2))
            return

        w = bc.PacketWriter(4, sess.s2c_mode)
        w.u8(0)                    # login success
        w.u16(1)                   # sub_5D9EE9 key/ver
        w.u8(n_acct)               # MUST equal count sent in C->S 31
        for acct in sess.accounts:
            ip_u32 = struct.unpack(">I", bytes(int(x) for x in self.redirect_ip.split(".")))[0]
            w.u32(1)               # v12
            w.u32(ip_u32)          # v14
            w.u32(self.redirect_port)  # v16
            w.u32(0x11112222)      # v18: session_key1 (stored at dword_92AAEC+888 area, echoed in C->S 6)
            w.string(acct)         # v19: account id
            w.u8(0)                # v21
            w.u32(0x33334444)      # v23: session_key2
            w.string(acct)         # v24: nickname
            w.u32(0)               # v26
            w.u8(0)                # v28
            w.u16(0)               # v30
            w.u8(1)                # v31
            w.u8(0)                # v33
            w.u8(0)                # v35
            w.u32(0)               # v37
            w.u16(0)               # v39
        w.u8(0).u8(0).u8(0).u8(0)  # g72, g73, g89, g368
        w.u16(0)                   # g512
        w.u8(0)                    # g668
        w.u32(0)                   # TW Feat(9)=T: sub_5CC5C1 count (0 entries)
        sess.send_packet(w)


async def run_self_test(host: str = "127.0.0.1", port: int = 0) -> None:
    logging.basicConfig(level=logging.WARNING)
    server = BnBServer()
    srv = await asyncio.start_server(server.handle_client, host, port)
    port = srv.sockets[0].getsockname()[1]  # ephemeral port: avoids collisions
    async with srv:
        reader, writer = await asyncio.open_connection(host, port)
        cli = bc.SocketCipherState(is_server=False)

        # 1. Read Stage A (Connect mode 0)
        buf = bytearray()
        while True:
            buf.extend(await asyncio.wait_for(reader.read(65536), timeout=5))
            total = bc.peek_frame_length(bytes(buf[:16]), 0, is_connect=True)
            if total and len(buf) >= total:
                frame = bytes(buf[:total]); del buf[:total]
                break
        stage_a = bc.parse_frame(frame, 0, cli, is_connect=True)
        ra = bc.PacketReader(stage_a.payload, 0)
        assert ra.u8() == 0
        ra.i16(); ra.i16()
        key_a = ra.u32()
        ra.string()
        assert ra.u8() == 0  # extFlag
        assert ra.remaining == 0
        assert cli.key_a == (key_a & 0xFF)
        s2c_mode = 3  # client switched recv mode to 3 inside sub_5D86DD

        def send_c(w: bc.PacketWriter):
            writer.write(w.build(cli))

        async def read_s() -> bc.DecodedPacket:
            while True:
                total = bc.peek_frame_length(bytes(buf[:16]), s2c_mode, is_connect=False)
                if total and len(buf) >= total:
                    frame = bytes(buf[:total]); del buf[:total]
                    return bc.parse_frame(frame, s2c_mode, cli, is_connect=False)
                chunk = await asyncio.wait_for(reader.read(65536), timeout=5)
                if not chunk:
                    raise RuntimeError("server closed connection unexpectedly during self-test")
                buf.extend(chunk)

        # 2. Stage B C->S 0 -> expect S->C 189, 2, 1, 53
        send_c(bc.PacketWriter(0, 2).u32(1).u32(2).u32(3).u32(4))
        stage_b_pkts = [await read_s() for _ in range(4)]
        got = [p.opcode for p in stage_b_pkts]
        assert got == [189, 2, 1, 53], got
        decoded_stage_b = {}
        for p in stage_b_pkts:
            rb = bc.PacketReader(p.payload, s2c_mode)
            has_update = rb.u8()
            if has_update:
                inner = rb.smartstream()
                decoded_stage_b[p.opcode] = inner
            assert rb.remaining == 0, f"op {p.opcode} leftover={rb.remaining}"
        assert 189 not in decoded_stage_b  # fxdynimginfo.ssd was deleted in base commit
        assert len(br.decode_csysstr(decoded_stage_b[2])) == 5335
        assert br.decode_multisvr(decoded_stage_b[1])["servers"][0]["ip"] == "127.0.0.1"
        assert len(br.decode_filterstr(decoded_stage_b[53])) == 30

        # 3. C->S 31 + C->S 11 -> expect S->C 4 success
        w31 = bc.PacketWriter(31, 2).u8(1)
        w31.encstring("tester", 0x11223344).encstring("secret", 0x44332211)
        send_c(w31)
        w11 = bc.PacketWriter(11, 2)
        w11.encstring("GI=1;tester", 0x11223344).encstring("tester", 0xAABBCCDD).raw(b"\x00" * 16).u32(0)
        send_c(w11)
        login_pkt = await read_s()
        assert login_pkt.opcode == 4
        rl = bc.PacketReader(login_pkt.payload, s2c_mode)
        assert rl.u8() == 0
        rl.u16()
        assert rl.u8() == 1
        # Verify we can consume every byte of op 4 success layout cleanly
        rl.u32(); rl.u32(); rl.u32(); k1 = rl.u32()
        acct = rl.string()
        rl.u8(); k2 = rl.u32(); nick = rl.string()
        rl.u32(); rl.u8(); rl.u16(); rl.u8(); rl.u8(); rl.u8(); rl.u32(); rl.u16()
        rl.u8(); rl.u8(); rl.u8(); rl.u8(); rl.u16(); rl.u8()
        feat9_cnt = rl.u32()
        assert rl.remaining == 0, f"leftover={rl.remaining}"
        assert acct == "tester" and feat9_cnt == 0 and k1 == 0x11112222 and k2 == 0x33334444

        writer.close()
        await writer.wait_closed()
    print("SELF-TEST PASSED: Stage A -> Stage B (189,2,1,53) -> op31/op11 -> op4 success (byte-exact consumption)")


def main() -> None:
    ap = argparse.ArgumentParser(description="BnB TW reference protocol server skeleton")
    ap.add_argument("--host", default="0.0.0.0")
    ap.add_argument("--port", type=int, default=8510)
    ap.add_argument("--login-ip", default="127.0.0.1", help="IP written into multisvr.ssd sync")
    ap.add_argument("--no-force-sync", action="store_true", help="only push resources when client version differs")
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args()
    if args.self_test:
        asyncio.run(run_self_test())
        return
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")

    async def _serve():
        server = BnBServer(login_ip=args.login_ip, login_port=args.port,
                           force_resource_sync=not args.no_force_sync)
        srv = await asyncio.start_server(server.handle_client, args.host, args.port)
        LOG.info("BnB TW reference server listening on %s:%d", args.host, args.port)
        async with srv:
            await srv.serve_forever()

    asyncio.run(_serve())


if __name__ == "__main__":
    main()
