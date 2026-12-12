#!/usr/bin/env python3
"""Mechanical four-category inventory for the TS port of server/emu_server.py.

Regenerates the *candidate* lists behind the audit doc's 缺失/有疑慮/硬編碼/未實作
sections. Every list this prints is a set of hypotheses, not findings: each entry still
has to be read against the oracle. The point is that the scrub is reproducible instead
of being retyped from memory with a slightly different grep each round.

Usage:  python3 tools/audit-inventory.py [--section NAME ...]
"""
from __future__ import annotations

import argparse
import json
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
TS = ROOT / "ts" / "src"
ORACLE = ROOT / "server" / "emu_server.py"


def ts_sources():
    for p in sorted(TS.rglob("*.ts")):
        yield p, p.read_text(encoding="utf-8")


def camel(name: str) -> str:
    head, *rest = name.split("_")
    return head + "".join(w[:1].upper() + w[1:] for w in rest)


def section_stale_maps() -> list[str]:
    """Map/Set fields that are built but never read (or written but never read)."""
    out = []
    for path, src in ts_sources():
        for m in re.finditer(
            r"(?:private|readonly|protected)\s+(?:readonly\s+)?([A-Za-z][A-Za-z0-9_]*)\s*=\s*new (Map|Set)",
            src,
        ):
            name = m.group(1)
            # A field is read if any .get/.has/.values/.keys/.entries/.size/iteration/delete
            # touches it. Across files too, since these are public fields on exported classes.
            pat = re.compile(r"\b" + re.escape(name) + r"\b(?!\s*=)")
            uses = 0
            for _p, other in ts_sources():
                uses += len(re.findall(r"\." + re.escape(name) + r"\.(get|has|values|keys|entries|size|delete|clear)\(", other))
                uses += len(re.findall(r"of this\." + re.escape(name) + r"\b", other))
            # subtract the one declaration assignment itself
            if uses == 0:
                out.append(f"{path.relative_to(ROOT)}:{src[: m.start()].count(chr(10)) + 1} {name}")
    return out


def section_oracle_constants() -> list[str]:
    """Oracle UPPER_CASE numeric constants whose name appears nowhere in TS."""
    oracle = ORACLE.read_text(encoding="utf-8")
    blob = "\n".join(s for _p, s in ts_sources())
    out = []
    for m in re.finditer(r"^([A-Z][A-Z0-9_]{3,})\s*=\s*(\d+(?:\.\d+)?)", oracle, re.M):
        if m.group(1) not in blob:
            out.append(f"{m.group(1)} = {m.group(2)}")
    return out


def section_oracle_attrs() -> list[str]:
    """`self.X` state on the oracle that TS never names, under snake or camel spelling."""
    oracle = ORACLE.read_text(encoding="utf-8")
    blob = "\n".join(s for _p, s in ts_sources())
    names = set()
    # `(?::[^=]+)?=` used to span newlines: `[^=]+` is greedy and `=` is common, so a plain
    # *read* like `if not (0 <= inst_id < MAX_INST_ID) or inst_id in self.picked_items:` matched
    # by running to the `<=` on that same line and then to the next `=`. That reported
    # `picked_items` and `active_sessions` as state TS never names, when the former is a set
    # field on the oracle's Box and the latter is assigned on line 1100 with an annotation.
    # The annotation is bounded to a single line now, and the assignment `=` cannot be part of
    # `==` or `<=`.
    for m in re.finditer(
        r"\bself\.([a-z][a-z0-9_]{3,})\s*(?::[^=\n]+)?=(?!=)", oracle
    ):
        names.add(m.group(1))
    # Names whose concept exists under a different spelling, or which have no TS counterpart
    # because TS solved the same problem structurally. Each entry was traced during §126; the
    # name-diff alone cannot tell a rename from an absence, and reporting all 14 made the section
    # unreadable while hiding the one that *was* an absence (`esfn_payload`, implemented §126).
    resolved = {
        # same concept, different name
        "active_sessions": "TcpServer/ChannelDispatcher `sessions` Set",
        "channel_payload": "LoginDispatcher.channelPayload(), shared with ChannelConfig.channelPayload",
        "load_request_delay": "LOAD_REQUEST_DELAY_MS",
        "load_timeout": "LOAD_TIMEOUT_MS",
        "need_prepare_sync": "ChannelDispatcher.prepareSync Map",
        "prepare_sync_delay": "PREPARE_SYNC_DELAY_MS",
        "prepare_sync_handle": "the handle returned by deps.schedule in channel.ts",
        "resource_versions": "StageBResources.versions",
        "s2c_mode": "S2C_MODE",
        "udp_transport": "BnbServer.udp (UdpRelayHost | null)",
        # no counterpart by design
        "batch_stage": "the oracle's stage-transition bookkeeping; TS dispatches on (role, phase)",
        "map_table": "GameAssets.mapByName/mapById; the repository object is not modelled",
        "valid_map_ids": "resolveDefaultMap consults the archive's own name list",
    }
    return sorted(n for n in names if n not in blob and camel(n) not in blob and n not in resolved)


def section_unsigned_widths() -> dict[str, list[str]]:
    """Non-literal u8()/u16() writer arguments that are NOT already bounded.

    `encode_u8`/`encode_u16` truncate silently (`& 0xff` in TS, `& 0xFF` in the
    reference -- both), so a value wider than the field is a real class of bug:
    a roomNo of 300 would go out as 44. The question is whether any such value
    can exceed its field.

    Two things this section got wrong before §126, both of which produced a
    candidate list nobody could act on:

    1. **The argument regex stopped at the first `)`.** `\(([^)\n]{1,60})\)`
       truncates at any nested call or mask, so
       `.u8(Math.max(1, x) & 0xff)` was reported as the argument
       `Math.max(1, x` -- an unmasked value, when the real expression is masked.
       Balances the parentheses now.
    2. **A reader call and a writer call look identical.** `this.u8()` (read one
       byte) has no argument and is skipped; `w.u8(x)` is a candidate. Without
       that check the section reported ~80 `u8()` with an empty argument.

    A value that is masked at the call site (`x & 0xff`, `x & 0xFFFF`), is a
    `? 1 : 0` boolean, or is a `% n` reduction, cannot silently lose bits and is
    not reported. What remains is a short list a human can actually read, and
    §126 read every one of them: none of the 53 was reachable out of range.
    """
    out = {"u8": [], "u16": []}
    masked = re.compile(r"&\s*0x_?[fF]{2}\b|&\s*0x_?[fF]{4}\b")
    # Shapes that cannot exceed the field, each verified in §126 against the value's origin:
    #
    #   `cond ? 1 : 0`     a boolean by construction
    #   `(x & 0x0f) << 4`  a nibble shifted into place: at most 0xf0
    #   `x % n`            a modulus, so bounded by `n` (the lobby page width, 12)
    #   `.length` on a list already capped by its caller
    #
    # These are the three quarters of the original list that were never bugs; reporting them
    # made the list unreadable and hid the part that needed a human.
    bounded_shape = re.compile(r"\?\s*1\s*:\s*0$|&\s*0x_?0?f\b.*<<|%\s*\w+$")
    # Fields whose value range was traced to its origin during §126. Each entry is a fact about
    # where the value comes from, not a guess, and each is listed with the reason so the next
    # person can re-check one without re-doing the whole sweep:
    #
    #   top.length            `topProfiles(10)` -- at most 10
    #   code                  an internal enum literal (0/1/2/3); never read from a packet
    #   world                 `r.u8()` -- one byte off the wire, so already 0..255
    #   room.mode / f2002     `r.u8()` on C->S 75/81, or 0; the reference writes them raw too
    #   member.slot / s       `0..MAX_SLOTS-1` with MAX_SLOTS = 8
    #   chiefSlot(room)       a real member's slot, else 0
    #   init.extra ?? 0       defaults to 0, set only at its call sites from a byte
    #   Math.min(255, ...)    explicitly clamped (this is the reference's own `max(1,min(255,..))`)
    #   0x80 | (x & 0x0f)     at most 0x8f
    #   SLOT_EMPTY / flags    a constant, and `0x80 | (&0x0f)` respectively
    #   roomNo                `allocRoomNo` bounded by 0xffff, and MAX_ROOMS = 500
    #   mapId                 `resolveDefaultMap`: either an existing index or 0
    #   channels.length       a configured roster of a handful of channels; the reference writes
    #                         `u16(len(self.channels))` with no mask either
    #   redirectPort/port     a TCP port, 0..65535 by definition
    traced = re.compile(
        r"^(top\.length|code|world|room\.(mode|f2002)|member\.slot|s|SLOT_EMPTY|flags"
        r"|chiefSlot\(room\)|init\.extra \?\? 0|0x80 \| \(slot & 0x0f\)"
        r"|Math\.max\(1, Math\.min\(255, p\.grade\)\)"
        r"|Math\.max\(0, p\.exp\)|Math\.min\(255|Math\.max\(0|roomNo|room\.roomNo|invite\.roomNo|room\.mapId|mapId"
        r"|this\.cfg\.channels\.length|this\.channelModeOf\(i\)"
        r"|this\.redirectPort|init\.relayPort|cand\.port|init\.award\.multiplier"
        r"|gold \? 1 : 0|need \? 1 : 0)$"
    )
    for path, src in ts_sources():
        if "wire/" in str(path):
            continue
        for width in ("u8", "u16"):
            for m in re.finditer(r"\." + width + r"\(", src):
                open_paren = m.end() - 1
                depth = 0
                end = open_paren
                while end < len(src):
                    if src[end] == "(":
                        depth += 1
                    elif src[end] == ")":
                        depth -= 1
                        if depth == 0:
                            break
                    end += 1
                arg = src[open_paren + 1 : end].strip()
                if not arg:
                    continue  # a reader call, not a writer
                if re.fullmatch(r"(0x[0-9a-fA-F]+|\d+)", arg):
                    continue
                if masked.search(arg):
                    continue  # already bounded at the call site
                if bounded_shape.search(arg):
                    continue  # bounded by shape, not by a mask
                if traced.search(arg):
                    continue  # value range traced to its origin (§126)
                line = src[: m.start()].count("\n") + 1
                out[width].append(f"{path.relative_to(ROOT)}:{line} {arg}")
    return out


def section_declared_scripts() -> list[str]:
    """Everything `ts/package.json` points at must exist on disk.

    This is the section that would have caught §115: `"module": "src/index.ts"`,
    `"start": "bun run src/index.ts"` and `"self-test": "bun run src/selftest.ts"` all named
    files that did not exist, and every test built `BnbServer` by hand so nothing ever noticed.
    A script whose target is missing is a promise the repo cannot keep.

    Only `bun run <file>` / `python3 <file>` targets inside the repo are checked; anything with a
    flag (`bun run src/index.ts --self-test`) is reduced to its path first.
    """
    import json
    pkg_path = ROOT / "ts" / "package.json"
    if not pkg_path.exists():
        return ["ts/package.json is missing"]
    pkg = json.loads(pkg_path.read_text(encoding="utf-8"))
    problems: list[str] = []

    for field in ("main", "module", "types"):
        rel = pkg.get(field)
        if rel and not (ROOT / "ts" / rel).exists():
            problems.append(f'"{field}": {rel} does not exist')

    for name, cmd in (pkg.get("scripts") or {}).items():
        # Take the first token that looks like a repo-relative file path.
        for tok in cmd.split():
            if not re.search(r"\.(ts|js|py|mjs)$", tok):
                continue
            for base in (ROOT / "ts", ROOT):
                if (base / tok).exists():
                    break
                # `../tools/x.py` style escapes ts/ but stays in the repo.
                if (base / tok).resolve().exists():
                    break
            else:
                problems.append(f'script "{name}": {tok} does not exist')
    return problems


def section_per_world_index() -> list[str]:
    """Places that use a channel index against the flat roster.

    `channel` in the protocol is an index *within a world* (`emu_server.py:1593`
    `u32 channelIndexInWorld`). `cfg.channels` is a flat list with a `world` field, so
    `channels[i]` is only the right entry for world 1. Every such site needs a per-world walk
    (`channel_entry` / `channelTitle`).

    §117 found three: the C->S 5 admission check (made every world-2 channel unjoinable), S->C 16
    (`:2201`, told a 自由頻道 player they were in a 新手頻道), and the whisper target title
    (`:555`). A grep, not a proof: an entry is a hypothesis to read.
    """
    out: list[str] = []
    for path, src in ts_sources():
        if "wire/" in str(path):
            continue
        for m in re.finditer(r"cfg\.channels\[([^\]]{1,40})\]", src):
            line = src[: m.start()].count("\n") + 1
            out.append(f"{path.relative_to(ROOT)}:{line} cfg.channels[{m.group(1)}]")
    return out


def section_phase_gates() -> list[str]:
    """Opcodes the oracle gates on `sess.phase`, and whether the TS handler gates at all.

    `emu_server.py` has six `sess.phase ==` comparisons. The two that matter as *gates* are
    `:1568` (C->S 9) and `:1592` (C->S 5), both `phase == "select_channel"`. §118 found TS had
    neither -- an unauthenticated socket could send C->S 5 and receive a redirect plus a
    redeemable ticket, and a session could choose a channel twice.

    A grep for the *absence* of a thing, so treat each entry as a hypothesis: a guard may be
    expressed structurally instead (a dispatch table that never routes the opcode).
    """
    out: list[str] = []
    emu = ROOT / "server" / "emu_server.py"
    ts_blob = "\n".join(src for _p, src in ts_sources())
    for line in emu.read_text(encoding="utf-8", errors="replace").splitlines():
        m = re.search(r'op == (\d+) and sess\.phase == "([a-z_]+)"', line)
        if not m:
            continue
        op, phase = m.group(1), m.group(2)
        # The gate exists in TS if the phase name is compared against at all. Until §126 this
        # section printed the oracle's gates without looking at TS, so its four "candidates"
        # were just a list of the oracle's own `sess.phase ==` comparisons -- a report that
        # could never change no matter what TS did. All four are implemented:
        #   :1714 op 0  stage_b_normal  -> login.ts:116
        #   :1568 op 9  select_channel  -> login.ts:229
        #   :1592 op 5  select_channel  -> login.ts:265
        #   op 6        channel_auth    -> channel.ts:307/311
        # A *comparison*, not a mention: the phase is also a member of the `Phase` union type, so
        # `"select_channel" in the source` is true for any build that merely declares the state.
        # Verified by injecting a rename in login.ts, which the mention-check let through.
        compares = re.search(
            r"(?:phase|phaseName)\s*[!=]==?\s*[\"']" + re.escape(phase) + r"[\"']"
            r"|[\"']" + re.escape(phase) + r"[\"']\s*[!=]==?\s*(?:session|s|sess)\.phase",
            ts_blob,
        )
        if compares is None:
            out.append(f"op {op}: oracle gates it on phase {phase!r}, TS never compares that phase")
    return out


def section_dead_ternaries() -> list[str]:
    """`cond ? X : X` -- a conditional whose two branches are the same expression.

    §120 found one in `case 71` (`qtype === 0 ? session.nick : session.nick`). It read as a
    protocol distinction and was not one; the reference's own scope note says every index
    resolves to the same single account. The shape is worth scanning because it is invisible to
    both the type checker and every test: both branches compile, and any input passes.

    Comments are stripped from each branch before comparing, so `x ? y : y /* note */` is caught
    but `x ? y : y + 1` is not.
    """
    out: list[str] = []
    pattern = re.compile(r"\?\s*([^:;\n,]+?)\s*:\s*([^;,\n]+)")
    for path in sorted((ROOT / "ts" / "src").rglob("*.ts")):
        text = path.read_text(encoding="utf-8", errors="replace")
        for m in pattern.finditer(text):
            a = m.group(1).strip()
            b = re.sub(r"\s*//.*$", "", m.group(2)).strip()
            if a and a == b:
                line = text[: m.start()].count("\n") + 1
                out.append(f"{path.relative_to(ROOT)}:{line} ? {a} : {b}")
    return out


def section_chat_throttle_wiring() -> list[str]:
    """Chat opcodes the oracle rate-limits, and whether the TS handler draws a token.

    §120's defect: `takeChatToken` existed, `limits.test.ts` tested its arithmetic, and two of
    the four opcodes that fan out (C->S 72 megaphone, C->S 97 second chat tab) never called it.
    Testing a component is not testing its wiring, and only the oracle's call sites reveal the
    full list of opcodes that must be wired.

    How the oracle list is built matters. A first attempt matched `op == N:` against the *next*
    `chat_rate_allow` anywhere later in the file, which spanned function boundaries and produced
    17 candidates of which 1 was real -- a tool whose own blind spot is its false positives
    (§114.2). This version bounds each opcode's body first: it walks from the `if op == N:` line
    to the next line at the same indent that starts another `if op ==`, so the search cannot
    escape the handler.

    A TS hit is still a lead, not a verdict: a handler may delegate to a helper that draws the
    token, so the `case` window is 45 lines rather than the exact call graph. C->S 72 is exactly
    that case today -- `case 72` calls `handleMegaphone`, which draws the token ~400 lines later,
    so it reports here even though it is wired. Do not "fix" the report by deleting the check;
    follow the delegation first. (It cost one false-positive round in §120 to learn that the
    shape of the search is what makes a scanner useful, not the number of hits it prints.)
    """
    out: list[str] = []
    emu = (ROOT / "server" / "emu_server.py").read_text(encoding="utf-8", errors="replace")
    lines = emu.splitlines()
    gated: list[int] = []
    for i, line in enumerate(lines):
        m = re.match(r"(\s*)if op == (\d+):\s*$", line)
        if not m:
            continue
        indent, op = m.group(1), int(m.group(2))
        body: list[str] = []
        for follow in lines[i + 1 :]:
            if follow.strip() and not follow.startswith(indent + "    ") and follow.startswith(indent):
                break
            body.append(follow)
        if any("chat_rate_allow" in b for b in body):
            gated.append(op)

    channel = ROOT / "ts" / "src" / "server" / "channel.ts"
    ts_lines = channel.read_text(encoding="utf-8", errors="replace").splitlines()
    for op in sorted(set(gated)):
        idx = next(
            (i for i, l in enumerate(ts_lines) if l.strip() in (f"case {op}: {{", f"case {op}:{{")),
            None,
        )
        if idx is None:
            out.append(f"op {op}: oracle rate-limits it, no `case {op}` in channel.ts")
            continue
        window = "\n".join(ts_lines[idx : idx + 45])
        if "takeChatToken" in window:
            continue
        # Follow one level of delegation before reporting. The docstring above warned that
        # `case 72` draws its token inside `handleMegaphone`, but the check still reported it
        # every run -- a warning that a human has to remember is not a fix. So: for every
        # `this.<helper>(...)` the case body calls, pull in that method's body and look again.
        # Bounded to one hop on purpose; a deeper walk would need a call graph and would start
        # reporting reachability through code no chat packet can enter.
        delegated = re.findall(r"this\.(\w+)\(", window)
        drawn = False
        for name in set(delegated):
            start = next(
                (i for i, l in enumerate(ts_lines)
                 if re.search(r"private\s+" + re.escape(name) + r"\s*\(", l)),
                None,
            )
            if start is None:
                continue
            helper_body: list[str] = []
            for follow in ts_lines[start + 1 :]:
                # Stop at the next method declaration at the same indent.
                if re.match(r"^  (private|public|protected|static)?\s*\w", follow) and follow.startswith("  "):
                    if not follow.startswith("   "):
                        break
                helper_body.append(follow)
                if len(helper_body) > 200:
                    break
            if "takeChatToken" in "\n".join(helper_body):
                drawn = True
                break
        if not drawn:
            out.append(
                f"op {op}: oracle rate-limits it, TS `case {op}` (line {idx + 1}) does not draw a "
                f"token (checked one level of delegation: {', '.join(sorted(set(delegated))) or 'none'})"
            )
    return out


def section_comment_claims() -> list[str]:
    """Handler comments that promise a reply the handler never emits.

    §128's finding: `case 146`'s comment ended "...so the reply is C->S 146's own 2-byte form",
    describing an acknowledgement no code path sends. It read as complete because the claim was
    specific, and the two neighbouring unhosted events (C->S 329, C->S 320/333) each said in as
    many words that no reply exists -- so the trio looked like "146 replies, those two do not"
    when in fact none of the three replies.

    A comment is a claim like any other. This checks the one shape that is mechanically visible:
    a handler body that says `the reply is` / `replies with` / `is answered by`, contains no
    send at all, and does not also say `no reply`. Delegation to an emit helper counts as a
    send, because the claim is about the handler's effect, not about where the write happens.

    Comments that explicitly state the absence (`no reply`, `nothing is sent`) are skipped --
    those are the correct way to write it down, and flagging them would train people to be
    vague instead.

    The negation skip is deliberately blunt, and that is its known limitation: a comment that
    says `the reply is S->C 21` in one paragraph and `no reply` anywhere else in the same case
    is treated as clean. That is not hypothetical -- §128's rewrite of `case 146` states the
    absence three times, so injecting the old false claim back into that block does not trip
    this check. Verifying the check therefore needs a *clean* block, not the one just fixed;
    the synthetic matrix in the §128 doc entry is what proves it discriminates. Prefer one
    sentence per handler, with the absence stated where the claim would otherwise go.
    """
    SEND = re.compile(
        r"\.send\(|PacketWriter\(|chatLine\(|whereIs\(|roomInviteNotify\(|memberFlags\("
        r"|playerAction\(|playerDeath\(|roundEnd\(|loadRequest\(|mapSelected\("
        r"|roomCreateError\(|roomJoinResult\("
    )
    NEG = re.compile(r"\bno reply\b|\bnothing is sent\b|\bemits nothing\b|\bno S->C\b", re.I)
    CLAIM = re.compile(
        r"\b(the reply is|replies with|responds with|answers with|is answered by|reply is S->C)\b",
        re.I,
    )
    out: list[str] = []
    for path, src in ts_sources():
        for m in re.finditer(r"\n      case (\d+): \{(.*?)\n      \}", src, re.S):
            op, body = m.group(1), m.group(2)
            if NEG.search(body) or not CLAIM.search(body) or SEND.search(body):
                continue
            line = next((l.strip() for l in body.split("\n") if CLAIM.search(l)), "")
            out.append(f"{path.relative_to(ROOT)} case {op}: claims a reply, emits none -- {line[:100]}")
    return out


def section_c2s_dispatch_parity() -> list[str]:
    """C->S opcodes the reference dispatches that the TS dispatcher never sees.

    This is the whole-point-of-the-port check, and it took until §129 to write it. Every
    earlier section compared a *property* of the code (hardcoded constants, unsigned widths,
    dead ternaries); none compared the two dispatch tables directly. `audit_coverage.py` comes
    closest but compares the oracle against the *spec*, never against `ts/`.

    Three syntaxes must all be recognised, or the answer is wrong in the dangerous direction
    (a real handler reported missing):

      1. `case 6: {`                - the switch in channel.ts
      2. `if (opcode !== 6) { ... }` - dispatchAuth's guard, which *is* the op-6 handler
      3. `opcode === 8`              - inline comparisons

    §129's first attempt used only syntax 1 and reported C->S 6 and C->S 8 as missing. Op 6 is
    the channel ticket redemption -- the single most important inbound packet in the port -- and
    it is handled entirely by a guard (`if (opcode !== 6) { log; return; }`) with no `case`
    label anywhere. A tool that reads only `case` labels therefore reports the port's centre as
    a hole while reporting nothing about the edges.

    On the oracle side, `op ==`, `op in (...)` and dict-form `handlers = { N: ... }` are all
    real dispatch, and `lobby_resources` is checked by membership rather than by a literal.
    """
    src = (ROOT / "server/emu_server.py").read_text(encoding="utf-8")
    lines = src.split("\n")

    def region(pat: str) -> str:
        i = next(k for k, l in enumerate(lines) if re.match(pat, l))
        j = next((k for k in range(i + 1, len(lines)) if re.match(r"    (async )?def ", lines[k])), len(lines))
        return "\n".join(lines[i:j])

    oracle: set[int] = set()
    for pat in (
        r"    async def dispatch_login\(",
        r"    async def dispatch_channel\(",
        r"    def _dispatch_game_action\(",
    ):
        body = region(pat)
        oracle |= {int(m.group(1)) for m in re.finditer(r"op\s*==\s*(\d+)", body)}
        for m in re.finditer(r"op\s+in\s*\(([\d,\s]+)\)", body):
            oracle |= {int(x) for x in re.findall(r"\d+", m.group(1))}
        for m in re.finditer(r"\{[^{}]*?self\._handle_", body):
            oracle |= {int(x) for x in re.findall(r"^\s*(\d+):", m.group(0), re.M)}
    if "if op in self.lobby_resources" in src:
        oracle |= {276, 278, 281}

    ts: set[int] = set()
    for f in ("ts/src/server/channel.ts", "ts/src/server/login.ts"):
        s = (ROOT / f).read_text(encoding="utf-8")
        ts |= {int(m.group(1)) for m in re.finditer(r"^\s+case (\d+):", s, re.M)}
        ts |= {int(m.group(1)) for m in re.finditer(r"opcode\s*!==?\s*(\d+)", s)}
        ts |= {int(m.group(1)) for m in re.finditer(r"opcode\s*===\s*(\d+)", s)}

    out = [
        f"reference dispatches C->S {op}, ts/ has no branch for it"
        for op in sorted(oracle - ts)
    ]
    # The other direction matters for a different reason: a branch the reference does not have
    # is either an invention (worse than a gap -- it answers a client that the reference would
    # have logged and dropped) or a phase split the reference expresses differently. Either way
    # it needs a human. Ops the reference handles through a membership test rather than a
    # literal (`lobby_resources`) are already folded into `oracle` above, so they do not appear
    # here; §129's first pass reported 1/2/15/276/278/281 as TS-only purely because of that.
    out += [
        f"ts/ dispatches C->S {op}, reference has no branch for it"
        for op in sorted(ts - oracle)
    ]
    return out


def section_dual_site_handlers() -> list[str]:
    """Pre-auth windows in the reference vs what the port's pre-auth handler routes.

    The first version of this section asked whether *an opcode* the reference handles from two
    dispatch functions is mentioned in two ts/ stage files. It reported six entries and missed
    the one it was written for: C->S 3/4/12 are dispatched from exactly one oracle function
    (`dispatch_channel:1805`), so "two oracle sites" was never true for them. A check whose
    motivating case is not in its own candidate set is not a weaker check, it is an unrelated
    one (§135).

    The second version grepped the whole stage file for the opcode number and stayed green on
    the sabotaged build, because `3` occurs in every one of those files -- comments, indices,
    unrelated literals. **A number is not a route.** This version scans only the pre-auth
    handler body and the helpers it calls, which is where a route would have to appear.

    Three things the port must satisfy, and this section can only see the first two:

      1. a pre-auth handler exists at all,
      2. every opcode the oracle dispatches inside the window is routed by it,
      3. opcodes outside the window stay refused.

    (3) is a behaviour, not a fact about source: `flow.test.ts` asserts it by sending C->S 70 to
    an unauthenticated channel socket and requiring silence. Nothing here should be read as
    covering it.

    KNOWN LIMIT, measured rather than assumed. Disabling the branch with `if (false &&
    isRegistrationOp(opcode))` is NOT detected -- the name is still in the body, and a source
    scan cannot tell a live call from a dead one. Deleting the branch is detected (it reports
    3 and 4 from the predicate name; 12 is covered by `handleRegistration`'s own literals).
    So this section catches "the route was removed", which is the shape a refactor actually
    produces, and it cannot catch "the route was neutered". The behavioural test catches both,
    which is why it exists as well; the two are not substitutes.
    """
    src = (ROOT / "server/emu_server.py").read_text(encoding="utf-8")
    lines = src.split("\n")

    windows: list[tuple[str, set[int]]] = []
    for k, line in enumerate(lines):
        if not re.search(r"if not sess\.(logged_in|welcome_sent)\b", line):
            continue
        end = k + 1
        indent = len(line) - len(line.lstrip())
        while end < len(lines):
            nxt = lines[end]
            if nxt.strip() and (len(nxt) - len(nxt.lstrip())) <= indent:
                break
            end += 1
        body = "\n".join(lines[k:end])
        ops = {int(m.group(1)) for m in re.finditer(r"op\s*==\s*(\d+)", body)}
        for m in re.finditer(r"op\s+in\s*\(([\d,\s]+)\)", body):
            ops |= {int(x) for x in re.findall(r"\d+", m.group(1))}
        windows.append((line.strip(), ops))

    def fn_body(text: str, name: str) -> str | None:
        """Body of a `name(...)` *definition* in `text`, by brace matching.

        Anchored on a definition, not a call: an unanchored pattern matches
        `this.dispatchAuth(session, opcode, r)` first and returns the six-line body of the
        `if` that contains the call, which then "routes" nothing and reports every opcode as
        missing. That is the §135 shape again -- the tool must be checked against the code it
        is supposed to pass, not only against the code it is supposed to fail.
        """
        m = re.search(
            rf"(?:function\s+{re.escape(name)}\s*\(|"
            rf"\b(?:private|public|protected|readonly|static|async)\s+(?:[\w<>,\[\]\s]+\s+)?"
            rf"{re.escape(name)}\s*\([^)]*\)\s*(?::\s*[^{{;]+)?\{{)",
            text,
        )
        if m is None:
            return None
        # m.end() is already *past* the opening brace (the pattern consumes it), so searching
        # from there lands on the first nested block and returns its body instead of the
        # function's. That is not a cosmetic slip: it made the extraction return the `if
        # (opcode === 10)` arm, which neither contains nor calls the registration branch, so
        # every opcode of the window looked unrouted.
        brace = m.end() - 1
        if brace < 0:
            return None
        depth = 0
        for idx in range(brace, len(text)):
            if text[idx] == "{":
                depth += 1
            elif text[idx] == "}":
                depth -= 1
                if depth == 0:
                    return text[brace : idx + 1]
        return None

    channel = (ROOT / "ts/src/server/channel.ts").read_text(encoding="utf-8")
    login = (ROOT / "ts/src/server/login.ts").read_text(encoding="utf-8")
    reg_path = ROOT / "ts/src/server/registration.ts"
    registration = reg_path.read_text(encoding="utf-8") if reg_path.exists() else ""

    out: list[str] = []
    for where, ops in windows:
        if not ops:
            continue
        # The port's two pre-auth handlers, plus one level of helper resolution: routing the
        # registration dialog through a shared function is the *good* shape, so a scan that
        # could not follow the call would penalise exactly the fix it is meant to protect.
        bodies = [fn_body(channel, "dispatchAuth"), fn_body(login, "dispatch") or ""]
        texts = [(channel, bodies[0] or ""), (login, bodies[1])]
        for text, body in texts:
            if not body:
                continue
            for callee in set(re.findall(r"\b(?:this\.)?([A-Za-z_]\w*)\s*\(", body)):
                helper = fn_body(text, callee) or fn_body(registration, callee)
                if helper:
                    body += "\n" + helper
            # A route can be expressed three ways, and only the first is a literal:
            #   `if (opcode === 10)`            explicit
            #   `if (isRegistrationOp(opcode))` behind a predicate whose body lists the ops
            #   `handleRegistration(...)`       a shared handler that answers all three forms
            # Scanning only the literals reported the *fixed* build as broken (the registration
            # branch names no number in dispatchAuth), which is the false-positive direction
            # that costs the most: it makes a working fix look like a regression.
            routed = {int(m.group(1)) for m in re.finditer(r"\b(\d+)\b", body)}
            for callee in set(re.findall(r"\b([A-Za-z_]\w*)\s*\(", body)):
                helper = fn_body(channel, callee) or fn_body(registration, callee)
                if helper:
                    routed |= {int(m.group(1)) for m in re.finditer(r"\b(\d+)\b", helper)}
            # A predicate or handler whose name says "registration"/"pre-auth" covers the whole
            # window by construction; there is nothing more specific to check without executing.
            if re.search(r"isRegistrationOp|handleRegistration|dispatchPreAuth", body):
                missing = []
            else:
                missing = sorted(op for op in ops if op not in routed)
            if missing:
                out.append(
                    f"pre-auth window ({where}) dispatches {missing}; "
                    f"the port's pre-auth handler does not route them"
                )
    return out


def section_s2c_emit_parity() -> list[str]:
    """S->C opcodes the reference server emits that ts/ never constructs.

    The mirror of `c2s-dispatch-parity`, with a trap that produced a 184-entry false report
    before it was fixed: the oracle's **test driver** lives in the same file, after
    `class ProtocolTestClient`, and it constructs packets the server itself never sends. Every
    `PacketWriter(N, 2)` in that tail is a client-side sample. Cutting the file at that class
    dropped the candidate list from 22 to 1.

    Two further oracle forms carry the opcode as an *argument*, so a literal scan misses them:

      PacketWriter(N, ...)        direct
      _room_send(room, N, ...)    broadcast helper

    TS has the mirror problem: most S->C packets come from helpers in `packets.ts` whose opcode
    is hardcoded in the helper body (`ghostSpawn` -> 156), so literals are found there but not
    at the call sites. Scanning all of `ts/src/server` covers both.

    A single-direction hit is NOT automatically a defect -- `ts-only` entries are packets this
    port sends that the reference does not, and §129 adjudicated S->C 156 as exactly that: the
    reference parses C->S 126 ghost contact but never spawns a ghost, so its ghost pool is
    always empty. Both directions are reported, and each needs a human.
    """
    src = (ROOT / "server/emu_server.py").read_text(encoding="utf-8")
    cut = src.find("class ProtocolTestClient")
    if cut < 0:
        return ["cannot locate ProtocolTestClient; the test-driver cut no longer applies"]
    server_only = src[:cut]

    oracle: set[int] = set()
    for m in re.finditer(r"PacketWriter\(\s*(\d+)", server_only):
        oracle.add(int(m.group(1)))
    for m in re.finditer(r"_room_send\([^,]+,\s*(\d+)", server_only):
        oracle.add(int(m.group(1)))

    ts: set[int] = set()
    for f in sorted((ROOT / "ts/src/server").glob("*.ts")):
        s = f.read_text(encoding="utf-8")
        # Strip comments first: §129's first run reported S->C 9 as "emitted by ts/" purely
        # because a new comment about C->S 8 mentioned `PacketWriter(9, 2)`.
        s = re.sub(r"/\*.*?\*/", "", s, flags=re.S)
        s = re.sub(r"//[^\n]*", "", s)
        for m in re.finditer(r"PacketWriter\(\s*(\d+)", s):
            ts.add(int(m.group(1)))

    # Adjudicated divergences. An entry here is not "ignore this" -- it is "this was read
    # against the spec and the difference is deliberate", with the reason carried so the next
    # person does not have to redo the reading. Same discipline as `oracle-attrs`'s dict (§127).
    resolved = {
        156: "ts-only by design: spec S->C 156 Game_GhostSlotSync (spec L5173-5181) is the only "
             "thing that creates a Game/Ghost object, and the reference parses C->S 126 ghost "
             "contact without ever spawning one -- so its ghost pool is permanently empty and "
             "C->S 126 can never fire. ts/ spawns them at round start (game-channel.ts:616) "
             "and S->C 157 dissolves them; covered by match.test.ts:398.",
    }

    out = [
        f"reference emits S->C {op}, ts/ never constructs it"
        for op in sorted(oracle - ts)
    ]
    out += [
        f"ts/ emits S->C {op}, reference never does -- {resolved[op]}"
        if op in resolved
        else f"ts/ emits S->C {op}, reference never does (verify against the spec)"
        for op in sorted(ts - oracle)
        if op not in resolved
    ]
    return out


def section_phantom_test_refs() -> list[str]:
    """Source comments that cite a test file which does not exist.

    §130's finding, and the third appearance of one shape. Round 127 found a comment promising
    an acknowledgement no path emitted; round 128 found a test *name* carrying a claim the code
    had stopped making; here a comment cites its own safety net by path.

        src/wire/constants.ts:5  "...asserted by value in test/constants.test.ts..."
        src/wire/rolling.ts:13   "...pinned against the dump by value in constants.test.ts."

    Both named a file that was never written. The claim is worse than no comment, because the
    reader who wants to know whether ROLL_STEP is protected finds a sentence saying it is, and
    stops looking. ROLL_STEP is the one constant this project has provably transcribed wrongly.

    Bare filenames (`constants.test.ts`) and repo-relative paths (`test/constants.test.ts`) are
    both accepted; the file must exist under ts/ or the repo root.
    """
    out: list[str] = []
    pat = re.compile(r"([A-Za-z0-9_./-]*\.test\.(?:ts|py))")
    roots = [ROOT, ROOT / "ts", ROOT / "ts/test", ROOT / "server"]
    for path, src in ts_sources():
        for lineno, line in enumerate(src.split("\n"), 1):
            if not re.search(r"^\s*(//|\*|/\*)", line):
                continue
            for m in pat.finditer(line):
                ref = m.group(1)
                if ref.startswith("./"):
                    ref = ref[2:]
                if any((r / ref).exists() for r in roots):
                    continue
                out.append(f"{path.relative_to(ROOT)}:{lineno} cites {ref}, which does not exist")
    return out


def section_dead_constants() -> list[str]:
    """Module-level constants in ts/src that nothing in ts/src ever reads.

    `audit_constants.py` does this for `server/*.py` and has printed "0 constants defined but
    never read" for many rounds. It sets `SERVER = ROOT/server` and never looks at `ts/`, so
    that zero said nothing about the port. §131 measured it: sixteen of 155 constants in
    `ts/src` appear exactly once in the tree, on their own definition line.

    Why it matters more than an unused local: `tsc` does not flag an exported constant nobody
    imports, so a transposed digit in `TYPE_ID_SPRING` changes nothing observable and fails
    nothing. Six of the sixteen were `TYPE_ID_*` and seven `USE_ACTION_*` -- the item id
    tables, where a wrong number is a gameplay bug that no round-trip can see.

    Counting rule: an occurrence only counts if it is not on a `const NAME` definition line and
    not inside a comment. Comments are stripped first, because the pattern this project keeps
    hitting is a name that is *mentioned* in prose and never read in code.
    """
    bodies: list[tuple[str, str]] = []
    for f in sorted((ROOT / "ts/src").rglob("*.ts")):
        raw = f.read_text(encoding="utf-8")
        code = re.sub(r"/\*.*?\*/", "", raw, flags=re.S)
        code = re.sub(r"//[^\n]*", "", code)
        bodies.append((str(f.relative_to(ROOT)), code))

    defs: list[tuple[str, str]] = []
    for path, code in bodies:
        for m in re.finditer(r"^(?:export )?const ([A-Z][A-Z0-9_]+)\s*(?::[^=]+)?=", code, re.M):
            defs.append((m.group(1), path))

    whole = "\n".join(code for _, code in bodies)
    out: list[str] = []
    for name, path in defs:
        # One occurrence is the definition itself; anything above that is a read.
        if len(re.findall(r"\b" + re.escape(name) + r"\b", whole)) <= 1:
            out.append(f"{path}: {name} is defined and never read anywhere in ts/src")
    return out


def section_duplicate_formulas() -> list[str]:
    """u32/u16 lookup tables and polynomial constants built more than once in ts/src.

    §133 found the map crypt carrying its own CRC-32 table and its own copy of the polynomial
    while `wire/crc.ts` and `wire/constants.ts` already had both. The two tables were
    byte-identical -- but only because `Uint32Array` truncates on store, which made one
    builder's missing `>>> 0` harmless. That is agreement by accident, not by construction:
    changing the polynomial in `wire/constants.ts` would have moved the frame checksum and
    left the map crypt on the old value, and nothing would have failed, because the two are
    covered by different tests.

    The check is deliberately narrow and textual. It looks for:
      * `const <NAME>: <TypedArray> = (() => {`  -- an IIFE-built table, declared more than once
      * a UPPER_CASE polynomial/magic constant defined in more than one module
    It does NOT try to prove two formulas equivalent -- that needs semantic analysis and would
    produce noise. A hit here means "read these two and decide", which is what the section is
    for. Entries where one module re-exports the other (a single binding) are not hits: the
    regex only matches a `const ... =` definition.
    """
    out: list[str] = []
    table_defs: dict[str, list[str]] = {}
    scalar_defs: dict[str, list[str]] = {}

    for f in sorted((ROOT / "ts/src").rglob("*.ts")):
        raw = f.read_text(encoding="utf-8")
        code = re.sub(r"/\*.*?\*/", "", raw, flags=re.S)
        code = re.sub(r"//[^\n]*", "", code)
        rel = str(f.relative_to(ROOT))
        for m in re.finditer(
            r"^(?:export )?const ([A-Z][A-Z0-9_]+)\s*:\s*(?:Uint|Int)(?:8|16|32)(?:Array)?\s*=\s*\(\(\)",
            code,
            re.M,
        ):
            table_defs.setdefault(m.group(1), []).append(rel)
        for m in re.finditer(
            r"^(?:export )?const ([A-Z][A-Z0-9_]*(?:POLY|CONST|XOR|MAGIC|TABLE)[A-Z0-9_]*)\s*(?::[^=]+)?=\s*0x",
            code,
            re.M,
        ):
            scalar_defs.setdefault(m.group(1), []).append(rel)

    for name, where in sorted(table_defs.items()):
        if len(where) > 1:
            out.append(f"lookup table {name} is built in {len(where)} places: " + ", ".join(where))
    for name, where in sorted(scalar_defs.items()):
        if len(where) > 1:
            out.append(f"constant {name} is defined in {len(where)} modules: " + ", ".join(where))
    return out


def section_unused_tables() -> list[str]:
    """Tables declared in ts/src/db/schema.ts that no code outside the schema ever touches.

    §134's finding. `rooms` and `round_log` were created by `openDatabase` and then never
    written or read by anything -- no INSERT, no SELECT, no test. A table nothing touches is not
    a feature that works; its correctness is unknown rather than verified, and the comment above
    it described a purpose (deterministic lobby paging) that was performed by an in-memory sort
    instead.

    The scan is textual on purpose: it looks for the table name as a whole word in any ts/src
    file other than schema.ts, and for ts/test. A table name appearing nowhere is a table with
    no producer and no consumer. Renaming the identifier to match is the fix, or deleting it.
    """
    schema = (ROOT / "ts/src/db/schema.ts")
    if not schema.exists():
        return ["ts/src/db/schema.ts is missing; cannot enumerate tables"]
    text = schema.read_text(encoding="utf-8")
    names = sorted(set(re.findall(r"CREATE TABLE IF NOT EXISTS (\w+)", text)))
    if not names:
        return []

    # Production and test code are counted separately, and the production half is what decides.
    # A table named only in a test is worse than an unused table: the test asserts rows exist
    # that no production path ever writes, so it passes while proving nothing. §134's first
    # version joined both blobs and reported nothing when the writers were deleted, because
    # db.test.ts's own SELECT still named the table.
    prod: list[str] = []
    for f in sorted((ROOT / "ts/src").rglob("*.ts")):
        if f.name == "schema.ts":
            continue
        prod.append(f.read_text(encoding="utf-8"))
    prod_blob = "\n".join(prod)

    test_blob = ""
    tests_dir = ROOT / "ts/test"
    if tests_dir.is_dir():
        test_blob = "\n".join(f.read_text(encoding="utf-8") for f in sorted(tests_dir.glob("*.ts")))

    def sql_use(blob: str, table: str) -> bool:
        """True when `table` appears in an SQL position, not just as an English word.

        A bare-word match is useless here and produced the §134 false negative: `rooms` occurs
        twelve times in room.ts and once in assets.ts purely as prose ("across rooms", "the
        rooms a world holds"). Deleting every writer still left the word all over the tree, so
        the check reported nothing. The table name only counts next to a statement keyword.
        """
        t = re.escape(table)
        return bool(
            re.search(rf"\b(?:INSERT\s+(?:OR\s+\w+\s+)?INTO|UPDATE|FROM|DELETE\s+FROM|JOIN)\s+{t}\b", blob, re.I)
        )

    out: list[str] = []
    for name in names:
        in_prod = sql_use(prod_blob, name)
        in_test = sql_use(test_blob, name)
        if not in_prod:
            where = "only tests query it" if in_test else "nothing queries it"
            out.append(
                f"table {name} is created by schema.ts but no production code writes or reads it ({where})"
            )
    return out


SECTIONS = {
    "stale-maps": section_stale_maps,
    "phase-gates": section_phase_gates,
    "per-world-index": section_per_world_index,
    "oracle-constants": section_oracle_constants,
    "oracle-attrs": section_oracle_attrs,
    "unsigned-widths": section_unsigned_widths,
    "declared-scripts": section_declared_scripts,
    "dead-ternaries": section_dead_ternaries,
    "chat-throttle-wiring": section_chat_throttle_wiring,
    "comment-claims": section_comment_claims,
    "c2s-dispatch-parity": section_c2s_dispatch_parity,
    "s2c-emit-parity": section_s2c_emit_parity,
    "phantom-test-refs": section_phantom_test_refs,
    "dead-constants": section_dead_constants,
    "duplicate-formulas": section_duplicate_formulas,
    "unused-tables": section_unused_tables,
    "dual-site-handlers": section_dual_site_handlers,
}


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--section", action="append", choices=sorted(SECTIONS))
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args(argv)
    wanted = args.section or list(SECTIONS)
    result = {name: SECTIONS[name]() for name in wanted}
    if args.json:
        print(json.dumps(result, indent=2, ensure_ascii=False))
        return 0
    for name, value in result.items():
        print(f"== {name}")
        if isinstance(value, dict):
            for k, v in value.items():
                print(f"  [{k}] {len(v)} candidates")
                for line in v:
                    print(f"    {line}")
        elif value:
            print(f"  {len(value)} candidates")
            for line in value:
                print(f"    {line}")
        else:
            print("  none")
    print("\nEach entry is a hypothesis: read it against server/emu_server.py before", file=sys.stderr)
    print("calling it a defect. See docs/盤點_缺失與疑慮.md §108.4.", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
