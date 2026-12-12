/**
 * The new-user registration dialog: C->S 3 / 4 / 12 -> S->C 5 / 6.
 *
 * One function because the reference dispatches the same three opcodes from **two** stages, and
 * the port only ever implemented one of them:
 *
 *   login stage    `login.ts` handles 3/4/12 behind `select_channel`.
 *   channel stage  `emu_server.py:1805` handles them again inside dispatch_channel, *before*
 *                  `assert sess.logged_in` -- i.e. on a freshly accepted channel socket that
 *                  has not passed C->S 6 yet.
 *
 * The second window is the one a real client uses for "create account" from the server-select
 * screen, and TS left it in `dispatchAuth`'s catch-all (`channel op N before C->S 6 auth;
 * ignored`), so the dialog blocked forever there -- the §88 defect, still open on the second
 * of its two dispatch sites. The shapes are identical, so they share this file rather than
 * keeping two copies that can drift.
 *
 * Semantics, verified against `_handle_registration` (`emu_server.py:4919`) and the oracle's own
 * test (`test_emu_server.py:2176`):
 *
 *   C->S 3  NewUser_CheckId        str accountId [, u8]     -> S->C 5 (0 free, 2 fail)
 *   C->S 4  NewUser_RegisterSubmit 5 x str + u8             -> S->C 6 (0 ok, 2 fail)
 *   C->S 12 Login_RegisterAccount  u8 1 + 5 x str + 2 x u32 -> S->C 6
 *
 * Only the first string is used as the account; later fields may contain private data. C->S 3
 * must **not** create the
 * account (an abandoned "is this name free?" query would reserve it) -- see `ensureAccount`.
 */
import { PacketWriter } from '../wire/packet.ts';
import type { PacketReader } from '../wire/packet.ts';
import { S2C_MODE } from './session.ts';
import type { Session } from './session.ts';

/** True when this opcode is one of the three registration forms. */
export function isRegistrationOp(opcode: number): boolean {
  return opcode === 3 || opcode === 4 || opcode === 12;
}

export interface RegistrationContext {
  readonly session: Session;
  readonly opcode: number;
  /** Reserve the account row; called for 4/12 only, never for the C->S 3 availability check. */
  readonly ensureAccount?: (account: string) => void;
  readonly log?: (msg: string) => void;
}

/**
 * Consume one registration form and answer it.
 *
 * Caller must have checked `isRegistrationOp` first; the reply opcode is derived here (5 for
 * the check, 6 for the two submits) so a caller cannot pair them wrongly.
 */
export function handleRegistration(ctx: RegistrationContext, r: PacketReader): void {
  const { session, opcode } = ctx;
  const replyOp = opcode === 3 ? 5 : 6;
  let account = '';
  try {
    if (opcode === 3) {
      if (r.remaining > 0) account = r.string().trim().slice(0, 32);
    } else {
      if (opcode === 12 && r.remaining > 0) r.u8(); // leading 1
      for (let i = 0; i < 5; i++) {
        if (r.remaining === 0) break;
        const field = r.string();
        // Only the first field is an account. Later fields can contain private information.
        if (i === 0) account = field.trim().slice(0, 32);
      }
    }
  } catch {
    // An underflow inside a field is a failure the dialog understands (2), not a dropped packet.
    // Ending exactly between fields is still accepted for legacy simulator compatibility.
    session.send(new PacketWriter(replyOp, S2C_MODE).u8(2));
    return;
  }
  const clean = [...account].filter((c) => c >= ' ' && c < '\x7f').join('').slice(0, 32);
  if (clean === '') {
    ctx.log?.(`[${session.peer}] C->S ${opcode} registration rejected: empty/invalid account`);
    session.send(new PacketWriter(replyOp, S2C_MODE).u8(2));
    return;
  }
  if (opcode !== 3) {
    try {
      if (ctx.ensureAccount === undefined) throw new Error('registration persistence provider missing');
      ctx.ensureAccount(clean);
    } catch (error) {
      ctx.log?.(`[${session.peer}] C->S ${opcode} registration persistence failed: ${String(error)}`);
      session.send(new PacketWriter(replyOp, S2C_MODE).u8(2));
      return;
    }
  }
  ctx.log?.(`[${session.peer}] C->S ${opcode} registration acct=${JSON.stringify(clean)} code=0`);
  session.send(new PacketWriter(replyOp, S2C_MODE).u8(0));
}
