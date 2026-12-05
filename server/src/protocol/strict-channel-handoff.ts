import type { AccountModel } from "../models/types.ts";
import type { SessionTokenRecord, WorldState } from "../models/world-state.ts";
import type { FullChannelHandoff } from "./channel-handoff.ts";

/** Server-side experimental limit, not a reverse-engineered client constant. */
export const STRICT_HANDOFF_TTL_MS = 120_000;

/**
 * Validate and synchronously consume one complete S2C 4 token batch.
 * The scope is only C2S 6: other server entry points are not secured here.
 * Rejections do not create accounts, attach sessions, or consume any token.
 */
export function consumeStrictChannelHandoff(
  world: WorldState, handoff: FullChannelHandoff, nowMs = Date.now(),
): { accounts: AccountModel[]; channelId: number } | null {
  const entries = handoff.accounts;
  if (entries.length < 1 || entries.length > 2 || new Set(entries.map((entry) => entry.uid)).size !== entries.length) return null;
  const uids = entries.map((entry) => entry.uid);
  const accounts: AccountModel[] = [];
  const records: SessionTokenRecord[] = [];
  for (const entry of entries) {
    const account = world.db.getAccountByNickname(entry.nickname);
    if (!account || account.uid !== entry.uid || account.bannedUntil > Math.floor(nowMs / 1000)) return null;
    const record = world.verifySessionToken(account.loginId, entry.key);
    if (!record || record.uid !== account.uid || record.issuingSessionId === null || record.batchId === null ||
      !record.batchUids || record.batchUids.length !== uids.length ||
      record.batchUids.some((uid, i) => uid !== uids[i]) ||
      !Number.isFinite(record.issuedAtMs) || record.issuedAtMs > nowMs || nowMs - record.issuedAtMs >= STRICT_HANDOFF_TTL_MS) return null;
    accounts.push(account);
    records.push(record);
  }
  const first = records[0]!;
  if (!records.every((record) => record.batchId === first.batchId &&
    record.issuingSessionId === first.issuingSessionId && record.targetChannelId === first.targetChannelId) ||
    !world.config.channels.some((channel) => channel.id === first.targetChannelId)) return null;

  // There is no await between validation and deletion. A failed validation
  // never consumes a partial 2P batch; a successful batch cannot be replayed.
  for (const record of records) world.authTokensByLoginId.delete(record.loginId.toLowerCase());
  return { accounts, channelId: first.targetChannelId };
}
