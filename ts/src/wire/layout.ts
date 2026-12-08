/**
 * Frame layouts for the four packet modes, on both the "normal" and "connect" channels.
 *
 * Read out of sub_695E20 (build) / sub_6963B0 (parse) for normal, and
 * sub_6969F0 / sub_696F60 for connect. The two channels differ only in the opcode
 * width (2 bytes normal, 1 byte connect) and therefore in where the length prefix sits.
 *
 *   normal:  [chk u8][gap u8][len][body ...][trailer]
 *   connect: [chk u8]      [len][body ...][trailer]
 */

export interface FrameLayout {
  /** Offset of the length field from the start of the frame. */
  readonly lenOff: number;
  /** Width of the length field: 2 bytes for modes 0-2, 4 for mode 3. */
  readonly lenSize: number;
  /** Offset where the (encrypted) body begins. */
  readonly bodyOff: number;
  /** Trailer width: 0 (mode 0), 4 (mode 1 CRC-32), 1 (modes 2-3 CRC-8). */
  readonly trailerSize: number;
}

export const NORMAL_LAYOUTS: Readonly<Record<number, FrameLayout>> = {
  0: { lenOff: 2, lenSize: 2, bodyOff: 4, trailerSize: 0 },
  1: { lenOff: 2, lenSize: 2, bodyOff: 4, trailerSize: 4 },
  2: { lenOff: 2, lenSize: 2, bodyOff: 4, trailerSize: 1 },
  3: { lenOff: 2, lenSize: 4, bodyOff: 6, trailerSize: 1 },
};

export const CONNECT_LAYOUTS: Readonly<Record<number, FrameLayout>> = {
  0: { lenOff: 1, lenSize: 2, bodyOff: 3, trailerSize: 0 },
  1: { lenOff: 1, lenSize: 2, bodyOff: 3, trailerSize: 4 },
  2: { lenOff: 1, lenSize: 2, bodyOff: 3, trailerSize: 1 },
  3: { lenOff: 1, lenSize: 4, bodyOff: 5, trailerSize: 1 },
};

export function overhead(lay: FrameLayout): number {
  return lay.bodyOff + lay.trailerSize;
}

export function layoutFor(mode: number, isConnect: boolean): FrameLayout {
  const table = isConnect ? CONNECT_LAYOUTS : NORMAL_LAYOUTS;
  const lay = table[mode];
  if (lay === undefined) throw new RangeError(`invalid packet mode ${mode}`);
  return lay;
}

/** Opcode width: 1 byte on connect-mode channels, 2 on normal ones. */
export function opcodeBytes(isConnect: boolean): number {
  return isConnect ? 1 : 2;
}
