/**
 * Bomb blast resolution.
 *
 * This is the single most load-bearing piece of game logic: what a bomb kills, which boxes
 * it breaks, and which bombs it detonates in a chain. Four distinct blast shapes exist, and
 * they do *not* share a rule set:
 *
 *   * cross / line (shape 0 / 1) walk outward one cell at a time with `sub_4E3198`, which
 *     respects the ground static layer *and* per-tile directional passability. They stop at
 *     the first object-layer blocker and mark it as `hit` (value 2) so it can lose HP.
 *   * solid square (`+368`) and outer ring (shape 2) evaluate each cell directly with
 *     `sub_4E3E83`: no ray, so **no shadowing** -- a wall inside the square does not protect
 *     what is behind it within the square. The ring also omits the centre cell.
 *
 * Two ordering rules matter for correctness rather than cosmetics:
 *   * chained bombs expand *before* any box loses HP (`sub_4E6AB4` processes `visited == 2`
 *     last). Applying damage during expansion would let a box shield a bomb behind it.
 *   * `visited` values are sticky: once a cell is `2` (blocker) it never becomes `1`, but a
 *     cell that is already `1` stays `1` when a later bomb merely passes through it.
 *
 * Cells are `(row, col)`. Directions are 0=L, 1=U, 2=R, 3=D -- the client's numbering, so
 * `dir ^ 2` is the opposite side.
 */

/** `(drow, dcol)` per client direction: 0=Left, 1=Up, 2=Right, 3=Down. */
export const GAME_DIRS: ReadonlyArray<readonly [number, number]> = [
  [0, -1],
  [-1, 0],
  [0, 1],
  [1, 0],
];

export type Cell = readonly [number, number];
/** Cell key. Identical to the map layer's so sets can be shared without conversion. */
export const cellKey = (row: number, col: number): string => `${row},${col}`;
export const parseCellKey = (key: string): Cell => {
  const i = key.indexOf(',');
  return [Number(key.slice(0, i)), Number(key.slice(i + 1))];
};

/** A 4-direction passability mask, ordered left, up, right, down. */
export type DirMask = readonly [boolean, boolean, boolean, boolean];
export const ALL_DIRS: DirMask = [true, true, true, true];

/** The part of a map this module needs; keeps it free of the full `MapData` dependency. */
export interface BlastMap {
  readonly width: number;
  readonly height: number;
  /** +114996 (sub_4567F0): ground hard blocks plus object kind 1. Blocks ray stepping. */
  readonly staticCells: ReadonlySet<string>;
  /** +98616 (sub_4E293E): object kind 1 plus unbroken boxes. What a ray stops at. */
  readonly objectStaticCells: ReadonlySet<string>;
}

export interface BlastTileDirections {
  /** sub_45E8E0: `d[3]`, gating flame rays. Only meaningful for directional passable tiles. */
  readonly blastDirs: DirMask;
  /** sub_45E7FC: `d[1]`, gating player walking. */
  readonly walkDirs?: DirMask;
  /** sub_45E86E: `d[2]`, gating bomb sliding and throwing. */
  readonly slideDirs?: DirMask;
  readonly directional: boolean;
}

export interface BlastBomb {
  readonly bombKey: number;
  readonly row: number;
  readonly col: number;
  readonly power: number;
  /** CGOBomb+380: 0 = cross, 1 = single line, 2 = outer square ring, 3 = solid square. */
  readonly shape?: number;
  /** CGOBomb+384: used when `shape === 1` (0=L, 1=U, 2=R, 3=D). */
  readonly lineDir?: number;
  /** CGOBomb+368: `(2p+1) x (2p+1)` solid square. */
  readonly solidSquare?: boolean;
  /** CGOBomb+388: outer ring radius when `shape === 2`. */
  readonly ringPower?: number;
}

export interface BlastResult {
  /** cell -> 1 (flame) or 2 (blocker hit). */
  readonly visited: ReadonlyMap<string, number>;
  /** Every bomb ignited this wave, in `sub_4E61E3` processing order. */
  readonly ignitedKeys: readonly number[];
}

export const flameCells = (r: BlastResult): Set<string> => {
  const out = new Set<string>();
  for (const [k, v] of r.visited) if (v === 1) out.add(k);
  return out;
};

export const hitBlockerCells = (r: BlastResult): Set<string> => {
  const out = new Set<string>();
  for (const [k, v] of r.visited) if (v === 2) out.add(k);
  return out;
};

export interface StepContext {
  readonly map: BlastMap;
  /** Passable tiles by cell, for directional gating. Omit to disable direction checks. */
  readonly passable?: ReadonlyMap<string, BlastTileDirections>;
  readonly mask?: 'blast' | 'slide' | 'walk';
}

function dirsOf(tile: BlastTileDirections, mask: 'blast' | 'slide' | 'walk'): DirMask {
  // sub_45E8E0 / sub_45E86E / sub_45E7FC read three different dword slots of the same passable
  // tile: `d[3]` flames, `d[2]` bomb sliding, `d[1]` player walking. Collapsing the last two to
  // "all open" silently let a bomb slide through a Line01 one-way tile and let a player walk
  // through tiles whose whole purpose is to restrict that direction.
  if (mask === 'blast') return tile.blastDirs;
  if (mask === 'slide') return tile.slideDirs ?? ALL_DIRS;
  return tile.walkDirs ?? ALL_DIRS;
}

/**
 * sub_4E3198: one grid step respecting the ground static layer and passable directions.
 *
 * Leaving a directional tile requires the mask to pass on `direction`; entering one from that
 * direction requires the mask to pass on `direction ^ 2` (the opposing side). Checking only
 * one of the two makes one-way tiles two-way.
 */
export function canStep(
  row: number,
  col: number,
  direction: number,
  ctx: StepContext,
): Cell | null {
  if (direction < 0 || direction > 3) return null;
  if (ctx.map.staticCells.has(cellKey(row, col))) return null;

  const mask = ctx.mask ?? 'blast';
  if (ctx.passable !== undefined) {
    const cur = ctx.passable.get(cellKey(row, col));
    if (cur !== undefined && cur.directional && !dirsOf(cur, mask)[direction]) return null;
  }

  const [dr, dc] = GAME_DIRS[direction]!;
  const nr = row + dr;
  const nc = col + dc;
  if (nr < 0 || nr >= ctx.map.height || nc < 0 || nc >= ctx.map.width) return null;
  if (ctx.map.staticCells.has(cellKey(nr, nc))) return null;

  if (ctx.passable !== undefined) {
    const nxt = ctx.passable.get(cellKey(nr, nc));
    if (nxt !== undefined && nxt.directional && !dirsOf(nxt, mask)[direction ^ 2]) return null;
  }
  return [nr, nc];
}

/**
 * sub_4E6AB4 + sub_4E61E3 + sub_4E3CBE + sub_4E3E83 on an immutable snapshot.
 *
 * `otherBombs` is keyed by cell so a ray that reaches a bomb cell can chain it. The caller
 * passes only *other* bombs; `seeds` are the ones exploding now.
 */
export function computeBlast(
  seeds: readonly BlastBomb[],
  otherBombs: ReadonlyMap<string, BlastBomb>,
  map: BlastMap,
  passable?: ReadonlyMap<string, BlastTileDirections>,
): BlastResult {
  const solid = map.objectStaticCells;
  const staticSolid = map.staticCells;
  const ctx: StepContext = { map, passable: passable, mask: 'blast' };

  const visited = new Map<string, number>();
  const seen = new Set<number>();
  const order: number[] = [];
  const queue: BlastBomb[] = [];

  const enqueue = (b: BlastBomb | undefined): void => {
    if (b === undefined || seen.has(b.bombKey)) return;
    seen.add(b.bombKey);
    order.push(b.bombKey);
    queue.push(b);
  };

  /** sub_4E3E83: direct cell evaluation, used by solid square and outer ring only. */
  const hitAreaCell = (row: number, col: number): void => {
    const k = cellKey(row, col);
    if (visited.get(k) === 2) return;
    if (solid.has(k)) {
      visited.set(k, 2);
    } else if (visited.get(k) !== 1) {
      visited.set(k, 1);
      enqueue(otherBombs.get(k));
    }
  };

  for (const b of seeds) enqueue(b);

  while (queue.length > 0) {
    const b = queue.shift()!;
    const power = Math.max(0, b.power);
    const cMax = Math.min(map.width - 1, b.col + power);
    const rMax = Math.min(map.height - 1, b.row + power);

    if (b.solidSquare === true) {
      for (let cc = Math.max(0, b.col - power); cc <= cMax; cc++) {
        for (let rr = Math.max(0, b.row - power); rr <= rMax; rr++) hitAreaCell(rr, cc);
      }
      continue;
    }

    if (b.shape === 2) {
      const rp = b.ringPower ?? 0;
      if (rp <= 0) continue;
      const cMin = Math.max(0, b.col - rp);
      const cMaxR = Math.min(map.width - 1, b.col + rp);
      const rMin = Math.max(0, b.row - rp);
      const rMaxR = Math.min(map.height - 1, b.row + rp);
      if (cMin <= cMaxR) {
        for (let cc = cMin; cc <= cMaxR; cc++) {
          if (rMin >= 0) hitAreaCell(rMin, cc);
          if (rMaxR !== rMin && rMaxR < map.height) hitAreaCell(rMaxR, cc);
        }
      }
      if (rMin + 1 <= rMaxR - 1) {
        for (let rr = rMin + 1; rr < rMaxR; rr++) {
          hitAreaCell(rr, cMin);
          if (cMaxR !== cMin) hitAreaCell(rr, cMaxR);
        }
      }
      continue;
    }

    // Cross / line: the centre cell, then each ray.
    const centerKey = cellKey(b.row, b.col);
    if (b.row >= 0 && b.row < map.height && b.col >= 0 && b.col < map.width && !visited.has(centerKey)) {
      visited.set(centerKey, 1);
      enqueue(otherBombs.get(centerKey));
    }
    const dirs = b.shape === 1 ? [(b.lineDir ?? 0) & 3] : [0, 1, 2, 3];
    for (const d of dirs) {
      let rr = b.row;
      let cc = b.col;
      for (let step = 0; step < power; step++) {
        const next = canStep(rr, cc, d, ctx);
        if (next === null) {
          // The ray was stopped: decide whether the *wall it hit* should take damage.
          const [dr, dc] = GAME_DIRS[d]!;
          const wr = rr + dr;
          const wc = cc + dc;
          const cur = passable?.get(cellKey(rr, cc));
          const curOk = cur === undefined || !cur.directional || cur.blastDirs[d]!;
          const wallKey = cellKey(wr, wc);
          if (
            curOk &&
            !staticSolid.has(cellKey(rr, cc)) &&
            solid.has(wallKey) &&
            wr >= 0 &&
            wr < map.height &&
            wc >= 0 &&
            wc < map.width &&
            visited.get(wallKey) !== 1
          ) {
            if (!visited.has(wallKey)) visited.set(wallKey, 2);
          }
          break;
        }
        const nk = cellKey(next[0], next[1]);
        if (visited.get(nk) === 2) break;
        if (solid.has(nk)) {
          visited.set(nk, 2);
          break;
        }
        if (visited.get(nk) !== 1) {
          visited.set(nk, 1);
          enqueue(otherBombs.get(nk));
        }
        rr = next[0];
        cc = next[1];
      }
    }
  }

  return { visited, ignitedKeys: order };
}
