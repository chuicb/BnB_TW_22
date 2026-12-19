/**
 * Deterministic Delayed Blast & Chain Explosion Calculator
 * TypeScript port of sub_4E6AB4 / sub_4E61E3 & bnb_sim.py
 */

import { CellCoord, DIR_OFFSET, isWithinBounds, Direction } from "./constants";

export interface BombEntity {
  id: number;
  col: number;
  row: number;
  power: number;
  slot: number;
  pierce?: boolean;
}

export interface BoxEntity {
  col: number;
  row: number;
  hp: number;
  movable: boolean;
  objKey: number;
  instId?: number;
  typeId?: number;
}

export interface BlastResult {
  /** Cells covered by flame (visited = 1) */
  flameCells: Set<string>;
  /** Bombs ignited in this chain */
  explodedBombs: BombEntity[];
  /** Boxes hit and damaged by this blast wave (visited = 2) */
  damagedBoxes: CellCoord[];
  /** Boxes completely destroyed (hp <= 0) */
  destroyedBoxes: CellCoord[];
  /** Item drop locations from destroyed boxes */
  droppedItems: Array<{ col: number; row: number; instId: number; typeId: number }>;
}

export function cellKey(col: number, row: number): string {
  return `${col},${row}`;
}

export function parseCellKey(key: string): CellCoord {
  const [col, row] = key.split(",").map(Number);
  return { col, row };
}

/**
 * Computes deterministic blast wave with single-snapshot delayed blocker mechanics.
 * 
 * @param initialBomb The bomb that triggered the blast
 * @param allLiveBombs All currently placed bombs on the board
 * @param hardWalls Static indestructible walls
 * @param boxes Current state of boxes
 */
export function computeBlastWave(
  initialBomb: BombEntity,
  allLiveBombs: BombEntity[],
  hardWalls: Set<string>,
  boxes: Map<string, BoxEntity>
): BlastResult {
  const explodedBombs: BombEntity[] = [];
  const bombQueue: BombEntity[] = [initialBomb];
  const processedBombIds = new Set<number>([initialBomb.id]);

  const flameCells = new Set<string>();
  const blockerHitCells = new Set<string>();

  // Snapshot static blockers: hard walls + unbroken boxes
  const snapshotBlockers = new Set<string>(hardWalls);
  for (const [key, box] of boxes.entries()) {
    if (box.hp > 0) {
      snapshotBlockers.add(key);
    }
  }

  // Live bombs lookup by cell key
  const bombMap = new Map<string, BombEntity>();
  for (const b of allLiveBombs) {
    bombMap.set(cellKey(b.col, b.row), b);
  }

  // Chain explosion queue expansion
  while (bombQueue.length > 0) {
    const bomb = bombQueue.shift()!;
    explodedBombs.push(bomb);

    const originKey = cellKey(bomb.col, bomb.row);
    flameCells.add(originKey);

    // Expand in 4 cardinal directions
    for (let d = 0; d < 4; d++) {
      const { dcol, drow } = DIR_OFFSET[d];

      for (let step = 1; step <= bomb.power; step++) {
        const curCol = bomb.col + dcol * step;
        const curRow = bomb.row + drow * step;

        if (!isWithinBounds(curCol, curRow)) {
          break; // Hit arena edge
        }

        const curKey = cellKey(curCol, curRow);

        // Check if cell is an obstacle in snapshot
        if (snapshotBlockers.has(curKey)) {
          blockerHitCells.add(curKey);
          flameCells.add(curKey); // Cell takes flame damage / burns
          if (!bomb.pierce) {
            break; // Stop ray at blocker (visited = 2)
          }
        }

        // Ray passes through (visited = 1)
        flameCells.add(curKey);

        // Chain ignite any bomb on this cell
        const chainedBomb = bombMap.get(curKey);
        if (chainedBomb && !processedBombIds.has(chainedBomb.id)) {
          processedBombIds.add(chainedBomb.id);
          bombQueue.push(chainedBomb);
        }
      }
    }
  }

  // Delayed resolution on hit boxes (each box takes 1 damage per blast wave)
  const damagedBoxes: CellCoord[] = [];
  const destroyedBoxes: CellCoord[] = [];
  const droppedItems: Array<{ col: number; row: number; instId: number; typeId: number }> = [];

  for (const key of blockerHitCells) {
    const box = boxes.get(key);
    if (box && box.hp > 0) {
      damagedBoxes.push({ col: box.col, row: box.row });
      box.hp -= 1;

      if (box.hp <= 0) {
        destroyedBoxes.push({ col: box.col, row: box.row });
        if (box.instId !== undefined && box.typeId !== undefined && box.typeId !== 0xff) {
          droppedItems.push({
            col: box.col,
            row: box.row,
            instId: box.instId,
            typeId: box.typeId,
          });
        }
      }
    }
  }

  return {
    flameCells,
    explodedBombs,
    damagedBoxes,
    destroyedBoxes,
    droppedItems,
  };
}

/**
 * Predict sliding bomb destination (sub_4425CF / sub_4428F7)
 */
export function predictSlideDestination(
  startCol: number,
  startRow: number,
  dir: Direction,
  isBlocked: (col: number, row: number) => boolean
): CellCoord {
  const { dcol, drow } = DIR_OFFSET[dir];
  let curCol = startCol;
  let curRow = startRow;

  while (true) {
    const nextCol = curCol + dcol;
    const nextRow = curRow + drow;

    if (!isWithinBounds(nextCol, nextRow) || isBlocked(nextCol, nextRow)) {
      break;
    }

    curCol = nextCol;
    curRow = nextRow;
  }

  return { col: curCol, row: curRow };
}
