/**
 * Corner Sliding & Collision Detection Algorithm
 * Direct TypeScript port of sub_44D146 / sub_44EF3A / sub_44ED88
 */

import { Direction, TILE_SIZE, MAP_COLS, MAP_ROWS, isWithinBounds } from "./constants";

export interface CollisionGrid {
  /** Returns true if cell at (col, row) is solid (hard wall, unbroken box, live bomb) */
  isSolid(col: number, row: number, ignoreBombSlot?: number): boolean;
}

export interface MoveResult {
  x: number;
  y: number;
  actualDir: Direction;
  moved: boolean;
  aligned: boolean;
}

/**
 * Attempt to move a player character in a given direction,
 * applying the authentic 14px..26px corner-sliding alignment.
 * 
 * @param px Player anchor X (pixel)
 * @param py Player anchor Y (pixel)
 * @param dir Desired direction (0=Left, 1=Up, 2=Right, 3=Down)
 * @param speed Movement speed in pixels
 * @param grid Collision checker
 */
export function movePlayerWithCornerSlide(
  px: number,
  py: number,
  dir: Direction,
  speed: number,
  grid: CollisionGrid
): MoveResult {
  let newX = px;
  let newY = py;
  let actualDir = dir;
  let moved = false;
  let aligned = false;

  const currentCellCol = Math.floor((px + 20) / TILE_SIZE);
  const currentCellRow = Math.floor((py - 15) / TILE_SIZE);

  switch (dir) {
    case Direction.Up: {
      const targetRow = Math.floor((py - 15 - speed) / TILE_SIZE);
      const colOffset = (px + 20) % TILE_SIZE;

      // Check if current or target col is blocked
      const isTargetBlocked = grid.isSolid(currentCellCol, targetRow);
      if (!isTargetBlocked) {
        newY = py - speed;
        moved = true;
      } else {
        // Corner sliding threshold: 14px .. 26px
        if (colOffset < 14) {
          // Slide Left if left tile is free
          const leftCol = currentCellCol - 1;
          if (leftCol >= 0 && !grid.isSolid(leftCol, targetRow) && !grid.isSolid(leftCol, currentCellRow)) {
            newX = px - Math.min(speed, colOffset);
            aligned = true;
            moved = true;
          }
        } else if (colOffset > 26) {
          // Slide Right if right tile is free
          const rightCol = currentCellCol + 1;
          if (rightCol < MAP_COLS && !grid.isSolid(rightCol, targetRow) && !grid.isSolid(rightCol, currentCellRow)) {
            newX = px + Math.min(speed, TILE_SIZE - colOffset);
            aligned = true;
            moved = true;
          }
        }
      }
      break;
    }

    case Direction.Down: {
      const targetRow = Math.floor((py - 15 + speed + 39) / TILE_SIZE);
      const colOffset = (px + 20) % TILE_SIZE;

      const isTargetBlocked = grid.isSolid(currentCellCol, targetRow);
      if (!isTargetBlocked) {
        newY = py + speed;
        moved = true;
      } else {
        if (colOffset < 14) {
          const leftCol = currentCellCol - 1;
          if (leftCol >= 0 && !grid.isSolid(leftCol, targetRow) && !grid.isSolid(leftCol, currentCellRow)) {
            newX = px - Math.min(speed, colOffset);
            aligned = true;
            moved = true;
          }
        } else if (colOffset > 26) {
          const rightCol = currentCellCol + 1;
          if (rightCol < MAP_COLS && !grid.isSolid(rightCol, targetRow) && !grid.isSolid(rightCol, currentCellRow)) {
            newX = px + Math.min(speed, TILE_SIZE - colOffset);
            aligned = true;
            moved = true;
          }
        }
      }
      break;
    }

    case Direction.Left: {
      const targetCol = Math.floor((px + 20 - speed) / TILE_SIZE);
      const rowOffset = (py + 25) % TILE_SIZE;

      const isTargetBlocked = grid.isSolid(targetCol, currentCellRow);
      if (!isTargetBlocked) {
        newX = px - speed;
        moved = true;
      } else {
        if (rowOffset < 14) {
          const upRow = currentCellRow - 1;
          if (upRow >= 0 && !grid.isSolid(targetCol, upRow) && !grid.isSolid(currentCellCol, upRow)) {
            newY = py - Math.min(speed, rowOffset);
            aligned = true;
            moved = true;
          }
        } else if (rowOffset > 26) {
          const downRow = currentCellRow + 1;
          if (downRow < MAP_ROWS && !grid.isSolid(targetCol, downRow) && !grid.isSolid(currentCellCol, downRow)) {
            newY = py + Math.min(speed, TILE_SIZE - rowOffset);
            aligned = true;
            moved = true;
          }
        }
      }
      break;
    }

    case Direction.Right: {
      const targetCol = Math.floor((px + 20 + speed + 39) / TILE_SIZE);
      const rowOffset = (py + 25) % TILE_SIZE;

      const isTargetBlocked = grid.isSolid(targetCol, currentCellRow);
      if (!isTargetBlocked) {
        newX = px + speed;
        moved = true;
      } else {
        if (rowOffset < 14) {
          const upRow = currentCellRow - 1;
          if (upRow >= 0 && !grid.isSolid(targetCol, upRow) && !grid.isSolid(currentCellCol, upRow)) {
            newY = py - Math.min(speed, rowOffset);
            aligned = true;
            moved = true;
          }
        } else if (rowOffset > 26) {
          const downRow = currentCellRow + 1;
          if (downRow < MAP_ROWS && !grid.isSolid(targetCol, downRow) && !grid.isSolid(currentCellCol, downRow)) {
            newY = py + Math.min(speed, TILE_SIZE - rowOffset);
            aligned = true;
            moved = true;
          }
        }
      }
      break;
    }
  }

  // Constrain inside arena
  newX = Math.max(0, Math.min(newX, (MAP_COLS - 1) * TILE_SIZE));
  newY = Math.max(15, Math.min(newY, (MAP_ROWS - 1) * TILE_SIZE + 15));

  return {
    x: newX,
    y: newY,
    actualDir,
    moved,
    aligned,
  };
}
