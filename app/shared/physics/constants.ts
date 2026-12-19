/**
 * Core BnB TW 22 Game Constants
 * Strictly reverse-engineered from CA.exe and verified against bnb_sim.py / CA.exe.c
 */

export const MAP_COLS = 15;
export const MAP_ROWS = 13;
export const TOTAL_CELLS = MAP_COLS * MAP_ROWS; // 195
export const TILE_SIZE = 40; // 40px per tile

export const VIEWPORT_WIDTH = 800;
export const VIEWPORT_HEIGHT = 600;
export const GAME_CANVAS_OFFSET_X = 20;
export const GAME_CANVAS_OFFSET_Y = 40;

export const TICK_RATE = 50; // 50 Hz = 20ms per tick
export const TICK_INTERVAL_MS = 20;

// Direction Enum: 0=Left, 1=Up, 2=Right, 3=Down (sub_44FB05 / dword_91D7BC)
export enum Direction {
  Left = 0,
  Up = 1,
  Right = 2,
  Down = 3,
}

// (dcol, drow) indexed by client direction
export const DIR_OFFSET: ReadonlyArray<{ dcol: number; drow: number }> = [
  { dcol: -1, drow: 0 }, // 0: Left
  { dcol: 0, drow: -1 }, // 1: Up
  { dcol: 1, drow: 0 },  // 2: Right
  { dcol: 0, drow: 1 },  // 3: Down
];

// Opposite direction: dir ^ 2
export function oppositeDirection(dir: Direction): Direction {
  return (dir ^ 2) as Direction;
}

// MSVC LCG constants (sub_586B82 / sub_58605B / sub_585B7F)
export const LCG_MUL = 214013;
export const LCG_ADD = 2531011;
export const DROP_TABLE_SIZE = 0x7fff; // 32768
export const NO_DROP = 0xff;
export const MAX_PREASSIGNED_INST = 125;

export const BOMB_FUSE_TICKS = 150; // 3.0 seconds at 50Hz
export const BOMB_FUSE_FALLBACK_TICKS = 175; // 3.5 seconds server fallback

// Player states (sub_4503B5)
export enum BomberState {
  Idle = 0,
  TrappedBubble = 1,
  Popping = 2,
  DeadGhost = 3,
  WalkLeft = 4,
  WalkUp = 5,
  WalkRight = 6,
  WalkDown = 7,
  Pushing = 8,
  Win = 12,
  Lose = 16,
  RidingWalk = 20,
  InvulnerableBlink = 24, // 33 ticks
  HitByFlame = 25,
}

export interface CellCoord {
  col: number;
  row: number;
}

export interface PixelCoord {
  x: number;
  y: number;
}

/** Convert cell coordinate to top-left pixel */
export function cellToPixel(col: number, row: number): PixelCoord {
  return {
    x: col * TILE_SIZE,
    y: row * TILE_SIZE + 39, // Bottom aligned
  };
}

/** Convert player anchor pixel to cell coordinate (sub_4460BB / sub_449C1D) */
export function playerPixelToCell(px: number, py: number): CellCoord {
  return {
    col: Math.floor((px + 20) / TILE_SIZE),
    row: Math.floor((py - 15) / TILE_SIZE),
  };
}

/** Flatten (col, row) to 1D index (Row-Major: stride = 15) */
export function cellToIndex(col: number, row: number): number {
  return row * MAP_COLS + col;
}

/** Check if cell coordinate is within map bounds */
export function isWithinBounds(col: number, row: number): boolean {
  return col >= 0 && col < MAP_COLS && row >= 0 && row < MAP_ROWS;
}
