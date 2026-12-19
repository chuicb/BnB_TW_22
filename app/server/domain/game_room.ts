/**
 * Game Room Domain Model & State Machine
 * Deterministic Simulation Engine on Server
 */

import { CellCoord, MAP_COLS, MAP_ROWS, cellToIndex, Direction } from "../../shared/physics/constants";
import { MsvcLcg } from "../../shared/physics/lcg";
import { computeBlastWave, BombEntity, BoxEntity, BlastResult, cellKey } from "../../shared/physics/blast";
import { BOMBER_ATTRIBUTES, BomberAttr, getBomberAttr } from "../../shared/physics/character";

export interface PlayerSession {
  slot: number;
  userId: number;
  nickname: string;
  charId: number;
  x: number;
  y: number;
  dir: Direction;
  speed: number;
  bombsMax: number;
  bombsPlaced: number;
  power: number;
  alive: boolean;
  trapped: boolean;
  team: number;
  ws?: any;
}

export class GameRoom {
  public readonly id: number;
  public readonly mapId: number;
  public readonly mapName: string;
  public readonly seed: number;
  public readonly lcg: MsvcLcg;

  public players: Map<number, PlayerSession> = new Map();
  public hardWalls: Set<string> = new Set();
  public boxes: Map<string, BoxEntity> = new Map();
  public liveBombs: Map<number, BombEntity> = new Map();
  public itemsOnGround: Map<string, { instId: number; typeId: number }> = new Map();

  private bombIdCounter: number = 1;
  public started: boolean = false;
  public ended: boolean = false;

  constructor(id: number, mapId: number = 298, mapName: string = "Village00", seed?: number) {
    this.id = id;
    this.mapId = mapId;
    this.mapName = mapName;
    this.seed = seed ?? (Math.random() * 0xffffffff) >>> 0;
    this.lcg = new MsvcLcg(this.seed);

    this.initDefaultMap();
  }

  private initDefaultMap(): void {
    // Generate standard Village00 layout: 15 cols x 13 rows
    for (let r = 0; r < MAP_ROWS; r++) {
      for (let c = 0; c < MAP_COLS; c++) {
        // Outer boundaries
        if (r === 0 || r === MAP_ROWS - 1 || c === 0 || c === MAP_COLS - 1) {
          this.hardWalls.add(cellKey(c, r));
          continue;
        }

        // Internal pillar grid (every even row & col)
        if (r % 2 === 0 && c % 2 === 0) {
          this.hardWalls.add(cellKey(c, r));
          continue;
        }

        // Keep 4 corners clear for player spawns
        const isCorner =
          (r <= 2 && c <= 2) ||
          (r <= 2 && c >= MAP_COLS - 3) ||
          (r >= MAP_ROWS - 3 && c <= 2) ||
          (r >= MAP_ROWS - 3 && c >= MAP_COLS - 3);

        if (!isCorner) {
          // Deterministic box placement using LCG
          if (this.lcg.nextInt(100) < 65) {
            const key = cellKey(c, r);
            const dropRoll = this.lcg.nextInt(100);
            const typeId = dropRoll < 50 ? this.lcg.nextInt(5) : 0xff; // 0..4 common items
            this.boxes.set(key, {
              col: c,
              row: r,
              hp: 1,
              movable: this.lcg.nextInt(100) < 20, // 20% movable
              objKey: cellToIndex(c, r),
              instId: this.boxes.size + 1,
              typeId: typeId,
            });
          }
        }
      }
    }
  }

  public addPlayer(slot: number, userId: number, nickname: string, charId: number = 0): PlayerSession {
    const attr = getBomberAttr(charId);
    // Spawn positions in corners
    const spawnX = slot % 2 === 0 ? 40 : (MAP_COLS - 2) * 40;
    const spawnY = slot < 2 ? 40 + 39 : (MAP_ROWS - 2) * 40 + 39;

    const p: PlayerSession = {
      slot,
      userId,
      nickname,
      charId,
      x: spawnX,
      y: spawnY,
      dir: Direction.Down,
      speed: attr.initSpeed,
      bombsMax: attr.initBombs,
      bombsPlaced: 0,
      power: attr.initPower,
      alive: true,
      trapped: false,
      team: slot % 2,
    };
    this.players.set(slot, p);
    return p;
  }

  public placeBomb(slot: number, col: number, row: number): BombEntity | null {
    const player = this.players.get(slot);
    if (!player || !player.alive || player.trapped) return null;
    if (player.bombsPlaced >= player.bombsMax) return null;

    const key = cellKey(col, row);
    if (this.hardWalls.has(key)) return null;
    const box = this.boxes.get(key);
    if (box && box.hp > 0) return null;

    for (const b of this.liveBombs.values()) {
      if (b.col === col && b.row === row) return null;
    }

    const bombId = this.bombIdCounter++;
    const bomb: BombEntity = {
      id: bombId,
      col,
      row,
      power: player.power,
      slot,
    };

    this.liveBombs.set(bombId, bomb);
    player.bombsPlaced++;
    return bomb;
  }

  public triggerExplosion(bombId: number): BlastResult | null {
    const bomb = this.liveBombs.get(bombId);
    if (!bomb) return null;

    const allBombs = Array.from(this.liveBombs.values());
    const result = computeBlastWave(bomb, allBombs, this.hardWalls, this.boxes);

    // Remove exploded bombs & reclaim bomb quota
    for (const b of result.explodedBombs) {
      this.liveBombs.delete(b.id);
      const owner = this.players.get(b.slot);
      if (owner) {
        owner.bombsPlaced = Math.max(0, owner.bombsPlaced - 1);
      }
    }

    // Place drops on ground
    for (const drop of result.droppedItems) {
      this.itemsOnGround.set(cellKey(drop.col, drop.row), {
        instId: drop.instId,
        typeId: drop.typeId,
      });
    }

    return result;
  }

  public isSolid(col: number, row: number): boolean {
    const key = cellKey(col, row);
    if (this.hardWalls.has(key)) return true;
    const box = this.boxes.get(key);
    if (box && box.hp > 0) return true;
    for (const b of this.liveBombs.values()) {
      if (b.col === col && b.row === row) return true;
    }
    return false;
  }
}
