/**
 * Bot AI Controller for Single Player Practice & Testing
 * Simulates intelligent BnB player decision-making:
 * - Wandering & Item Gathering
 * - Danger Avoidance (escapes bomb blast radius)
 * - Strategic Bomb Placement near breakable boxes
 */

import { GameRoom, PlayerSession } from "./domain/game_room";
import { Direction, MAP_COLS, MAP_ROWS } from "../shared/physics/constants";
import { movePlayerWithCornerSlide } from "../shared/physics/movement";
import { MessageType } from "../shared/protocol/messages";

export class BotController {
  private room: GameRoom;
  private botSlot: number;
  private server: any;
  private tickTimer: any = null;
  private nextBombTick: number = 0;
  private currentDir: Direction = Direction.Down;
  private dirChangeCooldown: number = 0;

  constructor(room: GameRoom, botSlot: number, server: any) {
    this.room = room;
    this.botSlot = botSlot;
    this.server = server;
  }

  public start(): void {
    if (this.tickTimer) return;
    // 20Hz logic loop for Bot decisions
    this.tickTimer = setInterval(() => this.tick(), 50);
  }

  public stop(): void {
    if (this.tickTimer) {
      clearInterval(this.tickTimer);
      this.tickTimer = null;
    }
  }

  private tick(): void {
    const bot = this.room.players.get(this.botSlot);
    if (!bot || !bot.alive || bot.trapped) return;

    const col = Math.floor((bot.x + 20) / 40);
    const row = Math.floor((bot.y - 15) / 40);

    // 1. Check if standing in danger zone (bomb blast radius)
    const inDanger = this.isCellInDanger(col, row);

    if (inDanger) {
      // Find escape direction
      const safeDir = this.findSafeDirection(col, row);
      if (safeDir !== null) {
        this.currentDir = safeDir;
      }
    } else {
      // 2. Normal behavior: check if adjacent to breakable box and place bomb
      const now = Date.now();
      if (now > this.nextBombTick && bot.bombsPlaced < bot.bombsMax) {
        if (this.isAdjacentToBox(col, row)) {
          const bomb = this.room.placeBomb(bot.slot, col, row);
          if (bomb) {
            this.nextBombTick = now + 4000; // 4 second cooldown
            this.server.publish(`room_${this.room.id}`, JSON.stringify({
              type: MessageType.PlaceBomb,
              bombId: bomb.id,
              col: bomb.col,
              row: bomb.row,
              power: bomb.power,
              slot: bomb.slot,
            }));

            // Schedule explosion after 3s
            setTimeout(() => {
              const blast = this.room.triggerExplosion(bomb.id);
              if (blast) {
                // Check player / bot damage
                for (const p of this.room.players.values()) {
                  if (p.alive && !p.trapped) {
                    const pCol = Math.floor((p.x + 20) / 40);
                    const pRow = Math.floor((p.y - 15) / 40);
                    if (blast.flameCells.has(`${pCol},${pRow}`)) {
                      p.trapped = true;
                      this.server.publish(`room_${this.room.id}`, JSON.stringify({
                        type: MessageType.PlayerStateChange,
                        slot: p.slot,
                        state: 1,
                      }));
                      setTimeout(() => {
                        if (p.trapped && p.alive) {
                          p.alive = false;
                          p.trapped = false;
                          this.server.publish(`room_${this.room.id}`, JSON.stringify({
                            type: MessageType.PlayerStateChange,
                            slot: p.slot,
                            state: 2,
                          }));
                        }
                      }, 4000);
                    }
                  }
                }

                this.server.publish(`room_${this.room.id}`, JSON.stringify({
                  type: MessageType.BombExploded,
                  bombId: bomb.id,
                  flameCells: Array.from(blast.flameCells).map(k => {
                    const [c, r] = k.split(",").map(Number);
                    return { col: c, row: r };
                  }),
                  destroyedBoxes: blast.destroyedBoxes,
                  droppedItems: blast.droppedItems,
                }));
              }
            }, 3000);
          }
        }
      }

      // Random wandering or pursuing items
      if (this.dirChangeCooldown <= 0) {
        const dirs = [Direction.Left, Direction.Up, Direction.Right, Direction.Down];
        const validDirs = dirs.filter(d => this.canMoveInDir(col, row, d));
        if (validDirs.length > 0) {
          this.currentDir = validDirs[Math.floor(Math.random() * validDirs.length)];
        }
        this.dirChangeCooldown = Math.floor(Math.random() * 20) + 10;
      } else {
        this.dirChangeCooldown--;
      }
    }

    // Apply movement with corner-sliding physics
    const moved = movePlayerWithCornerSlide(
      bot.x,
      bot.y,
      this.currentDir,
      bot.speed,
      (c, r) => this.room.isSolid(c, r)
    );

    if (moved.x !== bot.x || moved.y !== bot.y) {
      bot.x = moved.x;
      bot.y = moved.y;
      bot.dir = this.currentDir;

      // Broadcast bot movement
      this.server.publish(`room_${this.room.id}`, JSON.stringify({
        type: MessageType.PlayerMove,
        slot: bot.slot,
        x: bot.x,
        y: bot.y,
        dir: bot.dir,
        state: 4 + bot.dir,
      }));

      // Item pickup check
      const newCol = Math.floor((bot.x + 20) / 40);
      const newRow = Math.floor((bot.y - 15) / 40);
      const itemKey = `${newCol},${newRow}`;
      if (this.room.itemsOnGround.has(itemKey)) {
        this.room.itemsOnGround.delete(itemKey);
        this.server.publish(`room_${this.room.id}`, JSON.stringify({
          type: MessageType.ItemPickup,
          slot: bot.slot,
          col: newCol,
          row: newRow,
          typeId: 0,
        }));
      }
    } else {
      // Hit an obstruction, force change direction
      this.dirChangeCooldown = 0;
    }
  }

  private isCellInDanger(col: number, row: number): boolean {
    for (const b of this.room.liveBombs.values()) {
      if (b.col === col && Math.abs(b.row - row) <= b.power) return true;
      if (b.row === row && Math.abs(b.col - col) <= b.power) return true;
    }
    return false;
  }

  private findSafeDirection(col: number, row: number): Direction | null {
    const deltas = [
      { dir: Direction.Left, c: col - 1, r: row },
      { dir: Direction.Right, c: col + 1, r: row },
      { dir: Direction.Up, c: col, r: row - 1 },
      { dir: Direction.Down, c: col, r: row + 1 },
    ];

    for (const d of deltas) {
      if (!this.room.isSolid(d.c, d.r) && !this.isCellInDanger(d.c, d.r)) {
        return d.dir;
      }
    }
    return null;
  }

  private isAdjacentToBox(col: number, row: number): boolean {
    const adj = [
      `${col - 1},${row}`,
      `${col + 1},${row}`,
      `${col},${row - 1}`,
      `${col},${row + 1}`,
    ];
    for (const k of adj) {
      const b = this.room.boxes.get(k);
      if (b && b.hp > 0) return true;
    }
    return false;
  }

  private canMoveInDir(col: number, row: number, dir: Direction): boolean {
    let targetC = col;
    let targetR = row;
    if (dir === Direction.Left) targetC--;
    if (dir === Direction.Right) targetC++;
    if (dir === Direction.Up) targetR--;
    if (dir === Direction.Down) targetR++;

    if (targetC < 0 || targetC >= MAP_COLS || targetR < 0 || targetR >= MAP_ROWS) return false;
    return !this.room.isSolid(targetC, targetR);
  }
}
