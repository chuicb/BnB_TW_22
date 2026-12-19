import { test, expect } from "bun:test";
import { MsvcLcg } from "./shared/physics/lcg";
import { computeBlastWave, BombEntity, BoxEntity } from "./shared/physics/blast";
import { movePlayerWithCornerSlide } from "./shared/physics/movement";
import { Direction, TILE_SIZE } from "./shared/physics/constants";
import { SQLiteDatabase } from "./server/infrastructure/db";

test("MsvcLcg generates deterministic values", () => {
  const lcg = new MsvcLcg(12345);
  const v1 = lcg.next();
  const v2 = lcg.next();
  const v3 = lcg.next();

  expect(v1).toBeGreaterThanOrEqual(0);
  expect(v1).toBeLessThanOrEqual(0x7fff);

  // Exact determinism replay
  const lcg2 = new MsvcLcg(12345);
  expect(lcg2.next()).toBe(v1);
  expect(lcg2.next()).toBe(v2);
  expect(lcg2.next()).toBe(v3);
});

test("Single-snapshot delayed blast does not penetrate box destroyed in same wave", () => {
  const initialBomb: BombEntity = {
    id: 1,
    col: 2,
    row: 2,
    power: 3,
    slot: 0,
  };

  const hardWalls = new Set<string>();
  const boxes = new Map<string, BoxEntity>();
  // Place a box at (3, 2)
  boxes.set("3,2", {
    col: 3,
    row: 2,
    hp: 1,
    movable: false,
    objKey: 0,
    instId: 10,
    typeId: 0,
  });

  const blast = computeBlastWave(initialBomb, [initialBomb], hardWalls, boxes);

  // Flame covers origin and box cell
  expect(blast.flameCells.has("2,2")).toBe(true);
  expect(blast.flameCells.has("3,2")).toBe(true);
  // Flame CANNOT reach cell (4, 2) because box was in snapshot!
  expect(blast.flameCells.has("4,2")).toBe(false);

  // Box was destroyed and dropped item
  expect(blast.destroyedBoxes.length).toBe(1);
  expect(blast.droppedItems.length).toBe(1);
  expect(blast.droppedItems[0].typeId).toBe(0);
});

test("Corner sliding aligns player around obstacle corners", () => {
  // Mock grid where cell (1, 1) is solid
  const grid = {
    isSolid: (c: number, r: number) => c === 1 && r === 1,
  };

  // Player moving Up at col 1, but offset left (< 14px)
  const px = 1 * TILE_SIZE - 12; // (px + 20) % 40 = 8 < 14
  const py = 2 * TILE_SIZE;

  const res = movePlayerWithCornerSlide(px, py, Direction.Up, 4, grid);
  expect(res.moved).toBe(true);
  expect(res.aligned).toBe(true);
  expect(res.x).toBeLessThan(px); // Slid left!
});

test("SQLite persistence handles users and stats correctly", () => {
  const testDb = new SQLiteDatabase(":memory:");
  const user = testDb.createUser("alice", "愛麗絲", "hash123");
  expect(user.username).toBe("alice");
  expect(user.lucci).toBe(1000);

  testDb.updateMatchResult(user.id, true, 50, 100);
  const updated = testDb.getUserByUsername("alice")!;
  expect(updated.wins).toBe(1);
  expect(updated.lucci).toBe(1050);
  expect(updated.exp).toBe(100);

  testDb.close();
});
