/**
 * Clean Architecture Game Server in Bun 1.4.5 + SQLite
 * Serves HTTP assets, REST APIs, and WebSockets for real-time multiplayer
 */

import { SQLiteDatabase } from "./infrastructure/db";
import { GameRoom } from "./domain/game_room";
import { BotController } from "./bot_controller";
import { MessageType } from "../shared/protocol/messages";
import { movePlayerWithCornerSlide } from "../shared/physics/movement";
import { Direction } from "../shared/physics/constants";
import { predictSlideDestination } from "../shared/physics/blast";

const PORT = parseInt(process.env.PORT || "3000", 10);
const HOST = "0.0.0.0";

const db = new SQLiteDatabase("bnb_game.sqlite");

// Auto-seed a default guest user if database is empty
if (!db.getUserByUsername("guest")) {
  db.createUser("guest", "睏寶高手", "password_hash_placeholder");
  db.createUser("player2", "藍寶戰神", "password_hash_placeholder");
}

// Global active game rooms
const rooms = new Map<number, GameRoom>();
let nextRoomId = 1;

function getOrCreateRoom(roomId: number): GameRoom {
  let room = rooms.get(roomId);
  if (!room) {
    room = new GameRoom(roomId);
    rooms.set(roomId, room);
  }
  return room;
}

// Start default Room 1 and add Practice Bot (藍寶戰神 / Dao)
const defaultRoom = getOrCreateRoom(1);
const botPlayer = defaultRoom.addPlayer(1, 2, "藍寶戰神 (AI)", 1);
botPlayer.x = 40 * 13;
botPlayer.y = 40 * 11 + 39;
let botController: BotController | null = null;

interface WsData {
  userId: number;
  nickname: string;
  roomId: number;
  slot: number;
}

console.log(`Starting BnB TW 22 Game Server on Bun ${Bun.version}...`);

const server = Bun.serve<WsData>({
  port: PORT,
  hostname: HOST,

  async fetch(req, server) {
    const url = new URL(req.url);

    // WebSocket upgrade for game connection
    if (url.pathname === "/ws") {
      const username = url.searchParams.get("user") || `Guest_${Math.floor(Math.random() * 9000 + 1000)}`;
      let user = db.getUserByUsername(username);
      if (!user) {
        user = db.createUser(username, username, "hash");
      }

      const roomId = parseInt(url.searchParams.get("room") || "1", 10);
      const room = getOrCreateRoom(roomId);

      // Assign first free slot 0..7
      let slot = 0;
      while (room.players.has(slot) && slot < 8) {
        slot++;
      }

      const upgraded = server.upgrade(req, {
        data: {
          userId: user.id,
          nickname: user.nickname,
          roomId,
          slot,
        },
      });

      if (upgraded) return undefined;
      return new Response("WebSocket upgrade failed", { status: 400 });
    }

    // Static Asset Delivery
    if (url.pathname === "/" || url.pathname === "/index.html") {
      return new Response(Bun.file("public/index.html"));
    }

    if (url.pathname.startsWith("/assets/")) {
      const filePath = `public${url.pathname}`;
      const file = Bun.file(filePath);
      if (await file.exists()) {
        return new Response(file);
      }
    }

    // REST API endpoints
    if (url.pathname === "/api/user") {
      const username = url.searchParams.get("name") || "guest";
      const user = db.getUserByUsername(username);
      return Response.json(user ?? { error: "User not found" });
    }

    if (url.pathname === "/api/room") {
      const room = getOrCreateRoom(1);
      return Response.json({
        id: room.id,
        mapId: room.mapId,
        mapName: room.mapName,
        players: Array.from(room.players.values()).map(p => ({
          slot: p.slot,
          nickname: p.nickname,
          charId: p.charId,
          x: p.x,
          y: p.y,
          alive: p.alive,
        })),
        boxCount: room.boxes.size,
      });
    }

    return new Response("404 Not Found", { status: 404 });
  },

  websocket: {
    open(ws) {
      const { roomId, slot, userId, nickname } = ws.data;
      const room = getOrCreateRoom(roomId);
      const player = room.addPlayer(slot, userId, nickname, slot % 2);
      player.ws = ws;

      // Subscribe to room channel
      ws.subscribe(`room_${roomId}`);

      // Send initial welcome & full room state
      ws.send(JSON.stringify({
        type: MessageType.JoinRoomAck,
        slot,
        userId,
        roomId,
        seed: room.seed,
        boxes: Array.from(room.boxes.values()),
        walls: Array.from(room.hardWalls.values()),
        players: Array.from(room.players.values()).map(p => ({
          slot: p.slot,
          nickname: p.nickname,
          charId: p.charId,
          x: p.x,
          y: p.y,
          alive: p.alive,
        })),
      }));

      // Broadcast new player joined to other clients
      server.publish(`room_${roomId}`, JSON.stringify({
        type: MessageType.RoomState,
        action: "player_joined",
        player: {
          slot,
          nickname,
          charId: player.charId,
          x: player.x,
          y: player.y,
        },
      }));
    },

    message(ws, rawMsg) {
      const { roomId, slot } = ws.data;
      const room = rooms.get(roomId);
      if (!room) return;

      try {
        const msg = JSON.parse(rawMsg.toString());

        switch (msg.type) {
          case MessageType.PlayerMove: {
            const player = room.players.get(slot);
            if (!player || !player.alive || player.trapped) return;

            const dir: Direction = msg.dir;
            const res = movePlayerWithCornerSlide(player.x, player.y, dir, player.speed, {
              isSolid: (c, r) => room.isSolid(c, r),
            });

            player.x = res.x;
            player.y = res.y;
            player.dir = dir;

            // Check item pickup
            const currentCellCol = Math.floor((player.x + 20) / 40);
            const currentCellRow = Math.floor((player.y - 15) / 40);
            const cellK = `${currentCellCol},${currentCellRow}`;
            const item = room.itemsOnGround.get(cellK);

            if (item) {
              room.itemsOnGround.delete(cellK);
              // Apply pickup (e.g. increase bombs/power/speed)
              if (item.typeId === 0) player.bombsMax++;
              if (item.typeId === 1) player.power++;
              if (item.typeId === 2) player.speed = Math.min(9, player.speed + 1);

              server.publish(`room_${roomId}`, JSON.stringify({
                type: MessageType.ItemPickup,
                slot,
                instId: item.instId,
                typeId: item.typeId,
                col: currentCellCol,
                row: currentCellRow,
              }));
            }

            // Broadcast movement update
            server.publish(`room_${roomId}`, JSON.stringify({
              type: MessageType.PlayerMove,
              slot,
              x: player.x,
              y: player.y,
              dir: player.dir,
              state: msg.state || 0,
            }));
            break;
          }

          case MessageType.PlaceBomb: {
            const bomb = room.placeBomb(slot, msg.col, msg.row);
            if (!bomb) return;

            server.publish(`room_${roomId}`, JSON.stringify({
              type: MessageType.PlaceBomb,
              slot,
              col: bomb.col,
              row: bomb.row,
              power: bomb.power,
              bombId: bomb.id,
            }));

            // Schedule fuse explosion (3.0s)
            setTimeout(() => {
              const blast = room.triggerExplosion(bomb.id);
              if (blast) {
                // Check if any player is caught in flames
                for (const p of room.players.values()) {
                  if (p.alive && !p.trapped) {
                    const pCol = Math.floor((p.x + 20) / 40);
                    const pRow = Math.floor((p.y - 15) / 40);
                    if (blast.flameCells.has(`${pCol},${pRow}`)) {
                      p.trapped = true;
                      server.publish(`room_${roomId}`, JSON.stringify({
                        type: MessageType.PlayerStateChange,
                        slot: p.slot,
                        state: 1, // Trapped in bubble
                      }));

                      // Popping timer
                      setTimeout(() => {
                        if (p.trapped && p.alive) {
                          p.alive = false;
                          p.trapped = false;
                          server.publish(`room_${roomId}`, JSON.stringify({
                            type: MessageType.PlayerStateChange,
                            slot: p.slot,
                            state: 2, // Popped / Dead
                          }));
                        }
                      }, 4000);
                    }
                  }
                }

                server.publish(`room_${roomId}`, JSON.stringify({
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
            break;
          }

          case MessageType.PushBox: {
            // Push movable box
            const fromKey = `${msg.fromCol},${msg.fromRow}`;
            const toKey = `${msg.toCol},${msg.toRow}`;
            const box = room.boxes.get(fromKey);
            if (box && box.movable && box.hp > 0 && !room.isSolid(msg.toCol, msg.toRow)) {
              room.boxes.delete(fromKey);
              box.col = msg.toCol;
              box.row = msg.toRow;
              room.boxes.set(toKey, box);

              server.publish(`room_${roomId}`, JSON.stringify({
                type: MessageType.PushBox,
                slot,
                fromCol: msg.fromCol,
                fromRow: msg.fromRow,
                toCol: msg.toCol,
                toRow: msg.toRow,
              }));
            }
            break;
          }

          case MessageType.KickBomb: {
            const bomb = room.liveBombs.get(msg.bombId);
            if (bomb) {
              const dest = predictSlideDestination(bomb.col, bomb.row, msg.dir, (c, r) => room.isSolid(c, r));
              bomb.col = dest.col;
              bomb.row = dest.row;

              server.publish(`room_${roomId}`, JSON.stringify({
                type: MessageType.KickBomb,
                slot,
                bombId: bomb.id,
                fromCol: msg.fromCol,
                fromRow: msg.fromRow,
                toCol: dest.col,
                toRow: dest.row,
                dir: msg.dir,
              }));
            }
            break;
          }
        }
      } catch (err) {
        console.error("Error processing message:", err);
      }
    },

    close(ws) {
      const { roomId, slot } = ws.data;
      const room = rooms.get(roomId);
      if (room) {
        room.players.delete(slot);
        server.publish(`room_${roomId}`, JSON.stringify({
          type: MessageType.RoomState,
          action: "player_left",
          slot,
        }));
      }
    },
  },
});

console.log(`Server listening on http://${HOST}:${PORT}`);

// Launch Practice Bot AI in Default Room
botController = new BotController(defaultRoom, 1, server);
botController.start();
console.log("Bot AI controller started for Room 1 slot 1 (藍寶戰神).");
