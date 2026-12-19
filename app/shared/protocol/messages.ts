/**
 * Fast Binary Protocol Codec for WebSocket / TCP Frames
 * Handles Client-to-Server and Server-to-Client Packets
 */

export enum MessageType {
  // Connection / Handshake
  HandshakeReq = 1,
  HandshakeAck = 2,
  
  // Lobby / Room
  JoinRoomReq = 10,
  JoinRoomAck = 11,
  RoomState = 12,
  
  // Game Play
  GameStart = 20,
  PlayerMove = 21,
  PlaceBomb = 22,
  BombExploded = 23,
  PushBox = 24,
  KickBomb = 25,
  ItemPickup = 26,
  PlayerStateChange = 27, // trapped, popped, win, lose
  GameOver = 28,
  
  // Ping
  Heartbeat = 99,
}

export interface PlayerInputMessage {
  type: MessageType.PlayerMove;
  slot: number;
  x: number;
  y: number;
  dir: number;
  state: number;
}

export interface PlaceBombMessage {
  type: MessageType.PlaceBomb;
  slot: number;
  col: number;
  row: number;
  power: number;
  bombId: number;
}

export interface BombExplodedMessage {
  type: MessageType.BombExploded;
  bombId: number;
  flameCells: Array<{ col: number; row: number }>;
  destroyedBoxes: Array<{ col: number; row: number }>;
  droppedItems: Array<{ col: number; row: number; instId: number; typeId: number }>;
}

export interface PushBoxMessage {
  type: MessageType.PushBox;
  slot: number;
  fromCol: number;
  fromRow: number;
  toCol: number;
  toRow: number;
}

export interface KickBombMessage {
  type: MessageType.KickBomb;
  slot: number;
  bombId: number;
  fromCol: number;
  fromRow: number;
  toCol: number;
  toRow: number;
  dir: number;
}

export interface ItemPickupMessage {
  type: MessageType.ItemPickup;
  slot: number;
  instId: number;
  typeId: number;
  col: number;
  row: number;
}
