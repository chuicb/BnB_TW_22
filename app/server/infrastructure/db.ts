/**
 * Database Persistence Layer using bun:sqlite
 * Stores users, credentials, inventory, match statistics and room states
 */

import { Database } from "bun:sqlite";

export interface UserEntity {
  id: number;
  username: string;
  nickname: string;
  passwordHash: string;
  lucci: number;
  exp: number;
  grade: number;
  wins: number;
  losses: number;
  createdAt: string;
}

export class SQLiteDatabase {
  private db: Database;

  constructor(filename: string = "bnb_game.sqlite") {
    this.db = new Database(filename, { create: true });
    this.initSchema();
  }

  private initSchema(): void {
    this.db.exec("PRAGMA journal_mode = WAL;");
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT UNIQUE NOT NULL,
        nickname TEXT NOT NULL,
        password_hash TEXT NOT NULL,
        lucci INTEGER DEFAULT 1000,
        exp INTEGER DEFAULT 0,
        grade INTEGER DEFAULT 1,
        wins INTEGER DEFAULT 0,
        losses INTEGER DEFAULT 0,
        created_at DATETIME DEFAULT CURRENT_TIMESTAMP
      );

      CREATE TABLE IF NOT EXISTS match_records (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        map_id INTEGER NOT NULL,
        winner_slot INTEGER,
        duration_seconds INTEGER,
        ended_at DATETIME DEFAULT CURRENT_TIMESTAMP
      );

      CREATE TABLE IF NOT EXISTS user_items (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER NOT NULL,
        item_id INTEGER NOT NULL,
        count INTEGER DEFAULT 1,
        FOREIGN KEY(user_id) REFERENCES users(id)
      );
    `);
  }

  public getUserByUsername(username: string): UserEntity | null {
    const query = this.db.query("SELECT * FROM users WHERE username = ?;");
    const row = query.get(username) as any;
    if (!row) return null;
    return {
      id: row.id,
      username: row.username,
      nickname: row.nickname,
      passwordHash: row.password_hash,
      lucci: row.lucci,
      exp: row.exp,
      grade: row.grade,
      wins: row.wins,
      losses: row.losses,
      createdAt: row.created_at,
    };
  }

  public createUser(username: string, nickname: string, passwordHash: string): UserEntity {
    const query = this.db.query(`
      INSERT INTO users (username, nickname, password_hash)
      VALUES (?, ?, ?)
      RETURNING *;
    `);
    const row = query.get(username, nickname, passwordHash) as any;
    return {
      id: row.id,
      username: row.username,
      nickname: row.nickname,
      passwordHash: row.password_hash,
      lucci: row.lucci,
      exp: row.exp,
      grade: row.grade,
      wins: row.wins,
      losses: row.losses,
      createdAt: row.created_at,
    };
  }

  public updateMatchResult(userId: number, won: boolean, lucciEarned: number, expEarned: number): void {
    if (won) {
      this.db.query(`
        UPDATE users
        SET wins = wins + 1,
            lucci = lucci + ?,
            exp = exp + ?,
            grade = MAX(grade, 1 + (exp + ?) / 1000)
        WHERE id = ?;
      `).run(lucciEarned, expEarned, expEarned, userId);
    } else {
      this.db.query(`
        UPDATE users
        SET losses = losses + 1,
            exp = exp + ?,
            grade = MAX(grade, 1 + (exp + ?) / 1000)
        WHERE id = ?;
      `).run(expEarned, expEarned, userId);
    }
  }

  public close(): void {
    this.db.close();
  }
}
