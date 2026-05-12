const Database = require('better-sqlite3');
const path = require('path');

const DB_PATH = path.join(__dirname, 'auth.db');

let db;

function initDB() {
  db = new Database(DB_PATH);
  db.pragma('journal_mode = WAL');

  db.exec(`
    CREATE TABLE IF NOT EXISTS users (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      userId TEXT NOT NULL UNIQUE,
      publicKey TEXT NOT NULL,
      createdAt TEXT NOT NULL DEFAULT (datetime('now'))
    )
  `);

  console.log('[DB] База данных инициализирована:', DB_PATH);
  return db;
}

function insertKey(userId, publicKey) {
  const stmt = db.prepare('INSERT OR REPLACE INTO users (userId, publicKey) VALUES (?, ?)');
  const result = stmt.run(userId, publicKey);
  return result.lastInsertRowid;
}

function getKey(userId) {
  const stmt = db.prepare('SELECT * FROM users WHERE userId = ?');
  return stmt.get(userId) || null;
}

function deleteKey(userId) {
  const stmt = db.prepare('DELETE FROM users WHERE userId = ?');
  return stmt.run(userId);
}

module.exports = { initDB, insertKey, getKey, deleteKey };