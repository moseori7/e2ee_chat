import { DatabaseSync } from 'node:sqlite';
import fs from 'node:fs';
import path from 'node:path';

export function openDb(file) {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  const db = new DatabaseSync(file);
  db.exec(`
    CREATE TABLE IF NOT EXISTS users (
      name       TEXT PRIMARY KEY,
      token      TEXT NOT NULL UNIQUE,
      ik_sig     TEXT NOT NULL,
      ik_dh      TEXT NOT NULL,
      ik_dh_sig  TEXT NOT NULL,
      spk_id     INTEGER NOT NULL,
      spk_pub    TEXT NOT NULL,
      spk_sig    TEXT NOT NULL,
      created_at INTEGER NOT NULL
    );
    CREATE TABLE IF NOT EXISTS opks (
      name TEXT NOT NULL,
      id   INTEGER NOT NULL,
      pub  TEXT NOT NULL,
      PRIMARY KEY (name, id)
    );
    CREATE TABLE IF NOT EXISTS messages (
      id         INTEGER PRIMARY KEY AUTOINCREMENT,
      sender     TEXT NOT NULL,
      recipient  TEXT NOT NULL,
      envelope   TEXT NOT NULL,
      created_at INTEGER NOT NULL,
      delivered  INTEGER NOT NULL DEFAULT 0,
      note       TEXT
    );
  `);

  const q = {
    insertUser: db.prepare(`INSERT INTO users (name, token, ik_sig, ik_dh, ik_dh_sig, spk_id, spk_pub, spk_sig, created_at)
                            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`),
    userByName: db.prepare('SELECT * FROM users WHERE name = ?'),
    userByToken: db.prepare('SELECT * FROM users WHERE token = ?'),
    updateSpk: db.prepare('UPDATE users SET spk_id = ?, spk_pub = ?, spk_sig = ? WHERE name = ?'),
    insertOpk: db.prepare('INSERT OR IGNORE INTO opks (name, id, pub) VALUES (?, ?, ?)'),
    firstOpk: db.prepare('SELECT id, pub FROM opks WHERE name = ? ORDER BY id LIMIT 1'),
    deleteOpk: db.prepare('DELETE FROM opks WHERE name = ? AND id = ?'),
    countOpk: db.prepare('SELECT COUNT(*) AS c FROM opks WHERE name = ?'),
    insertMsg: db.prepare('INSERT INTO messages (sender, recipient, envelope, created_at, note) VALUES (?, ?, ?, ?, ?)'),
    pendingFor: db.prepare('SELECT * FROM messages WHERE recipient = ? AND delivered = 0 ORDER BY id'),
    markDelivered: db.prepare('UPDATE messages SET delivered = 1 WHERE id = ? AND recipient = ?'),
    latestInit: db.prepare(`SELECT * FROM messages WHERE envelope LIKE '%"init":{%' ORDER BY id DESC LIMIT 1`),
    allUsers: db.prepare('SELECT name, ik_sig, ik_dh, spk_id, spk_pub, created_at FROM users ORDER BY created_at'),
    allMessages: db.prepare('SELECT * FROM messages ORDER BY id DESC LIMIT ?'),
  };

  return {
    raw: db,
    file,
    createUser(u) {
      q.insertUser.run(u.name, u.token, u.ikSig, u.ikDh, u.ikDhSig, u.spk.id, u.spk.pub, u.spk.sig, Date.now());
    },
    userByName: (name) => q.userByName.get(name),
    userByToken: (token) => q.userByToken.get(token),
    updateSpk: (name, spk) => q.updateSpk.run(spk.id, spk.pub, spk.sig, name),
    addOpks(name, opks) {
      for (const o of opks) q.insertOpk.run(name, o.id, o.pub);
    },
    opkCount: (name) => q.countOpk.get(name).c,
    // 일회용 사전키 하나를 꺼내 주고 서버에서는 지우기 
    popOpk(name) {
      const row = q.firstOpk.get(name);
      if (!row) return null;
      q.deleteOpk.run(name, row.id);
      return { id: row.id, pub: row.pub };
    },
    // 공개키 묶음 (OPK 하나 포함). OPK가 없으면 opk: null
    bundle(name) {
      const u = q.userByName.get(name);
      if (!u) return null;
      return {
        username: u.name,
        ikSig: u.ik_sig,
        ikDh: u.ik_dh,
        ikDhSig: u.ik_dh_sig,
        spk: { id: u.spk_id, pub: u.spk_pub, sig: u.spk_sig },
        opk: this.popOpk(name),
      };
    },
    insertMessage(sender, recipient, envelope, note = null) {
      const r = q.insertMsg.run(sender, recipient, JSON.stringify(envelope), Date.now(), note);
      return Number(r.lastInsertRowid);
    },
    pendingFor: (name) => q.pendingFor.all(name),
    markDelivered: (id, name) => q.markDelivered.run(id, name),
    latestInitMessage: () => q.latestInit.get(),
    allUsers: () => q.allUsers.all(),
    allMessages: (limit = 200) => q.allMessages.all(limit),
    reset() {
      db.exec('DELETE FROM messages; DELETE FROM opks; DELETE FROM users;');
    },
  };
}
