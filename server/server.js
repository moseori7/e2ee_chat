
import express from 'express';
import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { WebSocketServer } from 'ws';
import { openDb } from './db.js';
import { Attacker } from './attacker.js';
import * as P from '../shared/protocol.js';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const PORT = Number(process.env.PORT || 3000);
const HOST = process.env.HOST || '127.0.0.1'; // 기본은 이 컴퓨터에서만 접속 가능
const DB_FILE = process.env.DB_FILE || path.join(ROOT, 'data', 'chat.db');

const db = openDb(DB_FILE);
const attacker = new Attacker(db);


const modes = { tamper: false, forgeSpk: false, mitm: false };

const app = express();
app.use(express.json({ limit: '256kb' }));
app.use('/shared', express.static(path.join(ROOT, 'shared')));
app.use(express.static(path.join(ROOT, 'public')));

// ---------------------------------------------------------------- 입력 형식 검사

const NAME_RE = /^[a-z0-9_-]{2,20}$/;
const B64_32 = /^[A-Za-z0-9+/]{43}=$/; // 32바이트 공개키의 base64
const B64_SIG = /^[A-Za-z0-9+/]{86}==$/; // 64바이트 서명의 base64

const validOpks = (opks) =>
  Array.isArray(opks) && opks.length <= 100 && opks.every((o) => Number.isInteger(o.id) && B64_32.test(o.pub));
const validSpk = (spk) => spk && Number.isInteger(spk.id) && B64_32.test(spk.pub) && B64_SIG.test(spk.sig);

function auth(req, res, next) {
  const token = (req.get('authorization') || '').replace(/^Bearer /, '');
  const user = token && db.userByToken(token);
  if (!user) return res.status(401).json({ error: 'UNAUTHORIZED' });
  req.user = user;
  next();
}

// ---------------------------------------------------------------- API

// 가입: 공개키와 서명만 받음
app.post('/api/register', async (req, res) => {
  const { username, ikSig, ikDh, ikDhSig, spk, opks } = req.body || {};
  if (!NAME_RE.test(username || '')) return res.status(400).json({ error: 'BAD_NAME' });
  if (!B64_32.test(ikSig || '') || !B64_32.test(ikDh || '') || !B64_SIG.test(ikDhSig || '') || !validSpk(spk) || !validOpks(opks)) {
    return res.status(400).json({ error: 'BAD_KEYS' });
  }
  // 서명이 맞는지 서버도 확인 (최종 판단은 언제나 상대 브라우저가 함)
  if (!(await P.verifyBundle({ ikSig, ikDh, ikDhSig, spk }))) return res.status(400).json({ error: 'BAD_SIGNATURE' });
  if (db.userByName(username)) return res.status(409).json({ error: 'NAME_TAKEN' });
  const token = P.b64(P.randomBytes(24));
  db.createUser({ name: username, token, ikSig, ikDh, ikDhSig, spk });
  db.addOpks(username, opks);
  res.json({ token });
});

app.get('/api/me', auth, (req, res) => {
  const u = req.user;
  res.json({
    username: u.name,
    ikSig: u.ik_sig,
    ikDh: u.ik_dh,
    spkId: u.spk_id,
    spkPub: u.spk_pub,
    opkCount: db.opkCount(u.name),
  });
});

// 일회용 사전키 보충 (서명된 사전키 교체도 함께 받을 수 있음)
app.post('/api/prekeys', auth, (req, res) => {
  const { opks, spk } = req.body || {};
  if (opks && !validOpks(opks)) return res.status(400).json({ error: 'BAD_KEYS' });
  if (spk && !validSpk(spk)) return res.status(400).json({ error: 'BAD_KEYS' });
  if (opks) db.addOpks(req.user.name, opks);
  if (spk) db.updateSpk(req.user.name, spk);
  res.json({ opkCount: db.opkCount(req.user.name) });
});

// 공개키 묶음 조회 횟수 제한
const bundleHits = new Map();
function rateLimited(name) {
  const now = Date.now();
  const hits = (bundleHits.get(name) || []).filter((t) => now - t < 60_000);
  hits.push(now);
  bundleHits.set(name, hits);
  return hits.length > 30;
}

// 공개키 묶음: 신원 공개키 2개, 서명된 사전키, 일회용 사전키 1개
app.get('/api/bundle/:name', auth, async (req, res) => {
  const target = req.params.name;
  if (target === req.user.name) return res.status(400).json({ error: 'SELF' });
  if (!db.userByName(target)) return res.status(404).json({ error: 'NO_USER' });
  if (rateLimited(req.user.name)) return res.status(429).json({ error: 'RATE_LIMITED' });


  if (modes.mitm) return res.json(await attacker.fakeBundle(target));

  const bundle = db.bundle(target);
  if (!bundle.opk) return res.status(409).json({ error: 'NO_OPK' });


  if (modes.forgeSpk) {
    const forged = await P.generateX25519();
    bundle.spk = { ...bundle.spk, pub: forged.pub };
  }
  res.json(bundle);
});

// ---------------------------------------------------------------- 관리자 (검증용)

function localOnly(req, res, next) {
  const ip = req.socket.remoteAddress || '';
  if (ip === '127.0.0.1' || ip === '::1' || ip === '::ffff:127.0.0.1') return next();
  res.status(403).json({ error: 'LOCAL_ONLY' });
}

app.get('/api/admin/state', localOnly, (req, res) => {
  res.json({
    modes,
    users: db.allUsers().map((u) => ({ ...u, opkCount: db.opkCount(u.name) })),
    messages: db.allMessages(100).map((m) => ({ ...m, envelope: JSON.parse(m.envelope) })),
    online: [...sockets.keys()],
    attackerLog: attacker.log,
  });
});

app.post('/api/admin/mode', localOnly, (req, res) => {
  for (const k of Object.keys(modes)) if (typeof req.body?.[k] === 'boolean') modes[k] = req.body[k];
  if (!modes.mitm) attacker.clear();
  res.json({ modes });
});

app.post('/api/admin/search', localOnly, (req, res) => {
  const term = String(req.body?.term || '');
  if (!term) return res.status(400).json({ error: 'EMPTY' });
  const needle = Buffer.from(term, 'utf8');
  const files = [DB_FILE, `${DB_FILE}-wal`, `${DB_FILE}-journal`].filter((f) => fs.existsSync(f));
  const inFiles = files.filter((f) => fs.readFileSync(f).includes(needle)).map((f) => path.basename(f));
  const rows = db.allMessages(100000).filter((m) => m.envelope.includes(term)).map((m) => m.id);
  res.json({ term, filesSearched: files.map((f) => path.basename(f)), foundInFiles: inFiles, foundInMessageRows: rows });
});

app.post('/api/admin/replay', localOnly, (req, res) => {
  const row = db.latestInitMessage();
  if (!row) return res.status(404).json({ error: 'NO_INIT_MESSAGE' });
  const env = JSON.parse(row.envelope);
  if (req.body?.newSid) env.sid = P.randomId();
  const id = db.insertMessage(env.from, env.to, env, req.body?.newSid ? 'replay-new-session' : 'replay');
  deliver(id, env.to, env);
  res.json({ replayedFrom: row.id, newMessageId: id, newSid: !!req.body?.newSid });
});

app.post('/api/admin/reset', localOnly, (req, res) => {
  db.reset();
  attacker.clear(); // [5주차 추가]
  for (const set of sockets.values()) for (const ws of set) ws.close(4000, 'reset');
  res.json({ ok: true });
});

// ---------------------------------------------------------------- WebSocket 중계

const server = http.createServer(app);
const wss = new WebSocketServer({ server, path: '/ws' });
const sockets = new Map(); // 이름 → Set(WebSocket)

function deliver(id, recipient, env) {
  for (const ws of sockets.get(recipient) || []) {
    if (ws.readyState === ws.OPEN) ws.send(JSON.stringify({ type: 'msg', id, env }));
  }
}

function flipOneByte(env) {
  const ct = P.unb64(env.ct);
  ct[Math.floor(ct.length / 2)] ^= 0x01;
  return { ...env, ct: P.b64(ct) };
}

let queue = Promise.resolve();
function relay(env) {
  queue = queue.then(async () => {
    const out = modes.mitm ? await attacker.intercept(env) : [{ env, note: null }];
    for (let { env: e, note } of out) {
      if (modes.tamper) {
        e = flipOneByte(e);
        note = note ? `${note},tampered` : 'tampered';
      }
      const id = db.insertMessage(e.from, e.to, e, note);
      deliver(id, e.to, e);
    }
  }).catch((err) => console.error('[relay]', err.message));
}

wss.on('connection', (ws, req) => {
  const token = new URL(req.url, 'http://x').searchParams.get('token');
  const user = token && db.userByToken(token);
  if (!user) return ws.close(4001, 'unauthorized');
  const name = user.name;
  if (!sockets.has(name)) sockets.set(name, new Set());
  sockets.get(name).add(ws);

  for (const m of db.pendingFor(name)) ws.send(JSON.stringify({ type: 'msg', id: m.id, env: JSON.parse(m.envelope) }));

  ws.on('message', (data) => {
    let msg;
    try {
      msg = JSON.parse(data);
    } catch {
      return;
    }
    // 받는 쪽이 처리했다고 알려 주면 전달 완료로 표시
    if (msg.type === 'ack' && Number.isInteger(msg.id)) return db.markDelivered(msg.id, name);
    if (msg.type === 'send' && msg.env) {
      const env = msg.env;
      if (env.from !== name || !db.userByName(env.to) || typeof env.ct !== 'string') return;
      relay(env);
    }
  });

  ws.on('close', () => {
    sockets.get(name)?.delete(ws);
    if (sockets.get(name)?.size === 0) sockets.delete(name);
  });
});

server.listen(PORT, HOST, () => {
  console.log(`E2EE 채팅 서버 (5주차 단계): http://localhost:${PORT}`);
  console.log(`관리자(검증용) 화면: http://localhost:${PORT}/admin.html`);
  console.log(`브라우저 지원 확인: http://localhost:${PORT}/spike.html`);
});
