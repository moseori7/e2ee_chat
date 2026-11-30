import * as P from '/shared/protocol.js';
import { openStore, deleteAccount } from './store.js';

const OPK_BATCH = 20; // 한 번에 채워 두는 일회용 사전키 개수
const OPK_MIN = 10; // 서버에 남은 개수가 이것보다 적으면 보충한다

const $ = (id) => document.getElementById(id);

let store = null;
let myName = null;
let identity = null;
let token = null;
let ws = null;
let activePeer = null;
let closing = false; 

// ---------------------------------------------------------------- 서버 API

async function api(path, options = {}) {
  const res = await fetch(path, {
    ...options,
    headers: { 'content-type': 'application/json', authorization: `Bearer ${token}`, ...(options.headers || {}) },
  });
  const body = await res.json().catch(() => ({}));
  if (!res.ok) {
    const err = new Error(body.error || `HTTP ${res.status}`);
    err.code = body.error; // NO_OPK, RATE_LIMITED 등을 구분하기 위해
    err.status = res.status;
    throw err;
  }
  return body;
}

// ---------------------------------------------------------------- 가입이랑 접속

// 가입: 키를 만들고 공개키만 서버에 올린 뒤, 개인키는 IndexedDB에 키 객체 그대로 저장
async function register(name) {
  const id = await P.createIdentity();
  const spk = await P.createSignedPrekey(id.ikSig.privateKey, 1);
  const opks = await P.createOneTimePrekeys(1, OPK_BATCH);

  const res = await fetch('/api/register', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({
      username: name,
      ...P.publicIdentity(id), // 공개키 두 개와 서명
      spk: { id: spk.id, pub: spk.pub, sig: spk.sig }, // 개인키(privateKey)는 빼고 보냄
      opks: opks.map((o) => ({ id: o.id, pub: o.pub })),
    }),
  });
  const body = await res.json().catch(() => ({}));
  if (!res.ok) {
    if (body.error === 'NAME_TAKEN') throw new Error('이미 서버에 있는 이름입니다. 다른 이름을 쓰거나, 처음 가입한 브라우저에서 접속하세요.');
    throw new Error(`가입 실패: ${body.error || res.status}`);
  }

  await store.put('kv', 'identity', id);
  await store.put('kv', 'spk', spk);
  await store.put('kv', 'token', body.token);
  await store.put('kv', 'nextOpk', OPK_BATCH + 1);
  for (const o of opks) await store.put('opks', o.id, o.privateKey);
  return body.token;
}

async function login(name) {
  store = await openStore(name);
  myName = name;
  token = await store.get('kv', 'token');
  if (!token) token = await register(name);
  identity = await store.get('kv', 'identity');

  try {
    await api('/api/me');
  } catch (e) {
    if (e.status === 401) {
      const ok = confirm('서버에 이 계정이 없습니다 (서버가 초기화된 것 같습니다). 이 브라우저의 키와 대화를 지우고 새로 가입할까요?');
      store.close();
      if (ok) {
        await deleteAccount(name);
        return login(name);
      }
      throw new Error('접속하지 못했습니다.');
    }
    throw e;
  }

  localStorage.setItem('e2ee-last-user', name);
  $('login').hidden = true;
  $('app').hidden = false;
  $('me-name').textContent = `나: ${name}`;
  await replenishPrekeys(); // [4주차 추가]
  connect(); // [4주차 추가]
  await renderPeers(); // [4주차 추가]
}

// 일회용 사전키 자동 보충 (바닥나지 않게 유지)
// 번호는 지금까지 쓴 번호의 다음부터 붙여서 겹치지 않게 하기
async function replenishPrekeys() {
  const me = await api('/api/me');
  if (me.opkCount < OPK_MIN) {
    const start = await store.get('kv', 'nextOpk');
    const count = OPK_BATCH - me.opkCount;
    const opks = await P.createOneTimePrekeys(start, count);
    for (const o of opks) await store.put('opks', o.id, o.privateKey);
    await store.put('kv', 'nextOpk', start + count);
    const r = await api('/api/prekeys', { method: 'POST', body: JSON.stringify({ opks: opks.map((o) => ({ id: o.id, pub: o.pub })) }) });
    me.opkCount = r.opkCount;
  }
  $('me-opk').textContent = `서버에 남은 일회용 사전키 ${me.opkCount}개`;
}

// ---------------------------------------------------------------- WebSocket

// 받기와 보내기를 한 줄로 세워 처리.
let chain = Promise.resolve();
const enqueue = (fn) => (chain = chain.then(fn).catch((e) => console.error(e)));
function serialized(fn) {
  const result = chain.then(fn);
  chain = result.catch(() => {});
  return result;
}

function connect() {
  const proto = location.protocol === 'https:' ? 'wss' : 'ws';
  ws = new WebSocket(`${proto}://${location.host}/ws?token=${encodeURIComponent(token)}`);
  ws.onopen = () => setConn('연결됨');
  ws.onmessage = (ev) => {
    const msg = JSON.parse(ev.data);
    if (msg.type === 'msg') enqueue(() => handleEnvelope(msg.id, msg.env));
  };
  ws.onclose = (ev) => {
    setConn('연결 끊김');
    if (!closing && ev.code !== 4000 && ev.code !== 4001) setTimeout(connect, 2000);
  };
}

function setConn(text) {
  $('conn').textContent = text;
}

// ---------------------------------------------------------------- 상대 정보

// verified(안전번호 확인됨), pendingKeyChange(바뀐 신원 키, 수락·거부 대기) 칸
async function getPeer(name) {
  return (await store.get('peers', name)) || { name, identity: null, verified: false, currentSid: null, pendingKeyChange: null };
}

const savePeer = (rec) => store.put('peers', rec.name, rec);

// 상대가 새 세션의 첫 메시지를 보냈을 때, 그 신원 키를 기억해 둔 키와 비교
async function trustIncoming(peerName, session) {
  const rec = await getPeer(peerName);
  const ident = session.peerIdentity;
  if (!rec.identity) {
    rec.identity = ident; // 처음 본 키는 기억
    rec.currentSid = session.sid;
  } else if (P.sameIdentity(rec.identity, ident)) {
    rec.currentSid = session.sid; // 같은 키면 가장 최근 세션을 사용
  } else {
    // 키가 다르면 바로 쓰지 않고 '보류'로 둠. 사용자가 수락하거나 거부할 때까지 보내기를 막음
    rec.pendingKeyChange = { identity: ident, sid: session.sid, prevVerified: rec.verified };
    rec.verified = false;
    await addMessage(peerName, 'system', '경고: 상대의 신원 키가 이전과 다릅니다. 안전번호를 다시 대조하기 전까지 메시지를 보낼 수 없습니다.', 'error');
  }
  await savePeer(rec);
}

// ---------------------------------------------------------------- 세션 수립 (단순화 X3DH)

const BUNDLE_ERRORS = {
  NO_OPK: '상대의 일회용 사전키가 바닥나 대화를 시작할 수 없습니다. 상대가 다시 접속하면 채워집니다.',
  NO_USER: '그런 이름의 사용자가 없습니다.',
  RATE_LIMITED: '공개키 묶음을 너무 자주 요청했습니다. 잠시 후 다시 시도하세요.',
  SELF: '자기 자신과는 대화할 수 없습니다.',
};

// Alice 쪽: 서버에서 Bob의 공개키 묶음을 받아 서명을 확인, DH 4번 → SK → 두 방향 체인 키
async function establish(rec) {
  let bundle;
  try {
    bundle = await api(`/api/bundle/${encodeURIComponent(rec.name)}`);
  } catch (e) {
    throw new Error(BUNDLE_ERRORS[e.code] || `공개키 묶음을 받지 못했습니다 (${e.message})`);
  }
  const session = await P.x3dhInitiate(identity, myName, bundle); // 안에서 서명 검증, 실패하면 예외

  // 서버가 건넨 신원 키를 기억해 둔 키와 비교한다. 다르면 세션을 쓰지 않고 멈춤
  if (rec.identity && !P.sameIdentity(rec.identity, session.peerIdentity)) {
    rec.pendingKeyChange = { identity: session.peerIdentity, sid: null, prevVerified: rec.verified };
    rec.verified = false;
    await savePeer(rec);
    throw new P.ProtocolError('KEY_CHANGED', '경고: 서버가 건넨 상대 신원 키가 이전과 다릅니다. 안전번호를 다시 대조하기 전까지 메시지를 보낼 수 없습니다.');
  }
  if (!rec.identity) rec.identity = session.peerIdentity; // 처음 본 키만 기억
  await store.put('sessions', session.sid, session);
  rec.currentSid = session.sid;
  await savePeer(rec);
  await addMessage(rec.name, 'system', `새 세션을 만들었습니다 (X3DH, DH 4회, 일회용 사전키 ${bundle.opk.id}번 사용).`);
  return session;
}

// ---------------------------------------------------------------- 보내기 받기

async function send(peerName, text) {
  const rec = await getPeer(peerName);
  // 신원 키가 바뀐 상태에서는 보내지 않음
  if (rec.pendingKeyChange) throw new Error('상대 신원 키가 바뀌었습니다. “새 키 수락” 또는 “새 키 거부”를 먼저 눌러야 보낼 수 있습니다.');
  let session = rec.currentSid ? await store.get('sessions', rec.currentSid) : null;
  if (!session) session = await establish(rec); // 세션이 없으면 첫 메시지를 보내기 전에 만들어 줌
  const { envelope, session: next } = await P.encryptMessage(session, text);
  await store.put('sessions', next.sid, next);
  if (!ws || ws.readyState !== WebSocket.OPEN) throw new Error('서버와 연결되어 있지 않습니다.');
  ws.send(JSON.stringify({ type: 'send', env: envelope }));
  await addMessage(peerName, 'out', text);
}

// Bob 쪽: 모르는 세션의 첫 메시지면 init 정보로 같은 SK를 계산해 세션을 만들어 줌
async function handleEnvelope(id, env) {
  const peer = env.from;
  try {
    let session = await store.get('sessions', env.sid);
    if (!session) {
      if (!env.init) throw new P.ProtocolError('UNKNOWN_SESSION', '알 수 없는 세션의 메시지라 열 수 없습니다.');
      const spk = await store.get('kv', 'spk');
      if (spk.id !== env.init.spkId) throw new P.ProtocolError('UNKNOWN_SPK', '모르는 서명된 사전키로 시작된 세션입니다.');
      const opkPriv = (await store.get('opks', env.init.opkId)) || null;
      session = await P.x3dhRespond(identity, myName, spk.privateKey, opkPriv, env);
      const r = await P.decryptMessage(session, env);
      await store.del('opks', env.init.opkId); // 쓴 일회용 사전키 개인키는 지우기
      await store.put('sessions', r.session.sid, r.session);
      await addMessage(peer, 'system', `${peer}님이 새 세션을 시작했습니다 (일회용 사전키 ${env.init.opkId}번 사용 후 삭제).`);
      await trustIncoming(peer, r.session); // 기억해 둔 신원 키와 비교
      await addMessage(peer, 'in', r.plaintext);
      replenishPrekeys().catch(console.error);
    } else {
      const r = await P.decryptMessage(session, env);
      await store.put('sessions', r.session.sid, r.session);
      await addMessage(peer, 'in', r.plaintext);
    }
  } catch (e) {
    const prefix = { TAMPERED: '변조 감지', REPLAY: '재전송 거부', OPK_USED: '재전송 거부', BAD_SIGNATURE: '서명 검증 실패' }[e.code];
    await addMessage(peer, 'system', `${prefix ? `[${prefix}] ` : ''}${e.message}`, 'error');
  } finally {
    ws?.send(JSON.stringify({ type: 'ack', id }));
  }
}

// --------------------------------------------------------------- 대화 기록과 화면

async function addMessage(peer, dir, text, kind = '') {
  await store.put('messages', null, { peer, dir, text, kind, ts: Date.now() });
  if (!(await store.get('peers', peer))) await savePeer(await getPeer(peer));
  if (peer === activePeer) await renderChat();
  await renderPeers();
}

async function renderPeers() {
  const peers = await store.all('peers');
  $('peer-list').replaceChildren(
    ...peers.map((p) => {
      const li = document.createElement('li');
      li.textContent = p.name === activePeer ? `${p.name} (열림)` : p.name;
      // [5주차 추가] 상대 목록에 상태 표시
      if (p.pendingKeyChange) li.textContent += ' [키 변경]';
      else if (p.verified) li.textContent += ' [확인됨]';
      li.onclick = () => openChat(p.name);
      return li;
    }),
  );
}

async function openChat(name) {
  activePeer = name;
  if (!(await store.get('peers', name))) await savePeer(await getPeer(name));
  $('chat').hidden = false;
  $('no-chat').hidden = true;
  $('peer-name').textContent = name;
  await renderChat();
  await renderPeers();
  $('text').focus();
}

async function renderChat() {
  // 안전번호 확인 상태와 신원 키 변경 경고
  const rec = await getPeer(activePeer);
  $('peer-badge').textContent = rec.pendingKeyChange ? '(신원 키 변경됨)' : rec.verified ? '(안전번호 확인됨)' : '(안전번호 미확인)';
  $('key-warning').hidden = !rec.pendingKeyChange;

  const msgs = (await store.all('messages')).filter((m) => m.peer === activePeer);
  $('messages').replaceChildren(
    ...msgs.map((m) => {
      const li = document.createElement('li');
      const who = m.dir === 'out' ? '나' : m.dir === 'in' ? activePeer : '알림';
      li.textContent = `${who}: ${m.text}`;
      return li;
    }),
  );
}

// ---------------------------------------------------------------- 안전번호

async function showSafetyNumber() {
  const rec = await getPeer(activePeer);
  if (!rec.identity) {
    $('safety-number').textContent = '아직 상대의 신원 키를 받지 않았습니다.\n메시지를 한 번 주고받은 뒤 확인하세요.';
    $('safety-status').textContent = '';
  } else {
    // 키가 바뀐 상태라면 새 키로 계산한 숫자를 보여줌 (상대 화면과 비교하려고)
    const ident = rec.pendingKeyChange ? rec.pendingKeyChange.identity : rec.identity;
    const digits = await P.safetyNumber(
      { username: myName, ...P.publicIdentity(identity) },
      { username: activePeer, ...ident },
    );
    // 60자리를 5자리씩 끊고, 4묶음(20자리)마다 줄을 바꿈
    $('safety-number').textContent = P.formatSafetyNumber(digits).replace(/((?:\d{5} ){3}\d{5}) /g, '$1\n');
    $('safety-status').textContent = rec.verified ? '확인됨으로 표시되어 있습니다.' : '아직 확인하지 않았습니다.';
  }
  $('safety-dialog').showModal();
}

// 확인됨 표시는 내 브라우저에만 저장하고 서버로 보내지 않음
async function setVerified(v) {
  const rec = await getPeer(activePeer);
  if (!rec.identity || rec.pendingKeyChange) return;
  rec.verified = v;
  await savePeer(rec);
  $('safety-dialog').close();
  await addMessage(activePeer, 'system', v ? '안전번호를 확인됨으로 표시했습니다.' : '안전번호 확인을 해제했습니다.');
}

// ---------------------------------------------------------------- 신원 키 변경에서 수락, 거부

// 새 키 수락: 새 신원 키를 기억하고, 확인됨 상태는 풀림 (안전번호를 다시 비교해야 함)
async function acceptKeyChange() {
  const rec = await getPeer(activePeer);
  if (!rec.pendingKeyChange) return;
  rec.identity = rec.pendingKeyChange.identity;
  rec.currentSid = rec.pendingKeyChange.sid; // 받은 세션이 있으면 그거 쓰고 다음에 새로 만들기
  rec.pendingKeyChange = null;
  rec.verified = false;
  await savePeer(rec);
  await addMessage(activePeer, 'system', '새 신원 키를 수락했습니다. 안전번호를 다시 대조하세요.');
}

// 새 키 거부: 바뀐 키로 온 세션은 버리고, 기억해 둔 원래 신원 키와 확인 상태를 그대로 유지
async function rejectKeyChange() {
  const rec = await getPeer(activePeer);
  if (!rec.pendingKeyChange) return;
  rec.verified = !!rec.pendingKeyChange.prevVerified;
  rec.pendingKeyChange = null;
  await savePeer(rec);
  await addMessage(activePeer, 'system', '바뀐 신원 키를 거부했습니다. 기억해 둔 원래 키를 계속 사용합니다.');
}

// ---------------------------------------------------------------- 세션 재수립

// 새 임시 키와 새 일회용 사전키로 X3DH를 다시 해서 체인 키를 처음부터 새로 만들기 (DH 래칫 대신)
async function rekey() {
  const rec = await getPeer(activePeer);
  if (rec.pendingKeyChange) throw new Error('먼저 바뀐 신원 키를 확인하세요.');
  rec.currentSid = null;
  await savePeer(rec);
  await establish(rec); // 새 묶음을 받으므로 신원 키 비교도 다시 일어남
}

// ---------------------------------------------------------------- 이벤트

function guard(fn) {
  return async (ev) => {
    ev?.preventDefault?.();
    try {
      await fn(ev);
    } catch (e) {
      if (activePeer && store) await addMessage(activePeer, 'system', e.message, 'error');
      else $('login-error').textContent = e.message;
    }
  };
}

$('login-form').onsubmit = async (ev) => {
  ev.preventDefault();
  $('login-error').textContent = '';
  if (!window.isSecureContext || !crypto.subtle) {
    $('login-error').textContent = '보안 컨텍스트가 아닙니다. http://localhost 로 접속하세요.';
    return;
  }
  try {
    await login($('login-name').value.trim());
  } catch (e) {
    $('login-error').textContent = e.message;
  }
};

$('new-chat').onsubmit = guard(async () => {
  const name = $('new-peer').value.trim();
  $('new-peer').value = '';
  if (name && name !== myName) await openChat(name);
});

$('composer').onsubmit = guard(async () => {
  const text = $('text').value;
  if (!text) return;
  $('text').value = '';
  const peer = activePeer;
  await serialized(() => send(peer, text));
});

// [5주차 추가]
$('btn-safety').onclick = guard(showSafetyNumber);
$('btn-verify').onclick = guard(() => setVerified(true));
$('btn-unverify').onclick = guard(() => setVerified(false));
$('btn-close-safety').onclick = () => $('safety-dialog').close();
$('btn-accept-key').onclick = guard(acceptKeyChange);
$('btn-reject-key').onclick = guard(rejectKeyChange);
$('btn-rekey').onclick = guard(() => serialized(rekey));

$('logout').onclick = () => {
  closing = true;
  ws?.close();
  localStorage.removeItem('e2ee-last-user');
  location.reload();
};

const last = localStorage.getItem('e2ee-last-user');
if (last) $('login-name').value = last;
