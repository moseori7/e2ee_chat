const subtle = globalThis.crypto.subtle;
const enc = new TextEncoder();
const dec = new TextDecoder();

export const PROTOCOL_VERSION = 1;
export const MAX_SKIP = 100; // 한 체인에서 건너뛸 수 있는 메시지 키 최대 개수

const LABEL_IKDH = enc.encode('E2EEChat-IKDH-v1'); // 합의용 신원 키 서명 앞에 붙는 구분 문자열
const LABEL_SPK = enc.encode('E2EEChat-SPK-v1'); // 서명된 사전키 서명 앞에 붙는 구분 문자열
const INFO_X3DH = 'E2EEChat-X3DH-v1';
const INFO_CHAINS = 'E2EEChat-Chains-v1';
const LABEL_FP = enc.encode('E2EEChat-Fingerprint-v1');

const F = new Uint8Array(32).fill(0xff); // KDF 입력 앞에 붙이는 0xFF 32바이트
const ZERO_SALT = new Uint8Array(32); // 해시 길이만큼 0으로 채운 salt

// ---------------------------------------------------------------- 오류

export class ProtocolError extends Error {
  constructor(code, message) {
    super(message);
    this.code = code;
  }
}

// ---------------------------------------------------------------- 바이트 도우미

export function b64(buf) {
  const bytes = buf instanceof Uint8Array ? buf : new Uint8Array(buf);
  let s = '';
  for (let i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]);
  return btoa(s);
}

export function unb64(s) {
  return Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
}

export function concat(...parts) {
  const len = parts.reduce((n, p) => n + p.length, 0);
  const out = new Uint8Array(len);
  let off = 0;
  for (const p of parts) {
    out.set(p, off);
    off += p.length;
  }
  return out;
}

export function randomBytes(n) {
  return globalThis.crypto.getRandomValues(new Uint8Array(n));
}

export function randomId() {
  return b64(randomBytes(12)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function wipe(...arrays) {
  for (const a of arrays) if (a) a.fill(0);
}

// ---------------------------------------------------------------- 기본 연산 (모두 Web Crypto)

async function exportRawPublic(key) {
  return new Uint8Array(await subtle.exportKey('raw', key));
}

// 개인키는 extractable=false 로 만든다. 공개키는 항상 내보낼 수 있음
export async function generateX25519() {
  const kp = await subtle.generateKey({ name: 'X25519' }, false, ['deriveBits']);
  return { privateKey: kp.privateKey, pub: b64(await exportRawPublic(kp.publicKey)) };
}

export async function generateEd25519() {
  const kp = await subtle.generateKey({ name: 'Ed25519' }, false, ['sign', 'verify']);
  return { privateKey: kp.privateKey, pub: b64(await exportRawPublic(kp.publicKey)) };
}

function importX25519Public(pubB64) {
  return subtle.importKey('raw', unb64(pubB64), { name: 'X25519' }, true, []);
}

function importEd25519Public(pubB64) {
  return subtle.importKey('raw', unb64(pubB64), { name: 'Ed25519' }, true, ['verify']);
}

async function signBytes(edPrivateKey, data) {
  return b64(await subtle.sign({ name: 'Ed25519' }, edPrivateKey, data));
}

async function verifyBytes(edPubB64, sigB64, data) {
  try {
    const key = await importEd25519Public(edPubB64);
    return await subtle.verify({ name: 'Ed25519' }, key, unb64(sigB64), data);
  } catch {
    return false; // 키나 서명 형식이 잘못되면 검증 실패로 봄
  }
}

async function dh(privateKey, peerPubB64) {
  const pub = await importX25519Public(peerPubB64);
  return new Uint8Array(await subtle.deriveBits({ name: 'X25519', public: pub }, privateKey, 256));
}

async function hkdf(ikm, salt, info, length) {
  const key = await subtle.importKey('raw', ikm, 'HKDF', false, ['deriveBits']);
  const bits = await subtle.deriveBits(
    { name: 'HKDF', hash: 'SHA-256', salt, info: enc.encode(info) },
    key,
    length * 8,
  );
  return new Uint8Array(bits);
}

async function hmac(keyBytes, data) {
  const key = await subtle.importKey('raw', keyBytes, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  return new Uint8Array(await subtle.sign('HMAC', key, data));
}

async function sha256(data) {
  return new Uint8Array(await subtle.digest('SHA-256', data));
}

// ---------------------------------------------------------------- 키 체계

// 신원 키: 서명용 Ed25519 + 합의용 X25519. 합의용 키는 서명용 키로 서명해 둘을 묶음
export async function createIdentity() {
  const ikSig = await generateEd25519();
  const ikDh = await generateX25519();
  const ikDhSig = await signBytes(ikSig.privateKey, concat(LABEL_IKDH, unb64(ikDh.pub)));
  return { ikSig, ikDh, ikDhSig };
}

export async function createSignedPrekey(ikSigPrivateKey, id) {
  const k = await generateX25519();
  const sig = await signBytes(ikSigPrivateKey, concat(LABEL_SPK, unb64(k.pub)));
  return { id, privateKey: k.privateKey, pub: k.pub, sig };
}

export async function createOneTimePrekeys(startId, count) {
  const out = [];
  for (let i = 0; i < count; i++) {
    const k = await generateX25519();
    out.push({ id: startId + i, privateKey: k.privateKey, pub: k.pub });
  }
  return out;
}

// 서버에 올리는 공개 정보 (개인키는 절대 포함하지 않음)
export function publicIdentity(identity) {
  return { ikSig: identity.ikSig.pub, ikDh: identity.ikDh.pub, ikDhSig: identity.ikDhSig };
}

// ----------------------------------------------------------------  서명 검증

export async function verifyIdentity({ ikSig, ikDh, ikDhSig }) {
  return verifyBytes(ikSig, ikDhSig, concat(LABEL_IKDH, unb64(ikDh)));
}

export async function verifyBundle(bundle) {
  if (!(await verifyIdentity(bundle))) return false;
  return verifyBytes(bundle.ikSig, bundle.spk.sig, concat(LABEL_SPK, unb64(bundle.spk.pub)));
}

// ---------------------------------------------------------------- 단순화 X3DH

function sessionAD(initiatorPub, responderPub) {
  // AD = IK_sig(A) ‖ IK_dh(A) ‖ IK_sig(B) ‖ IK_dh(B)
  return concat(
    unb64(initiatorPub.ikSig),
    unb64(initiatorPub.ikDh),
    unb64(responderPub.ikSig),
    unb64(responderPub.ikDh),
  );
}

// SK에서 두 방향 체인 키를 만들기 (DH 래칫이 없으므로 처음부터 둘 다 만들기)
async function deriveChains(sk) {
  const out = await hkdf(sk, ZERO_SALT, INFO_CHAINS, 64);
  return { i2r: out.slice(0, 32), r2i: out.slice(32, 64) };
}

// Alice(시작하는 쪽). bundle 은 서버에서 받은 Bob의 공개키 묶음.
export async function x3dhInitiate(myIdentity, myName, bundle) {
  if (!bundle.opk) {
    throw new ProtocolError('NO_OPK', '상대의 일회용 사전키가 없어 세션을 만들 수 없습니다.');
  }
  if (!(await verifyBundle(bundle))) {
    throw new ProtocolError('BAD_SIGNATURE', '사전키 또는 신원 키 서명이 맞지 않아 세션을 만들지 않았습니다.');
  }
  const ek = await generateX25519();
  const dh1 = await dh(myIdentity.ikDh.privateKey, bundle.spk.pub);
  const dh2 = await dh(ek.privateKey, bundle.ikDh);
  const dh3 = await dh(ek.privateKey, bundle.spk.pub);
  const dh4 = await dh(ek.privateKey, bundle.opk.pub);
  const ikm = concat(F, dh1, dh2, dh3, dh4);
  const sk = await hkdf(ikm, ZERO_SALT, INFO_X3DH, 32);
  const chains = await deriveChains(sk);
  const myPub = publicIdentity(myIdentity);
  const ad = sessionAD(myPub, bundle);
  const session = {
    sid: randomId(),
    peer: bundle.username,
    me: myName,
    role: 'initiator',
    ad: b64(ad),
    sendCK: b64(chains.i2r),
    recvCK: b64(chains.r2i),
    sendN: 0,
    recvN: 0,
    skipped: {},
    // 상대의 첫 응답을 받을 때까지 모든 메시지에 붙여 보냄
    init: { ...myPub, ek: ek.pub, spkId: bundle.spk.id, opkId: bundle.opk.id },
    peerIdentity: { ikSig: bundle.ikSig, ikDh: bundle.ikDh, ikDhSig: bundle.ikDhSig },
    createdAt: Date.now(),
  };
  wipe(dh1, dh2, dh3, dh4, ikm, sk, chains.i2r, chains.r2i); // EK 개인키는 이 함수가 끝나면 참조가 사라짐
  return session;
}

// Bob(받는 쪽). 첫 메시지의 init 필드와 자기 SPK·OPK 개인키로 같은 SK를 계산
export async function x3dhRespond(myIdentity, myName, spkPrivateKey, opkPrivateKey, envelope) {
  const init = envelope.init;
  if (!opkPrivateKey) {
    throw new ProtocolError(
      'OPK_USED',
      '이미 사용했거나 없는 일회용 사전키입니다. 재전송된 첫 메시지로 보고 거부했습니다.',
    );
  }
  if (!(await verifyIdentity(init))) {
    throw new ProtocolError('BAD_SIGNATURE', '상대 신원 키 서명이 맞지 않아 세션을 만들지 않았습니다.');
  }
  const dh1 = await dh(spkPrivateKey, init.ikDh);
  const dh2 = await dh(myIdentity.ikDh.privateKey, init.ek);
  const dh3 = await dh(spkPrivateKey, init.ek);
  const dh4 = await dh(opkPrivateKey, init.ek);
  const ikm = concat(F, dh1, dh2, dh3, dh4);
  const sk = await hkdf(ikm, ZERO_SALT, INFO_X3DH, 32);
  const chains = await deriveChains(sk);
  const ad = sessionAD(init, publicIdentity(myIdentity));
  const session = {
    sid: envelope.sid,
    peer: envelope.from,
    me: myName,
    role: 'responder',
    ad: b64(ad),
    sendCK: b64(chains.r2i),
    recvCK: b64(chains.i2r),
    sendN: 0,
    recvN: 0,
    skipped: {},
    init: null,
    peerIdentity: { ikSig: init.ikSig, ikDh: init.ikDh, ikDhSig: init.ikDhSig },
    createdAt: Date.now(),
  };
  wipe(dh1, dh2, dh3, dh4, ikm, sk, chains.i2r, chains.r2i);
  return session;
}

// ---------------------------------------------------------------- 메시지 암호화와 대칭키 래칫

// GCM 연관 데이터에 넣는 헤더. 순서를 고정해 양쪽이 같은 바이트를 만들기
function headerBytes(h) {
  const init = h.init
    ? [h.init.ikSig, h.init.ikDh, h.init.ikDhSig, h.init.ek, h.init.spkId, h.init.opkId]
    : null;
  return enc.encode(JSON.stringify([h.v, h.sid, h.from, h.to, h.n, init]));
}

async function ratchetStep(ck) {
  const mk = await hmac(ck, Uint8Array.of(0x01));
  const next = await hmac(ck, Uint8Array.of(0x02));
  return { mk, next };
}

export async function encryptMessage(session, plaintext) {
  const ck = unb64(session.sendCK);
  const { mk, next } = await ratchetStep(ck);
  const header = {
    v: PROTOCOL_VERSION,
    sid: session.sid,
    from: session.me,
    to: session.peer,
    n: session.sendN,
    init: session.init || null,
  };
  const nonce = randomBytes(12);
  const key = await subtle.importKey('raw', mk, 'AES-GCM', false, ['encrypt']);
  const ct = await subtle.encrypt(
    { name: 'AES-GCM', iv: nonce, additionalData: concat(unb64(session.ad), headerBytes(header)) },
    key,
    enc.encode(plaintext),
  );
  wipe(mk, ck); // 쓴 메시지 키와 이전 체인 키는 바로 지움
  const updated = { ...session, sendCK: b64(next), sendN: session.sendN + 1 };
  return { envelope: { ...header, nonce: b64(nonce), ct: b64(ct) }, session: updated };
}

// 성공하면 새 세션 상태를 돌려주기. 실패하면 예외를 던지고 원래 상태는 그대로 둠
export async function decryptMessage(session, envelope) {
  if (envelope.sid !== session.sid) throw new ProtocolError('WRONG_SESSION', '세션 번호가 맞지 않습니다.');
  const n = envelope.n;
  if (!Number.isInteger(n) || n < 0) throw new ProtocolError('BAD_HEADER', '메시지 번호가 올바르지 않습니다.');

  const skipped = { ...session.skipped };
  let recvCK = session.recvCK;
  let recvN = session.recvN;
  let mk;

  if (n < recvN) {
    // 늦게 도착한 메시지이거나 재전송
    if (!skipped[n]) throw new ProtocolError('REPLAY', '이미 받은 메시지가 다시 왔습니다. 재전송으로 보고 거부했습니다.');
    mk = unb64(skipped[n]);
    delete skipped[n];
  } else {
    if (n - recvN > MAX_SKIP) throw new ProtocolError('TOO_MANY_SKIPPED', '건너뛴 메시지가 너무 많습니다.');
    let ck = unb64(recvCK);
    for (let i = recvN; i < n; i++) {
      const step = await ratchetStep(ck);
      skipped[i] = b64(step.mk); // 늦게 올 메시지를 위해 보관
      ck = step.next;
    }
    const step = await ratchetStep(ck);
    mk = step.mk;
    recvCK = b64(step.next);
    recvN = n + 1;
  }

  let plaintext;
  try {
    const key = await subtle.importKey('raw', mk, 'AES-GCM', false, ['decrypt']);
    const pt = await subtle.decrypt(
      {
        name: 'AES-GCM',
        iv: unb64(envelope.nonce),
        additionalData: concat(unb64(session.ad), headerBytes(envelope)),
      },
      key,
      unb64(envelope.ct),
    );
    plaintext = dec.decode(pt);
  } catch {
    throw new ProtocolError('TAMPERED', '인증 태그 검증에 실패했습니다. 메시지가 변조되었습니다.');
  } finally {
    wipe(mk);
  }

  const updated = {
    ...session,
    recvCK,
    recvN,
    skipped,
    // 상대의 메시지를 한 번이라도 받았으면 상대도 세션을 만든 것이므로 init을 그만 붙임
    init: session.role === 'initiator' ? null : session.init,
  };
  return { plaintext, session: updated };
}

// ---------------------------------------------------------------- 안전번호

async function fingerprintDigits(username, ikSig, ikDh) {
  const h = await sha256(concat(LABEL_FP, unb64(ikSig), unb64(ikDh), enc.encode(username)));
  let digits = '';
  for (let i = 0; i < 6; i++) {
    let v = 0;
    for (let j = 0; j < 5; j++) v = v * 256 + h[i * 5 + j]; // 5바이트 = 최대 2^40, Number로 정확히 표현됨
    digits += String(v % 100000).padStart(5, '0');
  }
  return digits; // 30자리
}

// a, b: { username, ikSig, ikDh }. 이름 순서로 붙여서 두 사람 화면에 같은 숫자가 나옴
export async function safetyNumber(a, b) {
  const [first, second] = a.username < b.username ? [a, b] : [b, a];
  const d1 = await fingerprintDigits(first.username, first.ikSig, first.ikDh);
  const d2 = await fingerprintDigits(second.username, second.ikSig, second.ikDh);
  return d1 + d2; // 60자리
}

export function formatSafetyNumber(digits) {
  return digits.match(/.{5}/g).join(' ');
}

export function sameIdentity(a, b) {
  return !!a && !!b && a.ikSig === b.ikSig && a.ikDh === b.ikDh;
}
