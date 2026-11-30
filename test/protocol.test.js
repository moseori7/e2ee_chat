// 공통 암호 모듈 단위 테스트:  npm test
import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as P from '../shared/protocol.js';

async function makeUser(name) {
  const identity = await P.createIdentity();
  const spk = await P.createSignedPrekey(identity.ikSig.privateKey, 1);
  const opks = await P.createOneTimePrekeys(1, 3);
  const bundleFor = (opk) => ({
    username: name,
    ...P.publicIdentity(identity),
    spk: { id: spk.id, pub: spk.pub, sig: spk.sig },
    opk: opk ? { id: opk.id, pub: opk.pub } : null,
  });
  return { name, identity, spk, opks, bundleFor };
}

async function establish() {
  const alice = await makeUser('alice');
  const bob = await makeUser('bob');
  const opk = bob.opks[0];
  let aSess = await P.x3dhInitiate(alice.identity, 'alice', bob.bundleFor(opk));
  const first = await P.encryptMessage(aSess, '안녕 Bob');
  aSess = first.session;
  let bSess = await P.x3dhRespond(bob.identity, 'bob', bob.spk.privateKey, opk.privateKey, first.envelope);
  const r = await P.decryptMessage(bSess, first.envelope);
  bSess = r.session;
  return { alice, bob, aSess, bSess, first, firstPlain: r.plaintext };
}

test('X3DH로 같은 키를 만들고 양방향 대화가 된다', async () => {
  let { aSess, bSess, firstPlain } = await establish();
  assert.equal(firstPlain, '안녕 Bob');
  const reply = await P.encryptMessage(bSess, '반가워 Alice');
  bSess = reply.session;
  assert.equal(reply.envelope.init, null, 'Bob의 메시지에는 init이 붙지 않는다');
  const got = await P.decryptMessage(aSess, reply.envelope);
  aSess = got.session;
  assert.equal(got.plaintext, '반가워 Alice');
  const next = await P.encryptMessage(aSess, '두 번째');
  assert.equal(next.envelope.init, null, '응답을 받은 뒤에는 Alice도 init을 그만 붙인다');
  assert.equal((await P.decryptMessage(bSess, next.envelope)).plaintext, '두 번째');
});

test('메시지마다 다른 키를 쓴다: 같은 평문도 암호문이 다르다', async () => {
  let { aSess } = await establish();
  const m1 = await P.encryptMessage(aSess, '같은 말');
  const m2 = await P.encryptMessage(m1.session, '같은 말');
  assert.notEqual(m1.envelope.ct, m2.envelope.ct);
  assert.notEqual(m1.session.sendCK, m2.session.sendCK);
});

test('암호문 1바이트 변조를 탐지하고 상태를 바꾸지 않는다', async () => {
  const { aSess, bSess } = await establish();
  const m = await P.encryptMessage(aSess, '변조해 봐');
  const ct = P.unb64(m.envelope.ct);
  ct[0] ^= 0x01;
  const bad = { ...m.envelope, ct: P.b64(ct) };
  await assert.rejects(P.decryptMessage(bSess, bad), { code: 'TAMPERED' });
  // 원래 메시지는 여전히 열f림 (실패가 상태를 망가뜨리지 않음)
  assert.equal((await P.decryptMessage(bSess, m.envelope)).plaintext, '변조해 봐');
});

test('헤더(보낸 사람)만 바꿔도 탐지한다', async () => {
  const { aSess, bSess } = await establish();
  const m = await P.encryptMessage(aSess, '헤더');
  await assert.rejects(P.decryptMessage(bSess, { ...m.envelope, from: 'mallory' }), { code: 'TAMPERED' });
});

test('이미 받은 메시지의 재전송을 거부한다', async () => {
  const { aSess, bSess } = await establish();
  const m = await P.encryptMessage(aSess, '한 번만');
  const ok = await P.decryptMessage(bSess, m.envelope);
  await assert.rejects(P.decryptMessage(ok.session, m.envelope), { code: 'REPLAY' });
});

test('순서가 뒤바뀐 메시지도 열린다', async () => {
  let { aSess, bSess } = await establish();
  const m1 = await P.encryptMessage(aSess, '1번');
  const m2 = await P.encryptMessage(m1.session, '2번');
  let r = await P.decryptMessage(bSess, m2.envelope);
  assert.equal(r.plaintext, '2번');
  r = await P.decryptMessage(r.session, m1.envelope);
  assert.equal(r.plaintext, '1번');
});

test('일회용 사전키가 없으면 세션을 만들지 않는다', async () => {
  const alice = await makeUser('alice');
  const bob = await makeUser('bob');
  await assert.rejects(P.x3dhInitiate(alice.identity, 'alice', bob.bundleFor(null)), { code: 'NO_OPK' });
});

test('이미 쓴 일회용 사전키로 온 첫 메시지(재전송)를 거부한다', async () => {
  const { bob, first } = await establish();
  // Bob은 첫 메시지 처리 후 OPK 개인키를 지웠으므로 null
  await assert.rejects(
    P.x3dhRespond(bob.identity, 'bob', bob.spk.privateKey, null, { ...first.envelope, sid: 'new-sid' }),
    { code: 'OPK_USED' },
  );
});

test('위조된 사전키를 거부한다', async () => {
  const alice = await makeUser('alice');
  const bob = await makeUser('bob');
  const fake = await P.generateX25519();
  const bundle = bob.bundleFor(bob.opks[0]);
  bundle.spk = { ...bundle.spk, pub: fake.pub }; // 서명은 그대로, 키만 바꿈
  await assert.rejects(P.x3dhInitiate(alice.identity, 'alice', bundle), { code: 'BAD_SIGNATURE' });
});

test('합의용 신원 키만 바꿔치기해도 거부한다', async () => {
  const alice = await makeUser('alice');
  const bob = await makeUser('bob');
  const fake = await P.generateX25519();
  const bundle = { ...bob.bundleFor(bob.opks[0]), ikDh: fake.pub };
  await assert.rejects(P.x3dhInitiate(alice.identity, 'alice', bundle), { code: 'BAD_SIGNATURE' });
});

test('안전번호는 양쪽이 같고, 신원 키가 바뀌면 달라진다', async () => {
  const alice = await makeUser('alice');
  const bob = await makeUser('bob');
  const mallory = await P.createIdentity();
  const a = { username: 'alice', ...P.publicIdentity(alice.identity) };
  const b = { username: 'bob', ...P.publicIdentity(bob.identity) };
  const s1 = await P.safetyNumber(a, b);
  const s2 = await P.safetyNumber(b, a);
  assert.equal(s1, s2);
  assert.match(s1, /^\d{60}$/);
  const bFake = { username: 'bob', ...P.publicIdentity(mallory) };
  assert.notEqual(await P.safetyNumber(a, bFake), s1);
  const bDhOnly = { ...b, ikDh: mallory.ikDh.pub };
  assert.notEqual(await P.safetyNumber(a, bDhOnly), s1, '합의용 키만 바뀌어도 숫자가 달라진다');
});

test('개인키는 꺼낼 수 없다 (추출 불가)', async () => {
  const id = await P.createIdentity();
  await assert.rejects(globalThis.crypto.subtle.exportKey('pkcs8', id.ikSig.privateKey));
  await assert.rejects(globalThis.crypto.subtle.exportKey('pkcs8', id.ikDh.privateKey));
});
