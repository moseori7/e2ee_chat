// [5회차] 검증 실험용 중간자 시뮬레이션을 위한 코드!
import * as P from '../shared/protocol.js';

const FAKE_OPK_START = 9001;

export class Attacker {
  constructor(db) {
    this.db = db;
    this.fakes = new Map(); // 사칭 대상 이름 → { identity, spk, opks: Map(id → 개인키), nextOpk }
    this.sessions = new Map(); // sid → { session, linkedSid }
    this.log = []; // 공격자가 엿본 평문 기록 (관리자 화면에 표시)
  }

  async fake(name) {
    if (!this.fakes.has(name)) {
      const identity = await P.createIdentity();
      const realSpkId = this.db.userByName(name)?.spk_id ?? 1; // 진짜와 같은 사전키 번호 사용
      const spk = await P.createSignedPrekey(identity.ikSig.privateKey, realSpkId);
      this.fakes.set(name, { identity, spk, opks: new Map(), nextOpk: FAKE_OPK_START });
    }
    return this.fakes.get(name);
  }

  // U의 진짜 묶음 대신 건네는 가짜 묶음. 서명은 공격자 자신의 신원 키로 정상 서명되어 있음.
  async fakeBundle(name) {
    const f = await this.fake(name);
    const [opk] = await P.createOneTimePrekeys(0, 1);
    const id = f.nextOpk++;
    f.opks.set(id, opk.privateKey);
    return {
      username: name,
      ...P.publicIdentity(f.identity),
      spk: { id: f.spk.id, pub: f.spk.pub, sig: f.spk.sig },
      opk: { id, pub: opk.pub },
    };
  }

  // 서버로 들어온 메시지를 가로챔. 받는 사람에게 실제로 보낼 메시지 목록을 돌려줌
  async intercept(env) {
    const known = this.sessions.get(env.sid);

    // 가짜 묶음으로 시작된 새 세션의 첫 메시지
    if (!known && env.init && this.fakes.get(env.to)?.opks.has(env.init.opkId)) {
      const fakeTarget = await this.fake(env.to); // 공격자가 사칭 중인 받는 사람
      const opkPriv = fakeTarget.opks.get(env.init.opkId);
      fakeTarget.opks.delete(env.init.opkId);
      let victimSide = await P.x3dhRespond(fakeTarget.identity, env.to, fakeTarget.spk.privateKey, opkPriv, env);
      const opened = await P.decryptMessage(victimSide, env);
      victimSide = opened.session;
      this.record(env, opened.plaintext);

      // 보낸 사람을 사칭해서 진짜 받는 사람과 새 세션을 맺음 (진짜 OPK를 하나 소비)
      const fakeSender = await this.fake(env.from);
      const realBundle = this.db.bundle(env.to);
      let targetSide = await P.x3dhInitiate(fakeSender.identity, env.from, realBundle);
      const out = await P.encryptMessage(targetSide, opened.plaintext);
      targetSide = out.session;

      this.sessions.set(victimSide.sid, { session: victimSide, linkedSid: targetSide.sid });
      this.sessions.set(targetSide.sid, { session: targetSide, linkedSid: victimSide.sid });
      return [{ env: out.envelope, note: 'mitm' }];
    }

    // 공격자가 가운데 낀 세션의 이후 메시지: 풀어서 읽고, 반대편 세션으로 다시 잠궈줌
    if (known) {
      const opened = await P.decryptMessage(known.session, env);
      known.session = opened.session;
      this.record(env, opened.plaintext);
      const other = this.sessions.get(known.linkedSid);
      const out = await P.encryptMessage(other.session, opened.plaintext);
      other.session = out.session;
      return [{ env: out.envelope, note: 'mitm' }];
    }

    // 공격 전부터 있던 세션은 건드리지 못하고 그대로 전달
    return [{ env, note: null }];
  }

  record(env, plaintext) {
    this.log.push({ at: Date.now(), from: env.from, to: env.to, plaintext });
    if (this.log.length > 200) this.log.shift();
  }

  clear() {
    this.fakes.clear();
    this.sessions.clear();
    this.log = [];
  }
}
