// SPDX-License-Identifier: GPL-3.0-or-later
import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash, randomBytes } from 'node:crypto';
import * as Q from '../quantumsig.js';
import { hash1 } from '../schemes/hash1.js';
import { sha256 } from '../sha256.js';

const enc = new TextEncoder(), hex = (b) => Buffer.from(b).toString('hex');

test('sha256 agrees with the platform, at every length around the block edges', () => {
  assert.equal(hex(sha256(enc.encode('abc'))), 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
  for (const n of [0, 1, 54, 55, 56, 57, 63, 64, 65, 119, 120, 127, 128, 129, 1000, 70000]) { const m = randomBytes(n); assert.equal(hex(sha256(m)), createHash('sha256').update(m).digest('hex'), 'length ' + n); }
  const a = randomBytes(70), b = randomBytes(90); assert.equal(hex(sha256(a, b)), createHash('sha256').update(a).update(b).digest('hex'));
});

test('QS-HASH-1: signs, verifies, and refuses anything changed', async () => {
  const k = await hash1.keygen({ height: 3 }), m = enc.encode('the page');
  const s = await hash1.sign(k.secret, m);
  assert.equal(s.length, 4 + 32 + 67 * 32 + 3 * 32);
  assert.equal(await hash1.verify(k.publicKey, m, s), true);
  assert.equal(await hash1.verify(k.publicKey, enc.encode('the pagf'), s), false);
  for (const at of [0, 3, 4, 36, 500, s.length - 1]) { const t = s.slice(); t[at] ^= 1; assert.equal(await hash1.verify(k.publicKey, m, t), false, 'byte ' + at); }
  const other = await hash1.keygen({ height: 3 }); assert.equal(await hash1.verify(other.publicKey, m, s), false);
  assert.equal(await hash1.verify(k.publicKey, m, s.subarray(0, s.length - 1)), false);
});

test('QS-HASH-1: every leaf signs once, then the key is spent', async () => {
  const k = await hash1.keygen({ height: 3 }), seen = new Set();
  for (let i = 0; i < 8; i++) { const m = enc.encode('message ' + i), s = await hash1.sign(k.secret, m); seen.add(new DataView(s.buffer).getUint32(0)); assert.equal(await hash1.verify(k.publicKey, m, s), true); }
  assert.equal(seen.size, 8); assert.equal(hash1.left(k.secret), 0);
  await assert.rejects(() => hash1.sign(k.secret, enc.encode('one more')), /signed all it can/);
});

test('QS-HASH-1: the same seed makes the same key; a stored secret carries its counter', async () => {
  const seed = new Uint8Array(64).map((_, i) => i), a = await hash1.keygen({ height: 4, seed }), b = await hash1.keygen({ height: 4, seed });
  assert.deepEqual(a.publicKey, b.publicKey);
  await hash1.sign(a.secret, enc.encode('x')); await hash1.sign(a.secret, enc.encode('y'));
  const back = await hash1.importSecret(hash1.exportSecret(a.secret)); assert.equal(back.next, 2);
  const m = enc.encode('z'), s = await hash1.sign(back, m); assert.equal(new DataView(s.buffer).getUint32(0), 2); assert.equal(await hash1.verify(a.publicKey, m, s), true);
});

test('QS-HASH-1: a signature cannot be moved to a message with higher digits (the checksum holds)', async () => {
  // random other messages against one signature: none may verify
  const k = await hash1.keygen({ height: 2 }), s = await hash1.sign(k.secret, enc.encode('original'));
  for (let i = 0; i < 200; i++) assert.equal(await hash1.verify(k.publicKey, randomBytes(24), s), false);
});

test('envelope: a hybrid key signs and verifies; every part must hold', async () => {
  const k = await Q.keygen(['Ed25519', 'QS-HASH-1'], { 'QS-HASH-1': { height: 3 } }), m = enc.encode('manifest bytes');
  const s = await Q.sign(k.secret, m, 'arweave-manifest');
  assert.deepEqual(Q.describe(s).map((p) => p.name), ['Ed25519', 'QS-HASH-1']);
  assert.deepEqual(Q.describe(k.publicKey).map((p) => p.bytes), [32, 65]);
  assert.equal(await Q.verify(k.publicKey, m, s, 'arweave-manifest'), true);
  assert.equal(await Q.verify(k.publicKey, m, s, 'login'), false, 'another context');
  assert.equal(await Q.verify(k.publicKey, enc.encode('other'), s, 'arweave-manifest'), false);
  const bad = s.slice(); bad[20] ^= 1; assert.equal(await Q.verify(k.publicKey, m, bad, 'arweave-manifest'), false, 'the classical part broken');
  const bad2 = s.slice(); bad2[s.length - 5] ^= 1; assert.equal(await Q.verify(k.publicKey, m, bad2, 'arweave-manifest'), false, 'the hash part broken');
  assert.equal(await Q.verify(k.publicKey, m, s, 'arweave-manifest', { need: ['QS-HASH-1'] }), true);
});

test('envelope: a part cannot be dropped or lifted into another key set', async () => {
  const k = await Q.keygen(['Ed25519', 'QS-HASH-1'], { 'QS-HASH-1': { height: 2 } }), m = enc.encode('m');
  const s = await Q.sign(k.secret, m, 'c');
  // an attacker who can forge Ed25519 only: keep the classical part, present a classical-only key set of the same key
  const edKey = k.publicKey.subarray(12, 44), edSig = s.subarray(12, 76);
  const pub1 = new Uint8Array([...new TextEncoder().encode('QPUB'), 1, 1, 0, 1, 0, 0, 0, 32, ...edKey]);
  const sig1 = new Uint8Array([...new TextEncoder().encode('QSIG'), 1, 1, 0, 1, 0, 0, 0, 64, ...edSig]);
  assert.equal(await Q.verify(pub1, m, sig1, 'c'), false, 'the part was bound to the whole key set');
  assert.equal(await Q.verify(pub1, m, sig1, 'c', { need: ['QS-HASH-1'] }), false);
  const alone = await Q.keygen(['Ed25519']); const s2 = await Q.sign(alone.secret, m, 'c');
  assert.equal(await Q.verify(alone.publicKey, m, s2, 'c'), true);
  assert.equal(await Q.verify(alone.publicKey, m, s2, 'c', { need: ['QS-HASH-1'] }), false, 'a caller can require the post-quantum part');
});

test('envelope: rubbish is refused, not thrown', async () => {
  const k = await Q.keygen(['Ed25519']);
  for (const junk of [new Uint8Array(0), new Uint8Array(6), randomBytes(100), enc.encode('QSIG\x01\x01')]) assert.equal(await Q.verify(k.publicKey, enc.encode('m'), new Uint8Array(junk)), false);
  assert.equal(await Q.verify(new Uint8Array(randomBytes(50)), enc.encode('m'), new Uint8Array(randomBytes(80))), false);
});

test('registry: a new scheme is added without touching anything else; ids are guarded', async () => {
  const toy = { id: 0x7001, name: 'TEST-ONLY', keygen: async () => ({ publicKey: new Uint8Array([1]), secret: 1 }), sign: async (s, m) => sha256(m), verify: async (p, m, sig) => hex(sig) === hex(sha256(m)) };
  Q.register(toy); assert.ok(Q.list().some((s) => s.name === 'TEST-ONLY'));
  const k = await Q.keygen(['TEST-ONLY', 'Ed25519']), s = await Q.sign(k.secret, enc.encode('m')); assert.equal(await Q.verify(k.publicKey, enc.encode('m'), s), true);
  assert.throws(() => Q.register({ ...toy, name: 'OTHER' }), /taken/);
  assert.throws(() => Q.register({ ...toy, id: 0x0201, name: 'MINE' }), /kept for ML-DSA-44/);
  await assert.rejects(() => Q.keygen(['Ed25519', 'Ed25519']), /twice/);
});
