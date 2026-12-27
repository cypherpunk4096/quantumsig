// SPDX-License-Identifier: GPL-3.0-or-later
import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash, randomBytes } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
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

test('QS-HASH-1: a signature does not verify for other messages', async () => {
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

test('a key file: written out and read back, it signs on from where it was; the counter only moves up', async () => {
  const k = await Q.keygen(['Ed25519', 'QS-HASH-1'], { 'QS-HASH-1': { height: 3 } }), m = enc.encode('m');
  await Q.sign(k.secret, m, 'c'); assert.equal(Q.left(k.secret), 7);
  const file = await Q.exportSecret(k.secret), back = await Q.importSecret(file);
  assert.deepEqual(back.publicKey, k.publicKey); assert.equal(Q.left(back), 7);
  const s = await Q.sign(back, m, 'c'); assert.equal(await Q.verify(k.publicKey, m, s, 'c'), true);
  assert.equal(new DataView(s.buffer, s.byteOffset + s.length - (4 + 32 + 67 * 32 + 3 * 32), 4).getUint32(0), 1, 'the second leaf');
  const ahead = await Q.importSecret(file, { atLeast: { 'QS-HASH-1': 5 } }); assert.equal(Q.left(ahead), 3);
  const notBack = await Q.importSecret(file, { atLeast: { 'QS-HASH-1': 0 } }); assert.equal(Q.left(notBack), 7, 'never moved down');
  await assert.rejects(() => Q.importSecret('{"x":1}'), /Not a qsig key file/);
});

test('counters: what a signature used is read from it, and a key is moved past it', async () => {
  const k = await Q.keygen(['Ed25519', 'QS-HASH-1'], { 'QS-HASH-1': { height: 3 } }), m = enc.encode('m');
  const file = await Q.exportSecret(k.secret);
  await Q.sign(k.secret, m); await Q.sign(k.secret, m); const third = await Q.sign(k.secret, m);
  assert.deepEqual(await Q.counters(k.publicKey, m, third), { 'QS-HASH-1': 2 });
  const stale = await Q.importSecret(file); assert.equal(Q.left(stale), 8);   // an old copy of the file: it would reuse leaves
  Q.advance(stale, await Q.counters(k.publicKey, m, third)); assert.equal(Q.left(stale), 5);
  Q.advance(stale, { 'QS-HASH-1': 0 }); assert.equal(Q.left(stale), 5, 'never moved down');
  assert.deepEqual(await Q.counters(k.publicKey, m, await Q.sign(stale, m)), { 'QS-HASH-1': 3 });
});

test('QS-HASH-1: a key file with no sound counter is refused, and such a key will not sign', async () => {
  const k = await hash1.keygen({ height: 3 }), good = JSON.parse(hash1.exportSecret(k.secret));
  for (const next of [undefined, null, '3', 1.5, -1, 9, NaN]) {
    const j = { ...good, next }; if (next === undefined) delete j.next;
    await assert.rejects(() => hash1.importSecret(JSON.stringify(j)), /no sound counter/, 'next = ' + String(next));
    const s = { ...k.secret, next }; await assert.rejects(() => hash1.sign(s, enc.encode('m')), /no sound counter/, 'sign with next = ' + String(next));
    assert.throws(() => hash1.left(s), /no sound counter/);
  }
  for (const bad of [{ ...good, skSeed: 'zz' }, { ...good, seed: good.seed.slice(2) }, { ...good, height: 17 }]) await assert.rejects(() => hash1.importSecret(JSON.stringify(bad)));
  const end = { ...good, next: 8 }, spent = await hash1.importSecret(JSON.stringify(end)); assert.equal(hash1.left(spent), 0);
  await assert.rejects(() => hash1.sign(spent, enc.encode('m')), /signed all it can/);
});

test('QS-HASH-1: the format is pinned by a fixed key and a fixed signature', async () => {
  const seed = new Uint8Array(64).map((_, i) => i), k = await hash1.keygen({ height: 2, seed });
  assert.equal(hex(k.publicKey), '202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f31bbde580212d12a747a405d454ef8d2f9da673dc067cc205945f97a26834d3302');
  const s = await hash1.sign(k.secret, enc.encode('quantumsig test vector'), { r: new Uint8Array(32).fill(0x11) });
  assert.equal(s.length, 2244); assert.equal(hex(sha256(s)), '3507ea6e1e69c99eaad8d14c4e6b7e8cc48524e125c3eab836279c161144ebbc');
  assert.equal(await hash1.verify(k.publicKey, enc.encode('quantumsig test vector'), s), true);
});

test('QS-HASH-1: the checksum is what the digits say, and no digest can be raised into another', () => {
  const all = []; for (let i = 0; i < 300; i++) all.push(hash1.digits(new Uint8Array(randomBytes(32))));
  all.push(hash1.digits(new Uint8Array(32)), hash1.digits(new Uint8Array(32).fill(255)));
  for (const d of all) { let sum = 0; for (let i = 0; i < 64; i++) sum += 15 - d[i]; assert.equal((d[64] << 8) | (d[65] << 4) | d[66], sum); assert.equal(d.length, 67); }
  // a forger can only walk chains forward: digits may only go up. No digest's digits may all be >= another's.
  for (let a = 0; a < all.length; a++) for (let b = 0; b < all.length; b++) if (a !== b) assert.equal(all[a].every((x, i) => x >= all[b][i]), false);
  // one message digit raised by one: the checksum falls, so the set is still not raised everywhere
  const base = new Uint8Array(32).fill(0x55), up = base.slice(); up[7] = 0x56;
  const d0 = hash1.digits(base), d1 = hash1.digits(up); assert.ok(d1[15] > d0[15]); assert.ok(d1.slice(64).some((x, i) => x < d0[64 + i]));
});

test('counters: a signature that is not good is not believed, and a key is never moved past its end', async () => {
  const k = await Q.keygen(['Ed25519', 'QS-HASH-1'], { 'QS-HASH-1': { height: 3 } }), m = enc.encode('m');
  const s = await Q.sign(k.secret, m, 'c'), forged = s.slice();
  new DataView(forged.buffer).setUint32(s.length - (4 + 32 + 67 * 32 + 3 * 32), 7);   // name the last leaf
  await assert.rejects(() => Q.counters(k.publicKey, m, forged, 'c'), /not good/);
  await assert.rejects(() => Q.counters(k.publicKey, m, s, 'another use'), /not good/);
  assert.equal(Q.left(k.secret), 7);
  Q.advance(k.secret, { 'QS-HASH-1': 1000 }); assert.equal(Q.left(k.secret), 0, 'spent, not broken');
  await assert.rejects(() => Q.sign(k.secret, m, 'c'), /signed all it can/);
  assert.throws(() => Q.advance(k.secret, { 'QS-HASH-1': 'x' }), /whole number/);
});

test('a key file must match its public key', async () => {
  const opt = { 'QS-HASH-1': { height: 2 } }, a = await Q.keygen(['Ed25519', 'QS-HASH-1'], opt), b = await Q.keygen(['Ed25519', 'QS-HASH-1'], opt);
  const fa = JSON.parse(await Q.exportSecret(a.secret)), fb = JSON.parse(await Q.exportSecret(b.secret));
  await assert.rejects(() => Q.importSecret(JSON.stringify({ ...fa, publicKey: fb.publicKey })), /does not match/, 'another key set');
  await assert.rejects(() => Q.importSecret(JSON.stringify({ ...fa, parts: [fa.parts[0], fb.parts[1]] })), /does not match/, 'another hash part');
  await assert.rejects(() => Q.importSecret(JSON.stringify({ ...fa, parts: [fb.parts[0], fa.parts[1]] })), /does not match/, 'another Ed25519 part');
  await assert.rejects(() => Q.importSecret(JSON.stringify({ ...fa, publicKey: 'xyz' })), /Not a qsig key file/);
  const lost = JSON.parse(fa.parts[1].secret); delete lost.next;
  await assert.rejects(() => Q.importSecret(JSON.stringify({ ...fa, parts: [fa.parts[0], { ...fa.parts[1], secret: JSON.stringify(lost) }] })), /no sound counter/);
});

test('registry: 0x0002 is kept for the wallet scheme', () => {
  const of = (name) => ({ id: 0x0002, name, keygen() {}, sign() {}, verify() {} });
  assert.throws(() => Q.register(of('something else')), /kept for secp256k1-wallet/);
});
test('registry: a name is held by one scheme', () => {
  assert.throws(() => Q.register({ id: 0x7002, name: 'Ed25519', keygen() {}, sign() {}, verify() {} }), /name Ed25519 is taken/);
});

test('the one-file bundle is what the sources make, and works with them', async () => {
  const root = fileURLToPath(new URL('..', import.meta.url));
  let out; try { out = execFileSync('python3', [root + 'tools/bundle.py', '--check'], { encoding: 'utf8' }); } catch (e) { if (e.code === 'ENOENT') return; assert.fail('dist/qsig.js is stale: run tools/bundle.py'); }
  assert.match(out, /current/);
  const D = await import('../dist/qsig.js'), k = await D.keygen(['Ed25519', 'QS-HASH-1'], { 'QS-HASH-1': { height: 2 } }), m = enc.encode('m');
  assert.equal(await Q.verify(k.publicKey, m, await D.sign(k.secret, m, 'c'), 'c'), true);
});
