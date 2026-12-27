// SPDX-License-Identifier: GPL-3.0-or-later
/* quantumsig: signatures that can change scheme without changing shape.
 *
 * A signature here is `bytes`: an envelope holding one or more parts, each made by a named scheme. A verifier asks
 * that EVERY part be good, so a hybrid (a classical part and a post-quantum part) is as strong as the stronger of
 * the two. New schemes are added with register(); nothing that holds a signature or a key has to change.
 *
 *   envelope  = "QSIG" | version(1) = 1 | parts(1) | part...
 *   key set   = "QPUB" | version(1) = 1 | parts(1) | part...
 *   part      = scheme id (2, big-endian) | length (4, big-endian) | bytes
 *
 * What a part signs is not the bare message: it is bound to this format, the purpose given (context) and the whole
 * key set, so a part cannot be lifted into another envelope, another use, or a set with a scheme taken away.
 *   signed    = "quantumsig/1\0" | len(context)(2) | context | sha256(key set) | message
 *
 * No dependencies. Runs in a browser and in Node 20 or later. Unaudited: see README.md. */
import { sha256 } from './sha256.js';
import { ed25519 } from './schemes/ed25519.js';
import { hash1 } from './schemes/hash1.js';

export const VERSION = 1;
const enc = new TextEncoder(), SIG = enc.encode('QSIG'), PUB = enc.encode('QPUB'), HEAD = enc.encode('quantumsig/1\0');
const schemes = new Map();

/** Ids kept for schemes not written yet, so they are never given to anything else. */
export const RESERVED = { 0x0002: 'secp256k1-wallet', 0x0201: 'ML-DSA-44 (FIPS 204)', 0x0202: 'ML-DSA-65 (FIPS 204)', 0x0203: 'ML-DSA-87 (FIPS 204)', 0x0301: 'SLH-DSA-SHA2-128s (FIPS 205)', 0x0401: 'Falcon-1024' };

/** Add a scheme: { id (1..65535), name, stateful, keygen(opts), sign(secret, msg), verify(publicKey, msg, sig) }. */
export function register(s) {
  for (const f of ['keygen', 'sign', 'verify']) if (typeof s[f] !== 'function') throw new Error('A scheme needs ' + f + '()');
  if (!Number.isInteger(s.id) || s.id < 1 || s.id > 0xffff) throw new Error('A scheme id is 1 to 65535');
  if (schemes.has(s.id) && schemes.get(s.id) !== s) throw new Error('Scheme id ' + s.id + ' is taken by ' + schemes.get(s.id).name);
  if (typeof s.name !== 'string' || !s.name) throw new Error('A scheme needs a name');
  for (const o of schemes.values()) if (o !== s && o.name === s.name) throw new Error('The name ' + s.name + ' is taken by scheme id ' + o.id);
  if (RESERVED[s.id] && !RESERVED[s.id].startsWith(s.name)) throw new Error('Scheme id ' + s.id + ' is kept for ' + RESERVED[s.id]);
  schemes.set(s.id, s); return s;
}
export const scheme = (idOrName) => schemes.get(idOrName) ?? [...schemes.values()].find((s) => s.name === idOrName);
export const list = () => [...schemes.values()].map((s) => ({ id: s.id, name: s.name, stateful: !!s.stateful, quantum: s.quantum ?? '' }));
register(ed25519); register(hash1);

function pack(magic, parts) {
  if (!parts.length || parts.length > 255) throw new Error('1 to 255 parts');
  const out = new Uint8Array(6 + parts.reduce((n, p) => n + 6 + p.bytes.length, 0)), v = new DataView(out.buffer);
  out.set(magic, 0); out[4] = VERSION; out[5] = parts.length; let o = 6;
  for (const p of parts) { v.setUint16(o, p.id); v.setUint32(o + 2, p.bytes.length); out.set(p.bytes, o + 6); o += 6 + p.bytes.length; }
  return out;
}
function unpack(magic, bytes) {
  if (!(bytes instanceof Uint8Array) || bytes.length < 6) throw new Error('Too short');
  for (let i = 0; i < 4; i++) if (bytes[i] !== magic[i]) throw new Error('Not a quantumsig ' + (magic === SIG ? 'signature' : 'key set'));
  if (bytes[4] !== VERSION) throw new Error('Version ' + bytes[4] + ' is not known');
  const v = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength), parts = []; let o = 6;
  for (let i = 0; i < bytes[5]; i++) {
    if (o + 6 > bytes.length) throw new Error('Cut short');
    const id = v.getUint16(o), len = v.getUint32(o + 2); if (o + 6 + len > bytes.length) throw new Error('Cut short');
    parts.push({ id, bytes: bytes.subarray(o + 6, o + 6 + len) }); o += 6 + len;
  }
  if (o !== bytes.length || !parts.length) throw new Error('Bytes left over');
  return parts;
}
function bound(context, keySet, message) {
  const c = enc.encode(context ?? ''); if (c.length > 0xffff) throw new Error('The context is too long');
  const h = sha256(keySet), out = new Uint8Array(HEAD.length + 2 + c.length + 32 + message.length); let o = 0;
  out.set(HEAD, o); o += HEAD.length; out[o] = c.length >> 8; out[o + 1] = c.length & 255; o += 2; out.set(c, o); o += c.length; out.set(h, o); o += 32; out.set(message, o);
  return out;
}

/** Make a key of one or more schemes, e.g. keygen(['Ed25519', 'QS-HASH-1'], { 'QS-HASH-1': { height: 8 } }).
 *  Returns { publicKey: bytes (the key set), secret: { parts: [{ id, secret }], publicKey } }. Two parts of one scheme are refused. */
export async function keygen(names = ['Ed25519', 'QS-HASH-1'], opts = {}) {
  const made = [];
  for (const n of names) {
    const s = scheme(n); if (!s) throw new Error('No scheme ' + n);
    if (made.some((m) => m.id === s.id)) throw new Error(s.name + ' is asked for twice');
    const k = await s.keygen(opts[s.name] ?? opts[s.id] ?? {}); made.push({ id: s.id, publicKey: k.publicKey, secret: k.secret });
  }
  const publicKey = pack(PUB, made.map((m) => ({ id: m.id, bytes: m.publicKey })));
  return { publicKey, secret: { publicKey, parts: made.map((m) => ({ id: m.id, secret: m.secret })) } };
}
/** Sign with every part of the key. context names the use ('arweave-manifest', 'login', ...). Returns the envelope.
 *  With a stateful part, store the secret's new state before letting the signature out. */
export async function sign(secret, message, context = '') {
  const m = bound(context, secret.publicKey, message), parts = [];
  for (const p of secret.parts) parts.push({ id: p.id, bytes: await schemes.get(p.id).sign(p.secret, m) });
  return pack(SIG, parts);
}
/** True only if the envelope has exactly the key set's schemes, in its order, and every part is good.
 *  opts.need: names or ids the key set must hold, e.g. { need: ['QS-HASH-1'] }: refuses a key set without them. */
export async function verify(publicKey, message, signature, context = '', opts = {}) {
  let keys, sigs; try { keys = unpack(PUB, publicKey); sigs = unpack(SIG, signature); } catch (e) { return false; }
  if (keys.length !== sigs.length) return false;
  if (new Set(keys.map((k) => k.id)).size !== keys.length) return false;
  for (const n of opts.need ?? []) { const s = scheme(n); if (!s || !keys.some((k) => k.id === s.id)) return false; }
  const m = bound(context, publicKey, message);
  for (let i = 0; i < keys.length; i++) {
    const s = schemes.get(keys[i].id); if (!s || sigs[i].id !== keys[i].id) return false;
    let ok = false; try { ok = await s.verify(keys[i].bytes, m, sigs[i].bytes); } catch (e) { ok = false; }
    if (ok !== true) return false;
  }
  return true;
}
/** The whole secret as text, to keep in a file, and back. It carries each stateful part's counter: with such a
 *  part, save it again after EVERY signature, before the signature leaves, and never go back to an older copy.
 *  opts.atLeast { scheme name: n }: on the way back, a stateful part's counter is moved up to n if it is lower
 *  (what is known to have been signed already, e.g. from what is published). It is never moved down. */
export async function exportSecret(secret) {
  const hex = (b) => [...b].map((x) => x.toString(16).padStart(2, '0')).join(''), parts = [];
  for (const p of secret.parts) { const s = schemes.get(p.id); if (!s.exportSecret) throw new Error(s.name + ' cannot be written out'); parts.push({ id: p.id, name: s.name, secret: await s.exportSecret(p.secret) }); }
  return JSON.stringify({ qsig: VERSION, publicKey: hex(secret.publicKey), fingerprint: fingerprint(secret.publicKey), parts });
}
export async function importSecret(text, opts = {}) {
  const j = JSON.parse(text); if (!j || j.qsig !== VERSION || !Array.isArray(j.parts) || typeof j.publicKey !== 'string' || !/^([0-9a-f]{2})+$/.test(j.publicKey)) throw new Error('Not a qsig key file');
  const same = (a, b) => a.length === b.length && a.every((x, i) => x === b[i]);
  const publicKey = Uint8Array.from(j.publicKey.match(/../g).map((x) => parseInt(x, 16))), keys = unpack(PUB, publicKey), parts = [];
  if (keys.length !== j.parts.length) throw new Error('The key file does not match its public key');
  for (let i = 0; i < j.parts.length; i++) {
    const s = schemes.get(j.parts[i].id); if (!s || !s.importSecret || keys[i].id !== s.id) throw new Error('The key file names a scheme that is not known here');
    const secret = await s.importSecret(j.parts[i].secret), least = (opts.atLeast ?? {})[s.name];
    if (!s.publicOf || !same(await s.publicOf(secret), keys[i].bytes)) throw new Error('The key file does not match its public key');
    if (s.stateful && least !== undefined) s.moveTo(secret, least);
    parts.push({ id: s.id, secret });
  }
  return { publicKey, parts };
}
/** The counters a signature used, by scheme name: { 'QS-HASH-1': 4 }. Stateless parts are left out.
 *  The signature is VERIFIED first and refused if it is not good: a forged envelope could name any counter, and
 *  moving a key past a forged counter would spend the key. */
export async function counters(publicKey, message, signature, context = '') {
  if (await verify(publicKey, message, signature, context) !== true) throw new Error('The signature is not good; its counters are not to be believed');
  const out = {}; for (const p of unpack(SIG, signature)) { const s = schemes.get(p.id); if (s && s.stateful && s.counterOf) out[s.name] = s.counterOf(p.bytes); } return out;
}
/** Move a key past counters known to be used (from counters() of what it has published). Never moves one down,
 *  never past the key's end. */
export function advance(secret, used) {
  for (const p of secret.parts) { const s = schemes.get(p.id), n = used[s.name]; if (s.stateful && n !== undefined) s.moveTo(p.secret, n + 1); }
}
/** How many signatures a key has left: the least over its stateful parts, or Infinity. */
export function left(secret) { let n = Infinity; for (const p of secret.parts) { const s = schemes.get(p.id); if (s.stateful && s.left) n = Math.min(n, s.left(p.secret)); } return n; }
/** What a key set or an envelope holds: [{ id, name, bytes }]. For showing, not for trusting. */
export function describe(bytes) {
  const magic = bytes[1] === 0x53 ? SIG : PUB;   // "QSIG" or "QPUB"
  return unpack(magic, bytes).map((p) => ({ id: p.id, name: (schemes.get(p.id) ?? {}).name ?? RESERVED[p.id] ?? 'unknown', bytes: p.bytes.length }));
}
/** A short name for a key set: the first 16 bytes of its SHA-256, in hex. For showing and for finding a key, not
 *  for trusting: 16 bytes can be collided on purpose with about 2^64 work. Compare whole key sets to trust one. */
export const fingerprint = (publicKey) => [...sha256(publicKey).subarray(0, 16)].map((x) => x.toString(16).padStart(2, '0')).join('');
export { sha256 };
