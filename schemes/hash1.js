// SPDX-License-Identifier: GPL-3.0-or-later
/* QS-HASH-1: a hash-based signature. Its only assumption is SHA-256, which no known quantum algorithm breaks
 * (Grover's search halves the exponent; 256 bits leave 128).
 *
 * It is the classic construction: one-time signatures (Winternitz, w = 16, with a checksum) whose public keys are
 * the leaves of a Merkle tree; the tree's root is the public key. Every hash is keyed by the public seed and by an
 * address saying where in the structure it is used, as in XMSS and SPHINCS+. Every hash has one layout:
 * domain | address (16, its first 4 bytes say what the hash is for) | public seed | the rest. It is OUR OWN ENCODING: it does not
 * claim to be RFC 8391 (XMSS) or FIPS 205 (SLH-DSA), is not interoperable with them, and HAS NOT BEEN AUDITED.
 *
 * STATEFUL. A key signs 2^height messages, each with its own leaf, and A LEAF USED TWICE GIVES THE KEY AWAY.
 * sign() takes the next leaf and moves the counter in the secret object before it returns; whoever keeps the
 * secret must store the moved counter BEFORE letting the signature out, and must never restore an older copy.
 *
 * Sizes, height 8 (256 signatures): public key 65 bytes, signature 2,436 bytes.
 *   public key  = seed(32) | root(32) | height(1)
 *   signature   = leaf(4) | r(32) | 67 chain values (32 each) | height path nodes (32 each)
 */
import { sha256 } from '../sha256.js';

const N = 32, LEN1 = 64, LEN2 = 3, LEN = LEN1 + LEN2, WMAX = 15;
const T_CHAIN = 0, T_LEAF = 1, T_NODE = 2, T_SECRET = 3, T_MSG = 4;
const DOMAIN = new TextEncoder().encode('quantumsig/QS-HASH-1/v1\0');

/** The address of one hash: what it is for (type) and where (a, b, c). 16 bytes. */
function addr(type, a, b, c) {
  const x = new Uint8Array(16), v = new DataView(x.buffer);
  v.setUint32(0, type); v.setUint32(4, a >>> 0); v.setUint32(8, b >>> 0); v.setUint32(12, c >>> 0); return x;
}
const u32 = (n) => { const x = new Uint8Array(4); new DataView(x.buffer).setUint32(0, n >>> 0); return x; };
const eq = (a, b) => { if (a.length !== b.length) return false; let d = 0; for (let i = 0; i < a.length; i++) d |= a[i] ^ b[i]; return d === 0; };

/** One chain: `steps` hashes on from position `start`. */
function chain(seed, x, leaf, i, start, steps) {
  for (let s = start; s < start + steps; s++) x = sha256(DOMAIN, addr(T_CHAIN, leaf, i, s), seed, x);
  return x;
}
/** The 67 digits (0..15) a digest is signed as: its 64 nibbles, then 3 for the checksum that stops a forger raising them. */
function digits(d) {
  const out = new Uint8Array(LEN); let sum = 0;
  for (let i = 0; i < N; i++) { out[2 * i] = d[i] >> 4; out[2 * i + 1] = d[i] & 15; }
  for (let i = 0; i < LEN1; i++) sum += WMAX - out[i];
  out[LEN1] = (sum >> 8) & 15; out[LEN1 + 1] = (sum >> 4) & 15; out[LEN1 + 2] = sum & 15;
  return out;
}
const secretOf = (skSeed, seed, leaf, i) => sha256(DOMAIN, addr(T_SECRET, leaf, i, 0), seed, skSeed);
const leafOf = (seed, leaf, tops) => sha256(DOMAIN, addr(T_LEAF, leaf, 0, 0), seed, ...tops);
const nodeOf = (seed, height, index, l, r) => sha256(DOMAIN, addr(T_NODE, height, index, 0), seed, l, r);
/** The digest that is signed: bound to the key, the leaf and fresh randomness, so a collision found ahead of time is no use. */
const digestOf = (r, seed, root, leaf, msg) => sha256(DOMAIN, addr(T_MSG, leaf, 0, 0), seed, root, r, msg);

function leafKey(skSeed, seed, leaf) {
  const tops = []; for (let i = 0; i < LEN; i++) tops.push(chain(seed, secretOf(skSeed, seed, leaf, i), leaf, i, 0, WMAX));
  return leafOf(seed, leaf, tops);
}
/** Every level of the tree, leaves first. levels[h][0] is the root. */
function tree(seed, leaves) {
  const levels = [leaves];
  for (let h = 0; levels[h].length > 1; h++) {
    const row = []; for (let i = 0; i < levels[h].length; i += 2) row.push(nodeOf(seed, h + 1, i >> 1, levels[h][i], levels[h][i + 1]));
    levels.push(row);
  }
  return levels;
}

/** The counter must be a whole number from 0 to 2^height. Anything else (missing, text, a fraction) is refused:
 *  a counter that is not a number would sign every message with leaf 0, and a leaf used twice gives the key away. */
function nextOf(secret) {
  const n = secret.next, h = secret.height;
  if (!Number.isInteger(h) || h < 1 || h > 16 || !Number.isInteger(n) || n < 0 || n > 1 << h) throw new Error('This key has no sound counter. Do not sign with it.');
  return n;
}
const unhex = (h, bytes) => { if (typeof h !== 'string' || h.length !== bytes * 2 || !/^[0-9a-f]*$/.test(h)) throw new Error('Not a QS-HASH-1 secret'); return Uint8Array.from(h.match(/../g).map((x) => parseInt(x, 16))); };

export const hash1 = {
  id: 0x0101, name: 'QS-HASH-1', stateful: true, quantum: 'hash-based: rests on SHA-256 alone',
  /** opts.height 1..16 (default 8: 256 signatures). opts.seed: 64 bytes to make the key from (tests); else random. */
  async keygen(opts = {}) {
    const height = opts.height ?? 8; if (!Number.isInteger(height) || height < 1 || height > 16) throw new Error('height is 1 to 16');
    const rnd = opts.seed ?? crypto.getRandomValues(new Uint8Array(64)); if (rnd.length !== 64) throw new Error('seed is 64 bytes');
    const skSeed = rnd.slice(0, 32), seed = rnd.slice(32), leaves = [];
    for (let i = 0; i < 1 << height; i++) leaves.push(leafKey(skSeed, seed, i));
    const levels = tree(seed, leaves), root = levels[height][0];
    const publicKey = new Uint8Array(65); publicKey.set(seed, 0); publicKey.set(root, 32); publicKey[64] = height;
    return { publicKey, secret: { scheme: 'QS-HASH-1', height, skSeed, seed, root, levels, next: 0 } };
  },
  /** The leaf a signature used: what a stateful key must never use again. */
  counterOf(sig) { return new DataView(sig.buffer, sig.byteOffset, 4).getUint32(0); },
  /** How many signatures the key has left. */
  left(secret) { return (1 << secret.height) - nextOf(secret); },
  /** The public key this secret signs for. */
  publicOf(secret) { const p = new Uint8Array(65); p.set(secret.seed, 0); p.set(secret.root, 32); p[64] = secret.height; return p; },
  /** Move the counter up to n if it is lower; never down, never past the end. */
  moveTo(secret, n) { const now = nextOf(secret); if (!Number.isInteger(n) || n < 0) throw new Error('A counter is a whole number'); secret.next = Math.max(now, Math.min(n, 1 << secret.height)); },
  /** The 67 digits a digest is signed as (for tests). */
  digits,
  /** opts.r: the 32 bytes of randomness to use (test vectors only); else fresh. */
  async sign(secret, msg, opts = {}) {
    const leaf = nextOf(secret); if (leaf >= 1 << secret.height) throw new Error('This key has signed all it can. Make a new key.');
    secret.next = leaf + 1;   // moved first: a failure after this wastes a leaf, which is safe; reusing one is not
    const r = opts.r ?? crypto.getRandomValues(new Uint8Array(N)); if (!(r instanceof Uint8Array) || r.length !== N) throw new Error('r is 32 bytes');
    const d = digits(digestOf(r, secret.seed, secret.root, leaf, msg));
    const sig = new Uint8Array(4 + N + LEN * N + secret.height * N); let o = 0;
    sig.set(u32(leaf), o); o += 4; sig.set(r, o); o += N;
    for (let i = 0; i < LEN; i++) { sig.set(chain(secret.seed, secretOf(secret.skSeed, secret.seed, leaf, i), leaf, i, 0, d[i]), o); o += N; }
    for (let h = 0, idx = leaf; h < secret.height; h++, idx >>= 1) { sig.set(secret.levels[h][idx ^ 1], o); o += N; }
    return sig;
  },
  async verify(publicKey, msg, sig) {
    if (!(publicKey instanceof Uint8Array) || publicKey.length !== 65) return false;
    const seed = publicKey.subarray(0, 32), root = publicKey.subarray(32, 64), height = publicKey[64];
    if (height < 1 || height > 16 || !(sig instanceof Uint8Array) || sig.length !== 4 + N + LEN * N + height * N) return false;
    const leaf = new DataView(sig.buffer, sig.byteOffset, 4).getUint32(0); if (leaf >= 1 << height) return false;
    const r = sig.subarray(4, 4 + N), d = digits(digestOf(r, seed, root, leaf, msg)), tops = []; let o = 4 + N;
    for (let i = 0; i < LEN; i++) { tops.push(chain(seed, sig.slice(o, o + N), leaf, i, d[i], WMAX - d[i])); o += N; }
    let node = leafOf(seed, leaf, tops);
    for (let h = 0, idx = leaf; h < height; h++, idx >>= 1) { const sib = sig.subarray(o, o + N); o += N; node = idx & 1 ? nodeOf(seed, h + 1, idx >> 1, sib, node) : nodeOf(seed, h + 1, idx >> 1, node, sib); }
    return eq(node, root);
  },
  /** The secret as JSON-safe text, counter included, and back. Store it before a signature leaves; never restore an older one. */
  exportSecret(s) { const hex = (b) => [...b].map((x) => x.toString(16).padStart(2, '0')).join(''); return JSON.stringify({ scheme: s.scheme, height: s.height, skSeed: hex(s.skSeed), seed: hex(s.seed), next: s.next }); },
  async importSecret(text) {
    const j = JSON.parse(text);
    if (!j || j.scheme !== 'QS-HASH-1') throw new Error('Not a QS-HASH-1 secret');
    nextOf(j);   // refuse a missing or damaged counter BEFORE the key can sign
    const seed64 = new Uint8Array(64); seed64.set(unhex(j.skSeed, 32), 0); seed64.set(unhex(j.seed, 32), 32);
    const k = await this.keygen({ height: j.height, seed: seed64 }); k.secret.next = j.next; return k.secret;
  },
};
