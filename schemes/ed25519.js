// SPDX-License-Identifier: GPL-3.0-or-later
/* Ed25519 through the platform's own WebCrypto. NOT quantum-safe: it is here as the classical half of a hybrid
 * signature, so that a signature is no weaker today than the one everyone already trusts. */
export const ed25519 = {
  id: 0x0001, name: 'Ed25519', stateful: false, quantum: 'none: broken by a large quantum computer',
  async keygen() {
    const pair = await crypto.subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify']);
    return { publicKey: new Uint8Array(await crypto.subtle.exportKey('raw', pair.publicKey)), secret: pair.privateKey };
  },
  async sign(secret, msg) { return new Uint8Array(await crypto.subtle.sign({ name: 'Ed25519' }, secret, msg)); },
  /** The secret as text (PKCS#8 in hex), and back. */
  async exportSecret(secret) { return [...new Uint8Array(await crypto.subtle.exportKey('pkcs8', secret))].map((x) => x.toString(16).padStart(2, '0')).join(''); },
  async importSecret(text) { return crypto.subtle.importKey('pkcs8', Uint8Array.from(text.match(/../g).map((x) => parseInt(x, 16))), { name: 'Ed25519' }, true, ['sign']); },
  /** The public key this secret signs for (the key must be extractable, as made and imported here). */
  async publicOf(secret) { const x = (await crypto.subtle.exportKey('jwk', secret)).x.replace(/-/g, '+').replace(/_/g, '/'); return Uint8Array.from(atob(x), (c) => c.charCodeAt(0)); },
  async verify(publicKey, msg, sig) {
    try { const k = await crypto.subtle.importKey('raw', publicKey, { name: 'Ed25519' }, false, ['verify']); return await crypto.subtle.verify({ name: 'Ed25519' }, k, sig, msg); }
    catch (e) { return false; }
  },
};
