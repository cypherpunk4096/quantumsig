# quantumsig

Signatures that can change scheme without changing shape. In-house, no dependencies, **begun 2026-12-24: unaudited,
not for anything of value yet.**

The signatures every chain and every Arweave bundler checks today (RSA, ECDSA, Ed25519) fall to a large quantum
computer. Nothing here changes what those networks check. quantumsig is the signature we carry **beside** theirs,
checked by our own tools: a publish, a record or a login can hold proof that survives the classical schemes.

## What is here

| file | what |
|---|---|
| `quantumsig.js` | the envelope, the registry of schemes, `keygen` · `sign` · `verify` · `describe` · `fingerprint` |
| `schemes/hash1.js` | **QS-HASH-1**: a hash-based signature (Winternitz one-time keys under a Merkle tree). Rests on SHA-256 alone |
| `schemes/ed25519.js` | Ed25519 through the platform's WebCrypto: the classical half of a hybrid |
| `sha256.js` | SHA-256, synchronous, checked against the platform's own |
| `test/` | `npm test` (Node 20 or later): 9 tests |

```js
import * as Q from './quantumsig.js';
const key = await Q.keygen(['Ed25519', 'QS-HASH-1']);            // a hybrid key: 256 signatures
const sig = await Q.sign(key.secret, bytes, 'arweave-manifest');  // then store the secret's new state
await Q.verify(key.publicKey, bytes, sig, 'arweave-manifest', { need: ['QS-HASH-1'] });   // true
```

## The shape

```
signature = "QSIG" | version 1 | parts | part...        key set = "QPUB" | version 1 | parts | part...
part      = scheme id (2 bytes) | length (4 bytes) | bytes
signed    = "quantumsig/1\0" | len(context) | context | sha256(key set) | message
```

- **Every part must be good.** A hybrid is as strong as its stronger part.
- **A part is bound to the whole key set and to the context**, so it cannot be lifted into another envelope,
  another use, or a key set with the post-quantum scheme taken away. A caller can also require a scheme: `need`.
- **Signatures are `bytes`, of any length.** Nothing that stores or carries one assumes 64 or 65.

## Adding a scheme

```js
Q.register({ id, name, stateful, keygen(opts), sign(secret, msg), verify(publicKey, msg, sig) });
```

| id | scheme | state |
|---|---|---|
| `0x0001` | Ed25519 | here (classical) |
| `0x0101` | QS-HASH-1 | here |
| `0x0201`–`0x0203` | ML-DSA-44 / 65 / 87 (FIPS 204) | id kept, not written |
| `0x0301` | SLH-DSA-SHA2-128s (FIPS 205) | id kept, not written |
| `0x0401` | Falcon-1024 | id kept, not written |

## QS-HASH-1, and its one hard rule

Public key 65 bytes, signature 2,436 bytes at height 8. Measured on this machine: about 1.5 s to make a hybrid key,
a few milliseconds to sign or verify.

**It is stateful.** A key signs 2^height messages, each with its own leaf, and **a leaf used twice gives the key
away**. `sign()` moves the counter before it returns; store the secret's new state before the signature leaves,
and never restore an older copy (no backups that roll back, no two machines on one key).

It is the textbook construction in our own encoding. It does **not** claim to be XMSS (RFC 8391) or SLH-DSA
(FIPS 205), does not interoperate with them, and has no published test vectors but its own tests.

## What is not done

- No audit, no review outside the author. No side-channel work.
- No stateless scheme (SLH-DSA) and no lattice scheme (ML-DSA): the ids are kept for them.
- No on-chain verifier, and no place it is used yet. Intended first uses: a signature beside an Arweave publish
  from the overlord minter, and the signature surface of contracts that take `bytes`.
- Secrets are plain objects in memory. Keeping them is the caller's work.

## cypherpunk4096

The mark is all-or-nothing and belongs to a deployed artifact; this module reports each commitment and does not
claim the mark · https://github.com/cypherpunk4096/standard

```
I   determinism      n/a      no contract; the same seed makes the same key, by test
II  zero deps        met      imports nothing outside this folder; no network at build or run
III green checkmark  n/a      no bytecode here. Self-tested, never "verified"
IV  precision        met      integers and bytes only
V   quantum          not met  this is the work toward it: bytes-shaped, crypto-agile, hybrid; unaudited, and
                              no migration route or verifier is published yet
```

GPL-3.0-or-later. BANKON (c) PYTHAI 2026 · Professor Codephreak.
