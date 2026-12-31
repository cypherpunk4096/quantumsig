# quantumsig

Signatures that can change scheme without changing shape. In-house, no dependencies, **begun 2026-12-24: unaudited,
not for anything of value yet.**

The signatures every chain and every Arweave bundler checks today (RSA, ECDSA, Ed25519) fall to a large quantum
computer. Nothing here changes what those networks check. quantumsig is the signature we carry **beside** theirs,
checked by our own tools: a publish, a record or a login can hold proof that survives the classical schemes.

**qsig** is its short name where it is used: `qsig.js`, the `qsig.json` beside a publish, the tick box in the
OVERLORD Names minter. All of it explained, with the format and how to check one yourself:
[docs/QSIG.md](docs/QSIG.md).

## What is here

| file | what |
|---|---|
| `quantumsig.js` | the envelope, the registry of schemes, `keygen` · `sign` · `verify` · `describe` · `fingerprint`, the key file (`exportSecret` · `importSecret`) and the counters (`left` · `counters` · `advance`) |
| `schemes/hash1.js` | **QS-HASH-1**: a hash-based signature (Winternitz one-time keys under a Merkle tree). Rests on SHA-256 alone |
| `schemes/ed25519.js` | Ed25519 through the platform's WebCrypto: the classical half of a hybrid |
| `sha256.js` | SHA-256, synchronous, checked against the platform's own |
| `dist/qsig.js` | the module in one file, made by `tools/bundle.py`. It is a module: load it with `type="module"` |
| `test/` | `npm test` (Node 20 or later): 18 tests |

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
| `0x0002` | secp256k1-wallet: an Ethereum wallet's `personal_sign` over SHA-256 of the bound bytes | kept: written in a repository that is not public yet, taken with `register()` (classical) |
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
(FIPS 205) and does not interoperate with them. Its format is pinned by one fixed key and signature in the tests,
which a second implementation written from the format (Python, 2026-12-24) reproduced byte for byte. That shows
the encoding is what it says, not that the scheme is secure.

**It suits one writer that signs seldom** (a publisher, a minter). It does not suit logins or anything signed from
more than one place: the stateless scheme (SLH-DSA) is the one for those, and it is not written yet.

## The key file and the counter

```js
const file = await Q.exportSecret(key.secret);         // text; it holds the secrets in the clear: encrypt it yourself
const key2 = await Q.importSecret(file, { atLeast: { 'QS-HASH-1': 12 } });   // never below what is known to be used
Q.left(key2);                                           // signatures left
Q.advance(key2, await Q.counters(publicKey, message, signature, context));   // move past a published signature
```

- A key file whose counter is missing or is not a whole number in range is **refused**, and such a key will not sign.
- A key file must match its own public key, part by part.
- `counters()` verifies the signature before it reports anything: a forged envelope can name any counter.
- A counter only moves up, and never past the key's end.

## What is not done

- No audit, no review outside the author. No side-channel work.
- No stateless scheme (SLH-DSA) and no lattice scheme (ML-DSA): the ids are kept for them.
- No on-chain verifier, and no place it is used yet. Intended first uses: a signature beside an Arweave publish
  from the overlord minter, and the signature surface of contracts that take `bytes`.
- Secrets are plain objects in memory, and the key file is clear text. Encrypting and keeping them is the caller's work.
- `fingerprint` is a label, not a proof: 16 bytes can be collided on purpose. Compare whole key sets to trust one.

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
