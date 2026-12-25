# qsig, explained in full

**qsig** is the short name of quantumsig where it is used: the file `qsig.js`, the file `qsig.json` beside a publish,
the tick box in the OVERLORD Names minter. This page says what it is, what it proves, what it does not, how it is
built, and how to use it. It was begun 2026-12-24 and **has not been audited**.

## 1. The problem

Every signature a network checks today is RSA, ECDSA or Ed25519. Arweave bundlers, Solana, Ethereum, the names on
ar.io: all of them. A quantum computer large enough to run Shor's algorithm recovers the private key from the
public key for all three. No such machine is known to exist. Arweave data is kept for good, so a signature made
today is still read in the years when one might.

We cannot change what those networks check. A bundler accepts the signature types it accepts, and a post-quantum
one is not among them.

## 2. What qsig is

A **second signature, carried beside the network's own**, checked by our tools and by anyone's.

- The network's signature stays as it is and is still what makes the publish valid there.
- qsig adds a statement of what was published, signed with a key that a quantum computer does not break.
- The network ignores it. Nothing about the publish depends on it. It is **optional**.

## 3. What a qsig proves, and what it does not

| it proves | it does not prove |
|---|---|
| the holder of one particular qsig key signed this exact list of files, by path and Arweave id | who that holder is |
| nothing in that list was changed, added or taken away since | who owns the name: the wallet does |
| the same key signed version after version, when a page keeps one key | when it was signed: the date is the signer's own word |

A qsig is a **mark of one hand**. The first one a reader sees is taken on trust, as a new SSH host key is; after
that, a page whose qsig key changes is saying that another hand signed it. A key is named by its **fingerprint**,
the first 16 bytes of SHA-256 of the key set, in hex.

## 4. The pieces

| piece | what |
|---|---|
| `quantumsig.js` | the envelope, the registry of schemes, `keygen` `sign` `verify` `describe` `fingerprint`, key files (`exportSecret` `importSecret`), counters (`counters` `advance` `left`) |
| `schemes/hash1.js` | **QS-HASH-1**, the post-quantum part |
| `schemes/ed25519.js` | Ed25519 from the platform's WebCrypto, the classical part |
| `sha256.js` | SHA-256, synchronous |
| `dist/qsig.js` | all of the above in one file for a page, made by `python3 tools/bundle.py` |

### The envelope

```
signature = "QSIG" | version 1 | parts | part...        key set = "QPUB" | version 1 | parts | part...
part      = scheme id (2 bytes) | length (4 bytes) | bytes
signed    = "quantumsig/1\0" | len(context) | context | sha256(key set) | message
```

- **A key is a set of keys**, one per scheme, and a signature is one part per scheme. qsig keys are **hybrid**:
  Ed25519 and QS-HASH-1 together.
- **Every part must be good** for the signature to hold. A forger has to break both schemes, so the hybrid is as
  strong as its stronger part: if QS-HASH-1 turned out to be flawed, Ed25519 still stands today; when Ed25519
  falls to a quantum computer, QS-HASH-1 still stands.
- **Each part signs the whole key set and the context**, not the message alone. A part cannot be lifted into
  another envelope, into another use (the context is a short text such as `overlord-publish`), or into a key set
  from which the post-quantum scheme was taken away.
- **A verifier can require a scheme**: `verify(..., { need: ['QS-HASH-1'] })` refuses a signature that has no
  post-quantum part, however good the rest is.
- **A signature is `bytes` of any length.** Nothing assumes 64 or 65. New schemes are added with `register()`
  under a new id, and old signatures still read.

### QS-HASH-1

A hash-based signature. Its only assumption is that SHA-256 is hard to invert and to collide. The best known
quantum attack on a hash is Grover's search, which halves the exponent: 256 bits leave about 128.

- **One-time keys:** Winternitz, w = 16. The message hash is written as 64 hex digits plus a 3-digit checksum; for
  each of the 67 digits the signature shows a value part-way along a chain of hashes, and the verifier walks the
  rest of the chain. A one-time key may sign **one** message.
- **Many of them under one root:** 2^height one-time public keys are the leaves of a Merkle tree, and the root is
  the public key. A signature names its leaf and gives the path from that leaf to the root.
- **Sizes at height 8:** 256 signatures to a key; public key 65 bytes (`seed 32 | root 32 | height 1`); signature
  2,436 bytes (`leaf 4 | r 32 | 67 × 32 | 8 × 32`). A hybrid key takes about 1.5 seconds to make in a browser,
  nearly all of it building the tree; signing and checking take milliseconds.
- **Every hash is keyed** by the public seed and by an address saying where in the structure it is, as XMSS does.

It is the textbook construction **in our own encoding**. It is not XMSS (RFC 8391) and not SLH-DSA (FIPS 205),
does not interoperate with either, and has no test vectors but its own tests.

## 5. The one hard rule: a place in the key is used once

QS-HASH-1 is **stateful**. Each signature uses the next leaf, and **a leaf used for two different messages gives
enough away to forge**. A key therefore carries a counter, and the counter must never go back.

What the module does about it:

1. `sign()` moves the counter in the secret before it returns.
2. `exportSecret()` writes the secret **with its counter**, and `importSecret()` refuses a file whose counter is
   missing or damaged, or whose secret does not match its public key. Save it after every signature, before the signature
   leaves; keep the newest copy and do not use an older one.
3. `counters(publicKey, message, signature, context)` reads the leaf a signature used, **after checking that the
   signature is good**: a forged one could name any leaf and spend the key. `advance(secret, used)` then moves a
   key past it. So a key loaded from an old file can be moved past what it is known to have signed. It is never
   moved down, and never past the key's end.
4. `left(secret)` says how many signatures remain. At zero, make a new key.

What still goes wrong: **one key file used in two places at once**, or an old file used for a signature that was
never published anywhere the guard can see. Treat a qsig key as living in one place.

## 6. qsig in the OVERLORD Names minter

On the Publish tab there is a tick box, **Sign this publish with qsig**. It is off unless ticked.

1. **Make a key** (or **Load my key file**). The page keeps the key in memory only; the key file is handed to you
   as a download. Whoever has that file can sign as you. Without it the key is gone.
2. **Publish.** The files are uploaded as always. Then the page writes a statement of what it uploaded, signs it,
   and uploads that as one more file, `qsig.json`. The list of files (the manifest) includes it. The network's own
   signatures are unchanged.
3. **A new key file is handed over** at each signature, named with its fingerprint and its next place
   (`overlord-qsig-1a2b3c4d-next7.json`). Keep the newest.
4. **The guard:** before signing, the page reads `qsig.json` from the page the name now opens. If that signature
   checks under this key, the key is moved past that place. An old key file loaded by mistake then signs with a fresh
   place and not a used one.
5. **Check:** in a name's History, the **qsig** button on a publish reads its `qsig.json`, compares the signed
   list with the files that publish really holds, and checks the signature, requiring the post-quantum part.

### `qsig.json`

```json
{
  "qsig": 1,
  "context": "overlord-publish",
  "fingerprint": "638d8818df998370f3824a53c1759767",
  "schemes": ["Ed25519", "QS-HASH-1"],
  "statement": "{\"qsig\":1,\"app\":\"OVERLORD-Names\",\"name\":\"tv_overlord\",\"index\":\"index.html\",\"files\":[{\"path\":\"index.html\",\"id\":\"…43 characters…\"}],\"at\":\"2026-12-25T02:59:00.000Z\"}",
  "publicKey": "…base64url of the key set…",
  "signature": "…base64url of the envelope…"
}
```

- **`statement` is a string, and the signature is over its exact bytes** (UTF-8). Parse it to read it; never
  re-serialise it before checking.
- `files` is every file of the publish but `qsig.json` itself, sorted by path, each with its Arweave id. An id is
  the hash of that file's own signed data item, so signing the ids signs the contents.
- About 4 KB for a page of a few files: inside the free size of an upload.

### Checking one yourself

```js
import * as Q from './qsig.js';
const id = '…the publish…', gw = 'https://arweave.net/';
const j   = await (await fetch(gw + id + '/qsig.json')).json();
const man = await (await fetch(gw + 'raw/' + id)).json();              // what the publish really holds
const un  = (s) => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/')), (c) => c.charCodeAt(0));
const st  = JSON.parse(j.statement);
const held = Object.keys(man.paths).filter((p) => p !== 'qsig.json').sort().map((p) => p + ' ' + man.paths[p].id).join('\n');
const said = st.files.map((f) => f.path + ' ' + f.id).sort().join('\n');
const good = held === said && man.index.path === st.index
  && await Q.verify(un(j.publicKey), new TextEncoder().encode(j.statement), un(j.signature), j.context, { need: ['QS-HASH-1'] });
console.log(good, Q.fingerprint(un(j.publicKey)));
```

Then compare the fingerprint with the one you know for that publisher.

## 7. Using the module elsewhere

```js
const key = await Q.keygen(['Ed25519', 'QS-HASH-1']);                    // { publicKey, secret }
const sig = await Q.sign(key.secret, bytes, 'my-use');                   // moves the counter
const file = await Q.exportSecret(key.secret);                           // save this now
await Q.verify(key.publicKey, bytes, sig, 'my-use', { need: ['QS-HASH-1'] });

const secret = await Q.importSecret(file);                               // later
Q.advance(secret, await Q.counters(key.publicKey, bytes, sig, 'my-use'));   // past what is known to be used
Q.left(secret);                                                          // how many remain
```

Give every use its own context string. A signature made for one context does not check under another.

## 8. Limits, plainly

- **Unaudited.** One author, no outside review, no side-channel work. Not for anything of value yet.
- **Not a standard.** QS-HASH-1 is ours. The NIST schemes (ML-DSA, SLH-DSA) have ids kept for them and are not
  written. When one is, new keys can carry it and old signatures still read.
- **256 signatures to a key**, and the state rule of section 5.
- **No network checks it.** A name can be pointed at a page with no qsig, or with a bad one, and every gateway
  serves it the same. qsig helps the reader who checks.
- **The key file is not encrypted.** Keep it as you keep a wallet's secret.
- **No registry of keys.** Which fingerprint belongs to whom is known only by what a publisher says elsewhere and
  by one key signing version after version.
- **A larger wordlist, a longer phrase or a longer hash name is not post-quantum.** What makes this part
  post-quantum is that it rests on a hash and not on factoring or discrete logarithms.
