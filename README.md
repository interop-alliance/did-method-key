# did:key method driver _(@interop/did-method-key)_

[![CI](https://github.com/interop-alliance/did-method-key/workflows/CI/badge.svg)](https://github.com/interop-alliance/did-method-key/actions?query=workflow%3ACI)
[![NPM Version](https://img.shields.io/npm/v/@interop/did-method-key)](https://www.npmjs.com/package/@interop/did-method-key)

> A [DID](https://w3c.github.io/did-core) (Decentralized Identifier) method driver for the `did-io` library and for standalone use

## Table of Contents

- [Supported Key Types](#supported-key-types)
- [Background](#background)
  * [Example DID Document](#example-did-document)
- [Security](#security)
- [Install](#install)
- [Usage](#usage)
  * [ECDSA](#ecdsa)
  * [X25519](#x25519)
  * [ML-DSA](#ml-dsa)
- [Contribute](#contribute)
- [License](#license)

## Supported Key Types

The driver itself is suite-agnostic. Each key type is handled by a suite that
you register with [`use()`](#use).

| Key type | DID prefix | Suite to register | Package |
| --- | --- | --- | --- |
| Ed25519 | `did:key:z6Mk` | `Ed25519VerificationKey` | [`@interop/ed25519-verification-key`](https://github.com/interop-alliance/ed25519-verification-key) |
| ECDSA P-256 | `did:key:zDna` | `EcdsaKeyPairClass` | [`@interop/ecdsa-multikey`](https://github.com/interop-alliance/ecdsa-multikey) |
| ECDSA P-384 | `did:key:z82L` | `EcdsaKeyPairClass` | `@interop/ecdsa-multikey` |
| ECDSA P-521 | `did:key:z2J9` | `EcdsaKeyPairClass` | `@interop/ecdsa-multikey` |
| X25519 (key agreement only) | `did:key:z6LS` | `X25519KeyAgreementKey2020` | [`@interop/x25519-key-agreement-key`](https://github.com/interop-alliance/x25519-key-agreement-key) |
| ML-DSA-44 | `did:key:ukC` | `MldsaKeyPairClass` | [`@interop/mldsa-multikey`](https://github.com/interop-alliance/mldsa-multikey) |
| ML-DSA-65 | `did:key:ukS` | `MldsaKeyPairClass` | `@interop/mldsa-multikey` |
| ML-DSA-87 | `did:key:uki` | `MldsaKeyPairClass` | `@interop/mldsa-multikey` |

All of these support resolution ([`get()`](#get)), [`fromKeyPair()`](#fromkeypair)
and [`generate()`](#generate). Generating from a `seed` works for Ed25519,
X25519 and ML-DSA. The ECDSA suite rejects a `seed`.

Verification keys are represented as `Multikey` verification methods. An X25519
key is represented as an `X25519KeyAgreementKey2020` under `keyAgreement`. The
older `X25519KeyAgreementKey2019` representation is also accepted by
[`publicKeyToDidDoc()`](#publickeytodiddoc).

BLS keys and `Ed25519VerificationKey2018` are not supported. Any other suite
that satisfies the `keyPairClass` contract can be registered the same way.

## Background

See also (related specs):

* [Decentralized Identifiers (DIDs)](https://w3c.github.io/did-core)
* [Linked Data Cryptographic Suite Registry](https://w3c-ccg.github.io/ld-cryptosuite-registry/)
* [Linked Data Proofs](https://w3c-dvcg.github.io/ld-proofs/)

A `did:key` method driver for the [`@interop/did-io`](https://github.com/interop-alliance/did-io)
client library and for standalone use.

The `did:key` method is used to express public keys in a way that doesn't
require a DID Registry of any kind. Its general format is:

```
did:key:<multibase encoded, multicodec identified, public key>
```

So, for example, the following DID would be derived from a multibase encoded
ed25519 public key:

```
did:key:z6MkpTHR8VNsBxYAAWHut2Geadd9jSwuBV8xRoAnwWsdvktH
```

That DID would correspond to the following DID Document:

### Example DID Document

```json
{
  "@context": [
    "https://www.w3.org/ns/did/v1",
    "https://w3id.org/security/multikey/v1"
  ],
  "id": "did:key:z6MkpTHR8VNsBxYAAWHut2Geadd9jSwuBV8xRoAnwWsdvktH",
  "verificationMethod": [
    {
      "id": "did:key:z6MkpTHR8VNsBxYAAWHut2Geadd9jSwuBV8xRoAnwWsdvktH#z6MkpTHR8VNsBxYAAWHut2Geadd9jSwuBV8xRoAnwWsdvktH",
      "type": "Multikey",
      "controller": "did:key:z6MkpTHR8VNsBxYAAWHut2Geadd9jSwuBV8xRoAnwWsdvktH",
      "publicKeyMultibase": "z6MkpTHR8VNsBxYAAWHut2Geadd9jSwuBV8xRoAnwWsdvktH"
    }
  ],
  "authentication": [
    "did:key:z6MkpTHR8VNsBxYAAWHut2Geadd9jSwuBV8xRoAnwWsdvktH#z6MkpTHR8VNsBxYAAWHut2Geadd9jSwuBV8xRoAnwWsdvktH"
  ],
  "assertionMethod": [
    "did:key:z6MkpTHR8VNsBxYAAWHut2Geadd9jSwuBV8xRoAnwWsdvktH#z6MkpTHR8VNsBxYAAWHut2Geadd9jSwuBV8xRoAnwWsdvktH"
  ],
  "capabilityDelegation": [
    "did:key:z6MkpTHR8VNsBxYAAWHut2Geadd9jSwuBV8xRoAnwWsdvktH#z6MkpTHR8VNsBxYAAWHut2Geadd9jSwuBV8xRoAnwWsdvktH"
  ],
  "capabilityInvocation": [
    "did:key:z6MkpTHR8VNsBxYAAWHut2Geadd9jSwuBV8xRoAnwWsdvktH#z6MkpTHR8VNsBxYAAWHut2Geadd9jSwuBV8xRoAnwWsdvktH"
  ]
}
```

## Security

By default this driver represents verification keys as W3C
[`Multikey`](https://www.w3.org/TR/cid-1.0/#Multikey) verification methods, and
does **not** derive a separate `keyAgreement` (X25519) key. Reusing a single key
for both signing (Ed25519) and key agreement (X25519) is a weaker security
posture, so derivation is off by default.

If you need to encrypt to plain Ed25519 `did:key` identities (for example,
JWE/DIDComm/EDV recipients), you can opt in per registration by passing
`enableEncryptionKeyDerivation: true` to [`use()`](#use). When enabled, resolving
an Ed25519 `did:key` additionally derives a Curve25519 `keyAgreement` public key
(suitable for Diffie-Hellman key exchange) from the source Ed25519 key, matching
the did:key spec's Ed25519 expansion. Note that this derived key is optional --
there's at least [one proof](https://eprint.iacr.org/2021/509) that deriving it
is safe to do.

## Install

Requires Node.js 24+.

To install from `npm`:

```
npm install --save @interop/did-method-key
```

To install locally (for development), this project uses
[`pnpm`](https://pnpm.io):

```
git clone https://github.com/interop-alliance/did-method-key.git
cd did-method-key
pnpm install
```

## Usage

### `use()`

This method registers a key type that the driver is allowed to handle, for
both resolution (`get()`) and generation (`generate()`).

The preferred form passes a **`keyPairClass`** -- a KeyPair suite class. The
driver reads the multibase-multikey header, deserializer, and key generator off
the class, so you never have to look up or hard-code the literal multibase
prefix. The class exposes a static `multibaseHeader` string. A suite that covers
several key types exposes a static `multibaseHeaders` array instead, and all its
headers share one registration:

```js
import { driver } from '@interop/did-method-key'
import { Ed25519VerificationKey } from '@interop/ed25519-verification-key'

const didKeyDriver = driver()

didKeyDriver.use({ keyPairClass: Ed25519VerificationKey })
```

A header is matched as a prefix of the `publicKeyMultibase`, and the longest
registered prefix wins. Headers can be any length. The ed25519 `z6Mk` header has
4 characters, and the ML-DSA `ukC` header has 3.

For a suite that does not expose the `keyPairClass` contract (no static
`multibaseHeader` or `multibaseHeaders`, `from` and `generate`), use the lower-level form: register the
multibase-multikey header and a `fromMultibase` deserializer directly. Key
types registered this way support resolution but not `generate()`.

```js
import * as EcdsaMultikey from '@digitalbazaar/ecdsa-multikey'
import { driver } from '@interop/did-method-key'

const didKeyDriverMultikey = driver()

didKeyDriverMultikey.use({
  multibaseMultikeyHeader: 'zDna',
  fromMultibase: EcdsaMultikey.from
})
```

#### Deriving a `keyAgreement` key (opt-in)

By default, resolving an Ed25519 `did:key` does not produce a `keyAgreement`
(X25519) key. To have the driver derive one from the Ed25519 verification key
and add it to the DID Document, pass `enableEncryptionKeyDerivation: true` when
registering the Ed25519 suite:

```js
import { driver } from '@interop/did-method-key'
import { Ed25519VerificationKey } from '@interop/ed25519-verification-key'

const didKeyDriver = driver()

didKeyDriver.use({
  keyPairClass: Ed25519VerificationKey,
  enableEncryptionKeyDerivation: true
})

const did = 'did:key:z6MkwLz9d2sa3FJjni9A7rXmicf9NN3e5xgJPUmdqaFMTgoE'
const didDocument = await didKeyDriver.get({ did })

didDocument.keyAgreement
// => [
//   {
//     id: 'did:key:z6MkwLz9d2sa3FJjni9A7rXmicf9NN3e5xgJPUmdqaFMTgoE#z6LSmgLugoC8vUoK1ouCTGKdqFdpg5jb3H193L6wFJucX14U',
//     type: 'X25519KeyAgreementKey2020',
//     controller: 'did:key:z6MkwLz9d2sa3FJjni9A7rXmicf9NN3e5xgJPUmdqaFMTgoE',
//     publicKeyMultibase: 'z6LSmgLugoC8vUoK1ouCTGKdqFdpg5jb3H193L6wFJucX14U'
//   }
// ]
```

The flag also works with the lower-level registration form (`use({
multibaseMultikeyHeader: 'z6Mk', fromMultibase, enableEncryptionKeyDerivation:
true })`). It is detected by the Ed25519 `z6Mk` multibase-multikey header, so it
has no effect when set on a non-Ed25519 suite. See [Security](#security) for the
rationale behind keeping derivation off by default.

### ECDSA

P-256, P-384 and P-521 DIDs are supported through the `EcdsaKeyPairClass` of
[`@interop/ecdsa-multikey`](https://github.com/interop-alliance/ecdsa-multikey).
Install that package alongside this one. One registration covers all three
curves.

```js
import { driver } from '@interop/did-method-key'
import { EcdsaKeyPairClass } from '@interop/ecdsa-multikey'

const didKeyDriver = driver()
didKeyDriver.use({ keyPairClass: EcdsaKeyPairClass })

// P-256 by default
const { didDocument, methodFor } = await didKeyDriver.generate()
didDocument.id
// => 'did:key:zDna...'

// pick another curve with the `curve` option
const p384 = await didKeyDriver.generate({ curve: 'P-384' })
p384.didDocument.id
// => 'did:key:z82L...'

// the generated key pair, e.g. for signing Verifiable Credentials
const assertionKeyPair = methodFor({ purpose: 'assertionMethod' })

// resolve any ECDSA did:key
const resolved = await didKeyDriver.get({ did: didDocument.id })
```

The `curve` option is one of `'P-256'`, `'P-384'` or `'P-521'`. The DID Document
has a `Multikey` verification method, the contexts
`https://www.w3.org/ns/did/v1` and `https://w3id.org/security/multikey/v1`, and
no `keyAgreement`.

ECDSA keys are generated by WebCrypto, which has no deterministic mode. Passing
a `seed` to `generate()` throws a `TypeError`.

### X25519

An X25519 `did:key` holds a key agreement key only. Register the
`X25519KeyAgreementKey2020` class of
[`@interop/x25519-key-agreement-key`](https://github.com/interop-alliance/x25519-key-agreement-key).

```js
import { driver } from '@interop/did-method-key'
import { X25519KeyAgreementKey2020 } from '@interop/x25519-key-agreement-key'

const didKeyDriver = driver()
didKeyDriver.use({ keyPairClass: X25519KeyAgreementKey2020 })

const { didDocument, methodFor } = await didKeyDriver.generate()
didDocument.id
// => 'did:key:z6LS...'

// the generated key pair, e.g. for deriving a shared secret
const keyAgreementKeyPair = methodFor({ purpose: 'keyAgreement' })

const resolved = await didKeyDriver.get({ did: didDocument.id })
```

The DID Document has a single `keyAgreement` entry of type
`X25519KeyAgreementKey2020`:

```json
{
  "@context": [
    "https://www.w3.org/ns/did/v1",
    "https://w3id.org/security/suites/x25519-2020/v1"
  ],
  "id": "did:key:z6LSbysY2xFMRpGMhb7tFTLMpeuPRaqaWM1yECx2AtzE3KCc",
  "keyAgreement": [
    {
      "id": "did:key:z6LSbysY2xFMRpGMhb7tFTLMpeuPRaqaWM1yECx2AtzE3KCc#z6LSbysY2xFMRpGMhb7tFTLMpeuPRaqaWM1yECx2AtzE3KCc",
      "type": "X25519KeyAgreementKey2020",
      "controller": "did:key:z6LSbysY2xFMRpGMhb7tFTLMpeuPRaqaWM1yECx2AtzE3KCc",
      "publicKeyMultibase": "z6LSbysY2xFMRpGMhb7tFTLMpeuPRaqaWM1yECx2AtzE3KCc"
    }
  ]
}
```

It has no `verificationMethod`, `authentication` or `assertionMethod`, so
`methodFor()` and `publicMethodFor()` throw for any purpose other than
`keyAgreement`.

To generate deterministically, pass a 32-byte `seed`. It is used as the raw
X25519 secret, so the same seed always produces the same DID:

```js
const { didDocument } = await didKeyDriver.generate({ seed })
```

This is equivalent to building the key pair yourself with `fromRawSecret()` and
passing it to `fromKeyPair()`:

```js
const keyAgreementKeyPair = X25519KeyAgreementKey2020.fromRawSecret({
  secret: seed
})
const { didDocument } = await didKeyDriver.fromKeyPair({ keyAgreementKeyPair })
```

### ML-DSA

ML-DSA-44, ML-DSA-65 and ML-DSA-87 DIDs are supported through the
`MldsaKeyPairClass` of [`@interop/mldsa-multikey`](https://github.com/interop-alliance/mldsa-multikey).
Install that package alongside this one.

```js
import { driver } from '@interop/did-method-key'
import { MldsaKeyPairClass } from '@interop/mldsa-multikey'

const didKeyDriver = driver()
didKeyDriver.use({ keyPairClass: MldsaKeyPairClass })

const { didDocument } = await didKeyDriver.generate({
  algorithm: 'ML-DSA-65'
})

const resolved = await didKeyDriver.get({ did: didDocument.id })
```

These DIDs follow the
[did:key spec update](https://github.com/w3c-ccg/did-key-spec/pull/78). The
multibase encoding is base64url, so the DID starts with `did:key:u`. The
verification method id is `<did>#vm`. The key is several kilobytes long, and
repeating it as the fragment would double the size of the id for no gain.

A key pair declares this fragment with a `didKeyFragment` property. Without that
property, the fragment is the key fingerprint. The fragment applies in `get()`,
`generate()`, `fromKeyPair()`, `publicKeyToDidDoc()` and `computeId()`.
`fromKeyPair()` needs no prior `use()` call for this, since the key pair
instance carries the fragment.

The DID Document has a `Multikey` verification method, the contexts
`https://www.w3.org/ns/did/v1` and `https://w3id.org/security/multikey/v1`, and
no `keyAgreement`. A base58btc ML-DSA DID (`did:key:z...`) does not match the
registered `u` prefixes. It is rejected as unsupported, because the key type
determines the multibase header.

### `createFromMultibase()`

This utility function adapts a verification suite that exposes a
`fromFingerprint()` static method (rather than a `fromMultibase()` method) so
that it works with `DidKeyDriver`.

```js
import { driver, createFromMultibase } from '@interop/did-method-key'
import { SomeVerificationKey } from 'some-verification-suite'

const didKeyDriver = driver()

didKeyDriver.use({
  multibaseMultikeyHeader: header,
  fromMultibase: createFromMultibase(SomeVerificationKey)
})
```

### `generate()`

The simplest way to mint a brand-new `did:key` DID Document: register a suite
via `use({ keyPairClass })`, then call `generate()`. The driver generates a
fresh key pair using the registered suite and returns the DID Document along
with the corresponding key pairs (for storage in a KMS).

```js
import { driver } from '@interop/did-method-key'
import { Ed25519VerificationKey } from '@interop/ed25519-verification-key'

const didKeyDriver = driver()
didKeyDriver.use({ keyPairClass: Ed25519VerificationKey })

const { didDocument, keyPairs, methodFor } = await didKeyDriver.generate()

// serialize the public DID Document, e.g. for storage on disk
console.log(JSON.stringify(didDocument, null, 2))
```

When exactly one suite is registered, `generate()` uses it automatically. A suite
with several headers counts as one suite. If more than one is registered, pass
`keyType` (a KeyPair class or its multibase header) to disambiguate. For a class
with `multibaseHeaders`, the first header selects it:

```js
const { didDocument } = await didKeyDriver.generate({
  keyType: Ed25519VerificationKey
})
```

To deterministically derive the key pair from a secret-key seed (rather than
generating a random one), pass a `seed` (a `Uint8Array`). The same seed always
produces the same DID Document:

```js
const { didDocument } = await didKeyDriver.generate({ seed })
```

The driver passes the `seed` to the registered suite's `generate()` unchanged.
It applies no domain separation. Each suite decides how to use the seed:

| Suite   | Seed                 | How it is used                          |
| ------- | -------------------- | --------------------------------------- |
| Ed25519 | 32-byte `Uint8Array` | The Ed25519 private seed, as is         |
| X25519  | 32-byte `Uint8Array` | The raw X25519 secret, as is            |
| ML-DSA  | 32-byte `Uint8Array` | The FIPS 204 key generation seed, as is |
| ECDSA   | Not supported        | Throws a `TypeError`                    |

Do not generate keys of different algorithms from one seed without deriving a
separate seed for each. For example, an Ed25519 DID and an X25519 or ML-DSA key
made from the same seed share secret material across algorithms. The same goes
for ML-DSA keys of different parameter sets.

The caller is responsible for this separation. The `@interop` did CLI is one
example. It uses its secret seed directly for Ed25519. For other algorithms it
derives a per-algorithm seed with HKDF-SHA256, an empty salt, and 32 bytes of
output. The info string is `x25519-key-derivation` for X25519, and
`ml-dsa-44-key-derivation`, `ml-dsa-65-key-derivation` or
`ml-dsa-87-key-derivation` for ML-DSA.

Any other option is also passed through to the suite's `generate()`. Examples
are `curve` for [ECDSA](#ecdsa) and `algorithm` for [ML-DSA](#ml-dsa).

A key agreement suite ([X25519](#x25519)) generates a DID Document with only a
`keyAgreement` relationship.

Note that `generate()` requires a suite registered via `use({ keyPairClass })`;
the lower-level `use({ multibaseMultikeyHeader, fromMultibase })` form has no
key generator and supports resolution only.

### `fromKeyPair()`

To get the `did:key` method DID Document that corresponds to an existing
verification keypair (for example, one you generated or loaded yourself).

```js
import { driver } from '@interop/did-method-key'
import { Ed25519VerificationKey } from '@interop/ed25519-verification-key'

const didKeyDriver = driver()

didKeyDriver.use({ keyPairClass: Ed25519VerificationKey })

const publicKeyMultibase = 'z6MkpTHR8VNsBxYAAWHut2Geadd9jSwuBV8xRoAnwWsdvktH'
const verificationKeyPair = await Ed25519VerificationKey.from({
  publicKeyMultibase
})
// or perhaps:
// const verificationKeyPair = await Ed25519VerificationKey.generate();

const { didDocument, keyPairs, methodFor } = await didKeyDriver.fromKeyPair({
  verificationKeyPair
})

// print the DID Document above
console.log(JSON.stringify(didDocument, null, 2))

// keyPairs will be set like so =>
Map(1) {
  'did:key:z6MknCCLeeHBUaHu4aHSVLDCYQW9gjVJ7a63FpMvtuVMy53T#z6MknCCLeeHBUaHu4aHSVLDCYQW9gjVJ7a63FpMvtuVMy53T' => Ed25519VerificationKey {
    id: 'did:key:z6MknCCLeeHBUaHu4aHSVLDCYQW9gjVJ7a63FpMvtuVMy53T#z6MknCCLeeHBUaHu4aHSVLDCYQW9gjVJ7a63FpMvtuVMy53T',
    controller: 'did:key:z6MknCCLeeHBUaHu4aHSVLDCYQW9gjVJ7a63FpMvtuVMy53T',
    type: 'Ed25519VerificationKey2020',
    publicKeyMultibase: 'z6MknCCLeeHBUaHu4aHSVLDCYQW9gjVJ7a63FpMvtuVMy53T'
  }
}
```

`methodFor` is a convenience function that returns a key pair instance that
contains `publicKeyMultibase` for a given purpose. For example, a verification
key (containing `signer()` and `verifier()` functions) is frequently useful for
[`jsonld-signatures`](https://github.com/digitalbazaar/jsonld-signatures)
operations. After generating a new did:key DID, you can do:

```js
// For signing Verifiable Credentials
const assertionKeyPair = methodFor({ purpose: 'assertionMethod' })
// For Authorization Capabilities (zCaps)
const invocationKeyPair = methodFor({ purpose: 'capabilityInvocation' })
```

Note that `methodFor` returns a key pair that contains a `publicKeyMultibase`.
This makes it useful for _verifying_ and _encrypting_ operations.

Because the default `Multikey` representation does not derive a `keyAgreement`
key, `methodFor({ purpose: 'keyAgreement' })` will throw for an ed25519 DID
unless you explicitly supplied a `keyAgreementKeyPair` to `fromKeyPair()`, or
registered the Ed25519 suite with
[`enableEncryptionKeyDerivation: true`](#deriving-a-keyagreement-key-opt-in).

### `publicKeyToDidDoc()`

If you already have a public key object (as an LDKeyPair instance, or a plain
key description object), you can turn it into a DID Document:

```js
const { didDocument } = await didKeyDriver.publicKeyToDidDoc({
  publicKeyDescription
})
```

### `get()`

#### Getting a full DID Document from a `did:key` DID

To get a DID Document for an existing `did:key` DID:

```js
const did = 'did:key:z6MknCCLeeHBUaHu4aHSVLDCYQW9gjVJ7a63FpMvtuVMy53T'
const didDocument = await didKeyDriver.get({ did })
```

(Results in the [example DID Doc](#example-did-document) above).

#### Getting the DID Document from key id

You can also use a `.get()` to retrieve an individual key, if you know its id
already (this is useful for constructing `documentLoader`s for JSON-LD Signature
libs, and the resulting key does include the appropriate `@context`).

```js
const verificationKeyId =
  'did:key:z6MknCCLeeHBUaHu4aHSVLDCYQW9gjVJ7a63FpMvtuVMy53T#z6MknCCLeeHBUaHu4aHSVLDCYQW9gjVJ7a63FpMvtuVMy53T'

const keyData = await didKeyDriver.get({ url: verificationKeyId })

// key node ->
console.log(JSON.stringify(keyData, null, 2))
```

### `publicMethodFor()`

Often, you have just a `did:key` DID, and you need to get a key for a
particular _purpose_ from it, such as an `assertionMethod` key to verify a
VC signature.

For that purpose, you can use a combination of `get()` and `publicMethodFor`:

```js
// Start with the DID
const didDocument = await didKeyDriver.get({ did })
// This lets you use `publicMethodFor()` to get a key for a specific purpose
const assertionMethod = didKeyDriver.publicMethodFor({
  didDocument,
  purpose: 'assertionMethod'
})

// If you have a known key type, you can create a key instance which gives you
// access to a `verify()` function.
const assertionMethodPublicKey =
  await Ed25519VerificationKey.from(assertionMethod)
const { verify } = assertionMethodPublicKey.verifier()
```

`publicMethodFor` will throw an error if no key is found for a given purpose.

## Contribute

PRs accepted.

See [CONTRIBUTING.md](CONTRIBUTING.md) -- code style and contribution
conventions.

If editing the Readme, please conform to the
[standard-readme](https://github.com/RichardLitt/standard-readme) specification.

## License

[New BSD License (3-clause)](LICENSE) © Interop Alliance and Digital Bazaar
