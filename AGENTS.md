# Agent Guidelines

## Current Project

- A `did:key` method driver, forked from `@digitalbazaar/did-method-key` to
  `@interop/did-method-key`.
- TypeScript, built with `tsc`; tested with Vitest (Node) and Playwright (browser).
- Supports Ed25519VerificationKey2020 / Multikey verification keys,
  X25519KeyAgreementKey2019/2020 key agreement keys, and ML-DSA-44/65/87
  Multikey verification keys (through a registered `MldsaKeyPairClass`). BLS and
  Ed25519VerificationKey2018 are not supported.

## Architecture

### The driver is suite-agnostic

`DidKeyDriver` does not import any verification suite. Callers register suites at
runtime via `use({ keyPairClass })` or the lower-level
`use({ multibaseMultikeyHeader, fromMultibase })`. Either form maps a multibase
prefix (e.g. `z6Mk` for ed25519, `zDna` for ecdsa, `z6LS` for x25519, `ukC` for
ML-DSA-44) to a `fromMultibase` deserializer. A `keyPairClass` exposes a static
`multibaseHeader`, or a static `multibaseHeaders` array for a suite that covers
several key types. All headers of such a suite share one registry entry, and
`generate()` counts it as one suite when deciding whether `keyType` is required.
Resolution (`get()`) matches the registered headers as prefixes of the
`publicKeyMultibase` (longest wins), so headers may be any length. It fails with
"Unsupported multibaseMultikeyHeader" (showing the first 4 characters) if none
matches. This means the
package has no opinion about key types beyond what the consumer wires up; the
suite's own `.export()` output determines the verification method `type` and
`@context` that land in the DID document.

### Output representation follows the registered suite's `export()`

`_keyPairToDidDocument()` (the core of the library) calls
`keyPair.export({ publicKey: true, includeContext: true })` and uses the
resulting `type` to decide context and key-agreement derivation. Consequence:
the *same* ed25519 key produces different DID documents depending on the
registered suite.

- `@interop/ed25519-verification-key` (`Ed25519VerificationKey`) exports
  **Multikey** by default, so ed25519 DIDs resolve to a `Multikey`
  verification method with context `[did/v1, multikey/v1]` and **no** derived
  X25519 keyAgreement (the `Multikey` branch in `getKeyAgreementKeyPair` is a
  deliberate no-op/FIXME). This is the representation the tests and README
  assume.
- A suite that exports `Ed25519VerificationKey2020` (the legacy shape) would
  instead trigger `X25519KeyAgreementKey2020.fromEd25519(...)`
  and add a derived keyAgreement key. The 2020 branch is retained for that case
  but is not exercised by the default suite.

If you change which suite the README/tests register, re-derive the expected
contexts, verification-method `type`, and presence/absence of `keyAgreement`.

### Source modules (`src/`)

- `index.ts` — public entrypoint: `driver()` factory, `DidKeyDriver`,
  `createFromMultibase`, and re-exported types.
- `DidKeyDriver.ts` — the driver class: `use`, `get`, `fromKeyPair`,
  `publicKeyToDidDoc`, `publicMethodFor`, `computeId`, and the private
  `_keyPairToDidDocument`.
- `helpers.ts` — pure helpers for DID/key-id construction, context assembly,
  key-agreement derivation, the multibase header lookup, the registered key type
  prefix lookup (`findRegisteredKeyType`), and the key id fragment
  (`getKeyIdFragment`). This is the only module that imports a concrete suite
  (`@interop/x25519-key-agreement-key`, for KAK derivation).
- `util.ts` — `createFromMultibase`, an adapter that wraps a suite exposing a
  static `fromFingerprint()` so it satisfies the `fromMultibase` contract.
- `types.ts` — shared `DidDocument`, `VerificationMethod`, `FromMultibase`, and
  `DidKeyFragmentSource` (a key pair that may declare `didKeyFragment`) types.
  `KeyPairClass` has an optional `multibaseHeader` and an optional
  `multibaseHeaders`. Key-pair instances are intentionally typed `any` (suites are dynamic
  and duck-typed); `@typescript-eslint/no-explicit-any` is disabled to allow this.
- `declarations.d.ts` — ambient `declare module` shims for untyped
  `@digitalbazaar/*` packages.

### Suite-declared `didKeyFragment` and ML-DSA DIDs

A key pair that declares a `didKeyFragment` property gets that value as the
fragment of its verification method id. Without it, the fragment is the
fingerprint. `getKeyIdFragment()` applies this in `get()`, `generate()`,
`fromKeyPair()`, `publicKeyToDidDoc()` and `computeId()`. `fromKeyPair()` needs
no prior `use()` call for this, since the instance carries the fragment.

ML-DSA-44/65/87 DIDs rely on this. They use the base64url `u` multibase header
and the fragment `vm` (`did:key:<mb>#vm`), following
https://github.com/w3c-ccg/did-key-spec/pull/78. The key is several kilobytes,
so repeating it in the fragment would double the id for no information. The
suite is `MldsaKeyPairClass` from `@interop/mldsa-multikey`, registered by the
caller. The DID document has a `Multikey` verification method, the contexts
`[did/v1, multikey/v1]`, and no `keyAgreement`. A base58btc (`z...`) ML-DSA DID
does not match the registered `u` prefixes and is rejected as unsupported.

### keyAgreement-only DIDs

`get()`, `generate()` and `publicKeyToDidDoc()` accept a bare X25519 key
agreement key (prefix `z6LS`). `generate()` passes the generated key pair
through `getKeyPair()`, so a suite that generates an X25519 key yields a
keyAgreement-only document. In that path `getKeyPair()` returns `{ keyPair: null, keyAgreementKeyPair }`
and `_keyPairToDidDocument()` builds a document with only a `keyAgreement`
relationship (no verificationMethod / authentication / assertionMethod).

### Dependency boundaries

- Runtime: `@interop/did-io` (only for `findVerificationMethod` in
  `publicMethodFor`; it also supplies the `DidMethodDriver` interface that
  `DidKeyDriver` implements and the `DidGenerationResult` return type, both
  type-only imports), `@interop/ed25519-verification-key`, and
  `@interop/x25519-key-agreement-key`.
  `@interop/data-integrity-core` is a runtime dependency too, but used only for
  type imports (`AbstractKeyPair`, `IDidDocument`, `IPublicKey`, `IKeyPair`,
  `IVerificationMethod`, `IVerificationMethodEntry`, `IDID`); it contributes no
  runtime code.
- `@digitalbazaar/ed25519-multikey` is a **devDependency**, used only by the
  interop test that asserts the digitalbazaar and `@interop` ed25519 suites
  resolve byte-identical DID documents.
- `@interop/ecdsa-multikey` is a **devDependency**, used only by the ECDSA
  `generate()` tests (its `EcdsaKeyPairClass` covers P-256, P-384 and P-521).
- `@interop/mldsa-multikey` is a **devDependency**, used only by the ML-DSA
  tests. The driver itself stays suite-agnostic.

## To-Do / Follow-ups

- **Key-pair typing -- mostly done.** The verification key-pair instances and
  the `keyPairs` map are now typed as `@interop/data-integrity-core`'s
  `AbstractKeyPair` class; the local `DidDocument` / `VerificationMethod`
  interfaces were dropped in favor of data-integrity-core's `IDidDocument` /
  `IPublicKey`. Instance-or-description inputs are typed
  `AbstractKeyPair | IKeyPair` (the `'export' in keyPair` runtime check
  discriminates a live instance from a serialized KMS description).

  The lone remaining `any` is the **x25519 key-agreement path** in
  `helpers.ts` / `_keyPairToDidDocument`. The suite itself
  (`@interop/x25519-key-agreement-key`) now ships types and extends
  `AbstractKeyPair`, so the `declarations.d.ts` shim is gone; the remaining
  `any` annotations on `keyAgreementKeyPair` can be tightened to
  `X25519KeyAgreementKey2020 | AbstractKeyPair` in a follow-up.

  Note also that data-integrity-core's DID-document types are stricter than the
  old `ssi` ones: a suite's exported `@context` is `string | string[]` (so
  `_keyPairToDidDocument` spreads it into `contexts`), and DID-document
  verification-relationship fields hold `IVerificationMethodEntry`, so the
  exported public key is cast to `IVerificationMethod` when placed into
  `verificationMethod`.

- **`did-io` container reconciliation -- done (did-io v4.0.0).** did-io's
  `IKeyMap` is now `Map<string, AbstractKeyPair>` (was
  `Record<string, IKeyPair>`), matching the `keyPairs` map this package returns;
  its `DidGenerationResult`
  (`{ didDocument: IDidDocument, keyPairs: IKeyMap, methodFor: (...) => AbstractKeyPair }`)
  lines up with this driver's `fromKeyPair()` / `generate()` return types. did-io
  now depends on `@interop/data-integrity-core` for the concrete
  `AbstractKeyPair` type. This package requires `@interop/did-io` `^4.0.0`. The
  sibling `did-web-resolver` driver still needs the same audit.

## Toolchain & Project Layout

### Package Manager

Use `pnpm` (not `npm` or `yarn`). The lockfile is `pnpm-lock.yaml`. Install deps
with `pnpm install`; run scripts with `pnpm run <script>` or `pnpm <script>`.

### Build

The library is built with `tsc` (not `vite build`). `vite.config.ts` exists only
to configure Vitest and to run `vite dev` as a server for Playwright. Running
`pnpm run build` compiles `src/` to `dist/` via `tsconfig.json`.

### Two tsconfigs

- `tsconfig.json` — library build only; includes `src/**/*`
- `tsconfig.dev.json` — extends the above with `noEmit: true`; adds `test/**/*`, `vite.config.ts`, and
  `playwright.config.ts` so ESLint's type-aware rules cover all files

Do not add test files to `tsconfig.json` — they would be emitted into `dist/`.

### Tests

- `test/node/` — Vitest unit tests (`pnpm run test-node`); run in Node
- `test/browser/` — Playwright tests (`pnpm run test-browser`); run in real
  Chromium via a Vite dev server (`pnpm run dev`)

The `dev` script exists solely to give Playwright a server that can serve and
transform TypeScript source files on the fly. There is no browser app.

### ESM & import paths

The package is ESM-only (`"type": "module"`). Local imports must use the `.js`
extension even though source files are `.ts` — e.g.
`import { Example } from '../../src/index.js'`. TypeScript's `moduleResolution: Bundler`
resolves these to the `.ts` source at compile time.

## Conventions

Code style, refactoring, JSDoc, comment, and error-handling conventions live in @CONTRIBUTING.md -- follow them.
