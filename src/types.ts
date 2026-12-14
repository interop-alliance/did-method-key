/*!
 * Copyright (c) 2021-2026 Digital Bazaar, Inc. All rights reserved.
 */
import type { AbstractKeyPair } from '@interop/data-integrity-core'

/**
 * A key pair instance or key description, as the helpers read it. A suite may
 * declare a `didKeyFragment`, the fragment of the key's verification method id
 * under its own `did:key` (e.g. `vm` for ML-DSA keys). Without one, the
 * fragment is the key's fingerprint.
 */
export interface DidKeyFragmentSource {
  didKeyFragment?: string
  fingerprint?: () => string
  publicKeyMultibase?: string
}

/**
 * A multibase-multikey deserializer: converts a `{publicKeyMultibase}` value
 * into a live key pair instance.
 */
export type FromMultibase = (options: {
  publicKeyMultibase: string
}) => Promise<AbstractKeyPair>

/**
 * A KeyPair suite class usable for `did:key` generation and resolution via
 * `DidKeyDriver.use({ keyPairClass })`. The static `multibaseHeader` (the
 * multibase-multikey prefix, e.g. `z6Mk` for ed25519) lets the driver register
 * the suite without the caller having to know that prefix. A suite that covers
 * several key types lists one prefix for each in `multibaseHeaders` instead
 * (e.g. `ukC`, `ukS` and `uki` for the three ML-DSA parameter sets).
 */
export interface KeyPairClass {
  multibaseHeader?: string
  multibaseHeaders?: string[]
  from: FromMultibase
  generate?: (options?: object) => Promise<AbstractKeyPair>
}

/**
 * An entry in the driver's registry of allowed key types, keyed by
 * multibase-multikey header.
 */
export interface RegisteredKeyType {
  fromMultibase: FromMultibase
  generate?: (options?: object) => Promise<AbstractKeyPair>
  /**
   * When `true`, resolving a `did:key` for this key type also derives an
   * X25519 keyAgreement key from the (Ed25519) verification key and adds it to
   * the DID document. Off by default; only meaningful for Ed25519 (`z6Mk`)
   * registrations. See `DidKeyDriver.use()`.
   */
  enableEncryptionKeyDerivation?: boolean
}
