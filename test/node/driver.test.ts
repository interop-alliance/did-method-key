/*!
 * Copyright (c) 2019-2026 Digital Bazaar, Inc. All rights reserved.
 */
import { describe, it, expect } from 'vitest'
import * as EcdsaMultikey from '@digitalbazaar/ecdsa-multikey'
import * as Ed25519Multikey from '@digitalbazaar/ed25519-multikey'
import { EcdsaKeyPairClass } from '@interop/ecdsa-multikey'
import { Ed25519VerificationKey } from '@interop/ed25519-verification-key'
import { X25519KeyAgreementKey2019 } from '@digitalbazaar/x25519-key-agreement-key-2019'
import { MldsaKeyPairClass } from '@interop/mldsa-multikey'
import { X25519KeyAgreementKey2020 } from '@interop/x25519-key-agreement-key'
import { driver } from '../../src/index.js'
import { mldsaTestVectors } from './mldsaVectors.js'

const didKeyDriver = driver()
didKeyDriver.use({
  multibaseMultikeyHeader: 'z6Mk',
  fromMultibase: Ed25519VerificationKey.from
})

describe('did:key method driver', () => {
  describe('get', () => {
    it('should get the DID Document for a did:key DID', async () => {
      const did = 'did:key:z6MknCCLeeHBUaHu4aHSVLDCYQW9gjVJ7a63FpMvtuVMy53T'
      const keyId =
        'did:key:z6MknCCLeeHBUaHu4aHSVLDCYQW9gjVJ7a63FpMvtuVMy53T#' +
        'z6MknCCLeeHBUaHu4aHSVLDCYQW9gjVJ7a63FpMvtuVMy53T'
      const didDocument: any = await didKeyDriver.get({ did })

      expect(didDocument.id).toBe(did)
      expect(didDocument['@context']).toEqual([
        'https://www.w3.org/ns/did/v1',
        'https://w3id.org/security/multikey/v1'
      ])
      expect(didDocument.authentication).toEqual([keyId])
      expect(didDocument.assertionMethod).toEqual([keyId])
      expect(didDocument.capabilityDelegation).toEqual([keyId])
      expect(didDocument.capabilityInvocation).toEqual([keyId])

      const [publicKey] = didDocument.verificationMethod
      expect(publicKey.id).toBe(keyId)
      expect(publicKey.type).toBe('Multikey')
      expect(publicKey.controller).toBe(did)
      expect(publicKey.publicKeyMultibase).toBe(
        'z6MknCCLeeHBUaHu4aHSVLDCYQW9gjVJ7a63FpMvtuVMy53T'
      )

      // An ed25519 Multikey does not derive an X25519 key agreement key.
      expect(didDocument.keyAgreement).toBeUndefined()
    })

    it('should get the DID Document for an ecdsa multikey did', async () => {
      const did = 'did:key:zDnaeucDGfhXHoJVqot3p21RuupNJ2fZrs8Lb1GV83VnSo2jR'
      const keyId = `${did}#zDnaeucDGfhXHoJVqot3p21RuupNJ2fZrs8Lb1GV83VnSo2jR`
      const didKeyDriverMultikey = driver()

      didKeyDriverMultikey.use({
        multibaseMultikeyHeader: 'zDna',
        fromMultibase: EcdsaMultikey.from
      })

      const didDocument: any = await didKeyDriverMultikey.get({ did })

      expect(didDocument.id).toBe(did)
      expect(didDocument['@context']).toEqual([
        'https://www.w3.org/ns/did/v1',
        'https://w3id.org/security/multikey/v1'
      ])
      expect(didDocument.authentication).toEqual([keyId])
      expect(didDocument.assertionMethod).toEqual([keyId])
      expect(didDocument.capabilityDelegation).toEqual([keyId])
      expect(didDocument.capabilityInvocation).toEqual([keyId])

      const [publicKey] = didDocument.verificationMethod
      expect(publicKey.id).toBe(keyId)
      expect(publicKey.type).toBe('Multikey')
      expect(publicKey.controller).toBe(did)
      expect(publicKey.publicKeyMultibase).toBe(
        'zDnaeucDGfhXHoJVqot3p21RuupNJ2fZrs8Lb1GV83VnSo2jR'
      )
    })

    it('should get the DID Document for a X25519-based DID', async () => {
      const did = 'did:key:z6LSbysY2xFMRpGMhb7tFTLMpeuPRaqaWM1yECx2AtzE3KCc'
      const keyId = `${did}#z6LSbysY2xFMRpGMhb7tFTLMpeuPRaqaWM1yECx2AtzE3KCc`
      const didKeyDriverKak = driver()

      didKeyDriverKak.use({
        multibaseMultikeyHeader: 'z6LS',
        fromMultibase: X25519KeyAgreementKey2020.from
      })

      const didDocument: any = await didKeyDriverKak.get({ did })
      expect(didDocument.id).toBe(did)
      expect(didDocument['@context']).toEqual([
        'https://www.w3.org/ns/did/v1',
        'https://w3id.org/security/suites/x25519-2020/v1'
      ])
      const [publicKey] = didDocument.keyAgreement
      expect(publicKey.id).toBe(keyId)
      expect(publicKey.type).toBe('X25519KeyAgreementKey2020')
      expect(publicKey.controller).toBe(did)
      expect(publicKey.publicKeyMultibase).toBe(
        'z6LSbysY2xFMRpGMhb7tFTLMpeuPRaqaWM1yECx2AtzE3KCc'
      )
    })

    it('should resolve an individual key within the DID Doc', async () => {
      const did = 'did:key:z6MknCCLeeHBUaHu4aHSVLDCYQW9gjVJ7a63FpMvtuVMy53T'
      const keyId = did + '#z6MknCCLeeHBUaHu4aHSVLDCYQW9gjVJ7a63FpMvtuVMy53T'
      const key = await didKeyDriver.get({ did: keyId })

      expect(key).toEqual({
        '@context': 'https://w3id.org/security/multikey/v1',
        id: keyId,
        type: 'Multikey',
        controller: did,
        publicKeyMultibase: 'z6MknCCLeeHBUaHu4aHSVLDCYQW9gjVJ7a63FpMvtuVMy53T'
      })
    })

    it('should reject a key id fragment the DID Document does not have', async () => {
      const did = 'did:key:z6MknCCLeeHBUaHu4aHSVLDCYQW9gjVJ7a63FpMvtuVMy53T'
      const keyId = `${did}#not-a-key`

      await expect(didKeyDriver.get({ did: keyId })).rejects.toMatchObject({
        name: 'VerificationMethodError',
        code: 'notFound',
        verificationMethod: keyId,
        message: `Key "${keyId}" not found in DID document.`
      })
    })

    it('should resolve an individual X25519-based DID', async () => {
      const did = 'did:key:z6LSbysY2xFMRpGMhb7tFTLMpeuPRaqaWM1yECx2AtzE3KCc'
      const keyId = `${did}#z6LSbysY2xFMRpGMhb7tFTLMpeuPRaqaWM1yECx2AtzE3KCc`
      const didKeyDriverKak = driver()

      didKeyDriverKak.use({
        multibaseMultikeyHeader: 'z6LS',
        fromMultibase: X25519KeyAgreementKey2020.from
      })
      const key = await didKeyDriverKak.get({ did: keyId })

      expect(key).toEqual({
        '@context': 'https://w3id.org/security/suites/x25519-2020/v1',
        id: keyId,
        type: 'X25519KeyAgreementKey2020',
        controller: did,
        publicKeyMultibase: 'z6LSbysY2xFMRpGMhb7tFTLMpeuPRaqaWM1yECx2AtzE3KCc'
      })
    })

    it('should resolve an individual ecdsa multikey did', async () => {
      const did = 'did:key:zDnaeucDGfhXHoJVqot3p21RuupNJ2fZrs8Lb1GV83VnSo2jR'
      const mutikeyDid = `${did}#zDnaeucDGfhXHoJVqot3p21RuupNJ2fZrs8Lb1GV83VnSo2jR`
      const didKeyDriverMultikey = driver()

      didKeyDriverMultikey.use({
        multibaseMultikeyHeader: 'zDna',
        fromMultibase: EcdsaMultikey.from
      })
      const key = await didKeyDriverMultikey.get({ did: mutikeyDid })

      expect(key).toEqual({
        '@context': 'https://w3id.org/security/multikey/v1',
        id: mutikeyDid,
        type: 'Multikey',
        controller: did,
        publicKeyMultibase: 'zDnaeucDGfhXHoJVqot3p21RuupNJ2fZrs8Lb1GV83VnSo2jR'
      })
    })
  })

  describe('fromKeyPair', () => {
    it('should generate DID document and get round trip', async () => {
      const publicKeyMultibase =
        'z6MknCCLeeHBUaHu4aHSVLDCYQW9gjVJ7a63FpMvtuVMy53T'
      const keyPair = await Ed25519VerificationKey.from({ publicKeyMultibase })
      const { didDocument, keyPairs, methodFor }: any =
        await didKeyDriver.fromKeyPair({ verificationKeyPair: keyPair })

      const did = didDocument.id
      const keyId = didDocument.authentication[0]

      const verificationKeyPair = methodFor({ purpose: 'assertionMethod' })

      // An ed25519 Multikey does not derive an X25519 key agreement key.
      let err
      try {
        methodFor({ purpose: 'keyAgreement' })
      } catch (caughtError) {
        err = caughtError
      }
      expect(err).toBeDefined()

      expect(keyId).toBe(verificationKeyPair.id)
      expect(keyPairs.get(keyId).controller).toBe(did)
      expect(keyPairs.get(keyId).id).toBe(keyId)
      const fetchedDidDoc = await didKeyDriver.get({ did })
      expect(fetchedDidDoc).toEqual(didDocument)
    })

    it('should generate "EcdsaMultikey" DID document using keypair', async () => {
      const publicKeyMultibase =
        'zDnaeucDGfhXHoJVqot3p21RuupNJ2fZrs8Lb1GV83VnSo2jR'
      const keyPair = await EcdsaMultikey.from({ publicKeyMultibase })
      const didKeyDriverMultikey = driver()
      didKeyDriverMultikey.use({
        multibaseMultikeyHeader: 'zDna',
        fromMultibase: EcdsaMultikey.from
      })
      const { didDocument, keyPairs, methodFor }: any =
        await didKeyDriverMultikey.fromKeyPair({ verificationKeyPair: keyPair })
      const did = didDocument.id
      const keyId = didDocument.authentication[0]

      const verificationKeyPair = methodFor({ purpose: 'assertionMethod' })
      let err
      let keyAgreementKeyPair
      try {
        keyAgreementKeyPair = methodFor({ purpose: 'keyAgreement' })
      } catch (caughtError) {
        err = caughtError
      }
      expect(err).toBeDefined()
      expect(keyAgreementKeyPair).toBeUndefined()

      expect(keyId).toBe(verificationKeyPair.id)

      expect(keyPairs.get(keyId).controller).toBe(did)
      expect(keyPairs.get(keyId).id).toBe(keyId)
      const fetchedDidDoc = await didKeyDriverMultikey.get({ did })
      expect(fetchedDidDoc).toEqual(didDocument)
    })

    it('should generate DID document with verificationKeyPair and keyAgreementKeyPair', async () => {
      const publicKeyMultibaseForVerificationKeyPair =
        'z6MknCCLeeHBUaHu4aHSVLDCYQW9gjVJ7a63FpMvtuVMy53T'
      const keyPairForVerification = await Ed25519VerificationKey.from({
        publicKeyMultibase: publicKeyMultibaseForVerificationKeyPair
      })
      const publicKeyMultibaseForKeyAgreementKeyPair =
        'z6LSbysY2xFMRpGMhb7tFTLMpeuPRaqaWM1yECx2AtzE3KCc'
      const keyPairForKeyAgreement = await X25519KeyAgreementKey2020.from({
        publicKeyMultibase: publicKeyMultibaseForKeyAgreementKeyPair
      })
      const localDriver = driver()
      localDriver.use({
        multibaseMultikeyHeader: 'z6Mk',
        fromMultibase: Ed25519VerificationKey.from
      })
      localDriver.use({
        multibaseMultikeyHeader: 'z6LS',
        fromMultibase: X25519KeyAgreementKey2020.from
      })
      const { didDocument, keyPairs, methodFor }: any =
        await localDriver.fromKeyPair({
          verificationKeyPair: keyPairForVerification,
          keyAgreementKeyPair: keyPairForKeyAgreement
        })
      const did = didDocument.id
      const keyId =
        `did:key:${publicKeyMultibaseForVerificationKeyPair}` +
        `#${publicKeyMultibaseForVerificationKeyPair}`
      const keyAgreementId =
        `did:key:${publicKeyMultibaseForKeyAgreementKeyPair}` +
        `#${publicKeyMultibaseForKeyAgreementKeyPair}`
      expect(didDocument['@context']).toEqual([
        'https://www.w3.org/ns/did/v1',
        'https://w3id.org/security/multikey/v1',
        'https://w3id.org/security/suites/x25519-2020/v1'
      ])
      expect(didDocument.authentication).toEqual([keyId])
      expect(didDocument.assertionMethod).toEqual([keyId])
      expect(didDocument.capabilityDelegation).toEqual([keyId])
      expect(didDocument.capabilityInvocation).toEqual([keyId])

      const [publicKey] = didDocument.verificationMethod
      expect(publicKey.id).toBe(keyId)
      expect(publicKey.type).toBe('Multikey')
      expect(publicKey.controller).toBe(did)
      expect(publicKey.publicKeyMultibase).toBe(
        publicKeyMultibaseForVerificationKeyPair
      )

      const [kak] = didDocument.keyAgreement
      const kakDid = `did:key:${publicKeyMultibaseForKeyAgreementKeyPair}`

      expect(kak.id).toBe(keyAgreementId)
      expect(kak.type).toBe('X25519KeyAgreementKey2020')
      expect(kak.controller).toBe(kakDid)
      expect(kak.publicKeyMultibase).toBe(
        publicKeyMultibaseForKeyAgreementKeyPair
      )

      const verificationKeyPair = methodFor({ purpose: 'assertionMethod' })
      const keyAgreementKeyPair = methodFor({ purpose: 'keyAgreement' })
      expect(keyAgreementKeyPair).toBeDefined()
      expect(verificationKeyPair).toBeDefined()
      expect(verificationKeyPair.id).toBe(keyId)
      expect(keyAgreementKeyPair.id).toBe(keyAgreementId)
      expect(keyPairs.get(keyId).controller).toBe(did)
      expect(keyPairs.get(keyAgreementId).controller).toBe(kakDid)
    })

    it('should generate DID document from X25519 key', async () => {
      const publicKeyMultibase =
        'z6LSbysY2xFMRpGMhb7tFTLMpeuPRaqaWM1yECx2AtzE3KCc'
      const keyPair = await X25519KeyAgreementKey2020.from({
        publicKeyMultibase
      })
      const didKeyDriverMultikey = driver()
      didKeyDriverMultikey.use({
        multibaseMultikeyHeader: 'z6LS',
        fromMultibase: X25519KeyAgreementKey2020.from
      })
      const { didDocument, keyPairs, methodFor }: any =
        await didKeyDriverMultikey.fromKeyPair({ keyAgreementKeyPair: keyPair })
      const did = didDocument.id
      const keyId = didDocument.keyAgreement[0].id
      const keyAgreementKeyPair = methodFor({ purpose: 'keyAgreement' })

      expect(keyId).toBe(keyAgreementKeyPair.id)

      expect(keyPairs.get(keyId).controller).toBe(did)
      expect(keyPairs.get(keyId).id).toBe(keyId)

      const fetchedDidDoc = await didKeyDriverMultikey.get({ did })
      expect(fetchedDidDoc).toEqual(didDocument)
    })
  })

  describe('use', () => {
    it('registers a key type from a keyPairClass', async () => {
      const localDriver = driver()
      localDriver.use({ keyPairClass: Ed25519VerificationKey })

      const did = 'did:key:z6MknCCLeeHBUaHu4aHSVLDCYQW9gjVJ7a63FpMvtuVMy53T'
      const didDocument: any = await localDriver.get({ did })
      expect(didDocument.id).toBe(did)
      expect(didDocument.verificationMethod[0].type).toBe('Multikey')
    })

    it('throws if keyPairClass has no multibaseHeader', () => {
      const localDriver = driver()
      let error
      try {
        localDriver.use({
          keyPairClass: { from: Ed25519VerificationKey.from } as any
        })
      } catch (caughtError) {
        error = caughtError as Error
      }
      expect(error).toBeDefined()
      expect(error!.message).toContain('multibaseHeader')
    })
  })

  describe('use({ enableEncryptionKeyDerivation })', () => {
    // An Ed25519 did:key and the X25519 keyAgreement key derived from it.
    const did = 'did:key:z6MkwLz9d2sa3FJjni9A7rXmicf9NN3e5xgJPUmdqaFMTgoE'
    const keyAgreementPublicKeyMultibase =
      'z6LSmgLugoC8vUoK1ouCTGKdqFdpg5jb3H193L6wFJucX14U'
    const keyAgreementKeyId = `${did}#${keyAgreementPublicKeyMultibase}`

    it('does not derive an X25519 keyAgreement key by default', async () => {
      const localDriver = driver()
      localDriver.use({
        multibaseMultikeyHeader: 'z6Mk',
        fromMultibase: Ed25519VerificationKey.from
      })

      const didDocument: any = await localDriver.get({ did })
      expect(didDocument.keyAgreement).toBeUndefined()
    })

    it('derives an X25519 keyAgreement key when enabled', async () => {
      const localDriver = driver()
      localDriver.use({
        multibaseMultikeyHeader: 'z6Mk',
        fromMultibase: Ed25519VerificationKey.from,
        enableEncryptionKeyDerivation: true
      })

      const didDocument: any = await localDriver.get({ did })

      expect(didDocument['@context']).toContain(
        'https://w3id.org/security/suites/x25519-2020/v1'
      )
      const [kak] = didDocument.keyAgreement
      expect(kak.id).toBe(keyAgreementKeyId)
      expect(kak.type).toBe('X25519KeyAgreementKey2020')
      expect(kak.controller).toBe(did)
      expect(kak.publicKeyMultibase).toBe(keyAgreementPublicKeyMultibase)
    })

    it('resolves the derived keyAgreement key by its fragment', async () => {
      const localDriver = driver()
      localDriver.use({
        multibaseMultikeyHeader: 'z6Mk',
        fromMultibase: Ed25519VerificationKey.from,
        enableEncryptionKeyDerivation: true
      })

      const key: any = await localDriver.get({ did: keyAgreementKeyId })
      expect(key.id).toBe(keyAgreementKeyId)
      expect(key.type).toBe('X25519KeyAgreementKey2020')
      expect(key.controller).toBe(did)
      expect(key.publicKeyMultibase).toBe(keyAgreementPublicKeyMultibase)
    })

    it('honors the flag via the keyPairClass registration form', async () => {
      const localDriver = driver()
      localDriver.use({
        keyPairClass: Ed25519VerificationKey,
        enableEncryptionKeyDerivation: true
      })

      const didDocument: any = await localDriver.get({ did })
      expect(didDocument.keyAgreement[0].id).toBe(keyAgreementKeyId)
    })

    it('does not derive for non-Ed25519 suites even when enabled', async () => {
      // The flag is detected by the Ed25519 `z6Mk` header, so enabling it on a
      // non-Ed25519 suite (here ecdsa `zDna`) is a no-op rather than an error.
      const ecdsaDid =
        'did:key:zDnaeucDGfhXHoJVqot3p21RuupNJ2fZrs8Lb1GV83VnSo2jR'
      const localDriver = driver()
      localDriver.use({
        multibaseMultikeyHeader: 'zDna',
        fromMultibase: EcdsaMultikey.from,
        enableEncryptionKeyDerivation: true
      })

      const didDocument: any = await localDriver.get({ did: ecdsaDid })
      expect(didDocument.keyAgreement).toBeUndefined()
    })
  })

  describe('generate', () => {
    it('generates a new DID document from the sole registered suite', async () => {
      const localDriver = driver()
      localDriver.use({ keyPairClass: Ed25519VerificationKey })

      const { didDocument, keyPairs, methodFor }: any =
        await localDriver.generate()

      const did = didDocument.id
      expect(did).toMatch(/^did:key:z6Mk/)
      expect(didDocument.verificationMethod[0].type).toBe('Multikey')

      const verificationKeyPair = methodFor({ purpose: 'assertionMethod' })
      expect(keyPairs.get(verificationKeyPair.id)).toBeDefined()

      // Generated doc round-trips through resolution.
      const fetchedDidDoc = await localDriver.get({ did })
      expect(fetchedDidDoc).toEqual(didDocument)
    })

    it('deterministically generates from a seed', async () => {
      const localDriver = driver()
      localDriver.use({ keyPairClass: Ed25519VerificationKey })

      const seed = new Uint8Array(32).fill(1)
      const first: any = await localDriver.generate({ seed })
      const second: any = await localDriver.generate({ seed })

      expect(first.didDocument.id).toMatch(/^did:key:z6Mk/)
      // Same seed yields the same DID Document.
      expect(first.didDocument).toEqual(second.didDocument)
      // A different seed yields a different DID.
      const other: any = await localDriver.generate({
        seed: new Uint8Array(32).fill(2)
      })
      expect(other.didDocument.id).not.toBe(first.didDocument.id)
    })

    it('selects a suite via keyType when several are registered', async () => {
      const localDriver = driver()
      localDriver.use({ keyPairClass: Ed25519VerificationKey })
      localDriver.use({
        multibaseMultikeyHeader: 'z6LS',
        fromMultibase: X25519KeyAgreementKey2020.from
      })

      const { didDocument }: any = await localDriver.generate({
        keyType: Ed25519VerificationKey
      })
      expect(didDocument.id).toMatch(/^did:key:z6Mk/)
    })

    it('throws when several suites are registered and no keyType is given', async () => {
      const localDriver = driver()
      localDriver.use({ keyPairClass: Ed25519VerificationKey })
      localDriver.use({
        multibaseMultikeyHeader: 'z6LS',
        fromMultibase: X25519KeyAgreementKey2020.from
      })

      let error
      try {
        await localDriver.generate()
      } catch (caughtError) {
        error = caughtError as Error
      }
      expect(error).toBeDefined()
      expect(error!.message).toContain('Multiple key suites registered')
    })

    it('generates an ECDSA DID document for each curve', async () => {
      const localDriver = driver()
      localDriver.use({ keyPairClass: EcdsaKeyPairClass })

      const curves = [
        { curve: 'P-256', header: 'zDna' },
        { curve: 'P-384', header: 'z82L' },
        { curve: 'P-521', header: 'z2J9' }
      ]
      for (const { curve, header } of curves) {
        const { didDocument, keyPairs, methodFor }: any =
          await localDriver.generate({ curve })

        const did = didDocument.id
        expect(did.startsWith(`did:key:${header}`)).toBe(true)
        expect(didDocument['@context']).toEqual([
          'https://www.w3.org/ns/did/v1',
          'https://w3id.org/security/multikey/v1'
        ])
        expect(didDocument.verificationMethod[0].type).toBe('Multikey')
        expect(didDocument.keyAgreement).toBeUndefined()

        const verificationKeyPair = methodFor({ purpose: 'assertionMethod' })
        expect(keyPairs.get(verificationKeyPair.id)).toBeDefined()
        expect(typeof verificationKeyPair.signer().sign).toBe('function')

        // Generated doc round-trips through resolution.
        const fetchedDidDoc = await localDriver.get({ did })
        expect(fetchedDidDoc).toEqual(didDocument)
      }
    })

    it('generates a P-256 ECDSA DID document by default', async () => {
      const localDriver = driver()
      localDriver.use({ keyPairClass: EcdsaKeyPairClass })

      const { didDocument }: any = await localDriver.generate()
      expect(didDocument.id).toMatch(/^did:key:zDna/)
    })

    it('rejects a seed for an ECDSA suite', async () => {
      const localDriver = driver()
      localDriver.use({ keyPairClass: EcdsaKeyPairClass })

      await expect(
        localDriver.generate({ seed: new Uint8Array(32).fill(1) })
      ).rejects.toThrow('"seed" is not supported')
    })

    it('generates a keyAgreement-only DID document for X25519', async () => {
      const localDriver = driver()
      localDriver.use({ keyPairClass: X25519KeyAgreementKey2020 })

      const { didDocument, keyPairs, methodFor }: any =
        await localDriver.generate()

      const did = didDocument.id
      expect(did).toMatch(/^did:key:z6LS/)
      expect(didDocument['@context']).toEqual([
        'https://www.w3.org/ns/did/v1',
        'https://w3id.org/security/suites/x25519-2020/v1'
      ])
      expect(didDocument.verificationMethod).toBeUndefined()
      expect(didDocument.authentication).toBeUndefined()
      expect(didDocument.assertionMethod).toBeUndefined()
      expect(didDocument.keyAgreement).toHaveLength(1)
      expect(didDocument.keyAgreement[0].type).toBe('X25519KeyAgreementKey2020')
      expect(didDocument.keyAgreement[0].controller).toBe(did)

      const keyAgreementKeyPair = methodFor({ purpose: 'keyAgreement' })
      expect(keyAgreementKeyPair.id).toBe(didDocument.keyAgreement[0].id)
      expect(keyAgreementKeyPair.privateKeyMultibase).toBeDefined()
      expect(keyPairs.get(keyAgreementKeyPair.id)).toBe(keyAgreementKeyPair)

      // Generated doc round-trips through resolution.
      const fetchedDidDoc = await localDriver.get({ did })
      expect(fetchedDidDoc).toEqual(didDocument)
    })

    it('deterministically generates an X25519 DID from a seed', async () => {
      const localDriver = driver()
      localDriver.use({ keyPairClass: X25519KeyAgreementKey2020 })

      const seed = new Uint8Array(32).fill(1)
      const first: any = await localDriver.generate({ seed })
      const second: any = await localDriver.generate({ seed })

      expect(first.didDocument.id).toMatch(/^did:key:z6LS/)
      // Same seed yields the same DID Document.
      expect(first.didDocument).toEqual(second.didDocument)
      // The seed is the raw X25519 secret.
      const fromSecret = X25519KeyAgreementKey2020.fromRawSecret({
        secret: seed
      })
      expect(first.didDocument.id).toBe(
        `did:key:${fromSecret.publicKeyMultibase}`
      )
      // A different seed yields a different DID.
      const other: any = await localDriver.generate({
        seed: new Uint8Array(32).fill(2)
      })
      expect(other.didDocument.id).not.toBe(first.didDocument.id)
    })

    it('selects among ed25519, ECDSA and X25519 suites via keyType', async () => {
      const localDriver = driver()
      localDriver.use({ keyPairClass: Ed25519VerificationKey })
      localDriver.use({ keyPairClass: EcdsaKeyPairClass })
      localDriver.use({ keyPairClass: X25519KeyAgreementKey2020 })

      const ecdsa: any = await localDriver.generate({
        keyType: EcdsaKeyPairClass,
        curve: 'P-384'
      })
      expect(ecdsa.didDocument.id).toMatch(/^did:key:z82L/)

      const x25519: any = await localDriver.generate({
        keyType: X25519KeyAgreementKey2020
      })
      expect(x25519.didDocument.id).toMatch(/^did:key:z6LS/)
    })

    it('throws when no suite is registered', async () => {
      const localDriver = driver()
      let error
      try {
        await localDriver.generate()
      } catch (caughtError) {
        error = caughtError as Error
      }
      expect(error).toBeDefined()
      expect(error!.message).toContain('No key suite registered')
    })

    it('throws when the registered suite cannot generate keys', async () => {
      const localDriver = driver()
      // Lower-level registration has no generator.
      localDriver.use({
        multibaseMultikeyHeader: 'z6Mk',
        fromMultibase: Ed25519VerificationKey.from
      })

      let error
      try {
        await localDriver.generate()
      } catch (caughtError) {
        error = caughtError as Error
      }
      expect(error).toBeDefined()
      expect(error!.message).toContain('cannot generate keys')
    })
  })

  describe('publicKeyToDidDoc', () => {
    it('should convert a key pair instance into a did doc', async () => {
      // Note that a freshly-generated key pair does not have a controller
      // or key id
      const keyPair = await Ed25519VerificationKey.generate()
      const { didDocument }: any = await didKeyDriver.publicKeyToDidDoc({
        publicKeyDescription: keyPair
      })

      expect(didDocument).toBeDefined()
      expect(didDocument).toHaveProperty('@context')
      expect(didDocument.id).toBe(`did:key:${keyPair.fingerprint()}`)
    })

    it('should convert a 2019 X25519-based key to a did doc', async () => {
      const localDriver = driver()
      localDriver.use({
        multibaseMultikeyHeader: 'z6LS',
        fromMultibase: X25519KeyAgreementKey2019.from
      })
      const keyPair = await X25519KeyAgreementKey2019.generate()
      const { didDocument }: any = await localDriver.publicKeyToDidDoc({
        publicKeyDescription: keyPair
      })
      expect(didDocument).toBeDefined()
      expect(didDocument).toHaveProperty('@context')
      expect(didDocument.id).toBe(`did:key:${keyPair.fingerprint()}`)
      expect(didDocument['@context']).toEqual([
        'https://www.w3.org/ns/did/v1',
        'https://w3id.org/security/suites/x25519-2019/v1'
      ])
      const [publicKey] = didDocument.keyAgreement
      expect(publicKey.type).toBe('X25519KeyAgreementKey2019')
      expect(publicKey.controller).toBe(`did:key:${keyPair.fingerprint()}`)
    })

    it('should convert a 2020 X25519-based key to a did doc', async () => {
      const localDriver = driver()
      localDriver.use({
        multibaseMultikeyHeader: 'z6LS',
        fromMultibase: X25519KeyAgreementKey2020.from
      })
      const keyPair = await X25519KeyAgreementKey2020.generate()
      const { didDocument }: any = await localDriver.publicKeyToDidDoc({
        publicKeyDescription: keyPair
      })
      expect(didDocument).toBeDefined()
      expect(didDocument).toHaveProperty('@context')
      expect(didDocument.id).toBe(`did:key:${keyPair.fingerprint()}`)
      expect(didDocument['@context']).toEqual([
        'https://www.w3.org/ns/did/v1',
        'https://w3id.org/security/suites/x25519-2020/v1'
      ])
      const [publicKey] = didDocument.keyAgreement
      expect(publicKey.type).toBe('X25519KeyAgreementKey2020')
      expect(publicKey.controller).toBe(`did:key:${keyPair.fingerprint()}`)
    })

    it('should convert a plain object to a did doc', async () => {
      const publicKeyDescription = {
        '@context': 'https://w3id.org/security/multikey/v1',
        id:
          'did:key:z6MknCCLeeHBUaHu4aHSVLDCYQW9gjVJ7a63FpMvtuVMy53T#' +
          'z6MknCCLeeHBUaHu4aHSVLDCYQW9gjVJ7a63FpMvtuVMy53T',
        type: 'Multikey',
        controller: 'did:key:z6MknCCLeeHBUaHu4aHSVLDCYQW9gjVJ7a63FpMvtuVMy53T',
        publicKeyMultibase: 'z6MknCCLeeHBUaHu4aHSVLDCYQW9gjVJ7a63FpMvtuVMy53T'
      }
      const { didDocument }: any = await didKeyDriver.publicKeyToDidDoc({
        publicKeyDescription
      })

      expect(didDocument).toBeDefined()
      expect(didDocument).toHaveProperty('@context')
      expect(didDocument.id).toBe(
        'did:key:z6MknCCLeeHBUaHu4aHSVLDCYQW9gjVJ7a63FpMvtuVMy53T'
      )
    })
  })

  describe('publicMethodFor', () => {
    it('should find a key for a did doc and purpose', async () => {
      const did = 'did:key:z6MknCCLeeHBUaHu4aHSVLDCYQW9gjVJ7a63FpMvtuVMy53T'
      // First, get the did document
      const didDocument: any = await didKeyDriver.get({ did })

      const authKeyData = didKeyDriver.publicMethodFor({
        didDocument,
        purpose: 'authentication'
      })
      expect(authKeyData).toHaveProperty('type', 'Multikey')
      expect(authKeyData).toHaveProperty(
        'publicKeyMultibase',
        'z6MknCCLeeHBUaHu4aHSVLDCYQW9gjVJ7a63FpMvtuVMy53T'
      )
    })

    it('should throw error if key is not found for purpose', async () => {
      const did = 'did:key:z6MknCCLeeHBUaHu4aHSVLDCYQW9gjVJ7a63FpMvtuVMy53T'
      // First, get the did document
      const didDocument: any = await didKeyDriver.get({ did })

      let error
      try {
        didKeyDriver.publicMethodFor({
          didDocument,
          purpose: 'invalidPurpose'
        })
      } catch (caughtError) {
        error = caughtError as Error
      }

      expect(error).toBeDefined()
      expect(error!.message).toContain(
        'No verification method found for purpose'
      )
    })
  })

  describe('interoperability', () => {
    it('resolves identically with @digitalbazaar/ed25519-multikey', async () => {
      const did = 'did:key:z6MknCCLeeHBUaHu4aHSVLDCYQW9gjVJ7a63FpMvtuVMy53T'

      const interopDriver = driver()
      interopDriver.use({
        multibaseMultikeyHeader: 'z6Mk',
        fromMultibase: Ed25519VerificationKey.from
      })
      const digitalBazaarDriver = driver()
      digitalBazaarDriver.use({
        multibaseMultikeyHeader: 'z6Mk',
        fromMultibase: Ed25519Multikey.from
      })

      const interopDoc = await interopDriver.get({ did })
      const digitalBazaarDoc = await digitalBazaarDriver.get({ did })

      expect(interopDoc).toEqual(digitalBazaarDoc)
    })
  })

  describe('ML-DSA', () => {
    // the ML-DSA-44 example DID of the did:key specification
    const ML_DSA_44_DID = mldsaTestVectors[0]!.did

    it('should get the DID Document for an ML-DSA-44 DID', async () => {
      const localDriver = driver()
      localDriver.use({ keyPairClass: MldsaKeyPairClass })

      const didDocument: any = await localDriver.get({ did: ML_DSA_44_DID })
      const keyId = `${ML_DSA_44_DID}#vm`
      expect(didDocument).toEqual({
        '@context': [
          'https://www.w3.org/ns/did/v1',
          'https://w3id.org/security/multikey/v1'
        ],
        id: ML_DSA_44_DID,
        verificationMethod: [
          {
            id: keyId,
            type: 'Multikey',
            controller: ML_DSA_44_DID,
            publicKeyMultibase: ML_DSA_44_DID.slice('did:key:'.length)
          }
        ],
        authentication: [keyId],
        assertionMethod: [keyId],
        capabilityDelegation: [keyId],
        capabilityInvocation: [keyId]
      })
    })

    it('should resolve the key by its "vm" fragment', async () => {
      const localDriver = driver()
      localDriver.use({ keyPairClass: MldsaKeyPairClass })

      const keyId = `${ML_DSA_44_DID}#vm`
      const key: any = await localDriver.get({ url: keyId })
      expect(key.id).toBe(keyId)
      expect(key.type).toBe('Multikey')
      expect(key['@context']).toBe('https://w3id.org/security/multikey/v1')
    })

    for (const { algorithm, multibaseHeader, did } of mldsaTestVectors) {
      const publicKeyMultibase = did.slice('did:key:'.length)
      const keyId = `${did}#vm`

      it(`should get the DID Document for the ${algorithm} spec vector`, async () => {
        const localDriver = driver()
        localDriver.use({ keyPairClass: MldsaKeyPairClass })

        expect(did.startsWith(`did:key:${multibaseHeader}`)).toBe(true)
        const didDocument: any = await localDriver.get({ did })
        expect(didDocument).toEqual({
          '@context': [
            'https://www.w3.org/ns/did/v1',
            'https://w3id.org/security/multikey/v1'
          ],
          id: did,
          verificationMethod: [
            {
              id: keyId,
              type: 'Multikey',
              controller: did,
              publicKeyMultibase
            }
          ],
          authentication: [keyId],
          assertionMethod: [keyId],
          capabilityDelegation: [keyId],
          capabilityInvocation: [keyId]
        })
      })

      it(`should resolve the ${algorithm} spec vector key by "vm"`, async () => {
        const localDriver = driver()
        localDriver.use({ keyPairClass: MldsaKeyPairClass })

        const key: any = await localDriver.get({ url: keyId })
        expect(key).toEqual({
          '@context': 'https://w3id.org/security/multikey/v1',
          id: keyId,
          type: 'Multikey',
          controller: did,
          publicKeyMultibase
        })
      })

      it(`should reject other fragments of the ${algorithm} spec vector`, async () => {
        const localDriver = driver()
        localDriver.use({ keyPairClass: MldsaKeyPairClass })

        for (const fragment of [publicKeyMultibase, 'zQmInvalid', 'VM']) {
          await expect(
            localDriver.get({ url: `${did}#${fragment}` })
          ).rejects.toMatchObject({ code: 'notFound' })
        }
      })
    }

    it('should reject a multibase value with no registered header', async () => {
      const localDriver = driver()
      localDriver.use({ keyPairClass: MldsaKeyPairClass })

      // the last one is the ML-DSA-44 spec vector re-labeled as base58btc
      const values = [
        'u',
        'uk',
        'uAAAA',
        `z${ML_DSA_44_DID.slice('did:key:u'.length)}`
      ]
      for (const value of values) {
        await expect(
          localDriver.get({ did: `did:key:${value}` })
        ).rejects.toThrow('Unsupported "multibaseMultikeyHeader"')
      }
    })

    it('should reject a multicodec header that is not ML-DSA', async () => {
      const localDriver = driver()
      localDriver.use({ keyPairClass: MldsaKeyPairClass })

      // the fourth character holds the last four bits of the multicodec
      // header, so "A" there names a different codec than ML-DSA-44
      const publicKeyMultibase = ML_DSA_44_DID.slice('did:key:'.length)
      for (const value of ['ukCA', `ukCA${publicKeyMultibase.slice(4)}`]) {
        await expect(
          localDriver.get({ did: `did:key:${value}` })
        ).rejects.toThrow('Unsupported public key multikey header.')
      }
    })

    it('should reject a value that is not valid base64url', async () => {
      const localDriver = driver()
      localDriver.use({ keyPairClass: MldsaKeyPairClass })

      await expect(localDriver.get({ did: 'did:key:ukC*Q' })).rejects.toThrow(
        'not a valid multibase string'
      )
    })

    it('should reject a public key of the wrong length', async () => {
      const localDriver = driver()
      localDriver.use({ keyPairClass: MldsaKeyPairClass })

      const publicKeyMultibase = ML_DSA_44_DID.slice('did:key:'.length)
      const values = [
        // truncated
        publicKeyMultibase.slice(0, -4),
        // extended
        `${publicKeyMultibase}AAAA`
      ]
      for (const value of values) {
        await expect(
          localDriver.get({ did: `did:key:${value}` })
        ).rejects.toThrow('ML-DSA-44 public key must be 1312 bytes.')
      }

      // an ML-DSA-44 key under the ML-DSA-65 header
      await expect(
        localDriver.get({ did: `did:key:ukS${publicKeyMultibase.slice(3)}` })
      ).rejects.toThrow('ML-DSA-65 public key must be 1952 bytes.')
    })

    it('should generate a DID for each parameter set', async () => {
      const localDriver = driver()
      localDriver.use({ keyPairClass: MldsaKeyPairClass })

      const headers = {
        'ML-DSA-44': 'ukC',
        'ML-DSA-65': 'ukS',
        'ML-DSA-87': 'uki'
      }
      for (const [algorithm, header] of Object.entries(headers)) {
        const { didDocument, methodFor }: any = await localDriver.generate({
          algorithm
        })
        expect(didDocument.id.startsWith(`did:key:${header}`)).toBe(true)
        expect(didDocument.keyAgreement).toBeUndefined()

        const keyPair = methodFor({ purpose: 'assertionMethod' })
        expect(keyPair.id).toBe(`${didDocument.id}#vm`)
        expect(keyPair.signer().id).toBe(keyPair.didKeySigner().id)

        const resolved = await localDriver.get({ did: didDocument.id })
        expect(resolved).toEqual(didDocument)
      }
    })

    it('should use the "vm" fragment without a prior use() call', async () => {
      const verificationKeyPair = await MldsaKeyPairClass.generate()
      const { didDocument }: any = await driver().fromKeyPair({
        verificationKeyPair
      })
      expect(didDocument.verificationMethod[0].id).toBe(`${didDocument.id}#vm`)
    })

    it('should convert a plain key description to a did doc', async () => {
      const localDriver = driver()
      localDriver.use({ keyPairClass: MldsaKeyPairClass })

      const { didDocument }: any = await localDriver.publicKeyToDidDoc({
        publicKeyDescription: {
          type: 'Multikey',
          publicKeyMultibase: ML_DSA_44_DID.slice('did:key:'.length)
        } as any
      })
      expect(didDocument.id).toBe(ML_DSA_44_DID)
      expect(didDocument.authentication).toEqual([`${ML_DSA_44_DID}#vm`])
    })

    it('should count a suite with several headers as one suite', async () => {
      const localDriver = driver()
      localDriver.use({ keyPairClass: MldsaKeyPairClass })
      localDriver.use({ keyPairClass: Ed25519VerificationKey })

      const { didDocument }: any = await localDriver.generate({
        keyType: MldsaKeyPairClass
      })
      expect(didDocument.id).toMatch(/^did:key:ukC/)

      let error
      try {
        await localDriver.generate()
      } catch (caughtError) {
        error = caughtError as Error
      }
      expect(error).toBeDefined()
      expect(error!.message).toContain('Multiple key suites registered')
    })

    it('should not resolve an ML-DSA DID that is not registered', async () => {
      let error
      try {
        await driver().get({ did: ML_DSA_44_DID })
      } catch (caughtError) {
        error = caughtError as Error
      }
      expect(error).toBeDefined()
      expect(error!.message).toContain('Unsupported "multibaseMultikeyHeader"')
    })
  })

  describe('computeId', () => {
    const keyPair: any = { fingerprint: () => '12345' }

    it('should set the key id based on fingerprint', async () => {
      keyPair.id = await didKeyDriver.computeId({ keyPair })

      expect(keyPair.id).toBe('did:key:12345#12345')
    })

    it('should use the fragment the key pair declares', async () => {
      const id = await didKeyDriver.computeId({
        keyPair: { fingerprint: () => '12345', didKeyFragment: 'vm' } as any
      })

      expect(id).toBe('did:key:12345#vm')
    })
  })

  describe('method', () => {
    it('should return did method id', async () => {
      expect(didKeyDriver.method).toBe('key')
    })
  })
})
