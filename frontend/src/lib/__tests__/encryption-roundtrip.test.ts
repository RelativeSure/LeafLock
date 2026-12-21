// @vitest-environment node
import sodium from 'libsodium-wrappers-sumo'
import { beforeAll, describe, expect, it } from 'vitest'

import {
  DecryptionError,
  decryptTextWithKey,
  deriveKey,
  encryptTextWithKey,
} from '../encryption-utils'

// Real libsodium, no mocks: decryption must fail closed (#887)
describe('note encryption with real libsodium', () => {
  let key: string
  let otherKey: string

  beforeAll(async () => {
    await sodium.ready
    const keyLength = sodium.crypto_aead_xchacha20poly1305_ietf_KEYBYTES
    key = sodium.to_base64(sodium.randombytes_buf(keyLength), sodium.base64_variants.ORIGINAL)
    otherKey = sodium.to_base64(sodium.randombytes_buf(keyLength), sodium.base64_variants.ORIGINAL)
  })

  it('round-trips text', async () => {
    const ciphertext = await encryptTextWithKey('<p>Meeting notes</p>', key)
    expect(ciphertext).not.toContain('Meeting')
    await expect(decryptTextWithKey(ciphertext, key)).resolves.toBe('<p>Meeting notes</p>')
  })

  it('throws with the wrong key', async () => {
    const ciphertext = await encryptTextWithKey('secret', key)
    await expect(decryptTextWithKey(ciphertext, otherKey)).rejects.toBeInstanceOf(DecryptionError)
  })

  it('throws when one byte of the ciphertext is changed', async () => {
    const bytes = sodium.from_base64(
      await encryptTextWithKey('secret', key),
      sodium.base64_variants.ORIGINAL
    )
    bytes[bytes.length - 1] ^= 0x01
    const tampered = sodium.to_base64(bytes, sodium.base64_variants.ORIGINAL)
    await expect(decryptTextWithKey(tampered, key)).rejects.toBeInstanceOf(DecryptionError)
  })

  it('throws on plaintext that is merely base64-encoded', async () => {
    // What the old fallback returned as if it were decrypted
    const injected = btoa('text the server made up, long enough to pass the length check')
    await expect(decryptTextWithKey(injected, key)).rejects.toBeInstanceOf(DecryptionError)
  })

  it('throws on input that is not base64', async () => {
    await expect(decryptTextWithKey('plain text, not ciphertext', key)).rejects.toBeInstanceOf(
      DecryptionError
    )
  })
})

// Values made once with libsodium 0.7.15. If an upgrade, or a change to
// deriveKey, makes these fail, users can no longer open their existing notes.
describe('notes encrypted with libsodium 0.7.15', () => {
  const password = 'correct horse battery staple'
  const salt = 'AAECAwQFBgcICQoLDA0ODw==' // bytes 00 01 02 ... 0f
  const derived = 'wFzkxN1+DkXuYBHMWdBoreR98bAfwM+c1GeL32ilt7A='
  const payload =
    'uQppwzKPA7xXZzDrOhQ+bzr3n8fH67HqSrcSsMPejomLHmsxSNcDInG9HSJ47A2irupEv6krxTAQnhtlpcjasg=='

  it('derives the same key from the same password and salt', async () => {
    await expect(deriveKey(password, salt)).resolves.toBe(derived)
  })

  it('still decrypts a note', async () => {
    await expect(decryptTextWithKey(payload, derived)).resolves.toBe('<p>hello from 0.7.15</p>')
  })
})
