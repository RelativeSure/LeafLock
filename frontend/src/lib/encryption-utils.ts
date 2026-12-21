import sodium from 'libsodium-wrappers-sumo'

export const ENCRYPTION_VERSION = 1
export const ENCRYPTION_KEY_STORAGE_KEY = 'encryptionKey'
export const ENCRYPTION_SALT_STORAGE_KEY = 'encryptionSalt'

// Key derivation settings. Never change them: other values derive a different
// key from the same password, and every existing note stops decrypting. They
// are the values libsodium 0.7.15 used for crypto_pwhash_OPSLIMIT_INTERACTIVE,
// crypto_pwhash_MEMLIMIT_INTERACTIVE and crypto_pwhash_ALG_DEFAULT, written out
// so that a libsodium upgrade can't change them (#987).
const PWHASH_OPSLIMIT = 2
const PWHASH_MEMLIMIT = 64 * 1024 * 1024
const PWHASH_ALG_ARGON2ID13 = 2

let sodiumReadyPromise: Promise<typeof sodium> | null = null

async function getSodium(): Promise<typeof sodium> {
  if (!sodiumReadyPromise) {
    sodiumReadyPromise = sodium.ready.then(() => sodium)
  }
  return sodiumReadyPromise
}

export async function deriveKey(password: string, saltInput: string): Promise<string> {
  const s = await getSodium()

  const sanitize = (raw: string): string => {
    if (!raw) return raw
    let v = raw.trim()
    if ((v.startsWith('"') && v.endsWith('"')) || (v.startsWith("'") && v.endsWith("'"))) {
      v = v.slice(1, -1)
    }
    return v
  }

  const tryDecodeSalt = (raw0: string): Uint8Array | null => {
    const raw = sanitize(raw0)
    const candidates: Array<[string, number]> = [
      [raw, s.base64_variants.ORIGINAL],
      [raw, s.base64_variants.ORIGINAL_NO_PADDING],
      [raw, s.base64_variants.URLSAFE],
      [raw, s.base64_variants.URLSAFE_NO_PADDING],
    ]

    for (const [value, variant] of candidates) {
      try {
        const bytes = s.from_base64(value, variant)
        if (bytes.length === s.crypto_pwhash_SALTBYTES) return bytes
      } catch (_) {
        // try next variant
      }
    }

    // Try to fix missing padding for base64
    try {
      const padLen = (4 - (raw.length % 4)) % 4
      const padded = raw + '='.repeat(padLen)
      const bytes = s.from_base64(padded, s.base64_variants.ORIGINAL)
      if (bytes.length === s.crypto_pwhash_SALTBYTES) return bytes
    } catch (_error) {
      /* ignore malformed base64 */
    }

    // Try hex encoded salt (32 hex chars -> 16 bytes)
    try {
      if (/^[0-9a-fA-F]+$/.test(raw) && raw.length % 2 === 0) {
        const bytes = s.from_hex(raw)
        if (bytes.length === s.crypto_pwhash_SALTBYTES) return bytes
      }
    } catch (_error) {
      /* ignore hex decode errors */
    }

    // As a last resort, use UTF-8 bytes directly if exactly the required length
    try {
      const utf8 = s.from_string(raw)
      if (utf8.length === s.crypto_pwhash_SALTBYTES) return utf8
    } catch (_error) {
      /* ignore utf8 fallback errors */
    }

    // Fallback: manual base64/URLSAFE decode via atob
    try {
      const norm = (() => {
        let v = raw.replace(/-/g, '+').replace(/_/g, '/')
        const padLen = (4 - (v.length % 4)) % 4
        return v + '='.repeat(padLen)
      })()
      const bin = atob(norm)
      const arr = new Uint8Array(bin.length)
      for (let i = 0; i < bin.length; i += 1) arr[i] = bin.charCodeAt(i)
      return arr
    } catch (_error) {
      /* ignore atob fallback errors */
    }

    return null
  }

  const decoded = tryDecodeSalt(saltInput)
  const salt = (() => {
    if (!decoded) return null
    if (decoded.length === s.crypto_pwhash_SALTBYTES) return decoded
    // Normalize any other length (e.g., 32-byte salt) to required 16 bytes using a hash
    try {
      return s.crypto_generichash(s.crypto_pwhash_SALTBYTES, decoded, null)
    } catch {
      return null
    }
  })()
  if (!salt) {
    throw new Error('Invalid encryption salt format. Please log in again to refresh the session.')
  }

  const keyBytes = s.crypto_pwhash(
    s.crypto_aead_xchacha20poly1305_ietf_KEYBYTES,
    password,
    salt,
    PWHASH_OPSLIMIT,
    PWHASH_MEMLIMIT,
    PWHASH_ALG_ARGON2ID13
  )
  return s.to_base64(keyBytes, s.base64_variants.ORIGINAL)
}

export async function encryptTextWithKey(plaintext: string, keyBase64: string): Promise<string> {
  const s = await getSodium()
  const key = s.from_base64(keyBase64, s.base64_variants.ORIGINAL)
  const nonce = s.randombytes_buf(s.crypto_aead_xchacha20poly1305_ietf_NPUBBYTES)
  const message = s.from_string(plaintext)
  const ciphertext = s.crypto_aead_xchacha20poly1305_ietf_encrypt(message, null, null, nonce, key)

  const combined = new Uint8Array(nonce.length + ciphertext.length)
  combined.set(nonce)
  combined.set(ciphertext, nonce.length)

  return s.to_base64(combined, s.base64_variants.ORIGINAL)
}

/**
 * Decrypt base64(nonce || ciphertext) with the note key. Throws
 * DecryptionError when the payload isn't valid ciphertext for this key (wrong
 * key, tampered or truncated data). It never returns the payload as plaintext
 * (#887): the AEAD tag is what proves the text came from someone with the key.
 */
export async function decryptTextWithKey(
  payloadBase64: string,
  keyBase64: string
): Promise<string> {
  const s = await getSodium()
  const key = s.from_base64(keyBase64, s.base64_variants.ORIGINAL)
  let payload: Uint8Array
  try {
    payload = s.from_base64(payloadBase64, s.base64_variants.ORIGINAL)
  } catch {
    throw new DecryptionError('The stored data is not valid ciphertext')
  }
  const nonceLength = s.crypto_aead_xchacha20poly1305_ietf_NPUBBYTES
  if (payload.length < nonceLength + s.crypto_aead_xchacha20poly1305_ietf_ABYTES) {
    throw new DecryptionError('The stored data is too short to be ciphertext')
  }
  let message: Uint8Array
  try {
    message = s.crypto_aead_xchacha20poly1305_ietf_decrypt(
      null,
      payload.slice(nonceLength),
      null,
      payload.slice(0, nonceLength),
      key
    )
  } catch {
    throw new DecryptionError()
  }
  return s.to_string(message)
}

// The derived key lives in sessionStorage: it survives a reload but is gone
// when the tab closes, so it never sits on disk between sessions. Each tab
// unlocks on its own. Older builds kept it in localStorage; that copy is
// removed on first use.
let legacyKeyPurged = false

function purgeLegacyKey() {
  if (legacyKeyPurged) return
  legacyKeyPurged = true
  try {
    window.localStorage?.removeItem(ENCRYPTION_KEY_STORAGE_KEY)
  } catch {
    /* storage unavailable */
  }
}

export function getStoredKey(): string | null {
  if (typeof window === 'undefined') return null
  purgeLegacyKey()
  return window.sessionStorage.getItem(ENCRYPTION_KEY_STORAGE_KEY)
}

export function setStoredKey(keyBase64: string | null) {
  if (typeof window === 'undefined') return
  purgeLegacyKey()
  if (keyBase64) {
    window.sessionStorage.setItem(ENCRYPTION_KEY_STORAGE_KEY, keyBase64)
  } else {
    window.sessionStorage.removeItem(ENCRYPTION_KEY_STORAGE_KEY)
  }
  window.dispatchEvent(new Event('encryption-key-updated'))
}

export function getStoredSalt(): string | null {
  if (typeof window === 'undefined') return null
  return window.localStorage.getItem(ENCRYPTION_SALT_STORAGE_KEY)
}

export async function setStoredSalt(saltInput: string) {
  if (typeof window === 'undefined') return
  const s = await getSodium()
  // Reuse the tolerant salt decode path from deriveKey
  const tryDecode = (raw0: string): Uint8Array | null => {
    const raw = (() => {
      let v = (raw0 || '').trim()
      if ((v.startsWith('"') && v.endsWith('"')) || (v.startsWith("'") && v.endsWith("'"))) {
        v = v.slice(1, -1)
      }
      return v
    })()
    const candidates: Array<[string, number]> = [
      [raw, s.base64_variants.ORIGINAL],
      [raw, s.base64_variants.ORIGINAL_NO_PADDING],
      [raw, s.base64_variants.URLSAFE],
      [raw, s.base64_variants.URLSAFE_NO_PADDING],
    ]
    for (const [value, variant] of candidates) {
      try {
        const bytes = s.from_base64(value, variant)
        if (bytes.length === s.crypto_pwhash_SALTBYTES) return bytes
      } catch (_error) {
        /* ignore decode failure */
      }
    }
    try {
      const padLen = (4 - (raw.length % 4)) % 4
      const padded = raw + '='.repeat(padLen)
      const bytes = s.from_base64(padded, s.base64_variants.ORIGINAL)
      if (bytes.length === s.crypto_pwhash_SALTBYTES) return bytes
    } catch (_error) {
      /* ignore decode failure */
    }
    try {
      if (/^[0-9a-fA-F]+$/.test(raw) && raw.length % 2 === 0) {
        const bytes = s.from_hex(raw)
        if (bytes.length === s.crypto_pwhash_SALTBYTES) return bytes
      }
    } catch (_error) {
      /* ignore decode failure */
    }
    try {
      const utf8 = s.from_string(raw)
      if (utf8.length === s.crypto_pwhash_SALTBYTES) return utf8
    } catch (_error) {
      /* ignore decode failure */
    }

    try {
      const norm = (() => {
        let v = raw.replace(/-/g, '+').replace(/_/g, '/')
        const padLen = (4 - (v.length % 4)) % 4
        return v + '='.repeat(padLen)
      })()
      const bin = atob(norm)
      const arr = new Uint8Array(bin.length)
      for (let i = 0; i < bin.length; i += 1) arr[i] = bin.charCodeAt(i)
      return arr
    } catch (_error) {
      /* ignore decode failure */
    }
    return null
  }

  const decoded = tryDecode(saltInput)
  let normalized: Uint8Array | null = null
  if (decoded) {
    normalized =
      decoded.length === s.crypto_pwhash_SALTBYTES
        ? decoded
        : (() => {
            try {
              return s.crypto_generichash(s.crypto_pwhash_SALTBYTES, decoded, null)
            } catch {
              return null
            }
          })()
  }

  const toStore = normalized ? s.to_base64(normalized, s.base64_variants.ORIGINAL) : saltInput // fallback: store as-is; deriveKey will still emit a clear error
  window.localStorage.setItem(ENCRYPTION_SALT_STORAGE_KEY, toStore)
}

/**
 * Thrown when content would have to leave the browser without an encryption
 * key. Callers should ask the user to unlock instead of saving.
 */
/** The data can't be decrypted with this key: wrong key, or tampered or corrupt data. */
export class DecryptionError extends Error {
  constructor(message = 'This data could not be decrypted with your key') {
    super(message)
    this.name = 'DecryptionError'
  }
}

export class EncryptionLockedError extends Error {
  constructor(message = 'Unlock encryption before saving notes') {
    super(message)
    this.name = 'EncryptionLockedError'
  }
}

export async function encryptTextWithStoredKey(plaintext: string): Promise<string> {
  const key = getStoredKey()
  if (!key) {
    throw new EncryptionLockedError()
  }
  return encryptTextWithKey(plaintext, key)
}

export async function decryptTextWithStoredKey(payloadBase64: string): Promise<string> {
  const key = getStoredKey()
  if (!key) {
    throw new Error('Encryption key not available')
  }
  return decryptTextWithKey(payloadBase64, key)
}

export async function ensureEncryptionReady() {
  await getSodium()
}
