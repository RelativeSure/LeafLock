import sodium from 'libsodium-wrappers-sumo'
import { logger } from '@/lib/logger'

// 2: each note has its own key (#837). 1 used the password-derived key directly.
export const ENCRYPTION_VERSION = 2
export const ENCRYPTION_KEY_STORAGE_KEY = 'encryptionKey'
export const ENCRYPTION_SALT_STORAGE_KEY = 'encryptionSalt'
// Holds the private key as the server stores it: encrypted with the account key
const PRIVATE_KEY_STORAGE_KEY = 'privateKeyEncrypted'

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

// Labels passed to the cipher as associated data. Decryption fails when the
// label differs, so the server can't return one kind of value as another, for
// example a title as content (#837).
const LABEL = {
  accountKey: 'leaflock:v2:account-key',
  // Followed by the note's ID and the key epoch, except for a note's first key:
  // that is made before the note has an ID
  noteKey: 'leaflock:v2:note-key',
  privateKey: 'leaflock:v2:private-key',
  title: 'leaflock:v2:title',
  content: 'leaflock:v2:content',
  linkKey: 'leaflock:v2:link-key',
  ownerLink: 'leaflock:v2:owner-link',
  // Followed by the person's email address
  contactKey: 'leaflock:v2:contact-key:',
  // Followed by the note's ID, the ID of its key and the person's email address
  accessProof: 'leaflock:v2:access:',
  // Followed by the note's ID and the ID of its key
  linkProof: 'leaflock:v2:link-access:',
  knownKeys: 'leaflock:v2:known-note-keys',
  // Followed by the kind of message, the note's ID and what the message belongs to
  live: 'leaflock:v2:live:',
} as const

/** Returns base64(nonce || ciphertext). */
function seal(
  s: typeof sodium,
  message: Uint8Array,
  keyBase64: string,
  label: string | null
): string {
  const key = s.from_base64(keyBase64, s.base64_variants.ORIGINAL)
  const nonce = s.randombytes_buf(s.crypto_aead_xchacha20poly1305_ietf_NPUBBYTES)
  const ciphertext = s.crypto_aead_xchacha20poly1305_ietf_encrypt(message, label, null, nonce, key)

  const combined = new Uint8Array(nonce.length + ciphertext.length)
  combined.set(nonce)
  combined.set(ciphertext, nonce.length)

  return s.to_base64(combined, s.base64_variants.ORIGINAL)
}

/**
 * Reverses seal(). Throws DecryptionError when the payload isn't valid
 * ciphertext for this key and label (wrong key, tampered or truncated data).
 * It never returns the payload as plaintext (#887): the AEAD tag is what proves
 * the text came from someone with the key.
 */
function open(
  s: typeof sodium,
  payloadBase64: string,
  keyBase64: string,
  label: string | null
): Uint8Array {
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
  try {
    return s.crypto_aead_xchacha20poly1305_ietf_decrypt(
      null,
      payload.slice(nonceLength),
      label,
      payload.slice(0, nonceLength),
      key
    )
  } catch {
    throw new DecryptionError()
  }
}

export async function encryptTextWithKey(
  plaintext: string,
  keyBase64: string,
  label: string | null = null
): Promise<string> {
  const s = await getSodium()
  return seal(s, s.from_string(plaintext), keyBase64, label)
}

/** Decrypts what encryptTextWithKey made with the same key and label, or throws DecryptionError. */
export async function decryptTextWithKey(
  payloadBase64: string,
  keyBase64: string,
  label: string | null = null
): Promise<string> {
  const s = await getSodium()
  return s.to_string(open(s, payloadBase64, keyBase64, label))
}

/** A new random key, and the same key encrypted with `wrappingKey`. */
async function createKey(
  wrappingKey: string,
  label: string
): Promise<{ key: string; encrypted: string }> {
  const s = await getSodium()
  const bytes = s.randombytes_buf(s.crypto_aead_xchacha20poly1305_ietf_KEYBYTES)
  return {
    key: s.to_base64(bytes, s.base64_variants.ORIGINAL),
    encrypted: seal(s, bytes, wrappingKey, label),
  }
}

async function openKey(encrypted: string, wrappingKey: string, label: string): Promise<string> {
  const s = await getSodium()
  return s.to_base64(open(s, encrypted, wrappingKey, label), s.base64_variants.ORIGINAL)
}

/** Makes the account key, which encrypts the user's note keys. Done once, at the first login. */
export async function createAccountKey(
  passwordKey: string
): Promise<{ accountKey: string; accountKeyEncrypted: string }> {
  const { key, encrypted } = await createKey(passwordKey, LABEL.accountKey)
  return { accountKey: key, accountKeyEncrypted: encrypted }
}

/** Decrypts the account key with the password-derived key. A wrong password throws DecryptionError. */
export async function openAccountKey(
  accountKeyEncrypted: string,
  passwordKey: string
): Promise<string> {
  return openKey(accountKeyEncrypted, passwordKey, LABEL.accountKey)
}

/** An X25519 key pair, so that others can encrypt note keys for this user (#837). */
export async function createKeyPair(
  accountKey: string
): Promise<{ publicKey: string; privateKeyEncrypted: string }> {
  const s = await getSodium()
  const { publicKey, privateKey } = s.crypto_box_keypair()
  return {
    publicKey: s.to_base64(publicKey, s.base64_variants.ORIGINAL),
    privateKeyEncrypted: seal(s, privateKey, accountKey, LABEL.privateKey),
  }
}

// With the address in the label, the server can't return the key of one person
// as that of another
const contactLabel = (email: string) => LABEL.contactKey + email.trim().toLowerCase()

/** Encrypts someone's public key with the account key, to compare with next time (#1001). */
export async function encryptContactKey(email: string, publicKey: string): Promise<string> {
  const s = await getSodium()
  const key = s.from_base64(publicKey, s.base64_variants.ORIGINAL)
  return seal(s, key, requireStoredKey(), contactLabel(email))
}

/** The public key used for this person before, or throws DecryptionError. */
export async function openContactKey(email: string, encrypted: string): Promise<string> {
  return openKey(encrypted, requireStoredKey(), contactLabel(email))
}

/** Whom a note key was given to: this note, this key of it (`readNoteKeyId`), this person. */
export interface AccessGrant {
  noteId: string
  keyId: string
  email: string
}

const accessLabel = ({ noteId, keyId, email }: AccessGrant) =>
  `${LABEL.accessProof}${noteId}:${keyId}:${email.trim().toLowerCase()}`

/**
 * Records that the user gave this public key access. Only someone with the
 * account key can make it, so the server can't add a person by itself (#1001).
 */
export async function createAccessProof(grant: AccessGrant, publicKey: string): Promise<string> {
  const s = await getSodium()
  const key = s.from_base64(publicKey, s.base64_variants.ORIGINAL)
  return seal(s, key, requireStoredKey(), accessLabel(grant))
}

/** The public key that was given access, or throws DecryptionError. */
export async function openAccessProof(grant: AccessGrant, proof: string): Promise<string> {
  return openKey(proof, requireStoredKey(), accessLabel(grant))
}

/** A short code for a public key. Two people compare it to see that the server gave them the right key. */
export async function publicKeyCode(publicKey: string): Promise<string> {
  const s = await getSodium()
  const key = s.from_base64(publicKey, s.base64_variants.ORIGINAL)
  const hash = s.crypto_generichash(s.crypto_generichash_BYTES, key, null)
  return (s.to_hex(hash.slice(0, 10)).match(/.{4}/g) ?? []).join(' ')
}

/**
 * A note's key as stored. The owner's copy is encrypted with their account key.
 * A collaborator's copy is encrypted for their public key, and
 * `senderPublicKey` is the key of the owner who made it.
 */
export interface EncryptedNoteKey {
  keyEncrypted?: string | null
  senderPublicKey?: string | null
  /** Which of the note's keys this is; the first is 1. */
  keyEpoch?: number
  /** The note. A version has its own `id`, so `noteId` goes first. */
  noteId?: string
  id?: string
}

/** A note or note version as stored. */
export interface EncryptedNote extends EncryptedNoteKey {
  title: string
  content: string
}

function openPrivateKey(s: typeof sodium, accountKey: string): Uint8Array {
  const encrypted =
    typeof window === 'undefined' ? null : window.sessionStorage.getItem(PRIVATE_KEY_STORAGE_KEY)
  if (!encrypted) throw new DecryptionError('Sign in again to load your sharing key')
  return open(s, encrypted, accountKey, LABEL.privateKey)
}

const boundLabel = (noteId: string, keyEpoch: number) => `${LABEL.noteKey}:${noteId}:${keyEpoch}`

/** Goes into a collaborator's copy next to the key: crypto_box takes no label. */
const boundTag = (s: typeof sodium, noteId: string, keyEpoch: number) =>
  s.crypto_generichash(20, boundLabel(noteId, keyEpoch), null)

/**
 * Opens a note key. `bound` means that whoever made it says it is this key of
 * this note, so the server can't pass off an old key as a newer one (#1005).
 */
async function readNoteKey(
  stored: EncryptedNoteKey,
  accountKey: string
): Promise<{ key: string; bound: boolean }> {
  if (!stored.keyEncrypted) {
    throw new DecryptionError('This note has no key')
  }
  const noteId = stored.noteId ?? stored.id ?? ''
  const keyEpoch = stored.keyEpoch ?? 1
  if (!stored.senderPublicKey) {
    if (keyEpoch > 1) {
      try {
        const label = boundLabel(noteId, keyEpoch)
        return { key: await openKey(stored.keyEncrypted, accountKey, label), bound: true }
      } catch (error) {
        if (!(error instanceof DecryptionError)) throw error
      }
    }
    return { key: await openKey(stored.keyEncrypted, accountKey, LABEL.noteKey), bound: false }
  }

  const s = await getSodium()
  const privateKey = openPrivateKey(s, accountKey)
  try {
    const box = s.from_base64(stored.keyEncrypted, s.base64_variants.ORIGINAL)
    const message = s.crypto_box_open_easy(
      box.slice(s.crypto_box_NONCEBYTES),
      box.slice(0, s.crypto_box_NONCEBYTES),
      s.from_base64(stored.senderPublicKey, s.base64_variants.ORIGINAL),
      privateKey
    )
    // Keys shared before #1005 have no tag
    const bound = message.length > 32
    if (bound && !s.memcmp(message.slice(32), boundTag(s, noteId, keyEpoch))) {
      throw new DecryptionError()
    }
    return { key: s.to_base64(message.slice(0, 32), s.base64_variants.ORIGINAL), bound }
  } catch {
    throw new DecryptionError()
  }
}

const openNoteKey = async (stored: EncryptedNoteKey, accountKey: string) =>
  (await readNoteKey(stored, accountKey)).key

/** A hash that tells note keys apart. It doesn't reveal the key. */
const keyIdOf = (s: typeof sodium, noteKey: string) =>
  s.to_base64(
    s.crypto_generichash(16, s.from_base64(noteKey, s.base64_variants.ORIGINAL), null),
    s.base64_variants.URLSAFE_NO_PADDING
  )

/** Which key a note has, and whether its maker says it is this key of this note. */
export async function readNoteKeyId(
  note: EncryptedNoteKey
): Promise<{ keyId: string; bound: boolean }> {
  const { key, bound } = await readNoteKey(note, requireStoredKey())
  return { keyId: keyIdOf(await getSodium(), key), bound }
}

/**
 * Changes a value in localStorage that is encrypted with the account key.
 * `change` gets null when there is none. A hash of the account key is part of the
 * name: the server chooses the user ID, so it could make the browser look elsewhere. Without an await between reading
 * and writing, two tabs can't overwrite each other's change.
 */
export async function updateSealedStorage<T>(prefix: string, change: (current: T | null) => T) {
  const s = await getSodium()
  const accountKey = requireStoredKey()
  const name = `${prefix}:${s.to_hex(s.crypto_generichash(16, LABEL.knownKeys, s.from_base64(accountKey, s.base64_variants.ORIGINAL)))}`
  const stored = window.localStorage.getItem(name)
  let current: T | null = null
  if (stored) {
    try {
      current = JSON.parse(s.to_string(open(s, stored, accountKey, LABEL.knownKeys))) as T
    } catch (error) {
      if (!(error instanceof DecryptionError)) throw error
    }
  }
  const next = change(current)
  if (next !== current) {
    const text = s.from_string(JSON.stringify(next))
    try {
      window.localStorage.setItem(name, seal(s, text, accountKey, LABEL.knownKeys))
    } catch (error) {
      // Storage is full or blocked. That must not stop the user from saving.
      logger.warn('Failed to store the known note keys:', error)
    }
  }
}

/** Encrypts this key of this note for someone's public key, from this user. */
function sealForPerson(
  s: typeof sodium,
  { noteKey, noteId, keyEpoch }: { noteKey: string; noteId: string; keyEpoch: number },
  publicKey: string,
  accountKey: string
): string {
  const nonce = s.randombytes_buf(s.crypto_box_NONCEBYTES)
  const message = new Uint8Array(52)
  message.set(s.from_base64(noteKey, s.base64_variants.ORIGINAL))
  message.set(boundTag(s, noteId, keyEpoch), 32)
  const box = s.crypto_box_easy(
    message,
    nonce,
    s.from_base64(publicKey, s.base64_variants.ORIGINAL),
    openPrivateKey(s, accountKey)
  )
  const combined = new Uint8Array(nonce.length + box.length)
  combined.set(nonce)
  combined.set(box, nonce.length)
  return s.to_base64(combined, s.base64_variants.ORIGINAL)
}

/** The public key of the private key this tab holds. The server refuses it once it is replaced. */
function ownPublicKey(s: typeof sodium, accountKey: string): string {
  return s.to_base64(
    s.crypto_scalarmult_base(openPrivateKey(s, accountKey)),
    s.base64_variants.ORIGINAL
  )
}

/** The note's key, encrypted for the person with this public key. */
export async function encryptNoteKeyFor(
  note: EncryptedNoteKey & { id: string },
  publicKey: string
): Promise<{ keyEncrypted: string; senderPublicKey: string }> {
  const accountKey = requireStoredKey()
  const noteKey = await openNoteKey(note, accountKey)
  const s = await getSodium()
  return {
    keyEncrypted: sealForPerson(
      s,
      { noteKey, noteId: note.id, keyEpoch: note.keyEpoch ?? 1 },
      publicKey,
      accountKey
    ),
    senderPublicKey: ownPublicKey(s, accountKey),
  }
}

/** Decrypts a note's title and content, or throws DecryptionError. */
export async function decryptNoteWithKey(
  note: EncryptedNote,
  accountKey: string
): Promise<{ title: string; content: string }> {
  // An unsaved draft: nothing is encrypted yet
  if (!note.title && !note.content) return { title: '', content: '' }
  const noteKey = await openNoteKey(note, accountKey)
  return {
    title: note.title ? await decryptTextWithKey(note.title, noteKey, LABEL.title) : '',
    content: note.content ? await decryptTextWithKey(note.content, noteKey, LABEL.content) : '',
  }
}

// The account key lives in sessionStorage: it survives a reload but is gone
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
    window.sessionStorage.removeItem(PRIVATE_KEY_STORAGE_KEY)
  }
  window.dispatchEvent(new Event('encryption-key-updated'))
}

/** Keeps the encrypted private key for this tab. Dropping the account key drops it too. */
export function setStoredPrivateKey(privateKeyEncrypted: string) {
  window.sessionStorage.setItem(PRIVATE_KEY_STORAGE_KEY, privateKeyEncrypted)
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

/** The data can't be decrypted with this key: wrong key, or tampered or corrupt data. */
export class DecryptionError extends Error {
  constructor(message = 'This data could not be decrypted with your key') {
    super(message)
    this.name = 'DecryptionError'
  }
}

/**
 * Thrown when a note has to be encrypted or decrypted while no key is loaded.
 * Callers should ask the user to unlock.
 */
export class EncryptionLockedError extends Error {
  constructor(message = 'Unlock encryption before saving notes') {
    super(message)
    this.name = 'EncryptionLockedError'
  }
}

function requireStoredKey(): string {
  const key = getStoredKey()
  if (!key) {
    throw new EncryptionLockedError()
  }
  return key
}

/** Encrypts a new note with a new key of its own. */
export async function encryptNewNote(note: {
  title: string
  content: string
}): Promise<{ title: string; content: string; keyEncrypted: string }> {
  const { key, encrypted } = await createKey(requireStoredKey(), LABEL.noteKey)
  return {
    title: await encryptTextWithKey(note.title, key, LABEL.title),
    content: await encryptTextWithKey(note.content, key, LABEL.content),
    keyEncrypted: encrypted,
  }
}

/** Encrypts the given fields with an existing note's key. Fields left out stay undefined. */
export async function encryptNoteChanges(
  storedKey: EncryptedNoteKey,
  changes: { title?: string; content?: string }
): Promise<{ title?: string; content?: string }> {
  const noteKey = await openNoteKey(storedKey, requireStoredKey())
  const { title, content } = changes
  return {
    title: title === undefined ? undefined : await encryptTextWithKey(title, noteKey, LABEL.title),
    content:
      content === undefined ? undefined : await encryptTextWithKey(content, noteKey, LABEL.content),
  }
}

export type LiveKind = 'edit' | 'saved' | 'state' | 'cursor'

/** Encrypts the messages of live editing with a note's key. */
export interface LiveCipher {
  /**
   * `context` is the ID of the editing session, or for 'state' the random value
   * of whoever asked. The server can't pass a message off as part of another one.
   */
  seal: (kind: LiveKind, context: string, message: Uint8Array) => string
  /** Throws DecryptionError when kind, context, note or key differ from seal(). */
  open: (kind: LiveKind, context: string, payload: string) => Uint8Array
}

/** Call checkNoteKey() for the note first. */
export async function openLiveCipher(note: EncryptedNoteKey & { id: string }): Promise<LiveCipher> {
  const noteKey = await openNoteKey(note, requireStoredKey())
  const s = await getSodium()
  const label = (kind: string, context: string) => `${LABEL.live}${kind}:${note.id}:${context}`
  return {
    seal: (kind, context, message) => seal(s, message, noteKey, label(kind, context)),
    open: (kind, context, payload) => open(s, payload, noteKey, label(kind, context)),
  }
}

/** What a share link's URL holds: /share/<token>#<secret>, both 32 bytes of base64url. */
export interface ShareLinkParts {
  token: string
  secret: string
}

/** Encrypts a note key with a link secret, so the link can open the note. */
function sealForLink(s: typeof sodium, noteKey: string, secret: Uint8Array): string {
  return seal(
    s,
    s.from_base64(noteKey, s.base64_variants.ORIGINAL),
    s.to_base64(secret, s.base64_variants.ORIGINAL),
    LABEL.linkKey
  )
}

/**
 * Makes a share link for the note with this key. `ownerLinkEncrypted` is the
 * link itself, encrypted with the account key, so the owner can copy it later.
 */
export async function createShareLinkKeys(
  note: EncryptedNoteKey
): Promise<ShareLinkParts & { keyEncrypted: string; ownerLinkEncrypted: string }> {
  const accountKey = requireStoredKey()
  const noteKey = await openNoteKey(note, accountKey)
  const s = await getSodium()
  const token = s.randombytes_buf(32)
  const secret = s.randombytes_buf(32)
  const both = new Uint8Array(64)
  both.set(token)
  both.set(secret, 32)
  return {
    token: s.to_base64(token, s.base64_variants.URLSAFE_NO_PADDING),
    secret: s.to_base64(secret, s.base64_variants.URLSAFE_NO_PADDING),
    keyEncrypted: sealForLink(s, noteKey, secret),
    ownerLinkEncrypted: seal(s, both, accountKey, LABEL.ownerLink),
  }
}

/** Reads a link the user made earlier. */
export async function openOwnerLink(ownerLinkEncrypted: string): Promise<ShareLinkParts> {
  const s = await getSodium()
  const both = open(s, ownerLinkEncrypted, requireStoredKey(), LABEL.ownerLink)
  return {
    token: s.to_base64(both.slice(0, 32), s.base64_variants.URLSAFE_NO_PADDING),
    secret: s.to_base64(both.slice(32), s.base64_variants.URLSAFE_NO_PADDING),
  }
}

const linkProofLabel = ({ noteId, keyId }: Omit<AccessGrant, 'email'>) =>
  `${LABEL.linkProof}${noteId}:${keyId}`

/**
 * Records that the user made the link with this token for this note and hasn't
 * revoked it, like `createAccessProof()` for a person (#1005).
 */
export async function createLinkProof(
  note: Omit<AccessGrant, 'email'>,
  token: string
): Promise<string> {
  const s = await getSodium()
  const bytes = s.from_base64(token, s.base64_variants.URLSAFE_NO_PADDING)
  return seal(s, bytes, requireStoredKey(), linkProofLabel(note))
}

/** The token of the link the proof was made for, or throws DecryptionError. */
export async function openLinkProof(
  note: Omit<AccessGrant, 'email'>,
  proof: string
): Promise<string> {
  const s = await getSodium()
  const token = open(s, proof, requireStoredKey(), linkProofLabel(note))
  return s.to_base64(token, s.base64_variants.URLSAFE_NO_PADDING)
}

/** Decrypts a note opened through a share link, or throws DecryptionError. */
export async function decryptSharedNote(
  note: EncryptedNote,
  secret: string
): Promise<{ title: string; content: string }> {
  const s = await getSodium()
  let key: Uint8Array
  try {
    key = s.from_base64(secret, s.base64_variants.URLSAFE_NO_PADDING)
  } catch {
    throw new DecryptionError('The link is damaged')
  }
  if (key.length !== 32 || !note.keyEncrypted) {
    throw new DecryptionError('The link is damaged')
  }
  const noteKey = await openKey(
    note.keyEncrypted,
    s.to_base64(key, s.base64_variants.ORIGINAL),
    LABEL.linkKey
  )
  return {
    title: await decryptTextWithKey(note.title, noteKey, LABEL.title),
    content: await decryptTextWithKey(note.content, noteKey, LABEL.content),
  }
}

/**
 * Gives a note a new key: encrypts it again, and encrypts the new key for the
 * owner, for each link that stays active and for each person who keeps access.
 * The server gives the new key the next epoch.
 */
export async function rotateNoteKey(
  note: EncryptedNote & { id: string },
  links: { id: string; secret: string }[],
  people: { userId: string; publicKey: string }[] = []
): Promise<{
  title: string
  content: string
  keyEncrypted: string
  keyId: string
  links: { id: string; keyEncrypted: string }[]
  people: { userId: string; keyEncrypted: string }[]
  senderPublicKey?: string
}> {
  const accountKey = requireStoredKey()
  const plain = await decryptNoteWithKey(note, accountKey)
  const keyEpoch = (note.keyEpoch ?? 1) + 1
  const { key: noteKey, encrypted: keyEncrypted } = await createKey(
    accountKey,
    boundLabel(note.id, keyEpoch)
  )
  const s = await getSodium()
  const rotated = []
  for (const link of links) {
    rotated.push({
      id: link.id,
      keyEncrypted: sealForLink(
        s,
        noteKey,
        s.from_base64(link.secret, s.base64_variants.URLSAFE_NO_PADDING)
      ),
    })
  }
  return {
    title: await encryptTextWithKey(plain.title, noteKey, LABEL.title),
    content: await encryptTextWithKey(plain.content, noteKey, LABEL.content),
    keyEncrypted,
    keyId: keyIdOf(s, noteKey),
    links: rotated,
    people: people.map(({ userId, publicKey }) => ({
      userId,
      keyEncrypted: sealForPerson(s, { noteKey, noteId: note.id, keyEpoch }, publicKey, accountKey),
    })),
    senderPublicKey: people.length > 0 ? ownPublicKey(s, accountKey) : undefined,
  }
}

export async function decryptNoteWithStoredKey(
  note: EncryptedNote
): Promise<{ title: string; content: string }> {
  return decryptNoteWithKey(note, requireStoredKey())
}

export async function ensureEncryptionReady() {
  await getSodium()
}
