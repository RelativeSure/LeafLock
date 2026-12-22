// @vitest-environment node
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest'

import {
  DecryptionError,
  EncryptionLockedError,
  createAccountKey,
  decryptNoteWithKey,
  decryptNoteWithStoredKey,
  encryptNewNote,
  encryptNoteChanges,
  openAccountKey,
} from '../encryption-utils'

// Real libsodium, no mocks (#837): password key > account key > note key
const passwordKey = btoa('p'.repeat(32))
const otherKey = btoa('x'.repeat(32))
const plain = { title: 'Title', content: '<p>Body</p>' }

describe('account and note keys', () => {
  let accountKey: string
  let accountKeyEncrypted: string
  let storedKey: string | null

  beforeAll(async () => {
    ;({ accountKey, accountKeyEncrypted } = await createAccountKey(passwordKey))
  })

  beforeEach(() => {
    storedKey = accountKey
    const none = { getItem: () => null, removeItem: () => undefined }
    vi.stubGlobal('window', {
      localStorage: none,
      sessionStorage: { getItem: () => storedKey },
    })
  })

  afterEach(() => {
    vi.unstubAllGlobals()
  })

  it('opens the account key with the right password key only', async () => {
    await expect(openAccountKey(accountKeyEncrypted, passwordKey)).resolves.toBe(accountKey)
    await expect(openAccountKey(accountKeyEncrypted, otherKey)).rejects.toBeInstanceOf(
      DecryptionError
    )
  })

  it('makes encrypted keys of the size the server accepts', async () => {
    const note = await encryptNewNote(plain)
    // 24 nonce + 32 key + 16 tag, encryptedKeySize in backend/handlers/keys.go
    expect(atob(accountKeyEncrypted)).toHaveLength(72)
    expect(atob(note.keyEncrypted)).toHaveLength(72)
  })

  it('encrypts a new note and decrypts it again', async () => {
    const note = await encryptNewNote(plain)
    expect(JSON.stringify(note)).not.toContain('Title')
    await expect(decryptNoteWithStoredKey(note)).resolves.toEqual(plain)
    await expect(decryptNoteWithKey(note, otherKey)).rejects.toBeInstanceOf(DecryptionError)
  })

  it('gives every note its own key', async () => {
    const a = await encryptNewNote(plain)
    const b = await encryptNewNote(plain)
    await expect(
      decryptNoteWithStoredKey({ ...a, keyEncrypted: b.keyEncrypted })
    ).rejects.toBeInstanceOf(DecryptionError)
  })

  it('keeps the note key when a field changes', async () => {
    const note = await encryptNewNote(plain)
    const changes = await encryptNoteChanges(note.keyEncrypted, { title: 'New' })
    expect(changes.content).toBeUndefined()
    await expect(
      decryptNoteWithStoredKey({ ...note, title: changes.title ?? '' })
    ).resolves.toEqual({ title: 'New', content: plain.content })
  })

  it('refuses a title served as content', async () => {
    const note = await encryptNewNote(plain)
    await expect(decryptNoteWithStoredKey({ ...note, content: note.title })).rejects.toBeInstanceOf(
      DecryptionError
    )
  })

  it('refuses a note without a key, but reads an empty draft', async () => {
    const note = await encryptNewNote(plain)
    await expect(decryptNoteWithStoredKey({ ...note, keyEncrypted: null })).rejects.toBeInstanceOf(
      DecryptionError
    )
    await expect(encryptNoteChanges(null, plain)).rejects.toBeInstanceOf(DecryptionError)
    await expect(decryptNoteWithStoredKey({ title: '', content: '' })).resolves.toEqual({
      title: '',
      content: '',
    })
  })

  it('throws EncryptionLockedError while locked', async () => {
    const note = await encryptNewNote(plain)
    storedKey = null
    await expect(encryptNewNote(plain)).rejects.toBeInstanceOf(EncryptionLockedError)
    await expect(encryptNoteChanges(note.keyEncrypted, plain)).rejects.toBeInstanceOf(
      EncryptionLockedError
    )
    await expect(decryptNoteWithStoredKey(note)).rejects.toBeInstanceOf(EncryptionLockedError)
  })
})
