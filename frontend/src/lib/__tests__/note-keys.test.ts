// @vitest-environment node
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest'

import {
  DecryptionError,
  EncryptionLockedError,
  createAccessProof,
  createAccountKey,
  createKeyPair,
  createLinkProof,
  createShareLinkKeys,
  decryptNoteWithKey,
  decryptNoteWithStoredKey,
  decryptSharedNote,
  encryptContactKey,
  encryptNewNote,
  encryptNoteKeyFor,
  encryptNoteChanges,
  openAccessProof,
  openAccountKey,
  openContactKey,
  openLinkProof,
  openOwnerLink,
  readNoteKeyId,
  publicKeyCode,
  rotateNoteKey,
} from '../encryption-utils'

// Real libsodium, no mocks (#837): password key > account key > note key
const passwordKey = btoa('p'.repeat(32))
const otherKey = btoa('x'.repeat(32))
const plain = { title: 'Title', content: '<p>Body</p>' }

describe('account and note keys', () => {
  let accountKey: string
  let accountKeyEncrypted: string
  let storedKey: string | null
  let storedPrivateKey: string | null

  beforeAll(async () => {
    ;({ accountKey, accountKeyEncrypted } = await createAccountKey(passwordKey))
  })

  beforeEach(() => {
    storedKey = accountKey
    storedPrivateKey = null
    const none = { getItem: () => null, removeItem: () => undefined }
    vi.stubGlobal('window', {
      localStorage: none,
      sessionStorage: {
        getItem: (name: string) => (name === 'encryptionKey' ? storedKey : storedPrivateKey),
      },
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
    const changes = await encryptNoteChanges(note, { title: 'New' })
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
    await expect(encryptNoteChanges({ keyEncrypted: null }, plain)).rejects.toBeInstanceOf(
      DecryptionError
    )
    await expect(decryptNoteWithStoredKey({ title: '', content: '' })).resolves.toEqual({
      title: '',
      content: '',
    })
  })

  it('makes a share link that opens the note without the account key', async () => {
    const note = await encryptNewNote(plain)
    const link = await createShareLinkKeys(note)
    // Sizes the server checks: decodeKey and ownerLinkSize in backend/handlers
    expect(atob(link.keyEncrypted)).toHaveLength(72)
    expect(atob(link.ownerLinkEncrypted)).toHaveLength(104)
    expect(link.token).toMatch(/^[\w-]{43}$/)
    expect(link.secret).toMatch(/^[\w-]{43}$/)
    await expect(openOwnerLink(link.ownerLinkEncrypted)).resolves.toEqual({
      token: link.token,
      secret: link.secret,
    })

    storedKey = null
    const shared = { ...note, keyEncrypted: link.keyEncrypted }
    await expect(decryptSharedNote(shared, link.secret)).resolves.toEqual(plain)
    for (const wrong of [link.token, link.secret.slice(0, 20), 'not base64!', '']) {
      await expect(decryptSharedNote(shared, wrong)).rejects.toBeInstanceOf(DecryptionError)
    }
  })

  it('gives a note a new key that remaining links can use and revoked ones cannot', async () => {
    const note = await encryptNewNote(plain)
    const kept = await createShareLinkKeys(note)
    const revoked = await createShareLinkKeys(note)
    const next = {
      ...(await rotateNoteKey({ ...note, id: 'n1' }, [{ id: 'kept', secret: kept.secret }])),
      id: 'n1',
      keyEpoch: 2,
    }

    await expect(decryptNoteWithStoredKey(next)).resolves.toEqual(plain)
    await expect(
      decryptNoteWithStoredKey({ ...next, keyEncrypted: note.keyEncrypted })
    ).rejects.toBeInstanceOf(DecryptionError)
    expect(next.links.map((link) => link.id)).toEqual(['kept'])
    await expect(
      decryptSharedNote({ ...next, keyEncrypted: next.links[0].keyEncrypted }, kept.secret)
    ).resolves.toEqual(plain)
    await expect(
      decryptSharedNote({ ...next, keyEncrypted: revoked.keyEncrypted }, revoked.secret)
    ).rejects.toBeInstanceOf(DecryptionError)
  })

  /** Another account, and a way to become it. */
  const person = async () => {
    const own = await createAccountKey(otherKey)
    const pair = await createKeyPair(own.accountKey)
    return {
      ...pair,
      signIn: () => {
        storedKey = own.accountKey
        storedPrivateKey = pair.privateKeyEncrypted
      },
    }
  }

  it('shares a note key with one person only', async () => {
    const [owner, friend, stranger] = [await person(), await person(), await person()]
    expect(atob(owner.privateKeyEncrypted)).toHaveLength(72)
    expect(atob(owner.publicKey)).toHaveLength(32)

    owner.signIn()
    const note = { ...(await encryptNewNote(plain)), id: 'n1' }
    const shared = {
      ...note,
      ...(await encryptNoteKeyFor(note, friend.publicKey)),
    }
    expect(shared.senderPublicKey).toBe(owner.publicKey)
    // personKeySize in backend/handlers/keys.go
    expect(atob(shared.keyEncrypted)).toHaveLength(92)

    friend.signIn()
    await expect(decryptNoteWithStoredKey(shared)).resolves.toEqual(plain)
    const edit = await encryptNoteChanges(shared, { content: 'from a friend' })
    // Someone else can't pass for the owner
    await expect(
      decryptNoteWithStoredKey({ ...shared, senderPublicKey: stranger.publicKey })
    ).rejects.toBeInstanceOf(DecryptionError)
    storedPrivateKey = null
    await expect(decryptNoteWithStoredKey(shared)).rejects.toBeInstanceOf(DecryptionError)

    stranger.signIn()
    await expect(decryptNoteWithStoredKey(shared)).rejects.toBeInstanceOf(DecryptionError)

    owner.signIn()
    await expect(
      decryptNoteWithStoredKey({ ...note, content: edit.content ?? '' })
    ).resolves.toEqual({ title: plain.title, content: 'from a friend' })
  })

  it('gives the new note key to the people who keep access', async () => {
    const [owner, kept, removed] = [await person(), await person(), await person()]
    owner.signIn()
    const note = { ...(await encryptNewNote(plain)), id: 'n1' }
    const { keyEncrypted: oldKey } = await encryptNoteKeyFor(note, removed.publicKey)
    const next = {
      ...(await rotateNoteKey(note, [], [{ userId: 'kept', publicKey: kept.publicKey }])),
      id: 'n1',
      keyEpoch: 2,
    }
    expect(next.people.map((p) => p.userId)).toEqual(['kept'])
    expect(next.senderPublicKey).toBe(owner.publicKey)

    kept.signIn()
    const senderPublicKey = owner.publicKey
    const keyEncrypted = next.people[0].keyEncrypted
    await expect(
      decryptNoteWithStoredKey({ ...next, keyEncrypted, senderPublicKey })
    ).resolves.toEqual(plain)
    removed.signIn()
    for (const key of [oldKey, keyEncrypted]) {
      await expect(
        decryptNoteWithStoredKey({ ...next, keyEncrypted: key, senderPublicKey })
      ).rejects.toBeInstanceOf(DecryptionError)
    }
  })

  it('says which key of which note a new key is, to the owner and to others', async () => {
    const [owner, friend] = [await person(), await person()]
    owner.signIn()
    const first = { ...(await encryptNewNote(plain)), id: 'n1', keyEpoch: 1 }
    await expect(readNoteKeyId(first)).resolves.toMatchObject({ bound: false })
    const next = await rotateNoteKey(first, [], [{ userId: 'f', publicKey: friend.publicKey }])
    const own = { id: 'n1', keyEpoch: 2, keyEncrypted: next.keyEncrypted }
    const theirs = {
      ...own,
      keyEncrypted: next.people[0].keyEncrypted,
      senderPublicKey: owner.publicKey,
    }
    await expect(readNoteKeyId(own)).resolves.toEqual({ keyId: next.keyId, bound: true })
    // An old key served as a newer one can be opened, but isn't bound
    await expect(readNoteKeyId({ ...first, keyEpoch: 3 })).resolves.toMatchObject({ bound: false })
    for (const other of [{ id: 'n2' }, { keyEpoch: 3 }]) {
      await expect(readNoteKeyId({ ...own, ...other })).rejects.toBeInstanceOf(DecryptionError)
    }
    friend.signIn()
    await expect(readNoteKeyId(theirs)).resolves.toEqual({ keyId: next.keyId, bound: true })
    for (const other of [{ id: 'n2' }, { keyEpoch: 3 }]) {
      await expect(readNoteKeyId({ ...theirs, ...other })).rejects.toBeInstanceOf(DecryptionError)
    }
  })

  it('remembers a public key for one address and one account only', async () => {
    const [owner, friend, stranger] = [await person(), await person(), await person()]
    owner.signIn()
    const sealed = await encryptContactKey(' Friend@Example.com', friend.publicKey)
    // The size the server accepts: decodeKey in backend/handlers/keys.go
    expect(atob(sealed)).toHaveLength(72)
    await expect(openContactKey('friend@example.com', sealed)).resolves.toBe(friend.publicKey)
    await expect(openContactKey('other@example.com', sealed)).rejects.toBeInstanceOf(
      DecryptionError
    )
    stranger.signIn()
    await expect(openContactKey('friend@example.com', sealed)).rejects.toBeInstanceOf(
      DecryptionError
    )
  })

  it('proves a link for one note, one key and one account only', async () => {
    const [owner, stranger] = [await person(), await person()]
    owner.signIn()
    const link = await createShareLinkKeys(await encryptNewNote(plain))
    const current = { noteId: 'n1', keyId: 'k2' }
    const proof = await createLinkProof(current, link.token)
    expect(atob(proof)).toHaveLength(72)
    await expect(openLinkProof(current, proof)).resolves.toBe(link.token)
    for (const other of [{ noteId: 'n2' }, { keyId: 'k3' }]) {
      await expect(openLinkProof({ ...current, ...other }, proof)).rejects.toBeInstanceOf(
        DecryptionError
      )
    }
    stranger.signIn()
    await expect(openLinkProof(current, proof)).rejects.toBeInstanceOf(DecryptionError)
  })

  it('proves access for one note, one key, one address and one account only', async () => {
    const [owner, friend, stranger] = [await person(), await person(), await person()]
    owner.signIn()
    const grant = { noteId: 'n1', keyId: 'k2', email: 'Friend@Example.com' }
    const proof = await createAccessProof(grant, friend.publicKey)
    expect(atob(proof)).toHaveLength(72)
    await expect(openAccessProof({ ...grant, email: 'friend@example.com ' }, proof)).resolves.toBe(
      friend.publicKey
    )
    for (const other of [{ noteId: 'n2' }, { keyId: 'k3' }, { email: 'other@example.com' }]) {
      await expect(openAccessProof({ ...grant, ...other }, proof)).rejects.toBeInstanceOf(
        DecryptionError
      )
    }
    // The remembered key is no proof of access
    const remembered = await encryptContactKey(grant.email, friend.publicKey)
    await expect(openAccessProof(grant, remembered)).rejects.toBeInstanceOf(DecryptionError)
    stranger.signIn()
    await expect(openAccessProof(grant, proof)).rejects.toBeInstanceOf(DecryptionError)
  })

  it('gives every public key its own code', async () => {
    const [a, b] = [await person(), await person()]
    const code = await publicKeyCode(a.publicKey)
    expect(code).toMatch(/^([0-9a-f]{4} ){4}[0-9a-f]{4}$/)
    await expect(publicKeyCode(a.publicKey)).resolves.toBe(code)
    await expect(publicKeyCode(b.publicKey)).resolves.not.toBe(code)
  })

  it('throws EncryptionLockedError while locked', async () => {
    const note = await encryptNewNote(plain)
    storedKey = null
    await expect(encryptNewNote(plain)).rejects.toBeInstanceOf(EncryptionLockedError)
    await expect(encryptNoteChanges(note, plain)).rejects.toBeInstanceOf(EncryptionLockedError)
    await expect(decryptNoteWithStoredKey(note)).rejects.toBeInstanceOf(EncryptionLockedError)
  })
})
