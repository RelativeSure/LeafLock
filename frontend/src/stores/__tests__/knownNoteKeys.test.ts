// @vitest-environment node
import { beforeEach, describe, expect, it, vi } from 'vitest'
import {
  createAccountKey,
  createKeyPair,
  DecryptionError,
  encryptNewNote,
  encryptNoteKeyFor,
  readNoteKeyId,
  rotateNoteKey,
  setStoredKey,
  setStoredPrivateKey,
} from '@/lib/encryption-utils'
import {
  checkNoteKey,
  OldKeyRefusedError,
  rememberNoteKeys,
  rememberOwnKey,
  useOldKeyStore,
} from '@/stores/knownNoteKeys'
import type { Note } from '@/types'

// Node, because libsodium refuses the arrays of jsdom
class MemoryStorage {
  private values = new Map<string, string>()
  getItem = (name: string) => this.values.get(name) ?? null
  setItem(name: string, value: string) {
    this.values.set(name, value)
  }
  names = () => [...this.values.keys()]
  removeItem = (name: string) => void this.values.delete(name)
}

const passwordKey = btoa('p'.repeat(32))
const account = async () => {
  const { accountKey } = await createAccountKey(passwordKey)
  const pair = await createKeyPair(accountKey)
  const signIn = () => {
    setStoredKey(accountKey)
    setStoredPrivateKey(pair.privateKeyEncrypted)
  }
  return { ...pair, signIn }
}
const newNote = async (id = 'n1') =>
  ({ ...(await encryptNewNote({ title: 'Plans', content: 'c' })), id, keyEpoch: 1 }) as Note
const rotated = async (note: Note) => {
  const next = await rotateNoteKey(note, [])
  return { ...note, ...next, keyEpoch: (note.keyEpoch ?? 1) + 1 } as Note
}
const question = () => useOldKeyStore.getState().question
const asked = () => vi.waitFor(() => expect(question()).not.toBeNull())
const isRefused = async (note: Note) => {
  const outcome = expect(checkNoteKey(note)).rejects.toBeInstanceOf(OldKeyRefusedError)
  await asked()
  question()?.refuse()
  await outcome
}

describe('the note keys this device knows', () => {
  beforeEach(async () => {
    vi.stubGlobal('localStorage', new MemoryStorage())
    vi.stubGlobal('sessionStorage', new MemoryStorage())
    vi.stubGlobal('window', Object.assign(new EventTarget(), { localStorage, sessionStorage }))
    useOldKeyStore.setState({ question: null })
    ;(await account()).signIn()
  })

  it('finds the list again when the server changes the user ID', async () => {
    const first = await newNote()
    await checkNoteKey(await rotated(first))
    localStorage.setItem('user_id', 'other')
    await isRefused(first)
  })

  it('accepts the first key it sees, the same key and newer ones without asking', async () => {
    const first = await newNote()
    const second = await rotated(first)
    const { keyId } = await readNoteKeyId(second)
    await checkNoteKey(first)
    await checkNoteKey(first)
    await expect(checkNoteKey(second)).resolves.toBe(keyId)
    await checkNoteKey(await rotated(await rotated(second)))
    expect(question()).toBeNull()
  })

  it('asks about an older key, also when the server gives it a higher number', async () => {
    const first = await newNote()
    const second = await rotated(first)
    const third = await rotated(second)
    await checkNoteKey(third)
    await isRefused(second)
    await isRefused(first)
    await isRefused({ ...first, keyEpoch: 9 })
    // Bound to its number, so it can't be opened as another one
    await expect(checkNoteKey({ ...second, keyEpoch: 9 })).rejects.toBeInstanceOf(DecryptionError)
    await checkNoteKey(third)
    expect(question()).toBeNull()
  })

  it('asks about another key with the same number, from a change the server refused', async () => {
    const first = await newNote()
    const [refusedChange, applied] = [await rotated(first), await rotated(first)]
    await rememberOwnKey('n1', 2, (await readNoteKeyId(applied)).keyId)
    await isRefused(refusedChange)
  })

  it("asks about the first key of another note, even for a note it doesn't know", async () => {
    const other = await newNote('n2')
    await checkNoteKey(await newNote('n1'))
    await isRefused({ ...other, id: 'n1' })
    await isRefused({ ...other, id: 'n3', keyEpoch: 4 })
  })

  it('asks once about a known key that the server gives another number', async () => {
    const first = await newNote()
    await checkNoteKey(first)
    await isRefused({ ...first, keyEpoch: 2 })
    const checking = checkNoteKey({ ...first, keyEpoch: 2 })
    await asked()
    question()?.accept()
    await checking
    await checkNoteKey({ ...first, keyEpoch: 2 })
    expect(question()).toBeNull()
  })

  it('asks about a replaced key that comes back as another note', async () => {
    const first = await newNote()
    await checkNoteKey(first)
    await checkNoteKey(await rotated(await rotated(first)))
    await isRefused({ ...first, id: 'new' })
  })

  it('goes on with an older key once the user accepts it, and names the note', async () => {
    const first = await newNote()
    await checkNoteKey(await rotated(first))
    const checking = checkNoteKey(first)
    await asked()
    expect(question()?.title).toBe('Plans')
    question()?.accept()
    await checking
    await checkNoteKey(first)
    expect(question()).toBeNull()
  })

  it('asks about two notes one after the other', async () => {
    const [a, b] = [await newNote('a'), await newNote('b')]
    await rememberNoteKeys([await rotated(a), await rotated(b)])
    const both = Promise.all([checkNoteKey(a), checkNoteKey(b)])
    await asked()
    const first = question()
    first?.accept()
    await vi.waitFor(() => expect(question() && question() !== first).toBe(true))
    question()?.accept()
    await both
  })

  it('does not take over an older key from a list of notes', async () => {
    const first = await newNote()
    await rememberNoteKeys([await rotated(first)])
    await rememberNoteKeys([first, { ...first, id: 'broken', keyEncrypted: 'x' }])
    await isRefused(first)
  })

  it('refuses a key from someone else than before without asking', async () => {
    const [owner, me, server] = [await account(), await account(), await account()]
    owner.signIn()
    const note = await newNote()
    const shared = { ...note, ...(await encryptNoteKeyFor(note, me.publicKey)) }
    server.signIn()
    const forged = { ...(await newNote()), keyEpoch: 7 }
    const fromServer = { ...forged, ...(await encryptNoteKeyFor(forged, me.publicKey)) }

    me.signIn()
    await checkNoteKey(shared)
    await expect(checkNoteKey(fromServer)).rejects.toThrow('someone else')
    // The same key, passed on by someone else who has it
    owner.signIn()
    const toServer = { ...note, ...(await encryptNoteKeyFor(note, server.publicKey)) }
    server.signIn()
    const passedOn = { ...note, ...(await encryptNoteKeyFor(toServer, me.publicKey)) }
    me.signIn()
    await expect(checkNoteKey(passedOn)).rejects.toThrow('someone else')
    const own = await newNote('own')
    await checkNoteKey(own)
    await expect(checkNoteKey({ ...fromServer, id: 'own' })).rejects.toBeInstanceOf(DecryptionError)
    expect(question()).toBeNull()
  })

  it('keeps the list unreadable, after a logout too, and starts over with another account key', async () => {
    const first = await newNote()
    await checkNoteKey(await rotated(first))
    const [name] = (localStorage as unknown as MemoryStorage).names()
    const stored = localStorage.getItem(name)
    expect(name).toMatch(/^leaflock-note-keys:[0-9a-f]{32}$/)
    expect(atob(stored ?? '')).not.toContain('n1')

    setStoredKey(null)
    expect(localStorage.getItem(name)).toBe(stored)
    ;(await account()).signIn()
    await checkNoteKey(await newNote())
    expect(question()).toBeNull()
  })

  it('does not stop a save when the browser storage is full', async () => {
    vi.spyOn(console, 'warn').mockImplementation(() => undefined)
    const note = await newNote()
    const setItem = vi.spyOn(MemoryStorage.prototype, 'setItem').mockImplementation(() => {
      throw new DOMException('full', 'QuotaExceededError')
    })
    await checkNoteKey(note)
    setItem.mockRestore()
  })
})
