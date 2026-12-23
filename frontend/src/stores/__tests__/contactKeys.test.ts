import { beforeEach, describe, expect, it, vi } from 'vitest'
import {
  DecryptionError,
  decryptNoteWithStoredKey,
  openAccessProof,
  openContactKey,
  rotateNoteKey,
  type AccessGrant,
} from '@/lib/encryption-utils'
import { contentService, socialService, type Collaborator } from '@/services/api'
import type { Note } from '@/services/api/types'
import { getPeople, removeCollaborator, shareNoteWith } from '@/stores/collaborators'
import { PeopleRefusedError, usePeoplePromptStore } from '@/stores/contactKeys'
import { useNotesStore } from '@/stores/notesStore'

vi.mock('@/stores/unlockStore', () => ({ ensureUnlocked: vi.fn(), onBeforeLock: vi.fn() }))
vi.mock('@/stores/knownNoteKeys', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@/stores/knownNoteKeys')>()),
  checkNoteKey: vi.fn(async (note: { keyEpoch?: number }) => `key${note.keyEpoch}`),
  rememberOwnKey: vi.fn(),
}))
vi.mock('@/lib/encryption-utils', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@/lib/encryption-utils')>()),
  encryptNoteKeyFor: vi.fn(async (_note, key: string) => ({
    keyEncrypted: `note-key-for-${key}`,
    senderPublicKey: 'own',
  })),
  encryptContactKey: vi.fn(async (_email, key: string) => `sealed:${key}`),
  createAccessProof: vi.fn(
    async ({ noteId, keyId, email }: AccessGrant, key: string) =>
      `${noteId}/${keyId}/${email}/${key}`
  ),
  openContactKey: vi.fn(),
  openAccessProof: vi.fn(),
  rotateNoteKey: vi.fn(),
  createLinkProof: vi.fn(),
  readNoteKeyId: vi.fn(async () => ({ keyId: 'key1', bound: true })),
  decryptNoteWithStoredKey: vi.fn(),
}))

const note = { id: 'n1', keyEncrypted: 'key', keyEpoch: 1, version: 1 } as Note
const person = (
  id: string,
  publicKey: string,
  given: string | null,
  { epoch = 1, remembered = given }: { epoch?: number; remembered?: string | null } = {}
): Collaborator => ({
  userId: id,
  email: `${id}@x.io`,
  permission: 'read',
  publicKey,
  contactKeyEncrypted: remembered && `sealed:${remembered}`,
  accessProof: given && `n1/key${epoch}/${id}@x.io/${given}`,
})
const refused = (code: string) => Object.assign(new Error(code), { code })

const recipient = vi.spyOn(socialService, 'findRecipient')
const share = vi.spyOn(socialService, 'shareNote')
const sharing = vi.spyOn(socialService, 'getSharing')
const remove = vi.spyOn(socialService, 'removeCollaborator')
const setPeople = (...collaborators: Collaborator[]) =>
  sharing.mockResolvedValue({ collaborators, lostAccess: [] })
const question = () => usePeoplePromptStore.getState().question
const asked = () => vi.waitFor(() => expect(question()).not.toBeNull())

beforeEach(() => {
  vi.clearAllMocks()
  usePeoplePromptStore.setState({ question: null })
  useNotesStore.setState({ adoptNewKey: vi.fn() })
  vi.spyOn(contentService, 'getNote').mockResolvedValue(note)
  vi.spyOn(socialService, 'getNoteShareLinks').mockResolvedValue([])
  share.mockReset().mockResolvedValue(undefined)
  remove.mockReset().mockResolvedValue(undefined)
  vi.mocked(openContactKey).mockImplementation(async (_email, sealed) => {
    if (!sealed.startsWith('sealed:')) throw new DecryptionError()
    return sealed.slice(7)
  })
  vi.mocked(openAccessProof).mockImplementation(async ({ noteId, keyId, email }, proof) => {
    const grant = `${noteId}/${keyId}/${email}/`
    if (!proof.startsWith(grant)) throw new DecryptionError()
    return proof.slice(grant.length)
  })
  vi.mocked(rotateNoteKey).mockImplementation(async (_note, _links, staying = []) => ({
    title: 't',
    content: 'c',
    keyEncrypted: 'k2',
    keyId: 'key2',
    links: [],
    people: staying.map(({ userId }) => ({ userId, keyEncrypted: `new-${userId}` })),
  }))
})

describe('sharing with someone', () => {
  it('does not ask when the key is the one used before', async () => {
    recipient.mockResolvedValue({ publicKey: 'pk', contactKeyEncrypted: 'sealed:pk' })
    await shareNoteWith('n1', 'a@x.io', 'read')
    expect(question()).toBeNull()
    expect(share.mock.lastCall?.[1]).toMatchObject({
      recipient_public_key: 'pk',
      contact_key_encrypted: 'sealed:pk',
      access_proof: 'n1/key1/a@x.io/pk',
    })
  })

  it.each([
    ['is the first one', null, 'first', null],
    ['is another one', 'sealed:old', 'changed', 'old'],
    ['cannot be compared', 'damaged', 'changed', null],
  ])(
    'asks when the key %s, and sends nothing if refused',
    async (_what, contactKeyEncrypted, reason, rememberedKey) => {
      recipient.mockResolvedValue({ publicKey: 'new', contactKeyEncrypted })
      const outcome = expect(shareNoteWith('n1', 'a@x.io', 'read')).rejects.toBeInstanceOf(
        PeopleRefusedError
      )
      await asked()
      expect(question()?.people).toEqual([
        { email: 'a@x.io', publicKey: 'new', reason, rememberedKey },
      ])
      question()?.refuse()
      await outcome
      expect(share).not.toHaveBeenCalled()
      expect(question()).toBeNull()
    }
  )

  it('asks once for a key when the request is repeated, and again for a third key', async () => {
    const stored = { contactKeyEncrypted: 'sealed:old' }
    recipient.mockResolvedValueOnce({ publicKey: 'new', ...stored })
    recipient.mockResolvedValueOnce({ publicKey: 'new', ...stored })
    recipient.mockResolvedValueOnce({ publicKey: 'newer', ...stored })
    share
      .mockRejectedValueOnce(refused('KEY_CHANGED'))
      .mockRejectedValueOnce(refused('KEY_CHANGED'))
    const done = shareNoteWith('n1', 'a@x.io', 'read')
    await asked()
    question()?.accept()
    await vi.waitFor(() => expect(question()?.people[0].publicKey).toBe('newer'))
    expect(share).toHaveBeenCalledTimes(2)
    question()?.accept()
    await done
    expect(share.mock.lastCall?.[1].contact_key_encrypted).toBe('sealed:newer')
  })
})

describe('a new note key for those who keep access', () => {
  it('does not ask about the person who is removed, and proves access to the new key', async () => {
    setPeople(person('gone', 'new', 'old'), person('stays', 'pk', 'pk'))
    await removeCollaborator('n1', 'gone')
    expect(question()).toBeNull()
    expect(remove.mock.lastCall?.[2]?.collaborators).toEqual([
      {
        user_id: 'stays',
        key_encrypted: 'new-stays',
        access_proof: 'n1/key2/stays@x.io/pk',
        contact_key_encrypted: undefined,
      },
    ])
  })

  it('asks about someone the server added, even if the user shares other notes with them', async () => {
    setPeople(
      person('gone', 'x', 'x'),
      person('added', 'pk', null, { remembered: 'pk' }),
      // Had access before the last key change
      person('returned', 'pk2', 'pk2', { epoch: 0 })
    )
    const outcome = expect(removeCollaborator('n1', 'gone')).rejects.toBeInstanceOf(
      PeopleRefusedError
    )
    await asked()
    expect(question()?.people.map((p) => [p.email, p.reason])).toEqual([
      ['added@x.io', 'unlisted'],
      ['returned@x.io', 'unlisted'],
    ])
    question()?.refuse()
    await outcome
    expect(remove).not.toHaveBeenCalled()
  })

  it('asks about a changed key once, and stores what was accepted', async () => {
    setPeople(person('gone', 'x', 'x'), person('same', 'pk', 'pk'), person('changed', 'new', 'old'))
    remove.mockRejectedValueOnce(refused('NOTE_CHANGED'))
    const removing = removeCollaborator('n1', 'gone')
    await asked()
    expect(question()?.people).toEqual([
      { email: 'changed@x.io', publicKey: 'new', reason: 'changed', rememberedKey: 'old' },
    ])
    question()?.accept()
    await removing
    expect(remove).toHaveBeenCalledTimes(2)
    expect(remove.mock.lastCall?.[2]?.collaborators.map((c) => c.contact_key_encrypted)).toEqual([
      undefined,
      'sealed:new',
    ])
  })

  it('does not ask when the note cannot be decrypted, because nobody gets a key', async () => {
    vi.spyOn(console, 'warn').mockImplementation(() => undefined)
    vi.mocked(decryptNoteWithStoredKey).mockRejectedValueOnce(new DecryptionError())
    setPeople(person('gone', 'x', null), person('stays', 'y', null))
    await removeCollaborator('n1', 'gone')
    expect(question()).toBeNull()
    expect(remove).toHaveBeenCalledExactlyOnceWith('n1', 'gone', undefined)
  })
})

it('lists people with the key they were given access with', async () => {
  setPeople(person('a', 'new', 'old'), person('b', 'pk', null, { remembered: 'pk' }))
  const { people } = await getPeople('n1')
  expect(people.map((p) => p.keyWithAccess)).toEqual(['old', null])
})
