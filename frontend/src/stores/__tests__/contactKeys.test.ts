import { beforeEach, describe, expect, it, vi } from 'vitest'
import { DecryptionError, openContactKey, rotateNoteKey } from '@/lib/encryption-utils'
import { contentService, socialService, type Collaborator } from '@/services/api'
import type { Note } from '@/services/api/types'
import { removeCollaborator, shareNoteWith } from '@/stores/collaborators'
import { NewKeyRefusedError, useNewKeyStore } from '@/stores/contactKeys'
import { useNotesStore } from '@/stores/notesStore'

vi.mock('@/stores/unlockStore', () => ({ ensureUnlocked: vi.fn(), onBeforeLock: vi.fn() }))
vi.mock('@/lib/encryption-utils', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@/lib/encryption-utils')>()),
  encryptNoteKeyFor: vi.fn(async (_note, key: string) => ({
    keyEncrypted: `note-key-for-${key}`,
    senderPublicKey: 'own',
  })),
  encryptContactKey: vi.fn(async (_email, key: string) => `sealed:${key}`),
  openContactKey: vi.fn(),
  rotateNoteKey: vi.fn(),
}))

const note = { id: 'n1', keyEncrypted: 'key', keyEpoch: 1, version: 1 } as Note
const person = (id: string, publicKey: string, remembered: string | null): Collaborator => ({
  userId: id,
  email: `${id}@x.io`,
  permission: 'read',
  publicKey,
  contactKeyEncrypted: remembered && `sealed:${remembered}`,
})
const refused = (code: string) => Object.assign(new Error(code), { code })

const recipient = vi.spyOn(socialService, 'findRecipient')
const share = vi.spyOn(socialService, 'shareNote')
const people = vi.spyOn(socialService, 'getCollaborators')
const remove = vi.spyOn(socialService, 'removeCollaborator')
const question = () => useNewKeyStore.getState().question
const asked = () => vi.waitFor(() => expect(question()).not.toBeNull())

beforeEach(() => {
  vi.clearAllMocks()
  useNewKeyStore.setState({ question: null })
  useNotesStore.setState({ adoptNewKey: vi.fn() })
  vi.spyOn(contentService, 'getNote').mockResolvedValue(note)
  vi.spyOn(socialService, 'getNoteShareLinks').mockResolvedValue([])
  share.mockReset().mockResolvedValue(undefined)
  remove.mockReset().mockResolvedValue(undefined)
  vi.mocked(openContactKey).mockImplementation(async (_email, sealed) => {
    if (!sealed.startsWith('sealed:')) throw new DecryptionError()
    return sealed.slice(7)
  })
  vi.mocked(rotateNoteKey).mockImplementation(async (_note, _links, staying = []) => ({
    title: 't',
    content: 'c',
    keyEncrypted: 'k2',
    links: [],
    people: staying.map(({ userId }) => ({ userId, keyEncrypted: `new-${userId}` })),
  }))
})

describe('sharing with someone', () => {
  it.each([
    ['the first time', null],
    ['with the key used before', 'sealed:pk'],
  ])('does not ask %s, and remembers the key', async (_when, contactKeyEncrypted) => {
    recipient.mockResolvedValue({ publicKey: 'pk', contactKeyEncrypted })
    await shareNoteWith('n1', 'a@x.io', 'read')
    expect(question()).toBeNull()
    expect(share.mock.lastCall?.[1]).toMatchObject({
      recipient_public_key: 'pk',
      contact_key_encrypted: 'sealed:pk',
    })
  })

  it.each([
    ['is another one', 'sealed:old', 'old'],
    ['cannot be compared', 'damaged', null],
  ])('asks when the key %s, and sends nothing if refused', async (_what, stored, rememberedKey) => {
    recipient.mockResolvedValue({ publicKey: 'new', contactKeyEncrypted: stored })
    const sharing = shareNoteWith('n1', 'a@x.io', 'read')
    const outcome = expect(sharing).rejects.toBeInstanceOf(NewKeyRefusedError)
    await asked()
    expect(question()?.people).toEqual([{ email: 'a@x.io', publicKey: 'new', rememberedKey }])
    question()?.refuse()
    await outcome
    expect(share).not.toHaveBeenCalled()
    expect(question()).toBeNull()
  })

  it('asks once for a key when the request is repeated, and again for a third key', async () => {
    const stored = { contactKeyEncrypted: 'sealed:old' }
    recipient.mockResolvedValueOnce({ publicKey: 'new', ...stored })
    recipient.mockResolvedValueOnce({ publicKey: 'new', ...stored })
    recipient.mockResolvedValueOnce({ publicKey: 'newer', ...stored })
    share
      .mockRejectedValueOnce(refused('KEY_CHANGED'))
      .mockRejectedValueOnce(refused('KEY_CHANGED'))
    const sharing = shareNoteWith('n1', 'a@x.io', 'read')
    await asked()
    question()?.accept()
    await vi.waitFor(() => expect(question()?.people[0].publicKey).toBe('newer'))
    expect(share).toHaveBeenCalledTimes(2)
    question()?.accept()
    await sharing
    expect(share.mock.lastCall?.[1].contact_key_encrypted).toBe('sealed:newer')
  })
})

describe('a new note key for those who keep access', () => {
  it('does not ask about the person who is removed', async () => {
    people.mockResolvedValue([person('gone', 'new', 'old'), person('stays', 'pk', 'pk')])
    await removeCollaborator('n1', 'gone')
    expect(question()).toBeNull()
    expect(remove.mock.lastCall?.[2]?.collaborators).toEqual([
      { user_id: 'stays', key_encrypted: 'new-stays', contact_key_encrypted: undefined },
    ])
  })

  it('asks about changed and unknown keys, and stores the accepted ones', async () => {
    people.mockResolvedValue([
      person('gone', 'x', 'x'),
      person('same', 'pk', 'pk'),
      person('changed', 'new', 'old'),
      person('unknown', 'pk3', null),
    ])
    remove.mockRejectedValueOnce(refused('NOTE_CHANGED'))
    const removing = removeCollaborator('n1', 'gone')
    await asked()
    expect(question()?.people.map((p) => p.email)).toEqual(['changed@x.io', 'unknown@x.io'])
    expect(remove).not.toHaveBeenCalled()
    question()?.accept()
    await removing
    expect(remove).toHaveBeenCalledTimes(2)
    expect(remove.mock.lastCall?.[2]?.collaborators.map((c) => c.contact_key_encrypted)).toEqual([
      undefined,
      'sealed:new',
      'sealed:pk3',
    ])
  })

  it('removes nobody when a key is refused', async () => {
    people.mockResolvedValue([person('gone', 'x', 'x'), person('changed', 'new', 'old')])
    const outcome = expect(removeCollaborator('n1', 'gone')).rejects.toBeInstanceOf(
      NewKeyRefusedError
    )
    await asked()
    question()?.refuse()
    await outcome
    expect(remove).not.toHaveBeenCalled()
  })

  it('does not ask when the note cannot be decrypted, because nobody gets a key', async () => {
    vi.spyOn(console, 'warn').mockImplementation(() => undefined)
    vi.mocked(rotateNoteKey).mockRejectedValue(new DecryptionError())
    people.mockResolvedValue([person('gone', 'x', null), person('stays', 'y', null)])
    await removeCollaborator('n1', 'gone')
    expect(question()).toBeNull()
    expect(remove).toHaveBeenCalledExactlyOnceWith('n1', 'gone', undefined)
  })
})
