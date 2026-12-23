import { beforeEach, describe, expect, it, vi } from 'vitest'
import {
  DecryptionError,
  createAccessProof,
  createLinkProof,
  createShareLinkKeys,
  decryptNoteWithStoredKey,
  openAccessProof,
  openLinkProof,
  openOwnerLink,
  rotateNoteKey,
  type AccessGrant,
} from '@/lib/encryption-utils'
import { contentService, socialService, type ShareLink } from '@/services/api'
import type { Note } from '@/services/api/types'
import { useNotesStore } from '@/stores/notesStore'
import { PeopleRefusedError, usePeoplePromptStore } from '@/stores/contactKeys'
import { createShareLink, getActiveLinks, revokeShareLink } from '@/stores/shareLinks'

vi.mock('@/stores/unlockStore', () => ({ ensureUnlocked: vi.fn(), onBeforeLock: vi.fn() }))
vi.mock('@/stores/knownNoteKeys', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@/stores/knownNoteKeys')>()),
  checkNoteKey: vi.fn(async (note: { keyEpoch?: number }) => `key${note.keyEpoch}`),
  rememberOwnKey: vi.fn(),
}))
vi.mock('@/lib/encryption-utils', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@/lib/encryption-utils')>()),
  createShareLinkKeys: vi.fn(),
  rotateNoteKey: vi.fn(),
  openAccessProof: vi.fn(),
  createAccessProof: vi.fn(),
  createLinkProof: vi.fn(),
  openLinkProof: vi.fn(),
  openOwnerLink: vi.fn(),
  readNoteKeyId: vi.fn(async () => ({ keyId: 'key4', bound: true })),
  decryptNoteWithStoredKey: vi.fn(),
}))

const note = { id: 'n1', keyEncrypted: 'key', keyEpoch: 4, version: 7 } as Note
const link = (id: string, active = true, proof: string | null = `n1:key4:token-${id}`) =>
  ({
    id,
    is_active: active,
    created_at: '2026-12-01T10:00:00Z',
    owner_link_encrypted: active ? `owner-${id}` : null,
    access_proof: active ? proof : null,
  }) as ShareLink
const grantId = ({ noteId, keyId, email }: AccessGrant) => `${noteId}:${keyId}:${email}`
const refused = (code: string) => Object.assign(new Error(code), { code })

const create = vi.spyOn(socialService, 'createShareLink')
const revoke = vi.spyOn(socialService, 'revokeShareLink')
const adoptNewKey = vi.fn()
const setLinks = (...links: ShareLink[]) =>
  vi.spyOn(socialService, 'getNoteShareLinks').mockResolvedValue(links)
const question = () => usePeoplePromptStore.getState().question
const asked = () => vi.waitFor(() => expect(question()).not.toBeNull())

describe('share links', () => {
  beforeEach(() => {
    vi.resetAllMocks()
    vi.spyOn(contentService, 'getNote').mockResolvedValue(note)
    usePeoplePromptStore.setState({ question: null })
    setLinks(link('gone', false), link('a'), link('b'))
    vi.spyOn(socialService, 'getCollaborators').mockResolvedValue([
      {
        userId: 'u1',
        email: 'a@x.io',
        permission: 'read',
        publicKey: 'pk1',
        contactKeyEncrypted: null,
        accessProof: 'n1:key4:a@x.io:pk1',
      },
    ])
    revoke.mockResolvedValue(undefined)
    adoptNewKey.mockResolvedValue(undefined)
    useNotesStore.setState({ adoptNewKey })
    vi.mocked(createShareLinkKeys).mockResolvedValue({
      token: 'tok',
      secret: 'the-secret',
      keyEncrypted: 'link-key',
      ownerLinkEncrypted: 'owner',
    })
    vi.mocked(createAccessProof).mockImplementation(async (g, key) => `${grantId(g)}:${key}`)
    vi.mocked(openAccessProof).mockImplementation(async (g, proof) =>
      proof.replace(`${grantId(g)}:`, '')
    )
    vi.mocked(createLinkProof).mockImplementation(
      async ({ noteId, keyId }, token) => `${noteId}:${keyId}:${token}`
    )
    vi.mocked(openLinkProof).mockImplementation(async ({ noteId, keyId }, proof) => {
      const start = `${noteId}:${keyId}:`
      if (!proof.startsWith(start)) throw new DecryptionError()
      return proof.slice(start.length)
    })
    vi.mocked(openOwnerLink).mockImplementation(async (sealed) => {
      if (!sealed.startsWith('owner-')) throw new DecryptionError()
      return { token: sealed.replace('owner', 'token'), secret: sealed.replace('owner', 'secret') }
    })
    vi.mocked(rotateNoteKey).mockImplementation(async (_note, links) => ({
      title: 't2',
      content: 'c2',
      keyEncrypted: 'k2',
      keyId: 'key5',
      links: links.map(({ id }) => ({ id, keyEncrypted: `${id}2` })),
      people: [{ userId: 'u1', keyEncrypted: 'u1-key' }],
    }))
  })

  it('puts the secret in the URL fragment and never in the request', async () => {
    create.mockResolvedValue(link('a'))
    await expect(createShareLink('n1', { expires_in: '7d' })).resolves.toBe(
      `${window.location.origin}/share/tok#the-secret`
    )
    expect(create).toHaveBeenCalledWith('n1', {
      token: 'tok',
      key_encrypted: 'link-key',
      owner_link_encrypted: 'owner',
      access_proof: 'n1:key4:tok',
      key_epoch: 4,
      expires_in: '7d',
    })
    expect(JSON.stringify(create.mock.calls)).not.toContain('the-secret')
  })

  it('revokes a link with a new note key for the links that stay', async () => {
    await revokeShareLink('n1', 'a')
    expect(rotateNoteKey).toHaveBeenCalledWith(
      note,
      [{ id: 'b', secret: 'secret-b' }],
      [{ userId: 'u1', publicKey: 'pk1' }]
    )
    expect(revoke).toHaveBeenCalledWith('a', {
      version: 7,
      title_encrypted: 't2',
      content_encrypted: 'c2',
      key_encrypted: 'k2',
      // The proofs are for the new key
      share_links: [{ id: 'b', key_encrypted: 'b2', access_proof: 'n1:key5:token-b' }],
      collaborators: [
        { user_id: 'u1', key_encrypted: 'u1-key', access_proof: 'n1:key5:a@x.io:pk1' },
      ],
    })
    expect(adoptNewKey).toHaveBeenCalledWith('n1')
  })

  it('reads the note again when it changed meanwhile, three attempts in all', async () => {
    revoke.mockRejectedValueOnce(refused('NOTE_CHANGED'))
    await revokeShareLink('n1', 'a')
    expect(contentService.getNote).toHaveBeenCalledTimes(2)

    revoke.mockClear()
    revoke.mockRejectedValue(refused('NOTE_CHANGED'))
    await expect(revokeShareLink('n1', 'a')).rejects.toThrow('NOTE_CHANGED')
    expect(revoke).toHaveBeenCalledTimes(3)
  })

  it('still revokes when the note cannot be decrypted', async () => {
    vi.spyOn(console, 'warn').mockImplementation(() => undefined)
    vi.mocked(decryptNoteWithStoredKey).mockRejectedValue(new DecryptionError('no'))
    await revokeShareLink('n1', 'a')
    expect(revoke).toHaveBeenCalledExactlyOnceWith('a', undefined)
    expect(adoptNewKey).not.toHaveBeenCalled()
  })

  it.each([
    ['has no proof', link('b', true, null)],
    ['was active under an earlier key', link('b', true, 'n1:key3:token-b')],
    ['belongs to another note', link('b', true, 'n2:key4:token-b')],
    ['comes with the proof of another link', link('b', true, 'n1:key4:token-a')],
  ])('asks before a link that %s gets the new key', async (_what, suspect) => {
    setLinks(link('a'), suspect, link('c'))
    const outcome = expect(revokeShareLink('n1', 'a')).rejects.toBeInstanceOf(PeopleRefusedError)
    await asked()
    expect(question()?.people).toEqual([])
    expect(question()?.links).toEqual([
      { id: 'b', token: 'token-b', createdAt: '2026-12-01T10:00:00Z' },
    ])
    question()?.refuse()
    await outcome
    expect(revoke).not.toHaveBeenCalled()
  })

  it('asks once about a link when the request is repeated, then proves it', async () => {
    setLinks(link('a'), link('b', true, null))
    revoke.mockRejectedValueOnce(refused('NOTE_CHANGED'))
    const revoking = revokeShareLink('n1', 'a')
    await asked()
    question()?.accept()
    await revoking
    expect(revoke).toHaveBeenCalledTimes(2)
    expect(revoke.mock.lastCall?.[1]?.share_links).toEqual([
      { id: 'b', key_encrypted: 'b2', access_proof: 'n1:key5:token-b' },
    ])
  })

  it('does not ask about the link that is revoked', async () => {
    setLinks(link('a', true, null), link('b'))
    await revokeShareLink('n1', 'a')
    expect(question()).toBeNull()
  })

  it('stops when a link that stays cannot be read, instead of keeping the old key', async () => {
    setLinks(link('a'), { ...link('b'), owner_link_encrypted: 'damaged' })
    await expect(revokeShareLink('n1', 'a')).rejects.toThrow('cannot be read')
    expect(revoke).not.toHaveBeenCalled()
  })

  it('lists active links and says which ones the user made', async () => {
    setLinks(link('gone', false), link('a'), link('b', true, 'n1:key3:token-b'), {
      ...link('c'),
      owner_link_encrypted: 'damaged',
    })
    const links = await getActiveLinks('n1')
    expect(links.map(({ id, own }) => [id, own])).toEqual([
      ['a', true],
      ['b', false],
      ['c', false],
    ])
  })
})
