import { beforeEach, describe, expect, it, vi } from 'vitest'
import {
  DecryptionError,
  createAccessProof,
  createShareLinkKeys,
  openAccessProof,
  rotateNoteKey,
  type AccessGrant,
} from '@/lib/encryption-utils'
import { contentService, socialService, type ShareLink } from '@/services/api'
import type { Note } from '@/services/api/types'
import { useNotesStore } from '@/stores/notesStore'
import { createShareLink, revokeShareLink } from '@/stores/shareLinks'

vi.mock('@/stores/unlockStore', () => ({ ensureUnlocked: vi.fn(), onBeforeLock: vi.fn() }))
vi.mock('@/lib/encryption-utils', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@/lib/encryption-utils')>()),
  createShareLinkKeys: vi.fn(),
  rotateNoteKey: vi.fn(),
  openAccessProof: vi.fn(),
  createAccessProof: vi.fn(),
}))

const note = { id: 'n1', keyEncrypted: 'key', keyEpoch: 4, version: 7 } as Note
const link = (id: string, active = true) =>
  ({ id, is_active: active, owner_link_encrypted: active ? `owner-${id}` : null }) as ShareLink
const grantId = ({ noteId, keyEpoch, email }: AccessGrant) => `${noteId}:${keyEpoch}:${email}`
const refused = (code: string) => Object.assign(new Error(code), { code })

const create = vi.spyOn(socialService, 'createShareLink')
const revoke = vi.spyOn(socialService, 'revokeShareLink')
const adoptNewKey = vi.fn()

describe('share links', () => {
  beforeEach(() => {
    vi.resetAllMocks()
    vi.spyOn(contentService, 'getNote').mockResolvedValue(note)
    vi.spyOn(socialService, 'getNoteShareLinks').mockResolvedValue([
      link('gone', false),
      link('a'),
      link('b'),
    ])
    vi.spyOn(socialService, 'getCollaborators').mockResolvedValue([
      {
        userId: 'u1',
        email: 'a@x.io',
        permission: 'read',
        publicKey: 'pk1',
        contactKeyEncrypted: null,
        accessProof: 'n1:4:a@x.io:pk1',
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
    vi.mocked(rotateNoteKey).mockResolvedValue({
      title: 't2',
      content: 'c2',
      keyEncrypted: 'k2',
      links: [{ id: 'b', keyEncrypted: 'b2' }],
      people: [{ userId: 'u1', keyEncrypted: 'u1-key' }],
    })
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
      key_epoch: 4,
      expires_in: '7d',
    })
    expect(JSON.stringify(create.mock.calls)).not.toContain('the-secret')
  })

  it('revokes a link with a new note key for the links that stay', async () => {
    await revokeShareLink('n1', 'a')
    expect(rotateNoteKey).toHaveBeenCalledWith(
      note,
      [{ id: 'b', ownerLinkEncrypted: 'owner-b' }],
      [{ userId: 'u1', publicKey: 'pk1' }]
    )
    expect(revoke).toHaveBeenCalledWith('a', {
      version: 7,
      title_encrypted: 't2',
      content_encrypted: 'c2',
      key_encrypted: 'k2',
      share_links: [{ id: 'b', key_encrypted: 'b2' }],
      // The proof is for the new key epoch
      collaborators: [{ user_id: 'u1', key_encrypted: 'u1-key', access_proof: 'n1:5:a@x.io:pk1' }],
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
    vi.mocked(rotateNoteKey).mockRejectedValue(new DecryptionError('no'))
    await revokeShareLink('n1', 'a')
    expect(revoke).toHaveBeenCalledExactlyOnceWith('a', undefined)
    expect(adoptNewKey).not.toHaveBeenCalled()
  })
})
