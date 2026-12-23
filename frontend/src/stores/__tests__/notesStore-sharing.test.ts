import { beforeEach, describe, expect, it, vi } from 'vitest'
import { contentService, organizationService, socialService } from '@/services/api'
import type { Note } from '@/services/api/types'
import { DecryptionError } from '@/lib/encryption-utils'
import { checkNoteKey, OldKeyRefusedError } from '@/stores/knownNoteKeys'
import { NoteConflictError, useNotesStore } from '@/stores/notesStore'

vi.mock('@/stores/knownNoteKeys', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@/stores/knownNoteKeys')>()),
  checkNoteKey: vi.fn(async (note: { keyEpoch?: number }) => `key${note.keyEpoch}`),
  rememberOwnKey: vi.fn(),
}))
vi.mock('@/lib/encryption-utils', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@/lib/encryption-utils')>()),
  encryptNoteChanges: vi.fn(
    async (key: { keyEncrypted?: string }, changes: { title?: string; content?: string }) => ({
      title: changes.title && `${key.keyEncrypted}(${changes.title})`,
      content: changes.content && `${key.keyEncrypted}(${changes.content})`,
    })
  ),
}))

const note = {
  id: 'n1',
  title: 't',
  content: 'c',
  keyEncrypted: 'k1',
  keyEpoch: 1,
  version: 5,
  tags: [],
  folderId: null,
} as unknown as Note
const refused = (code: string, status = 409) => Object.assign(new Error(code), { code, status })

const put = vi.spyOn(contentService, 'updateNote')
const get = vi.spyOn(contentService, 'getNote')
const store = () => useNotesStore.getState()
const inStore = () => store().notes[0]

describe('saving a note others can change', () => {
  let serverVersion: number

  beforeEach(() => {
    vi.clearAllMocks()
    localStorage.clear()
    serverVersion = 5
    put.mockReset().mockImplementation(async (_id, sent) => {
      if (sent.version !== serverVersion) throw refused('NOTE_CHANGED')
      serverVersion += 1
      return { ...note, ...sent, version: serverVersion } as Note
    })
    get.mockReset()
    useNotesStore.setState({ notes: [note], selectedNote: note, noteReloadToken: 0 })
  })

  it('sends overlapping saves one after another, each with the version of the last', async () => {
    await Promise.all(['a', 'b', 'c'].map((content) => store().updateNote('n1', { content })))
    expect(put.mock.calls.map(([, sent]) => [sent.version, sent.content])).toEqual([
      [5, 'k1(a)'],
      [6, 'k1(b)'],
      [7, 'k1(c)'],
    ])
    expect(inStore()).toMatchObject({ version: 8, content: 'k1(c)' })
    expect(get).not.toHaveBeenCalled()
  })

  it('goes on after a failed save', async () => {
    put.mockRejectedValueOnce(new Error('offline'))
    await expect(store().updateNote('n1', { content: 'a' })).rejects.toThrow('offline')
    await store().updateNote('n1', { content: 'b' })
    expect(inStore().version).toBe(6)
  })

  it('saves again when only the key changed', async () => {
    serverVersion = 6
    get.mockResolvedValue({ ...note, keyEncrypted: 'k2', keyEpoch: 2, version: 6 })
    await store().updateNote('n1', { content: 'mine' })
    expect(inStore()).toMatchObject({ content: 'k2(mine)', keyEncrypted: 'k2', version: 7 })
  })

  it('sends nothing when the user refuses the key the server answers with', async () => {
    serverVersion = 6
    get.mockResolvedValue({ ...note, keyEncrypted: 'old', keyEpoch: 2, version: 6 })
    vi.mocked(checkNoteKey)
      .mockResolvedValueOnce('k1')
      .mockRejectedValueOnce(new OldKeyRefusedError())
    await expect(store().updateNote('n1', { content: 'mine' })).rejects.toBeInstanceOf(
      OldKeyRefusedError
    )
    expect(put).toHaveBeenCalledTimes(1)
    expect(inStore()).toMatchObject({ keyEncrypted: 'k1', content: 'c' })
  })

  it('reports a conflict when the text changed, and leaves the store as it was', async () => {
    serverVersion = 6
    get.mockResolvedValue({ ...note, content: 'theirs', version: 6 })
    await expect(store().updateNote('n1', { content: 'mine' })).rejects.toBeInstanceOf(
      NoteConflictError
    )
    expect(put).toHaveBeenCalledTimes(1)
    expect(inStore()).toMatchObject({ content: 'c', version: 5 })
  })

  it('replaces the other text on request and keeps it as a version', async () => {
    serverVersion = 6
    get.mockResolvedValue({ ...note, content: 'theirs', version: 6 })
    await store().updateNote('n1', { content: 'mine' }, { overwrite: true })
    expect(put.mock.lastCall?.[2]).toEqual({ keepReplaced: true })
    expect(inStore()).toMatchObject({ content: 'k1(mine)', version: 7 })
  })

  it('does not encrypt with a key that comes from someone else than before', async () => {
    serverVersion = 6
    get.mockResolvedValue({
      ...note,
      keyEncrypted: 'evil',
      senderPublicKey: 'server',
      keyEpoch: 2,
      version: 6,
    })
    await expect(store().updateNote('n1', { content: 'mine' })).rejects.toBeInstanceOf(
      DecryptionError
    )
    expect(put).toHaveBeenCalledTimes(1)
  })

  it('keeps the state the open note was read from when the list reloads', async () => {
    localStorage.setItem('user', '{"id":"me"}')
    const shared = { ...note, id: 'n2', permission: 'read' as const }
    vi.spyOn(contentService, 'getNotes').mockResolvedValue([
      { ...note, content: 'theirs', version: 9, pinned: true },
    ])
    vi.spyOn(contentService, 'getFolders').mockResolvedValue([])
    vi.spyOn(organizationService, 'getTags').mockResolvedValue([])
    vi.spyOn(socialService, 'getSharedNotes').mockResolvedValue([shared])
    await store().loadData()
    expect(inStore()).toMatchObject({ content: 'c', version: 5, pinned: true })
    expect(store().notes[1]).toEqual(shared)

    useNotesStore.setState({ selectedNote: null })
    await store().loadData()
    expect(inStore()).toMatchObject({ content: 'theirs', version: 9 })
  })

  describe('refreshNote', () => {
    const newer = { ...note, content: 'theirs', version: 6 }

    it('takes newer text and tells the editor', async () => {
      get.mockResolvedValue(newer)
      await expect(store().refreshNote('n1', () => false)).resolves.toBe('updated')
      expect(inStore()).toMatchObject({ content: 'theirs', version: 6 })
      expect(store().selectedNote?.content).toBe('theirs')
      expect(store().noteReloadToken).toBe(1)
    })

    it('leaves the note alone when nothing changed or the user is typing', async () => {
      get.mockResolvedValue(note)
      await expect(store().refreshNote('n1', () => false)).resolves.toBe('current')

      // Typing starts while the request runs
      get.mockResolvedValue(newer)
      const hasEdits = vi.fn().mockReturnValueOnce(false).mockReturnValue(true)
      await expect(store().refreshNote('n1', hasEdits)).resolves.toBe('current')
      expect(inStore().version).toBe(5)
      expect(store().noteReloadToken).toBe(0)
    })

    it('drops a note that is no longer shared with the user, but never their own', async () => {
      get.mockRejectedValue(refused('NOT_FOUND', 404))
      await expect(store().refreshNote('n1', () => false)).rejects.toThrow('NOT_FOUND')
      expect(store().notes).toHaveLength(1)

      useNotesStore.setState({ notes: [{ ...note, permission: 'write' }] })
      await expect(store().refreshNote('n1', () => false)).resolves.toBe('gone')
      expect(store().notes).toHaveLength(0)
      expect(store().selectedNote).toBeNull()
    })
  })

  it('marks notes someone lost access to, and removes the mark again', async () => {
    const theirs = { ...note, id: 'n2', permission: 'read' as const }
    useNotesStore.setState({ notes: [note, theirs] })
    const lost = vi.spyOn(socialService, 'getLostAccessNoteIds')
    lost.mockResolvedValue(['n1', 'n2'])
    await store().refreshLostAccess()
    expect(store().notes.map((n) => Boolean(n.hasLostAccess))).toEqual([true, false])
    expect(store().selectedNote?.hasLostAccess).toBe(true)
    lost.mockResolvedValue([])
    await store().refreshLostAccess()
    expect(inStore().hasLostAccess).toBe(false)
  })

  it('takes a new key after a rotation, but not newer text with it', async () => {
    get.mockResolvedValue({ ...note, keyEncrypted: 'k2', keyEpoch: 2, version: 6 })
    await store().adoptNewKey('n1')
    expect(inStore()).toMatchObject({ keyEncrypted: 'k2', version: 6 })

    get.mockResolvedValue({
      ...note,
      content: 'theirs',
      keyEncrypted: 'k3',
      keyEpoch: 3,
      version: 8,
    })
    await store().adoptNewKey('n1')
    expect(inStore()).toMatchObject({ keyEncrypted: 'k2', version: 6 })
  })
})
