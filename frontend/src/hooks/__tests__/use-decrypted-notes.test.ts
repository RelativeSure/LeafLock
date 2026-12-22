import { describe, it, expect, beforeEach, vi } from 'vitest'
import { renderHook, waitFor } from '@testing-library/react'
import { useDecryptedNotes } from '../use-decrypted-notes'
import { useEncryption } from '@/lib/encryption-context'
import type { Note } from '@/types'

vi.mock('@/lib/encryption-context', () => ({
  useEncryption: vi.fn(),
}))

describe('useDecryptedNotes', () => {
  const mockNote: Note = {
    id: 'note-1',
    title: 'encrypted-title',
    content: 'encrypted-content',
    userId: '123',
    encrypted: true,
    encryptionVersion: 1,
    folderId: null,
    tags: [],
    pinned: false,
    isTrashed: false,
    sharedWith: [],
    isTemplate: false,
    createdAt: '2024-01-01',
    updatedAt: '2024-01-01',
  }

  beforeEach(() => {
    vi.clearAllMocks()
  })

  it('should return empty cache for empty input', async () => {
    vi.mocked(useEncryption).mockReturnValue({
      isUnlocked: true,
      decryptNote: vi.fn(),
      setEncryptionKey: vi.fn(),
      clearEncryptionKey: vi.fn(),
    })

    const { result } = renderHook(() => useDecryptedNotes([]))

    await waitFor(() => {
      expect(result.current.isDecrypting).toBe(false)
    })

    expect(result.current.decryptedNotes).toEqual({})
    expect(result.current.isUnlocked).toBe(true)
  })

  it('should decrypt notes', async () => {
    const mockDecryptNote = vi
      .fn()
      .mockResolvedValueOnce({ title: 'Decrypted Title', content: 'Decrypted Content' })

    vi.mocked(useEncryption).mockReturnValue({
      isUnlocked: true,
      decryptNote: mockDecryptNote,
      setEncryptionKey: vi.fn(),
      clearEncryptionKey: vi.fn(),
    })

    const { result } = renderHook(() => useDecryptedNotes([mockNote]))

    await waitFor(() => {
      expect(Object.keys(result.current.decryptedNotes).length).toBe(1)
      expect(result.current.decryptedNotes['note-1'].title).toBe('Decrypted Title')
      expect(result.current.decryptedNotes['note-1'].content).toBe('Decrypted Content')
    })
  })

  it('should return empty cache when not unlocked', () => {
    vi.mocked(useEncryption).mockReturnValue({
      isUnlocked: false,
      decryptNote: vi.fn(),
      setEncryptionKey: vi.fn(),
      clearEncryptionKey: vi.fn(),
    })

    const { result } = renderHook(() => useDecryptedNotes([mockNote]))

    expect(result.current.decryptedNotes).toEqual({})
    expect(result.current.isUnlocked).toBe(false)
  })

  it('should handle multiple notes', async () => {
    const notes: Note[] = [
      { ...mockNote, id: 'note-1', title: 'enc-1', content: 'enc-content-1' },
      { ...mockNote, id: 'note-2', title: 'enc-2', content: 'enc-content-2' },
    ]

    const mockDecryptNote = vi
      .fn()
      .mockResolvedValueOnce({ title: 'Dec-1', content: 'Dec-Content-1' })
      .mockResolvedValueOnce({ title: 'Dec-2', content: 'Dec-Content-2' })

    vi.mocked(useEncryption).mockReturnValue({
      isUnlocked: true,
      decryptNote: mockDecryptNote,
      setEncryptionKey: vi.fn(),
      clearEncryptionKey: vi.fn(),
    })

    const { result } = renderHook(() => useDecryptedNotes(notes))

    await waitFor(() => {
      expect(Object.keys(result.current.decryptedNotes).length).toBe(2)
      expect(result.current.decryptedNotes['note-1'].title).toBe('Dec-1')
      expect(result.current.decryptedNotes['note-2'].title).toBe('Dec-2')
    })
  })

  it('flags a note it cannot decrypt instead of showing ciphertext', async () => {
    const mockDecryptNote = vi.fn().mockRejectedValueOnce(new Error('Decryption failed'))

    vi.mocked(useEncryption).mockReturnValue({
      isUnlocked: true,
      decryptNote: mockDecryptNote,
      setEncryptionKey: vi.fn(),
      clearEncryptionKey: vi.fn(),
    })

    const { result } = renderHook(() => useDecryptedNotes([mockNote]))

    await waitFor(() => {
      expect(Object.keys(result.current.decryptedNotes).length).toBe(1)
      // #887: a note that can't be decrypted is flagged, never shown as ciphertext
      expect(result.current.decryptedNotes['note-1']).toMatchObject({
        title: '',
        content: '',
        failed: true,
      })
    })
  })
})
