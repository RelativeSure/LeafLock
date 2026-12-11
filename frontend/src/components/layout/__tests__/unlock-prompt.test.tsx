import { act, fireEvent, render, screen, waitFor } from '@testing-library/react'
import { afterEach, describe, expect, it, vi } from 'vitest'

import { EncryptionLockedError } from '@/lib/encryption-utils'
import * as encryptionUtils from '@/lib/encryption-utils'
import { ensureUnlocked, useUnlockStore } from '@/stores/unlockStore'
import { UnlockPrompt } from '../unlock-prompt'

const mockSetEncryptionKey = vi.fn()

vi.mock('@/lib/encryption-context', () => ({
  useEncryption: () => ({ setEncryptionKey: mockSetEncryptionKey, isUnlocked: false }),
}))

vi.mock('@/lib/encryption-utils', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@/lib/encryption-utils')>()
  return { ...actual, getStoredKey: vi.fn(() => null) }
})

describe('UnlockPrompt', () => {
  afterEach(() => {
    useUnlockStore.getState().cancelUnlock()
    mockSetEncryptionKey.mockReset()
    vi.mocked(encryptionUtils.getStoredKey).mockReturnValue(null)
  })

  it('stays closed until something needs the key', () => {
    render(<UnlockPrompt />)
    expect(screen.queryByLabelText('Encryption Password')).not.toBeInTheDocument()
  })

  it('opens when a caller needs the key and resolves it after unlocking', async () => {
    render(<UnlockPrompt />)
    mockSetEncryptionKey.mockResolvedValue(undefined)

    let pending: Promise<void> = Promise.resolve()
    act(() => {
      pending = ensureUnlocked()
    })

    const input = await screen.findByLabelText('Encryption Password')
    fireEvent.change(input, { target: { value: 'Correct-Horse-9' } })
    fireEvent.click(screen.getByRole('button', { name: /unlock/i }))

    await expect(pending).resolves.toBeUndefined()
    expect(mockSetEncryptionKey).toHaveBeenCalledWith('Correct-Horse-9')
    await waitFor(() =>
      expect(screen.queryByLabelText('Encryption Password')).not.toBeInTheDocument()
    )
  })

  it('rejects the caller when the user closes the prompt', async () => {
    render(<UnlockPrompt />)

    let pending: Promise<void> = Promise.resolve()
    act(() => {
      pending = ensureUnlocked()
    })
    await screen.findByLabelText('Encryption Password')
    fireEvent.keyDown(document.activeElement ?? document.body, { key: 'Escape' })

    await expect(pending).rejects.toBeInstanceOf(EncryptionLockedError)
    expect(mockSetEncryptionKey).not.toHaveBeenCalled()
  })
})
