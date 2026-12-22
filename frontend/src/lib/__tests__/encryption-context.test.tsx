import React from 'react'
import { describe, it, expect, beforeEach, vi, afterEach } from 'vitest'
import { render, screen, waitFor } from '@testing-library/react'
import { EncryptionProvider, useEncryption } from '../encryption-context'
import * as encryptionUtils from '../encryption-utils'
import { authService } from '@/services/api/authService'

// Mock encryption utilities
vi.mock('../encryption-utils', () => ({
  deriveKey: vi.fn(),
  DecryptionError: class DecryptionError extends Error {},
  decryptNoteWithKey: vi.fn(),
  ensureEncryptionReady: vi.fn(),
  getStoredKey: vi.fn(),
  setStoredKey: vi.fn(),
  getStoredSalt: vi.fn(),
}))

vi.mock('@/services/api/authService', () => ({
  authService: { unlockAccountKey: vi.fn() },
  authErrorMessage: (error: unknown, fallback: string) =>
    error instanceof Error ? error.message : fallback,
}))

describe('EncryptionContext', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    localStorage.clear()
    vi.spyOn(console, 'error').mockImplementation(vi.fn())
  })

  afterEach(() => {
    vi.restoreAllMocks()
  })

  describe('EncryptionProvider', () => {
    it('should render children', async () => {
      vi.mocked(encryptionUtils.ensureEncryptionReady).mockResolvedValue()
      vi.mocked(encryptionUtils.getStoredKey).mockReturnValue(null)

      render(
        <EncryptionProvider>
          <div>Test Child</div>
        </EncryptionProvider>
      )

      expect(screen.getByText('Test Child')).toBeInTheDocument()
    })

    it('should initialize encryption on mount', async () => {
      vi.mocked(encryptionUtils.ensureEncryptionReady).mockResolvedValue()
      vi.mocked(encryptionUtils.getStoredKey).mockReturnValue(null)

      render(
        <EncryptionProvider>
          <div>Test</div>
        </EncryptionProvider>
      )

      await waitFor(() => {
        expect(encryptionUtils.ensureEncryptionReady).toHaveBeenCalled()
      })
    })

    it('should set unlocked state when stored key exists', async () => {
      vi.mocked(encryptionUtils.ensureEncryptionReady).mockResolvedValue()
      vi.mocked(encryptionUtils.getStoredKey).mockReturnValue('test-key-base64')

      function TestComponent() {
        const { isUnlocked } = useEncryption()
        return <div>{isUnlocked ? 'Unlocked' : 'Locked'}</div>
      }

      render(
        <EncryptionProvider>
          <TestComponent />
        </EncryptionProvider>
      )

      await waitFor(() => {
        expect(screen.getByText('Unlocked')).toBeInTheDocument()
      })
    })

    it('should handle initialization errors', async () => {
      vi.mocked(encryptionUtils.ensureEncryptionReady).mockRejectedValue(
        new Error('Encryption init failed')
      )

      render(
        <EncryptionProvider>
          <div>Test</div>
        </EncryptionProvider>
      )

      await waitFor(() => {
        expect(console.error).toHaveBeenCalledWith(
          'Failed to initialize encryption:',
          expect.any(Error)
        )
      })
    })
  })

  describe('useEncryption', () => {
    it('should throw error when used outside provider', () => {
      expect(() => {
        function TestComponent() {
          useEncryption()
          return <div>Test</div>
        }
        render(<TestComponent />)
      }).toThrow('useEncryption must be used within an EncryptionProvider')
    })

    it('should provide encryption context', async () => {
      vi.mocked(encryptionUtils.ensureEncryptionReady).mockResolvedValue()
      vi.mocked(encryptionUtils.getStoredKey).mockReturnValue('test-key')

      function TestComponent() {
        const context = useEncryption()
        return (
          <div>
            <div>Unlocked: {context.isUnlocked ? 'yes' : 'no'}</div>
          </div>
        )
      }

      render(
        <EncryptionProvider>
          <TestComponent />
        </EncryptionProvider>
      )

      await waitFor(() => {
        expect(screen.getByText(/Unlocked: yes/)).toBeInTheDocument()
      })
    })
  })

  const encryptedNote = { title: 'enc-title', content: 'enc-content', keyEncrypted: 'enc-key' }

  describe('decryptNote', () => {
    it('decrypts a note with the stored key', async () => {
      vi.mocked(encryptionUtils.ensureEncryptionReady).mockResolvedValue()
      vi.mocked(encryptionUtils.getStoredKey).mockReturnValue('test-key-base64')
      vi.mocked(encryptionUtils.decryptNoteWithKey).mockResolvedValue({
        title: 'decrypted-title',
        content: 'decrypted-text',
      })

      function TestComponent() {
        const { decryptNote, isUnlocked } = useEncryption()
        const [result, setResult] = React.useState<string>('')

        React.useEffect(() => {
          // Only try to decrypt when unlocked
          if (isUnlocked) {
            decryptNote(encryptedNote)
              .then((note) => setResult(note.content))
              .catch(() => {
                /* ignore */
              })
          }
        }, [decryptNote, isUnlocked])

        return <div>{result || 'waiting'}</div>
      }

      render(
        <EncryptionProvider>
          <TestComponent />
        </EncryptionProvider>
      )

      await waitFor(() => {
        expect(screen.getByText('decrypted-text')).toBeInTheDocument()
      })

      expect(encryptionUtils.decryptNoteWithKey).toHaveBeenCalledWith(
        encryptedNote,
        'test-key-base64'
      )
    })

    it('should throw error when decrypting without key', async () => {
      vi.mocked(encryptionUtils.ensureEncryptionReady).mockResolvedValue()
      vi.mocked(encryptionUtils.getStoredKey).mockReturnValue(null)

      function TestComponent() {
        const { decryptNote } = useEncryption()
        const [error, setError] = React.useState<string>('')

        React.useEffect(() => {
          decryptNote(encryptedNote).catch((e) => setError(e.message))
        }, [decryptNote])

        return <div>{error}</div>
      }

      render(
        <EncryptionProvider>
          <TestComponent />
        </EncryptionProvider>
      )

      await waitFor(() => {
        expect(screen.getByText('Encryption key not set')).toBeInTheDocument()
      })
    })
  })

  describe('setEncryptionKey', () => {
    it('stores the account key, not the key derived from the password', async () => {
      vi.mocked(encryptionUtils.ensureEncryptionReady).mockResolvedValue()
      vi.mocked(encryptionUtils.getStoredKey).mockReturnValue(null)
      vi.mocked(encryptionUtils.getStoredSalt).mockReturnValue('stored-salt')
      vi.mocked(encryptionUtils.deriveKey).mockResolvedValue('password-key')
      vi.mocked(authService.unlockAccountKey).mockResolvedValue('account-key')
      vi.mocked(encryptionUtils.setStoredKey).mockImplementation(vi.fn())

      function TestComponent() {
        const { setEncryptionKey, isUnlocked } = useEncryption()
        const [status, setStatus] = React.useState<string>('initial')

        const handleSetKey = async () => {
          await setEncryptionKey('password123')
          setStatus('key-set')
        }

        return (
          <div>
            <button onClick={handleSetKey}>Set Key</button>
            <div>Status: {status}</div>
            <div>Unlocked: {isUnlocked ? 'yes' : 'no'}</div>
          </div>
        )
      }

      render(
        <EncryptionProvider>
          <TestComponent />
        </EncryptionProvider>
      )

      await waitFor(() => {
        expect(screen.getByText(/Status: initial/)).toBeInTheDocument()
      })

      const button = screen.getByRole('button', { name: /Set Key/i })
      button.click()

      await waitFor(() => {
        expect(encryptionUtils.deriveKey).toHaveBeenCalledWith('password123', 'stored-salt')
        expect(authService.unlockAccountKey).toHaveBeenCalledWith('password-key')
        expect(encryptionUtils.setStoredKey).toHaveBeenCalledWith('account-key')
      })
    })

    it('stays locked and reports a wrong password', async () => {
      vi.mocked(encryptionUtils.ensureEncryptionReady).mockResolvedValue()
      vi.mocked(encryptionUtils.getStoredKey).mockReturnValue(null)
      vi.mocked(encryptionUtils.getStoredSalt).mockReturnValue('stored-salt')
      vi.mocked(encryptionUtils.deriveKey).mockResolvedValue('wrong-key')
      vi.mocked(authService.unlockAccountKey).mockRejectedValue(
        new encryptionUtils.DecryptionError()
      )

      function TestComponent() {
        const { setEncryptionKey, isUnlocked } = useEncryption()
        const [error, setError] = React.useState('')
        React.useEffect(() => {
          setEncryptionKey('typo').catch((e: Error) => setError(e.message))
        }, [setEncryptionKey])
        return (
          <div>
            {error}, unlocked: {String(isUnlocked)}
          </div>
        )
      }

      render(
        <EncryptionProvider>
          <TestComponent />
        </EncryptionProvider>
      )

      expect(await screen.findByText('Incorrect password, unlocked: false')).toBeInTheDocument()
      expect(encryptionUtils.setStoredKey).not.toHaveBeenCalled()
    })

    it('should show the error and stay locked when the server cannot be reached', async () => {
      vi.mocked(encryptionUtils.ensureEncryptionReady).mockResolvedValue()
      vi.mocked(encryptionUtils.getStoredKey).mockReturnValue(null)
      vi.mocked(encryptionUtils.getStoredSalt).mockReturnValue('stored-salt')
      vi.mocked(encryptionUtils.deriveKey).mockResolvedValue('wrong-key')
      vi.mocked(authService.unlockAccountKey).mockRejectedValue(new Error('Network error occurred'))

      function TestComponent() {
        const { setEncryptionKey, isUnlocked } = useEncryption()
        const [error, setError] = React.useState('')
        React.useEffect(() => {
          setEncryptionKey('typo').catch((e: Error) => setError(e.message))
        }, [setEncryptionKey])
        return (
          <div>
            {error}, unlocked: {String(isUnlocked)}
          </div>
        )
      }

      render(
        <EncryptionProvider>
          <TestComponent />
        </EncryptionProvider>
      )

      expect(await screen.findByText('Network error occurred, unlocked: false')).toBeInTheDocument()
      expect(encryptionUtils.setStoredKey).not.toHaveBeenCalled()
    })
  })

  describe('clearEncryptionKey', () => {
    it('should clear encryption key', async () => {
      vi.mocked(encryptionUtils.ensureEncryptionReady).mockResolvedValue()
      vi.mocked(encryptionUtils.getStoredKey).mockReturnValue('test-key')

      function TestComponent() {
        const { clearEncryptionKey, isUnlocked } = useEncryption()

        return (
          <div>
            <button onClick={clearEncryptionKey}>Clear Key</button>
            <div>Unlocked: {isUnlocked ? 'yes' : 'no'}</div>
          </div>
        )
      }

      render(
        <EncryptionProvider>
          <TestComponent />
        </EncryptionProvider>
      )

      await waitFor(() => {
        expect(screen.getByText(/Unlocked: yes/)).toBeInTheDocument()
      })

      const button = screen.getByRole('button', { name: /Clear Key/i })
      button.click()

      await waitFor(() => {
        expect(screen.getByText(/Unlocked: no/)).toBeInTheDocument()
      })
    })
  })

  describe('encryption-key-updated event', () => {
    it('should update state when encryption key is updated', async () => {
      vi.mocked(encryptionUtils.ensureEncryptionReady).mockResolvedValue()
      vi.mocked(encryptionUtils.getStoredKey).mockReturnValue(null)

      function TestComponent() {
        const { isUnlocked } = useEncryption()
        return <div>Unlocked: {isUnlocked ? 'yes' : 'no'}</div>
      }

      render(
        <EncryptionProvider>
          <TestComponent />
        </EncryptionProvider>
      )

      await waitFor(() => {
        expect(screen.getByText(/Unlocked: no/)).toBeInTheDocument()
      })

      // Simulate key update event
      vi.mocked(encryptionUtils.getStoredKey).mockReturnValue('new-key')
      window.dispatchEvent(new Event('encryption-key-updated'))

      await waitFor(() => {
        expect(screen.getByText(/Unlocked: yes/)).toBeInTheDocument()
      })
    })
  })
})
