import React, { createContext, useCallback, useContext, useEffect, useState } from 'react'

import {
  deriveKey,
  decryptNoteWithKey,
  DecryptionError,
  ensureEncryptionReady,
  getStoredKey,
  setStoredKey,
  getStoredSalt,
  type EncryptedNote,
} from '@/lib/encryption-utils'
import { logger } from '@/lib/logger'
import { authErrorMessage, authService } from '@/services/api/authService'

interface EncryptionContextType {
  isUnlocked: boolean
  /** Decrypts a note or a note version. */
  decryptNote: (note: EncryptedNote) => Promise<{ title: string; content: string }>
  /** Unlocks with the account password. Rejects with a message to show if it can't. */
  setEncryptionKey: (password: string) => Promise<void>
  clearEncryptionKey: () => void
}

const EncryptionContext = createContext<EncryptionContextType | undefined>(undefined)

export function EncryptionProvider({ children }: { children: React.ReactNode }) {
  const [isUnlocked, setIsUnlocked] = useState(false)
  const [keyBase64, setKeyBase64] = useState<string | null>(null)

  useEffect(() => {
    let cancelled = false

    const initialize = async () => {
      try {
        await ensureEncryptionReady()
        if (cancelled) return

        const storedKey = getStoredKey()
        if (storedKey) {
          setKeyBase64(storedKey)
          setIsUnlocked(true)
        }
      } catch (error) {
        logger.error('Failed to initialize encryption:', error)
      }
    }

    initialize()

    const handleKeyUpdated = () => {
      if (cancelled) return
      const storedKey = getStoredKey()
      setKeyBase64(storedKey)
      setIsUnlocked(Boolean(storedKey))
    }

    if (typeof window !== 'undefined') {
      window.addEventListener('encryption-key-updated', handleKeyUpdated)
    }

    return () => {
      cancelled = true
      if (typeof window !== 'undefined') {
        window.removeEventListener('encryption-key-updated', handleKeyUpdated)
      }
    }
  }, [])

  const decryptNote = useCallback(
    async (note: EncryptedNote) => {
      if (!keyBase64) {
        throw new Error('Encryption key not set')
      }
      return decryptNoteWithKey(note, keyBase64)
    },
    [keyBase64]
  )

  const handleSetEncryptionKey = useCallback(async (password: string) => {
    if (!password || !password.trim()) {
      throw new Error('Encryption password is required')
    }

    const salt = getStoredSalt()
    if (!salt) {
      throw new Error('Encryption salt not found. Please log in again.')
    }

    const passwordKey = await deriveKey(password, salt)
    let accountKey: string
    try {
      accountKey = await authService.unlockAccountKey(passwordKey)
    } catch (error) {
      if (error instanceof DecryptionError) throw new Error('Incorrect password', { cause: error })
      throw new Error(authErrorMessage(error, 'Failed to unlock your notes'), { cause: error })
    }
    setStoredKey(accountKey)
    setKeyBase64(accountKey)
    setIsUnlocked(true)
  }, [])

  const clearEncryptionKey = useCallback(() => {
    setStoredKey(null)
    setKeyBase64(null)
    setIsUnlocked(false)
  }, [])

  return (
    <EncryptionContext.Provider
      value={{
        isUnlocked,
        decryptNote,
        setEncryptionKey: handleSetEncryptionKey,
        clearEncryptionKey,
      }}
    >
      {children}
    </EncryptionContext.Provider>
  )
}

export function useEncryption() {
  const context = useContext(EncryptionContext)
  if (context === undefined) {
    throw new Error('useEncryption must be used within an EncryptionProvider')
  }
  return context
}
