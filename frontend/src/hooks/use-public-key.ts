import { useEffect, useState } from 'react'
import { logger } from '@/lib/logger'
import { authService } from '@/services/api/authService'

/** The signed-in user's public key, fetched while `enabled`. */
export function usePublicKey(enabled = true): string | null {
  const [publicKey, setPublicKey] = useState<string | null>(null)

  useEffect(() => {
    if (!enabled) return
    let cancelled = false
    authService.getPublicKey().then(
      (key) => {
        if (!cancelled) setPublicKey(key)
      },
      (error) => logger.warn('Failed to load the public key:', error)
    )
    return () => {
      cancelled = true
    }
  }, [enabled])

  return publicKey
}
