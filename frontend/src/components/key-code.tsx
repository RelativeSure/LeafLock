import { useEffect, useState } from 'react'
import { publicKeyCode } from '@/lib/encryption-utils'

/** The short code of a public key, for two people to compare. */
export function KeyCode({ publicKey }: { publicKey: string }) {
  const [code, setCode] = useState<{ of: string; text: string } | null>(null)

  useEffect(() => {
    let cancelled = false
    publicKeyCode(publicKey)
      .catch(() => 'unreadable key')
      .then((text) => {
        if (!cancelled) setCode({ of: publicKey, text })
      })
    return () => {
      cancelled = true
    }
  }, [publicKey])

  return <span className="font-mono">{code?.of === publicKey ? code.text : '…'}</span>
}
