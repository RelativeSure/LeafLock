import { useEffect } from 'react'

import { EncryptionUnlockDialog } from '@/components/dashboard/encryption-unlock-dialog'
import { useUnlockStore } from '@/stores/unlockStore'

/** The app's single unlock dialog; answers `ensureUnlocked()` callers. */
export function UnlockPrompt() {
  const isOpen = useUnlockStore((state) => state.isOpen)

  useEffect(() => useUnlockStore.getState().registerPrompt(), [])

  return (
    <EncryptionUnlockDialog
      open={isOpen}
      onOpenChange={(open) => {
        // Closing without unlocking cancels; after an unlock nobody is waiting.
        if (!open) useUnlockStore.getState().cancelUnlock()
      }}
      onUnlock={() => useUnlockStore.getState().resolveUnlock()}
    />
  )
}
