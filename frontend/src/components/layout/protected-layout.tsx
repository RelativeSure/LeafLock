import React from 'react'
import { useAuthStore } from '@/stores/authStore'
import { useSettingsStore } from '@/stores/settingsStore'
import { isOnAuthRoute, safeRedirectToLogin } from '@/lib/navigation'
import AppLayout from './app-layout'
import { OldKeyPrompt } from './old-key-prompt'
import { PeoplePrompt } from './people-prompt'
import { UnlockPrompt } from './unlock-prompt'

export const ProtectedLayout: React.FC = () => {
  const user = useAuthStore((state) => state.user)
  const isAuthenticated = useAuthStore((state) => state.isAuthenticated)
  const [dataLoaded, setDataLoaded] = React.useState(false)

  // The router guard handles the first visit; this covers the session ending
  // while the app is open (logout in another tab, 401 from the API).
  React.useEffect(() => {
    if (!isAuthenticated && !isOnAuthRoute()) {
      safeRedirectToLogin()
    }
  }, [isAuthenticated])

  // Settings and notes load once per session. The default note depends on
  // defaultNoteBehavior, so it is chosen after both are in (#914).
  const loadedFor = React.useRef<string | null>(null)
  React.useEffect(() => {
    if (!user || loadedFor.current === user.id) return
    loadedFor.current = user.id
    import('@/stores/notesStore').then(({ useNotesStore }) => {
      const store = useNotesStore.getState()
      // loadSettings never rejects: it falls back to the defaults
      Promise.all([useSettingsStore.getState().loadSettings(), store.loadData()])
        .then(() => store.initializeDefaultNote())
        .catch(() => {
          // The dashboard shows its own error state; don't block the layout.
        })
        .finally(() => setDataLoaded(true))
    })
  }, [user])

  if (!isAuthenticated || !user) {
    return (
      <div className="min-h-screen flex items-center justify-center animate-in fade-in-50 duration-500">
        <div className="flex flex-col items-center gap-4">
          <div className="animate-spin rounded-full h-12 w-12 border-b-2 border-primary"></div>
          <p className="text-sm text-muted-foreground animate-pulse">Loading LeafLock...</p>
        </div>
      </div>
    )
  }

  if (!dataLoaded) {
    return (
      <div className="min-h-screen flex items-center justify-center">
        <div className="animate-spin rounded-full h-8 w-8 border-b-2 border-primary"></div>
      </div>
    )
  }

  return (
    <>
      <AppLayout>{/* AppLayout contains the SidebarProvider and Outlet */}</AppLayout>
      {/* Every note-creation path waits on this one prompt (stores/unlockStore) */}
      <UnlockPrompt />
      <PeoplePrompt />
      <OldKeyPrompt />
    </>
  )
}
