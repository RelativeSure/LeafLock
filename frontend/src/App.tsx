/**
 * Root component: theme and encryption providers around the router, which is
 * loaded lazily to avoid an import cycle. Auth state is in `stores/authStore`.
 */
import React from 'react'
import { RouterProvider } from '@tanstack/react-router'
import { ThemeProvider } from './context/ThemeContext'
import { EncryptionProvider } from './lib/encryption-context'
import type { router as AppRouter } from './router'

type RouterInstance = typeof AppRouter

let routerInstance: RouterInstance | null = null

const App: React.FC = () => {
  const [router, setRouter] = React.useState<RouterInstance | null>(routerInstance)

  React.useEffect(() => {
    // Already loaded: the state started with it
    if (routerInstance) return
    // Dynamically import the router to break circular dependencies
    import('./router').then((module) => {
      routerInstance = module.router
      setRouter(routerInstance)
    })
  }, [])

  if (!router) {
    return (
      <div className="min-h-screen flex items-center justify-center">
        <div
          className="animate-spin rounded-full h-12 w-12 border-b-2 border-primary"
          role="status"
          aria-label="Loading"
        ></div>
      </div>
    )
  }

  return (
    <ThemeProvider>
      <EncryptionProvider>
        <RouterProvider router={router} />
      </EncryptionProvider>
    </ThemeProvider>
  )
}

export default App
