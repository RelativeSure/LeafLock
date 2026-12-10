/**
 * App Component - Root Application Wrapper
 *
 * @description
 * Provides the theme and encryption providers and lazy-loads the router.
 * Authentication state lives in `stores/authStore` (persisted to localStorage).
 *
 * @architecture
 * - Lazy loads router to prevent circular dependencies during build
 * - ThemeProvider: light/dark theme switching
 * - EncryptionProvider: client-side encryption keys and operations
 * - RouterProvider: routing and navigation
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
    if (routerInstance) {
      setRouter(routerInstance)
      return
    }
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
