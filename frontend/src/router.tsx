/**
 * Application Router
 *
 * TanStack Router configuration. Authentication state comes from
 * `stores/authStore`; the protected layout's `beforeLoad` guard sends signed-out
 * visitors to /login, and the auth pages send signed-in users to /.
 *
 * Route structure:
 * / (root) - Theme and encryption providers
 * ├── /login - Email/password sign-in with MFA step
 * ├── /register - Account creation (respects GET /auth/registration)
 * ├── /forgot - Request a password reset email
 * ├── /reset-password?token= - Set a new password from the reset email link
 * ├── /share/:token#secret - A shared note, open to anyone with the link
 * └── /_auth (protected layout)
 *     ├── / - Dashboard
 *     ├── /settings
 *     ├── /account - Redirects to /settings (kept for old links)
 *     └── /manage - Folders and tags
 */

import React from 'react'
import {
  Outlet,
  createRoute,
  createRouter,
  createRootRoute,
  redirect,
  type RouterHistory,
  useLocation,
  useNavigate,
  useSearch,
} from '@tanstack/react-router'

import { ThemeProvider, useTheme } from './context/ThemeContext'
import { Toaster } from './components/ui/sonner'
import { EncryptionProvider } from './lib/encryption-context'
import { hasValidSession } from './stores/authStore'
import { LoginForm } from './components/auth/login-form'
import { RegisterForm } from './components/auth/register-form'
import { ForgotPasswordForm } from './components/auth/forgot-password-form'
import { ResetPasswordForm } from './components/auth/reset-password-form'

import { SharedNotePage } from './components/share/shared-note-page'
import { ProtectedLayout } from './components/layout/protected-layout'
import { DashboardView } from './components/dashboard/dashboard-view'
import { SettingsPage } from './components/settings/settings-page-new'
import { FoldersTagsPage } from './components/management/folders-tags-page'

import { InteractiveGridPattern } from './components/ui/interactive-grid-pattern'

const ThemedToaster: React.FC = () => {
  const { resolvedTheme } = useTheme()
  return <Toaster theme={resolvedTheme} position="bottom-right" closeButton />
}

const RootLayout: React.FC = () => (
  <ThemeProvider>
    <EncryptionProvider>
      <div className="min-h-screen transition-all duration-300 ease-in-out">
        <Outlet />
      </div>
      <ThemedToaster />
    </EncryptionProvider>
  </ThemeProvider>
)

const rootRoute = createRootRoute({
  component: RootLayout,
})

const AuthLayout: React.FC<{ children: React.ReactNode }> = ({ children }) => (
  <div className="relative flex min-h-screen items-center justify-center overflow-hidden bg-background px-4 py-12">
    <InteractiveGridPattern width={50} height={50} className="absolute inset-0 opacity-30" />
    <div className="relative z-10 w-full max-w-md animate-in fade-in-0 zoom-in-95 duration-300">
      {children}
    </div>
  </div>
)

/** Auth pages are pointless with a live session; go straight to the app. */
const redirectIfSignedIn = () => {
  if (hasValidSession()) {
    throw redirect({ to: '/' })
  }
}

const LoginPage: React.FC = () => {
  const navigate = useNavigate()
  return (
    <AuthLayout>
      <LoginForm
        onSuccess={() => navigate({ to: '/' })}
        onRegister={() => navigate({ to: '/register' })}
        onForgotPassword={() => navigate({ to: '/forgot' })}
      />
    </AuthLayout>
  )
}

const RegisterPage: React.FC = () => {
  const navigate = useNavigate()
  return (
    <AuthLayout>
      <RegisterForm
        onSuccess={() => navigate({ to: '/' })}
        onLogin={() => navigate({ to: '/login' })}
      />
    </AuthLayout>
  )
}

const ForgotPage: React.FC = () => {
  const navigate = useNavigate()
  return (
    <AuthLayout>
      <ForgotPasswordForm onBack={() => navigate({ to: '/login' })} />
    </AuthLayout>
  )
}

const loginRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: 'login',
  beforeLoad: redirectIfSignedIn,
  component: LoginPage,
})

const registerRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: 'register',
  beforeLoad: redirectIfSignedIn,
  component: RegisterPage,
})

const forgotRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: 'forgot',
  component: ForgotPage,
})

const resetPasswordRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: 'reset-password',
  component: function ResetPasswordPage() {
    const navigate = useNavigate()
    const search = useSearch({ strict: false }) as { token?: unknown }
    const token = typeof search.token === 'string' ? search.token : ''
    return (
      <AuthLayout>
        <ResetPasswordForm token={token} onDone={() => navigate({ to: '/login' })} />
      </AuthLayout>
    )
  },
})

const shareRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: 'share/$token',
  component: function ShareRoute() {
    const { token } = shareRoute.useParams()
    const secret = useLocation({ select: (location) => location.hash })
    // A new key per link, so opening another one starts over
    return <SharedNotePage key={`${token}#${secret}`} token={token} secret={secret} />
  },
})

// Protected routes structure
const protectedLayoutRoute = createRoute({
  getParentRoute: () => rootRoute,
  id: '_auth',
  beforeLoad: () => {
    if (!hasValidSession()) {
      throw redirect({ to: '/login' })
    }
  },
  component: ProtectedLayout,
})

const dashboardRoute = createRoute({
  getParentRoute: () => protectedLayoutRoute,
  path: '/',
  component: DashboardView,
})

const settingsRoute = createRoute({
  getParentRoute: () => protectedLayoutRoute,
  path: 'settings',
  component: SettingsPage,
})

// The old Account page duplicated Settings; keep its links working
const accountRoute = createRoute({
  getParentRoute: () => protectedLayoutRoute,
  path: 'account',
  beforeLoad: ({ search }) => {
    const { tab } = search as { tab?: string }
    throw redirect({ to: '/settings', search: tab ? { tab } : {}, replace: true })
  },
})

const manageRoute = createRoute({
  getParentRoute: () => protectedLayoutRoute,
  path: 'manage',
  component: FoldersTagsPage,
})

const routeTree = rootRoute.addChildren([
  loginRoute,
  registerRoute,
  forgotRoute,
  resetPasswordRoute,
  shareRoute,
  protectedLayoutRoute.addChildren([dashboardRoute, settingsRoute, accountRoute, manageRoute]),
])

/** Builds the app's router. Tests pass a memory history; the app uses the browser's. */
export const createAppRouter = (history?: RouterHistory) => createRouter({ routeTree, history })

export const router = createAppRouter()

declare module '@tanstack/react-router' {
  interface Register {
    router: typeof router
  }
}
