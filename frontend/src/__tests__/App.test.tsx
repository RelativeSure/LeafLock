import React from 'react'
import { describe, it, expect, vi } from 'vitest'
import { render, screen, waitFor } from '@testing-library/react'

vi.mock('../router', () => ({
  router: {
    state: { location: { pathname: '/' } },
    subscribe: vi.fn(() => () => undefined),
  },
}))

vi.mock('@tanstack/react-router', async () => {
  const actual =
    await vi.importActual<typeof import('@tanstack/react-router')>('@tanstack/react-router')
  return {
    ...actual,
    RouterProvider: ({ router }: { router: unknown }) => (
      <div data-testid="router-provider">Router: {router ? 'loaded' : 'loading'}</div>
    ),
  }
})

vi.mock('../context/ThemeContext', () => ({
  ThemeProvider: ({ children }: { children: React.ReactNode }) => (
    <div data-testid="theme-provider">{children}</div>
  ),
}))

vi.mock('../lib/encryption-context', () => ({
  EncryptionProvider: ({ children }: { children: React.ReactNode }) => (
    <div data-testid="encryption-provider">{children}</div>
  ),
}))

import App from '../App'

describe('App', () => {
  it('renders the router inside the theme and encryption providers', async () => {
    render(<App />)

    await waitFor(() => {
      expect(screen.getByTestId('router-provider')).toHaveTextContent('Router: loaded')
    })
    const theme = screen.getByTestId('theme-provider')
    const encryption = screen.getByTestId('encryption-provider')
    expect(theme).toContainElement(encryption)
    expect(encryption).toContainElement(screen.getByTestId('router-provider'))
  })

  it('reuses the loaded router on remount', async () => {
    const { unmount } = render(<App />)
    await screen.findByTestId('router-provider')
    unmount()

    render(<App />)
    expect(screen.getByTestId('router-provider')).toBeInTheDocument()
  })
})
