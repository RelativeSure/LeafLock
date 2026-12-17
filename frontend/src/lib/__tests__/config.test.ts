import { afterEach, describe, expect, test, vi } from 'vitest'

async function loadConfig() {
  vi.resetModules()
  return (await import('../config')).config
}

describe('config.apiUrl', () => {
  afterEach(() => {
    vi.unstubAllEnvs()
  })

  // #894: the published image was built with http://localhost:8080, which
  // sent every call to the visitor's own machine
  test('defaults to the page origin plus /api/v1, which Caddy proxies', async () => {
    vi.stubEnv('VITE_API_URL', '')
    expect((await loadConfig()).apiUrl).toBe(`${window.location.origin}/api/v1`)
  })

  test('uses VITE_API_URL from the build when set', async () => {
    vi.stubEnv('VITE_API_URL', 'https://api.example.test/api/v1')
    expect((await loadConfig()).apiUrl).toBe('https://api.example.test/api/v1')
  })

  test('keeps a relative VITE_API_URL as given', async () => {
    vi.stubEnv('VITE_API_URL', '/api/v1')
    expect((await loadConfig()).apiUrl).toBe('/api/v1')
  })
})
