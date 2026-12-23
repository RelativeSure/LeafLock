import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest'
import { safeRedirectToLogin } from '@/lib/navigation'
import { useAuthStore } from '@/stores/authStore'
import { ApiClient, ApiError, isPageUnloadAbort, isPublicEndpoint } from '../apiClient'

vi.mock('@/lib/navigation', () => ({
  safeRedirectToLogin: vi.fn(),
  isOnAuthRoute: vi.fn(() => false),
}))

const BASE = 'http://api.test/api/v1'

function jsonResponse(status: number, body: unknown): Response {
  return new Response(status === 204 ? null : JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json' },
  })
}

function signIn(token = 'tok-123') {
  useAuthStore.getState().setSession({
    token,
    user: { id: 'u1', email: 'a@b.c', isAdmin: false },
    expiresAt: new Date(Date.now() + 60_000).toISOString(),
  })
}

describe('ApiClient', () => {
  let fetchMock: ReturnType<typeof vi.fn>
  let client: ApiClient

  beforeEach(() => {
    localStorage.clear()
    useAuthStore.getState().clearSession()
    vi.mocked(safeRedirectToLogin).mockClear()
    fetchMock = vi.fn()
    vi.stubGlobal('fetch', fetchMock)
    client = new ApiClient(BASE, { retryDelay: 0 })
  })

  afterEach(() => {
    vi.unstubAllGlobals()
  })

  const headersOf = (call: number) => fetchMock.mock.calls[call][1].headers as Headers

  it('sends the session token as a Bearer header', async () => {
    signIn('tok-abc')
    fetchMock.mockResolvedValueOnce(jsonResponse(200, { notes: [] }))

    await client.get('/notes')

    expect(fetchMock).toHaveBeenCalledWith(`${BASE}/notes`, expect.anything())
    expect(headersOf(0).get('Authorization')).toBe('Bearer tok-abc')
    expect(headersOf(0).get('Content-Type')).toBe('application/json')
  })

  it('sends no Authorization header when signed out', async () => {
    fetchMock.mockResolvedValueOnce(jsonResponse(200, { enabled: true }))

    await client.get('/auth/registration')

    expect(headersOf(0).has('Authorization')).toBe(false)
  })

  it('omits an expired token', async () => {
    useAuthStore.getState().setSession({
      token: 'old',
      user: { id: 'u1', email: 'a@b.c', isAdmin: false },
      expiresAt: new Date(Date.now() - 1000).toISOString(),
    })
    fetchMock.mockResolvedValueOnce(jsonResponse(200, {}))

    await client.get('/notes')

    expect(headersOf(0).has('Authorization')).toBe(false)
  })

  it('does not set Content-Type for FormData bodies', async () => {
    signIn()
    fetchMock.mockResolvedValueOnce(jsonResponse(200, {}))

    await client.request('/notes/1/attachments', { method: 'POST', body: new FormData() })

    expect(headersOf(0).has('Content-Type')).toBe(false)
  })

  it('clears the session and redirects on a 401 from a protected endpoint', async () => {
    signIn()
    fetchMock.mockResolvedValueOnce(jsonResponse(401, { error: 'Invalid or expired session' }))

    await expect(client.get('/notes')).rejects.toMatchObject({
      status: 401,
      code: 'SESSION_EXPIRED',
    })
    expect(useAuthStore.getState().token).toBeNull()
    expect(safeRedirectToLogin).toHaveBeenCalled()
  })

  it('keeps the session on a 401 from login (bad credentials)', async () => {
    signIn()
    fetchMock.mockResolvedValueOnce(
      jsonResponse(401, { error: 'Invalid credentials', code: 'INVALID_CREDENTIALS' })
    )

    const error = await client.post('/auth/login', {}).catch((e: unknown) => e)

    expect(error).toBeInstanceOf(ApiError)
    expect(error).toMatchObject({ status: 401, code: 'INVALID_CREDENTIALS' })
    expect(useAuthStore.getState().token).toBe('tok-123')
    expect(safeRedirectToLogin).not.toHaveBeenCalled()
  })

  it.each(['/auth/mfa/enable', '/auth/mfa/backup-codes/regenerate'])(
    'keeps the session on a 401 from %s (wrong password)',
    async (endpoint) => {
      signIn()
      fetchMock.mockResolvedValueOnce(
        jsonResponse(401, { error: 'invalid password', code: 'INVALID_CREDENTIALS' })
      )

      await expect(client.post(endpoint, {})).rejects.toMatchObject({
        status: 401,
        code: 'INVALID_CREDENTIALS',
      })
      expect(useAuthStore.getState().token).toBe('tok-123')
      expect(safeRedirectToLogin).not.toHaveBeenCalled()
    }
  )

  it.each(['/auth/mfa/enable', '/auth/mfa/backup-codes/regenerate'])(
    'signs out on a 401 from %s when the session has ended',
    async (endpoint) => {
      signIn()
      fetchMock.mockResolvedValueOnce(
        jsonResponse(401, { error: 'Invalid or expired session', code: 'INVALID_TOKEN' })
      )

      await expect(client.post(endpoint, {})).rejects.toMatchObject({ code: 'SESSION_EXPIRED' })
      expect(useAuthStore.getState().token).toBeNull()
      expect(safeRedirectToLogin).toHaveBeenCalled()
    }
  )

  it('shares one in-flight request between identical GETs', async () => {
    let resolve: (r: Response) => void = () => undefined
    fetchMock.mockReturnValueOnce(new Promise<Response>((r) => (resolve = r)))

    const a = client.get('/notes')
    const b = client.get('/notes')
    resolve(jsonResponse(200, { notes: [1] }))

    await expect(Promise.all([a, b])).resolves.toEqual([{ notes: [1] }, { notes: [1] }])
    expect(fetchMock).toHaveBeenCalledTimes(1)
  })

  it('never deduplicates requests with a different method on the same path', async () => {
    fetchMock
      .mockResolvedValueOnce(jsonResponse(200, { note: {} }))
      .mockResolvedValueOnce(jsonResponse(200, { message: 'deleted' }))
      .mockResolvedValueOnce(jsonResponse(200, { message: 'deleted' }))

    await Promise.all([
      client.get('/notes/1'),
      client.delete('/notes/1'),
      client.delete('/notes/1'),
    ])

    expect(fetchMock).toHaveBeenCalledTimes(3)
    expect(fetchMock.mock.calls.map((call) => call[1].method)).toEqual(['GET', 'DELETE', 'DELETE'])
  })

  it('retries GETs on 5xx but not writes', async () => {
    fetchMock
      .mockResolvedValueOnce(jsonResponse(503, { error: 'busy' }))
      .mockResolvedValueOnce(jsonResponse(200, { ok: true }))

    await expect(client.get('/notes')).resolves.toEqual({ ok: true })
    expect(fetchMock).toHaveBeenCalledTimes(2)

    fetchMock.mockReset()
    fetchMock.mockResolvedValueOnce(jsonResponse(503, { error: 'busy' }))
    await expect(client.post('/notes', {})).rejects.toMatchObject({ status: 503 })
    expect(fetchMock).toHaveBeenCalledTimes(1)
  })

  it('wraps network failures in an ApiError', async () => {
    fetchMock.mockRejectedValue(new TypeError('boom'))

    await expect(client.post('/notes', {})).rejects.toMatchObject({ code: 'NETWORK_ERROR' })
  })

  // #904: the body can fail after the headers arrived (status 200, then
  // ERR_ABORTED); it used to escape as a raw TypeError
  const bodyFails = (error: Error) =>
    ({
      ok: true,
      status: 200,
      headers: new Headers({ 'content-type': 'application/json' }),
      json: () => Promise.reject(error),
      text: () => Promise.reject(error),
    }) as unknown as Response

  it('retries a GET whose body fails to arrive', async () => {
    fetchMock
      .mockResolvedValueOnce(bodyFails(new TypeError('Failed to fetch')))
      .mockResolvedValueOnce(jsonResponse(200, { notes: [] }))

    await expect(client.get('/notes')).resolves.toEqual({ notes: [] })
    expect(fetchMock).toHaveBeenCalledTimes(2)
  })

  it('wraps a failed body on a write as a network error, without retrying', async () => {
    fetchMock.mockResolvedValueOnce(bodyFails(new TypeError('Failed to fetch')))

    await expect(client.post('/notes', {})).rejects.toMatchObject({ code: 'NETWORK_ERROR' })
    expect(fetchMock).toHaveBeenCalledTimes(1)
  })

  it('reports malformed JSON as an invalid response, not a network error', async () => {
    fetchMock.mockResolvedValueOnce(bodyFails(new SyntaxError('Unexpected token')))

    await expect(client.get('/notes')).rejects.toMatchObject({
      code: 'INVALID_RESPONSE',
      status: 200,
    })
    expect(fetchMock).toHaveBeenCalledTimes(1)
  })

  it('reports a request cut off by page unload as PAGE_UNLOAD, without retrying', async () => {
    window.dispatchEvent(new Event('pagehide'))
    try {
      fetchMock.mockResolvedValueOnce(bodyFails(new TypeError('Failed to fetch')))
      const error = await client.get('/notes').catch((e: unknown) => e)
      expect(error).toMatchObject({ code: 'PAGE_UNLOAD' })
      expect(isPageUnloadAbort(error)).toBe(true)
      expect(fetchMock).toHaveBeenCalledTimes(1)
    } finally {
      window.dispatchEvent(new Event('pageshow'))
    }

    fetchMock.mockRejectedValueOnce(new TypeError('boom'))
    await expect(client.post('/notes', {})).rejects.toMatchObject({ code: 'NETWORK_ERROR' })
  })

  it('returns null for 204 responses', async () => {
    fetchMock.mockResolvedValueOnce(jsonResponse(204, null))

    await expect(client.delete('/notes/1')).resolves.toBeNull()
  })

  it('uses the error field of the response body as the message', async () => {
    fetchMock.mockResolvedValueOnce(jsonResponse(404, { error: 'Note not found' }))

    await expect(client.post('/notes/1/restore')).rejects.toThrow('Note not found')
  })

  it('classifies public auth endpoints', () => {
    expect(isPublicEndpoint('/auth/login')).toBe(true)
    expect(isPublicEndpoint('/auth/password/reset-confirm')).toBe(true)
    expect(isPublicEndpoint('/auth/logout')).toBe(false)
    expect(isPublicEndpoint('/auth/mfa/disable')).toBe(false)
    expect(isPublicEndpoint('/notes')).toBe(false)
  })
})
