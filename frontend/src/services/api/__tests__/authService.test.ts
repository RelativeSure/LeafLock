import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest'
import { useAuthStore } from '@/stores/authStore'
import { deriveKey, getStoredKey, getStoredSalt, setStoredPrivateKey } from '@/lib/encryption-utils'
import { ApiError } from '../apiClient'
import { authService, authErrorMessage } from '../authService'

vi.mock('@/lib/navigation', () => ({
  safeRedirectToLogin: vi.fn(),
  isOnAuthRoute: vi.fn(() => false),
}))

vi.mock('@/lib/encryption-utils', () => {
  const store = new Map<string, string>()
  return {
    ENCRYPTION_SALT_STORAGE_KEY: 'encryptionSalt',
    deriveKey: vi.fn(async (password: string, salt: string) => `key(${password},${salt})`),
    setStoredSalt: vi.fn(async (salt: string) => {
      store.set('salt', salt)
    }),
    getStoredSalt: vi.fn(() => store.get('salt') ?? null),
    setStoredKey: vi.fn((key: string | null) => {
      if (key) store.set('key', key)
      else store.delete('key')
    }),
    getStoredKey: vi.fn(() => store.get('key') ?? null),
    createAccountKey: vi.fn(async (passwordKey: string) => ({
      accountKey: 'new-account-key',
      accountKeyEncrypted: `wrapped-by-${passwordKey}`,
    })),
    openAccountKey: vi.fn(
      async (encrypted: string, passwordKey: string) => `opened(${encrypted},${passwordKey})`
    ),
    createKeyPair: vi.fn(async (accountKey: string) => ({
      publicKey: 'new-pub',
      privateKeyEncrypted: `private-by-${accountKey}`,
    })),
    setStoredPrivateKey: vi.fn(),
    __reset: () => store.clear(),
  }
})

const json = (status: number, body: unknown) =>
  new Response(JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json' },
  })

const loginBody = {
  token: 'session-token',
  user_id: 'user-1',
  workspace_id: 'ws-1',
  is_admin: true,
  expires_at: new Date(Date.now() + 86_400_000).toISOString(),
  encryption_salt: 'c2FsdA==',
  encryption_version: 1,
}

const storedKey = {
  account_key_encrypted: 'wrapped',
  public_key: 'pub',
  private_key_encrypted: 'private',
}

describe('authService', () => {
  let fetchMock: ReturnType<typeof vi.fn>

  const call = (index: number) => {
    const [url, init] = fetchMock.mock.calls[index]
    return {
      url: String(url),
      method: init.method,
      body: init.body ? JSON.parse(init.body) : undefined,
      auth: (init.headers as Headers).get('Authorization'),
    }
  }

  beforeEach(async () => {
    localStorage.clear()
    const utils = (await import('@/lib/encryption-utils')) as unknown as { __reset: () => void }
    utils.__reset()
    useAuthStore.getState().clearSession()
    vi.mocked(deriveKey).mockClear()
    fetchMock = vi.fn()
    vi.stubGlobal('fetch', fetchMock)
  })

  afterEach(() => {
    vi.unstubAllGlobals()
  })

  describe('login', () => {
    it('stores the session and the account key opened with the password', async () => {
      fetchMock
        .mockResolvedValueOnce(json(200, loginBody))
        .mockResolvedValueOnce(json(200, storedKey))
        .mockResolvedValueOnce(json(200, { email: 'me@x.io', display_name: 'Me' }))

      const result = await authService.login('me@x.io', 'Secret-Password-1')

      expect(result).toEqual({ status: 'authenticated' })
      expect(call(0)).toMatchObject({
        method: 'POST',
        body: { email: 'me@x.io', password: 'Secret-Password-1' },
      })
      expect(call(0).url).toMatch(/\/auth\/login$/)
      expect(deriveKey).toHaveBeenCalledWith('Secret-Password-1', 'c2FsdA==')
      expect(getStoredSalt()).toBe('c2FsdA==')
      expect(call(1)).toMatchObject({ method: 'GET', auth: 'Bearer session-token' })
      expect(call(1).url).toMatch(/\/account\/keys$/)
      expect(getStoredKey()).toBe('opened(wrapped,key(Secret-Password-1,c2FsdA==))')

      const state = useAuthStore.getState()
      expect(state.token).toBe('session-token')
      expect(state.isAuthenticated).toBe(true)
      expect(state.isAdmin).toBe(true)
      expect(state.user).toMatchObject({ id: 'user-1', email: 'me@x.io', workspaceId: 'ws-1' })
    })

    it('holds the MFA session without signing in when a code is required', async () => {
      fetchMock.mockResolvedValueOnce(
        json(200, {
          mfa_required: true,
          session_token: 'mfa-session',
          user_id: 'user-1',
          encryption_salt: 'c2FsdA==',
        })
      )

      const result = await authService.login('me@x.io', 'Secret-Password-1')

      expect(result).toEqual({ status: 'mfa_required' })
      const state = useAuthStore.getState()
      expect(state.token).toBeNull()
      expect(state.pendingMfa).toMatchObject({ sessionToken: 'mfa-session', email: 'me@x.io' })
      expect(getStoredKey()).toBeNull()
    })

    it('completes an MFA login with the session token and stores the key', async () => {
      fetchMock
        .mockResolvedValueOnce(
          json(200, {
            mfa_required: true,
            session_token: 'mfa-session',
            user_id: 'user-1',
            encryption_salt: 'c2FsdA==',
          })
        )
        .mockResolvedValueOnce(json(200, loginBody))
        .mockResolvedValueOnce(json(200, storedKey))
        .mockResolvedValueOnce(json(200, {}))

      await authService.login('me@x.io', 'pw')
      await authService.verifyMFA('123456')

      expect(call(1).url).toMatch(/\/auth\/mfa\/verify$/)
      expect(call(1).body).toEqual({ session_token: 'mfa-session', code: '123456' })
      expect(useAuthStore.getState().token).toBe('session-token')
      expect(useAuthStore.getState().pendingMfa).toBeNull()
      expect(getStoredKey()).toBe('opened(wrapped,key(pw,c2FsdA==))')
    })

    it('creates the account key at the first login', async () => {
      fetchMock
        .mockResolvedValueOnce(json(200, loginBody))
        .mockResolvedValueOnce(json(200, { account_key_encrypted: null }))
        .mockResolvedValueOnce(json(201, {}))
        .mockResolvedValueOnce(json(201, {}))
        .mockResolvedValueOnce(json(200, {}))

      await authService.login('me@x.io', 'pw')

      expect(call(2)).toMatchObject({
        method: 'PUT',
        auth: 'Bearer session-token',
        body: { account_key_encrypted: 'wrapped-by-key(pw,c2FsdA==)' },
      })
      expect(call(3).url).toMatch(/\/account\/key-pair$/)
      expect(call(3)).toMatchObject({
        method: 'PUT',
        auth: 'Bearer session-token',
        body: { public_key: 'new-pub', private_key_encrypted: 'private-by-new-account-key' },
      })
      expect(setStoredPrivateKey).toHaveBeenLastCalledWith('private-by-new-account-key')
      expect(getStoredKey()).toBe('new-account-key')
    })

    it('unlocks without a sharing key when making one fails', async () => {
      vi.spyOn(console, 'error').mockImplementation(() => undefined)
      vi.mocked(setStoredPrivateKey).mockClear()
      fetchMock
        .mockResolvedValueOnce(json(200, { account_key_encrypted: 'wrapped' }))
        .mockResolvedValueOnce(json(400, { error: 'nope' }))

      await expect(authService.unlockAccountKey('pk')).resolves.toBe('opened(wrapped,pk)')
      expect(setStoredPrivateKey).not.toHaveBeenCalled()
    })

    it('uses the sharing key another device made at the same moment', async () => {
      fetchMock
        .mockResolvedValueOnce(json(200, { account_key_encrypted: 'wrapped' }))
        .mockResolvedValueOnce(json(409, { error: 'exists' }))
        .mockResolvedValueOnce(json(200, storedKey))

      await authService.unlockAccountKey('pk')
      expect(setStoredPrivateKey).toHaveBeenLastCalledWith('private')
    })

    it('uses the key another device created at the same moment', async () => {
      fetchMock
        .mockResolvedValueOnce(json(200, loginBody))
        .mockResolvedValueOnce(json(200, { account_key_encrypted: null }))
        .mockResolvedValueOnce(json(409, { error: 'Account key already set' }))
        .mockResolvedValueOnce(json(200, storedKey))
        .mockResolvedValueOnce(json(200, {}))

      await authService.login('me@x.io', 'pw')

      expect(getStoredKey()).toBe('opened(wrapped,key(pw,c2FsdA==))')
    })

    it('signs in locked when the account key request fails', async () => {
      fetchMock
        .mockResolvedValueOnce(json(200, loginBody))
        .mockResolvedValueOnce(json(400, { error: 'nope' }))
        .mockResolvedValueOnce(json(200, {}))

      await expect(authService.login('me@x.io', 'pw')).resolves.toEqual({
        status: 'authenticated',
      })

      expect(useAuthStore.getState().isAuthenticated).toBe(true)
      expect(getStoredKey()).toBeNull()
    })

    // Unlocking doesn't check the password with the server, so a key created
    // here could be encrypted with a mistyped one
    it('never creates an account key when unlocking', async () => {
      fetchMock.mockResolvedValueOnce(json(200, { account_key_encrypted: null }))

      await expect(authService.unlockAccountKey('password-key')).rejects.toThrow(/sign in again/i)
      expect(fetchMock).toHaveBeenCalledTimes(1)
    })

    it('rejects verifyMFA without a pending login', async () => {
      await expect(authService.verifyMFA('123456')).rejects.toThrow(/expired/)
      expect(fetchMock).not.toHaveBeenCalled()
    })

    it('surfaces bad credentials without touching the session', async () => {
      fetchMock.mockResolvedValueOnce(
        json(401, { error: 'Invalid credentials', code: 'INVALID_CREDENTIALS' })
      )

      const error = await authService.login('me@x.io', 'nope').catch((e: unknown) => e)

      expect(authErrorMessage(error)).toBe('Invalid email or password.')
      expect(useAuthStore.getState().isAuthenticated).toBe(false)
    })
  })

  it('logout revokes the token on the server and clears token and key', async () => {
    fetchMock
      .mockResolvedValueOnce(json(200, loginBody))
      .mockResolvedValueOnce(json(200, storedKey))
      .mockResolvedValueOnce(json(200, {}))
      .mockResolvedValueOnce(json(200, { message: 'Logged out successfully' }))
    await authService.login('me@x.io', 'pw')

    await authService.logout()

    expect(call(3)).toMatchObject({ method: 'POST', auth: 'Bearer session-token' })
    expect(call(3).url).toMatch(/\/auth\/logout$/)
    expect(useAuthStore.getState().token).toBeNull()
    expect(getStoredKey()).toBeNull()
  })

  it('logout clears local state even when the server call fails', async () => {
    fetchMock
      .mockResolvedValueOnce(json(200, loginBody))
      .mockResolvedValueOnce(json(200, storedKey))
      .mockResolvedValueOnce(json(200, {}))
    await authService.login('me@x.io', 'pw')
    fetchMock.mockRejectedValueOnce(new TypeError('offline'))

    await authService.logout()

    expect(useAuthStore.getState().isAuthenticated).toBe(false)
  })

  it('register sends email and password and returns the server message', async () => {
    fetchMock.mockResolvedValueOnce(json(202, { message: 'Registration request accepted.' }))

    await expect(authService.register('new@x.io', 'Secret-Password-1')).resolves.toEqual({
      message: 'Registration request accepted.',
    })
    expect(call(0).body).toEqual({ email: 'new@x.io', password: 'Secret-Password-1' })
  })

  it('reads registration status', async () => {
    fetchMock.mockResolvedValueOnce(json(200, { enabled: false }))

    await expect(authService.isRegistrationEnabled()).resolves.toBe(false)
    expect(call(0).url).toMatch(/\/auth\/registration$/)
  })

  it('requests a password reset at /auth/password/reset-request', async () => {
    fetchMock.mockResolvedValueOnce(json(200, { message: 'sent' }))

    await expect(authService.requestPasswordReset('me@x.io')).resolves.toBe('sent')
    expect(call(0).url).toMatch(/\/auth\/password\/reset-request$/)
  })

  it('confirms a password reset with token and new_password', async () => {
    fetchMock.mockResolvedValueOnce(json(200, { message: 'ok' }))

    await authService.confirmPasswordReset('t0k', 'Secret-Password-1')

    expect(call(0).body).toEqual({ token: 't0k', new_password: 'Secret-Password-1' })
  })

  it('verifyResetToken returns false for an invalid token', async () => {
    fetchMock.mockResolvedValueOnce(json(400, { valid: false, error: 'expired' }))

    await expect(authService.verifyResetToken('bad')).resolves.toBe(false)
  })

  describe('MFA management', () => {
    it('maps MFA status', async () => {
      fetchMock.mockResolvedValueOnce(json(200, { mfa_enabled: true, backup_codes_remaining: 7 }))

      await expect(authService.getMFAStatus()).resolves.toEqual({
        enabled: true,
        backupCodesRemaining: 7,
      })
    })

    it('starts setup at /auth/mfa/setup', async () => {
      fetchMock.mockResolvedValueOnce(
        json(200, { secret: 'ABC', qr_code_url: 'otpauth://totp/LeafLock:me' })
      )

      await expect(authService.beginMFASetup()).resolves.toEqual({
        secret: 'ABC',
        otpauthUrl: 'otpauth://totp/LeafLock:me',
      })
      expect(call(0)).toMatchObject({ method: 'POST' })
      expect(call(0).url).toMatch(/\/auth\/mfa\/setup$/)
    })

    it('enables MFA with secret, code and password and returns backup codes', async () => {
      fetchMock.mockResolvedValueOnce(json(200, { backup_codes: ['AAAA-BBBB-CCCC'] }))

      await expect(authService.enableMFA('ABC', '123456', 'pw')).resolves.toEqual([
        'AAAA-BBBB-CCCC',
      ])
      expect(call(0).body).toEqual({ secret: 'ABC', code: '123456', password: 'pw' })
    })

    it('regenerates backup codes with the password', async () => {
      fetchMock.mockResolvedValueOnce(json(200, { backup_codes: ['X'] }))

      await expect(authService.regenerateBackupCodes('pw')).resolves.toEqual(['X'])
      expect(call(0).url).toMatch(/\/auth\/mfa\/backup-codes\/regenerate$/)
      expect(call(0).body).toEqual({ password: 'pw' })
    })
  })

  describe('authErrorMessage', () => {
    it.each([
      [new ApiError('locked', 403, 'ACCOUNT_LOCKED'), /locked/i],
      [new ApiError('slow down', 429), /too many attempts/i],
      [new ApiError('off', 403, 'REGISTRATION_DISABLED'), /disabled/i],
      [new ApiError('bad', 401, 'INVALID_MFA_CODE'), /verification code/i],
      [new ApiError('x', undefined, 'NETWORK_ERROR'), /cannot reach/i],
      [new ApiError('password too short', 400), /password too short/],
    ])('maps %o', (error, expected) => {
      expect(authErrorMessage(error)).toMatch(expected)
    })
  })
})
