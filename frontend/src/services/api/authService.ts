import { ApiClient, ApiError } from './apiClient'
import {
  ApiKey,
  CreateApiKeyRequest,
  RegisterResponse,
  MFAStatusResponse,
  MFASetupResponse,
} from './types'
import { useAuthStore, type User } from '@/stores/authStore'
import {
  createAccountKey,
  deriveKey,
  getStoredSalt,
  openAccountKey,
  createKeyPair,
  setStoredKey,
  setStoredPrivateKey,
  setStoredSalt,
} from '@/lib/encryption-utils'
import { logger } from '@/lib/logger'

/** Body of a successful `POST /auth/login` or `POST /auth/mfa/verify`. */
export interface AuthSuccessResponse {
  token: string
  user_id: string
  workspace_id?: string
  is_admin: boolean
  expires_at: string
  encryption_salt?: string
  encryption_version?: number
}

/** Body of `POST /auth/login` when the account has MFA enabled and no code was sent. */
export interface MfaRequiredResponse {
  mfa_required: true
  session_token: string
  user_id: string
  encryption_salt?: string
}

export type LoginResult = { status: 'authenticated' } | { status: 'mfa_required' }

export interface AccountActivityEntry {
  id: string
  action: string
  resource_type: string | null
  created_at: string
}

export interface AccountActivityPage {
  logs: AccountActivityEntry[]
  total: number
  has_more: boolean
}

interface AccountKeysResponse {
  account_key_encrypted: string | null
  public_key?: string | null
  private_key_encrypted?: string | null
}

interface ProfileResponse {
  email?: string
  display_name?: string | null
}

/** User-facing message for a failed login, registration or MFA request. */
export function authErrorMessage(error: unknown, fallback = 'Something went wrong'): string {
  if (error instanceof ApiError) {
    if (error.code === 'NETWORK_ERROR') return 'Cannot reach the server. Please try again.'
    if (error.status === 429) return 'Too many attempts. Please wait a few minutes and try again.'
    if (error.code === 'REGISTRATION_DISABLED') return 'Registration is currently disabled.'
    if (error.code === 'ACCOUNT_LOCKED' || (error.status === 403 && /lock/i.test(error.message))) {
      return 'Account locked after too many failed attempts. Try again in 15 minutes.'
    }
    if (error.code === 'INVALID_MFA_CODE') return 'Invalid verification code.'
    if (error.code === 'MFA_ALREADY_ENABLED') return 'Two-factor sign-in is already on.'
    if (error.code === 'EXPIRED_TOKEN') return 'Your sign-in session expired. Please log in again.'
    if (error.status === 401) return 'Invalid email or password.'
    return error.message || fallback
  }
  return error instanceof Error && error.message ? error.message : fallback
}

function isMfaRequired(
  response: AuthSuccessResponse | MfaRequiredResponse
): response is MfaRequiredResponse {
  return (response as MfaRequiredResponse).mfa_required === true
}

class AuthService extends ApiClient {
  /**
   * Log in with email and password. On success the session is stored and the
   * account key is decrypted with a key derived from the password and
   * `encryption_salt`, so notes unlock without asking for the password again.
   */
  async login(email: string, password: string): Promise<LoginResult> {
    const response = await this.post<AuthSuccessResponse | MfaRequiredResponse>('/auth/login', {
      email,
      password,
    })

    const salt = response.encryption_salt ?? null
    const passwordKey = salt ? await this.deriveAndStoreSalt(password, salt) : null

    if (isMfaRequired(response)) {
      useAuthStore.getState().setPendingMfa({
        sessionToken: response.session_token,
        userId: response.user_id,
        email,
        passwordKey,
        encryptionSalt: salt,
      })
      return { status: 'mfa_required' }
    }

    await this.completeLogin(response, email, passwordKey)
    return { status: 'authenticated' }
  }

  /** Second login step for MFA accounts. Accepts a TOTP code or a backup code. */
  async verifyMFA(code: string): Promise<void> {
    const pending = useAuthStore.getState().pendingMfa
    if (!pending) {
      throw new Error('Your sign-in session expired. Please log in again.')
    }

    const response = await this.post<AuthSuccessResponse>('/auth/mfa/verify', {
      session_token: pending.sessionToken,
      code,
    })
    await this.completeLogin(response, pending.email, pending.passwordKey)
  }

  cancelMFA(): void {
    useAuthStore.getState().setPendingMfa(null)
  }

  /** Revoke the session on the server, then clear the token and stored key locally. */
  async logout(): Promise<void> {
    try {
      if (useAuthStore.getState().token) {
        await this.post('/auth/logout')
      }
    } catch {
      // The session is cleared locally whether or not the server call succeeds.
    } finally {
      useAuthStore.getState().clearSession()
    }
  }

  /** Registration never returns a token (202 for every email); log in afterwards. */
  async register(email: string, password: string): Promise<RegisterResponse> {
    const response = await this.post<{ message?: string }>('/auth/register', { email, password })
    return {
      message:
        response?.message ??
        'Registration request accepted. If this email is eligible, you can now sign in.',
    }
  }

  async isRegistrationEnabled(): Promise<boolean> {
    const response = await this.get<{ enabled: boolean }>('/auth/registration')
    return response.enabled
  }

  async requestPasswordReset(email: string): Promise<string> {
    const response = await this.post<{ message?: string }>('/auth/password/reset-request', {
      email,
    })
    return response?.message ?? 'If the email exists, a password reset link has been sent'
  }

  async verifyResetToken(token: string): Promise<boolean> {
    try {
      const response = await this.get<{ valid: boolean }>(
        `/auth/password/reset-verify?token=${encodeURIComponent(token)}`
      )
      return response.valid === true
    } catch {
      return false
    }
  }

  async confirmPasswordReset(token: string, newPassword: string): Promise<void> {
    await this.post('/auth/password/reset-confirm', { token, new_password: newPassword })
  }

  async getMFAStatus(): Promise<MFAStatusResponse> {
    const response = await this.get<{ mfa_enabled: boolean; backup_codes_remaining?: number }>(
      '/auth/mfa/status'
    )
    return {
      enabled: response.mfa_enabled === true,
      backupCodesRemaining: response.backup_codes_remaining ?? 0,
    }
  }

  async beginMFASetup(): Promise<MFASetupResponse> {
    const response = await this.post<{ secret: string; qr_code_url: string }>('/auth/mfa/setup')
    return { secret: response.secret, otpauthUrl: response.qr_code_url }
  }

  /** Returns the backup codes generated when MFA is enabled. */
  async enableMFA(secret: string, code: string, password: string): Promise<string[]> {
    const response = await this.post<{ backup_codes?: string[] }>('/auth/mfa/enable', {
      secret,
      code,
      password,
    })
    return response.backup_codes ?? []
  }

  async disableMFA(code: string): Promise<void> {
    await this.post('/auth/mfa/disable', { code })
  }

  async regenerateBackupCodes(password: string): Promise<string[]> {
    const response = await this.post<{ backup_codes?: string[] }>(
      '/auth/mfa/backup-codes/regenerate',
      { password }
    )
    return response.backup_codes ?? []
  }

  async getApiKeys(): Promise<ApiKey[]> {
    return (await this.get<{ api_keys?: ApiKey[] }>('/api-keys')).api_keys ?? []
  }

  /** Returns the key, which the server can't show again. A wrong password is a 403. */
  async createApiKey(body: CreateApiKeyRequest): Promise<string> {
    return (await this.post<{ key: string }>('/api-keys', body)).key
  }

  async revokeApiKey(id: string): Promise<void> {
    await this.delete(`/api-keys/${id}`)
  }

  private async deriveAndStoreSalt(password: string, salt: string): Promise<string | null> {
    try {
      await setStoredSalt(salt)
      return await deriveKey(password, getStoredSalt() ?? salt)
    } catch {
      // Login still succeeds; the unlock dialog can derive it later.
      return null
    }
  }

  /** Decrypts the account key with the password-derived key. A wrong password throws DecryptionError. */
  async unlockAccountKey(passwordKey: string): Promise<string> {
    const stored = await this.get<AccountKeysResponse>('/account/keys')
    if (!stored.account_key_encrypted) {
      // Only a login may create the key: here nothing has checked the password,
      // and a key encrypted with a mistyped one could never be opened again
      throw new Error('Sign out and sign in again to set up encryption')
    }
    const accountKey = await openAccountKey(stored.account_key_encrypted, passwordKey)
    const privateKey = await this.loadPrivateKey(stored, accountKey)
    if (privateKey) setStoredPrivateKey(privateKey)
    return accountKey
  }

  /** This user's public key, or null before their first sign-in made one. */
  async getPublicKey(): Promise<string | null> {
    return (await this.get<AccountKeysResponse>('/account/keys')).public_key ?? null
  }

  /**
   * The encrypted private key, made now if the account has none. Notes of the
   * user's own don't need it, so a failure is logged and unlocking goes on.
   */
  private async loadPrivateKey(
    stored: AccountKeysResponse,
    accountKey: string,
    headers?: Record<string, string>
  ): Promise<string | null> {
    if (stored.private_key_encrypted) return stored.private_key_encrypted
    try {
      const { publicKey, privateKeyEncrypted } = await createKeyPair(accountKey)
      try {
        await this.request('/account/key-pair', {
          method: 'PUT',
          headers,
          body: JSON.stringify({
            public_key: publicKey,
            private_key_encrypted: privateKeyEncrypted,
          }),
        })
        return privateKeyEncrypted
      } catch (error) {
        // Another tab or device made it first: use that one
        if (!(error instanceof ApiError && error.status === 409)) throw error
        const now = await this.request<AccountKeysResponse>('/account/keys', { headers })
        return now.private_key_encrypted ?? null
      }
    } catch (error) {
      logger.error('Failed to set up the sharing key:', error)
      return null
    }
  }

  /**
   * The account key after a login, created if this is the first one. Runs
   * before the session is stored, so the app never renders signed in but locked
   * in between; that is why it passes the token itself.
   */
  private async loadAccountKey(
    token: string,
    passwordKey: string
  ): Promise<{ accountKey: string; privateKey: string | null }> {
    const headers = { Authorization: `Bearer ${token}` }
    const load = () => this.request<AccountKeysResponse>('/account/keys', { headers })

    let stored = await load()
    if (!stored.account_key_encrypted) {
      const { accountKey, accountKeyEncrypted } = await createAccountKey(passwordKey)
      try {
        await this.request('/account/keys', {
          method: 'PUT',
          headers,
          body: JSON.stringify({ account_key_encrypted: accountKeyEncrypted }),
        })
        return { accountKey, privateKey: await this.loadPrivateKey(stored, accountKey, headers) }
      } catch (error) {
        // Another tab or device created it first: use that one
        if (!(error instanceof ApiError && error.status === 409)) throw error
        stored = await load()
      }
    }
    if (!stored.account_key_encrypted) throw new Error('The account has no key')
    const accountKey = await openAccountKey(stored.account_key_encrypted, passwordKey)
    return { accountKey, privateKey: await this.loadPrivateKey(stored, accountKey, headers) }
  }

  private async completeLogin(
    response: AuthSuccessResponse,
    email: string,
    passwordKey: string | null
  ): Promise<void> {
    if (response.encryption_salt && !getStoredSalt()) {
      void setStoredSalt(response.encryption_salt)
    }

    let keys: Awaited<ReturnType<typeof this.loadAccountKey>> | null = null
    if (passwordKey) {
      try {
        keys = await this.loadAccountKey(response.token, passwordKey)
      } catch (error) {
        // Login still succeeds; the unlock dialog tries again
        logger.error('Failed to load the account key:', error)
      }
    }

    const user: User = {
      id: response.user_id,
      email,
      isAdmin: response.is_admin === true,
      workspaceId: response.workspace_id,
    }
    useAuthStore.getState().setSession({
      token: response.token,
      user,
      expiresAt: response.expires_at ?? null,
    })
    if (keys) {
      if (keys.privateKey) setStoredPrivateKey(keys.privateKey)
      setStoredKey(keys.accountKey)
    }
    void this.refreshProfile()
  }

  /**
   * `DELETE /account`, then clears the local session. A wrong password is a 403
   * (an `ApiError`), so it doesn't sign the user out.
   */
  async deleteAccount(password: string): Promise<void> {
    await this.request('/account', { method: 'DELETE', body: JSON.stringify({ password }) })
    useAuthStore.getState().clearSession()
  }

  /** `GET /account/export`: what the server stores for this account. Notes stay encrypted. */
  async exportAccountData(): Promise<unknown> {
    return this.get('/account/export')
  }

  /** One page of the user's own audit log, newest first. */
  async getAccountActivity(offset = 0, limit = 50): Promise<AccountActivityPage> {
    const page = await this.get<AccountActivityPage>(`/audit-logs?limit=${limit}&offset=${offset}`)
    return { ...page, logs: page.logs ?? [] }
  }

  /** Fill in the display name from `GET /profile`. Best effort. */
  async refreshProfile(): Promise<void> {
    try {
      const profile = await this.get<ProfileResponse>('/profile')
      useAuthStore.getState().setUser({
        ...(profile.email ? { email: profile.email } : {}),
        name: profile.display_name ?? undefined,
      })
    } catch {
      // Profile details are cosmetic; ignore failures.
    }
  }
}

export const authService = new AuthService()
