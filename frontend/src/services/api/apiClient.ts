/**
 * API client shared by every service.
 *
 * - Adds `Authorization: Bearer <token>` from the auth store to each request.
 * - On a 401 from a protected endpoint the session is cleared and the browser is
 *   sent to /login.
 * - Concurrent identical GETs (same method and URL) share one in-flight request.
 *   Other methods are never deduplicated.
 * - GETs are retried on network errors and 5xx responses; writes are not.
 */

import { getAuthToken, useAuthStore } from '@/stores/authStore'
import { safeRedirectToLogin } from '@/lib/navigation'
import { API_BASE_URL } from './types'

export class ApiError extends Error {
  status?: number
  code?: string
  details?: unknown

  constructor(message: string, status?: number, code?: string, details?: unknown) {
    super(message)
    this.name = 'ApiError'
    this.status = status
    this.code = code
    this.details = details
  }
}

/**
 * Endpoints where a 401 means "wrong password or code", not "session expired":
 * the public auth endpoints and share links.
 */
const PUBLIC_ENDPOINTS = [
  '/auth/login',
  '/auth/register',
  '/auth/registration',
  '/auth/mfa/verify',
  '/auth/password/',
  '/share/',
]

/**
 * These need a session and also check the password. A 401 with INVALID_CREDENTIALS means a
 * wrong password; any other 401 means the session has ended.
 */
const PASSWORD_CHECK_ENDPOINTS = ['/auth/mfa/enable', '/auth/mfa/backup-codes/regenerate']

export function isPublicEndpoint(endpoint: string): boolean {
  return PUBLIC_ENDPOINTS.some((prefix) => endpoint.startsWith(prefix))
}

interface ApiClientOptions {
  maxRetries?: number
  retryDelay?: number
}

interface ErrorBody {
  error?: string
  message?: string
  code?: string
}

const NETWORK_ERROR_PATTERNS = ['Failed to fetch', 'NetworkError', 'ECONNREFUSED', 'ETIMEDOUT']

// A reload or navigation makes the browser abort requests still in flight.
// pagehide fires first, so a failure after it is a cancellation, not an
// error worth logging (#904). pageshow clears it when the page comes back
// from the back/forward cache.
let pageUnloading = false
if (typeof window !== 'undefined') {
  window.addEventListener('pagehide', () => {
    pageUnloading = true
  })
  window.addEventListener('pageshow', () => {
    pageUnloading = false
  })
}

/** True for a request the browser cancelled because the page was unloading. */
export function isPageUnloadAbort(error: unknown): boolean {
  return error instanceof ApiError && error.code === 'PAGE_UNLOAD'
}

export class ApiClient {
  protected baseURL: string
  private maxRetries: number
  private retryDelay: number
  private pendingGets = new Map<string, Promise<unknown>>()

  constructor(baseURL: string = API_BASE_URL, options: ApiClientOptions = {}) {
    this.baseURL = baseURL.replace(/\/$/, '')
    this.maxRetries = options.maxRetries ?? 2
    this.retryDelay = options.retryDelay ?? 500
  }

  async request<T>(endpoint: string, options: RequestInit = {}): Promise<T> {
    const method = (options.method || 'GET').toUpperCase()
    if (method !== 'GET') {
      return this.execute<T>(endpoint, { ...options, method }, 1)
    }

    const key = `${method} ${endpoint}`
    const pending = this.pendingGets.get(key)
    if (pending) {
      return pending as Promise<T>
    }

    const promise = this.execute<T>(endpoint, { ...options, method }, 1).finally(() => {
      this.pendingGets.delete(key)
    })
    this.pendingGets.set(key, promise)
    return promise
  }

  async get<T>(endpoint: string): Promise<T> {
    return this.request<T>(endpoint, { method: 'GET' })
  }

  async post<T>(endpoint: string, data?: unknown): Promise<T> {
    return this.request<T>(endpoint, {
      method: 'POST',
      body: data === undefined ? undefined : JSON.stringify(data),
    })
  }

  async put<T>(endpoint: string, data?: unknown): Promise<T> {
    return this.request<T>(endpoint, {
      method: 'PUT',
      body: data === undefined ? undefined : JSON.stringify(data),
    })
  }

  async delete<T>(endpoint: string): Promise<T> {
    return this.request<T>(endpoint, { method: 'DELETE' })
  }

  private buildHeaders(options: RequestInit, token: string | null): Headers {
    const headers = new Headers(options.headers)
    const isFormData = typeof FormData !== 'undefined' && options.body instanceof FormData
    if (!isFormData && !headers.has('Content-Type')) {
      headers.set('Content-Type', 'application/json')
    }
    if (token && !headers.has('Authorization')) {
      headers.set('Authorization', `Bearer ${token}`)
    }
    return headers
  }

  private async execute<T>(endpoint: string, options: RequestInit, attempt: number): Promise<T> {
    const token = getAuthToken()
    const canRetry = options.method === 'GET' && attempt <= this.maxRetries

    let response: Response
    try {
      response = await fetch(`${this.baseURL}${endpoint}`, {
        ...options,
        headers: this.buildHeaders(options, token),
      })
    } catch (error) {
      return this.networkFailure<T>(error, endpoint, options, attempt, canRetry)
    }

    if (!response.ok) {
      if (response.status >= 500 && canRetry) {
        await this.sleep(this.retryDelay * attempt)
        return this.execute<T>(endpoint, options, attempt + 1)
      }
      throw await this.toError(response, endpoint)
    }

    if (response.status === 204) {
      return null as T
    }

    // The body can still fail after the headers arrived (the connection drops,
    // or a navigation aborts it): handle that like a failed fetch (#904)
    try {
      const contentType = response.headers.get('content-type') || ''
      if (contentType.includes('application/json')) {
        return (await response.json()) as T
      }
      return (await response.text()) as T
    } catch (error) {
      if (error instanceof SyntaxError) {
        throw new ApiError('Response is not valid JSON', response.status, 'INVALID_RESPONSE', error)
      }
      return this.networkFailure<T>(error, endpoint, options, attempt, canRetry)
    }
  }

  private async networkFailure<T>(
    error: unknown,
    endpoint: string,
    options: RequestInit,
    attempt: number,
    canRetry: boolean
  ): Promise<T> {
    if (pageUnloading) {
      throw new ApiError(
        'Request cancelled: the page is unloading',
        undefined,
        'PAGE_UNLOAD',
        error
      )
    }
    const message = error instanceof Error ? error.message : String(error)
    if (canRetry && NETWORK_ERROR_PATTERNS.some((p) => message.includes(p))) {
      await this.sleep(this.retryDelay * attempt)
      return this.execute<T>(endpoint, options, attempt + 1)
    }
    throw new ApiError('Network error occurred', undefined, 'NETWORK_ERROR', error)
  }

  private async toError(response: Response, endpoint: string): Promise<ApiError> {
    const raw = await response.text()
    let body: ErrorBody | null
    try {
      body = JSON.parse(raw) as ErrorBody
    } catch {
      body = null
    }
    const message =
      body?.error || body?.message || raw || `HTTP ${response.status}: ${response.statusText}`

    const wrongPassword =
      PASSWORD_CHECK_ENDPOINTS.includes(endpoint) && body?.code === 'INVALID_CREDENTIALS'
    if (response.status === 401 && !isPublicEndpoint(endpoint) && !wrongPassword) {
      useAuthStore.getState().clearSession()
      safeRedirectToLogin()
      return new ApiError(message, 401, 'SESSION_EXPIRED', body)
    }

    return new ApiError(message, response.status, body?.code, body)
  }

  private sleep(ms: number): Promise<void> {
    return new Promise((resolve) => setTimeout(resolve, ms))
  }
}

export const apiClient = new ApiClient()
