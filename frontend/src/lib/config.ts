import { logger } from './logger'

/**
 * Where the browser sends API calls.
 *
 * By default the page's own origin plus /api/v1: Caddy in the frontend image
 * (and the Vite dev server) proxy /api/* to the backend, whose address is set
 * at runtime with BACKEND_INTERNAL_URL. Set VITE_API_URL at build time only
 * when the API lives on another origin (#894).
 */
export interface Config {
  apiUrl: string
  environment: 'development' | 'production'
}

function resolveApiUrl(): string {
  const explicit = import.meta.env.VITE_API_URL?.trim()
  if (explicit) {
    return explicit
  }
  if (typeof window !== 'undefined') {
    return `${window.location.origin}/api/v1`
  }
  return '/api/v1'
}

export const config: Config = {
  apiUrl: resolveApiUrl(),
  environment: import.meta.env.DEV ? 'development' : 'production',
}

/** Print the resolved configuration in dev builds. */
export function logConfig(): void {
  logger.debug('LeafLock configuration:', config)
}

export default config
