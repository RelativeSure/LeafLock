async function sha256Hex(text: string): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text))
  return Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, '0')).join('')
}

/**
 * Generate Gravatar URL from email address.
 * Uses the SHA-256 hash of the trimmed, lowercased email, like the backend
 * (generateGravatarURL in backend/handlers/profile.go).
 * Returns '' when Web Crypto is unavailable (non-HTTPS origin other than
 * localhost), so callers fall back to initials.
 * @param email - User's email address
 * @param size - Size of the avatar (default: 200)
 * @param defaultImage - Default image type if Gravatar not found
 * @returns Gravatar URL
 */
export async function getGravatarUrl(
  email: string,
  size: number = 200,
  defaultImage: 'identicon' | 'monsterid' | 'wavatar' | 'retro' | 'robohash' | 'blank' = 'identicon'
): Promise<string> {
  if (!email || !globalThis.crypto?.subtle) return ''

  const hash = await sha256Hex(email.toLowerCase().trim())

  // Build Gravatar URL
  const baseUrl = 'https://www.gravatar.com/avatar'
  const params = new URLSearchParams({
    s: size.toString(),
    d: defaultImage,
    r: 'pg', // Rating: G, PG, R, X (we use PG for safety)
  })

  return `${baseUrl}/${hash}?${params.toString()}`
}

/**
 * Check if Gravatar exists for email
 * @param email - User's email address
 * @returns Promise<boolean> - True if Gravatar exists
 */
export async function checkGravatarExists(email: string): Promise<boolean> {
  if (!email) return false

  try {
    const url = await getGravatarUrl(email, 1, 'blank')
    if (!url) return false
    const response = await fetch(url, { method: 'HEAD' })
    return response.ok
  } catch {
    return false
  }
}

/**
 * Get user initials from name
 * @param name - User's full name
 * @returns Initials string
 */
export function getUserInitials(name: string): string {
  if (!name) return '?'

  const words = name.trim().split(/\s+/)
  if (words.length === 1) {
    return words[0].charAt(0).toUpperCase()
  }

  return (words[0].charAt(0) + words[words.length - 1].charAt(0)).toUpperCase()
}
