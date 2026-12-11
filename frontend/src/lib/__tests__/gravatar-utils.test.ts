import { describe, it, expect, vi, beforeEach } from 'vitest'
import { getGravatarUrl, checkGravatarExists, getUserInitials } from '../gravatar-utils'

describe('gravatar-utils', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    global.fetch = vi.fn()
  })

  describe('getGravatarUrl', () => {
    it('hashes the normalized email with SHA-256, matching the backend', async () => {
      // Same value as backend/handlers/profile_gravatar_test.go
      const url = await getGravatarUrl('  USER@Example.com  ')

      expect(url).toBe(
        'https://www.gravatar.com/avatar/b4c9a289323b21a01c3e940f150eb9b8c542587f1abfd8f0e1cc1ffc5e475514?s=200&d=identicon&r=pg'
      )
    })

    it('returns an empty string when Web Crypto is unavailable', async () => {
      vi.stubGlobal('crypto', {})
      try {
        expect(await getGravatarUrl('user@example.com')).toBe('')
        expect(await checkGravatarExists('user@example.com')).toBe(false)
        expect(global.fetch).not.toHaveBeenCalled()
      } finally {
        vi.unstubAllGlobals()
      }
    })

    it('should generate Gravatar URL for email', async () => {
      const url = await getGravatarUrl('user@example.com')

      expect(url).toContain('https://www.gravatar.com/avatar/')
      expect(url).toContain('s=200') // Default size
      expect(url).toContain('d=identicon') // Default image
      expect(url).toContain('r=pg') // Rating
    })

    it('should generate consistent hash for same email', async () => {
      const url1 = await getGravatarUrl('user@example.com')
      const url2 = await getGravatarUrl('user@example.com')

      expect(url1).toBe(url2)
    })

    it('should handle uppercase emails (normalize to lowercase)', async () => {
      const url1 = await getGravatarUrl('USER@EXAMPLE.COM')
      const url2 = await getGravatarUrl('user@example.com')

      expect(url1).toBe(url2)
    })

    it('should trim whitespace from email', async () => {
      const url1 = await getGravatarUrl('  user@example.com  ')
      const url2 = await getGravatarUrl('user@example.com')

      expect(url1).toBe(url2)
    })

    it('should use custom size', async () => {
      const url = await getGravatarUrl('user@example.com', 100)

      expect(url).toContain('s=100')
    })

    it('should use custom default image', async () => {
      const url = await getGravatarUrl('user@example.com', 200, 'monsterid')

      expect(url).toContain('d=monsterid')
    })

    it('should return empty string for empty email', async () => {
      const url = await getGravatarUrl('')

      expect(url).toBe('')
    })

    it('should handle all default image types', async () => {
      const types: Array<'identicon' | 'monsterid' | 'wavatar' | 'retro' | 'robohash' | 'blank'> = [
        'identicon',
        'monsterid',
        'wavatar',
        'retro',
        'robohash',
        'blank',
      ]

      for (const type of types) {
        const url = await getGravatarUrl('user@example.com', 200, type)
        expect(url).toContain(`d=${type}`)
      }
    })

    it('should generate different hashes for different emails', async () => {
      const url1 = await getGravatarUrl('user1@example.com')
      const url2 = await getGravatarUrl('user2@example.com')

      expect(url1).not.toBe(url2)
    })

    it('should handle special characters in email', async () => {
      const url = await getGravatarUrl('user+tag@example.com')

      expect(url).toContain('https://www.gravatar.com/avatar/')
    })

    it('should handle international domain names', async () => {
      const url = await getGravatarUrl('user@例え.jp')

      expect(url).toContain('https://www.gravatar.com/avatar/')
    })
  })

  describe('checkGravatarExists', () => {
    it('should return true if Gravatar exists', async () => {
      global.fetch = vi.fn().mockResolvedValue({
        ok: true,
      } as Response)

      const exists = await checkGravatarExists('user@example.com')

      expect(exists).toBe(true)
      expect(global.fetch).toHaveBeenCalledWith(
        expect.stringContaining('https://www.gravatar.com/avatar/'),
        { method: 'HEAD' }
      )
    })

    it('should return false if Gravatar does not exist', async () => {
      global.fetch = vi.fn().mockResolvedValue({
        ok: false,
      } as Response)

      const exists = await checkGravatarExists('nonexistent@example.com')

      expect(exists).toBe(false)
    })

    it('should return false for empty email', async () => {
      const exists = await checkGravatarExists('')

      expect(exists).toBe(false)
      expect(global.fetch).not.toHaveBeenCalled()
    })

    it('should return false on network error', async () => {
      global.fetch = vi.fn().mockRejectedValue(new Error('Network error'))

      const exists = await checkGravatarExists('user@example.com')

      expect(exists).toBe(false)
    })

    it('should use minimal size (1) for check', async () => {
      global.fetch = vi.fn().mockResolvedValue({ ok: true } as Response)

      await checkGravatarExists('user@example.com')

      expect(global.fetch).toHaveBeenCalledWith(expect.stringContaining('s=1'), { method: 'HEAD' })
    })

    it('should use blank default for check', async () => {
      global.fetch = vi.fn().mockResolvedValue({ ok: true } as Response)

      await checkGravatarExists('user@example.com')

      expect(global.fetch).toHaveBeenCalledWith(expect.stringContaining('d=blank'), {
        method: 'HEAD',
      })
    })
  })

  describe('getUserInitials', () => {
    it('should return initials from first and last name', () => {
      const initials = getUserInitials('John Doe')

      expect(initials).toBe('JD')
    })

    it('should return first letter for single word name', () => {
      const initials = getUserInitials('John')

      expect(initials).toBe('J')
    })

    it('should handle three word names (first and last)', () => {
      const initials = getUserInitials('John Middle Doe')

      expect(initials).toBe('JD')
    })

    it('should return question mark for empty name', () => {
      const initials = getUserInitials('')

      expect(initials).toBe('?')
    })

    it('should trim whitespace from name', () => {
      const initials = getUserInitials('  John Doe  ')

      expect(initials).toBe('JD')
    })

    it('should handle multiple spaces between words', () => {
      const initials = getUserInitials('John    Doe')

      expect(initials).toBe('JD')
    })

    it('should uppercase lowercase names', () => {
      const initials = getUserInitials('john doe')

      expect(initials).toBe('JD')
    })

    it('should handle names with special characters', () => {
      const initials = getUserInitials('José García')

      expect(initials).toBe('JG')
    })

    it('should handle hyphenated last names', () => {
      const initials = getUserInitials('Mary Smith-Jones')

      expect(initials).toBe('MS')
    })

    it('should handle unicode names', () => {
      const initials = getUserInitials('李 明')

      expect(initials).toBe('李明')
    })

    it('should handle single character name', () => {
      const initials = getUserInitials('X')

      expect(initials).toBe('X')
    })

    it('should handle very long names (use first and last)', () => {
      const initials = getUserInitials('First Second Third Fourth Last')

      expect(initials).toBe('FL')
    })
  })
})
