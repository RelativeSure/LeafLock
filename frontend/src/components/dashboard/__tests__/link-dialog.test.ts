import { describe, expect, it } from 'vitest'
import { normalizeUrl } from '../link-dialog'

describe('normalizeUrl', () => {
  it('keeps web, mail and phone links', () => {
    expect(normalizeUrl('https://example.com/a?b=1')).toBe('https://example.com/a?b=1')
    expect(normalizeUrl('  mailto:me@example.com ')).toBe('mailto:me@example.com')
    expect(normalizeUrl('tel:+4512345678')).toBe('tel:+4512345678')
  })

  it('adds https:// to a bare address', () => {
    expect(normalizeUrl('example.com')).toBe('https://example.com')
    expect(normalizeUrl('localhost:3000/x')).toBe('https://localhost:3000/x')
  })

  it('refuses script and data URLs and empty input', () => {
    expect(normalizeUrl('javascript:alert(1)')).toBeNull()
    expect(normalizeUrl('JavaScript:alert(1)')).toBeNull()
    expect(normalizeUrl('data:text/html,<b>x</b>')).toBeNull()
    expect(normalizeUrl('   ')).toBeNull()
  })
})
