import { describe, it, expect } from 'vitest'
import { MIN_PASSWORD_LENGTH, unmetPasswordRules } from '../password-policy'

describe('password policy', () => {
  it('accepts a password that meets every backend rule', () => {
    expect(unmetPasswordRules('Secret-Password-1')).toEqual([])
  })

  it.each([
    ['Sh0rt!pass', 'length'],
    ['secret-password-1', 'uppercase'],
    ['SECRET-PASSWORD-1', 'lowercase'],
    ['Secret-Password-x', 'digit'],
    ['SecretPassword12', 'special'],
  ])('flags %s as missing %s', (password, rule) => {
    expect(unmetPasswordRules(password).map((r) => r.id)).toEqual([rule])
  })

  it('requires the backend minimum length', () => {
    expect(MIN_PASSWORD_LENGTH).toBe(12)
  })
})
