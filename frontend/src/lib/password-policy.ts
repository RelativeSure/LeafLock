/**
 * Password rules enforced by the backend (`ValidatePasswordStrength` in
 * `backend/auth/password.go`). Checked client-side so the user sees every
 * unmet rule before submitting.
 */

export const MIN_PASSWORD_LENGTH = 12

const SPECIAL_CHARACTERS = /[!@#$%^&*()_+\-=[\]{};':"\\|,.<>/?]/

export interface PasswordRule {
  id: 'length' | 'uppercase' | 'lowercase' | 'digit' | 'special'
  label: string
  test: (password: string) => boolean
}

export const PASSWORD_RULES: PasswordRule[] = [
  {
    id: 'length',
    label: `At least ${MIN_PASSWORD_LENGTH} characters`,
    test: (password) => password.length >= MIN_PASSWORD_LENGTH,
  },
  { id: 'uppercase', label: 'One uppercase letter', test: (password) => /[A-Z]/.test(password) },
  { id: 'lowercase', label: 'One lowercase letter', test: (password) => /[a-z]/.test(password) },
  { id: 'digit', label: 'One digit', test: (password) => /[0-9]/.test(password) },
  {
    id: 'special',
    label: 'One special character',
    test: (password) => SPECIAL_CHARACTERS.test(password),
  },
]

/** Returns the rules the password does not satisfy; empty when it is valid. */
export function unmetPasswordRules(password: string): PasswordRule[] {
  return PASSWORD_RULES.filter((rule) => !rule.test(password))
}
