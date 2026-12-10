/**
 * Registration Form
 *
 * `POST /auth/register` answers 202 for every email and never returns a token,
 * so after a successful request the form signs in with the same credentials.
 * If that fails (for example the email was already registered), the user is
 * sent to the sign-in form.
 */

import * as React from 'react'
import { Check, Loader2, Lock, Mail, X } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { authService, authErrorMessage } from '@/services/api/authService'
import { PASSWORD_RULES, unmetPasswordRules } from '@/lib/password-policy'

export interface RegisterFormProps {
  /** Called once the new account is signed in. */
  onSuccess: () => void
  onLogin?: () => void
}

export function RegisterForm({ onSuccess, onLogin }: RegisterFormProps) {
  const [email, setEmail] = React.useState('')
  const [password, setPassword] = React.useState('')
  const [confirmPassword, setConfirmPassword] = React.useState('')
  const [error, setError] = React.useState<string | null>(null)
  const [notice, setNotice] = React.useState<string | null>(null)
  const [isSubmitting, setIsSubmitting] = React.useState(false)
  const [registrationEnabled, setRegistrationEnabled] = React.useState<boolean | null>(null)

  React.useEffect(() => {
    let cancelled = false
    authService
      .isRegistrationEnabled()
      .then((enabled) => {
        if (!cancelled) setRegistrationEnabled(enabled)
      })
      .catch(() => {
        // Let the user try; the server rejects the request if sign-ups are off.
        if (!cancelled) setRegistrationEnabled(true)
      })
    return () => {
      cancelled = true
    }
  }, [])

  const unmet = unmetPasswordRules(password)
  const passwordsMatch = password === confirmPassword

  const handleSubmit = async (event: React.FormEvent) => {
    event.preventDefault()
    setError(null)
    setNotice(null)

    if (unmet.length > 0) {
      setError('Password does not meet the requirements below.')
      return
    }
    if (!passwordsMatch) {
      setError('Passwords do not match.')
      return
    }

    setIsSubmitting(true)
    try {
      const trimmedEmail = email.trim()
      const { message } = await authService.register(trimmedEmail, password)
      try {
        const result = await authService.login(trimmedEmail, password)
        if (result.status === 'authenticated') {
          onSuccess()
          return
        }
        authService.cancelMFA()
      } catch {
        // Fall through to the notice below.
      }
      setNotice(message)
    } catch (err) {
      setError(authErrorMessage(err, 'Registration failed'))
    } finally {
      setIsSubmitting(false)
    }
  }

  if (registrationEnabled === false) {
    return (
      <Card className="w-full max-w-md mx-auto">
        <CardHeader className="text-center">
          <CardTitle className="text-2xl">Registration closed</CardTitle>
          <CardDescription>New sign-ups are disabled on this LeafLock server.</CardDescription>
        </CardHeader>
        {onLogin && (
          <CardContent>
            <Button type="button" className="w-full" onClick={onLogin}>
              Back to sign in
            </Button>
          </CardContent>
        )}
      </Card>
    )
  }

  return (
    <Card className="w-full max-w-md mx-auto">
      <CardHeader className="text-center">
        <CardTitle className="text-2xl">Create your account</CardTitle>
        <CardDescription>
          Your password encrypts your notes. It cannot be recovered, so keep it safe.
        </CardDescription>
      </CardHeader>
      <CardContent>
        <form onSubmit={handleSubmit} className="space-y-4" noValidate>
          {error && (
            <Alert variant="destructive">
              <AlertDescription>{error}</AlertDescription>
            </Alert>
          )}
          {notice && (
            <Alert>
              <AlertDescription>{notice}</AlertDescription>
            </Alert>
          )}
          <div className="space-y-2">
            <Label htmlFor="register-email">Email</Label>
            <div className="relative">
              <Mail
                className="absolute left-3 top-3 h-4 w-4 text-muted-foreground"
                aria-hidden="true"
              />
              <Input
                id="register-email"
                type="email"
                autoComplete="email"
                placeholder="you@example.com"
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                required
                className="pl-10"
              />
            </div>
          </div>
          <div className="space-y-2">
            <Label htmlFor="register-password">Password</Label>
            <div className="relative">
              <Lock
                className="absolute left-3 top-3 h-4 w-4 text-muted-foreground"
                aria-hidden="true"
              />
              <Input
                id="register-password"
                type="password"
                autoComplete="new-password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                required
                className="pl-10"
                aria-describedby="password-rules"
              />
            </div>
            <ul id="password-rules" className="space-y-1 text-xs" aria-label="Password rules">
              {PASSWORD_RULES.map((rule) => {
                const met = rule.test(password)
                return (
                  <li
                    key={rule.id}
                    className={`flex items-center gap-1 ${met ? 'text-green-600 dark:text-green-400' : 'text-muted-foreground'}`}
                  >
                    {met ? (
                      <Check className="h-3 w-3" aria-hidden="true" />
                    ) : (
                      <X className="h-3 w-3" aria-hidden="true" />
                    )}
                    {rule.label}
                  </li>
                )
              })}
            </ul>
          </div>
          <div className="space-y-2">
            <Label htmlFor="register-confirm-password">Confirm password</Label>
            <Input
              id="register-confirm-password"
              type="password"
              autoComplete="new-password"
              value={confirmPassword}
              onChange={(e) => setConfirmPassword(e.target.value)}
              required
            />
          </div>
          <Button
            type="submit"
            className="w-full"
            disabled={isSubmitting || registrationEnabled === null}
          >
            {isSubmitting && <Loader2 className="mr-2 h-4 w-4 animate-spin" aria-hidden="true" />}
            Create account
          </Button>
          {onLogin && (
            <p className="text-center text-sm text-muted-foreground">
              Already have an account?{' '}
              <Button type="button" variant="link" className="h-auto p-0" onClick={onLogin}>
                Sign in
              </Button>
            </p>
          )}
        </form>
      </CardContent>
    </Card>
  )
}
