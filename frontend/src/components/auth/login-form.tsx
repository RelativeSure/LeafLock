/**
 * Login Form
 *
 * Two steps:
 * 1. Email and password -> `POST /auth/login`. The note-encryption key is
 *    derived from the password during this step, so notes unlock without a
 *    second password prompt.
 * 2. When the account has MFA enabled, a TOTP or backup code ->
 *    `POST /auth/mfa/verify`.
 */

import * as React from 'react'
import { Loader2, Lock, Mail, ShieldCheck } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { authService, authErrorMessage } from '@/services/api/authService'

export interface LoginFormProps {
  onSuccess: () => void
  onRegister?: () => void
  onForgotPassword?: () => void
}

export function LoginForm({ onSuccess, onRegister, onForgotPassword }: LoginFormProps) {
  const [step, setStep] = React.useState<'credentials' | 'mfa'>('credentials')
  const [email, setEmail] = React.useState('')
  const [password, setPassword] = React.useState('')
  const [code, setCode] = React.useState('')
  const [error, setError] = React.useState<string | null>(null)
  const [isSubmitting, setIsSubmitting] = React.useState(false)

  const handleCredentials = async (event: React.FormEvent) => {
    event.preventDefault()
    setError(null)
    setIsSubmitting(true)
    try {
      const result = await authService.login(email.trim(), password)
      setPassword('')
      if (result.status === 'mfa_required') {
        setStep('mfa')
      } else {
        onSuccess()
      }
    } catch (err) {
      setError(authErrorMessage(err, 'Login failed'))
    } finally {
      setIsSubmitting(false)
    }
  }

  const handleMfa = async (event: React.FormEvent) => {
    event.preventDefault()
    setError(null)
    setIsSubmitting(true)
    try {
      await authService.verifyMFA(code.trim())
      onSuccess()
    } catch (err) {
      setError(authErrorMessage(err, 'Verification failed'))
    } finally {
      setIsSubmitting(false)
    }
  }

  const handleBack = () => {
    authService.cancelMFA()
    setCode('')
    setError(null)
    setStep('credentials')
  }

  if (step === 'mfa') {
    return (
      <Card className="w-full max-w-md mx-auto">
        <CardHeader className="text-center">
          <CardTitle className="flex items-center justify-center gap-2 text-2xl">
            <ShieldCheck className="h-6 w-6" aria-hidden="true" />
            Two-factor authentication
          </CardTitle>
          <CardDescription>
            Enter the 6-digit code from your authenticator app, or one of your backup codes.
          </CardDescription>
        </CardHeader>
        <CardContent>
          <form onSubmit={handleMfa} className="space-y-4" noValidate>
            {error && (
              <Alert variant="destructive">
                <AlertDescription>{error}</AlertDescription>
              </Alert>
            )}
            <div className="space-y-2">
              <Label htmlFor="mfa-code">Verification code</Label>
              <Input
                id="mfa-code"
                inputMode="text"
                autoComplete="one-time-code"
                autoFocus
                value={code}
                onChange={(e) => setCode(e.target.value)}
                placeholder="123456"
                required
              />
            </div>
            <Button type="submit" className="w-full" disabled={isSubmitting || !code.trim()}>
              {isSubmitting && <Loader2 className="mr-2 h-4 w-4 animate-spin" aria-hidden="true" />}
              Verify
            </Button>
            <Button type="button" variant="ghost" className="w-full" onClick={handleBack}>
              Back to sign in
            </Button>
          </form>
        </CardContent>
      </Card>
    )
  }

  return (
    <Card className="w-full max-w-md mx-auto">
      <CardHeader className="text-center">
        <CardTitle className="text-2xl">Sign in to LeafLock</CardTitle>
        <CardDescription>Your password also unlocks your encrypted notes.</CardDescription>
      </CardHeader>
      <CardContent>
        <form onSubmit={handleCredentials} className="space-y-4">
          {error && (
            <Alert variant="destructive">
              <AlertDescription>{error}</AlertDescription>
            </Alert>
          )}
          <div className="space-y-2">
            <Label htmlFor="login-email">Email</Label>
            <div className="relative">
              <Mail
                className="absolute left-3 top-3 h-4 w-4 text-muted-foreground"
                aria-hidden="true"
              />
              <Input
                id="login-email"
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
            <div className="flex items-center justify-between">
              <Label htmlFor="login-password">Password</Label>
              {onForgotPassword && (
                <Button
                  type="button"
                  variant="link"
                  className="h-auto p-0 text-xs"
                  onClick={onForgotPassword}
                >
                  Forgot password?
                </Button>
              )}
            </div>
            <div className="relative">
              <Lock
                className="absolute left-3 top-3 h-4 w-4 text-muted-foreground"
                aria-hidden="true"
              />
              <Input
                id="login-password"
                type="password"
                autoComplete="current-password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                required
                className="pl-10"
              />
            </div>
          </div>
          <Button type="submit" className="w-full" disabled={isSubmitting}>
            {isSubmitting && <Loader2 className="mr-2 h-4 w-4 animate-spin" aria-hidden="true" />}
            Sign in
          </Button>
          {onRegister && (
            <p className="text-center text-sm text-muted-foreground">
              Don&apos;t have an account?{' '}
              <Button type="button" variant="link" className="h-auto p-0" onClick={onRegister}>
                Create one
              </Button>
            </p>
          )}
        </form>
      </CardContent>
    </Card>
  )
}
