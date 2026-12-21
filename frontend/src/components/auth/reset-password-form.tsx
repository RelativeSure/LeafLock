import React, { useEffect, useState } from 'react'
import { Loader2 } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { authService, authErrorMessage } from '@/services/api/authService'
import { unmetPasswordRules } from '@/lib/password-policy'

interface ResetPasswordFormProps {
  /** Token from the `/reset-password?token=` link in the reset email. */
  token: string
  onDone: () => void
}

/**
 * Sets a new password with a reset token (`GET /auth/password/reset-verify`,
 * then `POST /auth/password/reset-confirm`).
 */
export const ResetPasswordForm: React.FC<ResetPasswordFormProps> = ({ token, onDone }) => {
  const [checked, setStatus] = useState<'checking' | 'invalid' | 'ready' | 'done'>('checking')
  // A link without a token is invalid without asking the server
  const status = token ? checked : 'invalid'
  const [password, setPassword] = useState('')
  const [confirmPassword, setConfirmPassword] = useState('')
  const [error, setError] = useState<string | null>(null)
  const [isSubmitting, setIsSubmitting] = useState(false)

  useEffect(() => {
    let cancelled = false
    if (!token) return
    authService.verifyResetToken(token).then((valid) => {
      if (!cancelled) setStatus(valid ? 'ready' : 'invalid')
    })
    return () => {
      cancelled = true
    }
  }, [token])

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault()
    setError(null)
    const unmet = unmetPasswordRules(password)
    if (unmet.length > 0) {
      setError(`Password needs: ${unmet.map((rule) => rule.label.toLowerCase()).join(', ')}.`)
      return
    }
    if (password !== confirmPassword) {
      setError('Passwords do not match.')
      return
    }
    setIsSubmitting(true)
    try {
      await authService.confirmPasswordReset(token, password)
      setStatus('done')
    } catch (err) {
      setError(authErrorMessage(err, 'Failed to reset password'))
    } finally {
      setIsSubmitting(false)
    }
  }

  if (status === 'checking') {
    return (
      <div className="flex justify-center p-8" role="status" aria-label="Checking reset link">
        <Loader2 className="h-8 w-8 animate-spin text-primary" aria-hidden="true" />
      </div>
    )
  }

  if (status === 'invalid' || status === 'done') {
    const done = status === 'done'
    return (
      <Card className="w-full max-w-md mx-auto">
        <CardHeader className="text-center">
          <CardTitle className="text-2xl">{done ? 'Password updated' : 'Link expired'}</CardTitle>
          <CardDescription>
            {done
              ? 'You can now sign in with your new password.'
              : 'This password reset link is invalid or has expired. Request a new one.'}
          </CardDescription>
        </CardHeader>
        <CardContent>
          <Button type="button" className="w-full" onClick={onDone}>
            Back to sign in
          </Button>
        </CardContent>
      </Card>
    )
  }

  return (
    <Card className="w-full max-w-md mx-auto">
      <CardHeader className="text-center">
        <CardTitle className="text-2xl">Choose a new password</CardTitle>
        <CardDescription>
          Notes encrypted with your old password cannot be decrypted with the new one.
        </CardDescription>
      </CardHeader>
      <CardContent>
        <form onSubmit={handleSubmit} className="space-y-4" noValidate>
          {error && (
            <Alert variant="destructive">
              <AlertDescription>{error}</AlertDescription>
            </Alert>
          )}
          <div className="space-y-2">
            <Label htmlFor="reset-password">New password</Label>
            <Input
              id="reset-password"
              type="password"
              autoComplete="new-password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              required
            />
          </div>
          <div className="space-y-2">
            <Label htmlFor="reset-confirm-password">Confirm new password</Label>
            <Input
              id="reset-confirm-password"
              type="password"
              autoComplete="new-password"
              value={confirmPassword}
              onChange={(e) => setConfirmPassword(e.target.value)}
              required
            />
          </div>
          <Button type="submit" className="w-full" disabled={isSubmitting}>
            {isSubmitting && <Loader2 className="mr-2 h-4 w-4 animate-spin" aria-hidden="true" />}
            Update password
          </Button>
        </form>
      </CardContent>
    </Card>
  )
}
