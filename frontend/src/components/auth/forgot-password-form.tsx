import React, { useState } from 'react'
import { ArrowLeft, Loader2, Mail } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { authService, authErrorMessage } from '@/services/api/authService'

interface ForgotPasswordFormProps {
  onBack: () => void
}

/** Requests a reset link via `POST /auth/password/reset-request`. */
export const ForgotPasswordForm: React.FC<ForgotPasswordFormProps> = ({ onBack }) => {
  const [email, setEmail] = useState('')
  const [isLoading, setIsLoading] = useState(false)
  const [sentMessage, setSentMessage] = useState<string | null>(null)
  const [error, setError] = useState<string | null>(null)

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault()
    setError(null)
    setIsLoading(true)
    try {
      setSentMessage(await authService.requestPasswordReset(email.trim()))
    } catch (err) {
      setError(authErrorMessage(err, 'Failed to send password reset link'))
    } finally {
      setIsLoading(false)
    }
  }

  if (sentMessage) {
    return (
      <Card className="w-full max-w-md mx-auto">
        <CardHeader className="text-center">
          <CardTitle className="text-2xl">Check your email</CardTitle>
          <CardDescription>{sentMessage}</CardDescription>
        </CardHeader>
        <CardContent className="space-y-2">
          <p className="text-center text-sm text-muted-foreground">
            Resetting your password makes notes encrypted with the old password unreadable.
          </p>
          <Button
            type="button"
            variant="outline"
            className="w-full"
            onClick={() => setSentMessage(null)}
          >
            Try again
          </Button>
          <Button type="button" variant="ghost" className="w-full" onClick={onBack}>
            <ArrowLeft className="w-4 h-4 mr-2" aria-hidden="true" />
            Back to sign in
          </Button>
        </CardContent>
      </Card>
    )
  }

  return (
    <Card className="w-full max-w-md mx-auto">
      <CardHeader className="text-center">
        <CardTitle className="text-2xl">Reset your password</CardTitle>
        <CardDescription>
          Enter your email address and we&apos;ll send you a link to reset your password.
        </CardDescription>
      </CardHeader>
      <CardContent>
        <form onSubmit={handleSubmit} className="space-y-4">
          {error && (
            <Alert variant="destructive">
              <AlertDescription>{error}</AlertDescription>
            </Alert>
          )}
          <div className="space-y-2">
            <Label htmlFor="forgot-email">Email</Label>
            <div className="relative">
              <Mail
                className="absolute left-3 top-3 h-4 w-4 text-muted-foreground"
                aria-hidden="true"
              />
              <Input
                id="forgot-email"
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

          <Button type="submit" className="w-full" disabled={isLoading}>
            {isLoading && <Loader2 className="mr-2 h-4 w-4 animate-spin" aria-hidden="true" />}
            Send reset link
          </Button>

          <Button type="button" variant="ghost" onClick={onBack} className="w-full text-sm">
            <ArrowLeft className="w-4 h-4 mr-2" aria-hidden="true" />
            Back to sign in
          </Button>
        </form>
      </CardContent>
    </Card>
  )
}
