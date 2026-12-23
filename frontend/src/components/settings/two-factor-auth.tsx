import * as React from 'react'
import { toast } from 'sonner'
import { encode } from 'uqr'
import { Copy, ShieldCheck } from 'lucide-react'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import {
  AlertDialog,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from '@/components/ui/alert-dialog'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { authService, authErrorMessage } from '@/services/api/authService'
import { ApiError } from '@/services/api/apiClient'
import type { MFASetupResponse, MFAStatusResponse } from '@/services/api/types'
import { useAuthStore } from '@/stores/authStore'
import { logger } from '@/lib/logger'

/**
 * The otpauth:// URI as a QR code, drawn here so nothing is loaded from
 * another origin. Always dark on white: phone cameras read that best.
 */
function QrCode({ value }: { value: string }) {
  const { data, size } = React.useMemo(() => encode(value, { border: 0 }), [value])
  const quiet = 4 // modules of white around the code, as the QR spec asks
  let path = ''
  data.forEach((row, y) =>
    row.forEach((dark, x) => {
      if (dark) path += `M${x + quiet} ${y + quiet}h1v1h-1z`
    })
  )
  const total = size + quiet * 2
  return (
    <svg
      viewBox={`0 0 ${total} ${total}`}
      className="h-48 w-48 rounded-md"
      shapeRendering="crispEdges"
      role="img"
      aria-label="QR code for your authenticator app"
    >
      <rect width={total} height={total} fill="#fff" />
      <path d={path} fill="#000" />
    </svg>
  )
}

function BackupCodes({ codes, onDone }: { codes: string[]; onDone: () => void }) {
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(codes.join('\n'))
      toast.success('Backup codes copied')
    } catch {
      toast.error("Couldn't copy. Select the codes and copy them yourself.")
    }
  }
  return (
    <div className="space-y-3">
      <p className="text-sm">
        Save these backup codes somewhere safe. Each one signs you in once if you lose your
        authenticator. They are not shown again.
      </p>
      <ul
        aria-label="Backup codes"
        className="grid grid-cols-2 gap-2 rounded-md border bg-muted/50 p-3 font-mono text-sm"
      >
        {codes.map((code) => (
          <li key={code}>{code}</li>
        ))}
      </ul>
      <div className="flex flex-wrap gap-2">
        <Button type="button" variant="outline" onClick={copy}>
          <Copy className="mr-2 h-4 w-4" aria-hidden="true" />
          Copy codes
        </Button>
        <Button type="button" onClick={onDone}>
          I saved them
        </Button>
      </div>
    </div>
  )
}

type Step =
  | { name: 'loading' }
  | { name: 'off' }
  | { name: 'setup'; setup: MFASetupResponse }
  | { name: 'codes'; codes: string[] }
  | { name: 'on'; status: MFAStatusResponse }

interface FormError {
  message: string
  /** The field to correct. Not set when no field is wrong, such as a network error. */
  field?: 'password' | 'code'
}

function toFormError(err: unknown, fallback: string): FormError {
  if (err instanceof ApiError) {
    if (err.code === 'INVALID_CREDENTIALS') {
      return { message: 'That password is wrong.', field: 'password' }
    }
    if (err.code === 'INVALID_MFA_CODE') {
      return { message: authErrorMessage(err, fallback), field: 'code' }
    }
  }
  return { message: authErrorMessage(err, fallback) }
}

/**
 * Settings > Security: turn on two-factor sign-in with an authenticator app
 * (TOTP), get new backup codes, or turn it off.
 */
export function TwoFactorAuth() {
  const [step, setStep] = React.useState<Step>({ name: 'loading' })
  const [code, setCode] = React.useState('')
  const [error, setError] = React.useState<FormError | null>(null)
  const [busy, setBusy] = React.useState(false)
  const [dialog, setDialog] = React.useState<'disable' | 'regenerate' | null>(null)
  const [password, setPassword] = React.useState('')
  const email = useAuthStore((state) => state.user?.email)

  // State is set only in the request's callbacks, never during the effect itself
  const loadStatus = React.useCallback(
    () =>
      authService.getMFAStatus().then(
        (status) => setStep(status.enabled ? { name: 'on', status } : { name: 'off' }),
        (err) => {
          logger.error('Failed to load two-factor status:', err)
          setStep({ name: 'off' })
          toast.error("Couldn't check two-factor sign-in. Reload to try again.")
        }
      ),
    []
  )

  React.useEffect(() => {
    void loadStatus()
  }, [loadStatus])

  const reset = () => {
    setCode('')
    setPassword('')
    setError(null)
  }

  const run = async (action: () => Promise<void>, fallback: string) => {
    setBusy(true)
    setError(null)
    try {
      await action()
    } catch (err) {
      setError(toFormError(err, fallback))
    } finally {
      setBusy(false)
    }
  }

  const begin = () =>
    run(async () => {
      const setup = await authService.beginMFASetup()
      reset()
      setStep({ name: 'setup', setup })
    }, "Couldn't start the setup. Try again.")

  const enable = (event: React.FormEvent, setup: MFASetupResponse) => {
    event.preventDefault()
    return run(async () => {
      const codes = await authService.enableMFA(setup.secret, code.trim(), password)
      reset()
      setStep({ name: 'codes', codes })
      toast.success('Two-factor sign-in is on')
    }, "Couldn't turn on two-factor sign-in. Try again.")
  }

  const disable = (event: React.FormEvent) => {
    event.preventDefault()
    return run(async () => {
      await authService.disableMFA(code.trim())
      reset()
      setDialog(null)
      setStep({ name: 'off' })
      toast.success('Two-factor sign-in is off')
    }, "Couldn't turn off two-factor sign-in. Try again.")
  }

  const regenerate = (event: React.FormEvent) => {
    event.preventDefault()
    return run(async () => {
      const codes = await authService.regenerateBackupCodes(password)
      reset()
      setDialog(null)
      setStep({ name: 'codes', codes })
    }, "Couldn't make new backup codes. Try again.")
  }

  const errorText = error && (
    <p id="two-factor-error" role="alert" className="text-sm text-destructive">
      {error.message}
    </p>
  )

  const errorProps = (field: FormError['field']) =>
    error?.field === field
      ? { 'aria-invalid': true, 'aria-describedby': 'two-factor-error' }
      : undefined

  const onDialogChange = (open: boolean) => {
    if (busy) return
    if (!open) {
      setDialog(null)
      reset()
    }
  }

  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center gap-2">
          <ShieldCheck className="h-5 w-5" />
          Two-factor sign-in
        </CardTitle>
        <CardDescription>
          After your password, sign-in asks for a 6-digit code from an authenticator app.
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-4">
        {step.name === 'loading' && (
          <p className="text-sm text-muted-foreground" role="status">
            Checking two-factor sign-in…
          </p>
        )}

        {step.name === 'off' && (
          <div className="space-y-3">
            <p className="text-sm text-muted-foreground">Two-factor sign-in is off.</p>
            <Button type="button" onClick={begin} disabled={busy}>
              Turn on two-factor sign-in
            </Button>
            {errorText}
          </div>
        )}

        {step.name === 'setup' && (
          <form className="space-y-4" onSubmit={(e) => enable(e, step.setup)}>
            <p className="text-sm">
              Scan the QR code with an authenticator app, or enter the key by hand. Then enter your
              password and the 6-digit code the app shows.
            </p>
            <QrCode value={step.setup.otpauthUrl} />
            <div className="space-y-1">
              <Label htmlFor="two-factor-secret">Setup key</Label>
              <Input
                id="two-factor-secret"
                readOnly
                autoComplete="off"
                value={step.setup.secret}
                className="font-mono"
                onFocus={(e) => e.target.select()}
              />
            </div>
            {/* Without this, a password manager can take the setup key for the username */}
            <Input hidden readOnly autoComplete="username" value={email ?? ''} />
            <div className="space-y-1">
              <Label htmlFor="two-factor-enable-password">Password</Label>
              <Input
                id="two-factor-enable-password"
                type="password"
                autoComplete="current-password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                {...errorProps('password')}
                required
              />
              {error?.field === 'password' && errorText}
            </div>
            <div className="space-y-1">
              <Label htmlFor="two-factor-code">Code from the app</Label>
              <Input
                id="two-factor-code"
                inputMode="numeric"
                autoComplete="one-time-code"
                value={code}
                onChange={(e) => setCode(e.target.value)}
                {...errorProps('code')}
                className="w-40"
                required
              />
              {error?.field === 'code' && errorText}
            </div>
            {!error?.field && errorText}
            <div className="flex flex-wrap gap-2">
              <Button type="submit" disabled={busy || !password || !code.trim()}>
                {busy ? 'Checking…' : 'Turn on'}
              </Button>
              <Button
                type="button"
                variant="ghost"
                disabled={busy}
                onClick={() => {
                  reset()
                  setStep({ name: 'off' })
                }}
              >
                Cancel
              </Button>
            </div>
          </form>
        )}

        {step.name === 'codes' && (
          <BackupCodes
            codes={step.codes}
            onDone={() => {
              setStep({ name: 'loading' })
              void loadStatus()
            }}
          />
        )}

        {step.name === 'on' && (
          <div className="space-y-3">
            <p className="text-sm">
              Two-factor sign-in is on. {step.status.backupCodesRemaining} of 10 backup codes left.
            </p>
            <div className="flex flex-wrap gap-2">
              <Button type="button" variant="outline" onClick={() => setDialog('regenerate')}>
                New backup codes
              </Button>
              <Button type="button" variant="outline" onClick={() => setDialog('disable')}>
                Turn off
              </Button>
            </div>
          </div>
        )}

        <AlertDialog open={dialog === 'disable'} onOpenChange={onDialogChange}>
          <AlertDialogContent>
            <form onSubmit={disable} className="space-y-4">
              <AlertDialogHeader>
                <AlertDialogTitle>Turn off two-factor sign-in?</AlertDialogTitle>
                <AlertDialogDescription>
                  Sign-in will ask only for your password. Enter a code from your authenticator app,
                  or a backup code, to confirm.
                </AlertDialogDescription>
              </AlertDialogHeader>
              <div className="space-y-2">
                <Label htmlFor="two-factor-disable-code">Code</Label>
                <Input
                  id="two-factor-disable-code"
                  autoComplete="one-time-code"
                  value={code}
                  onChange={(e) => setCode(e.target.value)}
                  {...errorProps('code')}
                  required
                />
                {errorText}
              </div>
              <AlertDialogFooter>
                <AlertDialogCancel type="button" disabled={busy}>
                  Cancel
                </AlertDialogCancel>
                <Button type="submit" disabled={busy || !code.trim()}>
                  {busy ? 'Turning off…' : 'Turn off'}
                </Button>
              </AlertDialogFooter>
            </form>
          </AlertDialogContent>
        </AlertDialog>

        <AlertDialog open={dialog === 'regenerate'} onOpenChange={onDialogChange}>
          <AlertDialogContent>
            <form onSubmit={regenerate} className="space-y-4">
              <AlertDialogHeader>
                <AlertDialogTitle>Make new backup codes?</AlertDialogTitle>
                <AlertDialogDescription>
                  Your old backup codes stop working. Enter your password to confirm.
                </AlertDialogDescription>
              </AlertDialogHeader>
              <div className="space-y-2">
                <Label htmlFor="two-factor-password">Password</Label>
                <Input
                  id="two-factor-password"
                  type="password"
                  autoComplete="current-password"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  {...errorProps('password')}
                  required
                />
                {errorText}
              </div>
              <AlertDialogFooter>
                <AlertDialogCancel type="button" disabled={busy}>
                  Cancel
                </AlertDialogCancel>
                <Button type="submit" disabled={busy || !password}>
                  {busy ? 'Making codes…' : 'Make new codes'}
                </Button>
              </AlertDialogFooter>
            </form>
          </AlertDialogContent>
        </AlertDialog>
      </CardContent>
    </Card>
  )
}
