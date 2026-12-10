import { describe, it, expect, vi, beforeEach } from 'vitest'
import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { ResetPasswordForm } from '../reset-password-form'

const verifyResetToken = vi.fn()
const confirmPasswordReset = vi.fn()

vi.mock('@/services/api/authService', async () => {
  const actual = await vi.importActual<typeof import('@/services/api/authService')>(
    '@/services/api/authService'
  )
  return {
    ...actual,
    authService: {
      verifyResetToken: (...args: unknown[]) => verifyResetToken(...args),
      confirmPasswordReset: (...args: unknown[]) => confirmPasswordReset(...args),
    },
  }
})

describe('ResetPasswordForm', () => {
  const onDone = vi.fn()

  beforeEach(() => {
    vi.clearAllMocks()
  })

  it('shows an expired notice for an invalid token', async () => {
    verifyResetToken.mockResolvedValueOnce(false)
    render(<ResetPasswordForm token="bad" onDone={onDone} />)

    expect(await screen.findByText('Link expired')).toBeInTheDocument()
  })

  it('shows an expired notice without a token', async () => {
    render(<ResetPasswordForm token="" onDone={onDone} />)

    expect(await screen.findByText('Link expired')).toBeInTheDocument()
    expect(verifyResetToken).not.toHaveBeenCalled()
  })

  it('sets a new password', async () => {
    verifyResetToken.mockResolvedValueOnce(true)
    confirmPasswordReset.mockResolvedValueOnce(undefined)
    const user = userEvent.setup()
    render(<ResetPasswordForm token="t0k" onDone={onDone} />)

    await user.type(await screen.findByLabelText('New password'), 'Secret-Password-1')
    await user.type(screen.getByLabelText('Confirm new password'), 'Secret-Password-1')
    await user.click(screen.getByRole('button', { name: 'Update password' }))

    expect(await screen.findByText('Password updated')).toBeInTheDocument()
    expect(confirmPasswordReset).toHaveBeenCalledWith('t0k', 'Secret-Password-1')

    await user.click(screen.getByRole('button', { name: 'Back to sign in' }))
    expect(onDone).toHaveBeenCalled()
  })

  it('rejects a weak password locally', async () => {
    verifyResetToken.mockResolvedValueOnce(true)
    const user = userEvent.setup()
    render(<ResetPasswordForm token="t0k" onDone={onDone} />)

    await user.type(await screen.findByLabelText('New password'), 'weak')
    await user.type(screen.getByLabelText('Confirm new password'), 'weak')
    await user.click(screen.getByRole('button', { name: 'Update password' }))

    await waitFor(() => expect(screen.getByText(/password needs/i)).toBeInTheDocument())
    expect(confirmPasswordReset).not.toHaveBeenCalled()
  })
})
