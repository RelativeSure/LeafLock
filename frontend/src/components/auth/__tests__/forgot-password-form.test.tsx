import { describe, it, expect, vi, beforeEach } from 'vitest'
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { ForgotPasswordForm } from '../forgot-password-form'
import { ApiError } from '@/services/api/apiClient'

const requestPasswordReset = vi.fn()

vi.mock('@/services/api/authService', async () => {
  const actual = await vi.importActual<typeof import('@/services/api/authService')>(
    '@/services/api/authService'
  )
  return {
    ...actual,
    authService: {
      requestPasswordReset: (...args: unknown[]) => requestPasswordReset(...args),
    },
  }
})

describe('ForgotPasswordForm', () => {
  const onBack = vi.fn()

  beforeEach(() => {
    vi.clearAllMocks()
  })

  const submit = async (email = 'me@x.io') => {
    const user = userEvent.setup()
    render(<ForgotPasswordForm onBack={onBack} />)
    await user.type(screen.getByLabelText('Email'), email)
    await user.click(screen.getByRole('button', { name: 'Send reset link' }))
    return user
  }

  it('requests a reset link and shows the server message', async () => {
    requestPasswordReset.mockResolvedValueOnce(
      'If the email exists, a password reset link has been sent'
    )

    await submit()

    expect(requestPasswordReset).toHaveBeenCalledWith('me@x.io')
    expect(await screen.findByText('Check your email')).toBeInTheDocument()
    expect(screen.getByText(/password reset link has been sent/)).toBeInTheDocument()
  })

  it('shows an error when the request fails', async () => {
    requestPasswordReset.mockRejectedValueOnce(new ApiError('Too many', 429))

    await submit()

    expect(await screen.findByText(/too many attempts/i)).toBeInTheDocument()
  })

  it('returns to sign in', async () => {
    const user = userEvent.setup()
    render(<ForgotPasswordForm onBack={onBack} />)

    await user.click(screen.getByRole('button', { name: 'Back to sign in' }))

    expect(onBack).toHaveBeenCalled()
  })
})
