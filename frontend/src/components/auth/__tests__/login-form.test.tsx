import { describe, it, expect, beforeEach, vi } from 'vitest'
import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { LoginForm } from '../login-form'
import { ApiError } from '@/services/api/apiClient'

const login = vi.fn()
const verifyMFA = vi.fn()
const cancelMFA = vi.fn()

vi.mock('@/services/api/authService', async () => {
  const actual = await vi.importActual<typeof import('@/services/api/authService')>(
    '@/services/api/authService'
  )
  return {
    ...actual,
    authService: {
      login: (...args: unknown[]) => login(...args),
      verifyMFA: (...args: unknown[]) => verifyMFA(...args),
      cancelMFA: () => cancelMFA(),
    },
  }
})

describe('LoginForm', () => {
  const onSuccess = vi.fn()
  const onRegister = vi.fn()
  const onForgotPassword = vi.fn()

  beforeEach(() => {
    vi.clearAllMocks()
  })

  const renderForm = () =>
    render(
      <LoginForm
        onSuccess={onSuccess}
        onRegister={onRegister}
        onForgotPassword={onForgotPassword}
      />
    )

  const fillCredentials = async () => {
    const user = userEvent.setup()
    await user.type(screen.getByLabelText('Email'), ' me@x.io ')
    await user.type(screen.getByLabelText('Password'), 'Secret-Password-1')
    await user.click(screen.getByRole('button', { name: 'Sign in' }))
    return user
  }

  it('signs in with email and password', async () => {
    login.mockResolvedValueOnce({ status: 'authenticated' })
    renderForm()

    await fillCredentials()

    await waitFor(() => expect(onSuccess).toHaveBeenCalled())
    expect(login).toHaveBeenCalledWith('me@x.io', 'Secret-Password-1')
  })

  it('shows an error for bad credentials', async () => {
    login.mockRejectedValueOnce(new ApiError('Invalid credentials', 401, 'INVALID_CREDENTIALS'))
    renderForm()

    await fillCredentials()

    expect(await screen.findByText('Invalid email or password.')).toBeInTheDocument()
    expect(onSuccess).not.toHaveBeenCalled()
  })

  it('shows the lockout message for a locked account', async () => {
    login.mockRejectedValueOnce(new ApiError('account locked', 403, 'ACCOUNT_LOCKED'))
    renderForm()

    await fillCredentials()

    expect(await screen.findByText(/account locked/i)).toBeInTheDocument()
  })

  it('asks for a verification code when MFA is required', async () => {
    login.mockResolvedValueOnce({ status: 'mfa_required' })
    verifyMFA.mockResolvedValueOnce(undefined)
    renderForm()

    const user = await fillCredentials()
    const codeInput = await screen.findByLabelText('Verification code')
    expect(onSuccess).not.toHaveBeenCalled()

    await user.type(codeInput, '123456')
    await user.click(screen.getByRole('button', { name: 'Verify' }))

    await waitFor(() => expect(onSuccess).toHaveBeenCalled())
    expect(verifyMFA).toHaveBeenCalledWith('123456')
  })

  it('shows an error for a wrong MFA code and can go back', async () => {
    login.mockResolvedValueOnce({ status: 'mfa_required' })
    verifyMFA.mockRejectedValueOnce(new ApiError('Invalid MFA code', 401, 'INVALID_MFA_CODE'))
    renderForm()

    const user = await fillCredentials()
    await user.type(await screen.findByLabelText('Verification code'), '000000')
    await user.click(screen.getByRole('button', { name: 'Verify' }))

    expect(await screen.findByText('Invalid verification code.')).toBeInTheDocument()

    await user.click(screen.getByRole('button', { name: 'Back to sign in' }))
    expect(cancelMFA).toHaveBeenCalled()
    expect(screen.getByLabelText('Email')).toBeInTheDocument()
  })

  it('links to registration and password reset', async () => {
    const user = userEvent.setup()
    renderForm()

    await user.click(screen.getByRole('button', { name: 'Create one' }))
    await user.click(screen.getByRole('button', { name: 'Forgot password?' }))

    expect(onRegister).toHaveBeenCalled()
    expect(onForgotPassword).toHaveBeenCalled()
  })
})
