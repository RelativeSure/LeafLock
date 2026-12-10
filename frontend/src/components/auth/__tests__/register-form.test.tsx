import { describe, it, expect, beforeEach, vi } from 'vitest'
import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { RegisterForm } from '../register-form'
import { ApiError } from '@/services/api/apiClient'

const register = vi.fn()
const login = vi.fn()
const isRegistrationEnabled = vi.fn()
const cancelMFA = vi.fn()

vi.mock('@/services/api/authService', async () => {
  const actual = await vi.importActual<typeof import('@/services/api/authService')>(
    '@/services/api/authService'
  )
  return {
    ...actual,
    authService: {
      register: (...args: unknown[]) => register(...args),
      login: (...args: unknown[]) => login(...args),
      isRegistrationEnabled: () => isRegistrationEnabled(),
      cancelMFA: () => cancelMFA(),
    },
  }
})

const STRONG = 'Secret-Password-1'

describe('RegisterForm', () => {
  const onSuccess = vi.fn()
  const onLogin = vi.fn()

  beforeEach(() => {
    vi.clearAllMocks()
    isRegistrationEnabled.mockResolvedValue(true)
  })

  const renderForm = () => render(<RegisterForm onSuccess={onSuccess} onLogin={onLogin} />)

  const fill = async (password: string, confirm = password) => {
    const user = userEvent.setup()
    await waitFor(() =>
      expect(screen.getByRole('button', { name: 'Create account' })).not.toBeDisabled()
    )
    await user.type(screen.getByLabelText('Email'), 'new@x.io')
    await user.type(screen.getByLabelText('Password'), password)
    await user.type(screen.getByLabelText('Confirm password'), confirm)
    await user.click(screen.getByRole('button', { name: 'Create account' }))
  }

  it('registers, then signs in with the same credentials', async () => {
    register.mockResolvedValueOnce({ message: 'accepted' })
    login.mockResolvedValueOnce({ status: 'authenticated' })
    renderForm()

    await fill(STRONG)

    await waitFor(() => expect(onSuccess).toHaveBeenCalled())
    expect(register).toHaveBeenCalledWith('new@x.io', STRONG)
    expect(login).toHaveBeenCalledWith('new@x.io', STRONG)
  })

  it('shows the server message when the automatic sign-in fails', async () => {
    register.mockResolvedValueOnce({ message: 'Registration request accepted.' })
    login.mockRejectedValueOnce(new ApiError('Invalid credentials', 401))
    renderForm()

    await fill(STRONG)

    expect(await screen.findByText('Registration request accepted.')).toBeInTheDocument()
    expect(onSuccess).not.toHaveBeenCalled()
  })

  it('enforces the password rules before calling the server', async () => {
    renderForm()

    await fill('short')

    expect(await screen.findByText(/does not meet the requirements/i)).toBeInTheDocument()
    expect(register).not.toHaveBeenCalled()
  })

  it('requires matching passwords', async () => {
    renderForm()

    await fill(STRONG, `${STRONG}x`)

    expect(await screen.findByText('Passwords do not match.')).toBeInTheDocument()
    expect(register).not.toHaveBeenCalled()
  })

  it('shows a message when the server rejects registration', async () => {
    register.mockRejectedValueOnce(new ApiError('disabled', 403, 'REGISTRATION_DISABLED'))
    renderForm()

    await fill(STRONG)

    expect(await screen.findByText('Registration is currently disabled.')).toBeInTheDocument()
  })

  it('shows a closed notice when registration is disabled', async () => {
    isRegistrationEnabled.mockResolvedValueOnce(false)
    renderForm()

    expect(await screen.findByText('Registration closed')).toBeInTheDocument()
    await userEvent.setup().click(screen.getByRole('button', { name: 'Back to sign in' }))
    expect(onLogin).toHaveBeenCalled()
  })
})
