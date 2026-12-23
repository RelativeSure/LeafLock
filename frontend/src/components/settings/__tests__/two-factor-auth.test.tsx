import { describe, it, expect, vi, beforeEach } from 'vitest'
import { render, screen, fireEvent, waitFor, within } from '@testing-library/react'
import { TwoFactorAuth } from '../two-factor-auth'
import { ApiError } from '@/services/api/apiClient'
import { useAuthStore } from '@/stores/authStore'

const { authMock, toastMock } = vi.hoisted(() => ({
  authMock: {
    getMFAStatus: vi.fn(),
    beginMFASetup: vi.fn(),
    enableMFA: vi.fn(),
    disableMFA: vi.fn(),
    regenerateBackupCodes: vi.fn(),
  },
  toastMock: { success: vi.fn(), error: vi.fn() },
}))

vi.mock('@/services/api/authService', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@/services/api/authService')>()),
  authService: authMock,
}))
vi.mock('sonner', () => ({ toast: toastMock }))

const codes = Array.from({ length: 10 }, (_, i) => `AAAA-BBBB-CCC${i}`)
const off = { enabled: false, backupCodesRemaining: 0 }
const on = (remaining = 10) => ({ enabled: true, backupCodesRemaining: remaining })

describe('TwoFactorAuth', () => {
  beforeEach(() => {
    vi.clearAllMocks()
  })

  it('turns two-factor sign-in on and shows the backup codes once', async () => {
    authMock.getMFAStatus.mockResolvedValueOnce(off).mockResolvedValueOnce(on())
    authMock.beginMFASetup.mockResolvedValue({
      secret: 'JBSWY3DPEHPK3PXP',
      otpauthUrl: 'otpauth://totp/LeafLock:me@example.com?secret=JBSWY3DPEHPK3PXP&issuer=LeafLock',
    })
    authMock.enableMFA
      .mockRejectedValueOnce(new ApiError('invalid verification code', 400, 'INVALID_MFA_CODE'))
      .mockResolvedValueOnce(codes)
    render(<TwoFactorAuth />)

    fireEvent.click(await screen.findByRole('button', { name: 'Turn on two-factor sign-in' }))
    expect(await screen.findByRole('img', { name: /QR code/ })).toBeInTheDocument()
    expect(screen.getByLabelText('Setup key')).toHaveValue('JBSWY3DPEHPK3PXP')

    const input = screen.getByLabelText('Code from the app')
    const submit = screen.getByRole('button', { name: 'Turn on' })
    fireEvent.change(input, { target: { value: '000000' } })
    expect(submit).toBeDisabled()
    fireEvent.change(screen.getByLabelText('Password'), { target: { value: ' my password ' } })
    fireEvent.click(submit)
    expect(await screen.findByRole('alert')).toHaveTextContent('Invalid verification code.')
    expect(input).toBeInvalid()
    expect(input).toHaveAccessibleDescription('Invalid verification code.')
    expect(screen.getByLabelText('Password')).not.toHaveAttribute('aria-invalid')

    fireEvent.change(input, { target: { value: ' 123456 ' } })
    fireEvent.click(screen.getByRole('button', { name: 'Turn on' }))
    const list = await screen.findByRole('list', { name: 'Backup codes' })
    expect(authMock.enableMFA).toHaveBeenLastCalledWith(
      'JBSWY3DPEHPK3PXP',
      '123456',
      ' my password '
    )
    expect(list.querySelectorAll('li')).toHaveLength(10)

    fireEvent.click(screen.getByRole('button', { name: 'I saved them' }))
    expect(await screen.findByText(/10 of 10 backup codes left/)).toBeInTheDocument()
    expect(screen.queryByRole('list', { name: 'Backup codes' })).not.toBeInTheDocument()
  })

  it('marks the password, not the code, when the password is wrong at setup', async () => {
    authMock.getMFAStatus.mockResolvedValue(off)
    authMock.beginMFASetup.mockResolvedValue({
      secret: 'S',
      otpauthUrl: 'otpauth://totp/x?secret=S',
    })
    authMock.enableMFA
      .mockRejectedValueOnce(new ApiError('invalid password', 401, 'INVALID_CREDENTIALS'))
      .mockRejectedValueOnce(new ApiError('Network error occurred', undefined, 'NETWORK_ERROR'))
    render(<TwoFactorAuth />)

    fireEvent.click(await screen.findByRole('button', { name: 'Turn on two-factor sign-in' }))
    const password = await screen.findByLabelText('Password')
    const code = screen.getByLabelText('Code from the app')
    expect(password).toHaveAttribute('autocomplete', 'current-password')
    fireEvent.change(password, { target: { value: 'wrong' } })
    fireEvent.change(code, { target: { value: '123456' } })
    fireEvent.click(screen.getByRole('button', { name: 'Turn on' }))

    expect(await screen.findByRole('alert')).toHaveTextContent('That password is wrong.')
    expect(password).toHaveAttribute('aria-invalid', 'true')
    expect(password).toHaveAccessibleDescription('That password is wrong.')
    expect(code).not.toHaveAttribute('aria-invalid')
    expect(code).toHaveValue('123456')

    // A failure that is neither field's fault marks neither
    fireEvent.click(screen.getByRole('button', { name: 'Turn on' }))
    expect(await screen.findByText(/Cannot reach the server/)).toBeInTheDocument()
    expect(password).not.toHaveAttribute('aria-invalid')
    expect(code).not.toHaveAttribute('aria-invalid')
  })

  it('gives password managers the email as the username, not the setup key', async () => {
    useAuthStore.setState({ user: { id: 'u1', email: 'me@example.com', isAdmin: false } })
    authMock.getMFAStatus.mockResolvedValue(off)
    authMock.beginMFASetup.mockResolvedValue({
      secret: 'S',
      otpauthUrl: 'otpauth://totp/x?secret=S',
    })
    const { container } = render(<TwoFactorAuth />)

    fireEvent.click(await screen.findByRole('button', { name: 'Turn on two-factor sign-in' }))
    const setupKey = await screen.findByLabelText('Setup key')
    const username = container.querySelector('input[autocomplete="username"]')
    expect(username).toHaveValue('me@example.com')
    expect(username).not.toBeVisible()
    expect(setupKey).toHaveAttribute('autocomplete', 'off')
  })

  it('can cancel the setup', async () => {
    authMock.getMFAStatus.mockResolvedValue(off)
    authMock.beginMFASetup.mockResolvedValue({
      secret: 'S',
      otpauthUrl: 'otpauth://totp/x?secret=S',
    })
    render(<TwoFactorAuth />)

    fireEvent.click(await screen.findByRole('button', { name: 'Turn on two-factor sign-in' }))
    fireEvent.click(await screen.findByRole('button', { name: 'Cancel' }))
    expect(screen.getByRole('button', { name: 'Turn on two-factor sign-in' })).toBeInTheDocument()
    expect(authMock.enableMFA).not.toHaveBeenCalled()
  })

  it('turns it off with a code', async () => {
    authMock.getMFAStatus.mockResolvedValue(on(7))
    authMock.disableMFA.mockResolvedValue(undefined)
    render(<TwoFactorAuth />)

    expect(await screen.findByText(/7 of 10 backup codes left/)).toBeInTheDocument()
    fireEvent.click(screen.getByRole('button', { name: 'Turn off' }))
    fireEvent.change(await screen.findByLabelText('Code'), { target: { value: 'AAAA-BBBB-CCC1' } })
    fireEvent.click(
      within(screen.getByRole('alertdialog')).getByRole('button', { name: 'Turn off' })
    )

    expect(
      await screen.findByRole('button', { name: 'Turn on two-factor sign-in' })
    ).toBeInTheDocument()
    expect(authMock.disableMFA).toHaveBeenCalledWith('AAAA-BBBB-CCC1')
    expect(toastMock.success).toHaveBeenCalledWith('Two-factor sign-in is off')
  })

  it('makes new backup codes after the password, and says when it is wrong', async () => {
    authMock.getMFAStatus.mockResolvedValue(on(2))
    authMock.regenerateBackupCodes
      .mockRejectedValueOnce(new ApiError('invalid password', 401, 'INVALID_CREDENTIALS'))
      .mockResolvedValueOnce(codes)
    render(<TwoFactorAuth />)

    fireEvent.click(await screen.findByRole('button', { name: 'New backup codes' }))
    const password = await screen.findByLabelText('Password')
    fireEvent.change(password, { target: { value: 'wrong' } })
    fireEvent.click(screen.getByRole('button', { name: 'Make new codes' }))
    expect(await screen.findByRole('alert')).toHaveTextContent('That password is wrong.')

    fireEvent.change(password, { target: { value: 'right' } })
    fireEvent.click(screen.getByRole('button', { name: 'Make new codes' }))
    expect(await screen.findByRole('list', { name: 'Backup codes' })).toBeInTheDocument()
    expect(authMock.regenerateBackupCodes).toHaveBeenLastCalledWith('right')
  })

  it('says so when the status cannot be loaded', async () => {
    authMock.getMFAStatus.mockRejectedValue(new Error('offline'))
    render(<TwoFactorAuth />)
    await waitFor(() => expect(toastMock.error).toHaveBeenCalled())
  })
})
