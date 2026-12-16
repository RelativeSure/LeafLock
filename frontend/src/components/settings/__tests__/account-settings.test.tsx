import { describe, it, expect, vi, beforeEach } from 'vitest'
import { render, screen, fireEvent, waitFor, within } from '@testing-library/react'
import { ApiError } from '@/services/api/apiClient'
import { AccountActivity } from '../account-activity'
import { DeleteAccount } from '../delete-account'

const { navigateMock, toastMock, authServiceMock } = vi.hoisted(() => ({
  navigateMock: vi.fn(),
  toastMock: { success: vi.fn(), error: vi.fn() },
  authServiceMock: { deleteAccount: vi.fn(), getAccountActivity: vi.fn() },
}))

vi.mock('@tanstack/react-router', () => ({ useNavigate: () => navigateMock }))
vi.mock('sonner', () => ({ toast: toastMock }))
vi.mock('@/services/api', () => ({ authService: authServiceMock }))

const entry = (id: string, action: string) => ({
  id,
  action,
  resource_type: 'auth',
  created_at: '2026-12-16T10:00:00Z',
})

describe('AccountActivity', () => {
  beforeEach(() => vi.clearAllMocks())

  it('lists entries with readable labels and loads older ones on request', async () => {
    authServiceMock.getAccountActivity
      .mockResolvedValueOnce({ logs: [entry('1', 'login_success')], total: 2, has_more: true })
      .mockResolvedValueOnce({ logs: [entry('2', 'some.new_action')], total: 2, has_more: false })
    render(<AccountActivity />)

    const list = await screen.findByRole('list', { name: 'Account activity' })
    expect(within(list).getByText('Signed in')).toBeInTheDocument()

    fireEvent.click(screen.getByRole('button', { name: 'Show older activity' }))
    await waitFor(() => expect(within(list).getByText('some.new_action')).toBeInTheDocument())
    expect(authServiceMock.getAccountActivity).toHaveBeenLastCalledWith(1, 50)
    expect(screen.queryByRole('button', { name: 'Show older activity' })).not.toBeInTheDocument()
  })

  it('offers a retry when loading fails', async () => {
    authServiceMock.getAccountActivity
      .mockRejectedValueOnce(new Error('500'))
      .mockResolvedValueOnce({ logs: [], total: 0, has_more: false })
    render(<AccountActivity />)

    fireEvent.click(await screen.findByRole('button', { name: 'Try again' }))
    expect(await screen.findByText('No activity yet.')).toBeInTheDocument()
  })
})

describe('DeleteAccount', () => {
  beforeEach(() => vi.clearAllMocks())

  const openAndSubmit = (password: string) => {
    fireEvent.click(screen.getByRole('button', { name: 'Delete account' }))
    const dialog = screen.getByRole('alertdialog')
    fireEvent.change(within(dialog).getByLabelText('Password'), { target: { value: password } })
    fireEvent.click(within(dialog).getByRole('button', { name: 'Delete account' }))
    return dialog
  }

  it('deletes the account and goes to the login page', async () => {
    authServiceMock.deleteAccount.mockResolvedValue(undefined)
    render(<DeleteAccount />)
    openAndSubmit('correct horse')

    await waitFor(() => expect(navigateMock).toHaveBeenCalledWith({ to: '/login' }))
    expect(authServiceMock.deleteAccount).toHaveBeenCalledWith('correct horse')
    expect(toastMock.success).toHaveBeenCalledWith('Account deleted')
  })

  it('keeps the dialog open and says so when the password is wrong', async () => {
    authServiceMock.deleteAccount.mockRejectedValue(new ApiError('Invalid password', 403))
    render(<DeleteAccount />)
    const dialog = openAndSubmit('wrong')

    expect(await within(dialog).findByRole('alert')).toHaveTextContent(
      'That password is wrong. Your account was not deleted.'
    )
    expect(navigateMock).not.toHaveBeenCalled()
  })
})
