import { describe, it, expect, vi, beforeEach } from 'vitest'
import { render, screen, fireEvent, waitFor, within } from '@testing-library/react'
import { ApiError } from '@/services/api/apiClient'
import type { ApiKey } from '@/services/api/types'
import { ApiKeys } from '../api-keys'

const { toastMock, authServiceMock } = vi.hoisted(() => ({
  toastMock: { success: vi.fn(), error: vi.fn() },
  authServiceMock: { getApiKeys: vi.fn(), createApiKey: vi.fn(), revokeApiKey: vi.fn() },
}))
vi.mock('sonner', () => ({ toast: toastMock }))
vi.mock('@/services/api', () => ({ authService: authServiceMock }))

const apiKey = (changes: Partial<ApiKey> = {}): ApiKey => ({
  id: 'key-1',
  name: 'Backup script',
  access: 'read',
  created_at: '2026-12-01T10:00:00Z',
  expires_at: '2999-01-01T10:00:00Z',
  last_used_at: null,
  ...changes,
})

describe('ApiKeys', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    authServiceMock.getApiKeys.mockResolvedValue([])
  })

  const openAndSubmit = async (password: string) => {
    fireEvent.click(await screen.findByRole('button', { name: 'Create API key' }))
    const dialog = screen.getByRole('dialog')
    fireEvent.change(within(dialog).getByLabelText('Name'), { target: { value: ' Script ' } })
    fireEvent.change(within(dialog).getByLabelText('Your password'), {
      target: { value: password },
    })
    fireEvent.click(within(dialog).getByRole('button', { name: 'Create key' }))
    return dialog
  }

  it('creates a read-only key for 90 days by default and shows it once', async () => {
    authServiceMock.createApiKey.mockResolvedValue('llk_new')
    render(<ApiKeys />)
    const dialog = await openAndSubmit('pw')

    expect(await within(dialog).findByLabelText('API key')).toHaveValue('llk_new')
    expect(authServiceMock.createApiKey).toHaveBeenCalledWith({
      name: 'Script',
      access: 'read',
      expires_in_days: 90,
      password: 'pw',
    })
    // Only Done closes it: the key can't be shown again
    fireEvent.keyDown(dialog, { key: 'Escape' })
    expect(within(dialog).queryByRole('button', { name: 'Close' })).not.toBeInTheDocument()
    expect(within(dialog).getByLabelText('API key')).toHaveValue('llk_new')
    fireEvent.click(within(dialog).getByRole('button', { name: 'Done' }))
    expect(screen.queryByDisplayValue('llk_new')).not.toBeInTheDocument()
    expect(authServiceMock.getApiKeys).toHaveBeenCalledTimes(2)
  })

  it('says when the password is wrong and keeps the form', async () => {
    authServiceMock.createApiKey.mockRejectedValue(new ApiError('Invalid password', 403))
    render(<ApiKeys />)
    const dialog = await openAndSubmit('nope')

    expect(await within(dialog).findByRole('alert')).toHaveTextContent('That password is wrong.')
    expect(within(dialog).getByLabelText('Name')).toHaveValue(' Script ')
  })

  it('marks expired keys and revokes after asking', async () => {
    authServiceMock.getApiKeys
      .mockResolvedValueOnce([
        apiKey(),
        apiKey({ id: 'old', name: 'Old', expires_at: '2020-01-01' }),
      ])
      .mockResolvedValueOnce([])
    render(<ApiKeys />)

    const list = await screen.findByRole('list', { name: 'API keys' })
    expect(within(list).getAllByText(/^expired /)).toHaveLength(1)

    fireEvent.click(within(list).getByRole('button', { name: 'Revoke Backup script' }))
    expect(authServiceMock.revokeApiKey).not.toHaveBeenCalled()
    fireEvent.click(within(screen.getByRole('alertdialog')).getByRole('button', { name: 'Revoke' }))
    await waitFor(() => expect(authServiceMock.revokeApiKey).toHaveBeenCalledWith('key-1'))
    expect(await screen.findByText('No API keys yet.')).toBeInTheDocument()
  })

  it('offers a retry when loading fails', async () => {
    authServiceMock.getApiKeys.mockRejectedValueOnce(new Error('500'))
    render(<ApiKeys />)
    fireEvent.click(await screen.findByRole('button', { name: 'Try again' }))
    expect(await screen.findByText('No API keys yet.')).toBeInTheDocument()
  })
})
