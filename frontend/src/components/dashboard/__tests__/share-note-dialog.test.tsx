import { beforeEach, describe, expect, it, vi } from 'vitest'
import { fireEvent, render, screen, waitFor } from '@testing-library/react'
import { ShareNoteDialog } from '../share-note-dialog'
import { EncryptionLockedError } from '@/lib/encryption-utils'
import { socialService } from '@/services/api'
import { authService } from '@/services/api/authService'
import { removeCollaborator, shareNoteWith } from '@/stores/collaborators'

vi.mock('@/stores/collaborators', () => ({ shareNoteWith: vi.fn(), removeCollaborator: vi.fn() }))

const friend = {
  userId: 'u1',
  email: 'friend@example.com',
  permission: 'read' as const,
  publicKey: btoa('f'.repeat(32)),
}
const refused = (code: string, status: number, message = code) =>
  Object.assign(new Error(message), { code, status })

describe('ShareNoteDialog', () => {
  const list = vi.spyOn(socialService, 'getCollaborators')

  beforeEach(() => {
    vi.clearAllMocks()
    vi.mocked(shareNoteWith).mockReset().mockResolvedValue(undefined)
    list.mockReset().mockResolvedValue([])
    vi.spyOn(authService, 'getPublicKey').mockResolvedValue(btoa('m'.repeat(32)))
  })

  const open = async () => {
    render(<ShareNoteDialog noteId="n1" open onOpenChange={vi.fn()} />)
    await waitFor(() => expect(list).toHaveBeenCalled())
  }
  const share = (email: string) => {
    fireEvent.change(screen.getByLabelText('Email address'), { target: { value: email } })
    fireEvent.click(screen.getByRole('button', { name: 'Share' }))
  }

  it('shares read-only by default and lists the person with their key code', async () => {
    await open()
    list.mockResolvedValue([friend])
    share(' friend@example.com ')
    expect(await screen.findByRole('button', { name: 'Remove friend@example.com' })).toBeVisible()
    expect(shareNoteWith).toHaveBeenCalledWith('n1', 'friend@example.com', 'read')
    expect(screen.getByLabelText('Email address')).toHaveValue('')
    const code = /^([0-9a-f]{4} ){4}[0-9a-f]{4}$/
    // Theirs and the user's own, to compare
    await waitFor(() => expect(screen.getAllByText(code)).toHaveLength(2))
  })

  it.each([
    ['USER_NOT_FOUND', 404, /nobody on this server/i],
    ['NO_KEYS', 409, /sign in once/i],
    ['ALREADY_SHARED', 409, /already share/i],
  ])('explains %s', async (code, status, text) => {
    vi.mocked(shareNoteWith).mockRejectedValue(refused(code, status))
    await open()
    share('friend@example.com')
    expect(await screen.findByRole('alert')).toHaveTextContent(text)
  })

  it('stays quiet when the user cancels unlocking', async () => {
    vi.mocked(shareNoteWith).mockRejectedValue(new EncryptionLockedError())
    await open()
    share('friend@example.com')
    await waitFor(() => expect(screen.getByRole('button', { name: 'Share' })).toBeEnabled())
    expect(screen.queryByRole('alert')).not.toBeInTheDocument()
  })

  it('asks before it takes away access', async () => {
    list.mockResolvedValue([friend])
    await open()
    fireEvent.click(await screen.findByRole('button', { name: 'Remove friend@example.com' }))
    expect(removeCollaborator).not.toHaveBeenCalled()
    fireEvent.click(await screen.findByRole('button', { name: 'Remove' }))
    await waitFor(() => expect(removeCollaborator).toHaveBeenCalledWith('n1', 'u1'))
  })
})
