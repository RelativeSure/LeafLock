import { beforeEach, describe, expect, it, vi } from 'vitest'
import { fireEvent, render, screen, waitFor } from '@testing-library/react'
import { ShareNoteDialog } from '../share-note-dialog'
import { EncryptionLockedError, publicKeyCode } from '@/lib/encryption-utils'
import { socialService } from '@/services/api'
import { authService } from '@/services/api/authService'
import { getPeople, removeCollaborator, shareNoteWith } from '@/stores/collaborators'
import { PeopleRefusedError } from '@/stores/contactKeys'

vi.mock('@/stores/collaborators', () => ({
  getPeople: vi.fn(),
  shareNoteWith: vi.fn(),
  removeCollaborator: vi.fn(),
}))

const friend = {
  userId: 'u1',
  email: 'friend@example.com',
  permission: 'read' as const,
  publicKey: btoa('f'.repeat(32)),
  contactKeyEncrypted: 'sealed',
  accessProof: 'proof',
  keyWithAccess: btoa('f'.repeat(32)),
}
const refused = (code: string, status: number, message = code) =>
  Object.assign(new Error(message), { code, status })

describe('ShareNoteDialog', () => {
  const list = vi.mocked(getPeople)

  beforeEach(() => {
    vi.clearAllMocks()
    vi.mocked(shareNoteWith).mockReset().mockResolvedValue(undefined)
    list.mockReset().mockResolvedValue({ people: [], lostAccess: [] })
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
    list.mockResolvedValue({ people: [friend], lostAccess: [] })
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

  it.each([
    ['unlocking', new EncryptionLockedError()],
    ['confirming someone', new PeopleRefusedError()],
  ])('stays quiet when the user cancels %s', async (_what, error) => {
    vi.mocked(shareNoteWith).mockRejectedValue(error)
    await open()
    share('friend@example.com')
    await waitFor(() => expect(screen.getByRole('button', { name: 'Share' })).toBeEnabled())
    expect(screen.queryByRole('alert')).not.toBeInTheDocument()
  })

  it('shows the code of the key with access and says when the server has another', async () => {
    const other = btoa('e'.repeat(32))
    list.mockResolvedValue({ people: [{ ...friend, publicKey: other }], lostAccess: [] })
    await open()
    expect(await screen.findByText(/returns a different key/)).toBeVisible()
    expect(await screen.findByText(await publicKeyCode(friend.publicKey))).toBeVisible()
    expect(screen.queryByText(await publicKeyCode(other))).not.toBeInTheDocument()
  })

  it('offers to share again with someone who lost access, with the same permission', async () => {
    const lost = { userId: 'u2', email: 'lost@example.com', permission: 'write' as const }
    list.mockResolvedValue({ people: [], lostAccess: [lost] })
    const dismiss = vi.spyOn(socialService, 'dismissLostAccess').mockResolvedValue(undefined)
    vi.mocked(shareNoteWith).mockRejectedValueOnce(refused('NO_KEYS', 409))
    await open()
    const again = await screen.findByRole('button', { name: 'Share again with lost@example.com' })
    fireEvent.click(again)
    expect(await screen.findByRole('alert')).toHaveTextContent(/sign in once/i)
    fireEvent.click(again)
    await waitFor(() => expect(shareNoteWith).toHaveBeenCalledTimes(2))
    expect(shareNoteWith).toHaveBeenLastCalledWith('n1', 'lost@example.com', 'write')

    await waitFor(() => expect(again).toBeEnabled())
    list.mockResolvedValue({ people: [], lostAccess: [] })
    fireEvent.click(screen.getByRole('button', { name: 'Dismiss lost@example.com' }))
    await waitFor(() => expect(again).not.toBeInTheDocument())
    expect(dismiss).toHaveBeenCalledWith('n1', 'u2')
  })

  it('asks before it takes away access', async () => {
    list.mockResolvedValue({ people: [friend], lostAccess: [] })
    await open()
    fireEvent.click(await screen.findByRole('button', { name: 'Remove friend@example.com' }))
    expect(removeCollaborator).not.toHaveBeenCalled()
    fireEvent.click(await screen.findByRole('button', { name: 'Remove' }))
    await waitFor(() => expect(removeCollaborator).toHaveBeenCalledWith('n1', 'u1'))
  })
})
