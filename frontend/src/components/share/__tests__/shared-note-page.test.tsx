import { beforeEach, describe, expect, it, vi } from 'vitest'
import { fireEvent, render, screen } from '@testing-library/react'
import { DecryptionError, decryptSharedNote } from '@/lib/encryption-utils'
import { ApiError, socialService } from '@/services/api'
import { SharedNotePage } from '../shared-note-page'

vi.mock('@/lib/encryption-utils', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@/lib/encryption-utils')>()),
  decryptSharedNote: vi.fn(),
}))

const getSharedNote = vi.spyOn(socialService, 'getSharedNote')
const response = {
  title_encrypted: 'enc-title',
  content_encrypted: 'enc-content',
  key_encrypted: 'enc-key',
  created_at: '2026-12-01T10:00:00Z',
  updated_at: '2026-12-02T10:00:00Z',
}
const refuse = (status: number, message: string) => new ApiError(message, status)

describe('SharedNotePage', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    getSharedNote.mockResolvedValue(response)
    vi.mocked(decryptSharedNote).mockResolvedValue({
      title: 'Plan',
      content:
        '<p>Hello<script>alert(1)</script><img src="x" onerror="alert(1)"></p>' +
        '<p><a data-note-link="n2" data-title="Other note" href="#note-n2">Other note</a></p>' +
        '<p><a href="javascript:alert(1)">bad</a></p>',
    })
  })

  it('shows the note read-only, without scripts or links to other notes', async () => {
    const { container } = render(<SharedNotePage token="tok" secret="sec" />)
    expect(await screen.findByRole('heading', { name: 'Plan' })).toBeInTheDocument()
    expect(screen.getByText('Hello')).toBeInTheDocument()
    expect(screen.getByText('Other note').closest('a')).toBeNull()
    // ProseMirror adds an <img> without src after some inline nodes
    expect(container.querySelector('script, img[src], [onerror], [href^="javascript"]')).toBeNull()
    expect(container.querySelector('[contenteditable="true"]')).toBeNull()
    // The secret goes to the decryption only
    expect(getSharedNote).toHaveBeenCalledWith('tok', undefined)
    expect(decryptSharedNote).toHaveBeenCalledWith(expect.anything(), 'sec')
  })

  it('does not ask the server when the link has no secret', () => {
    render(<SharedNotePage token="tok" secret="" />)
    expect(screen.getByText(/this link is incomplete/i)).toBeInTheDocument()
    expect(getSharedNote).not.toHaveBeenCalled()
  })

  it('asks for the password and reports a wrong one', async () => {
    getSharedNote.mockRejectedValue(refuse(401, 'Password required'))
    render(<SharedNotePage token="tok" secret="sec" />)
    const input = await screen.findByLabelText('Password')
    expect(screen.queryByText('Incorrect password')).not.toBeInTheDocument()

    fireEvent.change(input, { target: { value: 'nope' } })
    fireEvent.click(screen.getByRole('button', { name: 'Open note' }))
    expect(await screen.findByText('Incorrect password')).toBeInTheDocument()

    getSharedNote.mockResolvedValue(response)
    fireEvent.click(screen.getByRole('button', { name: 'Open note' }))
    expect(await screen.findByRole('heading', { name: 'Plan' })).toBeInTheDocument()
    expect(getSharedNote).toHaveBeenLastCalledWith('tok', 'nope')
  })

  it.each([
    [refuse(403, 'This share link has been revoked'), 'This share link has been revoked.'],
    [refuse(404, 'Share link not found'), 'There is no note at this link.'],
    [refuse(500, 'boom'), 'Could not load the note. Reload to try again.'],
  ])('explains why a link does not open: %s', async (error, message) => {
    getSharedNote.mockRejectedValue(error)
    render(<SharedNotePage token="tok" secret="sec" />)
    expect(await screen.findByText(message)).toBeInTheDocument()
  })

  it('never shows text it could not decrypt', async () => {
    vi.mocked(decryptSharedNote).mockRejectedValue(new DecryptionError('no'))
    render(<SharedNotePage token="tok" secret="sec" />)
    expect(await screen.findByText(/this link is incomplete/i)).toBeInTheDocument()
    expect(screen.queryByText(/enc-/)).not.toBeInTheDocument()
  })
})
