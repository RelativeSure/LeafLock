import { describe, expect, it, vi } from 'vitest'
import type { Collaborator } from '@/services/api/socialService'
import { personDescriber } from '../person'

const friend = { userId: 'friend', email: 'friend@example.com' } as Collaborator

describe('personDescriber', () => {
  it('gives the owner the email addresses, and asks again for someone new', async () => {
    const getCollaborators = vi.fn().mockResolvedValueOnce([]).mockResolvedValue([friend])
    const describe = personDescriber({ ownId: 'me', ownerEmail: undefined, getCollaborators })
    expect((await describe('friend', false)).name).toBe('Another person')
    expect((await describe('friend', false)).name).toBe('friend@example.com')
    expect((await describe('friend', false)).name).toBe('friend@example.com')
    expect(getCollaborators).toHaveBeenCalledTimes(2)
    expect((await describe('me', true)).name).toBe('You, in another window')
  })

  it('tells the others only who the owner is', async () => {
    const getCollaborators = vi.fn()
    const describe = personDescriber({ ownId: 'me', ownerEmail: 'o@example.com', getCollaborators })
    expect((await describe('owner', true)).name).toBe('o@example.com')
    expect((await describe('friend', false)).name).toBe('Another person')
    expect(getCollaborators).not.toHaveBeenCalled()
  })
})
