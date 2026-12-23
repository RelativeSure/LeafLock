import type { Collaborator } from '@/services/api/socialService'
import type { Person } from './live-note'

// White text on each has a contrast of at least 4.5:1, and each has 3:1 against
// the page in both themes
const COLORS = ['#2563eb', '#c2410c', '#7c3aed', '#0f766e', '#be185d', '#15803d', '#a16207']

/** The same person has the same colour in every browser. */
export function personColor(userId: string): string {
  let hash = 0
  for (const char of userId) hash = (hash * 31 + char.charCodeAt(0)) >>> 0
  return COLORS[hash % COLORS.length]
}

interface Options {
  ownId: string | undefined
  /** The owner's email address when someone else owns the note. */
  ownerEmail: string | undefined
  /** Only the owner may ask for this. */
  getCollaborators: () => Promise<Collaborator[]>
}

/**
 * Names people the way sharing already does: the owner knows everyone's email
 * address, the others know only the owner's.
 */
export function personDescriber({ ownId, ownerEmail, getCollaborators }: Options) {
  let collaborators: Promise<Collaborator[]> = Promise.resolve([])
  const findEmail = async (userId: string) =>
    (await collaborators).find((c) => c.userId === userId)?.email

  return async (userId: string, isOwner: boolean): Promise<Person> => {
    let name: string | undefined
    if (userId === ownId) {
      name = 'You, in another window'
    } else if (ownerEmail) {
      name = isOwner ? ownerEmail : undefined
    } else {
      name = await findEmail(userId)
      if (!name) {
        collaborators = getCollaborators().catch(() => [])
        name = await findEmail(userId)
      }
    }
    return { userId, name: name ?? 'Another person', color: personColor(userId) }
  }
}
