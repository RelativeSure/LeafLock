/**
 * Asks before a note key goes to a public key the user hasn't confirmed (#1001).
 * The server hands out public keys and the list of people, so the browser keeps
 * two records of its own there, both encrypted with the account key:
 * - `contact_keys`: the public key used for a person before
 * - `collaborations.access_proof`: the user gave this person access to this note
 *
 * `confirmPeople()` opens the single `PeoplePrompt` in the protected layout and
 * waits. It rejects with `PeopleRefusedError` when the user cancels; callers
 * treat that as a quiet cancel.
 */
import { create } from 'zustand'

import {
  DecryptionError,
  EncryptionLockedError,
  openAccessProof,
  openContactKey,
} from '@/lib/encryption-utils'
import type { Collaborator } from '@/services/api'

export interface PersonToConfirm {
  email: string
  publicKey: string
  /**
   * first: the user never shared with them.
   * changed: the key is not the one used before.
   * unlisted: nothing shows that the user gave them access to this note.
   */
  reason: 'first' | 'changed' | 'unlisted'
  /** Null when there is none, or it can't be decrypted. */
  rememberedKey: string | null
}

/** The user did not confirm someone. Nothing was sent. */
export class PeopleRefusedError extends Error {
  constructor() {
    super('The people were not confirmed')
    this.name = 'PeopleRefusedError'
  }
}

/** The user closed the unlock prompt or did not confirm someone: no error to show. */
export const isUserCancel = (error: unknown): boolean =>
  error instanceof EncryptionLockedError || error instanceof PeopleRefusedError

/** Null instead of DecryptionError, and for a missing value. */
async function openOrNull(
  encrypted: string | null,
  open: (encrypted: string) => Promise<string>
): Promise<string | null> {
  if (!encrypted) return null
  try {
    return await open(encrypted)
  } catch (error) {
    if (error instanceof DecryptionError) return null
    throw error
  }
}

const getRememberedKey = (email: string, encrypted: string | null) =>
  openOrNull(encrypted, (value) => openContactKey(email, value))

/** The public key this person's access was given to, or null when nothing shows that. */
export const getKeyWithAccess = (
  note: { noteId: string; keyEpoch: number },
  person: Pick<Collaborator, 'email' | 'accessProof'>
) =>
  openOrNull(person.accessProof, (proof) =>
    openAccessProof({ ...note, email: person.email }, proof)
  )

/** What to ask before sharing with someone, or null if their key is the one used before. */
export async function checkRecipient(
  email: string,
  publicKey: string,
  contactKeyEncrypted: string | null
): Promise<PersonToConfirm | null> {
  const rememberedKey = await getRememberedKey(email, contactKeyEncrypted)
  if (rememberedKey === publicKey) return null
  return { email, publicKey, reason: contactKeyEncrypted ? 'changed' : 'first', rememberedKey }
}

/** Those who can't get a new key of this note without asking the user. */
export async function findUnconfirmed(
  note: { noteId: string; keyEpoch: number },
  people: (Pick<Collaborator, 'email' | 'contactKeyEncrypted' | 'accessProof'> & {
    publicKey: string
  })[]
): Promise<PersonToConfirm[]> {
  const all = await Promise.all(
    people.map(async (person): Promise<PersonToConfirm | null> => {
      const { email, publicKey } = person
      const given = await getKeyWithAccess(note, person)
      if (given === publicKey) return null
      if (given) return { email, publicKey, reason: 'changed', rememberedKey: given }
      const rememberedKey = await getRememberedKey(email, person.contactKeyEncrypted)
      return { email, publicKey, reason: 'unlisted', rememberedKey }
    })
  )
  return all.filter((person) => person !== null)
}

interface Question {
  people: PersonToConfirm[]
  accept: () => void
  refuse: () => void
}

export const usePeoplePromptStore = create<{ question: Question | null }>(() => ({
  question: null,
}))

/** Resolves when the user confirms these people. */
export function confirmPeople(people: PersonToConfirm[]): Promise<void> {
  if (people.length === 0) return Promise.resolve()
  usePeoplePromptStore.getState().question?.refuse()
  return new Promise((resolve, reject) => {
    const close = () => usePeoplePromptStore.setState({ question: null })
    usePeoplePromptStore.setState({
      question: {
        people,
        accept: () => {
          close()
          resolve()
        },
        refuse: () => {
          close()
          reject(new PeopleRefusedError())
        },
      },
    })
  })
}
