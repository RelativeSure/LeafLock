/**
 * Notices when the server returns another public key for someone than the one
 * the user shared with before (#1001). The remembered key is stored encrypted
 * with the account key (`contact_keys`).
 *
 * `confirmNewKeys()` opens the single `NewKeyPrompt` in the protected layout and
 * waits. It rejects with `NewKeyRefusedError` when the user cancels; callers
 * treat that as a quiet cancel.
 */
import { create } from 'zustand'

import { DecryptionError, EncryptionLockedError, openContactKey } from '@/lib/encryption-utils'

export interface Contact {
  email: string
  publicKey: string
  contactKeyEncrypted: string | null
}

export interface NewKey {
  email: string
  publicKey: string
  /** Null when there is no remembered key, or it can't be decrypted. */
  rememberedKey: string | null
}

/** The user did not accept another public key for someone. Nothing was sent. */
export class NewKeyRefusedError extends Error {
  constructor() {
    super('The new key was not accepted')
    this.name = 'NewKeyRefusedError'
  }
}

/** The user closed the unlock prompt or refused a new key: no error to show. */
export const isUserCancel = (error: unknown): boolean =>
  error instanceof EncryptionLockedError || error instanceof NewKeyRefusedError

/** The public key the user shared with before, or null when that isn't known. */
export async function getRememberedKey(
  contact: Pick<Contact, 'email' | 'contactKeyEncrypted'>
): Promise<string | null> {
  if (!contact.contactKeyEncrypted) return null
  try {
    return await openContactKey(contact.email, contact.contactKeyEncrypted)
  } catch (error) {
    if (error instanceof DecryptionError) return null
    throw error
  }
}

/** Those whose public key is not the remembered one. */
export async function findNewKeys(contacts: Contact[]): Promise<NewKey[]> {
  const all = await Promise.all(
    contacts.map(async (contact) => ({
      email: contact.email,
      publicKey: contact.publicKey,
      rememberedKey: await getRememberedKey(contact),
    }))
  )
  return all.filter(({ publicKey, rememberedKey }) => publicKey !== rememberedKey)
}

interface Question {
  people: NewKey[]
  accept: () => void
  refuse: () => void
}

export const useNewKeyStore = create<{ question: Question | null }>(() => ({ question: null }))

/** Resolves when the user accepts these keys. */
export function confirmNewKeys(people: NewKey[]): Promise<void> {
  if (people.length === 0) return Promise.resolve()
  useNewKeyStore.getState().question?.refuse()
  return new Promise((resolve, reject) => {
    const close = () => useNewKeyStore.setState({ question: null })
    useNewKeyStore.setState({
      question: {
        people,
        accept: () => {
          close()
          resolve()
        },
        refuse: () => {
          close()
          reject(new NewKeyRefusedError())
        },
      },
    })
  })
}
