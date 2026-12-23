/**
 * Asks before a note key goes to a public key or a share link the user hasn't
 * confirmed (#1001, #1005). The server hands out public keys and the lists of
 * people and links, so the browser keeps records of its own there, encrypted
 * with the account key:
 * - `contact_keys`: the public key used for a person before
 * - `collaborations.access_proof`: the user gave this person access to this note
 * - `share_links.access_proof`: the user made this link for this note
 *
 * `confirmAccess()` opens the single `PeoplePrompt` in the protected layout and
 * waits. It rejects with `PeopleRefusedError` when the user cancels; callers
 * treat that as a quiet cancel.
 */
import { create } from 'zustand'

import {
  DecryptionError,
  EncryptionLockedError,
  openAccessProof,
  openContactKey,
  openLinkProof,
  openOwnerLink,
  readNoteKeyId,
} from '@/lib/encryption-utils'
import type { Collaborator, Note, ShareLink } from '@/services/api'
import { OldKeyRefusedError } from '@/stores/knownNoteKeys'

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

/** A link without a valid proof. */
export interface LinkToConfirm {
  id: string
  token: string
  createdAt: string
}

/** The user did not confirm someone, or a link. Nothing was sent. */
export class PeopleRefusedError extends Error {
  constructor() {
    super('The access was not confirmed')
    this.name = 'PeopleRefusedError'
  }
}

/** The user closed the unlock prompt, or did not confirm someone, a link or an older key: no error to show. */
export const isUserCancel = (error: unknown): boolean =>
  error instanceof EncryptionLockedError ||
  error instanceof PeopleRefusedError ||
  error instanceof OldKeyRefusedError

/** Null instead of DecryptionError, and for a missing value. */
async function openOrNull<T>(
  encrypted: string | null,
  open: (encrypted: string) => Promise<T>
): Promise<T | null> {
  if (!encrypted) return null
  try {
    return await open(encrypted)
  } catch (error) {
    if (error instanceof DecryptionError) return null
    throw error
  }
}

/** The note and its key, for reading proofs. No proof is valid if the note can't be decrypted. */
export async function getProofContext(note: Note): Promise<{ noteId: string; keyId: string }> {
  try {
    return { noteId: note.id, keyId: (await readNoteKeyId(note)).keyId }
  } catch (error) {
    if (error instanceof DecryptionError) return { noteId: note.id, keyId: '' }
    throw error
  }
}

const getRememberedKey = (email: string, encrypted: string | null) =>
  openOrNull(encrypted, (value) => openContactKey(email, value))

/** The public key this person's access was given to, or null when nothing shows that. */
export const getKeyWithAccess = (
  note: { noteId: string; keyId: string },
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
  note: { noteId: string; keyId: string },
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

/** Whether the user made the link with this token for this note. */
export const isOwnLink = async (
  note: { noteId: string; keyId: string },
  link: Pick<ShareLink, 'access_proof'>,
  token: string
): Promise<boolean> =>
  (await openOrNull(link.access_proof ?? null, (proof) => openLinkProof(note, proof))) === token

/**
 * Reads the links that get a new key of this note, and finds those that need the
 * user's answer first. A link that can't be read stops the key change.
 */
export async function readLinks(
  note: { noteId: string; keyId: string },
  links: ShareLink[]
): Promise<{ parts: (LinkToConfirm & { secret: string })[]; unconfirmed: LinkToConfirm[] }> {
  const all = await Promise.all(
    links.map(async (link) => {
      const parts = await openOrNull(link.owner_link_encrypted ?? null, openOwnerLink)
      if (!parts) throw new Error('A share link of this note cannot be read')
      return {
        id: link.id,
        createdAt: link.created_at,
        ...parts,
        own: await isOwnLink(note, link, parts.token),
      }
    })
  )
  const known = ({ id, token, createdAt }: LinkToConfirm) => ({ id, token, createdAt })
  return {
    parts: all.map((link) => ({ ...known(link), secret: link.secret })),
    unconfirmed: all.filter((link) => !link.own).map(known),
  }
}

interface Question {
  people: PersonToConfirm[]
  links: LinkToConfirm[]
  accept: () => void
  refuse: () => void
}

export const usePeoplePromptStore = create<{ question: Question | null }>(() => ({
  question: null,
}))

/** Resolves when the user confirms these people and links. */
export function confirmAccess(
  people: PersonToConfirm[],
  links: LinkToConfirm[] = []
): Promise<void> {
  if (people.length === 0 && links.length === 0) return Promise.resolve()
  usePeoplePromptStore.getState().question?.refuse()
  return new Promise((resolve, reject) => {
    const close = () => usePeoplePromptStore.setState({ question: null })
    usePeoplePromptStore.setState({
      question: {
        people,
        links,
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
