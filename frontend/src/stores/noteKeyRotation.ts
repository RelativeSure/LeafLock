import { contentService, socialService } from '@/services/api'
import type { KeyRotationRequest, Note } from '@/services/api/types'
import {
  DecryptionError,
  createAccessProof,
  encryptContactKey,
  rotateNoteKey,
} from '@/lib/encryption-utils'
import { logger } from '@/lib/logger'
import { confirmPeople, findUnconfirmed } from '@/stores/contactKeys'
import { useNotesStore } from '@/stores/notesStore'

/**
 * Runs `attempt` again, up to three times in all, when the note changed between
 * reading it and sending the result (KEY_CHANGED, NOTE_CHANGED).
 */
export async function retryIfChanged<T>(attempt: () => Promise<T>): Promise<T> {
  for (let left = 2; ; left--) {
    try {
      return await attempt()
    } catch (error) {
      const code = (error as { code?: string })?.code
      if (left === 0 || (code !== 'KEY_CHANGED' && code !== 'NOTE_CHANGED')) throw error
    }
  }
}

/** Fetches one of the user's own notes. Its key must be encrypted with the account key. */
export async function getOwnNote(noteId: string): Promise<Note> {
  const note = await contentService.getNote(noteId)
  if (note.senderPublicKey) throw new DecryptionError('This note belongs to someone else')
  return note
}

/**
 * Takes away access with `send` and gives the note a new key, so whoever lost
 * access can't decrypt anything written later. Everyone else keeps access. If
 * the note can't be decrypted here (after a password reset), `send` runs
 * without a new key. Asks first about people who keep access when nothing shows
 * that the user gave it to them, or to the public key the server returns now.
 */
export async function removeAccess(
  noteId: string,
  lost: { linkId?: string; userId?: string },
  send: (rotation?: KeyRotationRequest) => Promise<void>
): Promise<void> {
  const accepted = new Map<string, string>()
  const rotated = await retryIfChanged(async () => {
    const [note, links, people] = await Promise.all([
      contentService.getNote(noteId),
      socialService.getNoteShareLinks(noteId),
      socialService.getCollaborators(noteId),
    ])
    const staying = people
      .filter((person) => person.userId !== lost.userId)
      .map((person) => ({ ...person, publicKey: person.publicKey ?? '' }))
    let next: Awaited<ReturnType<typeof rotateNoteKey>>
    try {
      if (note.senderPublicKey) throw new DecryptionError('This note belongs to someone else')
      next = await rotateNoteKey(
        note,
        links
          .filter((link) => link.is_active && link.id !== lost.linkId)
          .map((link) => ({ id: link.id, ownerLinkEncrypted: link.owner_link_encrypted ?? '' })),
        staying.map(({ userId, publicKey }) => ({ userId, publicKey }))
      )
    } catch (error) {
      if (!(error instanceof DecryptionError)) throw error
      logger.warn('Removing access without changing the note key:', error)
      await send()
      return false
    }
    const keyEpoch = note.keyEpoch ?? 0
    const unconfirmed = await findUnconfirmed({ noteId, keyEpoch }, staying)
    await confirmPeople(unconfirmed.filter((p) => accepted.get(p.email) !== p.publicKey))
    unconfirmed.forEach(({ email, publicKey }) => accepted.set(email, publicKey))
    // The server counts key_epoch up by one with the new key
    const collaborators = await Promise.all(
      staying.map(async ({ userId, email, publicKey }, i) => ({
        user_id: userId,
        key_encrypted: next.people[i].keyEncrypted,
        access_proof: await createAccessProof({ noteId, keyEpoch: keyEpoch + 1, email }, publicKey),
        contact_key_encrypted: accepted.has(email)
          ? await encryptContactKey(email, publicKey)
          : undefined,
      }))
    )
    await send({
      version: note.version ?? 0,
      title_encrypted: next.title,
      content_encrypted: next.content,
      key_encrypted: next.keyEncrypted,
      share_links: next.links.map(({ id, keyEncrypted }) => ({ id, key_encrypted: keyEncrypted })),
      collaborators,
      sender_public_key: next.senderPublicKey,
    })
    return true
  })
  if (!rotated) return
  try {
    await useNotesStore.getState().adoptNewKey(noteId)
  } catch (error) {
    // Access is gone. The next save gets the new key by itself.
    logger.warn('Failed to load the new key of the note:', error)
  }
}
