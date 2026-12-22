import { contentService, socialService } from '@/services/api'
import type { KeyRotationRequest, Note } from '@/services/api/types'
import { DecryptionError, encryptContactKey, rotateNoteKey } from '@/lib/encryption-utils'
import { logger } from '@/lib/logger'
import { confirmNewKeys, findNewKeys } from '@/stores/contactKeys'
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
 * without a new key. Asks first when the server returns another public key than
 * before for someone who keeps access.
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
    const newKeys = await findNewKeys(staying)
    await confirmNewKeys(newKeys.filter((key) => accepted.get(key.email) !== key.publicKey))
    const contactKeys = new Map<string, string>()
    for (const { email, publicKey } of newKeys) {
      accepted.set(email, publicKey)
      contactKeys.set(email, await encryptContactKey(email, publicKey))
    }
    const emails = new Map(staying.map(({ userId, email }) => [userId, email]))
    await send({
      version: note.version ?? 0,
      title_encrypted: next.title,
      content_encrypted: next.content,
      key_encrypted: next.keyEncrypted,
      share_links: next.links.map(({ id, keyEncrypted }) => ({ id, key_encrypted: keyEncrypted })),
      collaborators: next.people.map(({ userId, keyEncrypted }) => ({
        user_id: userId,
        key_encrypted: keyEncrypted,
        contact_key_encrypted: contactKeys.get(emails.get(userId) ?? ''),
      })),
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
