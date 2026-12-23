import { contentService, socialService } from '@/services/api'
import type { KeyRotationRequest, Note } from '@/services/api/types'
import {
  DecryptionError,
  createAccessProof,
  createLinkProof,
  decryptNoteWithStoredKey,
  encryptContactKey,
  rotateNoteKey,
} from '@/lib/encryption-utils'
import { logger } from '@/lib/logger'
import { confirmAccess, findUnconfirmed, readLinks } from '@/stores/contactKeys'
import { checkNoteKey, rememberOwnKey } from '@/stores/knownNoteKeys'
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
 * without a new key. Asks first about people and links that keep access when
 * nothing shows that the user gave it to them, or to the public key the server
 * returns now.
 */
export async function removeAccess(
  noteId: string,
  lost: { linkId?: string; userId?: string },
  send: (rotation?: KeyRotationRequest) => Promise<void>
): Promise<void> {
  const accepted = new Map<string, string>()
  const acceptedLinks = new Set<string>()
  const rotated = await retryIfChanged(async () => {
    const [note, links, people] = await Promise.all([
      contentService.getNote(noteId),
      socialService.getNoteShareLinks(noteId),
      socialService.getCollaborators(noteId),
    ])
    const staying = people
      .filter((person) => person.userId !== lost.userId)
      .map((person) => ({ ...person, publicKey: person.publicKey ?? '' }))
    try {
      if (note.senderPublicKey) throw new DecryptionError('This note belongs to someone else')
      await decryptNoteWithStoredKey(note)
    } catch (error) {
      if (!(error instanceof DecryptionError)) throw error
      logger.warn('Removing access without changing the note key:', error)
      await send()
      return false
    }
    const keyId = await checkNoteKey(note)
    const unconfirmed = await findUnconfirmed({ noteId, keyId }, staying)
    const { parts, unconfirmed: unknownLinks } = await readLinks(
      { noteId, keyId },
      links.filter((link) => link.is_active && link.id !== lost.linkId)
    )
    await confirmAccess(
      unconfirmed.filter((p) => accepted.get(p.email) !== p.publicKey),
      unknownLinks.filter((link) => !acceptedLinks.has(link.token))
    )
    unconfirmed.forEach(({ email, publicKey }) => accepted.set(email, publicKey))
    unknownLinks.forEach(({ token }) => acceptedLinks.add(token))
    const next = await rotateNoteKey(
      note,
      parts.map(({ id, secret }) => ({ id, secret })),
      staying.map(({ userId, publicKey }) => ({ userId, publicKey }))
    )
    const collaborators = await Promise.all(
      staying.map(async ({ userId, email, publicKey }, i) => ({
        user_id: userId,
        key_encrypted: next.people[i].keyEncrypted,
        access_proof: await createAccessProof({ noteId, keyId: next.keyId, email }, publicKey),
        contact_key_encrypted: accepted.has(email)
          ? await encryptContactKey(email, publicKey)
          : undefined,
      }))
    )
    const shareLinks = await Promise.all(
      parts.map(async ({ id, token }, i) => ({
        id,
        key_encrypted: next.links[i].keyEncrypted,
        access_proof: await createLinkProof({ noteId, keyId: next.keyId }, token),
      }))
    )
    await send({
      version: note.version ?? 0,
      title_encrypted: next.title,
      content_encrypted: next.content,
      key_encrypted: next.keyEncrypted,
      share_links: shareLinks,
      collaborators,
      sender_public_key: next.senderPublicKey,
    })
    // The server counts key_epoch up by one with the new key
    await rememberOwnKey(noteId, (note.keyEpoch ?? 1) + 1, next.keyId)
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
