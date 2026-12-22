import {
  socialService,
  type Collaborator,
  type LostAccess,
  type SharePermission,
} from '@/services/api'
import { encryptContactKey, encryptNoteKeyFor } from '@/lib/encryption-utils'
import { useAuthStore } from '@/stores/authStore'
import { confirmNewKeys, findNewKeys, getRememberedKey } from '@/stores/contactKeys'
import { getOwnNote, removeAccess, retryIfChanged } from '@/stores/noteKeyRotation'
import { useNotesStore } from '@/stores/notesStore'
import { ensureUnlocked } from '@/stores/unlockStore'

/** Someone with access, and the public key the user last encrypted a note key for. */
export interface PersonWithAccess extends Collaborator {
  /** Null when there is no remembered key, or it can't be decrypted. */
  rememberedKey: string | null
}

/** Who has access to one of the user's notes, and who lost it. */
export async function getPeople(
  noteId: string
): Promise<{ people: PersonWithAccess[]; lostAccess: LostAccess[] }> {
  await ensureUnlocked()
  const { collaborators, lostAccess } = await socialService.getSharing(noteId)
  const people = await Promise.all(
    collaborators.map(async (person) => ({
      ...person,
      rememberedKey: await getRememberedKey(person),
    }))
  )
  return { people, lostAccess }
}

/** Gives the account with this email address access to one of the user's notes. */
export async function shareNoteWith(
  noteId: string,
  email: string,
  permission: SharePermission
): Promise<void> {
  await ensureUnlocked()
  let accepted: string | undefined
  await retryIfChanged(async () => {
    const [note, { publicKey, contactKeyEncrypted }] = await Promise.all([
      getOwnNote(noteId),
      socialService.findRecipient(noteId, email),
    ])
    // The first time there is nothing to compare with
    if (contactKeyEncrypted && publicKey !== accepted) {
      await confirmNewKeys(await findNewKeys([{ email, publicKey, contactKeyEncrypted }]))
      accepted = publicKey
    }
    const { keyEncrypted, senderPublicKey } = await encryptNoteKeyFor(note, publicKey)
    await socialService.shareNote(noteId, {
      user_email: email,
      permission,
      key_encrypted: keyEncrypted,
      recipient_public_key: publicKey,
      sender_public_key: senderPublicKey,
      key_epoch: note.keyEpoch ?? 0,
      contact_key_encrypted: await encryptContactKey(email, publicKey),
    })
  })
}

/** Takes away someone's access and gives the note a new key (removeAccess). */
export async function removeCollaborator(noteId: string, userId: string): Promise<void> {
  await ensureUnlocked()
  await removeAccess(noteId, { userId }, (rotation) =>
    socialService.removeCollaborator(noteId, userId, rotation)
  )
}

/** Gives up the user's own access to a note someone shares with them. */
export async function leaveNote(noteId: string): Promise<void> {
  const userId = useAuthStore.getState().user?.id
  if (!userId) throw new Error('Not signed in')
  await socialService.removeCollaborator(noteId, userId)
  useNotesStore.getState().dropNote(noteId)
}
