import { socialService, type SharePermission } from '@/services/api'
import { encryptNoteKeyFor } from '@/lib/encryption-utils'
import { useAuthStore } from '@/stores/authStore'
import { getOwnNote, removeAccess, retryIfChanged } from '@/stores/noteKeyRotation'
import { useNotesStore } from '@/stores/notesStore'
import { ensureUnlocked } from '@/stores/unlockStore'

/** Gives the account with this email address access to one of the user's notes. */
export async function shareNoteWith(
  noteId: string,
  email: string,
  permission: SharePermission
): Promise<void> {
  await ensureUnlocked()
  await retryIfChanged(async () => {
    const [note, { publicKey }] = await Promise.all([
      getOwnNote(noteId),
      socialService.findRecipient(noteId, email),
    ])
    await socialService.shareNote(noteId, {
      user_email: email,
      permission,
      key_encrypted: await encryptNoteKeyFor(note, publicKey),
      recipient_public_key: publicKey,
      key_epoch: note.keyEpoch ?? 0,
    })
  })
  useNotesStore.getState().setNoteShared(noteId, true)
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
