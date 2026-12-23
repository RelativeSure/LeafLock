import {
  socialService,
  type Collaborator,
  type LostAccess,
  type SharePermission,
} from '@/services/api'
import { createAccessProof, encryptContactKey, encryptNoteKeyFor } from '@/lib/encryption-utils'
import { useAuthStore } from '@/stores/authStore'
import {
  checkRecipient,
  confirmAccess,
  getKeyWithAccess,
  getProofContext,
} from '@/stores/contactKeys'
import { checkNoteKey } from '@/stores/knownNoteKeys'
import { getOwnNote, removeAccess, retryIfChanged } from '@/stores/noteKeyRotation'
import { useNotesStore } from '@/stores/notesStore'
import { ensureUnlocked } from '@/stores/unlockStore'

/** Someone with access, and the public key the user gave access to. */
export interface PersonWithAccess extends Collaborator {
  /** Null when nothing shows that the user gave them access (`access_proof`). */
  keyWithAccess: string | null
}

/** Who has access to one of the user's notes, and who lost it. */
export async function getPeople(
  noteId: string
): Promise<{ people: PersonWithAccess[]; lostAccess: LostAccess[] }> {
  await ensureUnlocked()
  const [note, { collaborators, lostAccess }] = await Promise.all([
    getOwnNote(noteId),
    socialService.getSharing(noteId),
  ])
  const current = await getProofContext(note)
  const people = await Promise.all(
    collaborators.map(async (person) => ({
      ...person,
      keyWithAccess: await getKeyWithAccess(current, person),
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
    const unconfirmed = await checkRecipient(email, publicKey, contactKeyEncrypted)
    if (unconfirmed && publicKey !== accepted) {
      await confirmAccess([unconfirmed])
      accepted = publicKey
    }
    const keyId = await checkNoteKey(note)
    const { keyEncrypted, senderPublicKey } = await encryptNoteKeyFor(note, publicKey)
    await socialService.shareNote(noteId, {
      user_email: email,
      permission,
      key_encrypted: keyEncrypted,
      recipient_public_key: publicKey,
      sender_public_key: senderPublicKey,
      key_epoch: note.keyEpoch ?? 0,
      contact_key_encrypted: await encryptContactKey(email, publicKey),
      access_proof: await createAccessProof({ noteId, keyId, email }, publicKey),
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
