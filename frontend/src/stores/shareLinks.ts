import { socialService, type ShareLink } from '@/services/api'
import type { ShareLinkOptions } from '@/services/api/types'
import {
  createLinkProof,
  createShareLinkKeys,
  DecryptionError,
  openOwnerLink,
  type ShareLinkParts,
} from '@/lib/encryption-utils'
import { getProofContext, isOwnLink } from '@/stores/contactKeys'
import { checkNoteKey } from '@/stores/knownNoteKeys'
import { getOwnNote, removeAccess, retryIfChanged } from '@/stores/noteKeyRotation'
import { ensureUnlocked } from '@/stores/unlockStore'

// Browsers don't send the part after # to the server (#837)
const linkUrl = ({ token, secret }: ShareLinkParts) =>
  `${window.location.origin}/share/${token}#${secret}`

/** Creates a read-only link to a stored note and returns its URL. */
export async function createShareLink(noteId: string, options: ShareLinkOptions): Promise<string> {
  await ensureUnlocked()
  return retryIfChanged(async () => {
    const note = await getOwnNote(noteId)
    const keyId = await checkNoteKey(note)
    const { token, secret, keyEncrypted, ownerLinkEncrypted } = await createShareLinkKeys(note)
    await socialService.createShareLink(noteId, {
      ...options,
      token,
      key_encrypted: keyEncrypted,
      owner_link_encrypted: ownerLinkEncrypted,
      access_proof: await createLinkProof({ noteId, keyId }, token),
      key_epoch: note.keyEpoch ?? 0,
    })
    return linkUrl({ token, secret })
  })
}

/** A link, and whether the user made it for this note (`access_proof`). */
export type NoteLink = ShareLink & { own: boolean }

/** The links that still work, or can work again with a new expiry. */
export async function getActiveLinks(noteId: string): Promise<NoteLink[]> {
  await ensureUnlocked()
  const [note, links] = await Promise.all([
    getOwnNote(noteId),
    socialService.getNoteShareLinks(noteId),
  ])
  const current = await getProofContext(note)
  return Promise.all(
    links
      .filter((link) => link.is_active)
      .map(async (link) => ({ ...link, own: await checkOwn(current, link) }))
  )
}

async function checkOwn(
  note: { noteId: string; keyId: string },
  link: ShareLink
): Promise<boolean> {
  if (!link.owner_link_encrypted) return false
  try {
    const { token } = await openOwnerLink(link.owner_link_encrypted)
    return await isOwnLink(note, link, token)
  } catch (error) {
    if (error instanceof DecryptionError) return false
    throw error
  }
}

/** The URL of a link made earlier. */
export async function getShareLinkUrl(link: ShareLink): Promise<string> {
  await ensureUnlocked()
  if (!link.owner_link_encrypted) throw new Error('This link was revoked')
  return linkUrl(await openOwnerLink(link.owner_link_encrypted))
}

/** Revokes a link and gives the note a new key (removeAccess). */
export async function revokeShareLink(noteId: string, linkId: string): Promise<void> {
  await ensureUnlocked()
  await removeAccess(noteId, { linkId }, (rotation) =>
    socialService.revokeShareLink(linkId, rotation)
  )
}
