import { socialService, type ShareLink } from '@/services/api'
import type { ShareLinkOptions } from '@/services/api/types'
import { createShareLinkKeys, openOwnerLink, type ShareLinkParts } from '@/lib/encryption-utils'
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
    const { token, secret, keyEncrypted, ownerLinkEncrypted } = await createShareLinkKeys(
      note.keyEncrypted
    )
    await socialService.createShareLink(noteId, {
      ...options,
      token,
      key_encrypted: keyEncrypted,
      owner_link_encrypted: ownerLinkEncrypted,
      key_epoch: note.keyEpoch ?? 0,
    })
    return linkUrl({ token, secret })
  })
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
