import { contentService, socialService, type ShareLink } from '@/services/api'
import type { ShareLinkOptions } from '@/services/api/types'
import {
  DecryptionError,
  createShareLinkKeys,
  openOwnerLink,
  rotateNoteKey,
  type ShareLinkParts,
} from '@/lib/encryption-utils'
import { logger } from '@/lib/logger'
import { ensureUnlocked } from '@/stores/unlockStore'
import { useNotesStore } from '@/stores/notesStore'

// Browsers don't send the part after # to the server (#837)
const linkUrl = ({ token, secret }: ShareLinkParts) =>
  `${window.location.origin}/share/${token}#${secret}`

/**
 * Runs `attempt` again, up to three times in all, when the note changed between
 * reading it and sending the result (KEY_CHANGED, NOTE_CHANGED).
 */
async function retryIfChanged<T>(attempt: () => Promise<T>): Promise<T> {
  for (let left = 2; ; left--) {
    try {
      return await attempt()
    } catch (error) {
      const code = (error as { code?: string })?.code
      if (left === 0 || (code !== 'KEY_CHANGED' && code !== 'NOTE_CHANGED')) throw error
    }
  }
}

/** Creates a read-only link to a stored note and returns its URL. */
export async function createShareLink(noteId: string, options: ShareLinkOptions): Promise<string> {
  await ensureUnlocked()
  return retryIfChanged(async () => {
    const note = await contentService.getNote(noteId)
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

/**
 * Revokes a link and gives the note a new key, so whoever had the link can't
 * decrypt anything written later. Other links keep working. If the note can't
 * be decrypted here (after a password reset), the link is revoked without that.
 */
export async function revokeShareLink(noteId: string, linkId: string): Promise<void> {
  await ensureUnlocked()
  const rotated = await retryIfChanged(async () => {
    const [note, links] = await Promise.all([
      contentService.getNote(noteId),
      socialService.getNoteShareLinks(noteId),
    ])
    const remaining = links
      .filter((link) => link.is_active && link.id !== linkId)
      .map((link) => ({ id: link.id, ownerLinkEncrypted: link.owner_link_encrypted ?? '' }))
    let next: Awaited<ReturnType<typeof rotateNoteKey>>
    try {
      next = await rotateNoteKey(note, remaining)
    } catch (error) {
      if (!(error instanceof DecryptionError)) throw error
      logger.warn('Revoking a share link without changing the note key:', error)
      await socialService.revokeShareLink(linkId)
      return false
    }
    await socialService.revokeShareLink(linkId, {
      version: note.version ?? 0,
      title_encrypted: next.title,
      content_encrypted: next.content,
      key_encrypted: next.keyEncrypted,
      share_links: next.links.map(({ id, keyEncrypted }) => ({ id, key_encrypted: keyEncrypted })),
    })
    return true
  })
  if (!rotated) return
  try {
    await useNotesStore.getState().reloadNote(noteId)
  } catch (error) {
    // The link is revoked. The next save gets the new key by itself.
    logger.warn('Failed to reload the note after changing its key:', error)
  }
}
