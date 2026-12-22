import type { Note } from '@/types'

type Access = Pick<Note, 'permission'> | null | undefined

/** Someone else owns the note and gave this user access to it. */
export const isSharedWithMe = (note: Access) =>
  note?.permission === 'read' || note?.permission === 'write'

export const isReadOnly = (note: Access) => note?.permission === 'read'
