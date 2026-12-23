/**
 * Remembers on this device the newest key it has seen for each note (#1005).
 *
 * Only the server knows which key of a note is the latest, so a dishonest one
 * could return an old key that someone who lost access still has, and they could
 * read what is saved with it. `checkNoteKey()` runs before anything is encrypted
 * with a note's key or the key is handed on. When the server returns an older
 * key than before, it opens the single `OldKeyPrompt` in the protected layout.
 * An honest server does that after a restore from a backup, so the user can
 * accept the key.
 *
 * The list stays in localStorage after a logout, encrypted with the account key.
 */
import { create } from 'zustand'

import {
  DecryptionError,
  decryptNoteWithStoredKey,
  getStoredKey,
  readNoteKeyId,
  updateSealedStorage,
} from '@/lib/encryption-utils'
import { logger } from '@/lib/logger'
import type { Note } from '@/types'

type NoteKeyFields = Pick<Note, 'id' | 'keyEncrypted' | 'keyEpoch' | 'senderPublicKey'>

interface SeenKey {
  noteId: string
  keyEpoch: number
  keyId: string
  bound: boolean
  /** The public key of the owner who made it, empty for the user's own notes. */
  sender: string
}

/** Note ID -> key epoch, key ID, sender, and the IDs of the note's other keys */
type KnownKeys = Record<string, [number, string, string, string[]]>

/** The user did not accept an older key. Nothing was sent. */
export class OldKeyRefusedError extends Error {
  constructor() {
    super('The older key of the note was not accepted')
    this.name = 'OldKeyRefusedError'
  }
}

async function readSeenKey(note: NoteKeyFields): Promise<SeenKey> {
  const { keyId, bound } = await readNoteKeyId(note)
  return {
    noteId: note.id,
    keyEpoch: note.keyEpoch ?? 1,
    keyId,
    bound,
    sender: note.senderPublicKey ?? '',
  }
}

const isKnown = (known: KnownKeys[string] | undefined, seen: SeenKey) =>
  known?.[0] === seen.keyEpoch && known[1] === seen.keyId && known[2] === seen.sender

/** False for a key that may be older than the one this device knows. */
function isCurrent(all: KnownKeys, noteOfKey: Map<string, string>, seen: SeenKey): boolean {
  const known = all[seen.noteId]
  // A note keeps its owner, so the server made this key or got it elsewhere
  if (known && known[2] !== seen.sender) return false
  // A key keeps its number
  if (known?.[1] === seen.keyId) return known[0] === seen.keyEpoch
  // Every note has its own keys, so this is another note, returned with a new ID
  if ((noteOfKey.get(seen.keyId) ?? seen.noteId) !== seen.noteId) return false
  // Only its maker can say that a key is not the note's first
  if (seen.keyEpoch > 1 && !seen.bound) return false
  return !known || seen.keyEpoch > known[0]
}

/**
 * Stores the keys that are current, or all with `force`. Returns the others, and
 * whether one comes from another owner.
 */
async function remember(
  seen: SeenKey[],
  force = false
): Promise<{ old: SeenKey[]; fromOther: boolean }> {
  let old: SeenKey[] = []
  let fromOther = false
  await updateSealedStorage<KnownKeys>('leaflock-note-keys', (current) => {
    const known = current ?? {}
    const noteOfKey = new Map(
      Object.entries(known).flatMap(([noteId, [, keyId, , others]]) =>
        [keyId, ...others].map((id): [string, string] => [id, noteId])
      )
    )
    old = force ? [] : seen.filter((key) => !isCurrent(known, noteOfKey, key))
    fromOther = old.some(({ noteId, sender }) => known[noteId] && known[noteId][2] !== sender)
    const changed = seen.filter((key) => !old.includes(key) && !isKnown(known[key.noteId], key))
    if (changed.length === 0) return known
    return {
      ...known,
      ...Object.fromEntries(
        changed.map((k): [string, KnownKeys[string]] => {
          const [, last, , others] = known[k.noteId] ?? [0, null, '', []]
          const otherIds = [...others, last].filter((id) => id !== null && id !== k.keyId)
          return [k.noteId, [k.keyEpoch, k.keyId, k.sender, otherIds as string[]]]
        })
      ),
    }
  })
  return { old, fromOther }
}

interface Question {
  title: string
  accept: () => void
  refuse: () => void
}

export const useOldKeyStore = create<{ question: Question | null }>(() => ({ question: null }))

// One question at a time: saves of different notes can run together
let lastQuestion: Promise<unknown> = Promise.resolve()

function askAboutOldKey(title: string): Promise<void> {
  const answer = lastQuestion.then(
    () =>
      new Promise<void>((resolve, reject) => {
        const close = () => useOldKeyStore.setState({ question: null })
        useOldKeyStore.setState({
          question: {
            title,
            accept: () => {
              close()
              resolve()
            },
            refuse: () => {
              close()
              reject(new OldKeyRefusedError())
            },
          },
        })
      })
  )
  lastQuestion = answer.catch(() => undefined)
  return answer
}

async function titleOf(note: Note): Promise<string> {
  try {
    return (await decryptNoteWithStoredKey(note)).title || 'Untitled'
  } catch (error) {
    if (error instanceof DecryptionError) return 'Untitled'
    throw error
  }
}

/**
 * Call before encrypting with a note's key or handing it on. Returns the ID of
 * the key. Asks if the key may be an older one, and rejects with
 * OldKeyRefusedError if the user doesn't accept it. A key from someone else than
 * before is refused without asking.
 */
export async function checkNoteKey(note: Note): Promise<string> {
  const seen = await readSeenKey(note)
  const { old, fromOther } = await remember([seen])
  if (fromOther) {
    throw new DecryptionError('The key of this note comes from someone else than before')
  }
  if (old.length > 0) {
    await askAboutOldKey(await titleOf(note))
    await remember([seen], true)
  }
  return seen.keyId
}

/** Remembers a key this browser has just made. */
export async function rememberOwnKey(noteId: string, keyEpoch: number, keyId: string) {
  await remember([{ noteId, keyEpoch, keyId, bound: true, sender: '' }], true)
}

let readWith: string | null = null
const alreadyRead = new Set<string>()

/** Remembers the keys of notes that were loaded. Leaves older ones for checkNoteKey(). */
export async function rememberNoteKeys(notes: NoteKeyFields[]): Promise<void> {
  const accountKey = getStoredKey()
  if (!accountKey) return
  if (readWith !== accountKey) alreadyRead.clear()
  readWith = accountKey
  const unread = notes.filter((n) => n.keyEncrypted && !alreadyRead.has(n.keyEncrypted))
  const seen: SeenKey[] = []
  for (const note of unread) {
    try {
      seen.push(await readSeenKey(note))
    } catch (error) {
      if (!(error instanceof DecryptionError)) throw error
    }
  }
  if (seen.length > 0) await remember(seen)
  unread.forEach((note) => note.keyEncrypted && alreadyRead.add(note.keyEncrypted))
  logger.debug(`Remembered the keys of ${seen.length} notes`)
}
