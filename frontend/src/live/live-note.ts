import { Awareness } from 'y-protocols/awareness'
import * as Y from 'yjs'
import type { LiveCipher, LiveKind } from '@/lib/encryption-utils'
import { DecryptionError } from '@/lib/encryption-utils'
import { logger } from '@/lib/logger'
import type { LiveMessage, LiveSocket } from '@/services/api/liveService'
import type { Note } from '@/types'
import {
  isSameText,
  onTitleChange,
  readText,
  readTitle,
  writeText,
  replaceTitle,
  type NoteText,
} from './live-document'

/**
 * One open note that several people edit together (#893). It holds the note as a
 * Yjs document, exchanges encrypted changes over /ws and saves the note.
 *
 * Two documents made from the same text can't be merged: all text would be there
 * twice. So one editor makes the document and gives it a random session ID, and
 * everyone who comes later asks for it ("hello" and "state").
 *
 * `seen` counts, for each browser tab, the changes a document contains. It says
 * whether a version that someone else saved is fully contained in this document,
 * and whether it contains this tab's own changes.
 */

type Seen = Record<string, number>

/** The ciphertext of a saved version. */
export type SavedText = Pick<Note, 'title' | 'content' | 'version' | 'keyEpoch' | 'updatedAt'>

interface EditHeader {
  tab: string
  number: number
  /** Set when the update holds everything the sender has, not only one change. */
  seen?: Seen
}
interface SavedHeader {
  seen: Seen
  saved: SavedText
}
interface StateHeader extends SavedHeader {
  session: string
  /** What the saved text contains; `seen` is what the document contains. */
  savedSeen: Seen
}

interface CursorHeader {
  /** The Yjs client ID of the sender's document. */
  client: number
  /** Positions in the document, or null when the sender isn't in the text. */
  cursor: { anchor: unknown; head: unknown } | null
}

export interface Person {
  userId: string
  name: string
  color: string
}

/** Another tab with the note open. */
interface Peer extends CursorHeader {
  lastSeen: number
  /** Null until the name is known. */
  person: Person | null
}

/** connecting: not editable yet. offline: editable, others don't see it until later. */
export type LiveStatus = 'connecting' | 'live' | 'offline'
export type LiveSaveStatus = 'idle' | 'saving' | 'saved' | 'error'

export interface LiveBackend {
  /** Rejects with status 404 when the user has no access to the note any more. */
  open: (events: {
    onMessage: (message: LiveMessage) => void
    onClose: (code: number) => void
  }) => Promise<LiveSocket>
  /** The note as the server has it now. Checks its key before returning. */
  fetchNote: () => Promise<Note>
  openCipher: (note: Note) => Promise<LiveCipher>
  decrypt: (note: Note) => Promise<NoteText>
  /** The note in the store. Its version is what the next save is based on. */
  storedNote: () => Note | undefined
  putInStore: (note: Note) => void
  /** Rejects with a NoteConflictError when the server has a version the store doesn't. */
  save: (text: NoteText, options: { overwrite: boolean }) => Promise<Note>
  isConflict: (error: unknown) => boolean
  /** The title of a note that has text but no title. */
  defaultTitle: () => string
  /** Both values come from the server, so nobody can pass as someone else. */
  describePerson: (userId: string, isOwner: boolean) => Promise<Person>
}

export interface LiveEvents {
  /** A document to show, replacing the one before. */
  onDocument: (doc: Y.Doc, awareness: Awareness) => void
  /** Who else has the note open. Someone with two tabs is there twice. */
  onPeople: (people: Person[]) => void
  onTitle: (title: string) => void
  onStatus: (status: LiveStatus) => void
  onSaveStatus: (status: LiveSaveStatus) => void
  onConflict: (hasConflict: boolean) => void
  /** The text was saved over newer text because the user left without choosing. */
  onOverwritten: () => void
  onSaveError: (error: unknown) => void
  /** The note can't be decrypted. */
  onUnreadable: () => void
  /** The note can't be opened any more. */
  onGone: () => void
}

const SEND_DELAY_MS = 100
const CURSOR_DELAY_MS = 200
/** Browsers run timers in a hidden tab only once a minute. */
const SIGN_OF_LIFE_MS = 60_000
/** For a tab whose server went away without saying so. */
const GONE_AFTER_MS = 3.5 * SIGN_OF_LIFE_MS
const SAVE_DELAY_MS = 1000
/** Someone else's typing doesn't put off a save, and one's own only this long. */
const SAVE_AT_LATEST_MS = 5000
const ANSWER_TIMEOUT_MS = 3000
/** After this the note becomes editable without a connection. */
const CONNECT_TIMEOUT_MS = 4000
const RECONNECT_DELAYS_MS = [1000, 2000, 5000, 10_000, 30_000]
/** The server closes a connection on a bigger message (maxMessageBytes). */
const MAX_MESSAGE_CHARS = 2_000_000
/** Load the note again and reconnect: it has a new key, or the user another permission. */
const CLOSE_RECONNECT = 4001

const randomId = () =>
  Array.from(crypto.getRandomValues(new Uint8Array(16)), (b) =>
    b.toString(16).padStart(2, '0')
  ).join('')

const covers = (a: Seen, b: Seen) => Object.entries(b).every(([tab, n]) => (a[tab] ?? 0) >= n)

const merge = (a: Seen, b: Seen): Seen => {
  const merged = { ...a }
  for (const [tab, n] of Object.entries(b)) merged[tab] = Math.max(merged[tab] ?? 0, n)
  return merged
}

/** Between these two states the note only got new keys. Each counts as a version too. */
const onlyKeyChanged = (from: Note, to: Note) =>
  (to.version ?? 0) - (from.version ?? 0) === (to.keyEpoch ?? 1) - (from.keyEpoch ?? 1)

/** Someone's cursor could be anything, and the editor fails on a malformed one. */
function isPosition(cursor: CursorHeader['cursor'], doc: Y.Doc): boolean {
  if (!cursor) return false
  try {
    for (const position of [cursor.anchor, cursor.head]) {
      Y.createAbsolutePositionFromRelativePosition(Y.createRelativePositionFromJSON(position), doc)
    }
    return true
  } catch {
    return false
  }
}

const savedText = ({ title, content, version, keyEpoch, updatedAt }: Note): SavedText => ({
  title,
  content,
  version,
  keyEpoch,
  updatedAt,
})

/** Header length (4 bytes), header as JSON, Yjs update. */
function pack(header: object, update: Uint8Array = new Uint8Array()): Uint8Array {
  const json = new TextEncoder().encode(JSON.stringify(header))
  const packed = new Uint8Array(4 + json.length + update.length)
  new DataView(packed.buffer).setUint32(0, json.length)
  packed.set(json, 4)
  packed.set(update, 4 + json.length)
  return packed
}

function unpack<T>(packed: Uint8Array): { header: T; update: Uint8Array } {
  const length = new DataView(packed.buffer, packed.byteOffset).getUint32(0)
  const json = new TextDecoder().decode(packed.subarray(4, 4 + length))
  return { header: JSON.parse(json) as T, update: packed.subarray(4 + length) }
}

export class LiveNote {
  private doc: Y.Doc | null = null
  /** Holds the cursors for the editor: the own one, and those of `peers`. */
  private awareness: Awareness | null = null
  /** By connection ID. */
  private readonly peers = new Map<string, Peer>()
  private session: string | null = null
  private readonly tab = randomId()
  private ownChanges = 0
  private seen: Seen = {}
  private savedSeen: Seen = {}
  /** A version someone saved with changes that haven't arrived here yet. */
  private announced: SavedHeader | null = null

  private socket: LiveSocket | null = null
  private cipher: LiveCipher | null = null
  private canEdit: boolean
  /** Connected, and the document is the one the others have. */
  private joined = false
  /** Asking for the document; changes that arrive meanwhile wait. */
  private asking: { nonce: string; others: string[]; early: LiveMessage[] } | null = null
  /** Others who asked for the document before this tab had it. */
  private waiting: LiveMessage[] = []
  private fresh: Note | null = null
  private inbox: Promise<void> = Promise.resolve()
  private attempts = 0

  /** Own changes that were not sent or counted yet. */
  private pending: Uint8Array[] = []
  private sendTimer: number | undefined
  private cursorTimer: number | undefined
  private lifeTimer: number | undefined
  private saveTimer: number | undefined
  private answerTimer: number | undefined
  private connectTimer: number | undefined
  private reconnectTimer: number | undefined
  private unsavedSince: number | null = null
  private saving: Promise<void> | null = null

  /** 'save': newer text on the server. 'document': the others have another document. */
  private conflict: 'save' | 'document' | null = null
  /** The user's answer to a 'document' conflict, used when the document arrives. */
  private keepOwn: boolean | null = null
  private stopped = false
  private closed = false

  constructor(
    private readonly backend: LiveBackend,
    private readonly events: LiveEvents,
    options: { canEdit: boolean }
  ) {
    this.canEdit = options.canEdit
  }

  start() {
    this.events.onStatus('connecting')
    this.connectTimer = window.setTimeout(() => void this.goOffline(), CONNECT_TIMEOUT_MS)
    this.lifeTimer = window.setInterval(() => {
      this.sendCursor()
      for (const [id, { lastSeen }] of this.peers) {
        if (Date.now() - lastSeen > GONE_AFTER_MS) this.removePeer(id)
      }
    }, SIGN_OF_LIFE_MS)
    void this.connect()
  }

  /** Saves what is left, then ends the connection. The document can't be used afterwards. */
  async close(): Promise<void> {
    if (this.closed) return
    this.closed = true
    window.clearTimeout(this.connectTimer)
    window.clearTimeout(this.reconnectTimer)
    window.clearTimeout(this.answerTimer)
    window.clearTimeout(this.cursorTimer)
    window.clearInterval(this.lifeTimer)
    if (this.conflict) await this.overwrite()
    else await this.settle()
    window.clearTimeout(this.sendTimer)
    window.clearTimeout(this.saveTimer)
    this.socket?.close()
    this.doc?.destroy()
  }

  /** The text on screen, or null while there is no document. */
  text(): NoteText | null {
    return this.doc && readText(this.doc)
  }

  hasUnsaved(): boolean {
    return this.pending.length > 0 || this.ownChanges > (this.savedSeen[this.tab] ?? 0)
  }

  /** Saves pending changes now. */
  async settle(): Promise<void> {
    window.clearTimeout(this.saveTimer)
    await this.save()
  }

  /** Answers a conflict: keep the text on screen, or take the other one. */
  async resolve(keepOwn: boolean): Promise<void> {
    if (this.conflict === 'document') {
      this.keepOwn = keepOwn
      this.setConflict(null)
      await this.connect()
    } else if (keepOwn) {
      await this.overwrite()
    } else {
      const note = await this.backend.fetchNote()
      this.backend.putInStore(note)
      await this.showSaved(note)
    }
  }

  /** Shows text that was saved outside the editor, such as a restored version. */
  async showSaved(note: Note): Promise<void> {
    const text = await this.backend.decrypt(note)
    if (!this.doc) return
    if (!isSameText(text, readText(this.doc))) writeText(this.doc, text)
    this.flush()
    this.setConflict(null)
    this.markSaved(this.seen)
    this.announceSaved()
  }

  // --- Connection ---

  private async connect(): Promise<void> {
    if (this.closed || this.stopped) return
    try {
      const socket = await this.backend.open({
        onMessage: (message) => this.receive(message),
        onClose: (code) => this.onSocketClosed(code),
      })
      if (this.closed) socket.close()
      else this.socket = socket
    } catch (error) {
      const status = (error as { status?: number })?.status
      if (status === 404) {
        this.stopped = true
        this.events.onGone()
      }
      // The API client has signed the user out
      if (status === 401) this.stopped = true
      this.connectLater()
    }
  }

  private onSocketClosed(code: number) {
    this.disconnect()
    if (code === CLOSE_RECONNECT && this.attempts === 0) {
      this.attempts = 1
      this.reconnectTimer = window.setTimeout(() => void this.connect(), Math.random() * 300)
    } else {
      this.connectLater()
    }
  }

  private disconnect() {
    this.socket = null
    this.joined = false
    this.asking = null
    this.waiting = []
    this.cipher = null
    window.clearTimeout(this.answerTimer)
    for (const id of [...this.peers.keys()]) this.removePeer(id)
  }

  private connectLater() {
    void this.goOffline()
    if (this.closed || this.stopped || this.conflict === 'document') return
    const delay = RECONNECT_DELAYS_MS[Math.min(this.attempts++, RECONNECT_DELAYS_MS.length - 1)]
    window.clearTimeout(this.reconnectTimer)
    this.reconnectTimer = window.setTimeout(
      () => void this.connect(),
      delay * (0.75 + Math.random() / 2)
    )
  }

  private async goOffline() {
    const note = this.backend.storedNote()
    if (this.joined || this.closed) return
    if (!this.doc && note) {
      try {
        const text = await this.backend.decrypt(note)
        if (!this.doc && !this.joined && !this.closed) this.makeDocument(text)
      } catch (error) {
        logger.error('Decryption failed:', error)
        this.stopped = true
        this.events.onUnreadable()
      }
    }
    if (!this.joined && !this.closed) this.events.onStatus('offline')
  }

  /** Messages are handled one at a time, in the order they came. */
  private receive(message: LiveMessage) {
    const socket = this.socket
    this.inbox = this.inbox.then(async () => {
      if (this.closed && message.type !== 'saved' && message.type !== 'edit') return
      if (socket !== null && socket !== this.socket) return
      try {
        await this.handle(message)
      } catch (error) {
        if (error instanceof DecryptionError && this.cipher) {
          // From someone with another document or an older key
          logger.debug('Ignored a live message that could not be decrypted')
          return
        }
        logger.warn('Live editing failed, connecting again:', error)
        this.socket?.close()
      }
    })
  }

  private async handle(message: LiveMessage) {
    if (message.type === 'welcome') return this.onWelcome(message)
    if (!this.cipher) return
    if (this.asking && (message.type === 'edit' || message.type === 'saved')) {
      this.asking.early.push(message)
      return
    }
    switch (message.type) {
      case 'hello':
        return this.onHello(message)
      case 'state':
        return this.onState(message)
      case 'edit':
        return this.onEdit(message)
      case 'saved':
        return this.onSaved(message)
      case 'cursor':
        return this.onCursor(message)
      case 'presence': {
        const { status, can_edit } = message.content as { status: string; can_edit: boolean }
        if (status === 'offline') this.removePeer(message.connection_id ?? '')
        // Only editors have a document to give, so readers wait for the first one
        if (status === 'online' && can_edit && !this.canEdit && !this.asking) {
          this.ask([message.connection_id ?? ''])
        }
      }
    }
  }

  private async onWelcome(message: LiveMessage) {
    const { editors, can_edit } = message.content as { editors: string[]; can_edit: boolean }
    // Read after the server put this connection on the list: from here on, the
    // others announce what they save
    this.fresh = await this.backend.fetchNote()
    this.cipher = await this.backend.openCipher(this.fresh)
    this.canEdit = can_edit
    // The permission was changed while there was text to save
    if (!can_edit && this.hasUnsaved()) this.events.onSaveError({ code: 'READ_ONLY' })
    // The oldest first (IDs are UUIDv7): the others may still be asking themselves
    if (editors.length > 0) this.ask([...editors].sort())
    else await this.startWithoutOthers()
  }

  private ask([editor, ...others]: string[]) {
    const nonce = randomId()
    this.asking = { nonce, others, early: this.asking?.early ?? [] }
    this.send({ type: 'hello', to: editor, content: { nonce } })
    this.waiting.forEach((message) => this.sayWait(message))
    this.giveUpAfter(ANSWER_TIMEOUT_MS)
  }

  /** Asks the next editor, or starts without the others, if no answer comes. */
  private giveUpAfter(delay: number) {
    const asked = this.asking
    if (!asked) return
    const { nonce, others } = asked
    window.clearTimeout(this.answerTimer)
    this.answerTimer = window.setTimeout(() => {
      this.inbox = this.inbox.then(async () => {
        if (this.asking?.nonce !== nonce) return
        if (others.length > 0) return this.ask(others)
        this.asking = null
        // A change is missing and its sender is gone: start over
        if (this.joined) this.socket?.close()
        else await this.startWithoutOthers()
      })
    }, delay)
  }

  private sayWait({ connection_id, content }: LiveMessage) {
    const { nonce } = content as { nonce: string }
    this.send({ type: 'hello', to: connection_id, content: { nonce, wait: true } })
  }

  /** Nobody else can give a document: keep the one here, or make it from the saved text. */
  private async startWithoutOthers() {
    const fresh = this.fresh
    const stored = this.backend.storedNote()
    if (!fresh || !stored) return
    const { keepOwn } = this
    this.keepOwn = null
    if (keepOwn !== null) {
      this.backend.putInStore(fresh)
      if (!keepOwn) this.makeDocument(await this.backend.decrypt(fresh))
    } else if (this.doc && (fresh.version === stored.version || onlyKeyChanged(stored, fresh))) {
      this.backend.putInStore(fresh)
    } else {
      const text = await this.backend.decrypt(fresh)
      if (this.doc && isSameText(text, readText(this.doc))) {
        this.backend.putInStore(fresh)
        this.markSaved(this.seen)
      } else if (!this.doc || !this.hasUnsaved()) {
        this.backend.putInStore(fresh)
        this.makeDocument(text)
      }
      // Else the store keeps the old version, and the next save asks the user
    }
    if (this.canEdit) this.session ??= randomId()
    this.onJoined()
  }

  private onHello(message: LiveMessage) {
    const { nonce, wait } = message.content as { nonce: string; wait?: boolean }
    if (wait) {
      // That editor is still joining. It says so again each time it asks someone
      // else, which takes up to ANSWER_TIMEOUT_MS
      if (this.asking?.nonce === nonce) this.giveUpAfter(2 * ANSWER_TIMEOUT_MS)
      return
    }
    if (!this.canEdit) return
    if (!this.joined) {
      this.waiting.push(message)
      this.sayWait(message)
      return
    }
    const stored = this.backend.storedNote()
    if (!this.session || !this.doc || !stored) return
    this.flush()
    const header: StateHeader = {
      session: this.session,
      seen: this.seen,
      savedSeen: this.savedSeen,
      saved: savedText(stored),
    }
    this.sendSealed(
      'state',
      nonce,
      pack(header, Y.encodeStateAsUpdate(this.doc)),
      message.connection_id
    )
  }

  private async onState(message: LiveMessage) {
    if (!this.asking || !this.fresh) return
    const { header, update } = unpack<StateHeader>(
      this.cipher!.open('state', this.asking.nonce, message.content as string)
    )
    if (header.saved.keyEpoch !== this.fresh.keyEpoch) {
      throw new Error('The note got a new key while connecting')
    }
    const { early } = this.asking
    const wasJoined = this.joined
    this.flush()
    const isSame = this.doc !== null && this.session === header.session
    if (this.doc && isSame) {
      Y.applyUpdate(this.doc, update)
    } else {
      if (this.doc && this.hasUnsaved() && this.keepOwn === null) {
        // Both sides have text the other doesn't, in documents that can't be merged
        this.setConflict('document')
        this.socket?.close()
        return
      }
      const own = this.keepOwn && this.doc ? readText(this.doc) : null
      this.savedSeen = {}
      this.seen = {}
      const doc = new Y.Doc()
      Y.applyUpdate(doc, update)
      this.session = header.session
      this.showDocument(doc)
      if (own) writeText(doc, own)
    }
    this.keepOwn = null
    this.asking = null
    window.clearTimeout(this.answerTimer)
    const ahead = !covers(header.seen, this.seen)
    this.seen = merge(this.seen, header.seen)

    const stored = this.backend.storedNote()
    // This tab saved while it had no connection
    const savedLater = isSame && (stored?.version ?? 0) > (header.saved.version ?? 0)
    const key = wasJoined && stored ? stored : this.fresh
    this.backend.putInStore({
      ...key,
      ...(savedLater && stored ? savedText(stored) : header.saved),
    })
    if (!savedLater) this.markSaved(header.savedSeen)
    // The newer text that stopped a save without a connection is merged now
    if (isSame && this.conflict === 'save') this.setConflict(null)
    this.onJoined()
    if (ahead) this.sendEverything()
    if (ahead || savedLater) this.announceSaved()
    for (const waiting of early) {
      try {
        await this.handle(waiting)
      } catch (error) {
        if (!(error instanceof DecryptionError)) throw error
      }
    }
  }

  private onJoined() {
    this.joined = true
    this.attempts = 0
    window.clearTimeout(this.connectTimer)
    this.events.onStatus('live')
    this.waiting.splice(0).forEach((message) => this.onHello(message))
    this.sendCursor()
    if (this.hasUnsaved()) this.saveLater()
  }

  private onEdit(message: LiveMessage) {
    if (!this.doc || !this.session) return
    const { header, update } = unpack<EditHeader>(
      this.cipher!.open('edit', this.session, message.content as string)
    )
    const known = this.seen[header.tab] ?? 0
    if (!header.seen && header.number <= known) return
    Y.applyUpdate(this.doc, update)
    if (header.seen) {
      this.seen = merge(this.seen, header.seen)
    } else if (header.number === known + 1) {
      this.seen = { ...this.seen, [header.tab]: header.number }
    } else {
      // Something in between is missing: get everything from the sender
      this.ask([message.connection_id ?? ''])
      return
    }
    this.takeAnnounced()
  }

  private onSaved(message: LiveMessage) {
    if (!this.session) return
    const { header } = unpack<SavedHeader>(
      this.cipher!.open('saved', this.session, message.content as string)
    )
    if ((header.saved.version ?? 0) > (this.announced?.saved.version ?? 0)) this.announced = header
    this.takeAnnounced()
  }

  /** Takes over a version someone saved, once this document has all that is in it. */
  private takeAnnounced() {
    const stored = this.backend.storedNote()
    if (!this.announced || !stored || !covers(this.seen, this.announced.seen)) return
    const { saved, seen } = this.announced
    this.announced = null
    if ((saved.version ?? 0) <= (stored.version ?? 0)) return
    // Saved with a newer key, which this tab gets when it connects again
    if (saved.keyEpoch !== stored.keyEpoch) return
    this.backend.putInStore({ ...stored, ...saved })
    this.markSaved(seen)
  }

  // --- People and cursors ---

  private onCursor(message: LiveMessage) {
    const { connection_id: id, user_id: userId } = message
    if (!this.joined || !this.session || !this.doc || !id || !userId) return
    const { header } = unpack<CursorHeader>(
      this.cipher!.open('cursor', this.session, message.content as string)
    )
    const { client } = header
    const isTaken = [...this.peers].some(([other, peer]) => other !== id && peer.client === client)
    if (client === this.doc.clientID || isTaken) return

    const known = this.peers.get(id)
    if (known && known.client !== client) this.removePeer(id)
    const cursor = isPosition(header.cursor, this.doc) ? header.cursor : null
    const peer: Peer = { client, cursor, lastSeen: Date.now(), person: known?.person ?? null }
    this.peers.set(id, peer)
    if (known) {
      this.showCursor(peer)
      return
    }
    // Someone new doesn't know about this tab either
    this.sendCursor(id)
    void this.backend.describePerson(userId, message.from_owner === true).then((person) => {
      const current = this.peers.get(id)
      if (!current || current.person) return
      current.person = person
      this.showCursor(current)
      this.showPeople()
    })
  }

  private showCursor({ client, cursor, person }: Peer) {
    if (!this.awareness || !person) return
    this.awareness.states.set(client, { cursor, user: person })
    this.awareness.emit('change', [{ added: [], updated: [client], removed: [] }, 'remote'])
  }

  private showPeople() {
    const people = [...this.peers.values()].flatMap(({ person }) => person ?? [])
    this.events.onPeople(people)
  }

  private removePeer(id: string) {
    const peer = this.peers.get(id)
    if (!peer) return
    this.peers.delete(id)
    this.awareness?.states.delete(peer.client)
    this.awareness?.emit('change', [{ added: [], updated: [], removed: [peer.client] }, 'remote'])
    this.showPeople()
  }

  private sendCursor(to?: string) {
    if (!this.joined || !this.session || !this.doc || !this.awareness) return
    // The cursor may be in text the others don't have yet
    this.flush()
    const header: CursorHeader = {
      client: this.doc.clientID,
      cursor: (this.awareness.getLocalState()?.cursor as CursorHeader['cursor']) ?? null,
    }
    this.sendSealed('cursor', this.session, pack(header), to)
  }

  private makeAwareness(doc: Y.Doc): Awareness {
    const awareness = new Awareness(doc)
    // It would forget people in a hidden tab after 30 seconds. `lifeTimer` does this instead
    clearInterval(awareness._checkInterval as ReturnType<typeof setInterval>)
    awareness.on('change', (_changes: unknown, origin: unknown) => {
      if (origin !== 'local' || this.closed || awareness !== this.awareness) return
      this.cursorTimer ??= window.setTimeout(() => {
        this.cursorTimer = undefined
        this.sendCursor()
      }, CURSOR_DELAY_MS)
    })
    return awareness
  }

  // --- Document ---

  private makeDocument(text: NoteText) {
    const doc = new Y.Doc()
    writeText(doc, text)
    this.session = this.canEdit ? randomId() : null
    this.seen = {}
    this.savedSeen = {}
    this.showDocument(doc)
  }

  private showDocument(doc: Y.Doc) {
    const previous = this.doc
    for (const id of [...this.peers.keys()]) this.removePeer(id)
    this.doc = doc
    this.awareness = this.makeAwareness(doc)
    this.pending = []
    this.seen = { ...this.seen, [this.tab]: this.ownChanges }
    this.savedSeen = { ...this.savedSeen, [this.tab]: this.ownChanges }
    doc.on('update', (update: Uint8Array, _origin: unknown, _doc: Y.Doc, tr: Y.Transaction) => {
      if (tr.local) this.onOwnChange(update)
    })
    onTitleChange(doc, this.events.onTitle)
    this.events.onTitle(readTitle(doc))
    this.events.onDocument(doc, this.awareness)
    previous?.destroy()
  }

  private onOwnChange(update: Uint8Array) {
    this.pending.push(update)
    if (this.pending.length === 1) {
      this.sendTimer = window.setTimeout(() => this.flush(), SEND_DELAY_MS)
    }
    this.saveLater()
  }

  /** Counts own changes as one and sends them. Without a connection, joining sends them later. */
  private flush() {
    window.clearTimeout(this.sendTimer)
    if (this.pending.length === 0) return
    const update = Y.mergeUpdates(this.pending)
    this.pending = []
    this.ownChanges += 1
    this.seen = { ...this.seen, [this.tab]: this.ownChanges }
    const header: EditHeader = { tab: this.tab, number: this.ownChanges }
    if (this.joined && this.session) this.sendSealed('edit', this.session, pack(header, update))
  }

  private sendEverything() {
    if (!this.doc || !this.session) return
    const header: EditHeader = { tab: this.tab, number: this.ownChanges, seen: this.seen }
    this.sendSealed('edit', this.session, pack(header, Y.encodeStateAsUpdate(this.doc)))
  }

  private sendSealed(type: LiveKind, context: string, packed: Uint8Array, to?: string) {
    if (!this.cipher || (!this.canEdit && type !== 'cursor')) return
    this.send({ type, to, content: this.cipher.seal(type, context, packed) })
  }

  private send(message: LiveMessage) {
    if (typeof message.content === 'string' && message.content.length > MAX_MESSAGE_CHARS) {
      logger.warn('The note is too big for live editing')
      this.stopped = true
      this.socket?.close()
      return
    }
    this.socket?.send(message)
  }

  // --- Saving ---

  private markSaved(seen: Seen) {
    this.savedSeen = merge(this.savedSeen, seen)
    if (this.hasUnsaved()) return
    window.clearTimeout(this.saveTimer)
    this.unsavedSince = null
    this.events.onSaveStatus('saved')
  }

  private announceSaved() {
    const stored = this.backend.storedNote()
    if (!this.joined || !this.session || !stored) return
    const header: SavedHeader = { seen: this.savedSeen, saved: savedText(stored) }
    this.sendSealed('saved', this.session, pack(header))
  }

  private saveLater() {
    this.unsavedSince ??= Date.now()
    window.clearTimeout(this.saveTimer)
    const latest = this.unsavedSince + SAVE_AT_LATEST_MS - Date.now()
    this.saveTimer = window.setTimeout(
      () => void this.save(),
      Math.max(0, Math.min(SAVE_DELAY_MS, latest))
    )
  }

  private save(): Promise<void> {
    // One at a time; the next one saves what the current one didn't have
    const run = (this.saving ?? Promise.resolve()).then(() => this.saveOnce())
    this.saving = run
    return run.finally(() => {
      if (this.saving === run) this.saving = null
    })
  }

  private async saveOnce(): Promise<void> {
    for (let left = 3; ; left--) {
      this.flush()
      if (!this.doc || !this.canEdit || this.conflict || !this.hasUnsaved()) return
      const text = this.textToSave(this.doc)
      if (!text) return
      const { seen } = this
      const version = this.backend.storedNote()?.version ?? 0
      this.unsavedSince = null
      this.events.onSaveStatus('saving')
      try {
        await this.backend.save(text, { overwrite: false })
        this.markSaved(seen)
        this.announceSaved()
        return
      } catch (error) {
        if (!this.backend.isConflict(error)) {
          this.events.onSaveStatus('error')
          this.events.onSaveError(error)
          return
        }
        // Someone in this session may have saved first: their message says so
        if (left > 0 && (await this.storeGetsNewerThan(version))) continue
        if (this.closed) return this.overwrite()
        this.setConflict('save')
        return
      }
    }
  }

  /** A title made here goes into the document, so that everyone has the same one. */
  private textToSave(doc: Y.Doc): NoteText | null {
    const text = readText(doc)
    if (text.title.trim()) return text
    if (isSameText({ title: '', content: '' }, text)) return null
    replaceTitle(doc, this.backend.defaultTitle())
    this.flush()
    return readText(doc)
  }

  private async storeGetsNewerThan(version: number): Promise<boolean> {
    const deadline = Date.now() + ANSWER_TIMEOUT_MS
    while (this.joined && Date.now() < deadline) {
      this.takeAnnounced()
      if ((this.backend.storedNote()?.version ?? 0) > version) return true
      await new Promise((resolve) => setTimeout(resolve, 50))
    }
    return false
  }

  /** Saves the text on screen over newer text, which the server keeps as a version. */
  private async overwrite(): Promise<void> {
    if (!this.doc) return
    this.flush()
    const text = this.textToSave(this.doc) ?? readText(this.doc)
    const { seen } = this
    this.events.onSaveStatus('saving')
    try {
      await this.backend.save(text, { overwrite: true })
      this.setConflict(null)
      this.markSaved(seen)
      this.announceSaved()
      if (this.closed) this.events.onOverwritten()
    } catch (error) {
      this.events.onSaveStatus('error')
      this.events.onSaveError(error)
    }
  }

  private setConflict(conflict: 'save' | 'document' | null) {
    if (this.conflict === conflict) return
    this.conflict = conflict
    this.events.onConflict(conflict !== null)
    if (conflict) this.events.onSaveStatus('error')
  }
}
