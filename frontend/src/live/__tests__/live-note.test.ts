import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import type { Awareness } from 'y-protocols/awareness'
import * as Y from 'yjs'
import {
  decryptNoteWithStoredKey,
  encryptNewNote,
  encryptNoteChanges,
  openLiveCipher,
  setStoredKey,
} from '@/lib/encryption-utils'
import type { LiveMessage } from '@/services/api/liveService'
import type { Note } from '@/types'
import { moveCursor, readText, writeText, writeTitle } from '../live-document'
import { LiveNote, type LiveSaveStatus, type LiveStatus, type Person } from '../live-note'

// jsdom brings its own Uint8Array, but TextEncoder returns Node's, which libsodium
// then refuses
vi.hoisted(() => {
  globalThis.Uint8Array = Object.getPrototypeOf(Buffer) as Uint8ArrayConstructor
})

class Conflict extends Error {}

interface Connection {
  id: string
  canEdit: boolean
  onMessage: (message: LiveMessage) => void
  onClose: (code: number) => void
}

/** Stands in for the server: the stored note, and /ws as `backend/websocket` implements it. */
class Server {
  connections: Connection[] = []
  traffic: LiveMessage[] = []
  saves = 0
  private nextId = 100

  constructor(public note: Note) {}

  connect(canEdit: boolean, events: Pick<Connection, 'onMessage' | 'onClose'>) {
    const conn: Connection = { id: `c${this.nextId++}`, canEdit, ...events }
    const editors = this.connections.filter((c) => c.canEdit).map((c) => c.id)
    this.connections.push(conn)
    this.deliver(conn, {
      type: 'welcome',
      connection_id: conn.id,
      content: { editors: editors.reverse(), can_edit: canEdit },
    })
    this.broadcast(conn, {
      type: 'presence',
      content: { status: 'online', can_edit: canEdit },
    })
    return {
      send: (message: LiveMessage) => {
        if (!this.connections.includes(conn)) return
        if (!['hello', 'cursor'].includes(message.type) && !conn.canEdit) return
        this.broadcast(conn, message)
      },
      close: () => this.drop(conn, 1000),
    }
  }

  drop(conn: Connection, code: number) {
    if (!this.connections.includes(conn)) return
    this.connections = this.connections.filter((c) => c !== conn)
    this.broadcast(conn, {
      type: 'presence',
      content: { status: 'offline', can_edit: conn.canEdit },
    })
    queueMicrotask(() => conn.onClose(code))
  }

  private broadcast(from: Connection, message: LiveMessage) {
    this.traffic.push(message)
    for (const conn of this.connections) {
      if (conn === from || (message.to && message.to !== conn.id)) continue
      this.deliver(conn, { ...message, connection_id: from.id, user_id: `user-${from.id}` })
    }
  }

  private deliver(conn: Connection, message: LiveMessage) {
    const copy = JSON.parse(JSON.stringify(message)) as LiveMessage
    setTimeout(() => this.connections.includes(conn) && conn.onMessage(copy), 5)
  }

  async save(text: { title: string; content: string }) {
    const encrypted = await encryptNoteChanges(this.note, text)
    this.note = { ...this.note, ...encrypted, version: this.note.version! + 1 }
    this.saves++
  }
}

/** One browser tab with the note open. */
class Tab {
  stored: Note
  doc!: Y.Doc
  awareness!: Awareness
  people: Person[] = []
  status: LiveStatus = 'connecting'
  saveStatus: LiveSaveStatus = 'idle'
  hasConflict = false
  gone = false
  overwritten = false
  errors: unknown[] = []
  online = true
  live: LiveNote
  connection: Connection | undefined

  constructor(
    private server: Server,
    public canEdit = true
  ) {
    this.stored = server.note
    this.live = new LiveNote(
      {
        open: async (events) => {
          if (!this.online) throw Object.assign(new Error('offline'), { status: 0 })
          const socket = server.connect(this.canEdit, events)
          this.connection = server.connections.at(-1)
          return socket
        },
        fetchNote: async () => server.note,
        openCipher: openLiveCipher,
        decrypt: decryptNoteWithStoredKey,
        storedNote: () => this.stored,
        putInStore: (note) => {
          this.stored = note
        },
        save: async (text, { overwrite }) => {
          await new Promise((resolve) => setTimeout(resolve, 20))
          if (!overwrite && server.note.version !== this.stored.version) throw new Conflict()
          await server.save(text)
          this.stored = server.note
          return server.note
        },
        isConflict: (error) => error instanceof Conflict,
        describePerson: async (userId) => ({ userId, name: userId, color: '#000000' }),
        defaultTitle: () => `Untitled ${Math.random()}`,
      },
      {
        onDocument: (doc, awareness) => {
          this.doc = doc
          this.awareness = awareness
        },
        onPeople: (people) => (this.people = people),
        onTitle: () => undefined,
        onStatus: (status) => (this.status = status),
        onSaveStatus: (status) => (this.saveStatus = status),
        onConflict: (hasConflict) => (this.hasConflict = hasConflict),
        onOverwritten: () => (this.overwritten = true),
        onSaveError: (error) => this.errors.push(error),
        onUnreadable: () => this.errors.push('unreadable'),
        onGone: () => (this.gone = true),
      },
      { canEdit }
    )
    this.live.start()
  }

  get text() {
    return readText(this.doc)
  }
  /** Adds a paragraph at the start or end, as typing in the editor does. */
  type(paragraph: string, where: 'start' | 'end' = 'end') {
    const { title, content } = this.text
    const added = `<p>${paragraph}</p>`
    writeText(this.doc, { title, content: where === 'end' ? content + added : added + content })
  }
  /** Puts the cursor in the title's text; the editor does the same with the body. */
  moveCursor(index: number) {
    const title = this.doc.getMap('note').get('title') as Y.Text
    const position = Y.relativePositionToJSON(Y.createRelativePositionFromTypeIndex(title, index))
    this.awareness.setLocalStateField('cursor', { anchor: position, head: position })
  }
  /** Where this tab shows the cursors of others. */
  cursors() {
    return [...this.awareness.states]
      .filter(([client]) => client !== this.doc.clientID)
      .map(([, { cursor }]) => {
        if (!cursor) return null
        const position = Y.createRelativePositionFromJSON(cursor.head)
        return Y.createAbsolutePositionFromRelativePosition(position, this.doc)?.index
      })
  }
  disconnect(code = 1006) {
    if (this.connection) this.server.drop(this.connection, code)
  }
}

const wait = (ms: number) => vi.advanceTimersByTimeAsync(ms)
const paragraphs = (tab: Tab) => tab.text.content.match(/(?<=<p>).*?(?=<\/p>)/g)

it.each([
  ['text added before it', 'my |plan', 'our my plan', 7],
  ['text added after it', 'my |plan', 'my plan B', 3],
  ['text removed before it', 'my own |plan', 'my plan', 3],
  ['the text around it replaced', 'my o|wn plan', 'my new plan', 6],
  ['everything removed', 'my |plan', '', 0],
])('keeps the title cursor in place after %s', (_, before, after, expected) => {
  const position = before.indexOf('|')
  expect(moveCursor(position, before.replace('|', ''), after)).toBe(expected)
})

describe('LiveNote', () => {
  let server: Server
  const tabs: Tab[] = []
  const open = (canEdit = true) => {
    const tab = new Tab(server, canEdit)
    tabs.push(tab)
    return tab
  }
  const savedText = () => decryptNoteWithStoredKey(server.note)

  beforeEach(async () => {
    setStoredKey(btoa(String.fromCharCode(...new Uint8Array(32).fill(7))))
    const encrypted = await encryptNewNote({ title: 'Plan', content: '<p>one</p>' })
    server = new Server({
      ...encrypted,
      id: '0198a1f0-0000-7000-8000-000000000001',
      version: 1,
      keyEpoch: 1,
      updatedAt: '',
    } as Note)
    vi.useFakeTimers()
  })
  afterEach(async () => {
    const closed = Promise.all(tabs.splice(0).map((tab) => tab.live.close()))
    await wait(10_000)
    await closed
    vi.useRealTimers()
  })

  it('merges what two people type at the same time, and saves it', async () => {
    const [a, b] = [open(), open()]
    await wait(200)
    expect([a.status, b.status]).toEqual(['live', 'live'])
    expect(paragraphs(b)).toEqual(['one'])

    a.type('from a', 'start')
    b.type('from b')
    writeTitle(a.doc, 'The Plan')
    writeTitle(b.doc, 'Plan B')
    await wait(200)
    expect(paragraphs(a)).toEqual(['from a', 'one', 'from b'])
    expect(a.text).toEqual(b.text)
    expect(a.text.title).toBe('The Plan B')

    await wait(5000)
    expect(await savedText()).toEqual(a.text)
    for (const tab of [a, b]) {
      expect(tab.hasConflict).toBe(false)
      expect(tab.live.hasUnsaved()).toBe(false)
      expect(tab.stored.version).toBe(server.note.version)
    }
  })

  it('only the person who typed saves', async () => {
    const [a, b] = [open(), open()]
    await wait(200)
    a.type('two')
    await wait(3000)
    expect(server.saves).toBe(1)
    expect(b.saveStatus).toBe('saved')
    b.type('three')
    await wait(3000)
    expect(server.saves).toBe(2)
    expect(paragraphs(a)).toEqual(['one', 'two', 'three'])
  })

  it('saves at least every 5 seconds while someone keeps typing', async () => {
    const a = open()
    await wait(200)
    for (let i = 0; i < 12; i++) {
      a.type(`line ${i}`)
      await wait(500)
    }
    expect(server.saves).toBe(1)
  })

  it('gives newcomers text that is not saved yet, also when three open it together', async () => {
    const a = open()
    await wait(200)
    a.type('new')
    await wait(150)
    const others = [open(), open(), open()]
    await wait(200)
    for (const tab of others) expect(paragraphs(tab)).toEqual(['one', 'new'])
    others[2].type('more')
    await wait(200)
    for (const tab of [a, ...others]) expect(paragraphs(tab)).toEqual(['one', 'new', 'more'])
  })

  // The oldest editor on the list left without a word, as after a crash. `later`
  // asks the next one while that one still waits for an answer itself.
  it.each([1, 2])('shares one document when %i older editors never answer', async (count) => {
    for (let i = 0; i < count; i++) {
      server.connect(true, { onMessage: () => undefined, onClose: () => undefined })
    }
    const silent = [...server.connections]
    const first = open()
    await wait(20)
    server.connections = server.connections.filter((c) => !silent.includes(c))
    const later = open()
    await wait(count * 3000 + 500)
    expect([first.status, later.status]).toEqual(['live', 'live'])
    first.type('from first', 'start')
    later.type('from later')
    await wait(5000)
    expect(paragraphs(first)).toEqual(['from first', 'one', 'from later'])
    expect(first.text).toEqual(later.text)
  })

  it('gives a note without a title one title, also when two people save at once', async () => {
    const [a, b] = [open(), open()]
    await wait(200)
    writeTitle(a.doc, '')
    await wait(200)
    a.type('from a')
    b.type('from b')
    await wait(5000)
    const { title } = await savedText()
    expect(title).toMatch(/^Untitled [\d.]+$/)
    a.type('more')
    await wait(3000)
    expect([a.text.title, b.text.title]).toEqual([title, title])
    expect((await savedText()).title).toBe(title)
  })

  describe('cursors and people', () => {
    const names = (tab: Tab) => tab.people.map((person) => person.name).sort()
    const user = (tab: Tab) => `user-${tab.connection!.id}`

    it('shows everyone to everyone, readers too, until they leave', async () => {
      const [a, b, reader] = [open(), open(), open(false)]
      await wait(500)
      expect(names(a)).toEqual([user(b), user(reader)].sort())
      expect(names(b)).toEqual([user(a), user(reader)].sort())
      expect(names(reader)).toEqual([user(a), user(b)].sort())
      const left = b.live.close()
      await wait(100)
      await left
      expect(names(a)).toEqual([user(reader)])
      expect(a.cursors()).toHaveLength(1)
    })

    it('shows a cursor, and keeps it in place while others type', async () => {
      const [a, b] = [open(), open()]
      await wait(500)
      expect(b.cursors()).toEqual([null])
      a.moveCursor(2)
      await wait(300)
      expect(b.cursors()).toEqual([2])
      writeTitle(b.doc, 'My Plan')
      await wait(300)
      expect(b.cursors()).toEqual([5])
    })

    it('sends a moving cursor at most 5 times a second', async () => {
      const [a] = [open(), open()]
      await wait(500)
      server.traffic = []
      for (let i = 0; i < 50; i++) {
        a.moveCursor(i % 4)
        await wait(20)
      }
      expect(server.traffic.filter((m) => m.type === 'cursor').length).toBeLessThanOrEqual(5)
    })

    it('forgets everyone without a connection, and finds them again', async () => {
      const [a, b] = [open(), open()]
      await wait(500)
      a.moveCursor(1)
      await wait(300)
      b.online = false
      b.disconnect()
      await wait(100)
      expect([names(a), names(b), b.cursors()]).toEqual([[], [], []])
      b.online = true
      await wait(20_000)
      expect([names(a), names(b), b.cursors()]).toEqual([[user(b)], [user(a)], [1]])
    })

    it('forgets a tab only after several minutes of silence', async () => {
      const [a, b] = [open(), open()]
      await wait(500)
      await wait(600_000)
      expect(names(a)).toEqual([user(b)])
      server.connections = [a.connection!] // b's replica crashed
      await wait(120_000)
      expect(names(a)).toEqual([user(b)])
      await wait(180_000)
      expect(names(a)).toEqual([])
    })

    it('ignores a malformed cursor and one that claims to be someone else', async () => {
      const [a, b, c] = [open(), open(), open()]
      await wait(500)
      c.moveCursor(3)
      await wait(300)
      const cipher = await openLiveCipher(server.note)
      const { session } = a.live as unknown as { session: string }
      const send = (header: object) => {
        const json = new TextEncoder().encode(JSON.stringify(header))
        const packed = new Uint8Array([0, 0, 0, json.length, ...json])
        a.connection!.onMessage({
          type: 'cursor',
          connection_id: b.connection!.id,
          user_id: user(b),
          content: cipher.seal('cursor', session, packed),
        })
      }
      send({ client: c.doc.clientID, cursor: null })
      send({ client: a.doc.clientID, cursor: null })
      send({ client: b.doc.clientID, cursor: { anchor: 7, head: { item: 'x' } } })
      await wait(100)
      expect(a.cursors().sort()).toEqual([3, null])
      expect(a.status).toBe('live')
    })
  })

  it('merges what was typed without a connection', async () => {
    const [a, b] = [open(), open()]
    await wait(200)
    b.online = false
    b.disconnect()
    await wait(100)
    expect(b.status).toBe('offline')
    a.type('from a', 'start')
    b.type('offline')
    await wait(300)
    expect(paragraphs(a)).toEqual(['from a', 'one'])
    b.online = true
    await wait(20_000)
    expect(b.status).toBe('live')
    expect(paragraphs(a)).toEqual(['from a', 'one', 'offline'])
    expect(a.text).toEqual(b.text)
    expect(a.hasConflict || b.hasConflict).toBe(false)
    expect(await savedText()).toEqual(a.text)
  })

  it('drops the question about newer text once a reconnect has merged it', async () => {
    const [a, b] = [open(), open()]
    await wait(200)
    b.online = false
    b.disconnect()
    await wait(100)
    a.type('from a', 'start')
    await wait(2000)
    b.type('offline')
    await wait(2000)
    expect(b.hasConflict).toBe(true)
    b.online = true
    await wait(20_000)
    expect(b.hasConflict).toBe(false)
    expect(paragraphs(a)).toEqual(['from a', 'one', 'offline'])
    expect(await savedText()).toEqual(b.text)
  })

  it('tells the others about a version it saved without a connection', async () => {
    const [a, b] = [open(), open()]
    await wait(200)
    b.online = false
    b.disconnect()
    await wait(100)
    b.type('offline')
    await wait(2000)
    expect(server.note.version).toBe(2)
    b.online = true
    await wait(20_000)
    expect([a.stored.version, b.stored.version]).toEqual([2, 2])
    expect(server.saves).toBe(1)
  })

  it('is editable without a connection, and joins later', async () => {
    const a = new Tab(server)
    tabs.push(a)
    a.online = false
    a.disconnect()
    await wait(100)
    a.type('alone')
    await wait(2000)
    expect(await savedText()).toEqual(a.text)
    a.online = true
    await wait(15_000)
    expect(a.status).toBe('live')
    expect(paragraphs(a)).toEqual(['one', 'alone'])
  })

  it('shows a reader the changes, and drops what a reader sends', async () => {
    const reader = open(false)
    await wait(200)
    expect(paragraphs(reader)).toEqual(['one'])
    const a = open()
    await wait(200)
    a.type('two')
    await wait(200)
    expect(paragraphs(reader)).toEqual(['one', 'two'])
    reader.type('not allowed')
    await wait(3000)
    expect(paragraphs(a)).toEqual(['one', 'two'])
    expect(server.saves).toBe(1)
  })

  it('goes on after the note got a new key', async () => {
    const [a, b] = [open(), open()]
    await wait(200)
    a.type('before')
    const next = await encryptNewNote(await savedText())
    server.note = { ...server.note, ...next, keyEpoch: 2, version: 2 }
    // The key of the first epoch has no epoch in its label, so any epoch opens it
    a.disconnect(4001)
    b.disconnect(4001)
    await wait(8000)
    a.type('after')
    await wait(3000)
    expect(paragraphs(b)).toEqual(['one', 'before', 'after'])
    expect([a.hasConflict, b.hasConflict]).toEqual([false, false])
    expect(await savedText()).toEqual(b.text)
  })

  it('does not store text of a newer key next to its old key', async () => {
    const [a, b] = [open(), open()]
    await wait(200)
    const next = await encryptNewNote(await savedText())
    server.note = { ...server.note, ...next, keyEpoch: 2, version: 2 }
    a.stored = server.note // a's save has already met the new key
    a.type('two')
    await wait(3000)
    expect(b.stored.keyEpoch).toBe(1)
    await expect(decryptNoteWithStoredKey(b.stored)).resolves.toBeDefined()
    b.disconnect(4001)
    a.disconnect(4001)
    await wait(20_000)
    expect(b.stored).toEqual(server.note)
    expect(b.text).toEqual(await savedText())
  })

  describe('when the note was changed outside the session', () => {
    const change = () => server.save({ title: 'Plan', content: '<p>outside</p>' })

    it('asks, and keeps the text on screen', async () => {
      const [a, b] = [open(), open()]
      await wait(200)
      await change()
      a.type('mine')
      await wait(8000)
      expect(a.hasConflict).toBe(true)
      expect((await savedText()).content).toBe('<p>outside</p>')

      const resolved = a.live.resolve(true)
      await wait(3000)
      await resolved
      expect(a.hasConflict).toBe(false)
      expect(await savedText()).toEqual(a.text)
      expect(b.stored.version).toBe(server.note.version)
    })

    it('asks, and takes the other text for everyone', async () => {
      const [a, b] = [open(), open()]
      await wait(200)
      await change()
      a.type('mine')
      await wait(8000)
      const resolved = a.live.resolve(false)
      await wait(3000)
      await resolved
      expect(paragraphs(a)).toEqual(['outside'])
      expect(paragraphs(b)).toEqual(['outside'])
      expect(b.stored.version).toBe(server.note.version)
      expect(a.live.hasUnsaved() || b.live.hasUnsaved()).toBe(false)
    })

    it('saves the text on screen when the user leaves without choosing', async () => {
      const a = open()
      await wait(200)
      await change()
      a.type('mine')
      await wait(8000)
      const closed = a.live.close()
      await wait(1000)
      await closed
      expect((await savedText()).content).toBe('<p>one</p><p>mine</p>')
      expect(a.overwritten).toBe(true)
    })

    it('shows the newer text after a reconnect when nothing is unsaved', async () => {
      const a = open()
      await wait(200)
      await change()
      a.disconnect()
      await wait(5000)
      expect(paragraphs(a)).toEqual(['outside'])
      expect(a.hasConflict).toBe(false)
    })
  })

  describe('when the others have another document', () => {
    /** b can't connect at first and starts a document of its own, as a does. */
    const twoDocuments = async () => {
      const b = new Tab(server)
      tabs.push(b)
      b.online = false
      b.disconnect()
      await wait(100)
      const a = open()
      await wait(200)
      a.type('from a')
      await wait(200)
      return { a, b }
    }

    it('takes theirs without asking when nothing is unsaved', async () => {
      const { a, b } = await twoDocuments()
      b.online = true
      await wait(10_000)
      expect(paragraphs(b)).toEqual(['one', 'from a'])
      b.type('from b')
      await wait(200)
      expect(a.text).toEqual(b.text)
      expect(b.hasConflict).toBe(false)
    })

    it.each([
      [true, ['one', 'from b']],
      [false, ['one', 'from a']],
    ])('asks when there is unsaved text (keep own: %s)', async (keepOwn, expected) => {
      const { a, b } = await twoDocuments()
      await wait(3000) // a has saved, so b can't
      b.type('from b')
      b.online = true
      await wait(10_000)
      expect(b.hasConflict).toBe(true)
      const resolved = b.live.resolve(keepOwn)
      await wait(10_000)
      await resolved
      expect(paragraphs(b)).toEqual(expected)
      expect(a.text).toEqual(b.text)
      expect(await savedText()).toEqual(b.text)
      expect(a.hasConflict || b.hasConflict).toBe(false)
    })
  })

  it('gets a missing change from its sender', async () => {
    const [a, b] = [open(), open()]
    await wait(200)
    const { onMessage } = b.connection!
    b.connection!.onMessage = (message) => {
      if (message.type !== 'edit') return onMessage(message)
      b.connection!.onMessage = onMessage // drops one change
    }
    a.type('lost')
    await wait(3000)
    expect(paragraphs(b)).toEqual(['one'])
    // It doesn't have the text of version 2, so it must not claim that version
    expect(server.note.version).toBe(2)
    expect(b.stored.version).toBe(1)
    a.type('next')
    await wait(300)
    expect(paragraphs(b)).toEqual(['one', 'lost', 'next'])
    await wait(3000)
    expect(b.stored.version).toBe(server.note.version)
  })

  it('shows a restored version to everyone', async () => {
    const [a, b] = [open(), open()]
    await wait(200)
    await server.save({ title: 'Old', content: '<p>restored</p>' })
    a.stored = server.note
    await a.live.showSaved(server.note)
    await wait(300)
    expect(b.text).toEqual({ title: 'Old', content: '<p>restored</p>' })
    expect(b.stored.version).toBe(server.note.version)
    await wait(5000)
    expect(server.saves).toBe(1)
  })

  it('says so when the user may only read now and has unsaved text', async () => {
    const [a] = [open(), open()]
    await wait(200)
    a.type('too late')
    a.canEdit = false
    a.disconnect(4001)
    await wait(3000)
    expect(a.errors).toEqual([{ code: 'READ_ONLY' }])
    expect(paragraphs(a)).toEqual(['one', 'too late'])
  })

  it('sends nothing readable, and refuses messages of another session or kind', async () => {
    const [a, b] = [open(), open()]
    await wait(200)
    a.type('a secret sentence')
    await wait(3000)
    const seen = JSON.stringify(server.traffic)
    const decoded = server.traffic.map((m) =>
      typeof m.content === 'string' ? atob(m.content) : ''
    )
    for (const text of ['secret', 'Plan', 'session']) {
      expect(seen).not.toContain(text)
      expect(decoded.join('')).not.toContain(text)
    }

    const cipher = await openLiveCipher(server.note)
    const sealed = cipher.seal('edit', 'session', new Uint8Array([1, 2, 3]))
    expect(cipher.open('edit', 'session', sealed)).toEqual(new Uint8Array([1, 2, 3]))
    expect(() => cipher.open('edit', 'other', sealed)).toThrow()
    expect(() => cipher.open('saved', 'session', sealed)).toThrow()
    const other = await openLiveCipher({ ...server.note, id: 'other' })
    expect(() => other.open('edit', 'session', sealed)).toThrow()

    // An edit from another session changes nothing
    b.connection!.onMessage({ type: 'edit', content: sealed })
    await wait(100)
    expect(paragraphs(b)).toEqual(['one', 'a secret sentence'])
    expect(b.status).toBe('live')
  })
})
