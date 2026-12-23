import { config } from '@/lib/config'
import { ApiClient } from './apiClient'

/** One frame on /ws (`backend/websocket/messages.go`). */
export interface LiveMessage {
  type: 'welcome' | 'presence' | 'hello' | 'state' | 'edit' | 'saved' | 'cursor'
  /** Set by the server: the connection that sent it. In a welcome, one's own. */
  connection_id?: string
  /** Set by the server: who sent it, and whether they own the note. */
  user_id?: string
  from_owner?: boolean
  /** The only connection that gets it. Without it, all others on the note do. */
  to?: string
  content?: unknown
}

export interface LiveSocket {
  send: (message: LiveMessage) => void
  close: () => void
}

interface LiveSocketEvents {
  onMessage: (message: LiveMessage) => void
  onClose: (code: number) => void
}

export function liveUrl(apiUrl: string, ticket: string): string {
  const url = new URL(apiUrl, window.location.origin)
  url.protocol = url.protocol === 'https:' ? 'wss:' : 'ws:'
  url.pathname = '/ws'
  url.search = new URLSearchParams({ ticket }).toString()
  return url.toString()
}

class LiveService extends ApiClient {
  /** Opens the connection for live editing of a note. `onClose` runs once, also after `close()`. */
  async open(noteId: string, { onMessage, onClose }: LiveSocketEvents): Promise<LiveSocket> {
    const { ticket } = await this.post<{ ticket: string }>(`/notes/${noteId}/live`)
    const socket = new WebSocket(liveUrl(config.apiUrl, ticket))
    socket.onmessage = (event) => onMessage(JSON.parse(event.data as string) as LiveMessage)
    socket.onclose = (event) => onClose(event.code)
    return {
      send: (message) => {
        if (socket.readyState === WebSocket.OPEN) socket.send(JSON.stringify(message))
      },
      close: () => socket.close(),
    }
  }
}

export const liveService = new LiveService()
