import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest'
import type { Note } from '@/services/api'
import { exportNotes, exportToHTML } from '../export-utils'

// Tests store plaintext as the "ciphertext"; decryption returns it as is
vi.mock('../encryption-utils', () => ({
  decryptNoteWithStoredKey: vi.fn(async ({ title, content }: Note) => ({ title, content })),
}))

const note = (id: string, title: string, content: string): Note =>
  ({
    id,
    title,
    content,
    createdAt: '2026-01-01T00:00:00Z',
    updatedAt: '2026-01-02T00:00:00Z',
  }) as Note

let downloads: { name: string; text: string }[]

beforeEach(() => {
  downloads = []
  let text = ''
  // jsdom's Blob can't be read back; keep the text it was built from
  vi.stubGlobal(
    'Blob',
    class {
      constructor(parts: string[]) {
        text = parts.join('')
      }
    }
  )
  vi.spyOn(URL, 'createObjectURL').mockReturnValue('blob:x')
  vi.spyOn(URL, 'revokeObjectURL').mockImplementation(() => undefined)
  vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(function (
    this: HTMLAnchorElement
  ) {
    downloads.push({ name: this.download, text })
  })
})

afterEach(() => {
  vi.unstubAllGlobals()
  vi.restoreAllMocks()
})

const lastDownload = () => {
  expect(downloads.length).toBeGreaterThan(0)
  return downloads[downloads.length - 1]
}

describe('export-utils', () => {
  it('escapes the note title in HTML', async () => {
    const html = await exportToHTML(note('1', '<img src=x onerror=alert(1)>', '<p>hi</p>'))
    expect(html).toContain('<title>&lt;img src=x onerror=alert(1)&gt;</title>')
    expect(html).not.toContain('<h1><img')
    expect(html).toContain('<p>hi</p>')
  })

  it('exports many notes as one valid HTML document', async () => {
    await exportNotes([note('1', 'One', '<p>a</p>'), note('2', 'Two', '<p>b</p>')], {
      format: 'html',
      filename: 'out',
    })
    const { name, text } = lastDownload()
    expect(name).toBe('out.html')
    expect(text.match(/<!DOCTYPE html>/g)).toHaveLength(1)
    expect(text.match(/<\/html>/g)).toHaveLength(1)
    expect(text).toContain('<h1>One</h1>')
    expect(text).toContain('<hr>')
    expect(text).toContain('<h1>Two</h1>')
  })

  it('exports many notes as one Markdown file in order', async () => {
    await exportNotes([note('1', 'One', '<p>a</p>'), note('2', 'Two', '<p>b</p>')], {
      format: 'markdown',
      filename: 'out',
    })
    const { name, text } = lastDownload()
    expect(name).toBe('out.md')
    expect(text).toBe('# One\n\na\n\n***\n\n# Two\n\nb')
  })
})
