import '@testing-library/jest-dom/vitest'
import { server } from './mocks/server'
import { beforeAll, afterEach, afterAll } from 'vitest'

// Setup MSW server
beforeAll(() => server.listen({ onUnhandledRequest: 'bypass' }))
afterEach(() => server.resetHandlers())
afterAll(() => server.close())

const noop = () => undefined

// DOM polyfills; files that opt into `@vitest-environment node` have no DOM
if (typeof Element !== 'undefined') {
  const prototype = Element.prototype as Element & {
    setPointerCapture?: (pointerId: number) => void
    releasePointerCapture?: (pointerId: number) => void
    hasPointerCapture?: (pointerId: number) => boolean
    scrollIntoView?: (arg?: boolean | ScrollIntoViewOptions) => void
  }

  if (!prototype.setPointerCapture) {
    prototype.setPointerCapture = () => {
      /* no-op polyfill for jsdom */
      return undefined
    }
  }

  if (!prototype.releasePointerCapture) {
    prototype.releasePointerCapture = () => {
      /* no-op polyfill for jsdom */
      return undefined
    }
  }

  if (!prototype.hasPointerCapture) {
    prototype.hasPointerCapture = () => false
  }

  if (!prototype.scrollIntoView) {
    prototype.scrollIntoView = () => {
      /* jsdom does not implement scrollIntoView */
      return undefined
    }
  }
}

if (typeof File !== 'undefined' && typeof File.prototype.text !== 'function') {
  ;(File.prototype as any).text = function (this: File): Promise<string> {
    return new Promise((resolve, reject) => {
      const reader = new FileReader()
      reader.onload = () => resolve(reader.result as string)
      reader.onerror = () => reject(reader.error)
      reader.readAsText(this)
    })
  }
}

// Polyfill for ResizeObserver (used by slider, tooltip components)
global.ResizeObserver = class ResizeObserver {
  observe(): void {
    return undefined
  }
  unobserve(): void {
    return undefined
  }
  disconnect(): void {
    return undefined
  }
}

// jsdom has no IntersectionObserver
global.IntersectionObserver = class IntersectionObserver {
  constructor() {
    this.root = null
    this.rootMargin = ''
    this.thresholds = []
  }
  observe(): void {
    return undefined
  }
  unobserve(): void {
    return undefined
  }
  disconnect(): void {
    return undefined
  }
  takeRecords() {
    return []
  }
  root: Element | null
  rootMargin: string
  thresholds: ReadonlyArray<number>
}

// Polyfill for window.matchMedia (used by sonner/toaster component)
if (typeof window !== 'undefined') {
  Object.defineProperty(window, 'matchMedia', {
    writable: true,
    value: (query: string) => ({
      matches: false,
      media: query,
      onchange: null,
      addListener: noop,
      removeListener: noop,
      addEventListener: noop,
      removeEventListener: noop,
      dispatchEvent: () => false,
    }),
  })
}
