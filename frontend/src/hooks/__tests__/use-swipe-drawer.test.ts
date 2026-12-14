import { describe, it, expect, vi } from 'vitest'
import { renderHook } from '@testing-library/react'
import { useSwipeDrawer, EDGE_ZONE, SWIPE_DISTANCE } from '../use-swipe-drawer'

// jsdom has no Touch constructor; the hook only reads clientX/clientY
function touch(type: 'touchstart' | 'touchend', x: number, y = 400) {
  const event = new Event(type)
  const point = [{ clientX: x, clientY: y }]
  Object.defineProperty(event, 'touches', { value: type === 'touchstart' ? point : [] })
  Object.defineProperty(event, 'changedTouches', { value: point })
  window.dispatchEvent(event)
}

const swipe = (from: number, to: number, dy = 0) => {
  touch('touchstart', from)
  touch('touchend', to, 400 + dy)
}

describe('useSwipeDrawer', () => {
  it('opens on a swipe right that starts at the left edge', () => {
    const setOpen = vi.fn()
    renderHook(() => useSwipeDrawer(true, false, setOpen))

    swipe(EDGE_ZONE + 40, EDGE_ZONE + 40 + SWIPE_DISTANCE + 10) // not from the edge
    expect(setOpen).not.toHaveBeenCalled()

    swipe(5, 5 + SWIPE_DISTANCE - 10) // too short
    expect(setOpen).not.toHaveBeenCalled()

    swipe(5, 5 + SWIPE_DISTANCE + 10)
    expect(setOpen).toHaveBeenCalledWith(true)
  })

  it('closes on a swipe left while open', () => {
    const setOpen = vi.fn()
    renderHook(() => useSwipeDrawer(true, true, setOpen))

    swipe(250, 250 - SWIPE_DISTANCE - 10)
    expect(setOpen).toHaveBeenCalledWith(false)
  })

  it('ignores mostly vertical moves, so scrolling still works', () => {
    const setOpen = vi.fn()
    renderHook(() => useSwipeDrawer(true, false, setOpen))

    swipe(5, 5 + SWIPE_DISTANCE + 10, 200)
    expect(setOpen).not.toHaveBeenCalled()
  })

  it('does nothing when disabled (desktop)', () => {
    const setOpen = vi.fn()
    renderHook(() => useSwipeDrawer(false, false, setOpen))

    swipe(5, 200)
    expect(setOpen).not.toHaveBeenCalled()
  })
})
