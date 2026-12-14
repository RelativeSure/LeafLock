import { useEffect } from 'react'

/** How close to the left edge a swipe must start to open the drawer (px). */
export const EDGE_ZONE = 24
/** How far a finger must travel sideways to count as a swipe (px). */
export const SWIPE_DISTANCE = 60

/**
 * Touch gestures for the mobile sidebar drawer: swipe right from the left
 * edge to open it, swipe left anywhere while it's open to close it. Mostly
 * vertical moves are ignored so scrolling keeps working.
 */
export function useSwipeDrawer(enabled: boolean, open: boolean, setOpen: (open: boolean) => void) {
  useEffect(() => {
    if (!enabled) return
    let start: { x: number; y: number } | null = null

    const onStart = (e: TouchEvent) => {
      const t = e.touches[0]
      if (e.touches.length !== 1 || !t) return
      start = open || t.clientX <= EDGE_ZONE ? { x: t.clientX, y: t.clientY } : null
    }
    const onEnd = (e: TouchEvent) => {
      const t = e.changedTouches[0]
      if (!start || !t) return
      const dx = t.clientX - start.x
      const dy = t.clientY - start.y
      start = null
      if (Math.abs(dx) < SWIPE_DISTANCE || Math.abs(dy) > Math.abs(dx)) return
      if (!open && dx > 0) setOpen(true)
      else if (open && dx < 0) setOpen(false)
    }

    window.addEventListener('touchstart', onStart, { passive: true })
    window.addEventListener('touchend', onEnd, { passive: true })
    return () => {
      window.removeEventListener('touchstart', onStart)
      window.removeEventListener('touchend', onEnd)
    }
  }, [enabled, open, setOpen])
}
