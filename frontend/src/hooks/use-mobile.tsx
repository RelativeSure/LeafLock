import * as React from 'react'

const MOBILE_BREAKPOINT = 768

const query = `(max-width: ${MOBILE_BREAKPOINT - 1}px)`

const subscribe = (onChange: () => void) => {
  const mql = window.matchMedia(query)
  mql.addEventListener('change', onChange)
  return () => mql.removeEventListener('change', onChange)
}

const isNarrow = () => window.innerWidth < MOBILE_BREAKPOINT

/** True while the viewport is narrower than 768px, from the first render on. */
export function useIsMobile() {
  return React.useSyncExternalStore(subscribe, isNarrow, () => false)
}
