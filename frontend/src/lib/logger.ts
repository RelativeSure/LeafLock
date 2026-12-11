/* eslint-disable no-console -- the one place that writes to the console */

// Diagnostics for developers. `debug` and `info` print only in dev builds;
// `warn` and `error` always print, so production failures stay visible.
// Never pass note content, keys, salts, tokens or user details.
const isDev = import.meta.env.DEV

export const logger = {
  debug: (...args: unknown[]): void => {
    if (isDev) console.debug(...args)
  },
  info: (...args: unknown[]): void => {
    if (isDev) console.info(...args)
  },
  warn: (...args: unknown[]): void => {
    console.warn(...args)
  },
  error: (...args: unknown[]): void => {
    console.error(...args)
  },
}
