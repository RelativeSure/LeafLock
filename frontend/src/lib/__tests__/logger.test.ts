import { afterEach, describe, expect, it, vi } from 'vitest'

async function loadLogger(dev: boolean) {
  vi.resetModules()
  vi.stubEnv('DEV', dev)
  const { logger } = await import('../logger')
  return logger
}

describe('logger', () => {
  afterEach(() => {
    vi.unstubAllEnvs()
    vi.restoreAllMocks()
  })

  it('prints debug and info in dev builds', async () => {
    const debug = vi.spyOn(console, 'debug').mockImplementation(() => undefined)
    const info = vi.spyOn(console, 'info').mockImplementation(() => undefined)
    const logger = await loadLogger(true)

    logger.debug('a', 1)
    logger.info('b')

    expect(debug).toHaveBeenCalledWith('a', 1)
    expect(info).toHaveBeenCalledWith('b')
  })

  it('drops debug and info in production builds', async () => {
    const debug = vi.spyOn(console, 'debug').mockImplementation(() => undefined)
    const info = vi.spyOn(console, 'info').mockImplementation(() => undefined)
    const logger = await loadLogger(false)

    logger.debug('a')
    logger.info('b')

    expect(debug).not.toHaveBeenCalled()
    expect(info).not.toHaveBeenCalled()
  })

  it('always prints warnings and errors', async () => {
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => undefined)
    const error = vi.spyOn(console, 'error').mockImplementation(() => undefined)
    const logger = await loadLogger(false)

    logger.warn('w')
    logger.error('e')

    expect(warn).toHaveBeenCalledWith('w')
    expect(error).toHaveBeenCalledWith('e')
  })
})
