/**
 * Runtime Configuration Loader
 *
 * Reads settings that docker-entrypoint.sh injects into index.html as meta tags
 * at container start, so one image can be deployed with different settings.
 *
 * Values are exposed on window.__ENV__.
 */

;(function () {
  'use strict'

  window.__ENV__ = window.__ENV__ || {}

  const apiUrlMeta = document.querySelector('meta[name="api-url"]')
  if (apiUrlMeta && apiUrlMeta.content) {
    window.__ENV__.VITE_API_URL = apiUrlMeta.content
  }

  window.dispatchEvent(
    new CustomEvent('runtime-config-ready', {
      detail: window.__ENV__,
    })
  )
})()
