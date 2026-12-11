import ReactDOM from 'react-dom/client'
import App from './App'
import './index.css'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { logConfig } from '@/lib/config'
import { logger } from '@/lib/logger'

logConfig()

const queryClient = new QueryClient({
  defaultOptions: {
    queries: {
      staleTime: 1000 * 60,
      gcTime: 1000 * 60 * 5,
      refetchOnWindowFocus: true,
      retry: (failureCount, error) => {
        const message = error instanceof Error ? error.message : ''
        // Avoid hammering the API on 401/403 responses
        if (message.includes('401') || message.includes('403')) {
          return false
        }
        return failureCount < 2
      },
    },
    mutations: {
      retry: 0,
    },
  },
})

function showStartupError(error: unknown): void {
  const container = document.createElement('div')
  container.style.cssText =
    'font-family: system-ui; padding: 2rem; max-width: 600px; margin: 0 auto;'
  const heading = document.createElement('h1')
  heading.style.color = '#dc2626'
  heading.textContent = 'LeafLock failed to start'
  const detail = document.createElement('p')
  detail.textContent = error instanceof Error ? error.message : 'Unknown error'
  const hint = document.createElement('p')
  hint.textContent = 'Reload the page. If it keeps happening, check the browser console.'
  container.append(heading, detail, hint)
  document.body.replaceChildren(container)
}

try {
  const rootElement = document.getElementById('root')
  if (!rootElement) {
    throw new Error('Root element not found')
  }
  ReactDOM.createRoot(rootElement).render(
    <QueryClientProvider client={queryClient}>
      <App />
    </QueryClientProvider>
  )
} catch (error) {
  logger.error('Failed to mount LeafLock:', error)
  showStartupError(error)
}
