# LeafLock frontend

React 19, TypeScript, Vite, TanStack Router, Zustand and TipTap, with shadcn/ui on Tailwind 4. Notes are encrypted in the browser before they reach the API.

```bash
pnpm install --frozen-lockfile
pnpm dev            # http://localhost:3000 (VITE_DEV_PORT); /api goes to the backend on :8080
pnpm run check-all  # typecheck, lint, format check, tests
pnpm run build
```

Rules for this code (shadcn only, no `.jsx`, where the encryption key may live) are in [`AGENTS.md`](../AGENTS.md).
