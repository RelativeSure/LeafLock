# AGENTS.md

Guide for coding agents (and humans) working on LeafLock, an end-to-end encrypted notes app. `CLAUDE.md` imports this file; keep everything here so there is one source of truth.

## Stack

| Area | What |
| --- | --- |
| Backend | Go 1.27, Fiber v2, pgx (PostgreSQL 19), go-redis (Redis 8) |
| Frontend | React 19, TypeScript 5.9, Vite 8, TanStack Router, Zustand 5, TipTap 3 editor, shadcn/ui on Tailwind 4 |
| Tooling | Node 26, pnpm 10.34.10 (`packageManager` in `frontend/package.json`), Vitest 5 |
| Deploy | Docker Compose (`docker-compose.yml`), Helm (`helm/leaflock`, bundles PostgreSQL and Redis as StatefulSets on the official images); the frontend image serves with Caddy and proxies `/api/*` |
| Docs | Astro Starlight in `docs/` |

## Repository layout

- `backend/`: `main.go`, `routes.go` (every route), `auth/` (sessions, passwords, MFA), `handlers/`, `middleware/` (rate limits, share links), `database/` (`schema.go`, migrations), `services/`, `websocket/`. Tests sit next to the code as `*_test.go`.
- `frontend/src/`: `components/` (`ui/` holds the shadcn components), `stores/` (Zustand), `services/api/` (all HTTP calls go through `apiClient.ts`), `lib/` (encryption, password policy), `router.tsx`.
- `helm/leaflock/`, `docs/src/content/docs/`, `.github/workflows/`, `.github/linters/` (MegaLinter configs).

## Commands

```bash
# Full stack (Postgres, Redis, backend :8080, frontend :3000)
make up            # docker compose up --build
make down          # stop; `docker compose down -v` also deletes data

# Backend
cd backend
go build ./... && go vet ./...
gofmt -l .                                     # must print nothing
go test ./...                                  # DB/Redis tests skip without services
make test-db-up                                # Postgres :5433 (dbs test_notes, leaflock_test), Redis :6380
go test -count=1 ./...                         # tests default to those ports; override with TEST_DATABASE_URL / TEST_REDIS_URL
golangci-lint run ./...

# Frontend (pnpm isn't always on PATH: `npx -y pnpm@10.34.10 <cmd>` works)
cd frontend
pnpm install --frozen-lockfile
pnpm run typecheck && pnpm run lint && pnpm test && pnpm run build
pnpm run check-all                             # typecheck, lint, format check, tests

# End-to-end (Playwright, frontend/tests/e2e) against the running stack
RATE_LIMIT_MODE=relaxed make up                # relaxed: rate limits 10x, refused in production
make e2e                                       # runs in the Playwright image; reports in frontend/playwright-report

# Docs
cd docs && pnpm install --frozen-lockfile && pnpm build

# Helm
helm lint helm/leaflock && helm template helm/leaflock -f helm/leaflock/values-dev.yaml
```

Health: `GET /api/v1/health/live` (process up) and `/api/v1/health/ready` (templates and Redis ready). `/api/v1/health` and `/api/v1/ready` do not exist.

API reference: Swagger UI is at `/api/v1/docs`. After you add, change or remove a route, update its annotations and run `make -C backend swagger`; `TestSpecMatchesRoutes` fails when the spec and the routes differ.

Metrics: with `ENABLE_METRICS=true`, Prometheus metrics are at `/metrics` on a separate listener, `METRICS_ADDR` (default `:9090`), never on the API port. Label requests by route template (`c.Route().Path`), never the raw URL.

## Architecture rules

**Auth** (`backend/auth/`)
- Local auth only: Argon2id passwords, opaque 256-bit session tokens stored encrypted in Redis for 24h, TOTP MFA with 10 backup codes, account lock after 5 failed logins (15 min).
- `RequireSession` / `OptionalSession` (`auth/session_middleware.go`) put `user_id` (`uuid.UUID`), `session_epoch` (`int`), `is_admin` and `token` in the request locals. Read the user as `c.Locals("user_id").(uuid.UUID)`, never `.(string)`.
- Register protected routes through `protected` (`authedRouter` in `routes.go`). Never use `api.Group("", middleware)`: an empty-prefix group mounts the middleware on all of `/api/v1`, which blocks public routes registered after it (`/share/:token`) and turns unknown paths into 401.
- A session is valid only while its `session_epoch` equals `users.session_epoch`. Any code that changes `password_hash` must raise the column in the same statement. Login reads it in the same query as `password_hash` and passes it on to the session and the pending MFA login: never read it again later, or a login during a reset keeps a valid session. A write that a password reset must stop, such as storing an account key, puts the `session_epoch` local in its `WHERE`: the reset can commit after the session check (#1069).
- API keys (`auth/api_keys.go`, #1074) start with `llk_`. `protected` refuses them; a route accepts them only when registered through `keyOrSession`, and `apiKeyRoutes` in `api_keys_test.go` must list it. Never let a key reach the account, its keys, MFA, sharing or API keys, empty the trash or delete versions. Creating a key needs the password.
- Turning MFA on needs the password (`EnableMFA`), and a password reset leaves MFA on. Without the password, a stolen session could lock the owner out for good.
- `POST /auth/register` always returns 202 (no account enumeration). Clients log in afterwards.
- WebSocket (#893): `POST /notes/:id/live` gives a ticket (random, 30 seconds, one use, one note) for `/ws?ticket=`. Never put a session token in a URL. Each connection checks the session and the access again every 30 seconds (`recheck` in `websocket/handler.go`). A handler that changes who may open or edit a note, or its key, calls `announceChange()` (`handlers/note_changed.go`) after the commit, so that connections on all replicas check at once. To end a connection from the server, set a read deadline: `Conn.Close()` leaves the socket open until `HandleWebSocket` returns.

**Encryption**
- Keys (`frontend/src/lib/encryption-utils.ts`, #837): the password and the `encryption_salt` from `/auth/login` give the password key, which encrypts the account key (`users.account_key_encrypted`), which encrypts one random key per note (`note_keys`). The browser makes all of them. The server must never receive plaintext note content or an unencrypted key.
- Only a login creates the account key (`authService.loadAccountKey`), because the server has just checked the password. Unlocking must never create one: a mistyped password would encrypt it for good. `PUT /account/keys` refuses to replace a key.
- Every ciphertext has a label (associated data, `LABEL` in `encryption-utils.ts`), so a title can't be served as content. Changing a label makes existing data unreadable.
- Sharing with an account (`handlers/collaboration.go`, `stores/collaborators.ts`): each login makes sure there is an X25519 key pair (private key encrypted with the account key). The owner's browser encrypts the note key for the other person's public key; their `note_keys` row has the owner's public key in `sender_public_key`, NULL on the owner's own row. Pass the whole note (`EncryptedNoteKey`) to the helpers, not only `keyEncrypted`. Never accept a note key from another sender than before (`checkSameSender`), and use `getOwnNote()` for anything that hands a key on. Never encrypt a note key for someone without `checkRecipient()` or `findUnconfirmed()` and then `confirmAccess()` (`stores/contactKeys.ts`, #1001): they compare the server's answer with `contact_keys` and `collaborations.access_proof`, which only the owner's browser can make. Treat `isUserCancel()` errors as a quiet cancel. A password reset moves the person's `collaborations` rows to `lost_access`, which only informs the owner (email `access_lost`, a mark in the list, the share dialog): never treat it as access. Only the owner shares, and sees history, folders, tags, pins and trash.
- Share links (`handlers/share_links.go`, `stores/shareLinks.ts`): `/share/<token>#<secret>`. The browser makes both and encrypts the note key with the secret. Never put the secret in a request, a log or a query string. Revoking a link gives the note a new key in the same transaction (`rotateNoteKey` in `handlers/keys.go`), encrypted again for every link and every person who keeps access; removing a collaborator does the same (`removeAccess` in `stores/noteKeyRotation.ts`). Only links with a valid `share_links.access_proof` get the new key without asking the owner (`readLinks()`, #1005). The shared page renders notes through the TipTap schema (`note-formatting.ts`, shared with the editor), never `innerHTML`.
- Old note keys (`stores/knownNoteKeys.ts`, #1005): call `checkNoteKey(note)` before encrypting with a note's key or handing it on, and `rememberOwnKey()` after making a new one. It asks the user when the server returns an older key than this browser knows, which also happens after a restore from a backup. Keys after the first are bound to the note ID and `key_epoch`, so pass both wherever a note or version is decrypted. Proofs are bound to the key itself (`keyId`), never to the server's `key_epoch`.
- The stores take plaintext and encrypt it (`createNote`, `updateNote`); read a note or a version with `decryptNote` from `useEncryption()`, or `decryptNoteWithStoredKey` outside React.
- The account key lives only in `sessionStorage` (cleared when the tab closes, on logout and on a 401); never write it to `localStorage`, IndexedDB or logs, and never log the salt.
- Never fall back to plaintext. Without a key, encryption helpers throw `EncryptionLockedError`; a payload that fails to decrypt throws `DecryptionError` (#887) and must never be displayed as text. Code that creates encrypted data calls `ensureUnlocked()` (`stores/unlockStore.ts`) first: it opens the single `UnlockPrompt` mounted in `protected-layout.tsx` and rejects with `EncryptionLockedError` if the user cancels. Treat that rejection as a quiet cancel, not an error.
- `AUTH_SECRET` keys sessions, MFA secrets and server-side encryption of templates, tags and folder names. It's required (≥32 chars) when `APP_ENV=production`. Changing it logs everyone out and makes those unreadable.

**Database**
- Schema lives in `backend/database/schema.go` and must stay idempotent (`IF NOT EXISTS`, `DO $$` guards).
- Any schema change **must** bump `MigrationSchemaVersion` in `backend/database/database.go` (format `YYYY.MM.DD.NNN`). Existing deployments skip migrations when the version is unchanged.
- Row IDs come from PostgreSQL's built-in `uuidv7()` (PostgreSQL 18+, checked at startup); Go code that makes a row ID uses `uuid.Must(uuid.NewV7())`. A v7 ID reveals its creation time, so never use a row ID as a secret or capability.
- Notes belong to users through `workspaces.owner_id` (there is no `notes.user_id`). The user's email column is `email_plaintext`.
- Note history (`handlers/note_versions.go`): a save keeps the state it replaces as a version only when the newest version is over 5 minutes old (`versionSnapshotInterval`); a restore always keeps it, and takes the version's text encrypted again by the browser with the note's current key. Versions are pruned to `notes.retention_policy` (10, 20 or 50). `content_hash` is SHA-256 of the ciphertext: it runs on every save, so never use a slow hash there.
- `key_epoch` on `notes` and `note_versions` says which `note_keys` row encrypted them. Join on it and return `key_encrypted` with every note or version you return. `PUT /notes/:id` and a restore send the epoch they encrypted for and get 409 `KEY_CHANGED` if the note has a newer key; `updateNote` in the store then fetches the note and saves again.
- `PUT /notes/:id` also sends the `version` it started from and gets 409 `NOTE_CHANGED` if someone saved in between. The store runs saves of one note in order and throws `NoteConflictError`; the editor then stops autosave and asks which text to keep. Never put a newer `version` in the store without its text: the next save would silently replace what it says. Only saves, restores and new keys raise `notes.version`.

**Rate limiting and client IP** (`backend/middleware/rate_limit.go`, `backend/utils/network.go`)
- Redis fixed-window limiters, one counter per tier. Routes behind a session count per user (`userKey()`, `rl:<tier>:user:<id>`), so people behind one office address don't share a limit (#853). `RequireSession` must run first, which `protected` does; without a user the key falls back to the IP.
- Before login only the address is known (`ipKey()`). Login, MFA codes and shared links have a strict limit on failed requests and a higher one on all requests, because each password check costs an Argon2 hash. Keep both.
- The numbers and the measurements behind them are in `docs/src/content/docs/api/rate-limits.mdx`. `AUTOSAVE_DELAY_MS` (`note-editor.tsx`) keeps a tab under 60 saves a minute: check it against the CRUD limit before you lower either.
- Always identify clients with `utils.ClientIP(c)`, never `c.IP()` or a header. It believes `X-Forwarded-For` only from `TRUSTED_PROXIES` and returns the rightmost untrusted hop; the leftmost entries are client-controlled.
- Protected routes run `AuthFailureLimiter` (counts only failed responses) before `RequireSession`, so junk tokens are throttled. Session tokens are hashed with SHA-256: never put a slow hash on a per-request path.

**Frontend**
- All API calls go through the single Bearer-aware client in `services/api/apiClient.ts`; don't add a second fetch wrapper. A 401 clears the session and redirects to `/login`.
- `libsodium-wrappers-sumo` and `libsodium-sumo` stay on the same version (a dependency plus `pnpm.overrides`). `deriveKey` passes fixed Argon2id settings (`PWHASH_*` in `encryption-utils.ts`), not libsodium's defaults: never change them, or existing notes stop decrypting. `encryption-roundtrip.test.ts` checks the key and a ciphertext made with 0.7.15; it must pass unchanged on any libsodium update.
- Feedback goes through `toast` from `sonner`; the single `<Toaster />` is mounted in the root layout (`router.tsx`). Moving a note to the trash goes through `moveToTrashWithUndo()` (`stores/trashWithUndo.ts`); anything permanent (empty trash, delete a folder, tag or template) asks first with an `AlertDialog`.
- Keep all `@tiptap/*` packages on one version. Since 3.30, a destroyed editor has a null schema, so guard `editor.isDestroyed` before calling `getHTML()`.
- `logger.debug`/`info` print only in dev builds; `warn`/`error` always print. Never log note content, keys, salts, tokens or user details. Show user-facing failures with a toast.
- Changes to many notes go through one `/notes/bulk/*` request (`handlers/notes_bulk.go`), never one request per note: the CRUD limit is 100 requests a minute per user. Register new `/notes/bulk/...` routes before the `/notes/:id/...` ones, or `:id` matches `bulk`.
- Phones (under 768px, `useIsMobile`): the sidebar is a slide-in drawer (a `Sheet`, `data-mobile="true"`) with swipe gestures (`hooks/use-swipe-drawer.ts`). Global CSS aimed at `[data-sidebar='sidebar']` must skip `[data-mobile='true']`, or it can push the drawer under its own overlay. Dialogs keep a margin on phones: widen them with `sm:max-w-*`, never a bare `max-w-*`. `tests/e2e/mobile.spec.ts` checks this.
- Layout (`app-layout.tsx`): the stock shadcn `SidebarProvider` > `AppSidebar` + `SidebarInset`, collapsing to an icon rail on desktop. Change the sidebar width with `--sidebar-width` on the provider, not with wrappers around the sidebar.
- Settings is one page (`components/settings/settings-page-new.tsx`) inside the normal layout, with the tab in `?tab=`. `/account` only redirects there. The sidebar filters the notes list by `selectedFolder` or `selectedTag` (tag names, as in `note.tags`), never both; All Notes clears both. Move one note with `moveNoteToFolder()` (`stores/moveToFolder.ts`), many with the bulk bar.
- Keyboard shortcuts, all of them: Cmd/Ctrl+B toggles the sidebar, except in the editor or a text field, where it means bold (`ui/sidebar.tsx`). Cmd/Ctrl+S is swallowed in a note because autosave covers it. Escape leaves note selection mode. `[[` starts a note link. The editor also has TipTap's default formatting keys. Don't take over browser shortcuts such as Cmd/Ctrl+P or Cmd/Ctrl+D.
- Theme: one token system, shadcn's `:root` / `.dark` variables mapped in `@theme inline` (`src/index.css`); no `tailwind.config.ts`. Animations come from `tw-animate-css`. Use Tailwind 4 syntax for CSS variables: `w-(--sidebar-width)`, not `w-[--sidebar-width]`, which Tailwind 4 silently drops. Copy new shadcn components from the Tailwind 4 docs.
- Accessibility (#815): `tests/e2e/a11y.spec.ts` runs axe (WCAG 2.1 A/AA) on the main screens in both themes and must stay clean. Icon-only buttons need an `aria-label` that contains any visible text; toggles report `aria-pressed`. Colour choices use `ColorPicker` (`components/color-picker.tsx`). Theme tokens are tuned for contrast (comment at the top of `index.css`): keep muted text at 4.5:1, `--input` and `--ring` at 3:1. Touch targets of 44px come from the `pointer: coarse` rules in `index.css` (checked in `mobile.spec.ts`). Links in notes go through `LinkDialog`, which allows only http(s), mailto and tel.
- Content-Security-Policy (`frontend/Caddyfile`, #889): `script-src 'self' 'wasm-unsafe-eval'` (libsodium compiles WebAssembly) with no `'unsafe-eval'` or inline scripts, `connect-src 'self'`, and Gravatar as the only outside image host. `tests/e2e/csp.spec.ts` checks the header and fails on any violation. Loading something from another origin means changing the policy on purpose.
- Lock notes (sidebar footer) calls `lockNow()` (`stores/unlockStore.ts`), which runs `onBeforeLock()` hooks (the editor's pending save) before clearing the key. Anything holding unsaved encrypted work registers one.
- Live editing (`src/live/live-note.ts`, `hooks/use-live-note.ts`, #893) runs only on notes shared with someone; other notes keep plain autosave. While it runs, the Yjs document is the text: change it with `writeText()`/`writeTitle()`, never through `displayContent`. Only the first editor makes a document from saved text; two made from the same text can't be merged. `seen` counts the changes a document contains: never put someone's saved version in the store before the document covers its `seen`, or with another `keyEpoch`. The live editor needs `liveNoteFormatting` (no `trailingNode`, no `undoRedo`). Name people only through `personDescriber()` (`src/live/person.ts`), from the `user_id` and `from_owner` the server sets: collaborators must not learn each other's email address. `live-note.test.ts` runs several tabs against a simulated server: add a case there for every change to the protocol.
- Note links (`[[Title]]`) live only in the encrypted note HTML as `<a data-note-link="<id>">`. Backlinks and the graph are computed in the browser from `noteIndexStore` (decrypted, in memory, emptied on lock). Never send links or titles to the server; the plaintext `/notes/:id/links` API and `note_links` table were removed (#860).
- Check `backend/routes.go` and the handler's request/response structs before calling an endpoint. Several list endpoints wrap results (`{notes}`, `{versions}`, `{collaborators}`).

## Hard rules (enforced)

| Rule | Enforced by |
| --- | --- |
| React files are `.tsx`; no `.jsx` anywhere in `frontend/` | `frontend/scripts/check-no-jsx.sh` (runs in `lint` and `build`) |
| UI uses the shadcn components in `src/components/ui/`; no raw `<button>`, `<input>`, `<select>`, `<textarea>`, no pass-through wrappers | `frontend/scripts/check-shadcn-compliance.sh` |
| No `.md` files in `frontend/src` | `frontend/scripts/check-frontend-docs.sh` |
| No `any` and no `console.*` in `frontend/src` (tests excepted); log through `logger` in `src/lib/logger.ts` | ESLint (`no-explicit-any`, `no-console`) |
| Go passes golangci-lint (errcheck, govet, ineffassign, staticcheck, unused) | CI (`ci-backend-lint.yml`); gofmt runs only in the pre-commit hook |
| Shell, YAML, JSON, Dockerfile, Markdown, secrets | MegaLinter (`.github/.mega-linter.yml`) |
| No secrets in commits | gitleaks and secretlint |

Add new shadcn components with `pnpm dlx shadcn@latest add <component>`; check <https://ui.shadcn.com/docs> before building anything custom. Custom components are fine when they hold LeafLock logic (editor, encryption state, share dialogs).

## Conventions (not enforced by tooling)

- Prettier: 2 spaces, single quotes, no semicolons. Go: CamelCase exports, `SomethingService` interfaces.
- UI: keyboard reachable, accessible names on icon-only buttons, 4.5:1 text contrast, touch targets ≥44px, works in dark mode.
- Conventional commits scoped by directory, e.g. `fix(backend): ...`, `feat(frontend): ...`.
- When you change `docker-compose.yml`, check the Helm chart and `frontend/Dockerfile` for the same setting. The PostgreSQL and Redis majors in `helm/leaflock/values.yaml` follow `docker-compose.yml`.

## Documentation

- Don't create standalone `.md` files. Update `AGENTS.md`, `README.md`, or the Astro docs in `docs/src/content/docs/`. Agent skills in `.claude/skills/` are the exception.
- Docs must be LeafLock-specific: real file paths, real env vars, copy-paste commands. No general tutorials, marketing or emoji. Feature pages run 50-150 lines.

## Verifying changes

Run checks for what you touched, and report real output:

- Backend: build, vet, `gofmt -l`, and the full test suite against the test DB and Redis.
- Frontend: typecheck, lint, tests and build. Run them on the Node version CI uses (26). Vitest passes `--no-experimental-webstorage` because Node 25+ ships a global `localStorage` that hides jsdom's.
- Behaviour changes: run the stack (`make up`) and hit the real API, or drive a browser. Unit tests alone don't prove an endpoint works. For UI flows, add or extend a spec in `frontend/tests/e2e` and run `make e2e` (CI runs it in `ci-e2e.yml`). The suite shares one account set up in `global.setup.ts`: use unique note titles and don't assert on totals.
- Helm: `helm lint`, `helm template`, and an install on a throwaway kind cluster created with its own `--kubeconfig` file. Never modify `~/.kube`.
- Text: check every comment, doc, UI string, error and log message, test name, commit and PR description you add or change against `.claude/skills/plain-writing/SKILL.md` (Claude Code loads it as the `plain-writing` skill; other agents read the file). Above all, every claim must match the code as it is now.

## Known gaps

- Everyone with access to a note has its key, so only the server stops a reader's live changes from reaching the others.
- The app can't check the first public key for a person: the user has to compare the code.
- A browser that has never seen a note's newer key can't tell that the server returned an old one (new browser, deleted site data, or a key change made on another device).
