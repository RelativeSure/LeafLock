---
name: plain-writing
description: LeafLock's writing guide. Use it whenever a change in this repo adds or edits text people read - code comments, JSDoc and Go doc comments, docs pages, README, AGENTS.md, UI labels and toasts, API error messages, log lines, test names, commit messages, PR descriptions and issues. Check the text before calling the change done.
---

# Plain writing in LeafLock

Text in this repo is read by people deciding what the code does, and by agents that will believe it. A wrong comment costs more than a missing one. So the first rule is that every sentence is true for the code as it is today, and the second is that it earns its place.

## Is it true?

Check claims against the code before writing them. Use `rg` in `backend/` and `frontend/src`, read the handler, look at `routes.go` and `schema.go`. Past mistakes in this repo show the pattern:

- Comments in `handlers/share_links.go` said tokens were stored as salted hashes. They were stored raw.
- The note editor's header promised AES-256 and real-time collaboration. It used XChaCha20-Poly1305 and had no collaboration then.
- Docs pages listed `JWT_SECRET`, `/api/v1/health` and a `/metrics` endpoint. None of them exist.

If you can't verify something, leave it out or say plainly that it's planned and link the issue.

## Code comments

- Say why, or what isn't obvious: a constraint, a trap, the issue that explains a choice. Skip what the next line already says (`// Commit transaction`).
- No header essays. Blocks titled Purpose, Goals, Performance Considerations or Future Enhancements become wrong within months. One to three lines that describe the code are enough.
- JSDoc doesn't repeat TypeScript. `@param userId the user's ID` adds nothing.
- Go doc comments start with the name and a verb: `// HashToken returns the hex SHA-256 of a share-link token.`
- When code changes, fix or delete the comment above it in the same commit.

## Docs pages

`AGENTS.md` sets the rules (LeafLock-specific, real paths and commands, 50-150 lines a page). In practice:

- Open with the fact the reader came for. No page intro about the page.
- Every path, env var, route and make target must exist. Run the command before you document it.
- A file map or settings list reads better as a table than as a grid of cards.
- No general tutorials on Docker, Kubernetes or Vault. Link to their docs.

## UI copy

- Buttons name the action: "Move to folder", "Lock notes", not "Submit" or "OK".
- Toasts state what happened, in the past tense: `Moved to Work`, `Deleted "Ideas"`. Drop "successfully" and "has been".
- An error tells the user what to do next: "Unlock your notes to import them", not "An error occurred".
- Icon-only buttons need an `aria-label` that contains any visible text.

## API errors and log lines

- Name what failed and with which input: `title_encrypted is not valid base64` beats `Invalid request`.
- Use the same message for the same failure everywhere.
- Never log emails, user IDs, tokens, salts, keys or note content.
- No emoji in logs, scripts or CI step names. Write the level as a word (`Warning:`), because parsers and grep can't read pictures.

## Tests

Name a test after what it proves: `returns 404 when the share link belongs to another user`. "Works correctly" and "handles errors gracefully" say nothing.

## Commits, PRs and issues

- Conventional title scoped by directory: `fix(backend): store share-link tokens as SHA-256`.
- Body: what changed and why, in that order. Numbers come from runs you did, quoted as they printed.
- Say what you didn't verify and what is out of scope. A reader trusts a PR that names its limits.
- Keep the tone flat. "Fixes", not "dramatically improves".

## Words to drop

These promise more than they say: robust, seamless, comprehensive, leverage, cutting-edge, enterprise-grade, production-ready, best-in-class, empower, streamline. Replace each with the fact behind it, or delete it.

## Before you finish

Read the new text once and ask:

1. Did I check every claim against the code?
2. Would a reader lose anything if this sentence went?
3. Does any comment, page or message now disagree with the code I changed?
4. Is there a user detail, token or emoji in a log line?
