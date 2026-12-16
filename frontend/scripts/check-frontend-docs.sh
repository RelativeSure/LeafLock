#!/bin/bash
# Fails when frontend/src contains .md files. Docs belong in AGENTS.md,
# README.md or docs/src/content/docs/.
set -e

DOCS=$(find src -name "*.md" -type f 2>/dev/null | grep -v node_modules | grep -v dist | grep -v ".git" || true)

if [ -n "$DOCS" ]; then
  echo "Found .md files in frontend/src:"
  printf '%s\n' "$DOCS" | sed 's/^/  /'
  echo "Move the content to AGENTS.md, README.md or docs/src/content/docs/, and delete these files."
  exit 1
fi
echo "No .md files in frontend/src"
