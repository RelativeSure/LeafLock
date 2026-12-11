#!/bin/bash
# Check for prohibited .md files in frontend/src directory
# This enforces the documentation policy: no standalone docs in source

set -e

echo "🔍 Scanning frontend/src for prohibited documentation files..."

# Find .md files in src directory (excluding node_modules, dist, git, etc)
PROHIBITED_DOCS=$(find src -name "*.md" -type f 2>/dev/null | grep -v node_modules | grep -v dist | grep -v ".git" || true)

if [ -n "$PROHIBITED_DOCS" ]; then
  echo "❌ PROHIBITED DOCUMENTATION FILES FOUND IN frontend/src/:"
  echo ""
  printf '%s\n' "$PROHIBITED_DOCS" | sed 's/^/   - /'
  echo ""
  echo "📋 DOCUMENTATION POLICY (from AGENTS.md):"
  echo "   ❌ NEVER create standalone .md files in /frontend/src"
  echo "   ❌ DO NOT create COMPONENT_README.md, API.md, or feature-specific docs"
  echo "   ✅ ONLY update: CLAUDE.md (automation), README.md (project overview)"
  echo "   ✅ ONLY update: docs/src/content/docs/ (AstroJS documentation)"
  echo ""
  echo "💡 ACTION REQUIRED:"
  echo "   1. Delete all .md files from frontend/src/"
  echo "   2. If documentation is needed, add it to docs/src/content/docs/"
  echo "   3. Or update CLAUDE.md if it's automation-related"
  echo ""
  exit 1
else
  echo "✅ No prohibited documentation files in frontend/src/"
fi

