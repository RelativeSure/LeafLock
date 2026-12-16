#!/bin/bash
# Runs every frontend check in order and stops at the first failure.
set -e

START_TIME=$(date +%s)

echo "[1/7] .jsx files"
sh scripts/check-no-jsx.sh

echo "[2/7] shadcn/ui compliance"
sh scripts/check-shadcn-compliance.sh

echo "[3/7] no .md files in src"
sh scripts/check-frontend-docs.sh

echo "[4/7] typecheck"
pnpm run typecheck

echo "[5/7] lint"
pnpm run lint

echo "[6/7] format"
pnpm run format:check

echo "[7/7] unit tests (about two minutes)"
pnpm run test

echo "All checks passed in $(($(date +%s) - START_TIME))s"
