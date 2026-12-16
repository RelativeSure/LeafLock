#!/bin/sh
# Fails on raw form elements and pass-through wrappers outside src/components/ui:
# UI is built from the shadcn components there (AGENTS.md).

set -e

echo "Checking for raw form elements and wrappers..."

VIOLATIONS=0

check_pattern_simple() {
  pattern="$1"
  message="$2"
  skip_components_ui="$3" # Set to "true" to skip checking components/ui
  
  # Find matches, excluding tests, stories and (optionally) components/ui.
  # Use -exec so filenames with spaces are handled.
  if [ "$skip_components_ui" = "true" ]; then
    matches=$(find src \( -name "*.tsx" -o -name "*.ts" \) \
      ! -name "*.test.*" ! -name "*.stories.*" \
      ! -path "*/node_modules/*" ! -path "*/dist/*" ! -path "src/components/ui/*" \
      -exec grep -n -E "$pattern" {} + 2>/dev/null || true)
  else
    matches=$(find src \( -name "*.tsx" -o -name "*.ts" \) \
      ! -name "*.test.*" ! -name "*.stories.*" \
      ! -path "*/node_modules/*" ! -path "*/dist/*" \
      -exec grep -n -E "$pattern" {} + 2>/dev/null || true)
  fi

  # The shadcn implementations themselves are allowed to use raw elements
  matches=$(printf '%s\n' "$matches" |
    grep -v -E '/components/ui/(input|textarea|button|sidebar)\.tsx:' |
    grep -v '^$' || true)

  if [ -n "$matches" ]; then
    echo "Violation: $message"
    # Count outside the pipeline: a counter incremented inside
    # "... | while read" lives in a subshell and is lost.
    printf '%s\n' "$matches" | cut -d: -f1,2 | sed 's/^/   File: /'
    count=$(printf '%s\n' "$matches" | wc -l)
    VIOLATIONS=$((VIOLATIONS + count))
    echo ""
  fi
}

# Basic form controls that should use shadcn (excluding components/ui implementations)
# Match the bare tag, so attributes on the next line are caught too (#815)
check_pattern_simple '<button([[:space:]]|>|$)' 'Use <Button> from @/components/ui/button instead of raw <button>' "true"
check_pattern_simple '<input([[:space:]]|>|$)' 'Use <Input> from @/components/ui/input instead of raw <input>' "true"
check_pattern_simple '<select([[:space:]]|>|$)' 'Use <Select> from @/components/ui/select instead of raw <select>' "true"
check_pattern_simple '<textarea([[:space:]]|>|$)' 'Use <Textarea> from @/components/ui/textarea instead of raw <textarea>' "true"

# Custom component wrappers (pointless abstractions) - but not in components/ui
# These patterns target simple wrapper functions that just pass props through
check_pattern_simple 'export.*function.*[Bb]utton.*\(.*props.*\).*return.*<Button.*\.\.\.props' 'Do not create custom Button wrappers - use shadcn <Button> directly' "true"
check_pattern_simple 'export.*function.*[Ii]nput.*\(.*props.*\).*return.*<Input.*\.\.\.props' 'Do not create custom Input wrappers - use shadcn <Input> directly' "true"
check_pattern_simple 'export.*function.*[Cc]ard.*\(.*props.*\).*return.*<[Cc]ard.*\.\.\.props' 'Do not create custom Card wrappers - use shadcn <Card> directly' "true"

# Layout components that shadcn provides
check_pattern_simple 'export.*function.*[Tt]able.*\(' 'Use shadcn <Table> from @/components/ui/table instead' "true"
check_pattern_simple 'export.*function.*[Bb]adge.*\(' 'Use shadcn <Badge> from @/components/ui/badge instead' "true"

# Check for pointless Dialog wrappers (components that just forward props without adding logic)
# This is more complex - we look for Dialog components with minimal implementation
if [ -d "src/components" ]; then
  echo "Checking for Dialog wrappers..."
  
  # Find potential dialog wrapper files (but exclude test files and components/ui)
  dialog_files=$(find src/components -name "*.tsx" ! -name "*.test.tsx" ! -path "*/ui/*" \
    -exec grep -l 'export.*function.*[Dd]ialog' {} + 2>/dev/null || true)
  
  for file in $dialog_files; do
    # Check if this file imports from @/components/ui/dialog
    imports_shadcn_dialog=$(grep -c "from '@/components/ui/dialog'" "$file" 2>/dev/null || echo "0")
    
    if [ "$imports_shadcn_dialog" -gt 0 ]; then
      # Imports the shadcn Dialog, so it is not a bare wrapper
      continue
    fi
    
    # If it doesn't import shadcn dialog, it might be a wrapper - check for simple patterns
    simple_wrapper=$(grep -E 'return.*<Dialog.*\.\.\.props' "$file" 2>/dev/null || true)
    
    if [ -n "$simple_wrapper" ]; then
      echo "Violation: Dialog wrapper that adds no LeafLock logic"
      echo "   File: $file"
      echo ""
      VIOLATIONS=$((VIOLATIONS + 1))
    fi
  done
fi

# Check for raw HTML in components/ui that aren't standard implementations
echo "Checking components/ui for raw HTML elements..."
UI_ELEMENTS=$(find src/components/ui -name "*.tsx" ! -name "*.test.tsx" ! -name "input.tsx" \
  ! -name "textarea.tsx" ! -name "button.tsx" ! -name "sidebar.tsx" \
  -exec grep -n -E '<button|<input|<select|<textarea' {} + 2>/dev/null || true)

if [ -n "$UI_ELEMENTS" ]; then
  echo "Violation: unexpected raw HTML elements in components/ui/:"
  echo "$UI_ELEMENTS"
  echo ""
  VIOLATIONS=$((VIOLATIONS + 1))
fi

# Final verdict
if [ "$VIOLATIONS" -gt 0 ]; then
  echo ""
  echo "shadcn check failed: $VIOLATIONS violation(s)"
  echo "Use the components in src/components/ui directly; add missing ones with"
  echo "pnpm dlx shadcn@latest add <component> (https://ui.shadcn.com/docs)."
  echo ""
  exit 1
else
  echo "shadcn check passed"
  exit 0
fi
