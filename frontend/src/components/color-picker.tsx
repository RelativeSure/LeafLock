import { Button } from '@/components/ui/button'
import { cn } from '@/lib/utils'

/** Folder and tag colours, each with the name screen readers announce. */
export const COLORS = [
  { value: '#3b82f6', name: 'Blue' },
  { value: '#8b5cf6', name: 'Violet' },
  { value: '#10b981', name: 'Green' },
  { value: '#f59e0b', name: 'Amber' },
  { value: '#ef4444', name: 'Red' },
  { value: '#6366f1', name: 'Indigo' },
  { value: '#ec4899', name: 'Pink' },
  { value: '#06b6d4', name: 'Cyan' },
  { value: '#84cc16', name: 'Lime' },
  { value: '#f97316', name: 'Orange' },
  { value: '#64748b', name: 'Slate' },
] as const

interface ColorPickerProps {
  value: string
  onChange: (color: string) => void
  /** Accessible name of the group, e.g. "Folder colour" */
  label: string
  /** How many of COLORS to offer (the sidebar's dialog shows fewer) */
  count?: number
}

/** A radio group of colour swatches: one tab stop, arrow keys move the choice. */
export function ColorPicker({ value, onChange, label, count = COLORS.length }: ColorPickerProps) {
  const options = COLORS.slice(0, count)
  const move = (from: number, step: number) => {
    const next = options[(from + step + options.length) % options.length]
    onChange(next.value)
    document.getElementById(swatchId(label, next.value))?.focus()
  }

  return (
    <div role="radiogroup" aria-label={label} className="flex flex-wrap gap-2">
      {options.map((color, i) => {
        const checked = value === color.value
        return (
          <Button
            key={color.value}
            id={swatchId(label, color.value)}
            type="button"
            variant="ghost"
            role="radio"
            aria-checked={checked}
            aria-label={color.name}
            title={color.name}
            tabIndex={checked || (!options.some((o) => o.value === value) && i === 0) ? 0 : -1}
            onClick={() => onChange(color.value)}
            onKeyDown={(e) => {
              if (e.key === 'ArrowRight' || e.key === 'ArrowDown') {
                e.preventDefault()
                move(i, 1)
              } else if (e.key === 'ArrowLeft' || e.key === 'ArrowUp') {
                e.preventDefault()
                move(i, -1)
              }
            }}
            className={cn(
              'size-9 rounded-full border-2 p-0 pointer-coarse:size-11',
              checked ? 'border-foreground' : 'border-transparent'
            )}
            style={{ backgroundColor: color.value }}
          />
        )
      })}
    </div>
  )
}

const swatchId = (label: string, color: string) =>
  `swatch-${label.replace(/\W+/g, '-')}-${color.slice(1)}`
