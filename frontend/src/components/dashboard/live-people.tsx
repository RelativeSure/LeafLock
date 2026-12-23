import { Avatar, AvatarFallback } from '@/components/ui/avatar'
import { Button } from '@/components/ui/button'
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuTrigger,
} from '@/components/ui/dropdown-menu'
import type { Person } from '@/live/live-note'

const MAX_SHOWN = 3

function Initial({ name, color }: Person) {
  return (
    <Avatar className="size-6 ring-2 ring-background" aria-hidden="true">
      <AvatarFallback className="text-xs text-white" style={{ backgroundColor: color }}>
        {name.charAt(0).toUpperCase()}
      </AvatarFallback>
    </Avatar>
  )
}

/** Who else has the shared note open (#893). */
export function LivePeople({ people, ownId }: { people: Person[]; ownId: string | undefined }) {
  // One entry for each person, however many tabs they have
  const others = [...new Map(people.map((p) => [p.userId, p])).values()].filter(
    (p) => p.userId !== ownId
  )
  if (others.length === 0) return null
  const more = others.length - MAX_SHOWN
  return (
    <DropdownMenu>
      <DropdownMenuTrigger asChild>
        <Button
          variant="ghost"
          size="sm"
          className="gap-0 -space-x-1.5 px-1.5"
          aria-label={`${more > 0 ? `+${more} ` : ''}Also here: ${others.map((p) => p.name).join(', ')}`}
        >
          {others.slice(0, MAX_SHOWN).map((person) => (
            <Initial key={person.userId} {...person} />
          ))}
          {more > 0 && <span className="pl-2.5 text-xs text-muted-foreground">+{more}</span>}
        </Button>
      </DropdownMenuTrigger>
      <DropdownMenuContent align="end">
        <DropdownMenuLabel>Also here</DropdownMenuLabel>
        {others.map((person) => (
          <DropdownMenuItem key={person.userId} className="gap-2">
            <Initial {...person} />
            {person.name}
          </DropdownMenuItem>
        ))}
      </DropdownMenuContent>
    </DropdownMenu>
  )
}
