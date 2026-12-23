/**
 * AppLayout: the signed-in shell. The stock shadcn sidebar layout:
 * SidebarProvider > AppSidebar + SidebarInset.
 *
 * Desktop: the sidebar collapses to an icon rail (Cmd/Ctrl+B, or the trigger).
 * Phones (under 768px): the sidebar is a slide-in drawer with swipe gestures.
 */

import { type CSSProperties, useEffect } from 'react'
import { Outlet, useRouterState } from '@tanstack/react-router'
import { SidebarInset, SidebarProvider, SidebarTrigger, useSidebar } from '@/components/ui/sidebar'
import { Separator } from '@/components/ui/separator'
import { Tooltip, TooltipContent, TooltipTrigger } from '@/components/ui/tooltip'
import { useNotesStore } from '@/stores/notesStore'
import { useSwipeDrawer } from '@/hooks/use-swipe-drawer'
import { useNoteIndexSync } from '@/hooks/use-note-index'
import { useKnownNoteKeys } from '@/hooks/use-known-note-keys'
import { useLostAccessRefresh } from '@/hooks/use-lost-access-refresh'
import { AppSidebar } from './app-sidebar'

// Wider than shadcn's 16rem default so note titles fit in the list
const sidebarStyle = { '--sidebar-width': '20rem' } as CSSProperties

const isMac = typeof navigator !== 'undefined' && /Mac|iPhone|iPad/.test(navigator.platform)

function AppLayoutContent() {
  const { isMobile, openMobile, setOpenMobile } = useSidebar()
  const selectedNoteId = useNotesStore((s) => s.selectedNote?.id)
  const pathname = useRouterState({ select: (s) => s.location.pathname })

  // On a phone the drawer covers the page: close it once a note or page opens
  useEffect(() => {
    setOpenMobile(false)
  }, [selectedNoteId, pathname, setOpenMobile])

  useSwipeDrawer(isMobile, openMobile, setOpenMobile)
  useNoteIndexSync()
  useLostAccessRefresh()
  useKnownNoteKeys()

  return (
    <>
      <AppSidebar />
      <SidebarInset className="min-w-0 overflow-hidden">
        <header className="flex h-12 shrink-0 items-center gap-2 border-b px-2 md:px-4">
          <Tooltip>
            <TooltipTrigger asChild>
              <SidebarTrigger className="size-11 md:size-7 md:-ml-1" />
            </TooltipTrigger>
            <TooltipContent side="bottom">Toggle sidebar ({isMac ? '⌘' : 'Ctrl'}+B)</TooltipContent>
          </Tooltip>
          <Separator orientation="vertical" className="mr-2 h-4" />
        </header>
        <div className="flex min-h-0 flex-1 flex-col overflow-hidden">
          <Outlet />
        </div>
      </SidebarInset>
    </>
  )
}

export default function AppLayout() {
  return (
    <SidebarProvider style={sidebarStyle} className="h-svh overflow-hidden">
      <AppLayoutContent />
    </SidebarProvider>
  )
}
