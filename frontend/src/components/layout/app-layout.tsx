/**
 * AppLayout Component
 *
 * Purpose: Provides the main application layout structure with resizable sidebar,
 * responsive design, and consistent navigation. Implements a flexible panel system
 * that adapts to different screen sizes and user preferences.
 *
 * User Experience Goals:
 * - Intuitive resizable sidebar for customizable workspace
 * - Smooth transitions and animations for layout changes
 * - Mobile-responsive design with touch-friendly interactions
 * - Persistent sidebar width preferences across sessions
 * - Clean separation between navigation and content areas
 *
 * Layout Architecture:
 * - Resizable sidebar (15-40% width) containing app navigation
 * - Main content area with header and dynamic content
 * - Collapsible sidebar for mobile devices
 * - Responsive handle for manual resizing
 *
 * Performance Considerations:
 * - Optimized re-renders through proper state management
 * - Efficient resize handling with debounced updates
 * - Mobile-specific optimizations to reduce layout calculations
 * - Lazy loading of sidebar content when appropriate
 *
 * Accessibility Features:
 * - Keyboard navigation support for resize operations
 * - Screen reader announcements for layout changes
 * - High contrast indicators for resize handles
 * - Semantic HTML structure for better navigation
 *
 * Responsive Design:
 * - Mobile: Fixed sidebar with overlay behavior
 * - Tablet: Collapsible sidebar with touch gestures
 * - Desktop: Full resizable functionality
 * - Automatic adaptation based on viewport size
 *
 * Integration Points:
 * - SidebarProvider: Manages sidebar state and behavior
 * - ResizablePanelGroup: Implements drag-to-resize functionality
 * - useSidebarResize: Custom hook for persistent width management
 * - TanStack Router: Handles dynamic content rendering
 *
 * State Management:
 * - Sidebar state (open/collapsed) via context provider
 * - Panel width percentage via custom hook
 * - Mobile detection for responsive behavior
 */

import { SidebarInset, SidebarProvider, SidebarTrigger, useSidebar } from '@/components/ui/sidebar'
import { AppSidebar } from './app-sidebar'
import { useEffect } from 'react'
import { Outlet, useRouterState } from '@tanstack/react-router'
import { useNotesStore } from '@/stores/notesStore'
import { useSwipeDrawer } from '@/hooks/use-swipe-drawer'
import { useNoteIndexSync } from '@/hooks/use-note-index'
import { Separator } from '@/components/ui/separator'
import { ResizablePanelGroup, ResizablePanel, ResizableHandle } from '@/components/ui/resizable'
import { useSidebarResize } from '@/hooks/use-sidebar-resize'

function MainArea() {
  return (
    <SidebarInset className="min-w-0">
      <header className="flex h-12 shrink-0 items-center gap-2 border-b bg-background px-2 md:px-4">
        <SidebarTrigger className="size-11 md:size-7 md:-ml-1" />
        <Separator orientation="vertical" className="mr-2 h-4" />
      </header>
      <div className="flex flex-1 flex-col min-h-0 overflow-hidden bg-background">
        <Outlet />
      </div>
    </SidebarInset>
  )
}

function AppLayoutContent() {
  const { state, isMobile, openMobile, setOpenMobile } = useSidebar()
  const { widthPercentage, setWidth } = useSidebarResize()
  const isCollapsed = state === 'collapsed'
  const selectedNoteId = useNotesStore((s) => s.selectedNote?.id)
  const pathname = useRouterState({ select: (s) => s.location.pathname })

  // On a phone the drawer covers the page: close it once a note or page opens
  useEffect(() => {
    setOpenMobile(false)
  }, [selectedNoteId, pathname, setOpenMobile])

  useSwipeDrawer(isMobile, openMobile, setOpenMobile)
  useNoteIndexSync()

  // Phones: the sidebar is a slide-in drawer (Sheet), so the main area gets
  // the full width. No resizable panels, which would reserve empty space.
  if (isMobile) {
    return (
      <div className="flex h-dvh w-full overflow-hidden">
        <AppSidebar />
        <MainArea />
      </div>
    )
  }

  return (
    <ResizablePanelGroup direction="horizontal" className="h-screen">
      <ResizablePanel
        defaultSize={widthPercentage}
        minSize={15} // Slightly wider for notes list
        maxSize={40} // Allow more space for notes
        onResize={setWidth}
        collapsible={false}
        className={isCollapsed ? 'pointer-events-none' : ''}
      >
        <AppSidebar />
      </ResizablePanel>

      {!isCollapsed && <ResizableHandle withHandle className="hover:bg-accent transition-colors" />}

      <ResizablePanel defaultSize={100 - widthPercentage} minSize={30}>
        <MainArea />
      </ResizablePanel>
    </ResizablePanelGroup>
  )
}

export default function AppLayout() {
  return (
    <SidebarProvider>
      <AppLayoutContent />
    </SidebarProvider>
  )
}
