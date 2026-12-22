import * as React from 'react'
import {
  Home,
  Settings,
  Tag,
  Plus,
  LogOut,
  Leaf,
  ChevronRight,
  Trash2,
  Users,
  FileText,
  MoreHorizontal,
  SunMoon,
  Network,
  Lock,
  LockOpen,
} from 'lucide-react'
import { Link, useNavigate, useLocation } from '@tanstack/react-router'

import {
  Sidebar,
  SidebarContent,
  SidebarFooter,
  SidebarHeader,
  SidebarMenu,
  SidebarMenuButton,
  SidebarMenuItem,
  SidebarRail,
  SidebarGroup,
  SidebarGroupLabel,
  SidebarGroupContent,
  SidebarGroupAction,
  SidebarMenuBadge,
} from '@/components/ui/sidebar'
import { SidebarNoteList } from './sidebar-note-list'
import { Collapsible, CollapsibleContent, CollapsibleTrigger } from '@/components/ui/collapsible'
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuTrigger,
  DropdownMenuSeparator,
  DropdownMenuLabel,
  DropdownMenuRadioGroup,
  DropdownMenuRadioItem,
  DropdownMenuSub,
  DropdownMenuSubContent,
  DropdownMenuSubTrigger,
} from '@/components/ui/dropdown-menu'
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
  DialogTrigger,
  DialogFooter,
} from '@/components/ui/dialog'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Button } from '@/components/ui/button'
import { UserAvatar } from '@/components/ui/user-avatar'
import { ColorPicker } from '@/components/color-picker'

import { useAuthStore } from '@/stores/authStore'
import { authService } from '@/services/api/authService'
import { useNotesStore } from '@/stores/notesStore'
import { isSharedWithMe } from '@/lib/note-access'
import { TemplatesDialog } from '../dashboard/templates-dialog'
import { TrashDialog } from '../dashboard/trash-dialog'
import { NoteGraphDialog } from '../dashboard/note-link/note-graph-dialog'
import { useTheme } from '@/context/ThemeContext'
import { useEncryption } from '@/lib/encryption-context'
import { ensureUnlocked, lockNow } from '@/stores/unlockStore'
import { toast } from 'sonner'

export function AppSidebar({ ...props }: React.ComponentProps<typeof Sidebar>) {
  const navigate = useNavigate()
  const location = useLocation()
  const { user } = useAuthStore()
  const {
    folders,
    tags,
    selectFolder,
    selectTag,
    createFolder,
    openDraftNote,
    selectedFolder,
    selectedTag,
    sharedOnly,
    selectShared,
    notes,
    isLoading,
  } = useNotesStore()
  const activeNotes = React.useMemo(
    () => notes.filter((n) => !n.isTrashed && !isSharedWithMe(n)),
    [notes]
  )
  const sharedCount = notes.filter(isSharedWithMe).length
  const countIn = (match: (note: (typeof activeNotes)[number]) => boolean) =>
    activeNotes.filter(match).length
  const [isCreateFolderOpen, setIsCreateFolderOpen] = React.useState(false)
  // Opened when a note can't be created because encryption is locked
  const [newFolderName, setNewFolderName] = React.useState('')
  const [newFolderColor, setNewFolderColor] = React.useState('#3b82f6')
  const [isTemplatesDialogOpen, setIsTemplatesDialogOpen] = React.useState(false)
  const [isTrashOpen, setIsTrashOpen] = React.useState(false)
  const [isGraphOpen, setIsGraphOpen] = React.useState(false)
  const { theme, setTheme } = useTheme()
  const { isUnlocked, clearEncryptionKey } = useEncryption()

  const handleCreateFolder = async () => {
    if (newFolderName.trim()) {
      await createFolder({ name: newFolderName, color: newFolderColor })
      setNewFolderName('')
      setNewFolderColor('#3b82f6')
      setIsCreateFolderOpen(false)
    }
  }

  const handleLockToggle = async () => {
    if (!isUnlocked) {
      try {
        await ensureUnlocked()
      } catch {
        // Cancelling the prompt rejects with EncryptionLockedError: a quiet no
      }
      return
    }
    await lockNow(clearEncryptionKey)
    toast.success('Notes locked. Unlock with your password to read them again.')
  }

  const handleLogout = async () => {
    await authService.logout()
    navigate({ to: '/login' })
  }

  // Opens an unsaved draft; the editor stores it once it has content (#807)
  // and asks to unlock first if this tab has no key.
  const handleCreateNote = () => {
    openDraftNote()
    navigate({ to: '/' })
  }

  return (
    <>
      <Sidebar collapsible="icon" {...props}>
        <SidebarHeader className="group-data-[collapsible=icon]:px-1">
          <SidebarMenu>
            <SidebarMenuItem>
              <SidebarMenuButton
                size="lg"
                asChild
                className="group-data-[collapsible=icon]:!p-2 group-data-[collapsible=icon]:justify-center"
              >
                <Link to="/">
                  <div className="flex aspect-square size-8 items-center justify-center rounded-lg bg-primary text-primary-foreground">
                    <Leaf className="size-4" />
                  </div>
                  <div className="grid flex-1 text-left text-sm leading-tight group-data-[collapsible=icon]:sr-only">
                    <span className="truncate font-semibold">LeafLock</span>
                    <span className="truncate text-xs">Secure Notes</span>
                  </div>
                </Link>
              </SidebarMenuButton>
            </SidebarMenuItem>
          </SidebarMenu>
          {/* New Note Button - Horizontal at top */}
          <SidebarMenu className="mt-2">
            <SidebarMenuItem>
              <Button
                onClick={handleCreateNote}
                disabled={isLoading}
                aria-label="New Note"
                className="w-full justify-start gap-2 group-data-[collapsible=icon]:justify-center group-data-[collapsible=icon]:px-2"
                size="sm"
              >
                <Plus className="w-4 h-4" />
                <span className="group-data-[collapsible=icon]:hidden">New Note</span>
              </Button>
            </SidebarMenuItem>
          </SidebarMenu>
        </SidebarHeader>
        <SidebarContent>
          <SidebarGroup>
            <SidebarMenu>
              <SidebarMenuItem>
                <SidebarMenuButton
                  tooltip="All Notes"
                  isActive={
                    location.pathname === '/' && !selectedFolder && !selectedTag && !sharedOnly
                  }
                  onClick={() => {
                    selectFolder(null)
                    navigate({ to: '/' })
                  }}
                >
                  <Home />
                  <span>All Notes</span>
                </SidebarMenuButton>
                <SidebarMenuBadge>{activeNotes.length}</SidebarMenuBadge>
              </SidebarMenuItem>
              {(sharedCount > 0 || sharedOnly) && (
                <SidebarMenuItem>
                  <SidebarMenuButton
                    tooltip="Shared with me"
                    isActive={location.pathname === '/' && sharedOnly}
                    onClick={() => {
                      selectShared()
                      navigate({ to: '/' })
                    }}
                  >
                    <Users />
                    <span>Shared with me</span>
                  </SidebarMenuButton>
                  <SidebarMenuBadge>{sharedCount}</SidebarMenuBadge>
                </SidebarMenuItem>
              )}
              <SidebarMenuItem>
                <DropdownMenu>
                  <DropdownMenuTrigger asChild>
                    <SidebarMenuButton tooltip="More actions" aria-label="More actions">
                      <MoreHorizontal />
                      <span>More</span>
                    </SidebarMenuButton>
                  </DropdownMenuTrigger>
                  <DropdownMenuContent side="right" align="start" sideOffset={8} className="w-48">
                    <DropdownMenuLabel>Actions</DropdownMenuLabel>
                    <DropdownMenuItem onClick={() => setIsTemplatesDialogOpen(true)}>
                      <FileText className="mr-2 h-4 w-4" />
                      Templates
                    </DropdownMenuItem>
                    <DropdownMenuItem asChild>
                      <Link to="/manage" className="cursor-pointer">
                        <Tag className="mr-2 h-4 w-4" />
                        Tags
                      </Link>
                    </DropdownMenuItem>
                    <DropdownMenuItem onClick={() => setIsGraphOpen(true)}>
                      <Network className="mr-2 h-4 w-4" />
                      Note graph
                    </DropdownMenuItem>
                    <DropdownMenuItem onClick={() => setIsTrashOpen(true)}>
                      <Trash2 className="mr-2 h-4 w-4" />
                      Trash
                    </DropdownMenuItem>
                  </DropdownMenuContent>
                </DropdownMenu>
              </SidebarMenuItem>
            </SidebarMenu>
          </SidebarGroup>

          {/* The list takes the free height and scrolls inside it; on short screens
              it keeps 16rem and the sidebar scrolls instead. The rail hides it. */}
          <SidebarGroup className="min-h-64 flex-1 group-data-[collapsible=icon]:hidden">
            <SidebarGroupLabel>Notes</SidebarGroupLabel>
            <SidebarGroupContent className="flex min-h-0 flex-1 flex-col">
              <SidebarNoteList />
            </SidebarGroupContent>
          </SidebarGroup>

          {/* Folders and tags take what they need, up to 40% of the height, and
              scroll after that, so the notes list keeps most of the sidebar */}
          <div className="max-h-[40%] shrink-0 overflow-y-auto group-data-[collapsible=icon]:hidden">
            <Collapsible defaultOpen className="group/collapsible">
              <SidebarGroup>
                <SidebarGroupLabel asChild>
                  <CollapsibleTrigger>
                    Folders
                    <ChevronRight className="ml-auto transition-transform group-data-[state=open]/collapsible:rotate-90" />
                  </CollapsibleTrigger>
                </SidebarGroupLabel>

                <Dialog open={isCreateFolderOpen} onOpenChange={setIsCreateFolderOpen}>
                  <DialogTrigger asChild>
                    <SidebarGroupAction title="Add Folder">
                      <Plus /> <span className="sr-only">Add Folder</span>
                    </SidebarGroupAction>
                  </DialogTrigger>
                  <DialogContent>
                    <DialogHeader>
                      <DialogTitle>Create Folder</DialogTitle>
                      <DialogDescription>Organize your notes into folders.</DialogDescription>
                    </DialogHeader>
                    <div className="grid gap-4 py-4">
                      <div className="grid gap-2">
                        <Label htmlFor="folder-name">Name</Label>
                        <Input
                          id="folder-name"
                          value={newFolderName}
                          onChange={(e) => setNewFolderName(e.target.value)}
                          placeholder="Project X"
                        />
                      </div>
                      <div className="grid gap-2">
                        <Label>Colour</Label>
                        <ColorPicker
                          label="Folder colour"
                          value={newFolderColor}
                          onChange={setNewFolderColor}
                          count={6}
                        />
                      </div>
                    </div>
                    <DialogFooter>
                      <Button onClick={handleCreateFolder}>Create Folder</Button>
                    </DialogFooter>
                  </DialogContent>
                </Dialog>

                <CollapsibleContent>
                  <SidebarGroupContent>
                    <SidebarMenu>
                      {folders.map((folder) => (
                        <SidebarMenuItem key={folder.id}>
                          <SidebarMenuButton
                            onClick={() => {
                              selectFolder(folder.id)
                              navigate({ to: '/' })
                            }}
                            isActive={selectedFolder === folder.id}
                          >
                            <span
                              aria-hidden
                              className="size-2 shrink-0 rounded-full"
                              style={{ backgroundColor: folder.color }}
                            />
                            <span>{folder.name}</span>
                          </SidebarMenuButton>
                          <SidebarMenuBadge>
                            {countIn((n) => n.folderId === folder.id)}
                          </SidebarMenuBadge>
                        </SidebarMenuItem>
                      ))}
                      {folders.length === 0 && (
                        <SidebarMenuItem>
                          <span className="px-2 text-xs text-muted-foreground">No folders</span>
                        </SidebarMenuItem>
                      )}
                    </SidebarMenu>
                  </SidebarGroupContent>
                </CollapsibleContent>
              </SidebarGroup>
            </Collapsible>

            <Collapsible defaultOpen className="group/collapsible">
              <SidebarGroup>
                <SidebarGroupLabel asChild>
                  <CollapsibleTrigger>
                    Tags
                    <ChevronRight className="ml-auto transition-transform group-data-[state=open]/collapsible:rotate-90" />
                  </CollapsibleTrigger>
                </SidebarGroupLabel>
                <CollapsibleContent>
                  <SidebarGroupContent>
                    <SidebarMenu>
                      {tags.map((tag) => (
                        <SidebarMenuItem key={tag.id}>
                          <SidebarMenuButton
                            onClick={() => {
                              selectTag(selectedTag === tag.name ? null : tag.name)
                              navigate({ to: '/' })
                            }}
                            isActive={selectedTag === tag.name}
                            aria-pressed={selectedTag === tag.name}
                          >
                            <Tag />
                            <span>{tag.name}</span>
                          </SidebarMenuButton>
                          <SidebarMenuBadge>
                            {countIn((n) => n.tags?.includes(tag.name) ?? false)}
                          </SidebarMenuBadge>
                        </SidebarMenuItem>
                      ))}
                      {tags.length === 0 && (
                        <SidebarMenuItem>
                          <span className="px-2 text-xs text-muted-foreground">No tags</span>
                        </SidebarMenuItem>
                      )}
                    </SidebarMenu>
                  </SidebarGroupContent>
                </CollapsibleContent>
              </SidebarGroup>
            </Collapsible>
          </div>
        </SidebarContent>
        <SidebarFooter className="group-data-[collapsible=icon]:px-1 border-0">
          <SidebarMenu>
            <SidebarMenuItem>
              <SidebarMenuButton
                asChild
                tooltip="Settings"
                isActive={location.pathname === '/settings'}
              >
                <Link to="/settings">
                  <Settings />
                  <span>Settings</span>
                </Link>
              </SidebarMenuButton>
            </SidebarMenuItem>
            <SidebarMenuItem>
              {/* Lock state, always visible; one click locks this tab (#815) */}
              <SidebarMenuButton
                tooltip={isUnlocked ? 'Lock notes' : 'Unlock notes'}
                onClick={handleLockToggle}
              >
                {isUnlocked ? <LockOpen /> : <Lock />}
                <span>{isUnlocked ? 'Lock notes' : 'Unlock notes'}</span>
              </SidebarMenuButton>
              <span role="status" aria-live="polite" className="sr-only">
                {isUnlocked ? 'Notes unlocked' : 'Notes locked'}
              </span>
            </SidebarMenuItem>
            <SidebarMenuItem>
              <DropdownMenu>
                <DropdownMenuTrigger asChild>
                  <SidebarMenuButton
                    size="lg"
                    className="data-[state=open]:bg-sidebar-accent data-[state=open]:text-sidebar-accent-foreground group-data-[collapsible=icon]:!p-2 group-data-[collapsible=icon]:justify-center"
                  >
                    <UserAvatar user={user} size={32} />
                    <div className="grid flex-1 text-left text-sm leading-tight group-data-[collapsible=icon]:hidden">
                      <span className="truncate font-semibold">{user?.name || 'User'}</span>
                      <span className="truncate text-xs">{user?.email || ''}</span>
                    </div>
                    <ChevronRight className="ml-auto size-4 group-data-[collapsible=icon]:hidden" />
                  </SidebarMenuButton>
                </DropdownMenuTrigger>
                <DropdownMenuContent
                  className="w-(--radix-dropdown-menu-trigger-width) min-w-56 rounded-lg"
                  side="bottom"
                  align="end"
                  sideOffset={4}
                >
                  <DropdownMenuItem onClick={() => navigate({ to: '/settings' })}>
                    <Settings className="mr-2 h-4 w-4" />
                    Settings
                  </DropdownMenuItem>
                  <DropdownMenuSub>
                    <DropdownMenuSubTrigger>
                      <SunMoon className="mr-2 h-4 w-4" />
                      Theme
                    </DropdownMenuSubTrigger>
                    <DropdownMenuSubContent>
                      <DropdownMenuRadioGroup
                        value={theme}
                        onValueChange={(value) => setTheme(value as typeof theme)}
                      >
                        <DropdownMenuRadioItem value="light">Light</DropdownMenuRadioItem>
                        <DropdownMenuRadioItem value="dark">Dark</DropdownMenuRadioItem>
                        <DropdownMenuRadioItem value="system">System</DropdownMenuRadioItem>
                      </DropdownMenuRadioGroup>
                    </DropdownMenuSubContent>
                  </DropdownMenuSub>
                  <DropdownMenuSeparator />
                  <DropdownMenuItem onClick={handleLogout}>
                    <LogOut className="mr-2 h-4 w-4" />
                    Log out
                  </DropdownMenuItem>
                </DropdownMenuContent>
              </DropdownMenu>
            </SidebarMenuItem>
          </SidebarMenu>
        </SidebarFooter>
        <SidebarRail />
      </Sidebar>

      {/* Templates Dialog for Quick Actions */}
      <TemplatesDialog open={isTemplatesDialogOpen} onOpenChange={setIsTemplatesDialogOpen} />
      <TrashDialog open={isTrashOpen} onOpenChange={setIsTrashOpen} />
      <NoteGraphDialog open={isGraphOpen} onOpenChange={setIsGraphOpen} />
    </>
  )
}
