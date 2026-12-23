/**
 * Settings: profile, backup, security, preferences, folders and tags, as tabs
 * inside the normal app layout. The tab lives in the URL (?tab=); /account
 * redirects here.
 */

import * as React from 'react'
import { useNavigate, useSearch } from '@tanstack/react-router'
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { UserAvatar } from '@/components/ui/user-avatar'
import { useAuthStore } from '@/stores/authStore'
import { useSettingsStore } from '@/stores/settingsStore'
import { useNotesStore } from '@/stores/notesStore'
import { isSharedWithMe } from '@/lib/note-access'
import { useTemplatesStore } from '@/stores/templatesStore'
import { useToast } from '@/hooks/use-toast'
import { Label } from '@/components/ui/label'
import { Input } from '@/components/ui/input'
import { Switch } from '@/components/ui/switch'
import { Button } from '@/components/ui/button'
import { Separator } from '@/components/ui/separator'
import { Database, Download, FolderPlus, TagIcon, Lock, Bell } from 'lucide-react'
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select'
import { EncryptionLockedError } from '@/lib/encryption-utils'
import { logger } from '@/lib/logger'
import { useEncryption } from '@/lib/encryption-context'
import { authService } from '@/services/api'
import { AccountActivity } from './account-activity'
import { ApiKeys } from './api-keys'
import { DeleteAccount } from './delete-account'
import { SharingKeyCard } from './sharing-key-card'
import { TwoFactorAuth } from './two-factor-auth'

interface SettingsSearchParams {
  tab?: string
}

export function SettingsPage() {
  const navigate = useNavigate()
  const { user } = useAuthStore()
  const { isUnlocked } = useEncryption()
  const { settings, updateSettings } = useSettingsStore()
  const { notes, folders, tags, createNote, createFolder, createTag } = useNotesStore()
  const ownNotes = (notes || []).filter((note) => !isSharedWithMe(note))
  const { templates, createTemplate } = useTemplatesStore()
  const { toast } = useToast()
  const search = useSearch({ strict: false }) as SettingsSearchParams
  const activeTab = search.tab || 'profile'
  const [isUpdatingProfile, setIsUpdatingProfile] = React.useState(false)

  // updateSettings rethrows when PUT /settings fails, and leaves the old value
  const saveSettings = async (changes: Parameters<typeof updateSettings>[0], saved?: string) => {
    try {
      await updateSettings(changes)
      if (saved) toast.success(saved)
    } catch {
      toast.error("Couldn't save your settings. Try again.")
    }
  }

  const handleProfilePictureChange = async (type: 'gravatar' | 'initials') => {
    setIsUpdatingProfile(true)
    await saveSettings({ profilePicture: { type } }, 'Profile picture updated')
    setIsUpdatingProfile(false)
  }

  const handleExportNotes = () => {
    const data = {
      version: '1.0',
      exportedAt: new Date().toISOString(),
      user: {
        id: user?.id,
        email: user?.email,
        name: user?.name,
      },
      notes: ownNotes.map((note) => ({
        ...note,
        encrypted: note.encrypted || false,
      })),
      folders: folders || [],
      tags: tags || [],
      templates: templates || [],
    }

    const blob = new Blob([JSON.stringify(data, null, 2)], {
      type: 'application/json',
    })
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.download = `leaflock-backup-${new Date().toISOString().split('T')[0]}.json`
    document.body.appendChild(a)
    a.click()
    document.body.removeChild(a)
    URL.revokeObjectURL(url)

    toast.success('Backup downloaded')
  }

  const [downloadingAccount, setDownloadingAccount] = React.useState(false)
  const handleDownloadAccountData = async () => {
    setDownloadingAccount(true)
    try {
      const data = await authService.exportAccountData()
      const blob = new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' })
      const url = URL.createObjectURL(blob)
      const a = document.createElement('a')
      a.href = url
      a.download = `leaflock-account-data-${new Date().toISOString().split('T')[0]}.json`
      document.body.appendChild(a)
      a.click()
      document.body.removeChild(a)
      URL.revokeObjectURL(url)
      toast.success('Account data downloaded')
    } catch (error) {
      logger.error('Account data export failed:', error)
      toast.error("Couldn't download your account data. Try again.")
    } finally {
      setDownloadingAccount(false)
    }
  }

  const handleImportNotes = async (file: File) => {
    try {
      const text = await file.text()
      const data = JSON.parse(text)

      if (!data.version || !data.notes) {
        throw new Error('Invalid backup file format')
      }

      // Import folders
      if (data.folders) {
        for (const folder of data.folders) {
          await createFolder({
            name: folder.name,
            color: folder.color,
          })
        }
      }

      // Import tags
      if (data.tags) {
        for (const tag of data.tags) {
          await createTag({
            name: tag.name,
            color: tag.color,
          })
        }
      }

      // Import notes
      for (const note of data.notes) {
        await createNote({
          title: note.title,
          content: note.content,
          folderId: note.folderId,
          tags: note.tags || [],
          encrypted: note.encrypted || false,
        })
      }

      // Import templates
      if (data.templates) {
        for (const template of data.templates) {
          await createTemplate({
            name: template.name,
            content: template.content,
            description: template.description,
          })
        }
      }

      toast.success('Backup imported')
    } catch (error) {
      if (error instanceof EncryptionLockedError) {
        toast.error('Unlock your notes to import them.')
        return
      }
      logger.error('Import error:', error)
      toast.error('Failed to import backup file. Please check the file format.')
    }
  }

  const renderProfileTab = () => (
    <TabsContent value="profile" className="space-y-6 mt-0">
      <Card>
        <CardHeader>
          <CardTitle>Profile Information</CardTitle>
          <CardDescription>Your picture and account email.</CardDescription>
        </CardHeader>
        <CardContent className="space-y-6">
          {/* Profile Picture */}
          <div className="space-y-4">
            <Label>Profile Picture</Label>
            <div className="flex items-center gap-4">
              <UserAvatar user={user} size={80} />
              <div className="space-y-2">
                <div className="flex gap-2">
                  <Button
                    variant={settings.profilePicture.type === 'gravatar' ? 'default' : 'outline'}
                    size="sm"
                    onClick={() => handleProfilePictureChange('gravatar')}
                    disabled={isUpdatingProfile}
                  >
                    Gravatar
                  </Button>
                  <Button
                    variant={settings.profilePicture.type === 'initials' ? 'default' : 'outline'}
                    size="sm"
                    onClick={() => handleProfilePictureChange('initials')}
                    disabled={isUpdatingProfile}
                  >
                    Initials
                  </Button>
                </div>
                <p className="text-sm text-muted-foreground">
                  {settings.profilePicture.type === 'gravatar'
                    ? 'Using Gravatar based on your email address'
                    : 'Using your name initials'}
                </p>
              </div>
            </div>
          </div>

          <Separator />

          {/* Account Info */}
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            <div>
              <Label htmlFor="name">Name</Label>
              <Input id="name" value={user?.name || ''} disabled />
            </div>
            <div>
              <Label htmlFor="email">Email</Label>
              <Input id="email" value={user?.email || ''} disabled />
            </div>
          </div>
        </CardContent>
      </Card>
    </TabsContent>
  )

  const renderBackupTab = () => (
    <TabsContent value="backup" className="space-y-6 mt-0">
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            <Database className="h-5 w-5" />
            Data Backup & Restore
          </CardTitle>
          <CardDescription>
            Download your notes, folders, tags and templates as a JSON file, or import one.
          </CardDescription>
        </CardHeader>
        <CardContent className="space-y-6">
          <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
            <div className="space-y-4">
              <h3 className="text-lg font-semibold">Export Data</h3>
              <p className="text-sm text-muted-foreground">
                Download a complete backup of your data including notes, folders, tags, and
                templates.
              </p>
              <Button onClick={handleExportNotes} className="w-full">
                <Download className="h-4 w-4 mr-2" />
                Export Backup
              </Button>
            </div>

            <div className="space-y-4">
              <Label htmlFor="import-backup" className="text-lg font-semibold">
                Import Data
              </Label>
              <p className="text-sm text-muted-foreground">
                Restore your data from a previous backup file.
              </p>
              <Input
                id="import-backup"
                type="file"
                accept=".json"
                onChange={(e) => {
                  const file = e.target.files?.[0]
                  if (file) handleImportNotes(file)
                }}
                className="w-full"
              />
            </div>
          </div>

          <Separator />

          <div className="space-y-4">
            <h3 className="text-lg font-semibold">Account data</h3>
            <p className="text-sm text-muted-foreground">
              Your notes, folders, tags, templates and workspace as the server stores them, as JSON.
              Notes stay encrypted, so this is not a readable backup; use Export Backup for that.
            </p>
            <Button
              variant="outline"
              onClick={() => void handleDownloadAccountData()}
              disabled={downloadingAccount}
            >
              <Download className="h-4 w-4 mr-2" />
              {downloadingAccount ? 'Downloading…' : 'Download account data'}
            </Button>
          </div>
        </CardContent>
      </Card>
    </TabsContent>
  )

  const renderSecurityTab = () => (
    <TabsContent value="security" className="space-y-6 mt-0">
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            <Lock className="h-5 w-5" />
            Security Settings
          </CardTitle>
          <CardDescription>
            Encryption for this browser tab. The key is gone when the tab closes.
          </CardDescription>
        </CardHeader>
        <CardContent className="space-y-6">
          <div className="space-y-4">
            <div className="flex items-center justify-between gap-4">
              <div className="space-y-0.5">
                <Label>End-to-end encryption</Label>
                <p className="text-sm text-muted-foreground">
                  Notes are encrypted in your browser before they are sent. The key stays in this
                  tab until you close it or sign out.
                </p>
              </div>
              <div className="flex shrink-0 items-center gap-2">
                <div
                  className={`h-2 w-2 rounded-full ${isUnlocked ? 'bg-green-500' : 'bg-muted-foreground'}`}
                />
                <span className="text-sm font-medium">
                  {isUnlocked ? 'Unlocked in this tab' : 'Locked'}
                </span>
              </div>
            </div>
          </div>
        </CardContent>
      </Card>

      <SharingKeyCard />

      <TwoFactorAuth />

      <ApiKeys />

      <AccountActivity />

      <DeleteAccount />
    </TabsContent>
  )

  const renderPreferencesTab = () => (
    <TabsContent value="preferences" className="space-y-6 mt-0">
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            <Bell className="h-5 w-5" />
            Preferences
          </CardTitle>
          <CardDescription>Email and what opens when LeafLock starts.</CardDescription>
        </CardHeader>
        <CardContent className="space-y-6">
          <div className="space-y-4">
            <div className="flex items-center justify-between">
              <div className="space-y-0.5">
                <Label htmlFor="email-notifications">Email Notifications</Label>
                <p className="text-sm text-muted-foreground">
                  Email me when someone shares a note with me, or loses access to a note I share.
                </p>
              </div>
              <Switch
                id="email-notifications"
                checked={settings.emailNotifications}
                onCheckedChange={(checked) => saveSettings({ emailNotifications: checked })}
              />
            </div>

            <div className="flex items-center justify-between">
              <div className="space-y-0.5">
                <Label htmlFor="default-note-behavior">When LeafLock opens, show</Label>
                <p className="text-sm text-muted-foreground">Applies each time the app loads.</p>
              </div>
              <Select
                value={settings.defaultNoteBehavior}
                onValueChange={(value: 'last-seen' | 'new-note') =>
                  saveSettings({ defaultNoteBehavior: value })
                }
              >
                <SelectTrigger id="default-note-behavior" className="w-48">
                  <SelectValue placeholder="Select behavior" />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="last-seen">The last note I viewed</SelectItem>
                  <SelectItem value="new-note">A new note</SelectItem>
                </SelectContent>
              </Select>
            </div>
          </div>
        </CardContent>
      </Card>
    </TabsContent>
  )

  const renderFoldersTab = () => (
    <TabsContent value="folders" className="space-y-6 mt-0">
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            <FolderPlus className="h-5 w-5" />
            Manage Folders & Tags
          </CardTitle>
          <CardDescription>Folders and tags have their own page.</CardDescription>
        </CardHeader>
        <CardContent className="space-y-6">
          <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
            <div className="space-y-4">
              <h3 className="text-lg font-semibold">Folders</h3>
              <p className="text-sm text-muted-foreground">
                Create and manage folders to organize your notes.
              </p>
              <Button onClick={() => navigate({ to: '/manage' })} className="w-full">
                <FolderPlus className="h-4 w-4 mr-2" />
                Manage Folders
              </Button>
            </div>

            <div className="space-y-4">
              <h3 className="text-lg font-semibold">Tags</h3>
              <p className="text-sm text-muted-foreground">
                Use tags to categorize and filter your notes.
              </p>
              <Button onClick={() => navigate({ to: '/manage' })} className="w-full">
                <TagIcon className="h-4 w-4 mr-2" />
                Manage Tags
              </Button>
            </div>
          </div>
        </CardContent>
      </Card>
    </TabsContent>
  )

  return (
    <div className="flex-1 overflow-y-auto">
      <div className="mx-auto w-full max-w-4xl p-4 sm:p-6">
        <header className="mb-6">
          <h1 className="text-2xl font-semibold tracking-tight">Settings</h1>
          <p className="text-sm text-muted-foreground">Configure your LeafLock experience</p>
        </header>
        <Tabs
          value={activeTab}
          onValueChange={(value) => navigate({ to: '/settings', search: { tab: value } })}
        >
          {/* Phones: the five tabs wrap onto two rows instead of squeezing */}
          <TabsList className="mb-6 h-auto w-full flex-wrap">
            <TabsTrigger value="profile">Profile</TabsTrigger>
            <TabsTrigger value="backup">Backup</TabsTrigger>
            <TabsTrigger value="security">Security</TabsTrigger>
            <TabsTrigger value="preferences">Preferences</TabsTrigger>
            <TabsTrigger value="folders">Folders & Tags</TabsTrigger>
          </TabsList>

          {renderProfileTab()}
          {renderBackupTab()}
          {renderSecurityTab()}
          {renderPreferencesTab()}
          {renderFoldersTab()}
        </Tabs>
      </div>
    </div>
  )
}
