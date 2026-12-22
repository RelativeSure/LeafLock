import { useState } from 'react'
import { Pin, Plus, TagIcon } from 'lucide-react'
import { Button } from '@/components/ui/button'
import {
  Dialog,
  DialogContent,
  DialogHeader,
  DialogTitle,
  DialogTrigger,
} from '@/components/ui/dialog'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { useNotesStore } from '@/stores/notesStore'

interface NoteOwnerToolsProps {
  pinned: boolean
  isDraft: boolean
  noteTags: string[]
  onTogglePin: () => void
  onAddTag: (tagName: string) => void
}

/** Pin and tags. They belong to the owner's list, so collaborators don't get them. */
export function NoteOwnerTools({
  pinned,
  isDraft,
  noteTags,
  onTogglePin,
  onAddTag,
}: NoteOwnerToolsProps) {
  const { tags, createTag } = useNotesStore()
  const [isAddingTag, setIsAddingTag] = useState(false)
  const [newTagName, setNewTagName] = useState('')

  const handleAddTag = (tagName: string) => {
    onAddTag(tagName)
    setIsAddingTag(false)
  }

  const handleCreateAndAddTag = async () => {
    if (newTagName.trim()) {
      const tag = await createTag({ name: newTagName.trim() })
      handleAddTag(tag.name)
      setNewTagName('')
    }
  }

  return (
    <>
      <Button
        variant={pinned ? 'default' : 'outline'}
        disabled={isDraft}
        size="sm"
        onClick={onTogglePin}
        className="gap-2"
      >
        <Pin className="h-4 w-4" />
        {pinned ? 'Pinned' : 'Pin'}
      </Button>

      <Dialog open={isAddingTag} onOpenChange={setIsAddingTag}>
        <DialogTrigger asChild>
          <Button variant="outline" size="sm" className="gap-2 bg-transparent">
            <TagIcon className="h-4 w-4" />
            Add Tag
          </Button>
        </DialogTrigger>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>Add Tags</DialogTitle>
          </DialogHeader>
          <div className="space-y-4">
            <div className="space-y-2">
              <Label>Existing Tags</Label>
              <div className="flex flex-wrap gap-2">
                {(tags || []).map((tag) => (
                  <Button
                    key={tag.id}
                    variant={noteTags.includes(tag.name) ? 'default' : 'outline'}
                    size="sm"
                    onClick={() => handleAddTag(tag.name)}
                  >
                    {tag.name}
                  </Button>
                ))}
              </div>
            </div>

            <div className="space-y-2">
              <Label htmlFor="new-tag">Create New Tag</Label>
              <div className="flex gap-2">
                <Input
                  id="new-tag"
                  value={newTagName}
                  onChange={(e) => setNewTagName(e.target.value)}
                  placeholder="Tag name"
                  onKeyDown={(e) => {
                    if (e.key === 'Enter') {
                      handleCreateAndAddTag()
                    }
                  }}
                />
                <Button onClick={handleCreateAndAddTag}>
                  <Plus className="h-4 w-4" />
                </Button>
              </div>
            </div>
          </div>
        </DialogContent>
      </Dialog>
    </>
  )
}
