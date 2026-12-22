import { Users } from 'lucide-react'
import { KeyCode } from '@/components/key-code'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { usePublicKey } from '@/hooks/use-public-key'

/** The user's key code, to compare with someone who shares a note with them. */
export function SharingKeyCard() {
  const publicKey = usePublicKey()

  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center gap-2">
          <Users className="h-5 w-5" />
          Sharing
        </CardTitle>
        <CardDescription>
          Someone who shares a note with you sees a code next to your name. If it is the same as
          this one, the note is encrypted for you and nobody else.
        </CardDescription>
      </CardHeader>
      <CardContent className="text-sm">
        <span className="mr-2 text-muted-foreground">Your key code</span>
        {publicKey ? <KeyCode publicKey={publicKey} /> : 'Sign in again to create it'}
      </CardContent>
    </Card>
  )
}
