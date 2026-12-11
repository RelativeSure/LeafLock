'use client'

import * as React from 'react'
import { Avatar, AvatarImage, AvatarFallback } from '@/components/ui/avatar'
import { getGravatarUrl, getUserInitials } from '@/lib/gravatar-utils'
import { useSettingsStore } from '@/stores/settingsStore'
import type { User } from '@/types'

interface UserAvatarProps {
  user: User | null
  size?: number
  className?: string
}

export const UserAvatar = React.forwardRef<HTMLDivElement, UserAvatarProps>(
  ({ user, size = 32, className }, ref) => {
    const { settings } = useSettingsStore()
    const pictureType = settings.profilePicture.type
    // Only the default branch below shows a Gravatar.
    const gravatarEmail =
      user?.email && pictureType !== 'initials' && pictureType !== 'custom' ? user.email : ''
    const [gravatarUrl, setGravatarUrl] = React.useState('')

    React.useEffect(() => {
      if (!gravatarEmail) {
        setGravatarUrl('')
        return
      }
      let cancelled = false
      getGravatarUrl(gravatarEmail, size)
        .then((url) => {
          if (!cancelled) setGravatarUrl(url)
        })
        .catch(() => {
          if (!cancelled) setGravatarUrl('')
        })
      return () => {
        cancelled = true
      }
    }, [gravatarEmail, size])

    if (!user) {
      return (
        <Avatar className={className} style={{ width: size, height: size }}>
          <AvatarFallback>?</AvatarFallback>
        </Avatar>
      )
    }

    const getAvatarContent = () => {
      switch (settings.profilePicture.type) {
        case 'custom': {
          if (settings.profilePicture.customUrl) {
            return (
              <>
                <AvatarImage
                  src={settings.profilePicture.customUrl}
                  alt={user.name || user.email}
                />
                <AvatarFallback>
                  {getUserInitials(user.name || user.email.split('@')[0])}
                </AvatarFallback>
              </>
            )
          }
          // Fall through to initials if no custom URL
          return (
            <AvatarFallback>
              {getUserInitials(user.name || user.email.split('@')[0])}
            </AvatarFallback>
          )
        }

        case 'initials':
          return (
            <AvatarFallback>
              {getUserInitials(user.name || user.email.split('@')[0])}
            </AvatarFallback>
          )

        case 'gravatar':
        default: {
          return (
            <>
              {gravatarUrl && <AvatarImage src={gravatarUrl} alt={user.name || user.email} />}
              <AvatarFallback>
                {getUserInitials(user.name || user.email.split('@')[0])}
              </AvatarFallback>
            </>
          )
        }
      }
    }

    return (
      <Avatar ref={ref} className={className} style={{ width: size, height: size }}>
        {getAvatarContent()}
      </Avatar>
    )
  }
)
UserAvatar.displayName = 'UserAvatar'
