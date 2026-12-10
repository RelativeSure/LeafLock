import { apiClient } from './apiClient'

export interface UserStats {
  total_notes: number
  total_folders: number
  total_tags: number
  total_collaborations: number
  notes_created_today: number
  notes_created_week: number
  notes_created_month: number
  activity_by_day: ActivityData[]
  notes_by_folder: CountData[]
  notes_by_tag: CountData[]
  recent_activity: RecentActivityEntry[]
}

export interface ActivityData {
  date: string
  count: number
}

export interface CountData {
  name: string
  count: number
}

export interface RecentActivityEntry {
  type: string
  message: string
  timestamp: string
}

export const analyticsService = {
  async getUserAnalytics(): Promise<UserStats> {
    return await apiClient.get<UserStats>('/analytics')
  },
}
