import api from '@/lib/api'
import type { ApiResponse } from '@/lib/api'

/** 站点页面监控快照（内容巡检每次抓取落一条；同内容版本去重）。 */
export interface SiteSnapshotSummary {
  id: number
  site_id: number
  url: string
  content_hash: string
  text_hash: string
  http_status: number
  title: string
  changed: boolean
  created_at: string
}

export interface SiteSnapshotDetail extends SiteSnapshotSummary {
  project_id: number
  raw_html: string
  text_sample: string
}

export interface SiteSnapshotDiffRef {
  id: number
  url: string
  content_hash: string
  text_hash: string
  title: string
  changed: boolean
  created_at: string
}

export interface SiteSnapshotDiffLine {
  type: 'add' | 'del' | 'eq' | string
  text: string
  old_line: number
  new_line: number
}

export interface SiteSnapshotDiff {
  from_id: number
  to_id: number
  from: SiteSnapshotDiffRef | null
  to: SiteSnapshotDiffRef | null
  lines: SiteSnapshotDiffLine[]
  truncated: boolean
  stats: { add: number; del: number; eq: number }
}

export const siteSnapshotsApi = {
  list: (siteId: number, params: { limit?: number; offset?: number } = {}) =>
    api.get<unknown, ApiResponse<{ items: SiteSnapshotSummary[]; total: number }>>(
      `/sites/${siteId}/snapshots`,
      { params }
    ),
  get: (siteId: number, snapshotId: number) =>
    api.get<unknown, ApiResponse<SiteSnapshotDetail>>(
      `/sites/${siteId}/snapshots/${snapshotId}`
    ),
  diff: (siteId: number, params: { from?: number; to?: number }) =>
    api.get<unknown, ApiResponse<SiteSnapshotDiff>>(
      `/sites/${siteId}/snapshots/diff`,
      { params }
    ),
  remove: (siteId: number, snapshotId: number) =>
    api.delete<unknown, ApiResponse<{ id: number }>>(
      `/sites/${siteId}/snapshots/${snapshotId}`
    ),
}
