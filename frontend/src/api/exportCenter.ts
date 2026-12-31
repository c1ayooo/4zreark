import api from '@/lib/api'
import type { ApiResponse } from '@/lib/api'

/** 异步导出中心：任务/资产工作簿后台构建、状态查询、下载与清理。 */
export type ExportJobKind = 'task' | 'assets'
export type ExportJobStatus = 'queued' | 'running' | 'succeeded' | 'failed' | string

export interface ExportJob {
  id: string
  kind: ExportJobKind | string
  status: ExportJobStatus
  /** 0-100；后端以百分比或 0-1 返回时由页面统一展示 */
  progress?: number
  file_name?: string
  filename?: string
  file_size?: number
  size?: number
  error?: string
  error_message?: string
  project_id?: number
  task_id?: string
  task_name?: string
  params?: Record<string, unknown>
  created_at?: string
  started_at?: string
  finished_at?: string
  expires_at?: string
  download_url?: string
}

export interface ExportJobListData {
  items?: ExportJob[]
  list?: ExportJob[]
  total?: number
  page?: number
  page_size?: number
  pageSize?: number
}

export interface ExportJobListParams {
  page?: number
  page_size?: number
  kind?: string
  status?: string
}

export const exportCenterApi = {
  create: (body: { kind: 'task'; task_id: string } | { kind: 'assets'; params?: Record<string, unknown> }) =>
    api.post<unknown, ApiResponse<ExportJob>>('/exports/jobs', body),
  list: (params: ExportJobListParams = {}) =>
    api.get<unknown, ApiResponse<ExportJobListData>>('/exports/jobs', { params }),
  get: (id: string) =>
    api.get<unknown, ApiResponse<ExportJob>>(`/exports/jobs/${encodeURIComponent(id)}`),
  download: (id: string) =>
    api.get<unknown, Blob>(`/exports/jobs/${encodeURIComponent(id)}/download`, { responseType: 'blob' }),
  remove: (id: string) =>
    api.delete<unknown, ApiResponse<unknown>>(`/exports/jobs/${encodeURIComponent(id)}`),
  retry: (id: string) =>
    api.post<unknown, ApiResponse<ExportJob>>(`/exports/jobs/${encodeURIComponent(id)}/retry`),
}
