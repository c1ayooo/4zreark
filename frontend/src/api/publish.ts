import api from '@/lib/api'

// 模板仓发布配置与指纹反哺发布（2026-12-25）。
// 发布令牌独立于 GitHub 监控令牌池（监控只读、发布要有 repo 写权限），
// secretbox 加密落库，界面只显示掩码、永不回显。

export interface PublishConfig {
  enabled: boolean
  repo: string
  ref: string
  repo_default: string
  ref_default: string
  token_set: boolean
  token_masked?: string
  token_source: 'settings' | 'env' | 'fallback'
}

/** PoC 载体发布日志（poc_publish_log，GET /queue/publish/log；后端归在队列域，前端归发布域） */
export interface PocPublishLogEntry {
  id: number
  poc_id: number
  template_id: string
  title: string
  status: 'queued' | 'published' | 'skipped' | 'failed'
  commit?: string
  path?: string
  error?: string
  created_at: string
}

export interface FpPublishLogEntry {
  id: number
  rule_name: string
  status: 'queued' | 'published' | 'skipped' | 'failed'
  commit?: string
  path?: string
  error?: string
  created_at: string
}

export const publishApi = {
  config: () => api.get<unknown, { code: number; message: string; data: PublishConfig }>('/publish/config'),

  save: (body: { repo?: string; ref?: string; token?: string; clear_token?: boolean }) =>
    api.post<unknown, { code: number; message: string; data: PublishConfig }>('/publish/config', body),

  ghUser: () =>
    api.get<unknown, { code: number; message: string; data: { login: string } }>('/publish/gh-user'),

  verify: () =>
    api.post<unknown, { code: number; message: string }>('/publish/config/verify'),

  publishRule: (ruleName: string) =>
    api.post<unknown, { code: number; message: string }>(
      '/governance/fingerprint-publish',
      { rule_name: ruleName }
    ),

  pocLog: (limit = 100) =>
    api.get<unknown, { code: number; message: string; data: { items: PocPublishLogEntry[] } }>(
      '/queue/publish/log',
      { params: { limit } }
    ),

  log: (limit = 100) =>
    api.get<unknown, { code: number; message: string; data: { items: FpPublishLogEntry[] } }>(
      '/governance/fingerprint-publish/log',
      { params: { limit } }
    ),
}
