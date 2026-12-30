import api from '@/lib/api'

// 模板仓同步（模板工坊「模板仓」页签，2026-12-30）：master 进程内的
// kernel source.Manager 每 N 分钟拉一次 4zrecon-template，commit 变化自动落地
// 四类内容（fingers→指纹库 / pocs 精选→PoC 库 / nuclei 镜像高危带 CVE→PoC 库 /
// dicts→学得字典）。状态视图＋手动强制同步＋间隔热调。

export interface TemplateSyncView {
  repo: string
  ref: string
  /** 当前生效的树 commit（空=从未同步成功） */
  commit: string
  previous_commit: string
  running: boolean
  phase: string
  synced_at: string
  last_check_at: string
  consecutive_failures: number
  state_error?: string
  interval_minutes: number
}

export interface TemplateSyncStatus {
  available: boolean
  sync?: TemplateSyncView
  counts?: {
    fingers_rules: number
    pocs_curated: number
    pocs_mirror: number
    dicts_learned: number
  }
}

export const templateSyncApi = {
  status: () =>
    api.get<unknown, { code: number; message: string; data: TemplateSyncStatus }>('/template-sync/status'),

  trigger: () =>
    api.post<unknown, { code: number; message: string }>('/template-sync/trigger'),

  saveInterval: (intervalMinutes: number) =>
    api.put<unknown, { code: number; message: string }>('/template-sync/interval', {
      interval_minutes: intervalMinutes,
    }),
}
