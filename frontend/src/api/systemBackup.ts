import api, { ApiResponse } from '@/lib/api'

// 平台备份/恢复（api/system_backup_handler.go：五条端点均 admin only，/api 前缀）。
// 并发冲突约定：备份/恢复进行中（service.ErrBackupBusy）、平台更新在途
// （service.ErrUpdateInProgress）与另一轮调整在执行统一回真实 HTTP 409，响应体仍是
// 统一 {code,message} 包；axios 拦截器把非 2xx reject 成 error.response.data，调用方以
// code===409 判别（见 lib/errors.ts 的 isConflictError）。
// 凭据不进备份（硬规则 6）：凭据表的行被剔除（excluded_tables），代理 URL 里内嵌的
// 凭据在导出时被剥离（redacted_settings）；两者恢复后都需重新配置。

// manifest 源库信息（internal/backup.SourceInfo：刻意不含密码）
export interface BackupSource {
  host: string
  port: number
  user: string
  dbname: string
  schema: string
}

// 备份清单行（service.BackupItem）。manifest 解析失败（损坏文件）err 非空、
// 其余摘要字段为空，其余行照常展示。
export interface BackupItem {
  name: string
  size: number
  created_at?: string
  source?: BackupSource
  pg_dump_version?: string
  file_count?: number
  row_counts?: Record<string, number | null>
  excluded_tables?: string[]
  /** 备份时剥离过代理 URL 内嵌凭据的设置键（恢复后需重新填写）。 */
  redacted_settings?: string[]
  err?: string
}

export interface BackupListData {
  dir: string
  items: BackupItem[]
}

export interface BackupManifestInfo {
  created_at: string
  source: BackupSource
  pg_dump_version: string
  file_count: number
  row_counts: Record<string, number | null>
  excluded_tables: string[]
}

export interface BackupCreateResult {
  name: string
  size: number
  path: string
  manifest: BackupManifestInfo
}

// 行数比对不一致清单（internal/backup.RowCountDiff）：不一致只告警不改变恢复成败
export interface BackupRowCountDiff {
  table: string
  expected: number
  actual: number
}

export interface BackupRestoreResult {
  files_restored: number
  dirs_backed_up: string[]
  row_count_diffs?: BackupRowCountDiff[]
  excluded_tables?: string[]
  redacted_settings?: string[]
}

export interface BackupUploadResult {
  name: string
  restored: boolean
  files_restored?: number
  dirs_backed_up?: string[]
}

// 恢复入参：confirm 必须是字面量 "RESTORE"（后端 400 拒绝其他值）——危险操作
// 知情确认由前端输入框强制 + 后端复核双道执行。
export interface BackupRestoreInput {
  name: string
  confirm: 'RESTORE'
  drop?: boolean
}

// 长、大请求不走 lib/api.ts 的默认 30s 超时：备份/恢复是 pg_dump/pg_restore
// 分钟级子进程，上传/下载是 GB 级文件流（对照 tools.ts 长任务的 timeout 写法）。
const LONG = { timeout: 0 } as const

export const systemBackupApi = {
  // GET /system/backups — 备份清单（目录 + 行列表，损坏文件 err 非空）
  list: () => api.get<unknown, ApiResponse<BackupListData>>('/system/backups'),

  // POST /system/backups — 创建备份；name 缺省由后端生成 zre-<yyyymmdd>-<hhmmss>
  create: (body: { name?: string; no_blobs?: boolean }) =>
    api.post<unknown, ApiResponse<BackupCreateResult>>('/system/backups', body, LONG),

  // GET /system/backups/:name/download — 流式 .zrebackup（登录态出流，§9.4）
  download: (name: string) =>
    api.get<unknown, Blob>(`/system/backups/${encodeURIComponent(name)}/download`, {
      ...LONG,
      responseType: 'blob',
    }),

  // POST /system/backups/restore — 破坏性恢复；恢复期间再触发 409
  restore: (body: BackupRestoreInput) =>
    api.post<unknown, ApiResponse<BackupRestoreResult>>('/system/backups/restore', body, LONG),

  // POST /system/backups/upload — multipart 上传（总量上限 4GiB，超限拒收）。
  // confirm 缺省只入库（后端先 ValidateArchive，损坏不入库）；传 'RESTORE' 则
  // 校验通过后立即恢复（同一 confirm 门与互斥）。
  upload: (file: File, confirm?: 'RESTORE') => {
    const form = new FormData()
    form.append('file', file)
    if (confirm) form.append('confirm', confirm)
    return api.post<unknown, ApiResponse<BackupUploadResult>>('/system/backups/upload', form, {
      ...LONG,
      headers: { 'Content-Type': 'multipart/form-data' },
    })
  },
}
