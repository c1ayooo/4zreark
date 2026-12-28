import api, { ApiResponse } from '@/lib/api'

/**
 * GitHub 凭据两域（后端统一取号入口 service/github_token.go，路由统一挂 /github 段）：
 * - 仓库访问令牌：单条、权限较大、不轮换——模板仓 / 指纹仓同步、内核漏洞同步
 *   与高危待捕、工具自更新共用。优先级：ZRE_GITHUB_TOKEN → ~/.config/4zrecon/github.env
 *   的 GH_TOKEN → 此处保存值（环境变量永远盖过库内值）。
 * - 检索 Token 池：多条轮换、按剩余配额取号——泄露监控、dork 检索、情报 PoC
 *   富化、仓库种子展开等检索用途共用。
 * token 明文只在添加/保存时提交，服务端存储后 GET 只回脱敏串。
 */
export interface GitHubToken {
  id: string
  label: string
  /** 脱敏串（如 ghp_05Q…n5W），明文永不回传 */
  masked: string
  enabled: boolean
  rate_limit: number
  /** -1 = 未采集 */
  rate_remaining: number
  rate_used: number
  rate_reset_at: string | null
  last_checked_at: string | null
  created_at: string
}

export interface GitHubTokenInput {
  label?: string
  token: string
}

/** 仓库访问令牌展示态：masked 与 source 恒同源于实际生效的那一腿（env 或库内）。 */
export interface RepoTokenStatus {
  configured: boolean
  masked: string
  source: 'env_zre' | 'env_ghenv' | 'db' | ''
}

export const githubTokensApi = {
  list: (): Promise<ApiResponse<{ items: GitHubToken[]; total: number }>> =>
    api.get('/github/tokens'),

  /** 只读配额视图（敏感信息监控页用）：与 list 同一数据源、返回结构一致，
   *  但挂 asset:read，operator 无需 settings:read 即可查看消耗。 */
  listReadOnly: (): Promise<ApiResponse<{ items: GitHubToken[]; total: number }>> =>
    api.get('/github-monitor/tokens'),

  add: (body: GitHubTokenInput): Promise<ApiResponse<GitHubToken>> =>
    api.post('/github/tokens', body),

  remove: (id: string): Promise<ApiResponse<null>> =>
    api.delete(`/github/tokens/${id}`),

  /** 启用/停用池内某账号（停用后不再参与轮换，额度数据保留）。 */
  setEnabled: (id: string, enabled: boolean): Promise<ApiResponse<null>> =>
    api.patch(`/github/tokens/${id}/enabled`, { enabled }),

  /** 全池配额刷新（rate_limit 端点不消耗配额）。 */
  refreshAll: (): Promise<ApiResponse<GitHubToken[]>> =>
    api.post('/github/tokens/refresh'),

  /** 仓库访问令牌当前生效态（掩码 + 来源枚举），明文永不回传。 */
  repoToken: (): Promise<ApiResponse<RepoTokenStatus>> =>
    api.get('/github/repo-token'),

  /** 保存仓库访问令牌（secretbox 加密落库；环境变量优先级更高）。 */
  saveRepoToken: (token: string): Promise<ApiResponse<null>> =>
    api.put('/github/repo-token', { token }),

  /** 删除库内仓库访问令牌（环境变量优先级恢复生效）。 */
  removeRepoToken: (): Promise<ApiResponse<null>> =>
    api.delete('/github/repo-token'),
}
