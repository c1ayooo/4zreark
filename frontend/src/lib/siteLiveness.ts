import type { BadgeVariant } from '@/components/ui/StatusTag'

/**
 * 站点「连通」列/标签的统一口径：
 * - state 是任务可达性（可访问 / 失联 / 待验证 / 已归档）；
 * - alive_level 是真实探测写回的存活分级（后端 service/site_liveness_grade.go）。
 *
 * 旧数据可能还没有 alive_level：此时用 state + http_status 保守推导，
 * 至少保证 401/403 不再显示成笼统的「可访问」，5xx 明确标成应用报错。
 */
export interface SiteLivenessInput {
  state?: string
  alive_level?: string | null
  http_status?: number | null
}

export interface SiteLivenessView {
  level: string
  label: string
  variant: BadgeVariant
  title: string
}

export const aliveLevelLabel: Record<string, string> = {
  business: '业务存活',
  auth_blocked: '鉴权拦截',
  app_error: '应用报错',
  not_found: '未找到页',
  app_not_ready: '端口通·HTTP 未就绪',
  unreachable: '不可达',
  unknown: '未知',
}

export function effectiveAliveLevel(site: SiteLivenessInput): string {
  const stored = (site.alive_level || '').trim()
  if (stored) return stored
  const state = site.state || ''
  if (state === 'archived') return 'archived'
  if (state === 'lost') return 'unreachable'
  if (state === 'pending') return 'unknown'
  if (state === 'reachable') {
    const code = site.http_status || 0
    if (code === 401 || code === 403 || code === 407) return 'auth_blocked'
    if (code >= 500) return 'app_error'
    if (code === 404 || code === 410) return 'not_found'
    if (code >= 200 && code < 400) return 'business'
    return 'unknown'
  }
  return 'unknown'
}

const LIVENESS_TITLE =
  '存活分级：由真实探测按 HTTP 结果写回（业务存活 > 鉴权拦截 > 应用报错 > 未找到页；端口通但 HTTP 失败记为未就绪）。它表示入口响应状态，不等同于业务功能正常。'

export function siteLiveness(site: SiteLivenessInput): SiteLivenessView {
  const level = effectiveAliveLevel(site)
  const state = site.state || ''
  const code = site.http_status || 0
  const codeHint = code > 0 ? ` · HTTP ${code}` : ''
  switch (level) {
    case 'business':
      return {
        level,
        label: state === 'reachable' ? '可访问 · 业务正常' : '业务存活',
        variant: state === 'reachable' ? 'success' : 'outline',
        title: LIVENESS_TITLE,
      }
    case 'auth_blocked':
      return {
        level,
        label: `可访问 · 鉴权拦截${codeHint}`,
        variant: 'warning',
        title: LIVENESS_TITLE,
      }
    case 'app_error':
      return {
        level,
        label: `可访问 · 应用报错${codeHint}`,
        variant: 'destructive',
        title: LIVENESS_TITLE,
      }
    case 'not_found':
      return {
        level,
        label: `可访问 · 未找到页${codeHint}`,
        variant: 'info',
        title: LIVENESS_TITLE,
      }
    case 'app_not_ready':
      return {
        level,
        label: '端口通 · HTTP 未就绪',
        variant: 'warning',
        title: LIVENESS_TITLE,
      }
    case 'unreachable':
      return {
        level,
        label: state === 'lost' ? '失联' : '不可达',
        variant: 'destructive',
        title: LIVENESS_TITLE,
      }
    case 'archived':
      return { level, label: '已归档', variant: 'outline', title: LIVENESS_TITLE }
    default:
      if (state === 'reachable') {
        return {
          level,
          label: code > 0 ? `可访问 · 待确认${codeHint}` : '可访问 · 待确认',
          variant: 'default',
          title: LIVENESS_TITLE,
        }
      }
      return {
        level,
        label: state === 'lost' ? '失联' : state === 'archived' ? '已归档' : '待验证',
        variant: state === 'lost' ? 'destructive' : state === 'archived' ? 'outline' : 'secondary',
        title: LIVENESS_TITLE,
      }
  }
}
