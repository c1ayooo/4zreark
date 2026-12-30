import { ROLE_ADMIN } from '@/components/layout/nav'

// 数据源页的页内页签（信息收集「配置」工作区 /sources，2026-12-30 前称「武器库」，路由 ROLE_OPS）：单成员工作区没有
// WorkspaceTabs 条，两个页签由本页用 ?tab= 自管（分段控件 §5.2，写 URL）。
// 「企业信息数据源」的后端 /api/datasource-sessions/* 挂 AdminMiddleware（登录会话是
// 全平台采集都要吃的企业凭据，改一处影响所有采集），所以该页签按 ROLE_ADMIN 过滤，
// operator 只剩资产搜索引擎——与迁出前（系统设置整页 admin 档）口径一致，没有放宽。
export type SourcesTab = 'engines' | 'enterprise'

export interface SourcesTabDef {
  value: SourcesTab
  label: string
  /** 不声明＝所有角色可见 */
  roles?: string[]
}

export const SOURCES_TABS: SourcesTabDef[] = [
  { value: 'engines', label: '资产搜索引擎' },
  { value: 'enterprise', label: '企业信息数据源', roles: ROLE_ADMIN },
]

export const SOURCES_TAB_DEFAULT: SourcesTab = 'engines'
