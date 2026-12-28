import { ROLE_OPS } from '@/components/layout/nav'

// 采集目标页的页内页签（UI-DESIGN §6.24）：「采集」工作区只有 /collection 一个成员，
// WorkspaceTabs 不渲染，五个页签由本页用 ?tab= 自管（分段控件 §5.2，写 URL）。
// 角色档沿用被并入页面原本的口径：/seeds 是 ALL、/enterprise 是 OPS——合并后的路由取 ALL
// （不把原本所有人能用的种子功能收紧），后四个页签在页内按 ROLE_OPS 过滤，user/viewer 只剩合并表。
export type CollectionTab = 'targets' | 'enterprise' | 'digital' | 'docs' | 'icp'

export interface CollectionTabDef {
  value: CollectionTab
  label: string
  /** 不声明＝所有角色可见 */
  roles?: string[]
}

export const COLLECTION_TABS: CollectionTabDef[] = [
  { value: 'targets', label: '采集目标' },
  { value: 'enterprise', label: '企业', roles: ROLE_OPS },
  { value: 'digital', label: '数字资产', roles: ROLE_OPS },
  { value: 'docs', label: '本地文档', roles: ROLE_OPS },
  { value: 'icp', label: '备案查询', roles: ROLE_OPS },
]

export const COLLECTION_TAB_DEFAULT: CollectionTab = 'targets'
