import { useQuery } from '@tanstack/react-query'

import { projectGroupApi } from '@/api/projectGroups'

/**
 * 集团全量列表（资产组页侧栏、「移动到集团」与资产搜索页「按集团」下拉共用）。
 * 后端对 page_size>100 直接重置为 10（repo/project_group_repo.go List，不是钳到 100），
 * 这里按 100 翻页取齐（封顶 20 页＝2000 个集团，够用且防失控）——
 * 调用方不要再自己发 list 请求，翻页口径只有这一份。
 * `enabled: false` 时挂起（如资产搜索页只有切到「按集团」档才拉取）；
 * 失败不吞：调用方各自渲染错误态 ＋ 重试。
 */
export function useProjectGroups(options?: { enabled?: boolean }) {
  return useQuery({
    queryKey: ['project-groups'],
    enabled: options?.enabled ?? true,
    queryFn: async () => {
      const pageSize = 100
      const first = await projectGroupApi.list({ page: 1, page_size: pageSize })
      const items = [...first.data]
      const pages = Math.min(Math.ceil(first.total / pageSize), 20)
      for (let p = 2; p <= pages; p++) {
        const next = await projectGroupApi.list({ page: p, page_size: pageSize })
        items.push(...next.data)
      }
      return items
    },
    staleTime: 30_000,
  })
}
