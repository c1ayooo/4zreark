import { useMutation, useQueryClient } from '@tanstack/react-query'

import { seedCollectionApi } from '@/api/seedCollection'
import { seedsApi } from '@/api/seeds'
import { useToast } from '@/components/ui/use-toast'
import { getErrorMessage } from '@/lib/errors'

// 种子写操作（UI-DESIGN §6.24）：采集目标页合并表用这一份实现（资产组详情「采集目标」页签的收集另有
// 页面私有的 pages/projects/detail/useCollectSeeds.ts，两条泳道各写一份、合并时原样保留）。
// 原 SeedsPage.tsx 记过的教训：同一件事两个写入口，校验、提示和权限判断必然逐渐分叉——
// 所以 删除 / 启停 / 收集 三个 mutation 连同提示文案、缓存失效都收在这里，页面只负责调用与
// 弹确认框（确认框文案各处一致，危险动作由调用方先过 useConfirm）。
//
// 批量入参是 id 数组而不是单个 id：合并表有勾选批量（详情页「采集目标」页签的「收集选中」也按 id 数组
// 调同一接口，只是各自实现）。
// 收集要带 project_id——POST /projects/:id/seeds/collect 按资产组入队，「全部资产组」视图下
// 勾选的种子可能跨组，这里按组拆成多次调用，页面不用关心。

/** 种子写后要刷新的缓存前缀：合并表 ＋ 各处按资产组拉的种子列表 / 计划 */
function invalidateSeeds(queryClient: QueryClient) {
  for (const key of [
    ['collection-targets'],
    ['project-seeds'],
    ['project-seed-domain-counts'],
    ['project-plans'],
    ['seeds'],
  ]) {
    queryClient.invalidateQueries({ queryKey: key })
  }
}

type QueryClient = ReturnType<typeof useQueryClient>

/** 有 live 收集路径的种子种类（与 service/seed_collection_service.go liveCapableKinds 一致）；
    cidr / repo / app / dict 后端本就跳过，前端直接不给「采集」按钮 */
const COLLECTIBLE_KINDS = new Set(['domain', 'company', 'cert'])

/** 这种类的种子有没有收集路径（合并表按它决定「采集」按钮显不显示） */
export function seedCollectibleKind(kind: string): boolean {
  return COLLECTIBLE_KINDS.has(kind)
}

export interface SeedLike {
  id: number
  kind: string
  status?: string
  enabled?: boolean
  project_id: number
}

/** 这条种子能不能发起收集：种类有收集路径，且处于启用状态（停用的后端会跳过并提示「已禁用」） */
export function seedCollectible(seed: SeedLike): boolean {
  const enabled = seed.enabled ?? seed.status === 'enabled'
  return seedCollectibleKind(seed.kind) && enabled
}

export function useSeedDelete() {
  const { toast } = useToast()
  const queryClient = useQueryClient()
  return useMutation({
    mutationFn: (ids: number[]) => Promise.all(ids.map((id) => seedsApi.remove(id))),
    onSuccess: (_res, ids) => {
      toast({
        title: ids.length === 1 ? '种子已删除，关联计划一并移除' : `已删除 ${ids.length} 个种子，关联计划一并移除`,
      })
    },
    onError: (e) =>
      toast({ title: '删除种子失败', description: getErrorMessage(e, '未知错误'), variant: 'destructive' }),
    // 批量删除可能部分成功：无论成败都刷一遍列表，让已删掉的行消失
    onSettled: () => invalidateSeeds(queryClient),
  })
}

export function useSeedSetEnabled() {
  const { toast } = useToast()
  const queryClient = useQueryClient()
  return useMutation({
    mutationFn: ({ ids, enabled }: { ids: number[]; enabled: boolean }) =>
      Promise.all(ids.map((id) => seedsApi.setEnabled(id, enabled))),
    onSuccess: (_res, { ids, enabled }) => {
      toast({
        title: ids.length === 1 ? (enabled ? '已启用' : '已停用') : `已${enabled ? '启用' : '停用'} ${ids.length} 个种子`,
      })
    },
    onError: (e, { enabled }) =>
      toast({
        title: enabled ? '启用失败' : '停用失败',
        description: getErrorMessage(e, '未知错误'),
        variant: 'destructive',
      }),
    onSettled: () => invalidateSeeds(queryClient),
  })
}

export function useSeedCollect() {
  const { toast } = useToast()
  const queryClient = useQueryClient()
  return useMutation({
    mutationFn: (seeds: SeedLike[]) => {
      // 按资产组分桶后逐组入队；同一组内一次调用
      const byProject = new Map<number, number[]>()
      for (const s of seeds) {
        const bucket = byProject.get(s.project_id) ?? []
        bucket.push(s.id)
        byProject.set(s.project_id, bucket)
      }
      return Promise.all(
        [...byProject.entries()].map(([projectId, ids]) => seedCollectionApi.collect(projectId, ids))
      )
    },
    onSuccess: (results) => {
      const skipped = results.flatMap((r) => r.data?.skipped ?? [])
      const enqueued = results.reduce((sum, r) => sum + (r.data?.enqueued ?? 0), 0)
      toast({
        title: `已入队 ${enqueued} 个收集任务`,
        description: skipped.length
          ? `跳过 ${skipped.length} 个：${skipped.slice(0, 5).join('、')}${skipped.length > 5 ? ' …' : ''}`
          : undefined,
      })
      queryClient.invalidateQueries({ queryKey: ['project-seed-collect-jobs'] })
      queryClient.invalidateQueries({ queryKey: ['project-cruise-status'] })
    },
    onError: (e) =>
      toast({ title: '发起收集失败', description: getErrorMessage(e, '未知错误'), variant: 'destructive' }),
  })
}
