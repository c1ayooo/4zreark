import { useMutation, useQueryClient } from '@tanstack/react-query'
import { seedCollectionApi } from '@/api/seedCollection'
import type { SeedKind } from '@/api/projects'
import { useConfirm } from '@/components/common/confirm-provider'
import { useToast } from '@/components/ui/use-toast'

// 「收集」动作（POST /projects/:id/seeds/collect）：对 域名 / 公司(ICP) / 证书组织 种子排队做一轮 live 收集，
// 入既有串行队列、不发包。详情页有两个入口——头部主按钮「立即采集」（全部收集）与「采集目标」页签的
// 收集选中 / 全部收集——共用这一份实现，避免两个写入口分叉（SeedsPage 记过这个教训）。
// 其余类型（网段 / 代码仓库 / 应用 / 字典）后端会跳过，所以入队前按类型算一遍「可收集」。

export const COLLECTABLE_KINDS: SeedKind[] = ['domain', 'company', 'cert']

export function collectableSeeds<T extends { kind: SeedKind }>(seeds: T[] | undefined): T[] {
  return (seeds ?? []).filter((s) => COLLECTABLE_KINDS.includes(s.kind))
}

export function useCollectSeeds(projectId: number) {
  const queryClient = useQueryClient()
  const { toast } = useToast()
  const confirm = useConfirm()

  const mutation = useMutation({
    mutationFn: ({ ids, all }: { ids?: number[]; all?: boolean }) =>
      seedCollectionApi.collect(projectId, ids, all),
    onSuccess: (res) => {
      const d = res.data
      const skipped = d?.skipped ?? []
      toast({
        title: `已入队 ${d?.enqueued ?? 0} 个收集任务`,
        description: skipped.length
          ? `跳过 ${skipped.length} 个：${skipped.slice(0, 5).join('、')}${skipped.length > 5 ? ' …' : ''}`
          : undefined,
      })
      queryClient.invalidateQueries({ queryKey: ['project-seed-collect-jobs', projectId] })
      queryClient.invalidateQueries({ queryKey: ['collection-overview', projectId] })
    },
    onError: (e: Error) => toast({ title: '发起收集失败', description: e.message, variant: 'destructive' }),
  })

  /** 全部收集：先确认（串行慢速，入队后不能撤回） */
  const collectAll = async () => {
    const ok = await confirm({
      title: '收集全部种子？',
      description: '将对全部 域名 / 公司(ICP) / 证书组织 种子排队收集，串行慢速执行。',
      confirmText: '全部收集',
      cancelText: '取消',
    })
    if (!ok) return false
    mutation.mutate({ all: true })
    return true
  }

  return { mutation, collectSelected: (ids: number[]) => mutation.mutate({ ids }), collectAll }
}
