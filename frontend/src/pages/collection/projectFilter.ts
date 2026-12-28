import { useQuery } from '@tanstack/react-query'
import { useCallback, useMemo } from 'react'
import { useSearchParams } from 'react-router-dom'

import { projectApi, type Project } from '@/api/projects'
import { useCollectionStore } from '@/store/collection'

// 采集目标页各页签共用的「资产组」筛选（UI-DESIGN §6.24）。值以 URL 的 ?project_id= 为准
// （刷新与分享后还原），改动写回 URL 并保留 ?tab= 等其余参数——不要整体替换 searchParams，
// 那会把别的页签的筛选一起冲掉（原 EnterprisePage 的 setTab 就是这么丢 ?project_id= 的）。
// 用户主动改动时顺手记进「最近访问的资产组」：企业页签进入时拿它当默认值，不再落到空白。

/** 「全部资产组」的筛选值（写进 URL 时用 0，与各列表接口的 project_id=0 口径一致） */
export const ALL_PROJECTS = '0'

/** 资产组清单；与站内其他页共用 ['asset-projects'] 缓存 */
export function useProjects() {
  const query = useQuery({ queryKey: ['asset-projects'], queryFn: () => projectApi.list() })
  const projects: Project[] = useMemo(() => query.data?.data ?? [], [query.data])
  const nameOf = useCallback((id: number) => projects.find((p) => p.id === id)?.name ?? `#${id}`, [projects])
  return { ...query, projects, nameOf }
}

/** 更新 URL query：值为 null / '' 即删除该键；replace 不留历史记录（筛选不是导航） */
export function usePatchParams() {
  const [, setSearchParams] = useSearchParams()
  return useCallback(
    (patch: Record<string, string | null>) => {
      setSearchParams(
        (prev) => {
          const next = new URLSearchParams(prev)
          for (const [k, v] of Object.entries(patch)) {
            if (v == null || v === '') next.delete(k)
            else next.set(k, v)
          }
          return next
        },
        { replace: true }
      )
    },
    [setSearchParams]
  )
}

/**
 * 当前页签的资产组筛选。defaultId 是 URL 没带 ?project_id= 时的取值（各页签自定：合并表默认
 * 「全部资产组」，企业页签默认「最近访问或第一个资产组」）。
 */
export function useProjectFilter(defaultId: string) {
  const patch = usePatchParams()
  const [searchParams] = useSearchParams()
  const setLastProjectId = useCollectionStore((s) => s.setLastProjectId)
  const raw = searchParams.get('project_id')
  const projectId = raw ?? defaultId

  const setProjectId = useCallback(
    (next: string) => {
      setLastProjectId(Number(next))
      // 筛选一变就回第一页，否则会停在一个新筛选下不存在的页码上
      patch({ project_id: next, page: null })
    },
    [patch, setLastProjectId]
  )

  return useMemo(() => ({ projectId, setProjectId }), [projectId, setProjectId])
}

/**
 * 企业页签的默认资产组（UI-DESIGN §6.24「企业页签不空白」）：
 * ?project_id= 深链优先；否则最近访问的资产组（已删除的组不算，「全部资产组」也不算——它不是资产组，
 * 落到第一个）；都没有则第一个资产组；一个资产组都没有时退回「全部资产组」。清单未回来前返回
 * undefined——调用方据此先不发请求，避免「先按全部查一遍、清单回来再按第一个组查一遍」的两次请求。
 */
export function resolveEnterpriseProject(
  raw: string | null,
  remembered: number | null,
  projects: Project[],
  projectsLoaded: boolean
): string | undefined {
  if (raw !== null) return raw
  // 记忆是具体的某个组才能在清单回来前直接用；0（全部）或没记忆都要等清单定第一个组
  if (!projectsLoaded) return remembered ? String(remembered) : undefined
  if (projects.length === 0) return ALL_PROJECTS
  if (remembered && projects.some((p) => p.id === remembered)) return String(remembered)
  return String(projects[0].id)
}
