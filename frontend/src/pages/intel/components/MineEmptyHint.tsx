import { Link } from 'react-router-dom'
import { useQuery } from '@tanstack/react-query'
import { Crosshair, Network, RefreshCw, ShieldQuestion } from 'lucide-react'
import { watchApi, type WatchMode } from '@/api/watch'
import { getErrorMessage } from '@/lib/errors'

// 「命中我方」空态说明（docs/UI-DESIGN.md §6.2）：预设筛选 ?mine=1 打开后列表为空时，
// 通用空态解释不了「为什么是空的」——命中我方有两个来源（① 关注词库 × 情报文本；
// ② 情报受影响组件 × 项目站点指纹），本组件读 GET /watch/match/status 把两个来源
// 各自的当前规模讲清楚，并给出去维护的出口。状态读取失败显示「状态读取失败」＋重试，
// 绝不回退成 0（§6.2：统计失败不能显示成 0）。本组件只在 mine 且列表非加载/错误态时挂载。

const MODE_LABELS: Record<WatchMode, string> = {
  builtin: '系统内置',
  custom: '仅用我的',
  both: '内置 + 我的',
}

/** 项目列表路由（components/layout/nav.ts「信息收集 → 项目」工作区落地页） */
const PROJECTS_PATH = '/projects'

export default function MineEmptyHint() {
  const status = useQuery({
    queryKey: ['watch', 'match-status'],
    queryFn: watchApi.matchStatus,
    // 本组件仅在「命中我方且列表为空」时挂载，挂载即需要这份数据
    enabled: true,
    staleTime: 30_000,
  })
  const st = status.data?.data

  return (
    <div className="mx-auto max-w-2xl rounded-ctl border border-dashed border-line bg-s1 px-6 py-10">
      <div className="text-center">
        <ShieldQuestion className="mx-auto h-5 w-5 text-ink-4" aria-hidden />
        <div className="mt-2 text-sm font-medium text-ink-1">还没有命中我方资产的情报</div>
        <p className="mt-1.5 text-xs leading-5 text-ink-4">
          「命中我方」有两个来源，任一命中即出现在这里：
        </p>
      </div>

      {status.isPending ? (
        <div className="mt-5 space-y-2.5" aria-hidden>
          <div className="h-12 animate-pulse rounded-card bg-s4 motion-reduce:animate-none" />
          <div className="h-12 animate-pulse rounded-card bg-s4 motion-reduce:animate-none" />
        </div>
      ) : status.isError || !st ? (
        <div className="mt-5 flex flex-wrap items-center justify-center gap-2 text-xs text-ink-4">
          状态读取失败：{getErrorMessage(status.error, '请稍后重试')}
          <button
            type="button"
            onClick={() => status.refetch()}
            className="inline-flex h-7 items-center gap-1.5 rounded-ctl border border-line bg-s1 px-2.5 text-ink-3 transition-colors hover:bg-s4"
          >
            <RefreshCw className="h-3.5 w-3.5" aria-hidden />
            重试
          </button>
        </div>
      ) : (
        <>
          <div className="mt-5 space-y-2.5">
            {/* ① 关注词库：生效词库规模；为 0 时词库级必然不命中，给出维护出口 */}
            <div className="flex flex-wrap items-center gap-x-2 gap-y-1 rounded-card border border-line bg-s2 px-3 py-2.5 text-xs leading-5">
              <span className="inline-flex shrink-0 items-center gap-1.5 font-semibold text-ink-2">
                <Crosshair className="h-3.5 w-3.5 text-ink-4" aria-hidden />
                ① 关注词库
              </span>
              {st.effective_words > 0 ? (
                <span className="tabular-nums text-ink-3">
                  生效 {st.effective_words} 词 · {st.effective_groups} 组
                </span>
              ) : (
                <>
                  <span className="text-warn-text">
                    当前没有生效的产品词（模式：{MODE_LABELS[st.mode]}），词库级不会命中
                  </span>
                  <Link to="/watch?tab=list" className="shrink-0 text-primary underline-offset-2 hover:underline">
                    去维护我方产品
                  </Link>
                </>
              )}
            </div>

            {/* ② 站点指纹：带指纹站点与产品规模；为 0 时指向信息收集 */}
            <div className="flex flex-wrap items-center gap-x-2 gap-y-1 rounded-card border border-line bg-s2 px-3 py-2.5 text-xs leading-5">
              <span className="inline-flex shrink-0 items-center gap-1.5 font-semibold text-ink-2">
                <Network className="h-3.5 w-3.5 text-ink-4" aria-hidden />
                ② 站点指纹
              </span>
              {st.sites_with_fingerprint > 0 ? (
                <span className="tabular-nums text-ink-3">
                  {st.sites_with_fingerprint} 个带指纹的站点 · {st.fingerprint_products} 个产品
                </span>
              ) : (
                <>
                  <span className="text-warn-text">
                    还没有带指纹的站点——资产来自「信息收集」里资产组种子的扫描结果
                  </span>
                  <Link to={PROJECTS_PATH} className="shrink-0 text-primary underline-offset-2 hover:underline">
                    去信息收集
                  </Link>
                </>
              )}
            </div>
          </div>

          <p className="mt-4 text-center text-xs leading-5 text-ink-5">
            资产级只关联值得处置的情报（库内共 {st.notable_intels} 条 KEV 或有 PoC
            的情报）。指纹相似 ≠ 漏洞存在，命中只产生事件，不自动建漏洞。
          </p>
        </>
      )}
    </div>
  )
}
