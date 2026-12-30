/**
 * 发现详情的「利用链」卡片：按 finding_id 反查仓级审计链路，展示
 * 节点序列（位置＋代码快照）与质疑者结论。挂在发现行展开区与提交详情。
 */
import { useQuery } from '@tanstack/react-query'
import { Collapse, Tag } from 'antd'
import { Link } from 'react-router-dom'
import { ExternalLink } from 'lucide-react'
import { sentinelApi } from '@/api/sentinel'
import {
  AuditConfirmationTag,
  AuditVerdictTag,
  AUDIT_NODE_KIND,
} from './auditShared'

export function FindingChainCard({ findingId }: { findingId: number }) {
  const chainsQ = useQuery({
    queryKey: ['sentinel', 'finding-audit-chains', findingId],
    queryFn: () => sentinelApi.findingAuditChains(findingId),
  })
  const chains = chainsQ.data?.items ?? []
  if (!chainsQ.isLoading && chains.length === 0) {
    return null // 非审计来源的发现没有链路：整卡隐藏，不打扰现有视图
  }

  return (
    <div className="rounded-lg border border-violet-200 bg-violet-50/40 p-3 dark:border-violet-900 dark:bg-violet-950/20">
      <div className="mb-2 text-sm font-semibold">审计利用链</div>
      <Collapse
        size="small"
        items={chains.map((c) => ({
          key: String(c.id),
          label: (
            <span className="flex flex-wrap items-center gap-2">
              <span className="font-mono text-xs">链路 #{c.id}</span>
              <AuditVerdictTag verdict={c.verdict} />
              <AuditConfirmationTag status={c.confirmation_status} />
              {c.vuln_title ? <span className="text-xs">{c.vuln_title}</span> : null}
            </span>
          ),
          children: (
            <div className="space-y-2">
              {(c.nodes ?? []).map((n, i) => {
                const kind = AUDIT_NODE_KIND[n.kind] ?? AUDIT_NODE_KIND.flow
                return (
                  <div key={i} className="rounded-lg border border-border bg-card p-2.5">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className={`rounded-full border px-1.5 py-0.5 text-[11px] font-medium ${kind.cls}`}>{kind.label}</span>
                      <span className="font-mono text-xs">
                        {n.path}:{n.line_start}
                        {n.line_end !== n.line_start ? `-${n.line_end}` : ''}
                      </span>
                      {n.symbol ? <span className="text-xs font-medium">{n.symbol}</span> : null}
                      <Link
                        to={`/sentinel/audit/${c.session_id}`}
                        className="ml-auto inline-flex items-center gap-1 text-[11px] text-primary hover:underline"
                      >
                        会话 #{c.session_id} <ExternalLink className="size-3" />
                      </Link>
                    </div>
                    {n.reason ? <div className="mt-1 text-xs text-muted-foreground">{n.reason}</div> : null}
                    {n.snippet ? (
                      <pre className="mt-1.5 max-h-48 overflow-auto rounded-md border border-border bg-[#0F1419] p-2.5 font-mono text-[11px] leading-5 text-slate-200">
                        {n.snippet}
                      </pre>
                    ) : null}
                  </div>
                )
              })}
              {c.review?.latest && typeof c.review.latest.reason === 'string' ? (
                <div className="rounded-lg border border-border bg-card p-2.5">
                  <div className="mb-1 flex items-center gap-2 text-xs font-medium">
                    质疑者结论
                    {typeof c.review.latest.confirmation === 'string' && (
                      <Tag bordered={false}>{c.review.latest.confirmation}</Tag>
                    )}
                  </div>
                  <pre className="max-h-56 overflow-auto whitespace-pre-wrap text-xs leading-5">{c.review.latest.reason}</pre>
                </div>
              ) : null}
              {c.vuln_detail ? (
                <details>
                  <summary className="cursor-pointer text-xs font-medium text-muted-foreground">分析详情</summary>
                  <pre className="mt-1.5 max-h-64 overflow-auto whitespace-pre-wrap text-xs leading-5">{c.vuln_detail}</pre>
                </details>
              ) : null}
            </div>
          ),
        }))}
      />
    </div>
  )
}
