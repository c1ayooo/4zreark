/**
 * 审计计划面板（契约 sentinel-audit.md：计划可编辑、人工批准）。
 *
 * awaiting_approval 时可编辑（增删语言/类别、改优先级与描述），批准即按编辑后
 * 的计划展开单元；已批准/其它状态只读展示。计划 JSON 形态与后端 AuditPlan 一致：
 * {languages:[{language,level,risk_categories:[{category,level,...}]}]}
 */
import { useEffect, useMemo, useState } from 'react'
import { useMutation, useQueryClient } from '@tanstack/react-query'
import { Button, Input, InputNumber, Popconfirm, Table, Tag } from 'antd'
import type { ColumnsType } from 'antd/es/table'
import { Check, Trash2 } from 'lucide-react'
import { sentinelApi, type SentinelAuditSession } from '@/api/sentinel'
import { useToast } from '@/components/ui/use-toast'

type PlanRow = {
  id: string
  language: string
  languageLevel: number
  category: string
  level: number
  risk_description: string
  reasoning_basis: string
  path_scope: string
}

type PlanShape = {
  languages: Array<{
    language: string
    level: number
    risk_categories: Array<{
      category: string
      level: number
      risk_description: string
      reasoning_basis: string
      path_scope: string[]
    }>
  }>
}

function planToRows(plan: PlanShape): PlanRow[] {
  const rows: PlanRow[] = []
  for (const lang of plan.languages ?? []) {
    for (const cat of lang.risk_categories ?? []) {
      rows.push({
        id: `${lang.language}:${cat.category}:${rows.length}`,
        language: lang.language,
        languageLevel: lang.level ?? 50,
        category: cat.category,
        level: cat.level ?? 50,
        risk_description: cat.risk_description ?? '',
        reasoning_basis: cat.reasoning_basis ?? '',
        path_scope: (cat.path_scope ?? []).join(', '),
      })
    }
  }
  return rows
}

function rowsToPlan(rows: PlanRow[]): PlanShape {
  const byLang = new Map<string, { language: string; level: number; risk_categories: PlanShape['languages'][number]['risk_categories'] }>()
  for (const r of rows) {
    let lang = byLang.get(r.language)
    if (!lang) {
      lang = { language: r.language, level: r.languageLevel, risk_categories: [] }
      byLang.set(r.language, lang)
    }
    lang.risk_categories.push({
      category: r.category,
      level: r.level,
      risk_description: r.risk_description,
      reasoning_basis: r.reasoning_basis,
      path_scope: r.path_scope
        .split(',')
        .map((p) => p.trim())
        .filter(Boolean),
    })
  }
  return { languages: [...byLang.values()] }
}

export function PlanEditorPanel({ session }: { session: SentinelAuditSession }) {
  const { toast } = useToast()
  const qc = useQueryClient()
  const editable = session.status === 'awaiting_approval'
  const [rows, setRows] = useState<PlanRow[]>([])

  const plan = (session.plan ?? {}) as PlanShape
  useEffect(() => {
    setRows(planToRows(plan))
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [session.id, session.status, session.updated_at])

  const approve = useMutation({
    mutationFn: () => sentinelApi.approveAuditSession(session.id, rowsToPlan(rows)),
    onSuccess: () => {
      toast({ title: '计划已批准，审计开始' })
      qc.invalidateQueries({ queryKey: ['sentinel', 'audit-session', session.id] })
      qc.invalidateQueries({ queryKey: ['sentinel', 'audit-session-units', session.id] })
    },
    onError: (e: Error) => toast({ title: '批准失败', description: e.message, variant: 'destructive' }),
  })

  const updateRow = (id: string, patch: Partial<PlanRow>) =>
    setRows((prev) => prev.map((r) => (r.id === id ? { ...r, ...patch } : r)))
  const removeRow = (id: string) => setRows((prev) => prev.filter((r) => r.id !== id))

  const columns: ColumnsType<PlanRow> = useMemo(
    () => [
      {
        title: '语言',
        width: 110,
        render: (_, r) =>
          editable ? (
            <Input size="small" value={r.language} onChange={(e) => updateRow(r.id, { language: e.target.value })} />
          ) : (
            <span className="font-medium">{r.language}</span>
          ),
      },
      {
        title: '类别',
        width: 160,
        render: (_, r) =>
          editable ? (
            <Input size="small" value={r.category} onChange={(e) => updateRow(r.id, { category: e.target.value })} className="font-mono" />
          ) : (
            <Tag bordered={false} className="font-mono">{r.category}</Tag>
          ),
      },
      {
        title: '优先级',
        width: 90,
        render: (_, r) =>
          editable ? (
            <InputNumber size="small" min={1} max={100} value={r.level} onChange={(v) => updateRow(r.id, { level: Number(v ?? 50) })} />
          ) : (
            <span className="tabular-nums">{r.level}</span>
          ),
      },
      {
        title: '风险描述',
        render: (_, r) =>
          editable ? (
            <Input size="small" value={r.risk_description} onChange={(e) => updateRow(r.id, { risk_description: e.target.value })} />
          ) : (
            r.risk_description || '—'
          ),
      },
      {
        title: '路径范围',
        width: 180,
        render: (_, r) =>
          editable ? (
            <Input size="small" value={r.path_scope} placeholder="逗号分隔，空=全仓" onChange={(e) => updateRow(r.id, { path_scope: e.target.value })} className="font-mono" />
          ) : (
            <span className="font-mono text-xs">{r.path_scope || '全仓'}</span>
          ),
      },
      ...(editable
        ? [
            {
              title: '',
              width: 44,
              render: (_, r) => (
                <Popconfirm title="删除该类别？" onConfirm={() => removeRow(r.id)} okText="删除" cancelText="取消">
                  <Button size="small" type="text" danger icon={<Trash2 className="size-3.5" />} />
                </Popconfirm>
              ),
            } as ColumnsType<PlanRow>[number],
          ]
        : []),
    ],
    [editable],
  )

  return (
    <div className="space-y-2 rounded-xl border border-border bg-card p-3">
      <div className="flex items-center justify-between gap-2">
        <div>
          <div className="text-sm font-semibold">审计计划</div>
          <div className="text-xs text-muted-foreground">
            {editable ? '可直接编辑：增删类别、调优先级；批准后按此展开审计单元' : '计划已冻结（只读）'}
            {' · '}
            {rows.length} 个类别
          </div>
        </div>
        {editable && (
          <Button type="primary" size="small" icon={<Check className="size-4" />} loading={approve.isPending} onClick={() => approve.mutate()}>
            批准并开始
          </Button>
        )}
      </div>
      <Table<PlanRow>
        rowKey="id"
        size="small"
        columns={columns}
        dataSource={rows}
        pagination={false}
        scroll={{ x: 860 }}
      />
    </div>
  )
}
