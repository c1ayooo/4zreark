/**
 * 新建仓级审计会话弹窗（契约 sentinel-audit.md §3）。
 *
 * 只留操作：仓库 → 目标提交（最近 20 条选一个或手输 SHA）→ 模式（全量/增量）
 * → 是否跳过计划人工批准。预算走平台默认（接口已支持逐项覆盖，界面按需再放）。
 */
import { useEffect, useMemo, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Button, Form, Input, Modal, Select, Switch } from 'antd'
import { sentinelApi, type SentinelAuditCreatePayload, type SentinelRepo } from '@/api/sentinel'
import { useToast } from '@/components/ui/use-toast'

type Mode = 'full' | 'incremental'

export function NewAuditModal({
  open,
  onOpenChange,
  defaultRepoId,
  onCreated,
}: {
  open: boolean
  onOpenChange: (v: boolean) => void
  /** 从仓库页「发起审计」进入时预填 */
  defaultRepoId?: string
  onCreated: (sessionId: number) => void
}) {
  const { toast } = useToast()
  const qc = useQueryClient()
  const [repoId, setRepoId] = useState(defaultRepoId ?? '')
  const [sha, setSha] = useState('')
  const [mode, setMode] = useState<Mode>('full')
  const [baseSha, setBaseSha] = useState('')
  const [autoApprove, setAutoApprove] = useState(false)

  useEffect(() => {
    if (open && defaultRepoId) setRepoId(defaultRepoId)
  }, [open, defaultRepoId])

  const reposQ = useQuery({
    queryKey: ['sentinel-repos', 'audit-select'],
    queryFn: () => sentinelApi.repos(),
    enabled: open,
  })
  const repos: SentinelRepo[] = reposQ.data?.items ?? []

  const commitsQ = useQuery({
    queryKey: ['sentinel', 'commits', { repoId, auditPick: true }],
    queryFn: () => sentinelApi.commits({ repo_id: repoId, page: 1, size: 20 }),
    enabled: open && repoId !== '',
  })
  const commits = useMemo(() => commitsQ.data?.list ?? [], [commitsQ.data])

  useEffect(() => {
    // 切仓库后清空已选提交
    setSha('')
    setBaseSha('')
  }, [repoId])

  const create = useMutation({
    mutationFn: (body: SentinelAuditCreatePayload) => sentinelApi.createAuditSession(body),
    onSuccess: (sess) => {
      toast({ title: `审计会话 #${sess.id} 已创建，计划生成中` })
      qc.invalidateQueries({ queryKey: ['sentinel', 'audit-sessions'] })
      onOpenChange(false)
      onCreated(sess.id)
    },
    onError: (e: Error) => toast({ title: '创建失败', description: e.message, variant: 'destructive' }),
  })

  const commitOptions = useMemo(
    () =>
      commits.map((cm) => ({
        value: cm.sha,
        label: `${cm.sha.slice(0, 8)} ${cm.subject.slice(0, 40)}`,
      })),
    [commits],
  )

  const submit = () => {
    if (!repoId || !sha) {
      toast({ title: '请选择仓库与目标提交', variant: 'destructive' })
      return
    }
    if (mode === 'incremental' && !baseSha) {
      toast({ title: '增量审计需要基线提交', variant: 'destructive' })
      return
    }
    create.mutate({
      repo_id: repoId,
      sha,
      mode,
      base_sha: mode === 'incremental' ? baseSha : undefined,
      auto_approve: autoApprove,
    })
  }

  return (
    <Modal
      open={open}
      title="新建审计任务"
      onCancel={() => onOpenChange(false)}
      footer={[
        <Button key="cancel" onClick={() => onOpenChange(false)}>
          取消
        </Button>,
        <Button key="submit" type="primary" loading={create.isPending} onClick={submit}>
          创建
        </Button>,
      ]}
      width={520}
    >
      <Form layout="vertical" className="mt-2">
        <Form.Item label="仓库" required>
          <Select
            value={repoId || undefined}
            placeholder="选择监控仓库"
            onChange={(v) => setRepoId(v)}
            showSearch
            optionFilterProp="label"
            style={{ width: '100%' }}
            options={repos.map((r) => ({ value: r.id, label: r.full_name }))}
          />
        </Form.Item>
        <Form.Item label="目标提交" required extra="最近 20 条可选，也可直接粘贴完整 SHA">
          <Select
            value={commitOptions.some((o) => o.value === sha) ? sha : undefined}
            placeholder={repoId ? '选择提交' : '先选择仓库'}
            onChange={(v) => setSha(v)}
            showSearch
            optionFilterProp="label"
            style={{ width: '100%' }}
            options={commitOptions}
          />
          <Input
            value={sha}
            onChange={(e) => setSha(e.target.value.trim())}
            placeholder="或直接输入完整 SHA"
            className="mt-2 font-mono text-xs"
          />
        </Form.Item>
        <Form.Item label="模式">
          <Select
            value={mode}
            onChange={(v) => setMode(v)}
            style={{ width: '100%' }}
            options={[
              { value: 'full', label: '全量审计' },
              { value: 'incremental', label: '增量审计（按基线变更面聚焦）' },
            ]}
          />
        </Form.Item>
        {mode === 'incremental' && (
          <Form.Item label="基线提交（base_sha）" required>
            <Select
              value={baseSha || undefined}
              placeholder={repoId ? '选择基线（变更面的起点）' : '先选择仓库'}
              onChange={(v) => setBaseSha(v)}
              showSearch
              optionFilterProp="label"
              style={{ width: '100%' }}
              options={commitOptions.filter((o) => o.value !== sha)}
            />
          </Form.Item>
        )}
        <Form.Item label="跳过计划人工批准">
          <div className="flex items-center gap-2">
            <Switch checked={autoApprove} onChange={setAutoApprove} />
            <span className="text-xs text-muted-foreground">计划生成后直接开始审计（默认等待人工批准）</span>
          </div>
        </Form.Item>
      </Form>
    </Modal>
  )
}
