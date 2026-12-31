import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { DownloadCloud, RefreshCw, Save } from 'lucide-react'
import { Link } from 'react-router-dom'
import { Button, Card, InputNumber, Table, Tag, Tooltip } from 'antd'
import type { TableProps } from 'antd'

import { templateSyncApi, type TemplateSyncStatus } from '@/api/templateSync'
import { useAuthStore } from '@/store/auth'
import { useConfirm } from '@/components/common/confirm-provider'
import { useToast } from '@/components/ui/use-toast'
import { StatsCardGrid } from '@/components/common/StatsCardGrid'
import { formatDate } from '@/lib/utils'

// 模板仓页签（模板工坊，2026-12-30）：把后台不可见的模板仓同步暴露出来——
// 状态（commit/同步时间/间隔）＋各目录落地计数（fingers→指纹库、pocs 精选→PoC 库、
// nuclei 镜像高危带 CVE→PoC 库、dicts→学得字典）＋手动强制同步＋间隔热调。
// 同步本体在 master 进程（kernel source.Manager），30 分钟一拍默认、设置键热调。

interface LandingRow {
  key: string
  source: string
  target: string
  count: number
  cadence: string
}

export default function TemplateRepoPage() {
  const { toast } = useToast()
  const confirm = useConfirm()
  const queryClient = useQueryClient()
  const isAdmin = useAuthStore((s) => s.user?.role === 'admin')

  const query = useQuery({
    queryKey: ['template-sync-status'],
    queryFn: () => templateSyncApi.status(),
    refetchInterval: (q) => (q.state.data?.data?.sync?.running ? 3000 : 15000),
  })
  const st: TemplateSyncStatus | undefined = query.data?.data
  const sync = st?.sync
  const counts = st?.counts

  const invalidate = () => queryClient.invalidateQueries({ queryKey: ['template-sync-status'] })

  const trigger = useMutation({
    mutationFn: () => templateSyncApi.trigger(),
    onSuccess: () => {
      toast({ title: '同步已触发，进度看状态卡' })
      invalidate()
    },
    onError: (e: any) => toast({ title: '触发失败', description: e?.message, variant: 'destructive' }),
  })

  const saveInterval = useMutation({
    mutationFn: (minutes: number) => templateSyncApi.saveInterval(minutes),
    onSuccess: () => {
      toast({ title: '同步间隔已保存，下一拍生效' })
      invalidate()
    },
    onError: (e: any) => toast({ title: '保存失败', description: e?.message, variant: 'destructive' }),
  })

  const doTrigger = async () => {
    const ok = await confirm({
      title: '立即强制同步模板仓？',
      description:
        '忽略「远端 head 未变」短路整仓重拉并换树，随后自动落地：fingers→指纹库、精选 PoC→PoC 库、nuclei 镜像高危带 CVE→PoC 库、词表→学得字典。一趟可能需要数分钟。',
      confirmText: '同步',
    })
    if (ok) trigger.mutate()
  }

  const rows: LandingRow[] = [
    {
      key: 'fingers', source: 'fingers/', target: '指纹库（fingers-template 来源）',
      count: counts?.fingers_rules ?? 0, cadence: 'commit 变化自动入库',
    },
    {
      key: 'pocs', source: 'pocs/（精选库）', target: 'PoC 库 ＋ 情报载体（T3 权威）',
      count: counts?.pocs_curated ?? 0, cadence: 'commit 变化自动导入',
    },
    {
      key: 'mirror', source: 'nuclei/（官方镜像）', target: 'PoC 库（只导 critical/high 带 CVE）',
      count: counts?.pocs_mirror ?? 0, cadence: 'commit 变化自动导入',
    },
    {
      key: 'dicts', source: 'dicts/（dirscan + subdomain）', target: '学得字典（dirscan/subdomain-learned-*）',
      count: counts?.dicts_learned ?? 0, cadence: 'commit 变化自动回灌',
    },
  ]

  const columns: TableProps<LandingRow>['columns'] = [
    { title: '模板仓目录', dataIndex: 'source', render: (v: string) => <span className="font-mono text-sm">{v}</span> },
    { title: '自动落地到', dataIndex: 'target', render: (v: string) => <span className="text-sm">{v}</span> },
    {
      title: '已落地',
      dataIndex: 'count',
      width: 110,
      align: 'right',
      render: (v: number) => <span className="font-mono text-sm tabular-nums">{(v ?? 0).toLocaleString()}</span>,
    },
    { title: '节奏', dataIndex: 'cadence', width: 180, render: (v: string) => <span className="text-xs text-muted-foreground">{v}</span> },
  ]

  return (
    <div className="space-y-5">
      <StatsCardGrid
        loading={query.isLoading}
        items={[
          { label: '精选 PoC', value: counts?.pocs_curated ?? 0, tone: 'text-sky-600' },
          { label: '镜像 PoC（高危带 CVE）', value: counts?.pocs_mirror ?? 0, tone: 'text-indigo-600' },
          { label: '指纹规则（模板仓）', value: counts?.fingers_rules ?? 0, tone: 'text-emerald-600' },
          { label: '学得字典', value: counts?.dicts_learned ?? 0, tone: 'text-amber-600' },
        ]}
      />

      <Card
        title={
          <span className="flex items-center gap-2 text-sm font-medium">
            <DownloadCloud className="h-4 w-4" /> 同步状态
          </span>
        }
        extra={
          <div className="flex items-center gap-2">
            <Link to="/pocs">
              <Button size="small">查看 POC 库</Button>
            </Link>
            {isAdmin && (
              <Button size="small" type="primary" loading={trigger.isPending} onClick={doTrigger}>
                立即同步
              </Button>
            )}
          </div>
        }
        styles={{ body: { paddingTop: 12 } }}
      >
        {!st?.available ? (
          <p className="py-4 text-center text-sm text-muted-foreground">
            本进程没有模板仓同步（仅 master/all 角色装配）
          </p>
        ) : (
          <div className="space-y-3">
            <div className="flex flex-wrap items-center gap-x-6 gap-y-2 text-sm">
              <span className="flex items-center gap-2">
                {sync?.running ? (
                  <Tag color="processing">同步中{sync?.phase ? ` · ${sync.phase}` : ''}</Tag>
                ) : sync?.state_error ? (
                  <Tag color="warning">上次同步失败</Tag>
                ) : (
                  <Tag color="success">最近同步正常</Tag>
                )}
              </span>
              <span className="text-muted-foreground">
                仓库 <span className="font-mono">{sync?.repo}</span> · 分支{' '}
                <span className="font-mono">{sync?.ref}</span>
              </span>
              <span className="text-muted-foreground">
                当前生效 commit{' '}
                <span className="font-mono">{sync?.commit ? sync.commit.slice(0, 10) : '—（从未同步成功）'}</span>
              </span>
            </div>
            <div className="flex flex-wrap items-center gap-x-6 gap-y-2 text-sm">
              <span className="text-muted-foreground">
                上次成功同步{' '}
                <span className="text-foreground">
                  {sync?.synced_at && !sync.synced_at.startsWith('0001') ? formatDate(sync.synced_at) : '—'}
                </span>
              </span>
              <span className="text-muted-foreground">
                上次远端检查 <span className="text-foreground">{sync?.last_check_at ? formatDate(sync.last_check_at) : '—'}</span>
              </span>
            </div>
            {sync?.state_error && (
              <div className="rounded-md bg-amber-500/10 px-3 py-2 text-sm text-amber-700 dark:text-amber-300">
                <div className="flex items-start gap-2">
                  <Tooltip title="失败不会清空已落地的模板；系统会在后续拍自动重试并退避">
                    <span className="font-medium">上次同步失败：{sync.state_error}</span>
                  </Tooltip>
                </div>
                <p className="mt-1 text-xs opacity-90">
                  {sync.commit
                    ? `当前仍使用上次（${sync.synced_at ? formatDate(sync.synced_at) : '较早'}）成功的版本 ${sync.commit.slice(0, 10)}，已落地的模板与指纹不受影响。`
                    : '尚无成功同步的版本，模板库与指纹库还没有来自模板仓的内容。请管理员检查仓库地址、访问凭据或网络后重试。'}
                  {(sync.consecutive_failures ?? 0) > 0
                    ? ` 已连续失败 ${sync.consecutive_failures} 趟，自动检查会按失败次数退避。`
                    : ''}
                </p>
              </div>
            )}
            {isAdmin && (
              <div className="flex items-center gap-2 border-t pt-3">
                <span className="text-sm text-muted-foreground">自动检查间隔（分钟）</span>
                <IntervalInput
                  initial={sync?.interval_minutes ?? 30}
                  saving={saveInterval.isPending}
                  onSave={(v) => saveInterval.mutate(v)}
                />
                <span className="text-xs text-muted-foreground">5–1440；改后下一拍生效，无需重启</span>
              </div>
            )}
          </div>
        )}
      </Card>

      <div className="flex items-center justify-between">
        <h2 className="text-base font-semibold">自动落地</h2>
        <Button size="small" onClick={() => invalidate()}>
          <RefreshCw className="mr-2 h-4 w-4" /> 刷新
        </Button>
      </div>
      <div className="overflow-hidden rounded-lg border">
        <Table<LandingRow>
          columns={columns}
          dataSource={rows}
          rowKey="key"
          loading={query.isLoading}
          pagination={false}
          size="small"
        />
      </div>
    </div>
  )
}

// 间隔行内编辑：草稿态＋保存（admin 档）。初始值来自服务端，保存后随 invalidate 回显。
function IntervalInput({
  initial,
  saving,
  onSave,
}: {
  initial: number
  saving: boolean
  onSave: (v: number) => void
}) {
  return (
    <span className="flex items-center gap-2">
      <InputNumber
        size="small"
        min={5}
        max={1440}
        defaultValue={initial}
        style={{ width: 90 }}
        onChange={() => undefined}
        onKeyDown={(e) => {
          if (e.key === 'Enter') {
            const v = Number((e.target as HTMLInputElement).value)
            if (v >= 5 && v <= 1440) onSave(v)
          }
        }}
        onBlur={(e) => {
          const v = Number(e.target.value)
          if (v >= 5 && v <= 1440 && v !== initial) onSave(v)
        }}
        aria-label="同步间隔分钟"
      />
      {saving && <Save className="h-3.5 w-3.5 animate-pulse text-muted-foreground" />}
    </span>
  )
}
