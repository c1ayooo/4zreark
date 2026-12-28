import { useEffect, useMemo, useState } from 'react'
import { keepPreviousData, useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useNavigate } from 'react-router-dom'
import { AlertTriangle, RefreshCw } from 'lucide-react'
import { Button, Input, Modal, Select, Steps, Switch, Table, Tag } from 'antd'
import type { TableProps } from 'antd'

import { enterpriseApi, type EnterpriseCandidate } from '@/api/enterprise'
import { projectApi } from '@/api/projects'
import ErrorPanel from '@/components/common/ErrorPanel'
import { useToast } from '@/components/ui/use-toast'
import { useProjectGroups } from '@/pages/projects/useProjectGroups'
import { formatDate } from '@/lib/utils'

// 企业测绘向导（UI-DESIGN §6.16；POST /api/enterprise/wizard，service/enterprise_wizard.go）：
// 勾选候选域名 → 建组表单 → 一键建成「资产组 + domain 种子」，可选挂集团、可选立即首扫。
// 与「转种子」通道的区别：那条通道把域名转进候选所在的源项目；本向导种子落在新资产组。
// 纪律：只消费已采集的候选线索（深度采集 / 备案扩展的产物），弹窗内不发起新的测绘查询、
// 不探测目标域名；首扫是显式开关，默认关（"只做线索，不触发扫描"口径不变）。

// 单次向导候选上限：与后端 wizardCandidateLimit 同值，超出由后端 400 拒绝
const WIZARD_CANDIDATE_LIMIT = 200

// 首扫任务类型下拉：与后端白名单（service/enterprise_wizard.go wizardAllowedTaskTypes）
// 对齐；service_detect 是 service_identify 的历史别名，下拉只出规范值。
// 文案与任务域 taskMeta.ts 的 TASK_TYPE_LABELS 一致。
const FIRST_SCAN_TYPES: { value: string; label: string }[] = [
  { value: 'collection', label: '信息收集（预设，漏洞模块关）' },
  { value: 'asset_discovery', label: '资产发现' },
  { value: 'subdomain', label: '子域名扫描' },
  { value: 'port_scan', label: '端口扫描' },
  { value: 'fingerprint', label: '指纹识别' },
  { value: 'crawler', label: '爬虫扫描' },
  { value: 'dir_scan', label: '目录扫描' },
  { value: 'takeover', label: '子域名接管' },
  { value: 'service_identify', label: '服务识别' },
  { value: 'exposure_scan', label: '暴露面探测' },
  { value: 'clue_hunt', label: '存量线索' },
]

export default function EnterpriseWizard({ open, onClose }: { open: boolean; onClose: () => void }) {
  const { toast } = useToast()
  const queryClient = useQueryClient()
  const navigate = useNavigate()

  const [step, setStep] = useState<0 | 1>(0)
  const [projectId, setProjectId] = useState('0')
  const [keyword, setKeyword] = useState('')
  const [selected, setSelected] = useState<EnterpriseCandidate[]>([])
  const [name, setName] = useState('')
  const [groupId, setGroupId] = useState<number>(0)
  const [firstScan, setFirstScan] = useState(false)
  const [taskType, setTaskType] = useState('collection')

  // 每次打开都是新的一轮（候选、勾选与表单不跨轮保留）
  useEffect(() => {
    if (open) {
      setStep(0)
      setProjectId('0')
      setKeyword('')
      setSelected([])
      setName('')
      setGroupId(0)
      setFirstScan(false)
      setTaskType('collection')
    }
  }, [open])

  const projects = useQuery({
    queryKey: ['asset-projects'],
    queryFn: () => projectApi.list(),
    enabled: open,
  })
  // 候选只拉 status=candidate：向导消费的是待确认候选，已导入/已忽略不可再选
  const candidates = useQuery({
    queryKey: ['enterprise-candidates', projectId, 'candidate'],
    queryFn: () =>
      enterpriseApi.candidates(
        Number(projectId) || undefined,
        'candidate',
        WIZARD_CANDIDATE_LIMIT
      ),
    enabled: open,
    placeholderData: keepPreviousData,
  })
  const groups = useProjectGroups({ enabled: open })

  // 搜索走客户端过滤：候选接口无 q 参数，200 条上限内内存过滤足够
  const filtered = useMemo(() => {
    const items = candidates.data?.data?.items ?? []
    const kw = keyword.trim().toLowerCase()
    if (!kw) return items
    return items.filter(
      (c) =>
        c.value.toLowerCase().includes(kw) || (c.entity_name ?? '').toLowerCase().includes(kw)
    )
  }, [candidates.data, keyword])

  const projectName = (id: string) =>
    projects.data?.data?.find((p) => p.id === Number(id))?.name ?? `#${id}`

  const gotoCreate = () => {
    if (selected.length === 0) return
    // 名称默认取企业名：候选的归属企业为空时回退到域名本身
    if (!name.trim()) {
      const first = selected[0]
      setName(first.entity_name || first.value)
    }
    setStep(1)
  }

  const submit = useMutation({
    mutationFn: () => {
      const ids = selected.map((c) => Number(c.id))
      if (ids.length === 0) throw new Error('先勾选候选域名')
      if (!name.trim()) throw new Error('资产组名称必填')
      return enterpriseApi.wizard({
        name: name.trim(),
        candidate_ids: ids,
        group_id: groupId > 0 ? groupId : undefined,
        // 首扫默认不发：显式开启才带 first_scan（后端缺省 = 不建任务）
        first_scan: firstScan
          ? { enabled: true, task_type: taskType || undefined }
          : undefined,
      })
    },
    onSuccess: (res) => {
      const r = res.data
      // 部分失败不回滚：资产组与种子已落地，挂集团/首扫的失败如实带进提示
      const notes: string[] = []
      if (r.group_error) notes.push(`挂集团失败：${r.group_error}`)
      if (r.task_error) notes.push(`首扫未创建：${r.task_error}`)
      toast({
        title: `资产组「${r.project.name}」已创建`,
        description:
          `种子 ${r.seeds_created} 条 · 跳过 ${r.seeds_skipped} 条` +
          (notes.length ? `；${notes.join('；')}` : ''),
        variant: notes.length ? 'destructive' : 'default',
      })
      // 新资产组影响项目/集团列表；候选已置 imported，候选池一并失效
      queryClient.invalidateQueries({ queryKey: ['enterprise-candidates'] })
      queryClient.invalidateQueries({ queryKey: ['asset-projects'] })
      queryClient.invalidateQueries({ queryKey: ['projects'] })
      queryClient.invalidateQueries({ queryKey: ['project-groups'] })
      onClose()
      navigate(`/projects/${r.project.id}`)
    },
    onError: (e: any) =>
      toast({ title: '创建失败', description: e?.message, variant: 'destructive' }),
  })

  const columns: TableProps<EnterpriseCandidate>['columns'] = [
    {
      title: '域名',
      dataIndex: 'value',
      render: (_, c) => <span className="font-mono text-xs">{c.value}</span>,
    },
    {
      title: '归属企业',
      dataIndex: 'entity_name',
      width: 170,
      render: (_, c) => <span className="text-xs">{c.entity_name || '—'}</span>,
    },
    {
      title: '证据',
      dataIndex: 'evidence',
      width: 150,
      ellipsis: true,
      render: (_, c) => (
        <span className="text-xs text-muted-foreground" title={c.evidence}>
          {c.evidence || '—'}
        </span>
      ),
    },
    {
      title: '来源资产组',
      dataIndex: 'project_id',
      width: 120,
      render: (_, c) => <span className="text-xs">{projectName(c.project_id)}</span>,
    },
    {
      title: '发现时间',
      dataIndex: 'created_at',
      width: 110,
      render: (_, c) => (
        <span className="text-xs text-muted-foreground">{formatDate(c.created_at)}</span>
      ),
    },
  ]

  return (
    <Modal
      open={open}
      onCancel={onClose}
      title="测绘向导"
      width={760}
      footer={
        <div className="flex items-center justify-between gap-2">
          <span className="text-sm text-muted-foreground">
            已选 {selected.length} / {WIZARD_CANDIDATE_LIMIT} 条
          </span>
          <div className="flex gap-2">
            <Button onClick={onClose}>取消</Button>
            {step === 0 ? (
              <Button type="primary" disabled={selected.length === 0} onClick={gotoCreate}>
                下一步
              </Button>
            ) : (
              <>
                <Button onClick={() => setStep(0)}>上一步</Button>
                <Button
                  type="primary"
                  loading={submit.isPending}
                  disabled={!name.trim() || selected.length === 0}
                  onClick={() => submit.mutate()}
                >
                  创建资产组
                </Button>
              </>
            )}
          </div>
        </div>
      }
    >
      <Steps
        size="small"
        current={step}
        className="mb-4"
        items={[{ title: '勾选候选域名' }, { title: '建组' }]}
      />

      {step === 0 ? (
        <div className="space-y-3">
          <p className="text-sm text-muted-foreground">
            从候选池勾选域名（深度采集 / 备案扩展的产物），下一步一键建成资产组；种子落在新资产组，候选置「已导入」防重复消费。
          </p>
          <div className="flex flex-wrap items-center gap-2">
            <Select
              className="w-44"
              value={projectId}
              onChange={(v) => {
                setProjectId(v)
                setSelected([])
              }}
              options={[
                { value: '0', label: '全部资产组' },
                ...(projects.data?.data ?? []).map((p) => ({
                  value: String(p.id),
                  label: p.name,
                })),
              ]}
            />
            <Input
              className="w-56"
              placeholder="搜索域名 / 归属企业"
              value={keyword}
              onChange={(e) => setKeyword(e.target.value)}
              allowClear
            />
            <span className="ml-auto text-sm text-muted-foreground">{filtered.length} 条</span>
          </div>

          {candidates.isError && (
            <ErrorPanel error={candidates.error} onRetry={() => candidates.refetch()} />
          )}
          <Table<EnterpriseCandidate>
            columns={columns}
            dataSource={filtered}
            rowKey="id"
            size="small"
            loading={candidates.isLoading}
            locale={{
              emptyText: (
                <div className="py-6 text-center text-muted-foreground">
                  还没有可转的候选域名（深度采集或备案扩展完成后出现在这里）
                </div>
              ),
            }}
            pagination={filtered.length > 10 ? { pageSize: 10, showSizeChanger: false } : false}
            rowSelection={{
              selectedRowKeys: selected.map((c) => c.id),
              onChange: (keys) => {
                // 以全量候选为准（含被搜索暂时隐藏的行），保住跨筛选的勾选
                const keySet = new Set(keys as string[])
                setSelected((candidates.data?.data?.items ?? []).filter((c) => keySet.has(c.id)))
              },
            }}
          />
        </div>
      ) : (
        <div className="space-y-4">
          <div className="space-y-1">
            <label className="text-sm font-medium">资产组名称</label>
            <Input
              value={name}
              maxLength={120}
              placeholder="默认取企业名，可改"
              onChange={(e) => setName(e.target.value)}
            />
            <p className="text-xs text-muted-foreground">
              域名将以 domain 种子写入该资产组；同名资产组会被拒绝（可在资产组页直接追加种子）。
            </p>
          </div>

          <div className="space-y-1">
            <label className="text-sm font-medium">归属集团（可选）</label>
            {groups.isError ? (
              <div className="flex items-center gap-2 text-sm text-muted-foreground">
                <AlertTriangle className="text-destructive size-4" />
                集团列表加载失败
                <Button size="small" onClick={() => groups.refetch()}>
                  <RefreshCw className="mr-1 size-3.5" /> 重试
                </Button>
              </div>
            ) : (
              <Select
                className="w-full"
                value={groupId}
                loading={groups.isLoading}
                onChange={(v) => setGroupId(v)}
                options={[
                  { value: 0, label: '未归集' },
                  ...(groups.data ?? []).map((g) => ({
                    value: g.id,
                    label: g.project_count > 0 ? `${g.name}（${g.project_count}）` : g.name,
                  })),
                ]}
                notFoundContent="还没有集团，可先留空，稍后在资产组页改派"
              />
            )}
            <p className="text-xs text-muted-foreground">集团只做归集与汇总，不改变资产组权限。</p>
          </div>

          <div className="space-y-1">
            <div className="flex items-center gap-2">
              <Switch checked={firstScan} onChange={(v) => setFirstScan(v)} />
              <span className="text-sm font-medium">创建后立即首扫</span>
              {!firstScan && <Tag className="text-xs">默认只建组落线索</Tag>}
            </div>
            {firstScan && (
              <Select
                className="w-full"
                value={taskType}
                onChange={(v) => setTaskType(v)}
                options={FIRST_SCAN_TYPES}
              />
            )}
            <p className="text-xs text-muted-foreground">
              {firstScan
                ? '首扫按所选类型在资产组范围内执行（信息收集侧预设，漏洞模块默认关闭）。'
                : '不触发任何扫描；之后可在任务页对资产组手动建任务。'}
            </p>
          </div>

          <div className="rounded-md border bg-muted/30 p-3 text-sm">
            <span className="text-muted-foreground">
              将创建资产组「{name.trim() || '（未命名）'}」，写入{' '}
              <span className="font-medium text-foreground">{selected.length}</span> 条域名种子
              {groupId > 0
                ? `，归集到「${groups.data?.find((g) => g.id === groupId)?.name ?? groupId}」`
                : ''}
              {firstScan ? `，并按「${FIRST_SCAN_TYPES.find((t) => t.value === taskType)?.label ?? taskType}」首扫` : '，不触发扫描'}
              。
            </span>
          </div>
        </div>
      )}
    </Modal>
  )
}
