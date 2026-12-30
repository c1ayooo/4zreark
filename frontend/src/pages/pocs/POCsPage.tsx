import { useEffect, useState, useRef } from 'react'
import {keepPreviousData, useQuery, useMutation, useQueryClient} from '@tanstack/react-query'
import { pocApi, POC } from '@/api/pocs'
import { Button, Dropdown, Input, Modal, Select, Switch, Table, Tag } from 'antd'
import type { TableProps } from 'antd'
import { useConfirm } from '@/components/common/confirm-provider'
import EmptyState from '@/components/common/EmptyState'
import ErrorPanel from '@/components/common/ErrorPanel'
import { useToast } from '@/components/ui/use-toast'
import { cn, formatDate, getSeverityColor } from '@/lib/utils'
import { Search, Plus, Eye, Upload, RefreshCw, Trash2, FileArchive, FileText, ChevronDown, Play, PenLine } from 'lucide-react'
import { useDebouncedValue } from '@/hooks/useDebouncedValue'
import { statusTagClass } from '@/components/ui/StatusTag'
import { ROLE_OPS } from '@/components/layout/nav'
import { useAuthStore } from '@/store/auth'
import { getErrorMessage } from '@/lib/errors'
import TemplateEditorModal, { emptyTemplate, type TemplateEditorInitial } from './components/TemplateEditorModal'
import DebugPanelModal from './components/DebugPanelModal'
import { pocHasRestrictedProtocols } from './restricted'

// shadcn Badge variant → antd Tag 的主题配色（沿用原 CSS 变量，保持视觉不变）
const badgeCls = statusTagClass
export default function POCsPage() {
  const confirm = useConfirm()
  const { toast } = useToast()
  const queryClient = useQueryClient()
  const fileInputRef = useRef<HTMLInputElement>(null)
  const zipInputRef = useRef<HTMLInputElement>(null)
  // 在线调试是真实探测（§6.18），入口只对 operator+ 展示
  const canDebug = ROLE_OPS.includes(useAuthStore((s) => s.user?.role ?? 'viewer'))
  const [search, setSearch] = useState('')
  const debouncedSearch = useDebouncedValue(search)
  useEffect(() => { setPage(1) }, [debouncedSearch])
  const [origin, setOrigin] = useState('')
  useEffect(() => { setPage(1) }, [origin])
  const [page, setPage] = useState(1)
  const [selectedPOC, setSelectedPOC] = useState<POC | null>(null)
  const [debugPOC, setDebugPOC] = useState<POC | null>(null)
  const [editorOpen, setEditorOpen] = useState(false)
  const [editingPOC, setEditingPOC] = useState<POC | null>(null)
  const [editorInitial, setEditorInitial] = useState<TemplateEditorInitial>(emptyTemplate)
  const [isImporting, setIsImporting] = useState(false)
  // ZIP 导入的逐文件失败原因（含受限协议拦截明细，§6.18 poison 提示条）
  const [importErrors, setImportErrors] = useState<string[] | null>(null)
  const [selectedIds, setSelectedIds] = useState<string[]>([])

  const { data, isLoading, isError, error, refetch } = useQuery({
    queryKey: ['pocs', page, debouncedSearch, origin],
    // 切筛选/翻页时保留上一份数据渲染，列表不塌陷（消除点击闪烁）
    placeholderData: keepPreviousData,
    queryFn: () =>
      pocApi.list({
        page,
        pageSize: 10,
        search: debouncedSearch,
        origin: origin || undefined,
      }),
  })

  const toggleMutation = useMutation({
    mutationFn: ({ id, enabled }: { id: string; enabled: boolean }) =>
      pocApi.toggleEnabled(id, enabled),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['pocs'] })
    },
    onError: () => {
      toast({ title: '切换状态失败', variant: 'destructive' })
    },
  })

  const deleteMutation = useMutation({
    mutationFn: pocApi.delete,
    onSuccess: () => {
      toast({ title: '删除成功' })
      queryClient.invalidateQueries({ queryKey: ['pocs'] })
    },
    onError: () => {
      toast({ title: '删除失败', variant: 'destructive' })
    },
  })

  const batchDeleteMutation = useMutation({
    mutationFn: pocApi.batchDelete,
    onSuccess: (response) => {
      const result = response.data || response
      toast({
        title: '批量删除完成',
        description: `成功删除 ${result.deleted} 个，失败 ${result.failed} 个`
      })
      setSelectedIds([])
      queryClient.invalidateQueries({ queryKey: ['pocs'] })
    },
    onError: () => {
      toast({ title: '批量删除失败', variant: 'destructive' })
    },
  })

  const handleBatchDelete = async () => {
    if (selectedIds.length === 0) {
      toast({ title: '请先选择要删除的POC', variant: 'destructive' })
      return
    }
    if (await confirm(`确定要删除选中的 ${selectedIds.length} 个POC吗？`)) {
      batchDeleteMutation.mutate(selectedIds)
    }
  }

  const clearAllMutation = useMutation({
    mutationFn: pocApi.clearAll,
    onSuccess: (response) => {
      const result = response.data || response
      toast({
        title: '清除完成',
        description: `已删除 ${result.deleted} 个POC`
      })
      setSelectedIds([])
      queryClient.invalidateQueries({ queryKey: ['pocs'] })
    },
    onError: () => {
      toast({ title: '清除失败', variant: 'destructive' })
    },
  })

  const handleClearAll = async () => {
    if (total === 0) {
      toast({ title: '没有POC可清除', variant: 'destructive' })
      return
    }
    if (await confirm(`确定要清除所有 ${total} 个POC吗？此操作不可恢复！`)) {
      clearAllMutation.mutate()
    }
  }

  /** 打开模板编辑器：编辑回填行数据；新建传默认值或导入解析结果（校验在弹层内做） */
  const openEditor = (poc: POC | null, initial?: TemplateEditorInitial) => {
    setEditingPOC(poc)
    setEditorInitial(
      initial ??
        (poc
          ? {
              name: poc.name,
              type: poc.type,
              severity: poc.severity,
              description: poc.description,
              content: poc.content,
              cveId: poc.cveId || '',
              tags: poc.tags || [],
              author: poc.author || '',
              enabled: poc.enabled,
            }
          : emptyTemplate),
    )
    setEditorOpen(true)
  }

  const handleCreate = () => {
    openEditor(null)
  }

  const handleImport = () => {
    fileInputRef.current?.click()
  }

  const handleZipImport = () => {
    zipInputRef.current?.click()
  }

  const handleFileChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0]
    if (!file) return

    const reader = new FileReader()
    reader.onload = (event) => {
      const content = event.target?.result as string

      // 尝试解析 Nuclei YAML 模板，回填进模板编辑器（保存前过校验与协议检查）
      const parsedPOC = parseNucleiTemplate(content, file.name)

      openEditor(null, parsedPOC)
    }
    reader.readAsText(file)
    e.target.value = ''
  }

  // 解析 Nuclei 模板 YAML
  const parseNucleiTemplate = (content: string, filename: string): TemplateEditorInitial => {
    const result: TemplateEditorInitial = {
      name: filename.replace(/\.(yaml|yml|json)$/, ''),
      type: 'nuclei',
      severity: 'medium',
      description: '',
      content: content,
      cveId: '',
      tags: [],
      author: '',
      enabled: true,
    }

    try {
      // 简单解析 YAML（不使用库，手动匹配关键字段）
      const lines = content.split('\n')

      for (let i = 0; i < lines.length; i++) {
        const line = lines[i].trim()

        // 解析 id
        if (line.startsWith('id:')) {
          const id = line.replace('id:', '').trim().replace(/['"]/g, '')
          result.name = id
        }

        // 解析 name
        if (line.startsWith('name:')) {
          const name = line.replace('name:', '').trim().replace(/['"]/g, '')
          if (name) result.name = name
        }

        // 解析 author
        if (line.startsWith('author:')) {
          result.author = line.replace('author:', '').trim().replace(/['"]/g, '')
        }

        // 解析 severity
        if (line.startsWith('severity:')) {
          const severity = line.replace('severity:', '').trim().toLowerCase().replace(/['"]/g, '')
          if (['critical', 'high', 'medium', 'low', 'info'].includes(severity)) {
            result.severity = severity
          }
        }

        // 解析 description
        if (line.startsWith('description:')) {
          let desc = line.replace('description:', '').trim()
          // 处理多行描述
          if (desc === '|' || desc === '>') {
            desc = ''
            for (let j = i + 1; j < lines.length; j++) {
              const nextLine = lines[j]
              if (nextLine.match(/^\s{2,}/) || nextLine.trim() === '') {
                desc += nextLine.trim() + ' '
              } else {
                break
              }
            }
          }
          result.description = desc.replace(/['"]/g, '').trim()
        }

        // 解析 tags
        if (line.startsWith('tags:')) {
          const tagsStr = line.replace('tags:', '').trim().replace(/['"]/g, '')
          if (tagsStr) {
            result.tags = tagsStr.split(',').map(t => t.trim()).filter(Boolean)
          }
        }

        // 解析 cve-id
        if (line.includes('cve-id:') || line.includes('cveid:')) {
          // 可能是数组格式
          const nextLines: string[] = []
          for (let j = i + 1; j < Math.min(i + 5, lines.length); j++) {
            if (lines[j].trim().startsWith('-')) {
              nextLines.push(lines[j].trim().replace(/^-\s*/, '').replace(/['"]/g, ''))
            } else if (!lines[j].trim().startsWith('#')) {
              break
            }
          }
          if (nextLines.length > 0) {
            result.cveId = nextLines[0]
          } else {
            const cveMatch = line.match(/CVE-\d{4}-\d+/i)
            if (cveMatch) {
              result.cveId = cveMatch[0].toUpperCase()
            }
          }
        }
      }

      // 如果在 content 中找到 CVE 但没解析到，尝试全文搜索
      if (!result.cveId) {
        const cveMatch = content.match(/CVE-\d{4}-\d+/i)
        if (cveMatch) {
          result.cveId = cveMatch[0].toUpperCase()
        }
      }
    } catch (error) {
      console.error('Failed to parse YAML:', error)
    }

    return result
  }

  const handleZipFileChange = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0]
    if (!file) return

    if (!file.name.endsWith('.zip')) {
      toast({ title: '请选择 ZIP 文件', variant: 'destructive' })
      return
    }

    setIsImporting(true)
    try {
      const response = await pocApi.importZip(file)
      // 兼容两种响应格式
      const result = response.data || response
      const imported = result.imported ?? 0
      const failed = result.failed ?? 0
      const skipped = result.skipped ?? 0

      toast({
        title: 'ZIP 导入完成',
        description: `成功导入 ${imported} 个POC，失败 ${failed} 个，跳过 ${skipped} 个`,
      })
      // 有失败文件时逐条展示原因（含「模板安全守卫拒绝…命中受限协议块…」，
      // §6.18 poison 提示条）；部分成功也算完成，横幅随下一次导入或手动关闭消失
      setImportErrors(failed > 0 && (result.errors?.length ?? 0) > 0 ? result.errors ?? [] : null)
      // 失效缓存即可，观察中的查询会自动重取
      await queryClient.invalidateQueries({ queryKey: ['pocs'] })
    } catch (error) {
      toast({ title: '导入失败', description: getErrorMessage(error, '请检查文件格式与内容'), variant: 'destructive' })
    } finally {
      setIsImporting(false)
      e.target.value = ''
    }
  }

  const pocs = data?.data?.list || []
  const total = data?.data?.total || 0

  const getSeverityLabel = (severity: string) => {
    const labels: Record<string, string> = {
      critical: '严重',
      high: '高危',
      medium: '中危',
      low: '低危',
      info: '信息',
    }
    return labels[severity] || severity
  }

  const columns: TableProps<POC>['columns'] = [
    {
      title: '名称',
      dataIndex: 'name',
      key: 'name',
      ellipsis: true,
      render: (v: string, poc) => (
        <div className="flex items-center gap-1.5">
          <span className="font-medium max-w-xs truncate">{v}</span>
          {/* 已带受限协议的历史模板：可查看不可执行（§6.18） */}
          {pocHasRestrictedProtocols(poc) && (
            <span
              title="含 code/headless/file/workflows 协议块，本平台不可执行"
              className="shrink-0 rounded-chip border border-poison bg-poison-bg/40 px-1.5 py-px text-xs text-poison-text"
            >
              受限协议
            </span>
          )}
        </div>
      ),
    },
    {
      title: '类型',
      dataIndex: 'type',
      key: 'type',
      width: 100,
      render: (v: string) => <Tag>{v}</Tag>,
    },
    {
      title: '严重程度',
      dataIndex: 'severity',
      key: 'severity',
      width: 100,
      render: (v: string) => <Tag className={cn(getSeverityColor(v))}>{getSeverityLabel(v)}</Tag>,
    },
    {
      title: 'CVE',
      dataIndex: 'cveId',
      key: 'cveId',
      width: 130,
      render: (v: string) => v || '-',
    },
    {
      title: '标签',
      key: 'tags',
      width: 160,
      render: (_, poc) => (
        <div className="flex gap-1 flex-wrap max-w-32">
          {poc.tags?.slice(0, 2).map((tag) => (
            <Tag key={tag} className={cn('text-xs', badgeCls('secondary'))}>
              {tag}
            </Tag>
          ))}
          {poc.tags && poc.tags.length > 2 && (
            <Tag className={cn('text-xs', badgeCls('secondary'))}>+{poc.tags.length - 2}</Tag>
          )}
        </div>
      ),
    },
    {
      title: '启用',
      dataIndex: 'enabled',
      key: 'enabled',
      width: 80,
      render: (v: boolean, poc) => (
        <Switch
          checked={v}
          onChange={(checked) => toggleMutation.mutate({ id: poc.id, enabled: checked })}
        />
      ),
    },
    {
      title: '更新时间',
      dataIndex: 'updatedAt',
      key: 'updatedAt',
      width: 150,
      render: (v: string) => formatDate(v),
    },
    {
      title: '操作',
      key: 'actions',
      width: 150,
      render: (_, poc) => (
        <div className="flex gap-1">
          <Button
            type="text"
            size="small"
            aria-label="查看POC"
            title="查看"
            icon={<Eye className="h-4 w-4" />}
            onClick={() => setSelectedPOC(poc)}
          />
          {/* 在线调试（§6.18）：真实探测，operator+ 可见；nuclei 专属——
              xray/custom 模板缺 info.severity/YAML 形态，后端守卫必拒，
              不渲染必败入口 */}
          {canDebug && poc.type === 'nuclei' && (
            <Button
              type="text"
              size="small"
              aria-label="调试POC"
              title="在线调试"
              icon={<Play className="h-4 w-4" />}
              onClick={() => setDebugPOC(poc)}
            />
          )}
          <Button
            type="text"
            size="small"
            aria-label="编辑POC源码"
            title="编辑源码"
            icon={<PenLine className="h-4 w-4" />}
            onClick={() => openEditor(poc)}
          />
          <Button
            type="text"
            size="small"
            danger
            aria-label="删除POC"
            title="删除"
            icon={<Trash2 className="h-4 w-4" />}
            onClick={async () => {
              if (await confirm({ title: `确定删除「${poc.name}」吗？`, destructive: true })) {
                deleteMutation.mutate(poc.id)
              }
            }}
          />
        </div>
      ),
    },
  ]

  return (
    <div className="space-y-6">
      {/* 模板统计卡（客户端聚合，无需后端端点） */}
      <div className="grid grid-cols-2 gap-3 md:grid-cols-4">
        {[
          { label: '模板总数', value: pocs.length, tone: 'text-sky-600' },
          { label: '有 CVE', value: pocs.filter((p) => (p.cveId?.length ?? 0) > 0).length, tone: 'text-rose-600' },
          { label: '启用', value: pocs.filter((p) => p.enabled).length, tone: 'text-emerald-600' },
          { label: '已选', value: selectedIds.length, tone: 'text-amber-600' },
        ].map((c) => (
          <div key={c.label} className="rounded-xl border border-border bg-card px-3.5 py-3 shadow-sm">
            <div className="text-xs text-muted-foreground">{c.label}</div>
            <div className={cn('mt-1.5 font-mono text-2xl font-semibold tabular-nums', c.tone)}>
              {c.value.toLocaleString()}
            </div>
          </div>
        ))}
      </div>

      {/* Hidden file input for single file import */}
      <input
        type="file"
        ref={fileInputRef}
        className="hidden"
        accept=".yaml,.yml,.json"
        onChange={handleFileChange}
      />
      {/* Hidden file input for ZIP import */}
      <input
        type="file"
        ref={zipInputRef}
        className="hidden"
        accept=".zip"
        onChange={handleZipFileChange}
      />

      <div className="flex justify-between items-center">
        <h1 className="text-2xl font-bold">POC 与模板</h1>
        <div className="flex gap-2">
          <Button size="small" onClick={() => refetch()}>
            <RefreshCw className="h-4 w-4 mr-2" />
            刷新
          </Button>
          <Dropdown
            trigger={['click']}
            menu={{
              items: [
                {
                  key: 'file',
                  icon: <FileText className="h-4 w-4" style={{ fontSize: 0 }} />,
                  label: '导入单个文件 (YAML/JSON)',
                  onClick: () => handleImport(),
                },
                {
                  key: 'zip',
                  icon: <FileArchive className="h-4 w-4" style={{ fontSize: 0 }} />,
                  label: '批量导入 (ZIP包)',
                  onClick: () => handleZipImport(),
                },
              ],
            }}
          >
            <Button size="small" disabled={isImporting}>
              <Upload className="h-4 w-4 mr-2" />
              {isImporting ? '导入中...' : '导入'}
              <ChevronDown className="h-4 w-4 ml-2" />
            </Button>
          </Dropdown>
          <Button size="small" type="primary" onClick={handleCreate}>
            <Plus className="h-4 w-4 mr-2" />
            新建模板
          </Button>
          <Button
            danger
            size="small"
            onClick={handleClearAll}
            disabled={clearAllMutation.isPending || total === 0}
          >
            <Trash2 className="h-4 w-4 mr-2" />
            {clearAllMutation.isPending ? '清除中...' : '清除所有'}
          </Button>
        </div>
      </div>

      {/* ZIP 导入的逐文件失败明细（§6.18：受限协议拦截逐条列出模板名＋原因） */}
      {importErrors && importErrors.length > 0 && (
        <div role="alert" className="space-y-1.5 rounded-card border border-poison bg-poison-bg/40 p-3">
          <div className="flex items-center justify-between gap-2">
            <p className="text-sm font-medium text-poison-text">
              导入失败 {importErrors.length} 个文件（未入库，原因如下）
            </p>
            <button
              type="button"
              onClick={() => setImportErrors(null)}
              className="shrink-0 text-xs text-poison-text underline-offset-2 hover:underline"
            >
              关闭
            </button>
          </div>
          <ul className="space-y-0.5">
            {importErrors.slice(0, 10).map((msg, i) => (
              <li key={i} className="break-words text-sm text-poison-text">
                {msg}
              </li>
            ))}
          </ul>
          {importErrors.length > 10 && (
            <p className="text-xs text-poison-text">还有 {importErrors.length - 10} 条未展示</p>
          )}
        </div>
      )}

      {/* Search */}
      <div className="flex gap-4 items-center">
        <div className="relative flex-1 max-w-sm">
          <Search className="absolute left-3 top-1/2 -translate-y-1/2 h-4 w-4 text-muted-foreground z-10" />
          <Input
            placeholder="搜索POC..."
            className="pl-9"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
          />
        </div>
        <Select
          value={origin}
          onChange={(v) => setOrigin(v)}
          className="w-[170px]"
          options={[
            { value: '', label: '全部来源' },
            { value: 'manual', label: '手工录入' },
            { value: 'sentinel', label: 'Sentinel 发现' },
            { value: 'import', label: '导入' },
            { value: 'intel', label: '情报' },
          ]}
        />
        {selectedIds.length > 0 && (
          <Button
            type="primary"
            danger
            size="small"
            onClick={handleBatchDelete}
            disabled={batchDeleteMutation.isPending}
          >
            <Trash2 className="h-4 w-4 mr-2" />
            删除选中 ({selectedIds.length})
          </Button>
        )}
      </div>

      {/* Table */}
      <div className="border rounded-lg">
        {isError && <ErrorPanel error={error} onRetry={() => refetch()} />}
        <Table
          rowSelection={{
            selectedRowKeys: selectedIds,
            onChange: (keys) => setSelectedIds(keys as string[]),
          }}
          columns={columns}
          dataSource={pocs}
          rowKey="id"
          loading={isLoading}
          locale={{ emptyText: <EmptyState title="暂无数据" className="border-0" /> }}
          pagination={{
            current: page,
            pageSize: 10,
            total,
            showQuickJumper: true,
            // page_size 固定 10、无独立 pageSize 状态，不展示切换器
            showSizeChanger: false,
            hideOnSinglePage: true,
            onChange: (p) => setPage(p),
          }}
        />
      </div>

      {/* POC Detail Dialog */}
      <Modal
        open={!!selectedPOC}
        title={selectedPOC?.name}
        width={768}
        footer={null}
        onCancel={() => setSelectedPOC(null)}
      >
        <div className="space-y-4 py-2">
          <div className="grid grid-cols-3 gap-4">
            <div>
              <p className="text-sm text-muted-foreground">类型</p>
              <p className="font-medium">{selectedPOC?.type}</p>
            </div>
            <div>
              <p className="text-sm text-muted-foreground">CVE</p>
              <p className="font-medium">{selectedPOC?.cveId || '-'}</p>
            </div>
            <div>
              <p className="text-sm text-muted-foreground">作者</p>
              <p className="font-medium">{selectedPOC?.author || '-'}</p>
            </div>
          </div>
          {selectedPOC?.description && (
            <div>
              <p className="text-sm text-muted-foreground mb-1">描述</p>
              <p className="text-sm">{selectedPOC.description}</p>
            </div>
          )}
          {selectedPOC?.tags && selectedPOC.tags.length > 0 && (
            <div>
              <p className="text-sm text-muted-foreground mb-1">标签</p>
              <div className="flex gap-1 flex-wrap">
                {selectedPOC.tags.map((tag) => (
                  <Tag key={tag}>{tag}</Tag>
                ))}
              </div>
            </div>
          )}
          <div>
            <p className="text-sm text-muted-foreground mb-1">代码</p>
            <Input.TextArea
              value={selectedPOC?.content || ''}
              readOnly
              rows={10}
              className="font-mono text-sm"
            />
          </div>
        </div>
      </Modal>

      {/* 模板编辑器（新建 / 编辑源码 / 单文件导入回填共用） */}
      <TemplateEditorModal
        open={editorOpen}
        editing={editingPOC}
        initial={editorInitial}
        onCancel={() => setEditorOpen(false)}
        onSaved={() => setEditorOpen(false)}
      />

      {/* 在线调试面板（单模板 × 单目标，真实探测） */}
      <DebugPanelModal poc={debugPOC} onClose={() => setDebugPOC(null)} />
    </div>
  )
}
