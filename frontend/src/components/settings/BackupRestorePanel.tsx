import { useMemo, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Button, Card, Checkbox, Input, Modal, Switch, Table, Tag, Upload } from 'antd'
import type { TableProps } from 'antd'
import { Database, Download, RotateCcw, Upload as UploadIcon } from 'lucide-react'

import { systemBackupApi, type BackupItem } from '@/api/systemBackup'
import { extractBlobError } from '@/lib/api'
import { getErrorMessage, isConflictError } from '@/lib/errors'
import { useToast } from '@/components/ui/use-toast'
import ErrorPanel from '@/components/common/ErrorPanel'
import { useAuthStore } from '@/store/auth'

// 设置 → 系统运维 · 备份恢复（UI-DESIGN §6.21，仅管理员）：
//   列表（名称/大小/时间/manifest 摘要）· 创建（备份名可选 + 排除大对象开关）·
//   下载（登录态 blob 出流）· 上传恢复（先上传校验、再进恢复确认）· 恢复确认
//   （危险样式 + 输入 RESTORE 才点亮确认按钮，--drop 单独勾选默认关）。
// 删除不做：后端五条端点没有 delete（备份是最后的保险，CLI/API 均不提供删）。

// 字节数 → 人读大小。除数与单位统一按二进制（1 KiB = 1024 B），不混用十进制标签。
function fmtBytes(n: number) {
  if (n <= 0) return '0'
  if (n >= 1 << 30) return `${(n / (1 << 30)).toFixed(2)} GiB`
  if (n >= 1 << 20) return `${(n / (1 << 20)).toFixed(1)} MiB`
  if (n >= 1 << 10) return `${(n / (1 << 10)).toFixed(0)} KiB`
  return `${n} B`
}

// 恢复确认弹窗的知情确认门：字面量 RESTORE 才允许提交（≠ RESTORE 恒置灰）。
const RESTORE_CONFIRM = 'RESTORE'

export function BackupRestorePanel() {
  const { toast } = useToast()
  const queryClient = useQueryClient()
  const isAdmin = useAuthStore((s) => s.user?.role) === 'admin'

  const listQuery = useQuery({
    queryKey: ['system-backups'],
    queryFn: () => systemBackupApi.list(),
  })
  const items = listQuery.data?.data?.items ?? []

  // 创建备份弹窗：名留空则后端生成 zre-<yyyymmdd>-<hhmmss>；输出目录、文件卷
  // 集合与超时沿用平台配置、不在界面暴露（§6.21）。
  const [createOpen, setCreateOpen] = useState(false)
  const [createName, setCreateName] = useState('')
  const [noBlobs, setNoBlobs] = useState(false)

  // 恢复确认弹窗：restoreName 来自列表行或刚上传校验通过的备份名。
  const [restoreName, setRestoreName] = useState<string | null>(null)
  const [restoreText, setRestoreText] = useState('')
  const [drop, setDrop] = useState(false)

  const closeCreate = () => {
    setCreateOpen(false)
    setCreateName('')
    setNoBlobs(false)
  }
  const closeRestore = () => {
    setRestoreName(null)
    setRestoreText('')
    setDrop(false)
  }
  const invalidate = () => queryClient.invalidateQueries({ queryKey: ['system-backups'] })

  // 409 统一出口：并发冲突不是普通失败，文案指明「已有任务在执行」并刷新列表。
  const onMutateError = (e: unknown, fallback: string) => {
    if (isConflictError(e)) {
      toast({
        title: '已有任务在执行',
        description: getErrorMessage(e, '已有备份或恢复任务在进行中，请稍后重试'),
        variant: 'destructive',
      })
      invalidate()
      return
    }
    toast({ title: fallback, description: getErrorMessage(e, fallback), variant: 'destructive' })
  }

  const createMutation = useMutation({
    mutationFn: () => systemBackupApi.create({ name: createName.trim() || undefined, no_blobs: noBlobs }),
    onSuccess: (res) => {
      toast({ title: res.message || '备份已创建', description: `${res.data.name} · ${fmtBytes(res.data.size)}` })
      closeCreate()
      invalidate()
    },
    onError: (e) => onMutateError(e, '备份失败'),
  })

  const restoreMutation = useMutation({
    mutationFn: (name: string) =>
      systemBackupApi.restore({ name, confirm: RESTORE_CONFIRM, drop }),
    onSuccess: (res) => {
      toast({
        title: res.message || '恢复完成',
        description:
          `已恢复 ${res.data.files_restored} 个文件卷文件` +
          (res.data.dirs_backed_up?.length ? `，旧目录已备份 ${res.data.dirs_backed_up.length} 个` : ''),
      })
      closeRestore()
    },
    onError: (e) => onMutateError(e, '恢复失败'),
  })

  // 上传恢复（§6.21 流程）：先上传让后端 ValidateArchive（损坏不入库），
  // 校验通过拿到备份名再进恢复确认弹窗。上传接口本身不代恢复。
  const uploadMutation = useMutation({
    mutationFn: (file: File) => systemBackupApi.upload(file),
    onSuccess: (res) => {
      toast({ title: res.message || '备份已上传入库' })
      invalidate()
      setRestoreName(res.data.name)
    },
    onError: (e) => onMutateError(e, '上传备份失败'),
  })

  const downloadMutation = useMutation({
    mutationFn: async (name: string) => ({ name, blob: await systemBackupApi.download(name) }),
    onSuccess: ({ name, blob }) => {
      const url = URL.createObjectURL(blob)
      const a = document.createElement('a')
      a.href = url
      a.download = `${name}.zrebackup`
      a.click()
      URL.revokeObjectURL(url)
    },
    onError: async (e) => {
      const real = await extractBlobError(e, '下载失败')
      toast({ title: '下载失败', description: getErrorMessage(real, '下载失败'), variant: 'destructive' })
    },
  })

  // 恢复中禁用其它操作（互斥锁语义先行于界面）：任一备份/恢复/上传/下载在途即禁写。
  const busy =
    createMutation.isPending ||
    restoreMutation.isPending ||
    uploadMutation.isPending ||
    downloadMutation.isPending

  const openRestore = (name: string) => {
    setRestoreName(name)
    setRestoreText('')
    setDrop(false)
  }

  const columns: TableProps<BackupItem>['columns'] = useMemo(
    () => [
      {
        title: '备份名',
        dataIndex: 'name',
        render: (_, it) => (
          <div className="min-w-0">
            <p className="truncate font-mono text-sm">{it.name}</p>
            {it.err ? <p className="text-destructive text-xs">{it.err}</p> : null}
          </div>
        ),
      },
      { title: '大小', dataIndex: 'size', width: 100, render: (v: number) => fmtBytes(v) },
      { title: '创建时间', dataIndex: 'created_at', width: 160, render: (v?: string) => v || '—' },
      {
        title: 'manifest 摘要',
        render: (_, it) =>
          it.err ? (
            <Tag color="error">损坏</Tag>
          ) : (
            <div className="space-y-0.5 text-xs text-muted-foreground">
              <p className="font-mono">
                {it.source ? `${it.source.dbname}@${it.source.host}:${it.source.port}` : '—'}
                {it.source?.schema ? `/${it.source.schema}` : ''}
                {it.file_count != null ? ` · ${it.file_count} 个文件卷文件` : ''}
              </p>
              {!!it.excluded_tables?.length && (
                <p className="text-warn">
                  凭据表已剔除：{it.excluded_tables.join('、')}（恢复后需重新配置）
                </p>
              )}
              {!!it.redacted_settings?.length && (
                <p className="text-warn">
                  代理凭据已剥离：{it.redacted_settings.join('、')}（恢复后需重新填写）
                </p>
              )}
            </div>
          ),
      },
      {
        title: '操作',
        key: 'actions',
        width: 140,
        render: (_, it) =>
          it.err ? null : (
            <div className="flex gap-1">
              <Button
                size="small"
                type="text"
                icon={<Download className="h-3.5 w-3.5" />}
                disabled={busy || !isAdmin}
                loading={downloadMutation.isPending && downloadMutation.variables === it.name}
                onClick={() => downloadMutation.mutate(it.name)}
              >
                下载
              </Button>
              <Button
                size="small"
                type="text"
                danger
                icon={<RotateCcw className="h-3.5 w-3.5" />}
                disabled={busy || !isAdmin}
                onClick={() => openRestore(it.name)}
              >
                恢复
              </Button>
            </div>
          ),
      },
    ],
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [busy, isAdmin, downloadMutation.isPending, downloadMutation.variables],
  )

  return (
    <Card
      title={
        <div className="flex flex-col gap-1">
          <span className="flex items-center gap-2">
            <Database className="h-4 w-4" />
            备份恢复
          </span>
          <span className="text-xs font-normal leading-relaxed text-muted-foreground">
            单文件归档 .zrebackup（pg_dump ＋ 文件卷 config/dicts、pocs、configs）。
            与 cmd/backup CLI 共用目录，互相可见；归档不含明文密钥——凭据表的行被剔除、
            代理地址里的凭据被剥离，恢复后需重新配置。
          </span>
        </div>
      }
      extra={
        isAdmin && (
          <div className="flex items-center gap-2">
            <Upload
              accept=".zrebackup"
              showUploadList={false}
              maxCount={1}
              beforeUpload={(file) => {
                // antd 约定：返回 false 阻止自动上传，交给 uploadMutation 手动处理
                uploadMutation.mutate(file as File)
                return false
              }}
            >
              <Button icon={<UploadIcon className="h-4 w-4" />} disabled={busy} loading={uploadMutation.isPending}>
                上传恢复
              </Button>
            </Upload>
            <Button type="primary" disabled={busy} onClick={() => setCreateOpen(true)}>
              创建备份
            </Button>
          </div>
        )
      }
    >
      <div className="space-y-3">
        {busy && (
          <div className="rounded-lg border border-primary/40 bg-primary/5 p-3 text-sm">
            {restoreMutation.isPending
              ? '恢复进行中：业务库与文件卷正在被覆盖，期间请勿执行其它备份/恢复操作…'
              : createMutation.isPending
                ? '备份进行中：正在导出数据库与文件卷…'
                : uploadMutation.isPending
                  ? '备份上传中：大文件可能持续数分钟…'
                  : '正在下载备份…'}
          </div>
        )}

        {listQuery.isError ? (
          <ErrorPanel error={listQuery.error} title="备份清单读取失败" onRetry={() => listQuery.refetch()} />
        ) : (
          <Table<BackupItem>
            rowKey="name"
            size="small"
            columns={columns}
            dataSource={items}
            loading={listQuery.isLoading}
            pagination={items.length > 10 ? { pageSize: 10, showSizeChanger: false } : false}
            locale={{ emptyText: '还没有备份。创建第一个备份，或上传已有的 .zrebackup。' }}
          />
        )}
      </div>

      {/* 创建备份：备份名可选项；no_blobs 对应 pg_dump --no-blobs 排除大对象 */}
      <Modal
        open={createOpen}
        title="创建备份"
        onCancel={() => !createMutation.isPending && closeCreate()}
        footer={null}
        width={480}
      >
        <div className="space-y-4">
          <div>
            <label className="mb-1.5 block text-sm font-medium">备份名（可选）</label>
            <Input
              placeholder="留空则自动生成 zre-<日期>-<时间>"
              value={createName}
              disabled={createMutation.isPending}
              onChange={(e) => setCreateName(e.target.value)}
              onPressEnter={() => {
                if (!createMutation.isPending) createMutation.mutate()
              }}
              maxLength={120}
            />
            <p className="mt-1 text-xs text-muted-foreground">仅允许字母数字与 . _ -，不能与既有备份重名。</p>
          </div>
          <div className="flex items-start justify-between gap-4">
            <div>
              <p className="text-sm font-medium">排除大对象</p>
              <p className="text-xs text-muted-foreground">对应 pg_dump --no-blobs；平台未使用 PG 大对象时无影响。</p>
            </div>
            <Switch checked={noBlobs} disabled={createMutation.isPending} onChange={setNoBlobs} />
          </div>
          <div className="flex justify-end gap-2">
            <Button onClick={closeCreate} disabled={createMutation.isPending}>
              取消
            </Button>
            <Button
              type="primary"
              loading={createMutation.isPending}
              onClick={() => createMutation.mutate()}
            >
              开始备份
            </Button>
          </div>
        </div>
      </Modal>

      {/* 恢复确认（危险操作样式）：列明后果 + --drop 单独勾选 + 输入 RESTORE 才点亮确认。
          useConfirm 的常规确认不够——恢复是覆盖级破坏操作，必须强制文本知情确认。 */}
      <Modal
        open={restoreName !== null}
        title="确认恢复备份"
        onCancel={() => !restoreMutation.isPending && closeRestore()}
        closable={!restoreMutation.isPending}
        maskClosable={false}
        keyboard={!restoreMutation.isPending}
        footer={null}
        width={520}
      >
        <div className="space-y-4">
          <div className="rounded-lg border border-destructive/30 bg-destructive/5 p-3 text-sm">
            <p>
              即将从 <span className="font-mono font-semibold">{restoreName}</span> 恢复。
              该操作将<strong>覆盖业务数据库与文件卷</strong>（config/dicts、pocs、configs），不可撤销。
            </p>
            <p className="text-muted-foreground mt-1.5 text-xs">
              默认逐对象替换；备份中被剔除的凭据表（notify_configs 等）与被剥离的代理凭据
              不会恢复，完成后需重新配置。
            </p>
          </div>
          <Checkbox
            checked={drop}
            disabled={restoreMutation.isPending}
            onChange={(e) => setDrop(e.target.checked)}
          >
            先删除 schema 全量重建（DROP SCHEMA CASCADE）
            <p className="text-muted-foreground ml-6 text-xs">更彻底但更慢；默认不勾选，逐对象替换。</p>
          </Checkbox>
          <div>
            <label className="mb-1.5 block text-sm font-medium">
              输入 <span className="font-mono">RESTORE</span> 以确认执行
            </label>
            <Input
              placeholder="RESTORE"
              value={restoreText}
              disabled={restoreMutation.isPending}
              onChange={(e) => setRestoreText(e.target.value.trim())}
              onPressEnter={() => {
                if (restoreName && restoreText === RESTORE_CONFIRM) restoreMutation.mutate(restoreName)
              }}
            />
          </div>
          <div className="flex justify-end gap-2">
            <Button onClick={closeRestore} disabled={restoreMutation.isPending}>
              取消
            </Button>
            <Button
              type="primary"
              danger
              disabled={restoreText !== RESTORE_CONFIRM}
              loading={restoreMutation.isPending}
              onClick={() => restoreName && restoreMutation.mutate(restoreName)}
            >
              确认恢复
            </Button>
          </div>
        </div>
      </Modal>
    </Card>
  )
}
