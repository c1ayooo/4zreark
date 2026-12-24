import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Plus } from 'lucide-react'
import { watchApi, type WatchChannelRow } from '@/api/watch'
import type { NotifyConfig } from '@/api/notify'
import EmptyState from '@/components/common/EmptyState'
import ChannelCard from './ChannelCard'
import ChannelFormModal from './ChannelFormModal'
import { useToast } from '@/components/ui/use-toast'
import { getErrorMessage } from '@/lib/errors'
import { useConfirm } from '@/components/common/confirm-provider'
import { Webhook } from 'lucide-react'

// 推送渠道 Tab（docs/UI-DESIGN.md §6.4.3，原型未覆盖的建议实现）：
// 渠道卡片网格 ＋ 新增 / 编辑弹窗。个人渠道登录即可管理；系统级渠道只读展示。
// 密钥与 Webhook 地址不回显（§9.5）：列表接口只返回元数据字段。

type ModalMode = 'create' | 'edit' | 'test'

export default function ChannelsTab() {
  const { toast } = useToast()
  const confirm = useConfirm()
  const queryClient = useQueryClient()
  const [modal, setModal] = useState<{ mode: ModalMode; row: WatchChannelRow | null } | null>(null)

  const channels = useQuery({
    queryKey: ['watch', 'channels'],
    queryFn: () => watchApi.listChannels('both'),
  })

  const invalidate = () => {
    // 渠道列表变化会同时影响订阅规则的可选目标渠道与规则表单
    queryClient.invalidateQueries({ queryKey: ['watch', 'channels'] })
    queryClient.invalidateQueries({ queryKey: ['sub'] })
  }

  const saveMutation = useMutation({
    mutationFn: ({ config, mode }: { config: NotifyConfig; mode: ModalMode }) =>
      mode === 'create' ? watchApi.createChannel(config) : watchApi.updateChannel(config),
    onSuccess: (_d, vars) => {
      toast({ title: vars.mode === 'create' ? '渠道已保存' : '渠道已更新' })
      setModal(null)
      invalidate()
    },
    onError: (e) =>
      toast({ title: '保存渠道失败', description: getErrorMessage(e, '请检查连接参数'), variant: 'destructive' }),
  })

  const testMutation = useMutation({
    mutationFn: (config: NotifyConfig) => watchApi.testChannel(config),
    onSuccess: () => toast({ title: '测试成功', description: '测试消息已发送，请到群里确认' }),
    onError: (e) =>
      toast({ title: '测试发送失败', description: getErrorMessage(e, '请检查 Webhook 地址与密钥'), variant: 'destructive' }),
  })

  const toggleMutation = useMutation({
    mutationFn: ({ name, type, enabled }: { name: string; type: string; enabled: boolean }) =>
      watchApi.enableChannel(name, type, enabled),
    onSuccess: () => invalidate(),
    onError: (e) =>
      toast({ title: '状态切换失败', description: getErrorMessage(e, '请稍后重试'), variant: 'destructive' }),
  })

  const deleteMutation = useMutation({
    mutationFn: (row: WatchChannelRow) => watchApi.deleteChannel(row.name, String(row.type)),
    onSuccess: () => {
      toast({ title: '渠道已删除' })
      invalidate()
    },
    onError: (e) =>
      toast({ title: '删除失败', description: getErrorMessage(e, '请稍后重试'), variant: 'destructive' }),
  })

  const rows = channels.data?.data.configs ?? []
  const busy = saveMutation.isPending || testMutation.isPending || toggleMutation.isPending || deleteMutation.isPending

  return (
    <div className="space-y-3">
      <div className="flex items-center justify-between gap-3">
        <p className="text-xs leading-5 text-ink-4">
          个人渠道随当前账号生效，命中订阅规则后按门槛投递；密钥只显示掩码、不回显明文。
        </p>
        <button
          type="button"
          onClick={() => setModal({ mode: 'create', row: null })}
          className="inline-flex h-8 shrink-0 items-center gap-1.5 rounded-ctl bg-inverse px-3 text-xs font-medium text-inverse-fg transition-colors hover:bg-ink-2"
        >
          <Plus className="h-3.5 w-3.5" />
          新增渠道
        </button>
      </div>

      {channels.isPending ? (
        <div className="grid gap-3 md:grid-cols-2 xl:grid-cols-3">
          <div className="h-[120px] animate-pulse rounded-card bg-s4 motion-reduce:animate-none" />
          <div className="h-[120px] animate-pulse rounded-card bg-s4 motion-reduce:animate-none" />
        </div>
      ) : channels.isError ? (
        <div className="rounded-card border border-line bg-s1 px-4 py-8 text-center text-xs text-ink-4">
          渠道列表加载失败：{getErrorMessage(channels.error, '请稍后重试')}
          <button
            type="button"
            onClick={() => channels.refetch()}
            className="ml-2 text-ink-1 underline underline-offset-2"
          >
            重试
          </button>
        </div>
      ) : rows.length === 0 ? (
        <EmptyState
          icon={Webhook}
          title="还没有可用的推送渠道"
          description="添加钉钉、飞书、企业微信、Telegram、邮件或自定义 Webhook 渠道后，订阅规则的告警才能送达。"
          hints={['个人渠道保存后立即生效，可用「测试发送」验证连通性', '密钥只保存在服务端，界面与接口均不回显明文']}
          actions={
            <button
              type="button"
              onClick={() => setModal({ mode: 'create', row: null })}
              className="inline-flex h-8 items-center gap-1.5 rounded-ctl bg-inverse px-3 text-xs font-medium text-inverse-fg"
            >
              <Plus className="h-3.5 w-3.5" />
              新增渠道
            </button>
          }
        />
      ) : (
        <div className="grid gap-3 md:grid-cols-2 xl:grid-cols-3">
          {rows.map((row) => (
            <ChannelCard
              key={`${row.scope}-${row.name}-${row.type}`}
              channel={row}
              busy={busy}
              onToggle={async (enabled) => {
                const ok = await confirm({
                  title: `${enabled ? '启用' : '停用'}渠道「${row.name}」？`,
                  description: enabled
                    ? '启用后，命中订阅规则的告警即可向该渠道投递。'
                    : '停用后投递时将跳过该渠道（skipped_off）。',
                })
                if (ok)
                  toggleMutation.mutate({
                    name: row.name,
                    type: String(row.type),
                    enabled,
                  })
              }}
              onTest={() => setModal({ mode: 'test', row })}
              onEdit={() => setModal({ mode: 'edit', row })}
              onDelete={async () => {
                const ok = await confirm({
                  title: `删除渠道「${row.name}」？`,
                  description: '删除后引用该渠道的订阅规则将跳过此渠道。',
                  destructive: true,
                })
                if (ok) deleteMutation.mutate(row)
              }}
            />
          ))}
        </div>
      )}

      <ChannelFormModal
        open={modal !== null}
        mode={modal?.mode ?? 'create'}
        editing={modal?.row ?? null}
        saving={saveMutation.isPending}
        testing={testMutation.isPending}
        onCancel={() => setModal(null)}
        onSave={(config) =>
          modal && saveMutation.mutate({ config, mode: modal.mode === 'create' ? 'create' : 'edit' })
        }
        onTest={(config) => testMutation.mutate(config)}
      />
    </div>
  )
}
