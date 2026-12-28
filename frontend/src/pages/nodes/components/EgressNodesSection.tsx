import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Alert, Button, Card, Tag } from 'antd'
import { Network, RefreshCw, Radar, Trash2 } from 'lucide-react'
import { useToast } from '@/components/ui/use-toast'
import { useConfirm } from '@/components/common/confirm-provider'
import ErrorPanel from '@/components/common/ErrorPanel'
import { nodeApi, EgressTunnel } from '@/api/nodes'

/**
 * 出口节点区（UI-DESIGN §6.24）：代理型节点的隧道列表与状态。状态取引擎实时值：
 * 在线 / 离线 / 不通 / 需重新部署；凭据只显示用户名掩码与「已设密码」布尔位。
 * 空状态与加载/错误三态都显式处理。
 */
export default function EgressNodesSection() {
  const { toast } = useToast()
  const confirm = useConfirm()
  const queryClient = useQueryClient()

  const { data, isLoading, isError, error, refetch } = useQuery({
    queryKey: ['egress-tunnels'],
    queryFn: () => nodeApi.getEgressTunnels(),
    refetchInterval: 10000,
  })

  const invalidate = () => {
    queryClient.invalidateQueries({ queryKey: ['egress-tunnels'] })
    queryClient.invalidateQueries({ queryKey: ['nodes'] })
    queryClient.invalidateQueries({ queryKey: ['node-stats'] })
    queryClient.invalidateQueries({ queryKey: ['proxy-pool-nodes'] })
  }

  const probe = useMutation({
    mutationFn: (id: number) => nodeApi.probeEgressTunnel(id),
    onSuccess: (res) => {
      invalidate()
      const r = res.data
      if (r?.ok) {
        toast({ title: '出口可达', description: '经本机 SOCKS5 穿隧道连到了目标机' })
      } else {
        toast({ title: '出口不通', description: r?.detail || '数据面探测未通过', variant: 'destructive' })
      }
    },
    onError: () => toast({ title: '探测失败', variant: 'destructive' }),
  })

  const remove = useMutation({
    mutationFn: (id: number) => nodeApi.deleteEgressTunnel(id),
    onSuccess: () => {
      toast({ title: '出口节点已删除，隧道已停止' })
      invalidate()
    },
    onError: () => toast({ title: '删除失败', variant: 'destructive' }),
  })

  const handleDelete = async (t: EgressTunnel) => {
    const ok = await confirm({
      title: `删除出口节点「${t.node_name || t.node_id}」？`,
      description:
        '会同时停掉本机的出口隧道、删掉代理池里的出口行并移除该代理型节点；引用它的三域策略与任务出口在出口解析时会被跳过。',
      confirmText: '删除',
      cancelText: '取消',
      destructive: true,
    })
    if (ok) remove.mutate(t.id)
  }

  const list = data?.data?.list ?? []

  return (
    <div className="space-y-3">
      <div className="flex items-center justify-between">
        <div>
          <h2 className="text-base font-semibold">出口节点</h2>
          <p className="text-xs text-muted-foreground mt-1">
            代理型节点：目标机只跑 rem，平台的扫描流量从它的网络位置出去；状态是经本机 SOCKS5 穿隧道探测的结论。
          </p>
        </div>
        <Button size="small" onClick={() => refetch()}>
          <RefreshCw className="h-4 w-4 mr-2" />
          刷新
        </Button>
      </div>

      {isError && <ErrorPanel error={error} onRetry={() => refetch()} />}
      {isLoading && !isError ? (
        <div className="flex items-center justify-center h-24">
          <div className="animate-spin rounded-full h-6 w-6 border-b-2 border-primary"></div>
        </div>
      ) : null}
      {!isLoading && !isError && list.length === 0 ? (
        <div className="rounded-md border border-dashed p-6 text-center text-sm text-muted-foreground">
          还没有出口节点。接入向导里选「代理型」，目标机的网络位置就会变成平台的出口。
        </div>
      ) : null}

      <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-3">
        {list.map((t) => {
          const st = t.status ?? { running: false }
          const chip = statusChip(t)
          const probeAt = st.probe?.at || t.last_probe_at
          return (
            <Card key={t.id} classNames={{ body: 'space-y-2 p-3' }}>
              <div className="flex items-start justify-between gap-2">
                <div className="min-w-0">
                  <div className="flex items-center gap-1.5">
                    <Network className="h-3.5 w-3.5 text-muted-foreground shrink-0" />
                    <p className="truncate text-sm font-semibold" title={t.node_id}>
                      {t.node_name || t.node_id}
                    </p>
                    <Tag className={chip.className}>{chip.label}</Tag>
                  </div>
                  <p className="truncate font-mono text-[11px] text-muted-foreground">
                    目标机 {t.target_host}:{t.relay_port}
                  </p>
                </div>
                <div className="flex shrink-0 items-center gap-2 sm:gap-0.5">
                  <Button
                    type="text"
                    className="h-11 w-11 p-0 sm:h-6 sm:w-6"
                    title="立即探测"
                    loading={probe.isPending && probe.variables === t.id}
                    onClick={() => probe.mutate(t.id)}
                    icon={<Radar className="h-3.5 w-3.5" />}
                  />
                  <Button
                    type="text"
                    className="h-11 w-11 p-0 text-destructive sm:h-6 sm:w-6"
                    title="删除"
                    disabled={remove.isPending}
                    onClick={() => handleDelete(t)}
                    icon={<Trash2 className="h-3.5 w-3.5" />}
                  />
                </div>
              </div>

              <div className="rounded-md bg-muted px-2 py-1.5 font-mono text-[11px] break-all">
                socks5://{t.socks_username || '***'}:***@127.0.0.1:{t.local_port}
              </div>
              <div className="flex items-center justify-between gap-2 text-[11px] text-muted-foreground">
                <span>
                  出口{' '}
                  {t.proxy_node ? (
                    <span className="font-medium text-foreground">
                      #{t.proxy_node.id} · {t.proxy_node.type} · {t.proxy_node.enabled ? '已启用' : '已停用'}
                    </span>
                  ) : (
                    <span className="text-warning">未入代理池</span>
                  )}
                </span>
                <span>
                  {probeAt ? `探测 ${new Date(probeAt).toLocaleTimeString('zh-CN')}` : '未探测'}
                  {st.probe?.ok && t.proxy_node?.last_probe_result?.exit_ip
                    ? ` · 出口 IP ${t.proxy_node.last_probe_result.exit_ip}`
                    : ''}
                </span>
              </div>
              {(st.stale || st.note) && (
                <Alert
                  type={st.stale ? 'warning' : 'error'}
                  showIcon
                  className="text-xs"
                  message={st.stale ? '需重新部署' : '出口不通'}
                  description={st.note || (st.stale ? '目标机 rem 服务端可能已重启，持久化的链接已失效。' : undefined)}
                />
              )}
            </Card>
          )
        })}
      </div>
    </div>
  )
}

function statusChip(t: EgressTunnel): { label: string; className: string } {
  const st = t.status ?? { running: false }
  if (st.stale) {
    return { label: '需重新部署', className: 'border-transparent bg-amber-500/15 text-amber-500' }
  }
  if (st.running && st.probe?.ok) {
    return { label: '在线', className: 'border-transparent bg-emerald-600 text-white' }
  }
  if (!st.running) {
    return { label: '离线', className: 'border-transparent bg-destructive text-destructive-foreground' }
  }
  return { label: '不通', className: 'border-transparent bg-destructive text-destructive-foreground' }
}
