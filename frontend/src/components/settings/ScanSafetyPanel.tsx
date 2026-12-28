import { useEffect, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Button, Card, Input, Switch, Tag } from 'antd'
import { Ban, Camera, Info, RotateCcw, Save, ShieldAlert } from 'lucide-react'
import { getErrorMessage } from '@/lib/errors'
import { useToast } from '@/components/ui/use-toast'
import { useConfirm } from '@/components/common/confirm-provider'
import ErrorPanel from '@/components/common/ErrorPanel'
import { scannerApi } from '@/api/scanner'
import { screenshotSettingsApi } from '@/api/siteNotes'
import { useAuthStore } from '@/store/auth'
import { useDirtyReporter } from '@/components/settings/useDirtyState'

// 设置页整体已由 AdminMiddleware 保护，这里只按角色隐藏编辑控件。
const canEdit = (role?: string) => role === 'admin' || role === 'operator'

/** 黑名单草稿相对已保存值改了多少条：新增 ＋ 删除的条数（集合比较，排序与重复不计）。 */
function denylistDiffCount(draft: readonly string[], saved: readonly string[]): number {
  const a = new Set(draft)
  const b = new Set(saved)
  let n = 0
  a.forEach((id) => {
    if (!b.has(id)) n += 1
  })
  b.forEach((id) => {
    if (!a.has(id)) n += 1
  })
  return n
}

// 扫描安全面板（原单面板）按五域重组（UI-DESIGN §6.19）拆为两个组件：
//   DenyRedlinePanel —— 全局禁扫黑名单卡（config 只读），归「代理与红线」域；
//   ScanArsenalPanel —— nuclei 误报黑名单卡 ＋ 站点截图开关卡（危险能力），
//                       归「扫描与武器库」域（§6.15 同步登记）。
// 两个域各自渲染自己的一半，口径与审计均不变；禁扫黑名单改 config.yaml 重启
// 生效——只做展示与引导，不提供假的可编辑态。

/** 「代理与红线」域：全局禁扫黑名单（config 只读展示）。 */
export function DenyRedlinePanel() {
  const denylistQuery = useQuery({
    queryKey: ['scanner-denylist'],
    queryFn: scannerApi.getDenylist,
  })

  const denylist = denylistQuery.data?.data
  const suffixes = denylist?.deny_domain_suffixes ?? []
  const cidrs = denylist?.deny_cidrs ?? []

  return (
    <Card
      title={
        <div className="flex flex-col gap-1">
          <span className="flex items-center gap-2">
            <Ban className="h-4 w-4" />
            全局禁扫黑名单
          </span>
          <span className="text-xs font-normal leading-relaxed text-muted-foreground">
            与任务级授权边界叠加：命中的目标一律拒绝扫描。生效值来自 config.yaml 的
            scanner.deny_*，需要修改时编辑配置并重启（控制面与扫描节点使用同一份配置）。
          </span>
        </div>
      }
    >
      {denylistQuery.isError ? (
        <ErrorPanel
          error={denylistQuery.error}
          title="禁扫黑名单读取失败"
          onRetry={() => denylistQuery.refetch()}
        />
      ) : (
        <div className="space-y-4">
          <div>
            <div className="mb-1.5 text-sm font-medium">禁扫域名后缀</div>
            {suffixes.length === 0 ? (
              <p className="text-sm text-muted-foreground">未配置（已关闭）</p>
            ) : (
              <div className="flex flex-wrap gap-1.5">
                {suffixes.map((s) => (
                  <Tag key={s} className="font-mono text-xs">
                    *.{s}
                  </Tag>
                ))}
              </div>
            )}
          </div>
          <div>
            <div className="mb-1.5 text-sm font-medium">禁扫网段</div>
            {cidrs.length === 0 ? (
              <p className="text-sm text-muted-foreground">未配置（已关闭）</p>
            ) : (
              <div className="flex flex-wrap gap-1.5">
                {cidrs.map((s) => (
                  <Tag key={s} className="font-mono text-xs">
                    {s}
                  </Tag>
                ))}
              </div>
            )}
          </div>
        </div>
      )}
    </Card>
  )
}

/** 「扫描与武器库」域：nuclei 误报黑名单（可编辑草稿）＋ 站点截图危险能力开关。 */
export function ScanArsenalPanel({ onDirty }: { onDirty?: (count: number) => void }) {
  const { toast } = useToast()
  const confirm = useConfirm()
  const queryClient = useQueryClient()
  const role = useAuthStore((s) => s.user?.role)
  const canWrite = canEdit(role)
  // 站点截图属内容采集类危险能力（UI-DESIGN §6.15）：开启需管理员，
  // 档位比本面板其余可编辑控件更严（operator 只读）。
  const isAdmin = role === 'admin'

  const [input, setInput] = useState('')

  const nucleiQuery = useQuery({
    queryKey: ['nuclei-denylist'],
    queryFn: scannerApi.getNucleiDenylist,
  })

  const [ids, setIds] = useState<string[]>([])
  useEffect(() => {
    // 后端保证 ids 是数组；兜一层 ?? []，旧后端在未配置时给的是 null。
    if (nucleiQuery.data?.data) setIds(nucleiQuery.data.data.ids ?? [])
  }, [nucleiQuery.data])

  const savedIds = nucleiQuery.data?.data?.ids ?? []
  // 脏计数＝草稿与已保存值的对称差条数（新增 ＋ 删除），与其余面板「N 项改动」同口径；
  // 按集合比较，纯排序差异与重复项不计为改动。
  const dirtyCount = denylistDiffCount(ids, savedIds)
  useDirtyReporter(dirtyCount, onDirty)

  const saveMutation = useMutation({
    mutationFn: () => scannerApi.saveNucleiDenylist(ids),
    onSuccess: (res) => {
      setIds(res.data.ids ?? [])
      queryClient.invalidateQueries({ queryKey: ['nuclei-denylist'] })
      toast({ title: '已保存，新任务创建时生效' })
    },
    onError: (e) => toast({ title: getErrorMessage(e, '保存失败'), variant: 'destructive' }),
  })

  const resetDraft = async () => {
    if (dirtyCount === 0) return
    const ok = await confirm({
      title: `放弃 ${dirtyCount} 项改动？`,
      description: '未保存的修改将被丢弃，恢复为已保存值。',
    })
    if (ok) setIds(savedIds)
  }

  const addIds = () => {
    const parts = input
      .split(/[\s,;\n]+/)
      .map((s) => s.trim().toLowerCase())
      .filter(Boolean)
    if (parts.length === 0) return
    const merged = Array.from(new Set([...ids, ...parts])).sort()
    setIds(merged)
    setInput('')
  }

  // —— 站点截图开关（app_settings assets.screenshot.enabled，默认关）——
  const shotQuery = useQuery({
    queryKey: ['screenshot-settings'],
    queryFn: screenshotSettingsApi.get,
  })
  const shotEnabled = shotQuery.data?.data.enabled ?? false

  const shotMutation = useMutation({
    mutationFn: (on: boolean) => screenshotSettingsApi.update(on),
    onSuccess: (res) => {
      queryClient.setQueryData(['screenshot-settings'], res)
      toast({ title: res.message || '站点截图开关已保存' })
    },
    onError: (e) => toast({ title: getErrorMessage(e, '保存失败'), variant: 'destructive' }),
  })

  const toggleShot = async (on: boolean) => {
    // 危险能力开启走 useConfirm 二次确认；关闭直接生效（UI-DESIGN §6.15）。
    if (on) {
      const ok = await confirm({
        title: '开启站点截图？',
        description: '开启后指纹/探活阶段会对命中的站点截图（每任务预算 50 张），截图会对目标发起页面访问。',
        confirmText: '开启',
      })
      if (!ok) return
    }
    shotMutation.mutate(on)
  }

  const configCount = nucleiQuery.data?.data?.config_ids?.length ?? 0

  return (
    <div className="space-y-4">
      <Card
        title={
          <div className="flex flex-col gap-1">
            <span className="flex items-center gap-2">
              <ShieldAlert className="h-4 w-4" />
              Nuclei 误报黑名单
              {dirtyCount > 0 && (
                <Tag color="warning" title={`${dirtyCount} 项改动未保存`}>
                  {dirtyCount}
                </Tag>
              )}
            </span>
            <span className="text-xs font-normal leading-relaxed text-muted-foreground">
              按 template-id 永久排除误报模板（nuclei -eid）。手动扫描、任务流水线与自动验证
              三条链路统一生效；条目即时保存，新任务创建时盖章下发到扫描节点。
            </span>
          </div>
        }
      >
        <div className="space-y-3">
          {canWrite && (
            <div className="flex gap-2">
              <Input
                placeholder="输入 template-id，支持逗号/空格/换行批量粘贴"
                value={input}
                onChange={(e) => setInput(e.target.value)}
                onPressEnter={addIds}
              />
              <Button onClick={addIds}>添加</Button>
            </div>
          )}
          {ids.length === 0 ? (
            <p className="text-sm text-muted-foreground">黑名单为空。</p>
          ) : (
            <div className="flex flex-wrap gap-1.5">
              {ids.map((id) => (
                <Tag
                  key={id}
                  className="font-mono text-xs"
                  closable={canWrite}
                  onClose={() => setIds((prev) => prev.filter((x) => x !== id))}
                >
                  {id}
                </Tag>
              ))}
            </div>
          )}
          <div className="flex flex-wrap items-center justify-between gap-2">
            <p className="flex items-center gap-1 text-xs text-muted-foreground">
              <Info className="h-3.5 w-3.5" />
              {configCount > 0
                ? `config 兜底 ${configCount} 条始终生效`
                : '改动在保存后对新创建的任务生效'}
            </p>
            {canWrite && (
              <div className="flex gap-2">
                <Button
                  icon={<RotateCcw className="h-3.5 w-3.5" />}
                  disabled={dirtyCount === 0}
                  onClick={resetDraft}
                >
                  重置
                </Button>
                <Button
                  type="primary"
                  icon={<Save className="h-4 w-4" />}
                  loading={saveMutation.isPending}
                  disabled={dirtyCount === 0}
                  onClick={() => saveMutation.mutate()}
                >
                  保存{dirtyCount > 0 ? ` ${dirtyCount} 项改动` : ''}
                </Button>
              </div>
            )}
          </div>
        </div>
      </Card>

      <Card
        title={
          <div className="flex flex-col gap-1">
            <span className="flex items-center gap-2">
              <Camera className="h-4 w-4" />
              站点截图
            </span>
            <span className="text-xs font-normal leading-relaxed text-muted-foreground">
              开启后指纹/探活阶段对命中站点截图，预算每任务 50 张。关闭后新任务不再截图，
              已存截图保留可看；改动即时生效。
            </span>
          </div>
        }
      >
        {shotQuery.isError ? (
          <ErrorPanel
            error={shotQuery.error}
            title="截图开关读取失败"
            onRetry={() => shotQuery.refetch()}
          />
        ) : (
          <div className="flex items-center justify-between">
            <p className="text-sm">
              {shotEnabled ? (
                <span className="text-ok">已开启</span>
              ) : (
                <span className="text-muted-foreground">未开启{!isAdmin && '（仅管理员可修改）'}</span>
              )}
            </p>
            <Switch
              checked={shotEnabled}
              disabled={!isAdmin}
              loading={shotQuery.isPending || shotMutation.isPending}
              onChange={toggleShot}
            />
          </div>
        )}
      </Card>
    </div>
  )
}
