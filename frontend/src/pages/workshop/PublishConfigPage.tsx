import { useEffect, useMemo, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Button, Switch } from 'antd'
import { intelModuleApi, type IntelModuleSwitch } from '@/api/intel'
import PublishConfigForm from '@/components/publish/PublishConfigForm'
import Tag from '@/components/intel/Tag'
import { useConfirm } from '@/components/common/confirm-provider'
import { useToast } from '@/components/ui/use-toast'
import { getErrorMessage } from '@/lib/errors'

// 发布配置页（模板工坊，2026-12-30 自情报模块设置弹窗「发布」区平移收拢）：
// 发布总开关（危险能力，打开需确认并写审计）＋ 发布令牌 / 仓址 / 分支（三个发布共用）。

export default function PublishConfigPage() {
  const confirm = useConfirm()
  const { toast } = useToast()
  const queryClient = useQueryClient()
  const [draft, setDraft] = useState<Record<string, string>>({})

  const query = useQuery({ queryKey: ['intel-module-settings'], queryFn: () => intelModuleApi.switches() })
  const switches = useMemo(() => query.data ?? [], [query.data])

  // 只管发布相关开关；其余开关仍在情报模块设置弹窗。
  const pubSwitches = useMemo(() => switches.filter((sw) => sw.name === 'publish'), [switches])

  useEffect(() => {
    if (!query.data) return
    setDraft(Object.fromEntries(query.data.map((sw) => [sw.name, sw.value])))
  }, [query.data])

  const save = useMutation({
    mutationFn: async () => {
      const patch: Record<string, boolean | string> = {}
      const turningOn: IntelModuleSwitch[] = []
      for (const sw of pubSwitches) {
        const next = draft[sw.name]
        if (next === undefined || next === sw.value) continue
        const on = next === 'true'
        patch[sw.name] = on
        if (on) turningOn.push(sw)
      }
      // 危险能力确认：对外推送默认关，打开前二次确认；开启与关闭都写操作日志。
      for (const sw of turningOn) {
        const ok = await confirm({
          title: `开启「${sw.label}」？`,
          description:
            '把通过审计的已验证载体推送到模板仓，属于对外推送。开启与之后的关闭都会写入操作日志。',
          confirmText: '开启',
        })
        if (!ok) return null
      }
      return intelModuleApi.save(patch)
    },
    onSuccess: (data) => {
      if (!data) return // 用户取消确认
      queryClient.setQueryData(['intel-module-settings'], data)
      toast({ title: '发布开关已保存' })
    },
    onError: (err) => {
      toast({ title: getErrorMessage(err, '保存失败'), variant: 'destructive' })
    },
  })

  const dirty = pubSwitches.some((sw) => draft[sw.name] !== undefined && draft[sw.name] !== sw.value)

  return (
    <div className="space-y-5">
      <section className="space-y-3">
        <div>
          <h2 className="text-base font-semibold">发布开关</h2>
          <p className="text-sm text-muted-foreground">
            载体发布到模板仓的总闸，默认关闭；指纹反哺、PoC 载体、学得词表三个发布共用。属于危险能力默认关闭，
            管理员显式开启并留审计。
          </p>
        </div>
        <div className="rounded-md border bg-muted/20 p-4">
          {query.isPending ? (
            <p className="py-2 text-center text-sm text-muted-foreground">正在读取设置…</p>
          ) : query.isError ? (
            <p className="text-sm text-muted-foreground">
              设置读取失败：{getErrorMessage(query.error, '未知错误')}
            </p>
          ) : pubSwitches.length === 0 ? (
            <p className="text-sm text-muted-foreground">当前实例没有发布开关（服务未装配）</p>
          ) : (
            <div className="divide-y divide-border/60">
              {pubSwitches.map((sw) => {
                const value = draft[sw.name] ?? sw.value
                return (
                  <div key={sw.name} className="flex items-center justify-between gap-6 py-1">
                    <div className="flex items-center gap-2">
                      <span className="text-[13px] font-medium">{sw.label}</span>
                      {sw.audit && <Tag tone="core">需审计</Tag>}
                    </div>
                    <Switch
                      size="small"
                      checked={value === 'true'}
                      onChange={(v) => setDraft((p) => ({ ...p, [sw.name]: v ? 'true' : 'false' }))}
                      aria-label={sw.label}
                    />
                  </div>
                )
              })}
            </div>
          )}
          <div className="flex justify-end pt-3">
            <Button size="small" type="primary" disabled={!dirty || save.isPending} onClick={() => save.mutate()}>
              {save.isPending ? '保存中…' : '保存开关'}
            </Button>
          </div>
        </div>
      </section>

      <section className="space-y-3">
        <div>
          <h2 className="text-base font-semibold">令牌与仓址</h2>
          <p className="text-sm text-muted-foreground">
            发布令牌独立于 GitHub 监控令牌池，secretbox 加密落库，界面只显示掩码、永不回显。
          </p>
        </div>
        <PublishConfigForm />
      </section>
    </div>
  )
}
