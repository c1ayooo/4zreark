import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { notifyApi } from '@/api/notify'
import { Switch } from 'antd'
import { useToast } from '@/components/ui/use-toast'
import { getErrorMessage } from '@/lib/errors'

// 全局通知对象（事件源开关）Tab（管理员）：自基座 NotifyPage「通知对象」页签原样迁移
// （该页面已删除，由 /settings 的「全局通知」页签挂载）。/notify/sources 读取与开关调用保持不变。

export default function AdminSourcesTab() {
  const { toast } = useToast()
  const queryClient = useQueryClient()

  // 通知对象（事件源开关）
  const { data: sourcesData, isLoading: sourcesLoading } = useQuery({
    queryKey: ['notify-sources'],
    queryFn: notifyApi.listSources,
  })

  const setSourceMutation = useMutation({
    mutationFn: ({ key, enabled }: { key: string; enabled: boolean }) =>
      notifyApi.setSourceEnabled(key, enabled),
    onSuccess: (_d, vars) => {
      queryClient.invalidateQueries({ queryKey: ['notify-sources'] })
      toast({ title: vars.enabled ? '已开启通知' : '已关闭该类通知' })
    },
    onError: (e) => toast({ title: getErrorMessage(e, '设置失败'), variant: 'destructive' }),
  })

  return (
    <div className="space-y-3">
      <p className="text-sm text-muted-foreground">
        按事件类型开关：关闭后该类事件不再进入任何渠道与站内铃铛。
      </p>
      <div className="divide-y rounded-lg border">
        {sourcesLoading ? (
          <div className="py-8 text-center text-sm text-muted-foreground">加载中...</div>
        ) : (
          (sourcesData?.data ?? []).map((s) => (
            <div key={s.key}>
              <div className="flex items-center justify-between gap-4 px-4 py-3">
                <div className="min-w-0">
                  <span className="text-sm font-medium">{s.label}</span>
                  <span className="ml-3 text-xs text-muted-foreground">
                    {s.description}
                  </span>
                </div>
                <Switch
                  size="small"
                  checked={s.enabled}
                  disabled={setSourceMutation.isPending}
                  onChange={(enabled) =>
                    setSourceMutation.mutate({ key: s.key, enabled })
                  }
                />
              </div>
              {s.children?.map((c) => (
                <div
                  key={c.key}
                  className="flex items-center justify-between gap-4 border-t bg-muted/30 px-4 py-2.5 pl-8"
                >
                  <div className="min-w-0 text-sm">
                    {c.label}
                    <span className="ml-3 text-xs text-muted-foreground">
                      {c.description}
                    </span>
                  </div>
                  <Switch
                    size="small"
                    checked={c.enabled}
                    disabled={setSourceMutation.isPending}
                    onChange={(enabled) =>
                      setSourceMutation.mutate({ key: c.key, enabled })
                    }
                  />
                </div>
              ))}
            </div>
          ))
        )}
      </div>
    </div>
  )
}
