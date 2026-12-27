import { useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { Badge, Button, Card } from 'antd'
import { ArrowUpCircle, RefreshCw } from 'lucide-react'

import { systemApi, type VersionInfo } from '@/api/system'
import { useAuthStore } from '@/store/auth'
import { SystemUpdateDialog } from '@/components/system/SystemUpdateDialog'

// 设置 → 系统运维 · 在线更新（UI-DESIGN §6.21）。
// 更新流程本体（版本对照 / 前置检提示 / 触发 / 进度 / 409 在途互斥）都在既有
// SystemUpdateDialog（与顶栏版本徽标同款，只补前置检与互斥、不重建弹窗）；
// 本面板是设置域的入口卡：版本对照 ＋ 打开更新弹窗，不复制任何更新逻辑。
export function SystemUpdatePanel() {
  const [open, setOpen] = useState(false)
  const isAdmin = useAuthStore((s) => s.user?.role) === 'admin'

  // 与顶栏 SystemUpdateButton 同一 queryKey：TanStack Query 共享缓存，不重复请求
  const version = useQuery({
    queryKey: ['system-version'],
    queryFn: () => systemApi.version(),
    refetchInterval: 30 * 60 * 1000,
    staleTime: 5 * 60 * 1000,
  })
  const info: VersionInfo | undefined = version.data?.data
  const hasUpdate = !!info?.has_update

  return (
    <Card title="在线更新">
      <div className="flex items-center justify-between gap-4">
        <div className="flex items-center gap-6">
          <div>
            <p className="text-muted-foreground text-xs">当前版本</p>
            <p className="font-mono text-sm font-semibold">{info?.current || '—'}</p>
          </div>
          <div className="text-muted-foreground/50">→</div>
          <div>
            <p className="text-muted-foreground text-xs">GitHub 最新版</p>
            {version.isLoading ? (
              <RefreshCw className="h-4 w-4 animate-spin text-muted-foreground" />
            ) : (
              <p className="font-mono text-sm font-semibold">
                {info?.latest || <span className="text-muted-foreground">检测失败</span>}
              </p>
            )}
          </div>
          {!hasUpdate && !version.isLoading && (
            <p className="text-muted-foreground text-sm">
              {info?.error
                ? `检测失败：${info.error}`
                : info?.current === 'dev'
                  ? '当前为源码构建（dev）。'
                  : '已是最新版本。'}
            </p>
          )}
        </div>
        <Badge dot={hasUpdate} offset={[-2, 2]}>
          <Button
            type={hasUpdate ? 'primary' : 'default'}
            icon={<ArrowUpCircle className="h-4 w-4" />}
            onClick={() => {
              version.refetch()
              setOpen(true)
            }}
          >
            {hasUpdate ? `更新到 ${info?.latest}` : '检查更新'}
          </Button>
        </Badge>
      </div>
      {!isAdmin && (
        <p className="text-muted-foreground mt-3 text-xs">仅管理员可执行更新，请联系管理员。</p>
      )}

      <SystemUpdateDialog
        open={open}
        onClose={() => setOpen(false)}
        info={info}
        loading={version.isLoading}
      />
    </Card>
  )
}
