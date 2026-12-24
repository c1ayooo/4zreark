import { Button, Tag } from 'antd'
import { AlertTriangle, CheckCircle2, Download, RefreshCw, XCircle } from 'lucide-react'

// RuntimeToolRow 与 toolruntime 的 ToolRow 同款视觉：自带浏览器（rod 托管）
// 用这行渲染进工具列表（PoC 引擎已改为内置 neutron 进程内引擎，不再经此行渲染更新按钮）。
// 数据形状由调用方适配（各自状态源 → 这里的纯展示 props）。
export interface RuntimeToolRowProps {
  name: string
  description?: string
  installed: boolean
  version?: string
  detail?: string
  updateAvailable?: boolean
  updateBusy?: boolean
  updateLabel?: string
  onUpdate?: () => void
  note?: string
}

export default function RuntimeToolRow({
  name,
  description,
  installed,
  version,
  detail,
  updateAvailable,
  updateBusy,
  updateLabel,
  onUpdate,
  note,
}: RuntimeToolRowProps) {
  const badge = !installed ? (
    <Tag className="inline-flex items-center gap-1 border-transparent bg-rose-600 text-white">
      <XCircle className="h-3 w-3" /> 未安装
    </Tag>
  ) : updateAvailable ? (
    <Tag className="inline-flex items-center gap-1 border-transparent bg-amber-600 text-white">
      <AlertTriangle className="h-3 w-3" /> 已安装 · 有新版本
    </Tag>
  ) : (
    <Tag className="inline-flex items-center gap-1 border-transparent bg-emerald-600 text-white">
      <CheckCircle2 className="h-3 w-3" /> 已安装
    </Tag>
  )
  return (
    <div className="grid gap-2 rounded-md border p-3">
      <div className="flex flex-wrap items-center gap-2">
        <span className="font-medium">{name}</span>
        {badge}
        {description && <span className="text-xs text-muted-foreground">{description}</span>}
      </div>
      <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-muted-foreground">
        <span>
          已装{' '}
          <span className={installed ? 'text-foreground' : 'font-medium text-rose-600'}>
            {installed ? version || '已安装' : '未安装'}
          </span>
        </span>
        {detail && <span>{detail}</span>}
      </div>
      {onUpdate && (
        <div className="flex flex-wrap items-center gap-2">
          <Button
            size="small"
            icon={<Download className="h-3 w-3" />}
            loading={updateBusy}
            onClick={onUpdate}
          >
            {updateLabel || '安装/更新'}
          </Button>
          {installed && (
            <Button size="small" icon={<RefreshCw className="h-3 w-3" />} onClick={onUpdate}>
              检查
            </Button>
          )}
        </div>
      )}
      {note && <div className="text-xs text-amber-600">{note}</div>}
    </div>
  )
}
