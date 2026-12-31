import type { LucideIcon } from 'lucide-react'
import {
  Boxes,
  Check,
  Compass,
  FileWarning,
  Fingerprint,
  FolderSearch,
  Globe,
  Link2,
  Network,
  Radar,
  ScanSearch,
  Server,
  ShieldAlert,
  Waypoints,
  X,
} from 'lucide-react'
import { Button } from 'antd'
import { cn } from '@/lib/utils'

/**
 * 扫描模块分组与展示元数据。
 *
 * 这里只负责「怎么展示 / 怎么分组」，不改变任何 scan type id：
 * 勾选结果仍原样写入 TaskConfig.scanTypes，提交时仍由 splitScanTypes 拆成
 * 流水线模块与独立执行器类型（见 lib/scanTypes.ts）。新增或调整模块时
 * 只改这里与 TaskCreateForm 的模块参数面板，不要改 id。
 */
export type ScanModuleGroupId = 'recon' | 'mapping' | 'risk' | 'standalone'

/** 推荐程度提示：核心常用 / 可选 / 主动探测（默认不勾选） */
export type ScanModuleTier = 'core' | 'optional' | 'proactive'

export interface ScanModuleMeta {
  id: string
  label: string
  description: string
  group: ScanModuleGroupId
  icon: LucideIcon
  /** 图标底色与文字色（浅色/暗色主题共用） */
  iconClass: string
  tier: ScanModuleTier
  /** 独立执行器类型：勾选后自动拆为单独任务提交 */
  standalone?: boolean
}

export interface ScanModuleGroupMeta {
  id: ScanModuleGroupId
  label: string
  description: string
  icon: LucideIcon
  iconClass: string
}

export const SCAN_MODULE_GROUPS: ScanModuleGroupMeta[] = [
  {
    id: 'recon',
    label: '信息收集',
    description: '发现域名、指纹与接管风险',
    icon: Globe,
    iconClass: 'text-sky-600 dark:text-sky-400',
  },
  {
    id: 'mapping',
    label: '资产测绘',
    description: '摸清端口、站点结构与隐藏目录',
    icon: Network,
    iconClass: 'text-indigo-600 dark:text-indigo-400',
  },
  {
    id: 'risk',
    label: '风险检测',
    description: '检测已知漏洞与泄露文件',
    icon: ShieldAlert,
    iconClass: 'text-rose-600 dark:text-rose-400',
  },
  {
    id: 'standalone',
    label: '独立任务',
    description: '各自独立执行器，勾选后自动拆成单独任务提交',
    icon: Boxes,
    iconClass: 'text-emerald-600 dark:text-emerald-400',
  },
]

export const SCAN_MODULES: ScanModuleMeta[] = [
  {
    id: 'subdomain',
    label: '子域名枚举',
    description: '发现子域名',
    group: 'recon',
    icon: Globe,
    iconClass: 'border-sky-500/30 bg-sky-500/10 text-sky-600 dark:text-sky-400',
    tier: 'core',
  },
  {
    id: 'fingerprint',
    label: '指纹识别',
    description: '识别目标指纹',
    group: 'recon',
    icon: Fingerprint,
    iconClass: 'border-violet-500/30 bg-violet-500/10 text-violet-600 dark:text-violet-400',
    tier: 'core',
  },
  {
    id: 'takeover',
    label: '子域名接管',
    description: '检测子域名接管漏洞',
    group: 'recon',
    icon: Link2,
    iconClass: 'border-amber-500/30 bg-amber-500/10 text-amber-600 dark:text-amber-400',
    tier: 'optional',
  },
  {
    id: 'port_scan',
    label: '端口扫描',
    description: '扫描开放端口',
    group: 'mapping',
    icon: Network,
    iconClass: 'border-indigo-500/30 bg-indigo-500/10 text-indigo-600 dark:text-indigo-400',
    tier: 'core',
  },
  {
    id: 'crawler',
    label: 'Web爬虫',
    description: '爬取网站URL和接口',
    group: 'mapping',
    icon: Compass,
    iconClass: 'border-cyan-500/30 bg-cyan-500/10 text-cyan-600 dark:text-cyan-400',
    tier: 'core',
  },
  {
    id: 'dir_scan',
    label: '目录扫描',
    description: '扫描敏感目录',
    group: 'mapping',
    icon: FolderSearch,
    iconClass: 'border-teal-500/30 bg-teal-500/10 text-teal-600 dark:text-teal-400',
    tier: 'core',
  },
  {
    id: 'vhost',
    label: '虚拟主机',
    description: '同 IP 多域名 Host 绑定发现（主动探测，默认不勾选）',
    group: 'mapping',
    icon: Waypoints,
    iconClass: 'border-lime-600/30 bg-lime-500/10 text-lime-700 dark:text-lime-400',
    tier: 'proactive',
  },
  {
    id: 'vuln_scan',
    label: '漏洞扫描',
    description: '检测已知漏洞',
    group: 'risk',
    icon: ShieldAlert,
    iconClass: 'border-rose-500/30 bg-rose-500/10 text-rose-600 dark:text-rose-400',
    tier: 'core',
  },
  {
    id: 'file_leak',
    label: '文件泄露',
    description: '.git/.env/备份等文件泄露探测（主动请求，默认不勾选）',
    group: 'risk',
    icon: FileWarning,
    iconClass: 'border-orange-500/30 bg-orange-500/10 text-orange-600 dark:text-orange-400',
    tier: 'proactive',
  },
  {
    id: 'service_detect',
    label: '服务识别',
    description: '真实协议握手识别服务类型和版本',
    group: 'standalone',
    icon: Server,
    iconClass: 'border-emerald-500/30 bg-emerald-500/10 text-emerald-600 dark:text-emerald-400',
    tier: 'optional',
    standalone: true,
  },
  {
    id: 'exposure_scan',
    label: '暴露面探测',
    description: '无凭据探测 Redis/ES/FTP 等匿名暴露',
    group: 'standalone',
    icon: Radar,
    iconClass: 'border-red-500/30 bg-red-500/10 text-red-600 dark:text-red-400',
    tier: 'optional',
    standalone: true,
  },
  {
    id: 'clue_hunt',
    label: '存量线索',
    description: 'Wayback 遗留端点 / CDN 源站 / 云资源 / SaaS',
    group: 'standalone',
    icon: ScanSearch,
    iconClass: 'border-fuchsia-500/30 bg-fuchsia-500/10 text-fuchsia-600 dark:text-fuchsia-400',
    tier: 'optional',
    standalone: true,
  },
]

const TIER_LABELS: Record<ScanModuleTier, string> = {
  core: '常用',
  optional: '可选',
  proactive: '主动探测',
}

const TIER_BADGE_CLASSES: Record<ScanModuleTier, string> = {
  core: 'bg-primary/10 text-primary',
  optional: 'bg-muted text-muted-foreground',
  proactive: 'bg-amber-500/10 text-amber-700 dark:text-amber-400',
}

export function getScanModuleMeta(id: string): ScanModuleMeta | undefined {
  return SCAN_MODULES.find((m) => m.id === id)
}

export interface ScanModulePickerProps {
  /** 已选模块 id 列表（即 TaskConfig.scanTypes） */
  value: string[]
  /** 勾选变化：返回新的 id 列表（保持勾选顺序，不改变 id） */
  onChange: (next: string[]) => void
  /** 页面入口开启信息收集预设时为 true：提示可留空由后端决定组合 */
  collectionPresetActive?: boolean
  disabled?: boolean
}

/**
 * 扫描模块选择器：按 信息收集 / 资产测绘 / 风险检测 / 独立任务 分组展示卡片，
 * 每张卡片带图标、配色、中文说明与 常用/可选/主动探测 提示。
 * 不持有状态，完全受控于 TaskCreateForm 的 formData.config.scanTypes。
 */
export default function ScanModulePicker({
  value,
  onChange,
  collectionPresetActive = false,
  disabled = false,
}: ScanModulePickerProps) {
  const selected = new Set(value)

  const toggle = (id: string) => {
    if (disabled) return
    if (selected.has(id)) {
      onChange(value.filter((v) => v !== id))
    } else {
      onChange([...value, id])
    }
  }

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div className="min-w-0 space-y-1">
          <div className="flex flex-wrap items-center gap-2">
            <label className="text-sm font-medium">
              扫描模块 {!collectionPresetActive && <span className="text-destructive">*</span>}
            </label>
            <span
              className={cn(
                'rounded-full border px-2 py-px text-[11px] font-medium tabular-nums',
                value.length > 0 || collectionPresetActive
                  ? 'border-primary/30 bg-primary/10 text-primary'
                  : 'border-destructive/30 bg-destructive/10 text-destructive',
              )}
            >
              {value.length > 0
                ? `已选 ${value.length} 个，覆盖预设`
                : collectionPresetActive
                  ? '由信息收集预设决定，可不勾选'
                  : '必填：至少选 1 个'}
            </span>
          </div>
          <p className="text-xs leading-relaxed text-muted-foreground">
            {collectionPresetActive
              ? '不勾选表示完全交给预设；如勾选了流水线模块，则以所选模块覆盖预设；独立任务模块（服务识别/暴露面探测/存量线索）始终单独拆单。'
              : '至少选择 1 个模块。标「常用」为推荐组合，标「可选 / 主动探测」的模块按需勾选；主动探测模块默认不勾选。'}
          </p>
        </div>
        {value.length > 0 && (
          <Button
            size="small"
            type="text"
            className="h-7 shrink-0 px-2 text-xs text-muted-foreground hover:text-foreground"
            icon={<X className="h-3.5 w-3.5" />}
            disabled={disabled}
            onClick={() => onChange([])}
          >
            清空模块
          </Button>
        )}
      </div>

      <div className="space-y-3">
        {SCAN_MODULE_GROUPS.map((group) => {
          const modules = SCAN_MODULES.filter((m) => m.group === group.id)
          const GroupIcon = group.icon
          const groupSelected = modules.filter((m) => selected.has(m.id)).length
          return (
            <section
              key={group.id}
              aria-label={group.label}
              className="rounded-lg border border-border bg-muted/20 p-2.5 sm:p-3"
            >
              <header className="mb-2 flex flex-wrap items-center gap-x-2 gap-y-1">
                <span className="flex items-center gap-1.5">
                  <GroupIcon className={cn('h-4 w-4 shrink-0', group.iconClass)} />
                  <h4 className="text-sm font-semibold text-foreground">{group.label}</h4>
                </span>
                <span className="text-xs text-muted-foreground">{group.description}</span>
                {groupSelected > 0 && (
                  <span className="ml-auto rounded-full bg-primary/10 px-2 py-px text-[11px] font-medium tabular-nums text-primary">
                    已选 {groupSelected}/{modules.length}
                  </span>
                )}
              </header>
              <div className="grid grid-cols-1 gap-2 sm:grid-cols-2 xl:grid-cols-3">
                {modules.map((mod) => {
                  const checked = selected.has(mod.id)
                  const Icon = mod.icon
                  return (
                    <button
                      key={mod.id}
                      type="button"
                      role="checkbox"
                      aria-checked={checked}
                      aria-label={`${mod.label}：${mod.description}`}
                      disabled={disabled}
                      onClick={() => toggle(mod.id)}
                      className={cn(
                        'group flex w-full items-start gap-2.5 rounded-lg border p-2.5 text-left transition-colors',
                        'focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-offset-1 focus-visible:ring-offset-background',
                        disabled ? 'cursor-not-allowed opacity-60' : 'cursor-pointer',
                        checked
                          ? 'border-primary bg-primary/10 shadow-sm'
                          : 'border-border bg-card hover:border-primary/40 hover:bg-muted/60',
                      )}
                    >
                      <span
                        className={cn(
                          'mt-0.5 flex h-8 w-8 shrink-0 items-center justify-center rounded-md border',
                          mod.iconClass,
                        )}
                      >
                        <Icon className="h-4 w-4" />
                      </span>
                      <span className="min-w-0 flex-1 space-y-1">
                        <span className="flex flex-wrap items-center gap-1.5">
                          <span
                            className={cn(
                              'text-sm font-medium',
                              checked ? 'text-primary' : 'text-foreground',
                            )}
                          >
                            {mod.label}
                          </span>
                          <span
                            className={cn(
                              'rounded px-1.5 py-px text-[10px] font-medium leading-relaxed',
                              TIER_BADGE_CLASSES[mod.tier],
                            )}
                          >
                            {TIER_LABELS[mod.tier]}
                          </span>
                          {mod.standalone && (
                            <span className="rounded bg-muted px-1.5 py-px text-[10px] text-muted-foreground">
                              独立拆单
                            </span>
                          )}
                        </span>
                        <span className="block text-xs leading-relaxed text-muted-foreground">
                          {mod.description}
                        </span>
                      </span>
                      <span
                        aria-hidden="true"
                        className={cn(
                          'mt-1 flex h-4 w-4 shrink-0 items-center justify-center rounded border transition-colors',
                          checked
                            ? 'border-primary bg-primary text-primary-foreground'
                            : 'border-border bg-transparent',
                        )}
                      >
                        {checked && <Check className="h-3 w-3" />}
                      </span>
                    </button>
                  )
                })}
              </div>
            </section>
          )
        })}
      </div>
    </div>
  )
}
