// 策略三档预设（UI-DESIGN §6.6；对应 ARL fast / normal / deep，arl-baseline §2）。
// 原定义在 pages/policies/PolicyPage.tsx，一步式建组（QuickStartDialog）要按同一份
// 预设下发，迁到 lib 公用——同一件事两个写入口必然分叉。
import type { PolicyConfig } from '@/api/policies'

export type PresetId = 'fast' | 'normal' | 'deep'

export const PRESET_MODULES: Record<PresetId, string[]> = {
  fast: ['subdomain', 'port_scan', 'fingerprint', 'crawler'],
  normal: ['subdomain', 'port_scan', 'fingerprint', 'crawler', 'service_detect', 'file_leak'],
  deep: [
    'subdomain',
    'takeover',
    'port_scan',
    'fingerprint',
    'crawler',
    'service_detect',
    'dir_scan',
    'file_leak',
    'exposure_scan',
    'clue_hunt',
    'vhost',
  ],
}

export const PRESETS: Array<{ id: PresetId; label: string; desc: string }> = [
  { id: 'fast', label: '快速侦查', desc: '子域枚举 ＋ 端口扫描 ＋ 指纹 ＋ 爬虫；跳过 CDN 开' },
  { id: 'normal', label: '常规探测', desc: '快速侦查 ＋ 服务识别 ＋ 文件泄露；跳过 CDN 开' },
  {
    id: 'deep',
    label: '深度全量',
    desc: '全部模块：再加目录扫描、暴露面探测、存量线索、子域名接管、虚拟主机；跳过 CDN 关',
  },
]

/** 预设展开的面板默认值：模块集 ＋ 端口模式 ＋ 单目标节奏 ＋ 跳过 CDN（深度全量刻意更保守）。 */
export function presetConfig(id: PresetId): PolicyConfig {
  return {
    scan_types: [...PRESET_MODULES[id]],
    port_scan_mode: id === 'deep' ? 'full' : id === 'normal' ? 'top1000' : 'quick',
    rate_per_sec: id === 'deep' ? 3 : 10,
    target_delay_ms: id === 'deep' ? 1500 : 300,
    skip_cdn: id !== 'deep',
  }
}
