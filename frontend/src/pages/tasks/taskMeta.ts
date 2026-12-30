import type { ProgressDetails, Task } from '@/api/tasks'

// 任务域共享元数据:状态/扫描类型的中文标签与次要 Tag 类名。
// 此前在 TasksPage/TaskDetailPage/ProjectDetailPage 各写一份,现收敛于此。

export const TAG_SECONDARY = 'border-transparent bg-secondary text-secondary-foreground'

export const TASK_STATUS_LABELS: Record<string, string> = {
  pending: '等待中',
  running: '运行中',
  paused: '已暂停',
  completed: '已完成',
  failed: '失败',
  cancelled: '已取消',
}

export const getStatusLabel = (status: string) => TASK_STATUS_LABELS[status] || status

// 任务类型（models.TaskType）→ 中文（§6.9 筛选写 URL：?type=）。
// 键集同时是筛选下拉与 URL 合法值白名单，覆盖后端全量类型（models/task.go）；
// service_detect 是前端历史值，与 service_identify 同义（models/task.go:31）；
// 未收录的值回退显示原值。文案与项目详情列 taskTypeLabel（projects/components/columns.tsx）对齐。
export const TASK_TYPE_LABELS: Record<string, string> = {
  full: '全量扫描',
  collection: '信息收集',
  asset_discovery: '资产发现',
  subdomain: '子域名扫描',
  takeover: '子域名接管',
  port_scan: '端口扫描',
  fingerprint: '指纹识别',
  vuln_scan: '漏洞扫描',
  dir_scan: '目录扫描',
  crawler: '爬虫扫描',
  service_detect: '服务识别',
  service_identify: '服务识别',
  exposure_scan: '暴露面探测',
  clue_hunt: '存量线索',
  bruteforce: '弱口令',
  monitor: '页面监控',
  custom: '自定义组合',
}

// 列表专用状态文案（UI-DESIGN §6.9）：运行中任务在列表里显示「进行中 · 阶段名」，
// 筛选下拉与指标卡仍用「运行中」（与详情页 TASK_STATUS_LABELS 保持一致）。
export const LIST_STATUS_LABELS: Record<string, string> = { ...TASK_STATUS_LABELS, running: '进行中' }

export const getListStatusLabel = (status: string) => LIST_STATUS_LABELS[status] || status

// 流水线模块标识 → 中文阶段名。键来自后端 service/pipeline 各模块的 name
//（经 progress_details.current_module / modules 下发），文案对齐任务创建页
// TaskCreateForm 的模块叫法；未收录的模块回退显示原值。
export const TASK_MODULE_LABELS: Record<string, string> = {
  SubdomainScan: '子域名枚举',
  DomainVerify: '子域名验证',
  PortScanPreparation: '端口预处理',
  PortScan: '端口扫描',
  HttpProbe: '存活探测',
  Fingerprint: '指纹识别',
  Crawler: 'Web 爬虫',
  DirScan: '目录扫描',
  SensitiveInfo: '敏感信息',
  FileLeak: '文件泄露',
  JSAudit: 'JS 审计',
  WihProbe: '接口探测',
  Vhost: '虚拟主机',
  VulnScan: '漏洞扫描',
  ResultCollector: '结果归集',
}

export const getModuleLabel = (module: string) => TASK_MODULE_LABELS[module] || module

// 阶段异常计数（UI-DESIGN §6.9「阶段异常态」）：progress_details.modules 里 status
// === 'failed' 的模块；列表状态列拼「完成 · N 阶段异常」，详情页逐模块红色叉标。
export function moduleFailures(progressDetails?: ProgressDetails): string[] {
  if (!progressDetails?.modules) return []
  return Object.entries(progressDetails.modules)
    .filter(([, m]) => m.status === 'failed')
    .map(([name]) => name)
}

// 从 progress_details 推导运行中任务的当前阶段：
// 优先 current_module（master 直写），兜底在 modules 里找 status==='running' 的模块；
// 两者都没有（刚启动尚未上报）返回空串。
export function getRunningStage(progressDetails?: ProgressDetails): string {
  if (!progressDetails) return ''
  if (progressDetails.current_module) return progressDetails.current_module
  const running = Object.entries(progressDetails.modules ?? {}).find(
    ([, m]) => m.status === 'running',
  )
  return running?.[0] ?? ''
}

export const scanTypeLabels: Record<string, string> = {
  subdomain: '子域名枚举',
  takeover: '子域名接管',
  port_scan: '端口扫描',
  fingerprint: '指纹识别',
  crawler: 'Web 爬虫',
  dir_scan: '目录扫描',
  sensitive: '敏感信息',
  file_leak: '文件泄露',
  vhost: 'Vhost 绑定',
  vuln_scan: '漏洞扫描',
  service_detect: '服务识别',
  exposure_scan: '暴露面探测',
  clue_hunt: '存量线索',
}

export type TaskMetaLike = Pick<Task, 'type' | 'status' | 'projectId' | 'nodeId' | 'createdAt' | 'targets'> & {
  config: Task['config']
}

export function taskConfigSummary(task: TaskMetaLike): { label: string; value: string }[] {
  return [
    { label: '任务类型', value: task.type },
    { label: '归属资产组', value: `#${task.projectId ?? 0}` },
    { label: '执行节点', value: task.nodeId || '自动选择' },
    {
      label: '扫描节奏',
      value: task.config.rate_per_sec
        ? `${task.config.rate_per_sec} req/s · 目标间隔 ${task.config.target_delay_ms ?? 0}ms`
        : '默认（未显式限速）',
    },
    { label: '端口模式', value: task.config.port_scan_mode || 'quick' },
    { label: '超时 / 并发', value: `${task.config.timeout ?? '默认'}s / ${task.config.concurrent ?? '默认'}` },
  ]
}
