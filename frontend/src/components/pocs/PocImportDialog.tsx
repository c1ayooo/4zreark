import { useEffect, useRef, useState, type ChangeEvent, type DragEvent } from 'react'
import { useQueryClient } from '@tanstack/react-query'
import { Button, Modal } from 'antd'
import {
  AlertCircle,
  CheckCircle2,
  FileArchive,
  Info,
  Loader2,
  RotateCcw,
  UploadCloud,
  X,
} from 'lucide-react'
import api, { type ApiResponse } from '@/lib/api'
import { useToast } from '@/components/ui/use-toast'
import { getErrorMessage } from '@/lib/errors'
import { cn } from '@/lib/utils'

/**
 * 前端入口校验上限：后端全局 MaxBodyLimit(32MiB) 卡的是整个请求体（含 multipart 边界与
 * 文件头），这里保守取 30MB 留出开销，超过即在浏览器端拒绝，避免上传完才收到 413。
 */
export const POC_ZIP_MAX_BYTES = 30 * 1024 * 1024

const ZIP_MIME_TYPES = new Set([
  'application/zip',
  'application/x-zip-compressed',
  'application/x-zip',
  'application/x-compressed',
  'application/octet-stream',
  'multipart/x-zip',
])

/** 后端 POST /api/pocs/import 实际返回的 data 形状（api/poc_handler.go ImportPOCsFromZip） */
interface RawPocImportResult {
  imported?: number
  failed?: number
  skipped?: number
  errors?: string[] | null
  // 兼容 api/pocs.ts 旧 POCImportResult 声明里的字段（后端当前不返回，用于类型收敛）
  totalFiles?: number
  failedFiles?: string[]
  skippedFiles?: string[]
}

export interface PocImportSummary {
  imported: number
  skipped: number
  failed: number
  errors: string[]
}

export interface PocImportDialogProps {
  open: boolean
  onClose: () => void
  /** 导入成功并刷新 ['pocs'] 之后回调（页面可借此回到第一页） */
  onImported?: (result: PocImportSummary) => void
}

function formatFileSize(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes < 0) return '-'
  if (bytes < 1024) return `${bytes} B`
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`
  return `${(bytes / 1024 / 1024).toFixed(2)} MB`
}

/** 校验选中的文件：仅 .zip，非空，不超过 POC_ZIP_MAX_BYTES */
export function validatePocZip(file: File): string | null {
  const nameOk = /\.zip$/i.test(file.name)
  const mimeOk = !file.type || ZIP_MIME_TYPES.has(file.type.toLowerCase())
  if (!nameOk || !mimeOk) return '仅支持 .zip 格式的压缩包'
  if (file.size <= 0) return 'ZIP 文件为空，无法导入'
  if (file.size > POC_ZIP_MAX_BYTES) {
    return `文件过大（${formatFileSize(file.size)}），单个 ZIP 不能超过 ${formatFileSize(POC_ZIP_MAX_BYTES)}`
  }
  return null
}

/** 把响应收敛成稳定的 { imported, skipped, failed, errors }（兼容字段缺失 / null） */
export function normalizePocImportResult(raw: unknown): PocImportSummary {
  const r = (raw && typeof raw === 'object' ? raw : {}) as RawPocImportResult
  const errors = Array.isArray(r.errors)
    ? r.errors.filter((e): e is string => typeof e === 'string')
    : []
  const count = (value: unknown, fallback: number): number =>
    typeof value === 'number' && Number.isFinite(value) ? value : fallback
  return {
    imported: count(r.imported, 0),
    skipped: count(r.skipped, Array.isArray(r.skippedFiles) ? r.skippedFiles.length : 0),
    failed: count(r.failed, Array.isArray(r.failedFiles) ? r.failedFiles.length : 0),
    errors,
  }
}

/**
 * 批量导入 POC 的 ZIP 对话框：拖拽 / 点击选择 .zip，单文件，展示大小与上传中状态，
 * 调 POST /api/pocs/import（multipart 字段 file），完成后展示成功 / 跳过 / 失败与逐条错误，
 * 成功刷新 ['pocs'] 查询（POC 列表与页面统计卡都由它驱动）。
 */
export default function PocImportDialog({ open, onClose, onImported }: PocImportDialogProps) {
  const { toast } = useToast()
  const queryClient = useQueryClient()
  const inputRef = useRef<HTMLInputElement>(null)
  const [file, setFile] = useState<File | null>(null)
  const [dragging, setDragging] = useState(false)
  const [uploading, setUploading] = useState(false)
  const [result, setResult] = useState<PocImportSummary | null>(null)
  const [localError, setLocalError] = useState<string | null>(null)

  // 每次打开 / 关闭都清空上一次的文件与结果，避免误把旧文件再传一次
  useEffect(() => {
    if (!open) return
    setFile(null)
    setDragging(false)
    setResult(null)
    setLocalError(null)
    setUploading(false)
    if (inputRef.current) inputRef.current.value = ''
  }, [open])

  const resetState = () => {
    if (uploading) return
    setFile(null)
    setDragging(false)
    setResult(null)
    setLocalError(null)
    if (inputRef.current) inputRef.current.value = ''
  }

  const acceptFile = (candidate: File | undefined | null) => {
    if (!candidate || uploading) return
    const err = validatePocZip(candidate)
    if (err) {
      setFile(null)
      setResult(null)
      setLocalError(err)
      if (inputRef.current) inputRef.current.value = ''
      toast({ title: '文件不符合要求', description: err, variant: 'destructive' })
      return
    }
    setFile(candidate)
    setResult(null)
    setLocalError(null)
  }

  const handleInputChange = (e: ChangeEvent<HTMLInputElement>) => {
    const next = e.target.files?.[0]
    acceptFile(next)
    // 不立即清空 value：保留同一文件可重新选择；清空交给 resetState / 校验失败分支
    if (!next) e.target.value = ''
  }

  const handleDrop = (e: DragEvent<HTMLDivElement>) => {
    e.preventDefault()
    e.stopPropagation()
    setDragging(false)
    if (uploading) return
    const dropped = e.dataTransfer?.files
    if (!dropped || dropped.length === 0) return
    if (dropped.length > 1) {
      const err = '一次只能导入一个 ZIP 文件，请重新选择'
      setLocalError(err)
      toast({ title: '文件不符合要求', description: err, variant: 'destructive' })
      return
    }
    acceptFile(dropped[0])
  }

  const handleDragOver = (e: DragEvent<HTMLDivElement>) => {
    e.preventDefault()
    e.stopPropagation()
    if (!uploading) setDragging(true)
  }

  const handleDragLeave = (e: DragEvent<HTMLDivElement>) => {
    e.preventDefault()
    e.stopPropagation()
    setDragging(false)
  }

  const handleUpload = async () => {
    if (!file || uploading) return
    const validation = validatePocZip(file)
    if (validation) {
      setLocalError(validation)
      toast({ title: '文件不符合要求', description: validation, variant: 'destructive' })
      return
    }
    setUploading(true)
    setLocalError(null)
    setResult(null)
    try {
      // multipart 字段名与后端 c.FormFile("file") 一致；不设超时——批量导入大包可能超过
      // axios 全局 30s 限制，超时中断不代表后端停止导入，这里等后端最终结果回来
      const formData = new FormData()
      // 后端按文件名后缀 ".zip" 判断（大小写敏感）；浏览器/网盘里的大写 .ZIP 统一成小写再传
      const uploadName = file.name.replace(/\.zip$/i, '.zip')
      formData.append('file', file, uploadName)
      const response = (await api.post('/pocs/import', formData, {
        headers: { 'Content-Type': 'multipart/form-data' },
        timeout: 0,
      })) as unknown as ApiResponse<RawPocImportResult> | RawPocImportResult
      // api 响应拦截器返回 { code, message, data }；防御性兼容直接是 data 的情况
      const raw =
        response && typeof response === 'object' && 'data' in response && response.data
          ? response.data
          : response
      const summary = normalizePocImportResult(raw)
      setResult(summary)
      toast({
        title: 'ZIP 导入完成',
        description: `成功导入 ${summary.imported} 个 POC，跳过 ${summary.skipped} 个，失败 ${summary.failed} 个`,
        variant: summary.failed > 0 ? 'destructive' : undefined,
      })
      // POC 列表、统计卡（客户端按列表聚合）与其他 POC 相关查询统一以 ['pocs'] 为前缀
      await queryClient.invalidateQueries({ queryKey: ['pocs'] })
      await queryClient.invalidateQueries({ queryKey: ['poc-stats'] })
      onImported?.(summary)
    } catch (error) {
      const message = getErrorMessage(error, '请检查文件格式与网络后重试')
      setLocalError(`导入失败：${message}`)
      toast({ title: '导入失败', description: message, variant: 'destructive' })
    } finally {
      setUploading(false)
    }
  }

  const handleClose = () => {
    if (uploading) return
    onClose()
  }

  return (
    <Modal
      open={open}
      title={
        <span className="flex items-center gap-2">
          <FileArchive className="h-4 w-4 text-primary" />
          批量导入 POC（ZIP）
        </span>
      }
      width={600}
      onCancel={handleClose}
      maskClosable={!uploading}
      closable={!uploading}
      keyboard={!uploading}
      aria-busy={uploading}
      footer={
        <div className="flex justify-end gap-2">
          <Button onClick={handleClose} disabled={uploading}>
            关闭
          </Button>
          {result ? (
            <Button icon={<RotateCcw className="h-3.5 w-3.5" />} onClick={resetState}>
              继续导入
            </Button>
          ) : (
            <Button
              type="primary"
              loading={uploading}
              disabled={!file || uploading}
              icon={uploading ? undefined : <UploadCloud className="h-3.5 w-3.5" />}
              onClick={handleUpload}
            >
              {uploading ? '正在导入…' : '开始导入'}
            </Button>
          )}
        </div>
      }
    >
      <div className="space-y-3 py-1">
        <div className="flex items-start gap-2 rounded-lg border border-border bg-muted/40 px-3 py-2 text-xs leading-relaxed text-muted-foreground">
          <Info className="mt-0.5 h-3.5 w-3.5 shrink-0" />
          <span>
            仅支持单个 <span className="font-medium text-foreground">.zip</span> 压缩包（不超过{' '}
            {formatFileSize(POC_ZIP_MAX_BYTES)}）；包内只导入 <code className="font-mono">.yaml</code> /{' '}
            <code className="font-mono">.yml</code> 模板，其余文件与重复模板会被跳过或记入失败原因。
            导入的模板为不可信数据，只做静态解析，不会执行。
          </span>
        </div>

        <input
          ref={inputRef}
          type="file"
          accept=".zip,application/zip,application/x-zip-compressed"
          className="hidden"
          data-testid="poc-zip-input"
          onChange={handleInputChange}
        />

        {/* 拖拽 / 点击选择区：上传中禁用交互，内部元素 pointer-events-none 防止 dragleave 抖动 */}
        <div
          role="button"
          tabIndex={uploading ? -1 : 0}
          aria-label="选择或拖入 ZIP 文件"
          aria-disabled={uploading}
          onClick={() => {
            if (!uploading) inputRef.current?.click()
          }}
          onKeyDown={(e) => {
            if (uploading) return
            if (e.key === 'Enter' || e.key === ' ') {
              e.preventDefault()
              inputRef.current?.click()
            }
          }}
          onDragEnter={handleDragOver}
          onDragOver={handleDragOver}
          onDragLeave={handleDragLeave}
          onDrop={handleDrop}
          className={cn(
            'flex min-h-[168px] flex-col items-center justify-center gap-2 rounded-lg border-2 border-dashed px-4 py-5 text-center transition-colors',
            'focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-offset-1 focus-visible:ring-offset-background',
            uploading ? 'cursor-not-allowed opacity-70' : 'cursor-pointer',
            dragging
              ? 'border-primary bg-primary/10'
              : 'border-border bg-muted/20 hover:border-primary/50 hover:bg-muted/50',
          )}
        >
          <div className="pointer-events-none flex flex-col items-center gap-2">
            {uploading ? (
              <>
                <Loader2 className="h-8 w-8 animate-spin text-primary" />
                <p className="text-sm font-medium text-foreground">正在上传并导入，请稍候…</p>
                <p className="text-xs text-muted-foreground">
                  批量模板较多时需要几十秒，请勿关闭对话框
                </p>
              </>
            ) : dragging ? (
              <>
                <UploadCloud className="h-8 w-8 text-primary" />
                <p className="text-sm font-medium text-primary">松开鼠标即可选择此 ZIP 文件</p>
              </>
            ) : (
              <>
                <UploadCloud className="h-8 w-8 text-muted-foreground" />
                <p className="text-sm font-medium text-foreground">
                  拖拽 ZIP 文件到此处，或<span className="text-primary">点击选择文件</span>
                </p>
                <p className="text-xs text-muted-foreground">
                  支持 .zip 压缩包，单包上限 {formatFileSize(POC_ZIP_MAX_BYTES)}
                </p>
              </>
            )}
          </div>
        </div>

        {file && (
          <div className="flex items-center gap-2.5 rounded-lg border border-border bg-card px-3 py-2">
            <FileArchive className="h-5 w-5 shrink-0 text-primary" />
            <div className="min-w-0 flex-1">
              <p className="truncate text-sm font-medium text-foreground" title={file.name}>
                {file.name}
              </p>
              <p className="text-xs tabular-nums text-muted-foreground">
                {formatFileSize(file.size)}
                {uploading ? ' · 上传中' : ' · 等待导入'}
              </p>
            </div>
            {!uploading && (
              <Button
                type="text"
                size="small"
                aria-label="移除已选文件"
                title="移除"
                className="h-7 w-7 shrink-0"
                icon={<X className="h-4 w-4" />}
                onClick={(e) => {
                  e.stopPropagation()
                  resetState()
                }}
              />
            )}
          </div>
        )}

        {localError && !uploading && (
          <div
            role="alert"
            className="flex items-start gap-2 rounded-lg border border-destructive/40 bg-destructive/10 px-3 py-2 text-sm text-destructive"
          >
            <AlertCircle className="mt-0.5 h-4 w-4 shrink-0" />
            <span className="min-w-0 break-words">{localError}</span>
          </div>
        )}

        {result && (
          <div className="space-y-2.5 rounded-lg border border-border bg-card p-3">
            <div className="flex items-center gap-2">
              <CheckCircle2
                className={cn(
                  'h-4 w-4',
                  result.failed > 0 ? 'text-amber-600 dark:text-amber-400' : 'text-emerald-600 dark:text-emerald-400',
                )}
              />
              <span className="text-sm font-medium text-foreground">
                导入完成{result.failed > 0 ? '（部分文件失败）' : ''}
              </span>
              <button
                type="button"
                className="ml-auto text-xs text-muted-foreground underline-offset-2 hover:underline"
                onClick={() => setResult(null)}
              >
                收起结果
              </button>
            </div>
            <div className="grid grid-cols-3 gap-2">
              <div className="rounded-md border border-emerald-500/25 bg-emerald-500/10 px-2.5 py-2">
                <div className="text-xs text-muted-foreground">成功导入</div>
                <div className="mt-0.5 font-mono text-xl font-semibold tabular-nums text-emerald-700 dark:text-emerald-400">
                  {result.imported.toLocaleString()}
                </div>
              </div>
              <div className="rounded-md border border-border bg-muted/40 px-2.5 py-2">
                <div className="text-xs text-muted-foreground">跳过</div>
                <div className="mt-0.5 font-mono text-xl font-semibold tabular-nums text-muted-foreground">
                  {result.skipped.toLocaleString()}
                </div>
              </div>
              <div
                className={cn(
                  'rounded-md border px-2.5 py-2',
                  result.failed > 0
                    ? 'border-destructive/30 bg-destructive/10'
                    : 'border-border bg-muted/40',
                )}
              >
                <div className="text-xs text-muted-foreground">失败</div>
                <div
                  className={cn(
                    'mt-0.5 font-mono text-xl font-semibold tabular-nums',
                    result.failed > 0 ? 'text-destructive' : 'text-muted-foreground',
                  )}
                >
                  {result.failed.toLocaleString()}
                </div>
              </div>
            </div>

            {result.errors.length > 0 && (
              <div
                role="alert"
                className="space-y-1 rounded-md border border-destructive/30 bg-destructive/5 p-2.5"
              >
                <p className="text-xs font-medium text-destructive">
                  失败明细（未入库，共 {result.errors.length} 条）
                </p>
                <ul className="max-h-40 space-y-0.5 overflow-auto text-xs">
                  {result.errors.map((msg, i) => (
                    <li key={i} className="break-words text-destructive">
                      {msg}
                    </li>
                  ))}
                </ul>
              </div>
            )}
            {result.failed > 0 && result.errors.length === 0 && (
              <p className="text-xs text-muted-foreground">
                后端未返回逐条失败原因；请确认压缩包内模板格式有效或查看服务端日志。
              </p>
            )}
            {result.imported > 0 && (
              <p className="text-xs text-muted-foreground">
                已自动刷新 POC 列表与模板统计；跳过通常表示同名模板已存在或非 YAML 文件。
              </p>
            )}
          </div>
        )}
      </div>
    </Modal>
  )
}
