import { useMemo } from 'react'
import { Button } from 'antd'
import { CheckCircle2, Copy, KeyRound } from 'lucide-react'

import { useToast } from '@/components/ui/use-toast'
import { copyText } from '@/components/intel'
import { ApiKeyManager } from './ApiKeyManager'

// MCP / 外部平台接入（系统设置页签）：端点说明 ＋ 密钥管理。
// 密钥管理本体在 ApiKeyManager（与 MCP 中心「密钥」页签共用），本文件只保留端点卡
// 与引导文案（docs/UI-DESIGN.md §6.8：MCP 中心拆出后设置页仍是同一份实现）。
export function MCPAccessPanel() {
  const { toast } = useToast()

  const endpoint = useMemo(
    () => (typeof window === 'undefined' ? '/api/mcp' : `${window.location.origin}/api/mcp`),
    [],
  )

  const handleCopy = async (text: string) => {
    const ok = await copyText(text)
    toast(
      ok
        ? { title: '已复制到剪贴板' }
        : { title: '复制失败，请手动选择文本', variant: 'destructive' },
    )
  }

  return (
    <div className="space-y-6">
      <section className="bg-card text-card-foreground rounded-xl border shadow">
        <div className="flex flex-col space-y-1.5 p-6">
          <div className="flex flex-wrap items-start justify-between gap-3">
            <div>
              <h3 className="flex items-center gap-2 font-semibold leading-none tracking-tight">
                <KeyRound className="h-4 w-4" />
                MCP / 外部平台接入
              </h3>
              <p className="text-muted-foreground mt-1.5 text-sm">
                签发只读 API key，供外部平台或 MCP 客户端读取项目所属资产与详情。
                key 绑定项目后无法访问其它项目。
              </p>
            </div>
          </div>
        </div>
        <div className="space-y-3 p-6 pt-0">
          <div className="rounded-lg border bg-muted/40 p-4 text-sm">
            <div className="mb-2 flex items-center gap-2 font-medium">
              <CheckCircle2 className="h-4 w-4 text-green-500" />
              MCP 端点（Streamable HTTP）
            </div>
            <div className="flex items-center gap-2">
              <code className="bg-background min-w-0 flex-1 break-all rounded px-2 py-1 font-mono text-xs">
                {endpoint}
              </code>
              <Button
                size="small"
                onClick={() => handleCopy(endpoint)}
                icon={<Copy className="h-3.5 w-3.5" />}
              >
                复制
              </Button>
            </div>
            <div className="text-muted-foreground mt-3 space-y-1 text-xs">
              <p>
                鉴权：<code className="font-mono">Authorization: Bearer &lt;API key&gt;</code>
                ，或 <code className="font-mono">X-API-Key: &lt;API key&gt;</code>
              </p>
              <p>
                工具按 key 权限开放：资产、项目、治理、任务、扫描、漏洞、POC、代码审计。
                写操作与扫描会修改平台数据或发起真实网络流量，请只授予可信平台；
                「调用平台模型」允许消耗平台自身 LLM 额度，默认不授。
              </p>
            </div>
          </div>
        </div>
      </section>

      <ApiKeyManager />
    </div>
  )
}
