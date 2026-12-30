/**
 * 提交代码浏览器：目标提交（mirror@sha）的文件树 + 文件全文查看。
 * 数据来自 /sentinel/repos/:id/tree 与 /repos/:id/file（只读 git 管道，无 checkout）。
 * 证据定位的落点：判定卡的 evidence / 链路节点给出 path:line，来这里看完整文件。
 */
import { useMemo, useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { Button, Input, Spin, Tree } from 'antd'
import type { DataNode } from 'antd/es/tree'
import { FileText, RefreshCw } from 'lucide-react'
import { sentinelApi } from '@/api/sentinel'

/** 树节点：size 仅叶子使用（目录存 -1），walk 阶段拼进标题 */
type EntryNode = DataNode & { size: number; children?: EntryNode[] }

/** 把扁平路径列表折成 antd 树（目录节点展开折叠，叶子带文件大小） */
function buildTreeData(paths: { path: string; size: number }[]): DataNode[] {
  const root: EntryNode[] = []
  const dirIndex = new Map<string, EntryNode>()
  const fmtSize = (n: number) => (n >= 1024 ? `${(n / 1024).toFixed(1)}K` : `${n}B`)
  for (const { path, size } of paths) {
    const parts = path.split('/')
    let prefix = ''
    let parent: EntryNode[] = root
    for (let i = 0; i < parts.length; i++) {
      prefix = prefix ? `${prefix}/${parts[i]}` : parts[i]
      const isLeaf = i === parts.length - 1
      const key = isLeaf ? path : `dir:${prefix}`
      let node = dirIndex.get(key)
      if (!node) {
        node = isLeaf
          ? ({ key, title: parts[i], size } as EntryNode)
          : ({ key, title: parts[i], size: -1, children: [] } as EntryNode)
        dirIndex.set(key, node)
        parent.push(node)
      }
      parent = isLeaf ? parent : (node.children as EntryNode[])
    }
  }
  // 叶子标题补大小（构建后再拼，避免被 title 去重影响）
  const walk = (nodes: EntryNode[]) => {
    for (const n of nodes) {
      if (n.size >= 0 && typeof n.title === 'string') {
        n.title = `${n.title} (${fmtSize(n.size)})`
      }
      if (n.children) walk(n.children)
    }
  }
  walk(root)
  return root as DataNode[]
}

export function CommitFileBrowser({ repoId, sha }: { repoId: string; sha: string }) {
  const [filter, setFilter] = useState('')
  const [selected, setSelected] = useState<string | null>(null)

  const treeQ = useQuery({
    queryKey: ['sentinel', 'repo-tree', repoId, sha],
    queryFn: () => sentinelApi.repoTree(repoId, sha),
    enabled: !!repoId && !!sha,
    staleTime: 5 * 60_000,
  })
  const entries = useMemo(() => treeQ.data?.items ?? [], [treeQ.data])

  const filtered = useMemo(
    () => (filter ? entries.filter((e) => e.path.toLowerCase().includes(filter.toLowerCase())) : entries),
    [entries, filter],
  )
  const treeData = useMemo(() => buildTreeData(filtered), [filtered])

  const fileQ = useQuery({
    queryKey: ['sentinel', 'repo-file', repoId, sha, selected],
    queryFn: () => sentinelApi.repoFile(repoId, sha, selected as string),
    enabled: !!selected,
    staleTime: 5 * 60_000,
  })

  return (
    <div className="grid grid-cols-1 gap-3 lg:grid-cols-[300px_1fr]">
      <div className="rounded-xl border border-border bg-card p-2.5">
        <div className="mb-2 flex items-center gap-1.5">
          <Input
            size="small"
            value={filter}
            onChange={(e) => setFilter(e.target.value)}
            placeholder="按路径过滤"
            allowClear
          />
          <Button size="small" type="text" icon={<RefreshCw className="size-3.5" />} onClick={() => treeQ.refetch()} />
        </div>
        {treeQ.isLoading ? (
          <div className="flex justify-center py-6">
            <Spin size="small" />
          </div>
        ) : treeQ.data?.truncated ? (
          <div className="mb-1.5 text-[11px] text-amber-600 dark:text-amber-400">
            文件过多已截断，请用过滤缩小范围
          </div>
        ) : null}
        <div className="max-h-[420px] overflow-auto">
          <Tree<DataNode>
            treeData={treeData}
            showLine={{ showLeafIcon: false }}
            blockNode
            height={400}
            onSelect={(keys) => {
              const k = keys[0]
              setSelected(typeof k === 'string' && !k.startsWith('dir:') ? k : null)
            }}
            selectedKeys={selected ? [selected] : []}
          />
        </div>
        <div className="mt-1.5 text-[11px] text-muted-foreground">{entries.length} 个文件</div>
      </div>

      <div className="min-w-0 rounded-xl border border-border bg-card">
        {selected ? (
          <>
            <div className="flex items-center gap-2 border-b border-border px-3 py-2">
              <FileText className="size-3.5 text-muted-foreground" />
              <span className="truncate font-mono text-xs">{selected}</span>
              {fileQ.isFetching && <Spin size="small" />}
            </div>
            {fileQ.data?.content != null ? (
              <pre className="max-h-[520px] overflow-auto bg-[#0F1419] p-3 font-mono text-[11.5px] leading-5 text-slate-200">
                {fileQ.data.content}
              </pre>
            ) : fileQ.isError ? (
              <div className="px-3 py-6 text-center text-xs text-muted-foreground">
                读取失败：{fileQ.error instanceof Error ? fileQ.error.message : '未知错误'}
              </div>
            ) : (
              <div className="flex justify-center py-8">
                <Spin size="small" />
              </div>
            )}
          </>
        ) : (
          <div className="flex h-full min-h-[200px] items-center justify-center text-xs text-muted-foreground">
            从左侧选择文件查看目标提交的完整内容
          </div>
        )}
      </div>
    </div>
  )
}
