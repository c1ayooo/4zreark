/**
 * 审计链路画布（契约 sentinel-audit.md；视觉 UI-DESIGN §6.25）。
 *
 * 链路是有序节点列表（entry/source→flow/guard→sink），横向分层排布；
 * 节点配色用 auditShared 的语义色，点击节点回调给详情浮卡。
 * 只渲染当前选中链路——全量图谱按需再加（几十个节点后文字会缩成一片）。
 */
import { useMemo } from 'react'
import {
  Background,
  BackgroundVariant,
  Controls,
  Handle,
  MarkerType,
  Position,
  ReactFlow,
  type Edge,
  type Node,
  type NodeProps,
} from '@xyflow/react'
import '@xyflow/react/dist/style.css'
import { Empty } from 'antd'
import type { SentinelAuditNode } from '@/api/sentinel'
import { AUDIT_NODE_KIND } from './auditShared'

type ChainNodeData = {
  audit: SentinelAuditNode
  onSelect: (n: SentinelAuditNode) => void
  selectedKind?: string
}
type ChainRFNode = Node<ChainNodeData, 'auditChain'>

const NODE_W = 208
const NODE_H = 76
const GAP_X = 84
const GAP_Y = 28

function AuditChainNode({ data }: NodeProps<ChainRFNode>) {
  const kind = AUDIT_NODE_KIND[data.audit.kind] ?? AUDIT_NODE_KIND.flow
  const n = data.audit
  return (
    <div
      role="button"
      tabIndex={0}
      onClick={() => data.onSelect(n)}
      onKeyDown={(e) => {
        if (e.key === 'Enter') data.onSelect(n)
      }}
      className={`w-[208px] cursor-pointer rounded-xl border-2 px-3 py-2 shadow-sm transition-shadow hover:shadow-md ${kind.cls}`}
    >
      <div className="flex items-center justify-between gap-2">
        <span className="text-[10px] font-semibold uppercase tracking-wider opacity-80">{kind.label}</span>
        {n.symbol ? (
          <span className="max-w-[120px] truncate text-[11px] font-medium">{n.symbol}</span>
        ) : null}
      </div>
      <div className="mt-1 truncate font-mono text-[10.5px] opacity-90" title={`${n.path}:${n.line_start}`}>
        {n.path}:{n.line_start}
        {n.line_end !== n.line_start ? `-${n.line_end}` : ''}
      </div>
      {n.reason ? (
        <div className="mt-0.5 line-clamp-1 text-[10px] opacity-70" title={n.reason}>
          {n.reason}
        </div>
      ) : null}
      <Handle type="target" position={Position.Left} className="!bg-transparent !border-0 !w-1 !h-1" />
      <Handle type="source" position={Position.Right} className="!bg-transparent !border-0 !w-1 !h-1" />
    </div>
  )
}

const nodeTypes = { auditChain: AuditChainNode }

function buildFlow(nodesData: SentinelAuditNode[], onSelect: (n: SentinelAuditNode) => void): {
  rfNodes: ChainRFNode[]
  rfEdges: Edge[]
} {
  // 横向主干 + 同层多节点纵向展开：按序号排布，保证阅读顺序与 nodes 数组一致。
  const perRow = Math.max(1, Math.ceil(nodesData.length / 2))
  const rfNodes: ChainRFNode[] = nodesData.map((n, i) => ({
    id: `n${i}`,
    type: 'auditChain' as const,
    position: { x: (i % perRow) * (NODE_W + GAP_X), y: Math.floor(i / perRow) * (NODE_H + GAP_Y) },
    data: { audit: n, onSelect },
  }))
  const rfEdges: Edge[] = nodesData.slice(1).map((_, i) => ({
    id: `e${i}`,
    source: `n${i}`,
    target: `n${i + 1}`,
    type: 'smoothstep',
    animated: nodesData[i].kind === 'source' || nodesData[i + 1].kind === 'sink',
    markerEnd: { type: MarkerType.ArrowClosed, width: 14, height: 14 },
    style: { strokeWidth: 1.6 },
  }))
  return { rfNodes, rfEdges }
}

export function ChainCanvas({
  nodes,
  onSelect,
}: {
  nodes: SentinelAuditNode[]
  onSelect: (n: SentinelAuditNode) => void
}) {
  const { rfNodes, rfEdges } = useMemo(() => buildFlow(nodes, onSelect), [nodes, onSelect])

  if (!nodes.length) {
    return (
      <div className="flex h-full items-center justify-center">
        <Empty description="该链路还没有节点" />
      </div>
    )
  }

  return (
    <ReactFlow<ChainRFNode, Edge>
      nodes={rfNodes}
      edges={rfEdges}
      nodeTypes={nodeTypes}
      fitView
      fitViewOptions={{ padding: 0.15, maxZoom: 1.1 }}
      minZoom={0.2}
      maxZoom={1.6}
      nodesDraggable={false}
      nodesConnectable={false}
      edgesFocusable={false}
      onlyRenderVisibleElements
      proOptions={{ hideAttribution: true }}
      defaultEdgeOptions={{ type: 'smoothstep' }}
    >
      <Background variant={BackgroundVariant.Dots} gap={18} size={1.4} className="!bg-background" />
      <Controls position="bottom-right" showInteractive={false} />
    </ReactFlow>
  )
}
