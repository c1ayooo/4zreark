import { useLocation, useNavigate } from 'react-router-dom'
import { Button } from 'antd'
import { FileQuestion } from 'lucide-react'

import EmptyState from '@/components/common/EmptyState'

// 未知地址的兜底页（UI-DESIGN §5.17）：此前没有兜底路由，输错或打开已改版的地址是一片空白。
// 沿用统一空态卡片——说清「这个地址没有对应页面」，给一个回总览的出口，不做别的。
export default function NotFoundPage() {
  const path = useLocation().pathname
  const navigate = useNavigate()
  return (
    <div className="mx-auto max-w-3xl py-16">
      <EmptyState
        icon={FileQuestion}
        title="页面不存在"
        description={`${path} 没有对应的页面，可能已移动或已被删除`}
        actions={<Button onClick={() => navigate('/')}>回到总览</Button>}
      />
    </div>
  )
}
