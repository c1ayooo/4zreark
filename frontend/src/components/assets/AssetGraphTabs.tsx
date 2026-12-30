import { useLocation, useNavigate } from 'react-router-dom'
import { Network, Orbit } from 'lucide-react'
import { Segmented } from 'antd'

// 资产图谱双视角页签（合并页约定，docs/UI-DESIGN.md §3）：星图 = /topology、
// 关系 = /relations。两个页面顶部共用这同一条；切换走路由跳转（不是页内
// state），保证 URL 可直达任一视角、浏览器前进后退可用。
const OPTIONS = [
  { value: '/topology', label: '星图', icon: <Orbit className="h-3.5 w-3.5" /> },
  { value: '/relations', label: '关系', icon: <Network className="h-3.5 w-3.5" /> },
]

export default function AssetGraphTabs() {
  const { pathname, search } = useLocation()
  const navigate = useNavigate()
  return (
    <div>
      <Segmented
        value={pathname}
        // 切换视角带上当前 query（?project_id= 等），两个视角看同一个资产组
        onChange={(v) => navigate(String(v) + search)}
        options={OPTIONS}
      />
    </div>
  )
}
