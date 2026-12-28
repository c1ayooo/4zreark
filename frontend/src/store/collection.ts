import { create } from 'zustand'
import { persist } from 'zustand/middleware'

// 采集目标页的本地记忆（UI-DESIGN §6.24）：「最近访问的资产组」。企业页签进入时默认选中它，
// 不再落到「全部资产组」后一片空白；?project_id= 深链优先于这份记忆（筛选以 URL 为准）。
// 只存资产组 id，不存名字——改名后以接口返回为准。独立 storage key，不与 auth / app 混放。

interface CollectionState {
  /** 最近一次在采集目标页选中的资产组 id；0 表示用户主动选了「全部资产组」，null 表示还没选过 */
  lastProjectId: number | null
  setLastProjectId: (id: number) => void
}

export const useCollectionStore = create<CollectionState>()(
  persist(
    (set) => ({
      lastProjectId: null,
      setLastProjectId: (id) => set({ lastProjectId: id }),
    }),
    { name: 'collection-storage' }
  )
)
