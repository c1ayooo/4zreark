import DictPublishPanel from './components/DictPublishPanel'

// 词表发布页（模板工坊，2026-12-30 自字典页「路径发布」页签整体平移并扩子域）：
// 路径 / 子域两种学得词表的审批与推送（dicts/dirscan/ 与 dicts/subdomain/），
// 模板同步回灌为 dirscan-learned-<分类> / subdomain-learned-<分类> 字典。

export default function DictPublishPage() {
  return <DictPublishPanel />
}
