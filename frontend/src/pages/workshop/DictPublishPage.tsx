import DictPathPublishPanel from './components/DictPathPublishPanel'

// 词表发布页（模板工坊，2026-12-30 自字典页「路径发布」页签整体平移）：
// 学得路径候选的审批与推送 4zrecon-template dicts/dirscan/<分类>.txt；
// 模板同步回灌后以「dirscan-learned-<分类>」字典出现在字典页「词表」页签。

export default function DictPublishPage() {
  return <DictPathPublishPanel />
}
