// 客户端 CSV 导出（与 pages/intel/IntelListPage 的内联实现同款，抽成公共件供复用）。
// 公式注入防护按 UI-DESIGN §9.4：以 = + - @ 或制表符/回车开头的单元格前置单引号，
// 防止表格软件把单元格当公式执行。

/** CSV 单元格公式注入防护：以 = + - @ 或制表符开头的单元格前置单引号 */
export function csvSafe(value: string): string {
  if (/^[=+\-@\t\r]/.test(value)) return `'${value}`
  return value
}

/** 含逗号 / 引号 / 换行的字段整体加引号转义 */
export function csvEscape(value: string): string {
  const v = csvSafe(value ?? '')
  if (/[",\n]/.test(v)) return `"${v.replace(/"/g, '""')}"`
  return v
}

/** 拼行并触发浏览器下载（UTF-8 BOM，Excel 打开中文不乱码） */
export function downloadCsv(filename: string, rows: string[][]): void {
  const lines = rows.map((r) => r.map(csvEscape).join(','))
  const blob = new Blob(['\uFEFF' + lines.join('\n')], { type: 'text/csv;charset=utf-8' })
  const url = URL.createObjectURL(blob)
  const a = document.createElement('a')
  a.href = url
  a.download = filename
  a.click()
  URL.revokeObjectURL(url)
}
