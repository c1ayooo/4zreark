// 工具展示名与协议名分离：协议标识（MCP tool name、历史记录、API 入参）保持不变，
// 仅在前端展示时把旧引擎命名映射为 Neutron 命名，避免影响已有调用方。
const TOOL_DISPLAY_NAMES: Record<string, string> = {
  scan_nuclei: 'scan_neutron',
  sentinel_generate_nuclei: 'sentinel_generate_neutron',
}

export function displayToolName(name: string): string {
  return TOOL_DISPLAY_NAMES[name] || name
}
