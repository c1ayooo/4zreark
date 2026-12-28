# 对话模块 · 收尾清单（2026-12-28 20:10 终版）

「对话独立模块」改造的状态登记。**已合并回 master、全部门禁通过、开发实例已实测**；
本文件只保留剩余事项与需要拍板的问题，已完成的细节见各提交说明。

## 一、落地状态

- master：`069be4a`（合并 `feat/chat-module`，8 个提交）＋ `5c16924`（额度默认值修复）。**未推送**。
- 分支 `feat/chat-module` 仍在隔离 worktree `4zreark-chat/`，推送后可
  `git worktree remove 4zreark-chat && git branch -d feat/chat-module`。
- 合并冲突只有 2 个文件 4 处（`SettingsPage.tsx` 1 处、`docs/UI-DESIGN.md` 3 处）：
  master 的凭据收口把「GitHub Token」改名为「GitHub 凭据（…）」，对话分支在同一行追加
  「· 对话助手」，两边都保留。

## 二、已验证

| 项 | 结果 |
| --- | --- |
| gofmt（仓库自身代码）/ go build / go vet / 无库 `go test ./...` | 通过 |
| 带库全套（全新容器 `postgres:16-alpine`，`apply_all` 两遍） | 通过 |
| tsc / lint / build | 零错误 |
| 路由快照 | master 609 ＋ 对话 12 ＝ 621，master 侧一条未丢 |
| 独立三视角终审（工作流） | 完成；必修项 1 个已修（见下），非阻断建议 14 处已清（`8420e37`） |
| 浏览器实测（开发实例） | 侧栏顺序 总览 / **对话** / 信息收集 / 代码审计 / 威胁情报 / 系统；新建、改名、置顶（刷新后持久）、搜索命中与无结果、清除、删除（确认弹窗）；`/sentinel/chat` → `/chat`，`?tab=skills` → `/sentinel/skills`；设置页「对话助手」面板与「模型接入」三用途编辑卡 |

终审与实测各抓到一个真缺陷，均已修复并配回归用例：

1. **模型用途覆盖「有配置、无消费方」**（终审必修项，`61aa041`）：`intel_report` / `pipeline`
   两套覆盖能存能显示，但调用点仍走全局配置，配了永不生效。已接到全部消费链
   （研判、哨兵判定/深审/发现/靶场、采集 Gate、PoC L2 审计、评测器）。
2. **每日额度默认值被读成 0**（浏览器实测，`5c16924`）：`settingsRepo.Get` 对不存在的键返回
   `(found=false, err=nil)`，读取处丢弃 `found`，全新部署下对话被额度闸直接拒绝。
3. **`TestVulnVerifyEnqueueDedup` 的真实原因**（`61aa041`）：此前登记为「满载下与队列竞态」
   是**误诊**。实际是 `VulnVerifyService`（进程级 `sync.Once` 单例）在初始化时捕获了连接池，
   第一个起完整路由的用例把单例绑死在随后被关闭的测试连接池上。已改为逐次解析
   `repo.Default()`，全新容器上的带库全套现已全绿。

## 三、没有覆盖到的

- **真实模型对话**：开发库没有配置模型密钥，流式回答、工具调用卡片、确认卡、技能加载
  只由单测（假模型）覆盖，没有在浏览器里用真模型走通过。接入密钥后建议按
  UI-DESIGN §6.24 过一遍：多会话并行、断线重连、写工具确认/拒绝、`load_skill`。

## 四、需要拍板的问题

1. **`request_intel_analysis`「一次会话至多一次」只是提示词约束**，没有机器约束：同一会话
   多次确认即可多次研判、多次按 `intel_report` 计费。三道闸（双 scope、`llm_invoke_enabled`
   默认关、确认卡）都在，风险限于成本。要做机器约束需定口径（按会话计数还是冷却窗口）。
2. **工具调用能力探测只测全局配置**：`supports_tools` 是全局单值，而 `chat` 用途覆盖可以指向
   另一个网关——全局不支持而覆盖支持时对话被锁在纯文本，反向则进循环后工具静默不触发。
   建议探测按用途分存，或覆盖网关与探测网关不一致时忽略存库旗标重探。
3. **纯文本降级对非管理员不可见**：`GET /api/llm/settings` 挂 `settings:write`，viewer / user /
   operator 读不到 `supports_tools`，降级提示只有流内错误气泡；纯文本模式的回答在历史回放里
   与普通回答外观一致。要改需后端在 SSE 里加模式事件。
4. **旧单轮端点 `/api/sentinel/chat` 的用量 `user_id` 恒为空**（有意现状）：该端点定案不设额度闸，
   而额度按 `user_id` 统计，归属到用户就等于间接施闸；代价是这部分用量无法按用户审计。
   已把注释改为如实描述。要让它进额度口径需先改定案。

## 五、遗留小项

- `search_intel` 的 `kev` 参数未实现（`repo.IntelFilter` 没有 KEV 过滤位）；KEV 标记随每条返回，
  可用 `tier=hunting` / `severity` 组合替代。
- 「confirm 请求体的参数被忽略」只有结构性保障（handler 不解析请求体、服务方法签名无参数入口、
  Dispatch 接缝逐字节断言），没有 HTTP 层用例。
- `IntelDetailPage.tsx` 把规则生成的 FOFA / 鹰图语句标成「AI 生成」（既有误标，非本模块引入）。
- `TestDictPathCandidatePipeline` 在**复用的**库上会被自己的驳回回写残留卡住（首次运行必过；
  `scripts/ci_db.sh` 每次全新容器所以从未暴露）。只影响复用库跑测试的场景。
- 开发实例的优雅停机会等待在途扫描任务收尾，有任务在跑时可能远超 40 秒——重启脚本应等更久，
  或先取消任务再停。

## 六、上线前必做

- **先灌库再启新二进制**：`docs/sql/apply_all.sh`（启动自检要求 `chat_tool_calls` 表；
  zre schema 需 `PGOPTIONS='-c search_path=zre,public'`）。
- 默认值提醒：写工具总闸、发包扫描、平台模型调用三个开关默认关，每日额度默认 200000；
  对话依赖「设置 → 模型接入」里配置的模型密钥。
