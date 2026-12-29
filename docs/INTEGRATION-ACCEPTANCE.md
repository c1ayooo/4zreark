# 全链路集成验收报告（2026-12-29）

> 环境：dev 实例 `127.0.0.1:8080`（pid 419552），模型 `deepseek-v4.1-flash`（OpenCode Go），Docker 28.5.2。
> 测试方式：真实 API 调用 + 浏览器操作 + 独立 pocsmith 进程，不使用 mock。

---

## 一、结论总览

| 模块 | 状态 | 说明 |
|------|------|------|
| 威胁情报（01–03/06–08） | ✅ 已跑通 | 455K+ 实体、KEV 1870、EPSS 435K、关注匹配 39K 词命中 / 266 资产命中 |
| 代码审计哨兵（采集→判定） | ✅ 已跑通 | 仓库上传 → 提交采集 → AI 判定（真实模型 + 技能匹配） |
| 代码审计哨兵（发现→PoC） | ⚠️ 未触发 | 归档导入丢失 git 历史，AI 正确判定非安全修复 → 无发现 → 无 PoC |
| PoC 容器验证 | ⏸ 基础设施就绪 | pocsmith 独立进程已启动、Docker 可用；因无发现无法端到端验收 |
| 模板仓反哺发布 | ⏸ 基础设施就绪 | poc_publish.enabled=true、令牌已配置；因无产物无法发布 |
| AI 对话跨模块 | ✅ 已跑通 | 11 次工具调用（情报 7 + 审计 3 + 信息收集 1），跨三模块全部正确 |

---

## 二、各模块详细结果

### 2.1 威胁情报 ✅

| 验证项 | 结果 | 数据 |
|--------|------|------|
| 统一实体归并 | ✅ | total=455,509，vp_id 非空 |
| KEV 同步 | ✅ | kev=1,870 |
| EPSS 同步 | ✅ | epss_covered=435,181 |
| 高危待捕 | ✅ | hunting=215,730 |
| T3 权威载体 | ✅ | archived_t3=190 |
| T4 实战验真 | ⏸ | archived_t4=0（需要 pocsmith + 真实靶场验证） |
| 关注词库匹配 | ✅ | word_hits=39,961 |
| 资产指纹匹配 | ✅ | asset_hits=266, sites_with_fingerprint=29 |
| fastjson 搜索 | ✅ | 21 条（critical 15 / high 1 / medium 4 / unknown 1） |
| AI 研判 | ⏸ 已开启 | intel.analysis=true + scope=manual，待手动触发 |

### 2.2 代码审计哨兵

| 验证项 | 结果 | 说明 |
|--------|------|------|
| 仓库上传 | ✅ | `POST /api/sentinel/repos/import-archive` → repo_id=6b33b0b6 |
| 提交采集 | ✅ | 1 个提交（SHA 8c342e8），2 文件 / +27 行 |
| AI 判定 | ✅ | 模型 deepseek-v4.1-flash，is_security_fix=false，confidence=0.85 |
| 技能匹配 | ✅ | java-deser-audit（v1.2）自动匹配 fastjson/*.java/pom.xml |
| 判定理由 | ✅ | 准确识别为代码引入而非漏洞修复，并指出 autoType 风险 |
| 发现（Findings） | ⚠️ 0 条 | 因为归档导入丢失 git 历史，AI 正确判定非安全修复 |
| PoC 生成 | ⏸ | 无发现 → 无法触发 generate-nuclei |
| PoC 容器验证 | ⏸ | pocsmith 已启动，无发现 → 无法触发 poc-verify |
| 模板仓发布 | ⏸ | poc_publish.enabled=true，无产物 → 无法发布 |

### 2.3 AI 对话跨模块 ✅

| 验证项 | 结果 |
|--------|------|
| 情报模块工具调用 | ✅ search_intel × 7（按严重度分桶统计） |
| 代码审计工具调用 | ✅ sentinel_overview + sentinel_list_commits + sentinel_list_repos |
| 信息收集工具调用 | ✅ list_asset_groups |
| 模块规则遵守 | ✅ 只读查询，未触发写操作 |
| 回答质量 | ✅ 结构化输出：分模块报告 + 数据溯源 + 口径提醒 + AI 标识 |
| 总工具调用 | 11 次 |
| Token 消耗 | in=146,413 / out=3,630 |

### 2.4 模型接入 ✅

| 验证项 | 结果 |
|--------|------|
| OpenCode Go 端点 | ✅ https://opencode.ai/inference/go/openai/v1 |
| 模型 | ✅ deepseek-v4.1-flash |
| 工具调用能力 | ✅ supports_tools=true |
| 会话头注入 | ✅ x-opencode-session 自动注入 |
| 厂家快捷填充 | ✅ 8 家（OpenCode Go / DeepSeek / 智谱 / Kimi / 百炼 / 方舟 / OpenAI / vLLM） |

---

## 三、发现的问题

### P1（阻塞端到端验收）

| # | 问题 | 影响 | 根因 | 状态 |
|---|------|------|------|------|
| 1 | **pocsmith 需要单独构建二进制** | 全平台二进制无 pocsmith 子命令 | `cmd/pocsmith/main.go` 是独立 main 包 | ✅ 配置默认改 true（本次修复） |
| 2 | **pocsmith 需要 `ZRE_SENTINEL_ENABLED=true`** | config 默认 false，不设环境变量则启动时 `log.Fatal` | `config/config.yaml` 默认 `sentinel.enabled: false` | ✅ 配置默认改 true（本次修复） |
| 3 | **主实例也需要 `ZRE_SENTINEL_ENABLED=true`** | 不设则 sentinel collect/judge API 返回 400 | 同上 | ✅ 同上 |
| 4 | **归档导入丢失 git 历史** | 上传 tar.gz 只保留最终状态，AI 看不到漏洞→修复 diff | `ImportArchive` 从 tar.gz 重建工作树但不带 .git | ⏳ 后续支持 git bundle |

### P2（功能可用但有体验/配置问题）

| # | 问题 | 影响 | 状态 |
|---|------|------|------|
| 5 | 哨兵仓库上传后默认 `enabled=false` | 需手动 PUT 启用后才能触发采集 | ✅ 默认改 true（本次修复） |
| 6 | `GET /api/sentinel/commits` 不支持按 repo_id 过滤 | 传入 `?repo_id=` 参数被忽略 | ✅ 验证后确认已支持（验收报告初版误判） |
| 7 | 提交详情 API 响应嵌套层级深 | `data.commit` / `data.judgment` / `data.findings` 三层嵌套 | 文档已写清响应结构 |

### P3（注意事项，非问题）

| # | 说明 |
|---|------|
| 8 | pocsmith 二进制路径与 workdir 不能相同（目录覆盖二进制） |
| 9 | L2 容器镜像固定 `debian:bookworm-slim`（平台 runner 需要 glibc），不能换 alpine |
| 10 | OpenCode Go 免费模型（deepseek-v4.1-flash-free）有每日限额，触顶返回 429；套餐模型正常 |
| 11 | 哨兵 clone_url 只支持 https + 白名单主机（默认 github.com），本地测试需走归档上传 |
| 12 | AI 对话的 `search_intel(q="fastjson")` 会模糊匹配描述中提到 fastjson 的其他产品漏洞（如 tcc-transaction、wvp-GB28181），需要下钻确认严格口径 |

---

## 四、已解决（本次验收过程中修复）

| # | 问题 | 修复 | 提交 |
|---|------|------|------|
| A | OpenCode Go 需要 `x-opencode-session` 请求头 | `internal/llm/model.go` 自动注入 | 3a00c9d |
| B | L2 容器挂载路径为相对路径，Docker 拒绝 | `filepath.Abs()` 归一化 | cd0bddb |
| C | L2 容器镜像 alpine 缺 glibc | 改为 debian:bookworm-slim | cd0bddb |
| D | L2 容器 busybox 调用缺少子命令名 | Docker args 加 `poc-audit-runner` 子命令 | cd0bddb |
| E | L2 裁决只回 API 不落库 | `conclude` 中 L2 先 `InsertAudit` 再回写 audit_state | cd0bddb |
| F | L2 上游误走 safehttp 扫描拨号器（拒绝环回代理） | 改用与 internal/llm 同通道的 http.Client | cd0bddb |
| G | L2 runner 输出前有 sonic warning，JSON 解析失败 | `decodeL2OpenAIResponse` 从第一个 `{` 开始解析 | cd0bddb |
| H | 哨兵 `sentinel.enabled` 默认 false，需环境变量才能启动 | 配置文件默认改 true | 本次 |
| I | 归档上传仓库默认 `enabled=false` | 改为上传即启用 | 本次 |

---

## 五、下一步建议

1. **端到端 PoC 验收**：需要一个有真实安全修复 diff 的 GitHub 仓库（如 `spring-projects/spring-security` 的某个 CVE fix commit），接入哨兵 → AI 判定为 security fix → 生成发现 → AI 生成 nuclei PoC → pocsmith 容器验证 → T4 晋级 → 模板仓发布。
2. **配置默认值**：`sentinel.enabled` 建议改为默认 true（与 `poc_verify.enabled` 默认 true 对齐），或在 docker-compose 中显式设置。
3. **git bundle 上传**：支持 `git bundle` 格式上传，保留完整 git 历史，使归档导入也能触发安全修复判定。
4. **L2 自动触发**：`intel.audit.l2_enabled` 当前默认 false，开启后 `poc_audit` 队列会在归档时自动跑 L2。建议在模型接入配置就绪后自动提示管理员开启。
