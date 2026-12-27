-- 判定记录「本次判定使用的技能」（AGENTS.md §10.12「代码审计技能按需调用」；UI-DESIGN §6.23）。
--
-- 机器判定按提交内容做信号匹配，命中技能才把检查清单注入系统提示；没有默认技能，
-- 没有技能过线就是通用判定。这里把「这次判定实际注入了哪些技能、为什么选中」随判定记录
-- 一起落库：技能的名称与版本是判定当时的快照，历史判定回看不随技能库后续改动漂移。
-- 没有注入技能的判定是 []。本列上线之前的判定行保持默认值 []，不回填。
--
-- 列定义：
--   skills_used jsonb  [{id, name, version, score, matched: [...], source}]
--     id / name / version  技能快照；score 命中信号的总分（显式指定为 0）；
--     matched 命中的信号（词信号在前、路径信号在后）；source 选中方式 signal | explicit。
--
-- 双通道（同 migration_sentinel_skill_signals.sql）：apply_all.sh 每次升级都会跑本文件；
-- 只换二进制、没跑迁移的部署由运行期 repo.Chat().EnsureChatSchema 幂等补同样的列——
-- 判定的写入与读取都带这一列，缺了整条判定链路会断。全新库由 schema_sentinel.sql 的建表语句
-- 直接带上。三处列定义保持一致，改这里要同步改那两处。

ALTER TABLE judgment ADD COLUMN IF NOT EXISTS skills_used jsonb NOT NULL DEFAULT '[]'::jsonb;

COMMENT ON COLUMN judgment.skills_used IS '本次判定注入的技能快照 [{id, name, version, score, matched, source}]，按注入顺序；[] 表示未使用技能（通用判定）';

INSERT INTO schema_migrations (name) VALUES ('migration_sentinel_judgment_skills_used')
ON CONFLICT (name) DO NOTHING;
