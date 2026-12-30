-- 发布建议（2026-12-30）：候选该不该发布的机器建议档——机器算档、人工拍板。
-- advice: publish（建议发布）/ review（待酌）/ discard（建议放弃），
-- advice_reason 存可解释的理由串（因子分解或硬排原因）。
-- 硬性排除：单站点/单根域（私有命名）、纯数字或 ≥32 位无分隔串（哈希/随机）、
-- 子域词已在内置 subdomains 词表（零增量）。算法见 service/dict_publish.go。

BEGIN;

ALTER TABLE dict_path_candidates ADD COLUMN IF NOT EXISTS advice TEXT NOT NULL DEFAULT '';
ALTER TABLE dict_path_candidates ADD COLUMN IF NOT EXISTS advice_reason TEXT NOT NULL DEFAULT '';

INSERT INTO schema_migrations (name) VALUES ('migration_dict_publish_advice')
ON CONFLICT (name) DO NOTHING;

COMMIT;
