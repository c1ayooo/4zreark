-- 关系层补两类"人员/归属同源"边：
--   same_icp_owner  同 ICP 备案主办单位（icp_filings.unit_name 最长后缀匹配到站点）
--   same_person     同 ICP 备案负责人（icp_filings.leader_name，人员同源）
-- 迁移文件名刻意排在 migration_relation_observations.sql 之后（types > observations），
-- 避免旧迁移重跑时把约束改回旧集合。
BEGIN;
ALTER TABLE relations DROP CONSTRAINT IF EXISTS relations_type_chk;
ALTER TABLE relations ADD CONSTRAINT relations_type_chk CHECK (
    type = ANY (ARRAY[
        'domain_parent', 'same_ip', 'same_cert', 'same_icon', 'same_fp',
        'cname', 'redirect', 'same_c_segment',
        'api_ref', 'same_cert_org', 'env_sibling',
        'same_body', 'same_cookie', 'same_js',
        'same_icp_owner', 'same_person'
    ]::text[])
);

INSERT INTO schema_migrations (name) VALUES ('migration_relation_types_v3')
ON CONFLICT DO NOTHING;
COMMIT;
