-- 关系层补边：证书组织、环境域名兄弟、JS 引用归属（api_ref）、
-- 以及 fpmine 聚类语义的 body hash / cookie 集合 / JS 框架集合同源边。
-- 只在两侧站点都有原始记录时由 repo/relation_repo.go 建边。
BEGIN;
ALTER TABLE relations DROP CONSTRAINT IF EXISTS relations_type_chk;
ALTER TABLE relations ADD CONSTRAINT relations_type_chk CHECK (
    type = ANY (ARRAY[
        'domain_parent', 'same_ip', 'same_cert', 'same_icon', 'same_fp',
        'cname', 'redirect', 'same_c_segment',
        'api_ref', 'same_cert_org', 'env_sibling',
        'same_body', 'same_cookie', 'same_js'
    ]::text[])
);

INSERT INTO schema_migrations (name) VALUES ('migration_relation_edges_v2')
ON CONFLICT DO NOTHING;
COMMIT;
