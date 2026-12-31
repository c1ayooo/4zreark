-- 站点抗扫形态判定：随机路径探针分类（normal/native_404/soft_200/uniform_403 等）
-- 落到站点行，供后续模块与研判直接读取，不再各自探测。
-- 运行一次；后端启动时另有 ADD COLUMN IF NOT EXISTS 兜底（repo/site_governance_repo.go）。
ALTER TABLE sites ADD COLUMN IF NOT EXISTS soft404_verdict JSONB;
