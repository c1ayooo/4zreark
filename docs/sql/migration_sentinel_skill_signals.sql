-- 代码审计技能：技能自带信号（AGENTS.md §10.12；契约 arl-baseline §6 P5「代码审计技能按需路由」＋ §8）。
--
-- 定案：技能按需调用、没有默认技能。技能是否注入由确定性选择器按提交内容决定——
-- 词信号命中代码文本、路径信号命中变更文件路径，各记 10 分，≥20 分才入选；不调模型。
-- 信号是技能自己的数据，随技能一起编辑；内置 6 条的信号在这里回填一次。
--
-- 同时下线「默认技能」：删除 app_settings 的 sentinel.default_skill 键；代码侧
-- DefaultSentinelSkillID / SetDefaultSentinelSkill 一并移除，任何路径都不再回退。
--
-- 双通道（同 migration_notify_cooldowns.sql）：sentinel_skill 由运行期
-- repo.Chat().EnsureChatSchema 幂等建表，而本迁移跑在首次启动之前——全新库里还没有这张表
--（同 migration_github_leak_project.sql 记录过的情况）。所以这里先 CREATE TABLE IF NOT EXISTS
-- 兜底，再对老库 ADD COLUMN。两边的列定义保持一致，改这里要同步改 EnsureChatSchema。
--
-- 升级说明：P5 升级必须执行 docs/sql/apply_all.sh（本文件与其余迁移、账本都以它为准）。
-- 只换二进制、不跑 apply_all 时，信号两列由 EnsureChatSchema 补成空数组，启动 seed 对已有 id
-- 不覆盖，回填又以本文件的账本记录为闸——内置技能的信号会一直为空，选择器静默失效，技能只能
-- 显式指定。所以启动期在 seed 之后由 service.BackfillBuiltinSkillSignals 兜底
-- （repo.Chat().EnsureBuiltinSkillSignals）：与下方回填段同一道账本闸（首次写入成功才执行，
-- 并替本文件记账）、同一份「只在列仍为空时写入」的回填，只做一次；本文件之后再跑也不会
-- 重复回填或冲掉用户对信号的改动。下方下线默认技能键的 DELETE 不在闸内，留给 apply_all。
BEGIN;

CREATE TABLE IF NOT EXISTS sentinel_skill (
    id           text        PRIMARY KEY,
    name         text        NOT NULL DEFAULT '',
    version      text        NOT NULL DEFAULT 'v1.0',
    descr        text        NOT NULL DEFAULT '',
    prompt       text        NOT NULL DEFAULT '',
    checks       integer     NOT NULL DEFAULT 0,
    vuln_classes jsonb       NOT NULL DEFAULT '[]'::jsonb,
    builtin      boolean     NOT NULL DEFAULT false,
    enabled      boolean     NOT NULL DEFAULT true,
    sort         integer     NOT NULL DEFAULT 0,
    signals      text[]      NOT NULL DEFAULT '{}',
    path_signals text[]      NOT NULL DEFAULT '{}',
    created_at   timestamptz NOT NULL DEFAULT now(),
    updated_at   timestamptz NOT NULL DEFAULT now()
);

-- signals      词信号：在提交内容 / 代码文本里不区分大小写命中，如 readObject、反序列化。
-- path_signals 路径信号：对变更文件路径不区分大小写匹配，如 *.java、pom.xml、/firmware/。
ALTER TABLE sentinel_skill ADD COLUMN IF NOT EXISTS signals      text[] NOT NULL DEFAULT '{}';
ALTER TABLE sentinel_skill ADD COLUMN IF NOT EXISTS path_signals text[] NOT NULL DEFAULT '{}';

-- ---------------------------------------------------------------- 下线默认技能

DO $$
BEGIN
    -- app_settings 由 migration_node_selection.sql 建（文件名排序在本文件之前，apply_all.sh
    -- 里一定先执行）。单独执行本文件的库若还没有这张表，也就不存在这个键，直接跳过。
    IF to_regclass('app_settings') IS NOT NULL THEN
        DELETE FROM app_settings WHERE key = 'sentinel.default_skill';
    END IF;
END
$$;

-- ---------------------------------------------------------------- 内置技能回填（只做一次）
--
-- 以迁移账本的首次写入为闸：apply_all.sh 每次升级都会整体重跑，若每次都把空信号填回去，
-- 用户「清空某条内置技能的信号、让它只能手动指定」的操作就会被下一次 apply_all 冲掉。
-- 所以只在账本没有本迁移记录时回填；之后重跑不再碰信号，保留用户的改动。
--
-- 回填只在对应列仍为空时写入，不覆盖已经填过的信号。全新库由启动 seed 带入同样的信号
-- （service/sentinel_skills.go 的 builtinSentinelSkills，两处同笔，单测校验逐项一致）。
-- 词信号取自原先硬编码的别名表，路径信号按技能性质给出，全部小写。

DO $$
BEGIN
    INSERT INTO schema_migrations (name) VALUES ('migration_sentinel_skill_signals')
    ON CONFLICT (name) DO NOTHING;
    IF NOT FOUND THEN
        -- 已经执行过本迁移：保留用户之后对信号的改动（包括清空）。
        RETURN;
    END IF;

    -- Java 反序列化：词 = 反序列化入口 / 配置 / gadget 链；路径 = Java 源码与 JVM 构建文件。
    UPDATE sentinel_skill SET
        signals      = CASE WHEN cardinality(signals) = 0 THEN ARRAY[
            'java', 'readobject', 'readresolve', 'objectinputstream', 'xmldecoder', 'xstream',
            'jackson', 'gadget', 'fastjson', 'commons-collections', 'snakeyaml', 'deserializ',
            '反序列化', '序列化漏洞'] ELSE signals END,
        path_signals = CASE WHEN cardinality(path_signals) = 0 THEN ARRAY[
            '*.java', 'pom.xml', 'build.gradle'] ELSE path_signals END
    WHERE id = 'java-deser-audit';

    -- PHP 反序列化：词 = unserialize 入口 / 魔术方法 / POP 链；路径 = PHP 源码与 composer。
    UPDATE sentinel_skill SET
        signals      = CASE WHEN cardinality(signals) = 0 THEN ARRAY[
            'php', 'unserialize', '__wakeup', '__destruct', '__tostring', '__sleep', 'pop链', 'pop 链',
            'allowed_classes', '魔术方法'] ELSE signals END,
        path_signals = CASE WHEN cardinality(path_signals) = 0 THEN ARRAY[
            '*.php', 'composer.json'] ELSE path_signals END
    WHERE id = 'php-unserialize';

    -- 二进制越界：词 = ASAN / 危险函数 / 溢出越界；路径 = C/C++ 源码头文件与 CMake。
    UPDATE sentinel_skill SET
        signals      = CASE WHEN cardinality(signals) = 0 THEN ARRAY[
            'asan', 'memcpy', 'memmove', 'strcpy', 'sprintf', '越界', 'oob', '溢出', 'buffer overflow',
            '缓冲区', '整数溢出', '栈溢出', '堆溢出', '固件逆向崩溃'] ELSE signals END,
        path_signals = CASE WHEN cardinality(path_signals) = 0 THEN ARRAY[
            '*.c', '*.cpp', '*.h', '*.hpp', 'cmakelists.txt'] ELSE path_signals END
    WHERE id = 'binary-oob';

    -- Web 鉴权与注入：词 = 越权 / 认证绕过 / 注入 / SSRF；路径 = 常见 Web 后端源码扩展名与
    -- controller / middleware / auth / router 目录片段。目录片段带前导斜杠（同 /firmware/）：
    -- 只命中「名字就是这个」的目录，不会被 /author/ 吞掉；单复数是不同的目录名，各列一条。
    UPDATE sentinel_skill SET
        signals      = CASE WHEN cardinality(signals) = 0 THEN ARRAY[
            '越权', '认证绕过', '绕过鉴权', 'sql注入', 'sql 注入', '命令注入', 'ssrf', 'auth bypass',
            '鉴权', '未授权', '水平越权', '垂直越权', '权限判断', '注入点'] ELSE signals END,
        path_signals = CASE WHEN cardinality(path_signals) = 0 THEN ARRAY[
            '*.py', '*.go', '*.rb', '*.php', '*.js', '*.ts', '*.cs', '*.java',
            '/controller/', '/controllers/', '/middleware/', '/auth/', '/router/', '/routers/', '/routes/'] ELSE path_signals END
    WHERE id = 'web-auth-audit';

    -- 依赖与供应链：词 = 投毒 / install 脚本 / lock 文件；路径 = 各语言 manifest 与锁文件、
    -- CI 工作流、Dockerfile。子串匹配，所以 pipfile / gemfile / dockerfile 连同 .lock / 变体一起命中。
    UPDATE sentinel_skill SET
        signals      = CASE WHEN cardinality(signals) = 0 THEN ARRAY[
            '供应链', '依赖升级', '投毒', '仿冒包', 'npm install', 'postinstall', 'preinstall',
            'manifest', 'package-lock', 'lock 文件', '私有源'] ELSE signals END,
        path_signals = CASE WHEN cardinality(path_signals) = 0 THEN ARRAY[
            'package.json', 'package-lock.json', 'yarn.lock', 'pnpm-lock.yaml',
            'requirements.txt', 'pyproject.toml', 'poetry.lock', 'pipfile',
            'go.mod', 'go.sum', 'cargo.toml', 'cargo.lock',
            'gemfile', 'composer.json', 'composer.lock',
            'build.gradle', 'pom.xml', '*.csproj',
            'conanfile.txt', 'vcpkg.json', '.github/workflows', 'dockerfile'] ELSE path_signals END
    WHERE id = 'supply-chain';

    -- IoT 固件：词 = 固件 / 调试账号 / CGI / 设备类型；路径 = 固件目录、busybox、脚本与 Makefile。
    UPDATE sentinel_skill SET
        signals      = CASE WHEN cardinality(signals) = 0 THEN ARRAY[
            '固件', 'firmware', 'iot', 'telnetd', '后门账号', 'cgi', '路由器', '摄像头', '设备固件',
            'busybox'] ELSE signals END,
        path_signals = CASE WHEN cardinality(path_signals) = 0 THEN ARRAY[
            '/firmware/', 'busybox', '*.sh', 'makefile'] ELSE path_signals END
    WHERE id = 'iot-firmware';
END
$$;

COMMIT;
