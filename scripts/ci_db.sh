#!/usr/bin/env bash
# ci_db.sh — 4zreark 带库门禁专用 PostgreSQL 容器管理（本机 / 工作流门禁用）。
#
# 只有一套镜像：部署镜像。从 docker-compose.yml 的数据库服务读取（现为 postgres:16-alpine），
# 与 .github/workflows/ci.yml 的 postgres service 是同一个镜像，容器 zreark-ci-pg@127.0.0.1:25433。
#
# 为什么钉死部署镜像、不选别的：postgres:16-alpine 是 musl，en_US.utf8 实际按码点排，
# 同一组值排成 A,B,a,b；Debian 系镜像（postgres:16、pgvector/pgvector:pg16）是 glibc，
# 排成 a,A,b,B（2026-12-28 本机实测）。同一条 ORDER BY 在两类库上顺序不同——门禁跑在
# 和部署不同的镜像上，排序依赖排序规则的用例在部署镜像上挂了也没人发现（ICP 备案分页
# 排序就是这么漏出去的）。本仓不需要 pgvector：docs/sql 里没有 vector 类型，唯一的扩展是
# pg_trgm；internal/testutil/testpostgres 里的 vector 处理是从 4zreco 带来的，本仓无用例依赖。
#
# 子命令：
#   up     幂等启动并等就绪，然后 CREATE SCHEMA IF NOT EXISTS zre。已在跑且镜像相符的容器直接复用；
#          镜像不符的旧容器会被重建。镜像本地没有则限时 pull，拉不下来直接失败——不回退到别的
#          镜像，门禁跑在哪套镜像上必须是确定的。
#   apply  把仓库 docs/sql 拷进容器执行 apply_all.sh，透传其退出码（空库必须一次建完）。
#   env    输出连接变量，供 eval：eval "$(bash scripts/ci_db.sh env)"。
#          ZRE_PG_* 给 config.LoadConfig（绝大多数带库用例）；TEST_POSTGRES_DSN 给
#          internal/testutil/testpostgres（githubleak 的 store 用例按它建隔离库）。
#          后者不设时那批用例静默跳过，门禁等于没跑——所以两个变量必须一起给。
#   test   完整带库门禁：up → apply → go test ./... -count=1。
#          多余参数透给 go test，例：bash scripts/ci_db.sh test ./repo/... -run ICP。
#   psql   其余参数原样透给容器内 psql -U zre -d zreark，例：ci_db.sh psql -c 'SELECT 1'。
#   down   强制删除容器（不存在也算成功）。
#
# 容器名与端口专用，勿复用：本脚本只操作 zreark-ci-pg（127.0.0.1:25433）。端口被其它容器
# 或宿主进程占用时直接报错退出，绝不触碰本机其它容器与端口。docker compose 起的 postgres
# 占的是同一个端口，两者不能同时跑。

set -euo pipefail

HOST_IP="127.0.0.1"
PG_USER="zre"
PG_PASS="zre-ci-pass"
PG_DB="zreark"
PG_SCHEMA="zre"
CONTAINER="zreark-ci-pg"
HOST_PORT="25433"
READY_TIMEOUT=60   # pg_isready 轮询上限（秒）
PULL_TIMEOUT=90    # pull 超时（秒）

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
SELF="$SCRIPT_DIR/$(basename -- "${BASH_SOURCE[0]}")"
REPO_ROOT="$SCRIPT_DIR/.."
SQL_DIR="$REPO_ROOT/docs/sql"
COMPOSE_FILE="$REPO_ROOT/docker-compose.yml"
IMAGE=""

die() { printf 'ci_db.sh: %s\n' "$*" >&2; exit 1; }

usage() {
  cat <<EOF
用法: ci_db.sh <up|apply|env|test|psql|down> [参数...]

  up     幂等启动容器并等就绪（打印所用镜像）
  apply  拷 docs/sql 进容器执行 apply_all.sh 建表（透传退出码）
  env    输出连接变量：eval "\$(bash scripts/ci_db.sh env)"
  test   完整带库门禁：建库并跑 go test ./... -count=1（参数透给 go test）
  psql   透传进容器内 psql -U ${PG_USER} -d ${PG_DB}，例: ci_db.sh psql -c 'SELECT 1'
  down   强制删除容器（不存在也算成功）

镜像取自 ${COMPOSE_FILE#${REPO_ROOT}/} 的数据库服务（部署镜像），不在这里写死。
EOF
}

need_docker() {
  command -v docker >/dev/null 2>&1 || die "找不到 docker 命令"
}

# 部署镜像以 docker-compose.yml 为准（数据库服务的 image，即以 postgres / pgvector 开头的那一行），
# 不在这里写死：写死就会与部署漂移——门禁必须在部署真正使用的镜像上跑。
resolve_image() {
  if [ -n "$IMAGE" ]; then
    return 0
  fi
  # 镜像名自带冒号（postgres:16-alpine），不能用 -F':' 切列，得把 "image:" 前缀整段去掉再取余下全文。
  IMAGE="$(awk '/^[[:space:]]*image:[[:space:]]*(postgres|pgvector)/{sub(/^[[:space:]]*image:[[:space:]]*/, ""); print; exit}' "$COMPOSE_FILE" 2>/dev/null || true)"
  [ -n "$IMAGE" ] || die "无法从 ${COMPOSE_FILE} 识别数据库镜像（找 image: postgres… / pgvector… 一行）"
}

# 输出容器运行状态：true / false / absent（不存在）。
# 本机 docker 26 对不存在的容器 inspect 也会往 stdout 打一个空行，
# 故只认 true/false，其余（空行、报错）一律按 absent。
container_state() {
  local s
  s="$(docker inspect -f '{{.State.Running}}' "$CONTAINER" 2>/dev/null || true)"
  case "$s" in
    true|false) echo "$s" ;;
    *)          echo absent ;;
  esac
}

require_running() {
  [ "$(container_state)" = "true" ] || die "容器 ${CONTAINER} 未在运行：请先执行 $(basename "$0") up"
}

# 127.0.0.1:$HOST_PORT 上有监听者吗（有则真）
port_busy() {
  if command -v ss >/dev/null 2>&1; then
    ss -Hltn 2>/dev/null | awk -v p="${HOST_IP}:${HOST_PORT}" '$4==p{f=1} END{exit !f}'
  else
    # 没有 ss 的环境退化为连接探测；成功即说明端口被占
    (exec 3<>"/dev/tcp/${HOST_IP}/${HOST_PORT}") 2>/dev/null
  fi
}

# up 真正 run 之前调用（此时本容器已被删掉）：端口上还有监听者就一定不是本容器的，拒绝启动
port_guard() {
  port_busy || return 0
  local holders
  holders="$(docker ps --format '{{.Names}}|{{.Ports}}' 2>/dev/null \
    | grep -F -- ":${HOST_PORT}->" | cut -d'|' -f1 || true)"
  if [ -n "$holders" ]; then
    die "端口 ${HOST_IP}:${HOST_PORT} 已被其它容器占用（${holders}）。本端口专用容器是 ${CONTAINER}，拒绝启动；docker compose 起的 postgres 请先停掉"
  fi
  die "端口 ${HOST_IP}:${HOST_PORT} 已被宿主进程占用且不属于容器 ${CONTAINER}，拒绝启动"
}

# 镜像就位：本地没有则限时 pull。拉不下来直接失败，不换镜像。
ensure_image() {
  if docker image inspect "$IMAGE" >/dev/null 2>&1; then
    return 0
  fi
  echo "[ci_db] 镜像 ${IMAGE} 本地不存在，尝试 docker pull（${PULL_TIMEOUT}s 超时）" >&2
  timeout "$PULL_TIMEOUT" docker pull "$IMAGE" >/dev/null 2>&1 \
    || die "镜像 ${IMAGE} 不可用：不回退到别的镜像，门禁跑在哪套镜像上必须是确定的"
}

# 轮询 pg_isready 直到就绪或超时；容器中途退出则打印日志并失败
wait_ready() {
  local i=0
  while ! docker exec "$CONTAINER" pg_isready -U "$PG_USER" -d "$PG_DB" >/dev/null 2>&1; do
    if [ "$(container_state)" != "true" ]; then
      docker logs --tail 40 "$CONTAINER" 1>&2 || true
      die "容器 ${CONTAINER} 启动中途退出，等不到数据库就绪"
    fi
    i=$((i + 1))
    if [ "$i" -ge "$READY_TIMEOUT" ]; then
      die "容器 ${CONTAINER} 在 ${READY_TIMEOUT}s 内未就绪（pg_isready 一直失败）"
    fi
    sleep 1
  done
}

ensure_schema() {
  # client_min_messages=warning：压掉幂等重跑时的 "already exists, skipping" NOTICE，真正的错误照常打印。
  docker exec "$CONTAINER" psql -v ON_ERROR_STOP=1 -U "$PG_USER" -d "$PG_DB" \
    -c "SET client_min_messages = warning; CREATE SCHEMA IF NOT EXISTS ${PG_SCHEMA} AUTHORIZATION ${PG_USER};" >/dev/null \
    || die "创建 schema ${PG_SCHEMA} 失败"
}

print_ready() {
  printf '[ci_db] 容器 %s 就绪 image=%s port=%s:%s user=%s db=%s schema=%s\n' \
    "$CONTAINER" "$IMAGE" "$HOST_IP" "$HOST_PORT" "$PG_USER" "$PG_DB" "$PG_SCHEMA"
}

cmd_up() {
  need_docker
  resolve_image
  if [ "$(container_state)" = "true" ]; then
    local running_image
    running_image="$(docker inspect -f '{{.Config.Image}}' "$CONTAINER")"
    if [ "$running_image" = "$IMAGE" ]; then
      wait_ready
      ensure_schema
      print_ready
      return 0
    fi
    # 同名容器是按别的镜像建的（compose 换过数据库镜像，或手工起过）：留着就会让门禁悄悄跑错镜像。
    echo "[ci_db] 容器 ${CONTAINER} 用的是 ${running_image}，与部署镜像 ${IMAGE} 不符，重建" >&2
  fi
  # 容器存在但停着（或异常 / 镜像不符）：先删，保证下面 docker run 一定成功（幂等）
  docker rm -f "$CONTAINER" >/dev/null 2>&1 || true
  port_guard
  ensure_image
  docker run -d --name "$CONTAINER" \
    -e "POSTGRES_USER=${PG_USER}" \
    -e "POSTGRES_PASSWORD=${PG_PASS}" \
    -e "POSTGRES_DB=${PG_DB}" \
    -p "${HOST_IP}:${HOST_PORT}:5432" \
    "$IMAGE" >/dev/null \
    || die "docker run ${IMAGE} 失败（报错见上）"
  wait_ready
  ensure_schema
  print_ready
}

cmd_apply() {
  need_docker
  require_running
  [ -d "$SQL_DIR" ] || die "找不到 ${SQL_DIR}（需在仓库内运行）"
  [ -f "${SQL_DIR}/apply_all.sh" ] || die "缺少 ${SQL_DIR}/apply_all.sh"
  docker exec "$CONTAINER" rm -rf /sql
  docker cp "$SQL_DIR" "$CONTAINER":/sql \
    || die "拷贝 ${SQL_DIR} 到容器 ${CONTAINER}:/sql 失败"
  echo "[ci_db] 开始建表：bash /sql/apply_all.sh（空库必须一次建完）"
  # set -e 下 docker exec 的非零退出码原样透传给调用方
  docker exec -e "PGURL=postgres://${PG_USER}:${PG_PASS}@127.0.0.1:5432/${PG_DB}?sslmode=disable" \
    "$CONTAINER" bash /sql/apply_all.sh
}

# 连接变量：ZRE_PG_* 经 config.LoadConfig 覆盖 config/config.yaml 的本地约定；
# TEST_POSTGRES_DSN 给 internal/testutil/testpostgres（它只认这个变量名，缺了就 Skip）。
cmd_env() {
  cat <<EOF
export ZRE_PG_HOST=${HOST_IP}
export ZRE_PG_PORT=${HOST_PORT}
export ZRE_PG_USER=${PG_USER}
export ZRE_PG_PASSWORD=${PG_PASS}
export ZRE_PG_DBNAME=${PG_DB}
export TEST_POSTGRES_DSN='postgres://${PG_USER}:${PG_PASS}@${HOST_IP}:${HOST_PORT}/${PG_DB}?sslmode=disable'
EOF
}

# 完整带库门禁：up → apply → go test。参数透给 go test。
cmd_test() {
  resolve_image
  local apply_log
  apply_log="$(mktemp)"
  # shellcheck disable=SC2064
  trap "rm -f '$apply_log'" EXIT
  bash "$SELF" up || die "数据库容器未就绪"
  # 建表日志只在失败时回放：通过时几十行输出只会淹没有用的 go test 结果。
  if ! bash "$SELF" apply >"$apply_log" 2>&1; then
    cat "$apply_log"
    die "建表失败（apply_all.sh 非零退出）"
  fi
  # -count=1 关掉测试缓存：命中缓存会让「上次通过」掩盖本次改动引入的回归。
  # 不带参数时必须是 ./...：裸的 go test 只测当前目录（仓库根没有测试文件），会「通过」得毫无意义。
  [ "$#" -gt 0 ] || set -- ./...
  (cd "$REPO_ROOT" && ZRE_PG_HOST="$HOST_IP" ZRE_PG_PORT="$HOST_PORT" ZRE_PG_USER="$PG_USER" \
      ZRE_PG_PASSWORD="$PG_PASS" ZRE_PG_DBNAME="$PG_DB" \
      TEST_POSTGRES_DSN="postgres://${PG_USER}:${PG_PASS}@${HOST_IP}:${HOST_PORT}/${PG_DB}?sslmode=disable" \
      go test "$@" -count=1) || die "带库门禁未通过（go test 非零退出）"
  echo "[ci_db] 带库门禁通过（image=${IMAGE}）"
}

cmd_psql() {
  need_docker
  require_running
  docker exec -i "$CONTAINER" psql -U "$PG_USER" -d "$PG_DB" "$@"
}

cmd_down() {
  need_docker
  # 注意：本机 docker 26 对不存在的容器 docker rm -f 也返回 0，
  # 不能靠退出码区分，先用 inspect 判存在性，保证文案与事实一致。
  if [ "$(container_state)" = "absent" ]; then
    echo "[ci_db] 容器 ${CONTAINER} 不存在，无需删除"
    return 0
  fi
  docker rm -f "$CONTAINER" >/dev/null || die "删除容器 ${CONTAINER} 失败"
  echo "[ci_db] 已删除容器 ${CONTAINER}"
}

main() {
  if [ $# -lt 1 ]; then
    usage >&2
    exit 2
  fi
  local cmd="$1"
  shift
  case "$cmd" in
    up)    cmd_up "$@" ;;
    apply) cmd_apply "$@" ;;
    env)   cmd_env "$@" ;;
    test)  cmd_test "$@" ;;
    psql)  cmd_psql "$@" ;;
    down)  cmd_down "$@" ;;
    -h|--help|help) usage ;;
    *)     usage >&2; die "未知子命令：$cmd" ;;
  esac
}

main "$@"
