#!/usr/bin/env bash
# ci_db.sh — 4zreark 工作流带库门禁专用 PostgreSQL 容器管理。
#
# 用途：给 CI / 工作流提供一台一次性的带库门禁环境——起容器（up）、
# 用仓库 docs/sql/apply_all.sh 建表（apply）、进库排查（psql）、收尾销毁（down）。
#
# 子命令：
#   up     幂等启动门禁容器：已在跑直接等就绪返回；否则按镜像优先级创建
#          （首选 pgvector/pgvector:pg16，本地没有则 pull，90 秒超时且失败不致命，
#          回退 postgres:16-alpine），轮询 pg_isready 最多 60 秒，
#          然后 CREATE SCHEMA IF NOT EXISTS zre；就绪后打印一行状态（含所用镜像）。
#   apply  把仓库 docs/sql 拷进容器 /sql 并执行 apply_all.sh（PGURL 指向容器内 5432），
#          透传其退出码——空库必须能一次建完，失败原样交给门禁 / 修复人，不做补救。
#   psql   其余参数原样透传给容器内 psql -U zre -d zreark，例：ci_db.sh psql -c 'SELECT 1'。
#   down   强制删除容器（docker rm -f）；容器不存在也按成功处理。
#
# 容器名与端口专用，勿复用：本脚本只允许操作容器 zreark-ci-pg、只发布
# 127.0.0.1:25433；端口被其它容器或宿主进程占用时直接报错退出，
# 绝不触碰本机其它容器与端口。

set -euo pipefail

CONTAINER="zreark-ci-pg"
HOST_IP="127.0.0.1"
HOST_PORT="25433"
PG_USER="zre"
PG_PASS="zre-ci-pass"
PG_DB="zreark"
PG_SCHEMA="zre"
PRIMARY_IMAGE="pgvector/pgvector:pg16"
FALLBACK_IMAGE="postgres:16-alpine"
READY_TIMEOUT=60   # pg_isready 轮询上限（秒）
PULL_TIMEOUT=90    # 首选镜像 pull 超时（秒），失败不致命

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
SQL_DIR="$SCRIPT_DIR/../docs/sql"

die() { printf 'ci_db.sh: %s\n' "$*" >&2; exit 1; }

usage() {
  cat <<EOF
用法: ci_db.sh <up|apply|psql|down> [psql 参数...]

  up     幂等启动门禁容器并等就绪（schema ${PG_SCHEMA} 就位，打印所用镜像）
  apply  拷 docs/sql 进容器执行 apply_all.sh 建表（透传退出码）
  psql   透传进容器内 psql -U ${PG_USER} -d ${PG_DB}，例: ci_db.sh psql -c 'SELECT 1'
  down   强制删除容器（不存在也算成功）

容器名 ${CONTAINER} 与端口 ${HOST_IP}:${HOST_PORT} 专用，勿复用。
EOF
}

need_docker() {
  command -v docker >/dev/null 2>&1 || die "找不到 docker 命令"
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

# up 真正 run 之前调用：端口被占且不属于本容器时拒绝启动
port_guard() {
  port_busy || return 0
  local holders ours
  holders="$(docker ps --format '{{.Names}}|{{.Ports}}' 2>/dev/null \
    | grep -F -- ":${HOST_PORT}->" | cut -d'|' -f1 || true)"
  ours="$(printf '%s\n' "$holders" | grep -Fx "$CONTAINER" || true)"
  if [ -n "$ours" ]; then
    return 0  # 只有本容器自己的映射，放行
  fi
  if [ -n "$holders" ]; then
    die "端口 ${HOST_IP}:${HOST_PORT} 已被其它容器占用（${holders}），本端口专用容器是 ${CONTAINER}，拒绝启动"
  fi
  die "端口 ${HOST_IP}:${HOST_PORT} 已被宿主进程占用且不属于容器 ${CONTAINER}，拒绝启动"
}

# 选镜像：首选 pgvector（本地没有就限时 pull，失败不致命），回退 postgres:16-alpine
pick_image() {
  if docker image inspect "$PRIMARY_IMAGE" >/dev/null 2>&1; then
    printf '%s' "$PRIMARY_IMAGE"; return 0
  fi
  echo "[ci_db] 首选镜像 ${PRIMARY_IMAGE} 本地不存在，尝试 docker pull（${PULL_TIMEOUT}s 超时，失败不致命）" >&2
  if timeout "$PULL_TIMEOUT" docker pull "$PRIMARY_IMAGE" >/dev/null 2>&1; then
    printf '%s' "$PRIMARY_IMAGE"; return 0
  fi
  echo "[ci_db] 首选镜像不可用（pull 失败或超时），回退 ${FALLBACK_IMAGE}" >&2
  if docker image inspect "$FALLBACK_IMAGE" >/dev/null 2>&1; then
    printf '%s' "$FALLBACK_IMAGE"; return 0
  fi
  echo "[ci_db] 回退镜像 ${FALLBACK_IMAGE} 本地也不存在，尝试 docker pull（${PULL_TIMEOUT}s 超时）" >&2
  timeout "$PULL_TIMEOUT" docker pull "$FALLBACK_IMAGE" >/dev/null 2>&1 \
    || die "两个镜像都不可用：${PRIMARY_IMAGE} 与 ${FALLBACK_IMAGE}"
  printf '%s' "$FALLBACK_IMAGE"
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
  docker exec "$CONTAINER" psql -v ON_ERROR_STOP=1 -U "$PG_USER" -d "$PG_DB" \
    -c "CREATE SCHEMA IF NOT EXISTS ${PG_SCHEMA} AUTHORIZATION ${PG_USER};" >/dev/null \
    || die "创建 schema ${PG_SCHEMA} 失败"
}

cmd_up() {
  need_docker
  local image
  if [ "$(container_state)" = "true" ]; then
    wait_ready
    ensure_schema
    image="$(docker inspect -f '{{.Config.Image}}' "$CONTAINER")"
    printf '[ci_db] zreark-ci-pg 就绪（复用已运行容器） image=%s port=%s:%s user=%s db=%s schema=%s\n' \
      "$image" "$HOST_IP" "$HOST_PORT" "$PG_USER" "$PG_DB" "$PG_SCHEMA"
    return 0
  fi
  # 容器存在但停着（或异常）：先删，保证下面 docker run 一定成功（幂等）
  docker rm -f "$CONTAINER" >/dev/null 2>&1 || true
  port_guard
  image="$(pick_image)"
  docker run -d --name "$CONTAINER" \
    -e "POSTGRES_USER=${PG_USER}" \
    -e "POSTGRES_PASSWORD=${PG_PASS}" \
    -e "POSTGRES_DB=${PG_DB}" \
    -p "${HOST_IP}:${HOST_PORT}:5432" \
    "$image" >/dev/null \
    || die "docker run ${image} 失败（报错见上）"
  wait_ready
  ensure_schema
  printf '[ci_db] zreark-ci-pg 就绪 image=%s port=%s:%s user=%s db=%s schema=%s\n' \
    "$image" "$HOST_IP" "$HOST_PORT" "$PG_USER" "$PG_DB" "$PG_SCHEMA"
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
  case "$1" in
    up)             shift; cmd_up "$@" ;;
    apply)          shift; cmd_apply "$@" ;;
    psql)           shift; cmd_psql "$@" ;;
    down)           shift; cmd_down "$@" ;;
    -h|--help|help) usage ;;
    *)              usage >&2; die "未知子命令：$1" ;;
  esac
}

main "$@"
