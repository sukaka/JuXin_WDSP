#!/usr/bin/env bash
# 宿主机升级执行器（protocol_version=2）：处理 API 写入共享目录的运行时小补丁
# （package_type=runtime-patch）、功能升级包（package_type=upgrade，多组件，含新组件首次部署）
# 与全量编排升级包（package_type=update-full，WAL 2PC + 崩溃恢复 + 安全自更新）任务。
#
# 子命令：
#   默认：扫描 jobs/*.json 串行执行升级任务（持有 executor.lock）
#   --write-capabilities：不获取 executor.lock，刷新 capabilities.json（供定时器与自更新冒烟调用）
#   --recover：获取 executor.lock，按 WAL active-tx.json 与孤儿 .processing 执行开机自愈
set -euo pipefail
unset WDSP_PACKAGE_PUBLIC_KEY WDSP_DEVELOPMENT_MODE JZ_ADMIN_PASSWORD

readonly EXECUTOR_PROTOCOL_VERSION=2
readonly EXECUTOR_VERSION="1.23.0"
readonly MAX_FULL_MEMBERS=10000
readonly MAX_FULL_EXPANDED_BYTES=$((16 * 1024 * 1024 * 1024))

CONFIG_FILE="/etc/jiuzhang/upgrade-executor.conf"
TEST_PUBKEY_FILE=""
EXECUTOR_MODE="run"

usage() {
  printf '%s\n' '用法: upgrade-executor.sh [--config FILE] [--write-capabilities|--recover]' \
    '由 systemd 调用；配置文件必须由 root 拥有且不可被其他用户写入。'
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --config) CONFIG_FILE="${2:-}"; shift 2 ;;
    --test-pubkey) TEST_PUBKEY_FILE="${2:-}"; shift 2 ;;
    --write-capabilities) EXECUTOR_MODE="write-capabilities"; shift ;;
    --recover) EXECUTOR_MODE="recover"; shift ;;
    -h|--help) usage; exit 0 ;;
    *) printf '未知参数: %s\n' "$1" >&2; exit 2 ;;
  esac
done

_is_prod_config_path() {
  local p="$1"
  [[ "$p" == "/etc/jiuzhang/upgrade-executor.conf" ]] && return 0
  python3 - "$p" <<'PY'
import os, sys
cfg = os.path.realpath(sys.argv[1])
prod = os.path.realpath("/etc/jiuzhang/upgrade-executor.conf")
raise SystemExit(0 if cfg == prod else 1)
PY
}

if [[ -n "$TEST_PUBKEY_FILE" ]] && _is_prod_config_path "$CONFIG_FILE"; then
  printf '%s\n' '生产配置禁止使用 --test-pubkey' >&2
  exit 1
fi

[[ $EUID -eq 0 ]] || { printf '%s\n' '必须以 root 运行' >&2; exit 1; }
[[ -f "$CONFIG_FILE" && ! -L "$CONFIG_FILE" ]] || { printf '配置文件不存在或为符号链接: %s\n' "$CONFIG_FILE" >&2; exit 1; }
owner="$(stat -c '%u' "$CONFIG_FILE" 2>/dev/null || stat -f '%u' "$CONFIG_FILE")"
mode="$(stat -c '%a' "$CONFIG_FILE" 2>/dev/null || stat -f '%Lp' "$CONFIG_FILE")"
[[ "$owner" == 0 ]] && (( (0$mode & 022) == 0 )) || {
  printf '%s\n' '配置文件必须由 root 拥有且组/其他用户不可写' >&2; exit 1;
}
# 防止配置文件覆盖只读 CLI 测试公钥、模式或内置发布公钥
_cli_test_pubkey="$TEST_PUBKEY_FILE"
_cli_executor_mode="$EXECUTOR_MODE"
INSTALL_ROOT=""
CURRENT_LINK=""
# 配置由本项目安装脚本生成，权限已在上方验证。
# shellcheck disable=SC1090
source "$CONFIG_FILE"
TEST_PUBKEY_FILE="$_cli_test_pubkey"
EXECUTOR_MODE="$_cli_executor_mode"
unset _cli_test_pubkey _cli_executor_mode

# 内置可信发布公钥（Ed25519，与 ops/offline-package/release-signing.pub 同源；
# 放在 source CONFIG_FILE 之后设为 readonly，禁止配置或环境覆盖生产信任根）。
readonly WDSP_RELEASE_PUBKEY_PEM="-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEAJBzjZs04R6NVLDuKoJsViPuBEGlo70z/zpnKi6ZHq2s=
-----END PUBLIC KEY-----"

if [[ -n "$TEST_PUBKEY_FILE" ]]; then
  if _is_prod_config_path "$CONFIG_FILE"; then
    printf '%s\n' '生产配置禁止使用 --test-pubkey' >&2; exit 1
  fi
  [[ -f "$TEST_PUBKEY_FILE" && ! -L "$TEST_PUBKEY_FILE" ]] || {
    printf '测试公钥文件无效: %s\n' "$TEST_PUBKEY_FILE" >&2; exit 1;
  }
fi

: "${RUNTIME_DIR:?缺少 RUNTIME_DIR}"
: "${HOST_STATE_DIR:=/var/lib/jiuzhang/upgrade-executor}"
: "${COMPOSE_FILE:?缺少 COMPOSE_FILE}"
: "${ENV_FILE:?缺少 ENV_FILE}"
: "${API_URL:=http://127.0.0.1:18081}"
: "${TIMEOUT:=600}"

# diff/cmp 属 diffutils：manifest 文件清单比对与 compose 覆盖判异必需；
# openEuler 最小化镜像缺省不带，缺失时必须报准确错误而非下游误导性比对失败。
for cmd in docker jq python3 curl flock sha256sum gzip timeout diff cmp openssl; do
  command -v "$cmd" >/dev/null 2>&1 && continue
  case "$cmd" in
    diff|cmp) printf '缺少命令: %s（diffutils 包；manifest 文件比对与 compose 覆盖判异必需）\n' "$cmd" >&2 ;;
    *) printf '缺少命令: %s\n' "$cmd" >&2 ;;
  esac
  exit 1
done
[[ -d "$RUNTIME_DIR" && ! -L "$RUNTIME_DIR" && -f "$COMPOSE_FILE" && ! -L "$COMPOSE_FILE" && -f "$ENV_FILE" && ! -L "$ENV_FILE" ]] || {
  printf '%s\n' '运行目录、compose 文件或 env 文件不存在或为符号链接' >&2; exit 1;
}

# 宿主机 root 专用特权状态目录（工作区/状态/compose 覆盖片段/锁文件），与 uid 1000 可写目录彻底隔离。
python3 - "$HOST_STATE_DIR" <<'PY'
import os, pathlib, stat, sys
p = pathlib.Path(sys.argv[1])
if not p.is_absolute() or ".." in p.parts or len(p.parts) < 3:
    raise SystemExit(f"非法 HOST_STATE_DIR: {p}")
cur = pathlib.Path("/")
for part in p.parts[1:]:
    cur = cur / part
    if cur.is_symlink():
        raise SystemExit(f"HOST_STATE_DIR 组件不得为符号链接: {cur}")
    if cur.exists():
        st = os.lstat(cur)
        if not stat.S_ISDIR(st.st_mode) or st.st_uid != 0 or (stat.S_IMODE(st.st_mode) & 0o022) != 0:
            raise SystemExit(f"HOST_STATE_DIR 组件属主或权限不安全: {cur}")
    else:
        cur.mkdir(mode=0o700)
        os.chown(cur, 0, 0)
        os.chmod(cur, 0o700)
for sub in ("", "work", "state", "state/retired-overrides", "compose-overrides.d"):
    d = p / sub if sub else p
    if d.is_symlink():
        raise SystemExit(f"特权目录不得为符号链接: {d}")
    if not d.exists():
        d.mkdir(mode=0o700)
    st = os.lstat(d)
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != 0:
        raise SystemExit(f"特权目录属主或类型异常: {d}")
    os.chmod(d, 0o700)
lock_file = p / "executor.lock"
if lock_file.is_symlink():
    raise SystemExit(f"锁文件不得为符号链接: {lock_file}")
PY

JOBS_DIR="$RUNTIME_DIR/upgrade-executor/jobs"
RESULTS_DIR="$RUNTIME_DIR/upgrade-executor/results"
PROGRESS_DIR="$RUNTIME_DIR/upgrade-executor/progress"
CAPABILITIES_FILE="$RUNTIME_DIR/upgrade-executor/capabilities.json"
PACKAGES_DIR="$RUNTIME_DIR/upgrade-packages"
WORK_DIR="$HOST_STATE_DIR/work"
STATE_DIR="$HOST_STATE_DIR/state"
TX_FILE="$STATE_DIR/active-tx.json"
RETIRED_OVERRIDES_DIR="$STATE_DIR/retired-overrides"
# OVERRIDES_DIR 升级包新组件 compose 片段持久化目录（位于 root 0700 状态目录，随每次 compose 调用并入）。
OVERRIDES_DIR="$HOST_STATE_DIR/compose-overrides.d"
LOCK_FILE="$HOST_STATE_DIR/executor.lock"
for _shared in "$RUNTIME_DIR/upgrade-executor" "$JOBS_DIR" "$RESULTS_DIR" "$PROGRESS_DIR" "$CAPABILITIES_FILE" "$PACKAGES_DIR"; do
  [[ ! -L "$_shared" ]] || { printf '共享通道目录或文件不得为符号链接: %s\n' "$_shared" >&2; exit 1; }
done
unset _shared
mkdir -p "$JOBS_DIR" "$RESULTS_DIR" "$PROGRESS_DIR"
chmod 0750 "$RESULTS_DIR" "$PROGRESS_DIR" 2>/dev/null || true
chown root:1000 "$RESULTS_DIR" "$PROGRESS_DIR" 2>/dev/null || true

# compose ARGS... —— 基础 compose 文件 + 已并入的新组件片段（按文件名升序）。
compose() {
  local args=(-f "$COMPOSE_FILE") f
  for f in "$OVERRIDES_DIR"/*.yml; do
    [[ -e "$f" ]] || continue
    args+=(-f "$f")
  done
  docker compose "${args[@]}" --env-file "$ENV_FILE" "$@"
}
sha256_file() {
  if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | awk '{print $1}';
  else shasum -a 256 "$1" | awk '{print $1}'; fi
}
write_result() {
  local job_id="$1" status="$2" stage="$3" code="$4" message="$5"
  local switch_started="${6:-}" rollback_status="${7:-}" rollback_message="${8:-}" warnings_json="${9:-}"
  [[ ! -L "$RESULTS_DIR/$job_id.json" ]] || return 1
  python3 - "$RESULTS_DIR" "$job_id" "$status" "$stage" "$code" "$message" \
    "$switch_started" "$rollback_status" "$rollback_message" "$warnings_json" <<'PY'
import datetime, json, os, pathlib, sys, tempfile
res_dir, job_id, status, stage, code, message, sw, rb_status, rb_msg, warns_raw = sys.argv[1:]
payload = {
    "job_id": job_id,
    "status": status,
    "stage": stage,
    "error_code": code,
    "message": message,
    "finished_at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
}
if sw in ("true", "false"):
    payload["switch_started"] = (sw == "true")
if rb_status:
    payload["rollback_status"] = rb_status
if rb_msg or rb_status:
    payload["rollback_message"] = rb_msg
if warns_raw:
    try:
        parsed_warns = json.loads(warns_raw)
        if isinstance(parsed_warns, list):
            payload["warnings"] = parsed_warns
    except Exception:
        pass
target = pathlib.Path(res_dir) / f"{job_id}.json"
if target.is_symlink():
    raise SystemExit("结果文件路径不得为符号链接")
fd, tmp_name = tempfile.mkstemp(prefix=".result.", dir=res_dir)
try:
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(payload, fh, ensure_ascii=False, separators=(",", ":"))
        fh.write("\n")
        fh.flush()
        os.fsync(fh.fileno())
    os.chmod(tmp_name, 0o640)
    try:
        os.chown(tmp_name, 0, 1000)
    except OSError:
        pass
    os.replace(tmp_name, str(target))
    dir_fd = os.open(res_dir, os.O_RDONLY)
    try:
        os.fsync(dir_fd)
    finally:
        os.close(dir_fd)
except Exception:
    try:
        os.unlink(tmp_name)
    except OSError:
        pass
    raise
PY
}
write_progress() {
  local job_id="$1" pkg_type="$2" stage="$3" step="$4" total_steps="$5" percent="$6" message="$7" detail="${8:-}"
  [[ -n "${PROGRESS_DIR:-}" && -d "${PROGRESS_DIR:-}" && ! -L "${PROGRESS_DIR:-}" ]] || return 0
  [[ ! -L "$PROGRESS_DIR/$job_id.json" ]] || return 0
  python3 - "$PROGRESS_DIR" "$job_id" "$pkg_type" "$stage" "$step" "$total_steps" "$percent" "$message" "$detail" <<'PY' || true
import datetime, json, os, pathlib, sys, tempfile
prog_dir, job_id, pkg_type, stage, step, total_steps, percent, message, detail = sys.argv[1:]
target = pathlib.Path(prog_dir) / f"{job_id}.json"
if target.is_symlink():
    raise SystemExit(0)
payload = {
    "job_id": job_id,
    "package_type": pkg_type,
    "stage": stage,
    "step": int(step),
    "total_steps": int(total_steps),
    "percent": int(percent),
    "message": message,
    "detail": detail,
    "updated_at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
}
fd, tmp_name = tempfile.mkstemp(prefix=".progress.", dir=prog_dir)
try:
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(payload, fh, ensure_ascii=False, separators=(",", ":"))
        fh.write("\n")
        fh.flush()
        os.fsync(fh.fileno())
    os.chmod(tmp_name, 0o640)
    try:
        os.chown(tmp_name, 0, 1000)
    except OSError:
        pass
    os.replace(tmp_name, str(target))
    dir_fd = os.open(prog_dir, os.O_RDONLY)
    try:
        os.fsync(dir_fd)
    finally:
        os.close(dir_fd)
except Exception:
    try:
        os.unlink(tmp_name)
    except OSError:
        pass
PY
}
safe_extract() {
  local archive="$1" destination="$2" max_members="${3:-64}" max_expanded="${4:-$((8 * 1024 * 1024 * 1024))}"
  python3 - "$archive" "$destination" "$max_members" "$max_expanded" <<'PY'
import os, pathlib, sys, tarfile
archive, destination, max_members_s, max_expanded_s = sys.argv[1:]
root = pathlib.Path(destination).resolve()
MAX_MEMBERS = int(max_members_s)
MAX_EXPANDED_BYTES = int(max_expanded_s)
with tarfile.open(archive, "r:gz") as tf:
    members = tf.getmembers()
    if not members or len(members) > MAX_MEMBERS:
        raise SystemExit("升级包文件数量异常")
    expanded = 0
    for m in members:
        p = pathlib.PurePosixPath(m.name)
        if p.is_absolute() or ".." in p.parts or "\\" in m.name or "\x00" in m.name or not (m.isdir() or m.isfile()):
            raise SystemExit("升级包包含不安全路径或文件类型")
        if m.size < 0 or expanded > MAX_EXPANDED_BYTES - m.size:
            raise SystemExit("升级包解压大小超出安全上限")
        expanded += m.size
        target = (root / p).resolve()
        if os.path.commonpath((root, target)) != str(root):
            raise SystemExit("升级包路径越界")
    tf.extractall(root, members=members)
PY
}
wait_api() {
  local elapsed=0
  while (( elapsed < TIMEOUT )); do
    if curl -fsS --max-time 5 "$API_URL/api/v1/health" >/dev/null 2>&1; then return 0; fi
    sleep 2; elapsed=$((elapsed + 2))
  done
  return 1
}

# 返回本轮单容器快照；inspect 失败绝不能等同于“未声明 HEALTHCHECK”。
wait_service() {
  local service="$1" container_id snapshot state health image restarts started extra
  if [[ "$service" == pcapd ]]; then
    container_id="$(compose --profile request-pcap ps -q "$service" 2>/dev/null)" || return 1
  elif [[ "$service" == hasyncd ]]; then
    container_id="$(compose --profile ha-sync ps -q "$service" 2>/dev/null)" || return 1
  else
    container_id="$(compose ps -q "$service" 2>/dev/null)" || return 1
  fi
  [[ "$container_id" =~ ^[a-zA-Z0-9_-]+$ ]] || return 1
  snapshot="$(timeout 8 docker inspect --format '{{.State.Status}}|{{if .State.Health}}{{.State.Health.Status}}{{end}}|{{.Image}}|{{.RestartCount}}|{{.State.StartedAt}}' "$container_id" 2>/dev/null)" || return 1
  IFS='|' read -r state health image restarts started extra <<<"$snapshot"
  [[ "$state" == running && ( -z "$health" || "$health" == healthy ) \
    && "$image" == sha256:* && "$restarts" =~ ^[0-9]+$ && -n "$started" && -z "$extra" ]] || return 1
  printf '%s|%s|%s|%s\n' "$container_id" "$image" "$restarts" "$started"
}

probe_service() {
  local service="$1" container_id="$2" socket_dir
  case "$service" in
    api)
      timeout 8 docker exec "$container_id" wget -q -T 5 -O /dev/null http://127.0.0.1:8080/api/v1/health
      ;;
    web)
      timeout 12 docker exec "$container_id" sh -ec 'wget -q -T 5 -O /dev/null http://127.0.0.1:8080/ && wget -q -T 5 -O /dev/null http://127.0.0.1:8080/api/v1/health'
      ;;
    gateway)
      socket_dir="$(timeout 8 docker inspect --format '{{json .Mounts}}' "$container_id" | jq -er '[.[] | select(.Destination == "/var/run/caddy") | .Source] | if length == 1 then .[0] | select(type == "string" and startswith("/")) else empty end')" || return 1
      [[ -n "$socket_dir" ]] || return 1
      curl -fsS --max-time 5 --unix-socket "$socket_dir/admin.sock" http://localhost/config/ >/dev/null
      ;;
    netmgrd)
      timeout 8 docker exec "$container_id" /usr/local/bin/netmgrd --healthcheck
      ;;
    mirrorcap)
      timeout 8 docker exec "$container_id" /usr/local/bin/mirrorcap --healthcheck
      ;;
    tproxyd)
      timeout 8 docker exec "$container_id" /usr/local/bin/tproxyd --healthcheck
      ;;
    havipd)
      timeout 8 docker exec "$container_id" /usr/local/bin/havipd --healthcheck
      ;;
    hasyncd)
      timeout 8 docker exec "$container_id" /usr/local/bin/hasyncd --healthcheck
      ;;
    xdpguard)
      timeout 8 docker exec "$container_id" /usr/local/bin/xdpguard --healthcheck
      ;;
    logrotator)
      timeout 8 docker exec "$container_id" kill -0 1
      ;;
    containerops)
      local co_hc_test=""
      co_hc_test="$(timeout 5 docker inspect --format '{{json .Config.Healthcheck.Test}}' "$container_id" 2>/dev/null || true)"
      if [[ "$co_hc_test" == *"--healthcheck"* ]]; then
        timeout 8 docker exec "$container_id" /usr/local/bin/containeropsd --healthcheck
      else
        timeout 8 docker exec "$container_id" sh -ec 'test -S "${CONTAINEROPS_SOCKET:-/run/containerops/containerops.sock}"'
      fi
      ;;
    pcapd)
      timeout 8 docker exec "$container_id" kill -0 1
      ;;
    *) return 1 ;;
  esac
}

wait_selected_services() {
  local i service snapshot image expected signature previous="" stable_since=-1 ready
  local deadline=$((SECONDS + TIMEOUT))
  local -a expected_images=() snapshots=()
  if (( ${#SERVICES[@]} == 0 || ${#SERVICES[@]} != ${#STABLE_IMAGES[@]} )); then
    CURRENT_MESSAGE="升级后组件清单与镜像清单不匹配"
    return 1
  fi
  for i in "${!SERVICES[@]}"; do
    if [[ "${SERVICES[$i]}" == pcapd && "${PCAPD_SKIP_START:-false}" == true ]] \
      || [[ "${SERVICES[$i]}" == hasyncd && "${HASYNCD_SKIP_START:-false}" == true ]]; then
      expected_images+=("")
      continue
    fi
    if ! expected="$(timeout 8 docker image inspect --format '{{.Id}}' "${STABLE_IMAGES[$i]}" 2>/dev/null)" || [[ "$expected" != sha256:* ]]; then
      CURRENT_MESSAGE="无法读取升级目标镜像: ${SERVICES[$i]}"
      return 1
    fi
    expected_images+=("$expected")
  done
  while (( SECONDS < deadline )); do
    ready=1 signature="" snapshots=()
    for i in "${!SERVICES[@]}"; do
      service="${SERVICES[$i]}"
      if [[ "$service" == pcapd && "${PCAPD_SKIP_START:-false}" == true ]] \
        || [[ "$service" == hasyncd && "${HASYNCD_SKIP_START:-false}" == true ]]; then
        snapshots+=("")
        continue
      fi
      if ! snapshot="$(wait_service "$service")"; then
        CURRENT_MESSAGE="升级后组件 $service 未就绪（容器状态或 inspect 不可用）"
        ready=0; break
      fi
      image="${snapshot#*|}"; image="${image%%|*}"
      if [[ "$image" != "${expected_images[$i]}" ]]; then
        CURRENT_MESSAGE="升级后组件 $service 未运行目标镜像"
        ready=0; break
      fi
      if ! probe_service "$service" "${snapshot%%|*}" >/dev/null 2>&1; then
        CURRENT_MESSAGE="升级后组件 $service 实际服务探测失败"
        ready=0; break
      fi
      snapshots+=("$snapshot")
      signature+="$service:$snapshot;"
    done
    if (( ready )) && ! curl -fsS --max-time 5 "$API_URL/api/v1/health" >/dev/null 2>&1; then
      CURRENT_MESSAGE="升级后管理 API 健康检查失败"
      ready=0
    fi
    # 检查 API 期间其他组件也可能退出/重启；回读整个组件集合而非单次顺序放行。
    if (( ready )); then
      for i in "${!SERVICES[@]}"; do
        if [[ "${SERVICES[$i]}" == pcapd && "${PCAPD_SKIP_START:-false}" == true ]] \
          || [[ "${SERVICES[$i]}" == hasyncd && "${HASYNCD_SKIP_START:-false}" == true ]]; then
          continue
        fi
        if ! snapshot="$(wait_service "${SERVICES[$i]}")" || [[ "$snapshot" != "${snapshots[$i]}" ]]; then
          CURRENT_MESSAGE="升级后组件 ${SERVICES[$i]} 在健康检查期间发生变化"
          ready=0; break
        fi
      done
    fi
    if (( ready )); then
      if [[ "$signature" != "$previous" ]] || (( stable_since < 0 )); then
        previous="$signature" stable_since=$SECONDS
      fi
      if (( SECONDS - stable_since >= 10 && SECONDS < deadline )); then
        CURRENT_MESSAGE=""
        return 0
      fi
      CURRENT_MESSAGE="升级后组件尚未连续稳定 10 秒"
    else
      previous="" stable_since=-1
    fi
    sleep 2
  done
  CURRENT_MESSAGE+="（${TIMEOUT} 秒内未就绪）"
  return 1
}

declare -a SERVICES=() STABLE_IMAGES=() OLD_IDS=() NEW_SERVICES=() API_EXTRA_NETWORKS=()
CURRENT_JOB="" CURRENT_STAGE="APPLYING" CURRENT_MESSAGE="" INSTALLED_OVERRIDE=""
IMAGE_SWITCH_STARTED=false
PCAPD_SKIP_START=false
HASYNCD_SKIP_START=false

rollback_images() {
  local i
  declare -a existed=()
  local rollback_pcapd=false rollback_hasyncd=false
  if [[ "$IMAGE_SWITCH_STARTED" == true ]]; then
    for i in "${!SERVICES[@]}"; do
      if [[ -n "${OLD_IDS[$i]:-}" ]]; then
        docker tag "${OLD_IDS[$i]}" "${STABLE_IMAGES[$i]}" >/dev/null 2>&1 || true
        if [[ "${SERVICES[$i]}" == pcapd ]]; then
          [[ "${PCAPD_SKIP_START:-false}" == true ]] || rollback_pcapd=true
        elif [[ "${SERVICES[$i]}" == hasyncd ]]; then
          [[ "${HASYNCD_SKIP_START:-false}" == true ]] || rollback_hasyncd=true
        else
          existed+=("${SERVICES[$i]}")
        fi
      fi
    done
  fi
  # 新组件回滚：趁 compose 片段仍在时移除其容器，再摘除片段、删除新加载的镜像标签
  ((${#NEW_SERVICES[@]} == 0)) || compose rm -sf "${NEW_SERVICES[@]}" >/dev/null 2>&1 || true
  if [[ -n "$INSTALLED_OVERRIDE" ]]; then
    rm -f "$INSTALLED_OVERRIDE" || true
    INSTALLED_OVERRIDE=""
  fi
  for i in "${!SERVICES[@]}"; do
    [[ -z "${OLD_IDS[$i]:-}" ]] && docker rmi "${STABLE_IMAGES[$i]}" >/dev/null 2>&1 || true
  done
  if [[ "$IMAGE_SWITCH_STARTED" == true ]]; then
    if ((${#existed[@]} > 0)); then
      compose up -d --no-deps --force-recreate "${existed[@]}" >/dev/null 2>&1 || true
      if printf '%s\n' "${existed[@]}" | grep -Fxq api; then
        reattach_api_extra_networks rollback >/dev/null 2>&1 || true
      fi
    fi
    if [[ "$rollback_pcapd" == true ]]; then
      compose --profile request-pcap up -d --no-deps --force-recreate pcapd >/dev/null 2>&1 || true
    fi
    if [[ "$rollback_hasyncd" == true ]]; then
      compose --profile ha-sync up -d --no-deps --force-recreate hasyncd >/dev/null 2>&1 || true
    fi
    wait_api || true
  fi
}

exec_valid_docker_network_name() {
  local name="${1:-}"
  [[ "$name" =~ ^[A-Za-z0-9][A-Za-z0-9_.-]*$ ]] || return 1
  case "$name" in
    none|host|bridge) return 1 ;;
  esac
  return 0
}

exec_container_network_names() {
  local target="${1:-}" raw
  [[ -n "$target" ]] || return 0
  raw="$(docker inspect --format '{{json .NetworkSettings.Networks}}' "$target" 2>/dev/null || true)"
  [[ -n "$raw" ]] || return 0
  jq -r 'if type == "object" then keys[] else empty end' <<<"$raw" 2>/dev/null || true
}

exec_colocated_apm_clickhouse_container() {
  local info cid
  info="$(docker inspect --format '{{.State.Running}}|{{.Name}}' jiuzhang-apm-clickhouse 2>/dev/null || true)"
  if [[ "$info" == "true|/jiuzhang-apm-clickhouse" || "$info" == "true|jiuzhang-apm-clickhouse" ]]; then
    printf 'jiuzhang-apm-clickhouse\n'
    return 0
  fi
  cid="$(docker ps -q --filter status=running \
    --filter label=com.docker.compose.project=jiuzhang-apm \
    --filter label=com.docker.compose.service=clickhouse 2>/dev/null | head -n 1 || true)"
  if [[ "$cid" =~ ^[A-Za-z0-9][A-Za-z0-9_.-]*$ ]]; then
    info="$(docker inspect --format '{{.State.Running}}|{{index .Config.Labels "com.docker.compose.project"}}|{{index .Config.Labels "com.docker.compose.service"}}' "$cid" 2>/dev/null || true)"
    if [[ "$info" == "true|jiuzhang-apm|clickhouse" ]]; then
      printf '%s\n' "$cid"
      return 0
    fi
  fi
  return 0
}

capture_api_extra_networks() {
  API_EXTRA_NETWORKS=()
  printf '%s\n' "${SERVICES[@]:-}" | grep -Fxq api || return 0
  local compose_json old_api_id ch_cid net ex skip
  local -a excluded=() candidates=()
  compose_json="$(compose config --format json 2>/dev/null || true)"
  if [[ -n "$compose_json" ]]; then
    while IFS= read -r net; do
      [[ -n "$net" ]] && excluded+=("$net")
    done < <(jq -r '
      (.name // "") as $proj |
      (.networks // {}) as $top |
      ((.services.api.networks // {}) | if type == "array" then . else keys end)[]? |
      . as $k |
      if ($top[$k].name // "") != "" then $top[$k].name
      elif $proj != "" then ($proj + "_" + $k)
      else $k end
    ' <<<"$compose_json" 2>/dev/null || true)
  fi
  old_api_id="$(compose ps -q api 2>/dev/null || true)"
  if [[ -n "$old_api_id" ]]; then
    while IFS= read -r net; do
      [[ -n "$net" ]] && candidates+=("$net")
    done < <(exec_container_network_names "$old_api_id")
  fi
  ch_cid="$(exec_colocated_apm_clickhouse_container)"
  if [[ -n "$ch_cid" ]]; then
    while IFS= read -r net; do
      [[ -n "$net" ]] && candidates+=("$net")
    done < <(exec_container_network_names "$ch_cid")
  fi
  ((${#candidates[@]} > 0)) || return 0
  while IFS= read -r net; do
    [[ -n "$net" ]] || continue
    exec_valid_docker_network_name "$net" || continue
    skip=false
    for ex in ${excluded[@]+"${excluded[@]}"}; do
      if [[ "$net" == "$ex" ]]; then
        skip=true
        break
      fi
    done
    [[ "$skip" == false ]] && API_EXTRA_NETWORKS+=("$net")
  done < <(printf '%s\n' "${candidates[@]}" | LC_ALL=C sort -u)
}

reattach_api_extra_networks() {
  local mode="${1:-strict}"
  declare -p API_EXTRA_NETWORKS >/dev/null 2>&1 || return 0
  ((${#API_EXTRA_NETWORKS[@]} > 0)) || return 0
  local api_id current_nets net after_nets
  api_id="$(compose ps -q api 2>/dev/null || true)"
  if [[ ! "$api_id" =~ ^[A-Za-z0-9][A-Za-z0-9_.-]*$ ]]; then
    CURRENT_MESSAGE="无法定位重建后的 api 容器，无法恢复附加网络"
    return 1
  fi
  current_nets="$(exec_container_network_names "$api_id")"
  for net in "${API_EXTRA_NETWORKS[@]}"; do
    exec_valid_docker_network_name "$net" || continue
    if [[ -n "$current_nets" ]] && printf '%s\n' "$current_nets" | grep -Fxq "$net"; then
      continue
    fi
    if ! docker network inspect "$net" >/dev/null 2>&1; then
      if [[ "$mode" == "rollback" ]]; then
        continue
      fi
      CURRENT_MESSAGE="api 附加网络不存在，无法恢复连接: $net"
      return 1
    fi
    if ! docker network connect "$net" "$api_id" >/dev/null 2>&1; then
      CURRENT_MESSAGE="为 api 容器恢复附加网络失败（如 ClickHouse 网络）: $net"
      return 1
    fi
    after_nets="$(exec_container_network_names "$api_id")"
    if ! printf '%s\n' "$after_nets" | grep -Fxq "$net"; then
      CURRENT_MESSAGE="api 容器附加网络恢复校验失败: $net"
      return 1
    fi
    current_nets="$after_nets"
  done
  return 0
}

ensure_colocated_clickhouse_wdsp_schema() {
  local package_root="${1:-}" ch_cid ch_sql_dir="" cand sql_file compose_dir
  ch_cid="$(exec_colocated_apm_clickhouse_container)"
  [[ -n "$ch_cid" ]] || return 0
  compose_dir="$(cd "$(dirname "$COMPOSE_FILE")" 2>/dev/null && pwd -P || true)"
  for cand in \
    "${package_root:+$package_root/apm/clickhouse}" \
    "${compose_dir:+$compose_dir/apm/clickhouse}" \
    "${compose_dir:+$compose_dir/deployment/apm/clickhouse}"; do
    [[ -n "$cand" ]] || continue
    if [[ -d "$cand" && ! -L "$cand" ]]; then
      ch_sql_dir="$cand"
      break
    fi
  done
  [[ -n "$ch_sql_dir" ]] || return 0
  for sql_file in 004_api_observations.sql 005_data_flow_contributions.sql 006_network_boundary.sql; do
    [[ -f "$ch_sql_dir/$sql_file" && ! -L "$ch_sql_dir/$sql_file" ]] || continue
    if ! docker exec -i "$ch_cid" sh -ec 'clickhouse-client --user "${CLICKHOUSE_USER:-default}" ${CLICKHOUSE_PASSWORD:+--password "$CLICKHOUSE_PASSWORD"} --multiquery' < "$ch_sql_dir/$sql_file"; then
      CURRENT_MESSAGE="同机 ClickHouse WDSP 数据流表初始化/迁移失败: ${sql_file}"
      return 1
    fi
  done
  return 0
}

process_job() {
  local job_file="$1" package_name expected_sha package version_from version_to job_id
  local job_package_type="" existing_backup_id=""
  local work work_pkg meta_dir scan_info member_count expanded_bytes images_bytes archive_root
  local package_root manifest package_type req_err=""
  CURRENT_STAGE="APPLYING"
  CURRENT_PACKAGE_TYPE=""
  CURRENT_ERROR_CODE="APPLY_FAILED"
  SERVICES=(); STABLE_IMAGES=(); OLD_IDS=(); NEW_SERVICES=(); API_EXTRA_NETWORKS=(); INSTALLED_OVERRIDE=""; IMAGE_SWITCH_STARTED=false; PCAPD_SKIP_START=false; HASYNCD_SKIP_START=false

  # 零信任请求文件解析：O_NOFOLLOW + 常规文件 + <=16KiB + 生产配置强制 uid==1000 + 文件名与 job_id 一致 + 严格字段白名单
  local prod_mode=0 expected_job_id=""
  expected_job_id="$(basename "$job_file" .processing)"
  if _is_prod_config_path "$CONFIG_FILE"; then prod_mode=1; fi
  local parsed_req=""
  if ! parsed_req="$(python3 - "$job_file" "$prod_mode" "$expected_job_id" <<'PY' 2>&1
import json, os, re, stat, sys
job_path, prod_s, expected_id = sys.argv[1], sys.argv[2], sys.argv[3]
prod = (prod_s == "1")
uuid_re = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
if not uuid_re.fullmatch(expected_id):
    raise SystemExit("任务文件名不是合法 UUID")
flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
try:
    fd = os.open(job_path, flags)
except OSError as exc:
    raise SystemExit(f"任务文件不可读或为符号链接: {exc}")
try:
    st = os.fstat(fd)
    if not stat.S_ISREG(st.st_mode):
        raise SystemExit("任务文件不是常规文件")
    if st.st_size <= 0 or st.st_size > 16384:
        raise SystemExit("任务文件大小超出 16 KiB 安全上限")
    if prod and st.st_uid != 1000:
        raise SystemExit(f"生产环境任务文件属主必须为 uid=1000（实际 {st.st_uid}）")
    raw = os.read(fd, 16385)
finally:
    os.close(fd)
if len(raw) > 16384:
    raise SystemExit("任务文件大小超出 16 KiB 安全上限")
try:
    data = json.loads(raw.decode("utf-8"))
except Exception as exc:
    raise SystemExit(f"任务 JSON 解析失败: {exc}")
if not isinstance(data, dict):
    raise SystemExit("任务 JSON 必须为对象")
allowed = {
    "job_id", "package_type", "package_file", "package_sha256",
    "version_from", "version_to", "existing_backup_id", "requested_at",
}
extra = sorted(set(data.keys()) - allowed)
if extra:
    raise SystemExit(f"任务 JSON 包含未允许的字段: {','.join(extra)}")
def req_str(k):
    v = data.get(k)
    if not isinstance(v, str) or not v or any(c in v for c in ("\n", "\r", "\t", "\x00", "|")):
        raise SystemExit(f"任务字段 {k} 缺失或非法")
    return v
def opt_str(k):
    v = data.get(k, "")
    if v is None:
        return ""
    if not isinstance(v, str) or any(c in v for c in ("\n", "\r", "\t", "\x00", "|")):
        raise SystemExit(f"任务字段 {k} 非法")
    return v
job_id = req_str("job_id")
if not uuid_re.fullmatch(job_id):
    raise SystemExit("任务 job_id 非法")
if job_id.lower() != expected_id.lower():
    raise SystemExit(f"任务文件名 UUID（{expected_id}）与 JSON 内 job_id（{job_id}）不一致，拒绝执行")
pkg_file = req_str("package_file")
if os.path.basename(pkg_file) != pkg_file or not pkg_file.endswith(".tar.gz") or not re.fullmatch(r"[A-Za-z0-9._-]+", pkg_file):
    raise SystemExit("任务 package_file 非法")
pkg_sha = req_str("package_sha256").lower()
if not re.fullmatch(r"[0-9a-f]{64}", pkg_sha):
    raise SystemExit("任务 package_sha256 非法")
v_from = req_str("version_from")
v_to = req_str("version_to")
pkg_type = opt_str("package_type")
if pkg_type and pkg_type not in ("runtime-patch", "upgrade", "update-full"):
    raise SystemExit(f"任务 package_type 非法: {pkg_type}")
backup_id = opt_str("existing_backup_id")
if backup_id and not uuid_re.fullmatch(backup_id):
    raise SystemExit("任务 existing_backup_id 非法")
print("|".join([expected_id, pkg_file, pkg_sha, v_from, v_to, pkg_type, backup_id]))
PY
  )"; then
    CURRENT_MESSAGE="${parsed_req:-任务文件校验失败}"
    return 1
  fi
  local _extra_req=""
  IFS='|' read -r job_id package_name expected_sha version_from version_to job_package_type existing_backup_id _extra_req <<<"$parsed_req"
  if [[ -n "${_extra_req:-}" || "$job_id" != "$expected_job_id" ]]; then
    CURRENT_MESSAGE="任务字段解析异常"
    return 1
  fi
  CURRENT_JOB="$expected_job_id"
  validate_version_string "$version_from" || { CURRENT_MESSAGE="起始版本号格式非法"; return 1; }
  validate_version_string "$version_to" || { CURRENT_MESSAGE="目标版本号格式非法"; return 1; }
  if [[ "$job_package_type" == "update-full" ]]; then
    CURRENT_PACKAGE_TYPE="update-full"
    CURRENT_ERROR_CODE="UNPACK_FAILED"
    write_progress "$CURRENT_JOB" "update-full" "VERIFY_PACKAGE" 1 8 5 "正在验证升级包签名与完整性" "拷贝升级包至 root 隔离工作区并核验 SHA-256"
  fi

  work="$WORK_DIR/$job_id"
  rm -rf "$work"
  mkdir -p "$work"
  chmod 0700 "$work"
  package="$PACKAGES_DIR/$package_name"
  work_pkg="$work/package.tar.gz"

  # 消除 TOCTOU：以 O_NOFOLLOW 将 uid=1000 共享目录的升级包拷贝至 root 0700 工作区后再校验 SHA-256 与解析 tar
  if ! req_err="$(python3 - "$package" "$work_pkg" "$expected_sha" <<'PY' 2>&1
import hashlib, os, stat, sys
src, dst, expected = sys.argv[1:]
flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
try:
    sfd = os.open(src, flags)
except OSError as exc:
    raise SystemExit(f"找不到升级包或升级包为符号链接: {exc}")
h = hashlib.sha256()
try:
    st = os.fstat(sfd)
    if not stat.S_ISREG(st.st_mode) or st.st_size <= 0:
        raise SystemExit("升级包不是有效的常规文件")
    dfd = os.open(dst, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        while True:
            chunk = os.read(sfd, 1 << 20)
            if not chunk:
                break
            h.update(chunk)
            view = memoryview(chunk)
            while view:
                n = os.write(dfd, view)
                view = view[n:]
        os.fsync(dfd)
    finally:
        os.close(dfd)
finally:
    os.close(sfd)
actual = h.hexdigest().lower()
if actual != expected.lower():
    try:
        os.unlink(dst)
    except OSError:
        pass
    raise SystemExit("升级包 SHA-256 不匹配")
PY
  )"; then
    CURRENT_MESSAGE="${req_err:-升级包安全拷贝或哈希校验失败}"
    if [[ "$CURRENT_PACKAGE_TYPE" == "update-full" ]]; then
      write_result "$CURRENT_JOB" FAILED "$CURRENT_STAGE" UNPACK_FAILED "$CURRENT_MESSAGE" false NOT_NEEDED "" ""
      mv "$job_file" "${job_file%.processing}.failed"
      rm -rf "$work"
      RESULT_WRITTEN=true
    fi
    return 1
  fi

  # 先流式扫描 tar 头并仅抽取 manifest.json / manifest.sig 至 root 0700 meta 目录；
  # 验签通过前绝不将任何载荷落盘解压。
  meta_dir="$work/meta"
  mkdir -p "$meta_dir"
  chmod 0700 "$meta_dir"
  if ! scan_info="$(python3 - "$work_pkg" "$meta_dir" "$MAX_FULL_MEMBERS" "$MAX_FULL_EXPANDED_BYTES" <<'PY' 2>&1
import json, os, pathlib, re, sys, tarfile
archive, meta_dir, max_members_s, max_expanded_s = sys.argv[1:]
MAX_MEMBERS = int(max_members_s)
MAX_EXPANDED = int(max_expanded_s)
MAX_MANIFEST = 8 << 20
MAX_SIG = 4096
pat = re.compile(r"^[A-Za-z0-9._/-]+$")

def write_meta(name, data):
    out = os.path.join(meta_dir, name)
    fd = os.open(out, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        view = memoryview(data)
        while view:
            n = os.write(fd, view)
            view = view[n:]
        os.fsync(fd)
    finally:
        os.close(fd)

with tarfile.open(archive, "r:gz") as tf:
    member_count = 0
    roots = set()
    seen_files = set()
    expanded = 0
    images_bytes = 0
    manifest_bytes = None
    sig_bytes = None
    for m in tf:
        member_count += 1
        if member_count > MAX_MEMBERS:
            raise SystemExit(f"升级包成员数量超出上限（> {MAX_MEMBERS}）")
        raw_name = m.name
        if not raw_name or "\x00" in raw_name or "\\" in raw_name:
            raise SystemExit(f"升级包包含非法路径字符: {raw_name!r}")
        if not (m.isdir() or m.isfile()):
            raise SystemExit(f"升级包包含不允许的符号链接、硬链接或特殊文件: {raw_name}")
        norm = raw_name.rstrip("/") if m.isdir() else raw_name
        if norm.startswith("./"):
            norm = norm[2:]
        if not norm or norm == ".":
            continue
        p = pathlib.PurePosixPath(norm)
        if p.is_absolute() or ".." in p.parts or not p.parts or not pat.fullmatch(norm):
            raise SystemExit(f"升级包路径不安全或含非白名单字符: {raw_name}")
        roots.add(p.parts[0])
        if m.size < 0 or expanded > MAX_EXPANDED - m.size:
            raise SystemExit("升级包解压大小超出安全上限")
        expanded += m.size
        if m.isfile():
            if norm in seen_files:
                raise SystemExit(f"升级包包含重复文件条目: {norm}")
            seen_files.add(norm)
            if len(p.parts) >= 2 and p.parts[1] == "images":
                images_bytes += m.size
            if len(p.parts) == 2 and p.parts[1] == "manifest.json":
                if m.size > MAX_MANIFEST:
                    raise SystemExit("manifest.json 超出 8 MiB 上限")
                if manifest_bytes is not None:
                    raise SystemExit("升级包包含重复 manifest.json")
                manifest_bytes = tf.extractfile(m).read(MAX_MANIFEST + 1)
                if len(manifest_bytes) > MAX_MANIFEST:
                    raise SystemExit("manifest.json 实际长度超出 8 MiB 上限")
            elif len(p.parts) == 2 and p.parts[1] == "manifest.sig":
                if m.size > MAX_SIG:
                    raise SystemExit("manifest.sig 超出 4 KiB 上限")
                if sig_bytes is not None:
                    raise SystemExit("升级包包含重复 manifest.sig")
                sig_bytes = tf.extractfile(m).read(MAX_SIG + 1)
                if len(sig_bytes) > MAX_SIG:
                    raise SystemExit("manifest.sig 实际长度超出 4 KiB 上限")
    if member_count == 0:
        raise SystemExit("升级包为空")
    if len(roots) != 1:
        raise SystemExit("升级包必须有且仅有唯一根目录")
    if manifest_bytes is None:
        raise SystemExit("升级包缺少根级 manifest.json")
    write_meta("manifest.json", manifest_bytes)
    if sig_bytes is not None:
        write_meta("manifest.sig", sig_bytes)
    root_name = next(iter(roots))
    print(json.dumps({
        "root": root_name,
        "member_count": member_count,
        "expanded_bytes": expanded,
        "images_bytes": images_bytes,
    }))
PY
  )"; then
    CURRENT_MESSAGE="${scan_info:-升级包安全扫描失败}"
    if [[ "$CURRENT_PACKAGE_TYPE" == "update-full" ]]; then
      write_result "$CURRENT_JOB" FAILED "$CURRENT_STAGE" UNPACK_FAILED "$CURRENT_MESSAGE" false NOT_NEEDED "" ""
      mv "$job_file" "${job_file%.processing}.failed"
      rm -rf "$work"
      RESULT_WRITTEN=true
    fi
    return 1
  fi

  archive_root="$(jq -er '.root' <<<"$scan_info")"
  member_count="$(jq -er '.member_count' <<<"$scan_info")"
  expanded_bytes="$(jq -er '.expanded_bytes' <<<"$scan_info")"
  images_bytes="$(jq -er '.images_bytes' <<<"$scan_info")"
  manifest="$meta_dir/manifest.json"

  if ! verify_package_signature "$meta_dir" "$manifest"; then
    if [[ "$CURRENT_PACKAGE_TYPE" == "update-full" ]]; then
      write_result "$CURRENT_JOB" FAILED "$CURRENT_STAGE" UNPACK_FAILED "$CURRENT_MESSAGE" false NOT_NEEDED "" ""
      mv "$job_file" "${job_file%.processing}.failed"
      rm -rf "$work"
      RESULT_WRITTEN=true
    fi
    return 1
  fi

  package_type="$(jq -er '.package_type | strings' "$manifest")" || {
    CURRENT_MESSAGE="升级包 manifest 缺少 package_type"
    if [[ "$CURRENT_PACKAGE_TYPE" == "update-full" ]]; then
      write_result "$CURRENT_JOB" FAILED "$CURRENT_STAGE" UNPACK_FAILED "$CURRENT_MESSAGE" false NOT_NEEDED "" ""
      mv "$job_file" "${job_file%.processing}.failed"
      rm -rf "$work"
      RESULT_WRITTEN=true
    fi
    return 1
  }
  if [[ -n "$job_package_type" && "$job_package_type" != "$package_type" ]]; then
    CURRENT_MESSAGE="任务声明的升级包类型（${job_package_type}）与已签名 manifest（${package_type}）不一致"
    if [[ "$job_package_type" == "update-full" || "$package_type" == "update-full" ]]; then
      write_result "$CURRENT_JOB" FAILED "$CURRENT_STAGE" UNPACK_FAILED "$CURRENT_MESSAGE" false NOT_NEEDED "" ""
      mv "$job_file" "${job_file%.processing}.failed"
      rm -rf "$work"
      RESULT_WRITTEN=true
    fi
    return 1
  fi

  case "$package_type" in
    runtime-patch|upgrade)
      if (( member_count > 64 || expanded_bytes > (8 * 1024 * 1024 * 1024) )); then
        CURRENT_MESSAGE="升级包文件数量或解压体积超出 ${package_type} 安全上限"
        return 1
      fi
      local unpack_dir="$work/unpacked"
      mkdir -p "$unpack_dir"
      safe_extract "$work_pkg" "$unpack_dir" 64 $((8 * 1024 * 1024 * 1024)) || { CURRENT_MESSAGE="升级包安全解压失败"; return 1; }
      package_root="$unpack_dir/$archive_root"
      manifest="$package_root/manifest.json"
      [[ -d "$package_root" && -f "$manifest" && ! -L "$manifest" ]] || { CURRENT_MESSAGE="升级包目录结构无效"; return 1; }
      case "$package_type" in
        runtime-patch) process_runtime_patch "$package_root" "$manifest" "$version_from" "$version_to" ;;
        upgrade) process_upgrade_pack "$package_root" "$manifest" "$version_from" "$version_to" ;;
      esac
      ;;
    update-full)
      CURRENT_PACKAGE_TYPE="update-full"
      process_update_full_job "$job_file" "$work_pkg" "$manifest" "$version_from" "$version_to" "$existing_backup_id" "$expanded_bytes" "$images_bytes" "$archive_root"
      ;;
    *)
      CURRENT_MESSAGE="不支持的升级包类型: $package_type"
      return 1
      ;;
  esac
}

# 运行时小补丁（bugfix，组件 api/web/gateway）；gateway 在 retag 前执行同一启动契约门禁。
process_runtime_patch() {
  local package_root="$1" manifest="$2" version_from="$3" version_to="$4"
  local archive archive_sha host_arch service target stable old i recreate_netmgrd=false
  validate_version_string "$version_from" || { CURRENT_MESSAGE="起始版本号格式非法"; return 1; }
  validate_version_string "$version_to" || { CURRENT_MESSAGE="目标版本号格式非法"; return 1; }
  verify_package_signature "$package_root" "$manifest" || return 1
  [[ -f "$package_root/SHA256SUMS" ]] || { CURRENT_MESSAGE="升级包清单缺失"; return 1; }
  (cd "$package_root" && sha256sum -c SHA256SUMS >/dev/null) || { CURRENT_MESSAGE="包内校验和失败"; return 1; }
  jq -e --arg from "$version_from" --arg to "$version_to" '
    .format_version == 1 and .product == "wdsp" and .package_type == "runtime-patch" and
    .change_type == "bugfix" and .version_from == $from and .version_to == $to and
    (.components | length >= 1) and
    (all(.components[]; (.service == "api" or .service == "web" or .service == "gateway") and (.image | type == "string")))
  ' "$manifest" >/dev/null || { CURRENT_MESSAGE="升级包 manifest 不符合小补丁协议"; return 1; }
  host_arch="$(uname -m)"; [[ "$host_arch" == x86_64 ]] && host_arch=amd64; [[ "$host_arch" == aarch64 ]] && host_arch=arm64
  [[ "$(jq -r '.architecture' "$manifest")" == "$host_arch" ]] || { CURRENT_MESSAGE="升级包架构与宿主机不一致"; return 1; }
  archive="$(jq -er '.images_archive.path' "$manifest")" || return 1
  [[ "$archive" == "images/runtime-images.tar" ]] || { CURRENT_MESSAGE="镜像归档路径无效"; return 1; }
  archive="$package_root/$archive"
  archive_sha="$(jq -er '.images_archive.sha256 | ascii_downcase' "$manifest")" || return 1
  [[ "$(sha256_file "$archive")" == "$archive_sha" ]] || { CURRENT_MESSAGE="镜像归档校验失败"; return 1; }

  mapfile -t SERVICES < <(jq -r '.components[].service' "$manifest")
  mapfile -t targets < <(jq -r '.components[].image' "$manifest")
  STABLE_IMAGES=(); OLD_IDS=()
  mapfile -t compose_services < <(compose config --services)
  for i in "${!SERVICES[@]}"; do
    service="${SERVICES[$i]}"; target="${targets[$i]}"
    printf '%s\n' "${compose_services[@]}" | grep -Fxq "$service" || { CURRENT_MESSAGE="compose 中没有服务 $service"; return 1; }
    stable="$(compose config --format json | jq -er --arg s "$service" '.services[$s].image')" || return 1
    old="$(docker image inspect "$stable" --format '{{.Id}}' 2>/dev/null)" || { CURRENT_MESSAGE="无法读取当前 $service 镜像"; return 1; }
    STABLE_IMAGES+=("$stable"); OLD_IDS+=("$old")
  done

  docker load -i "$archive" >/dev/null || { CURRENT_MESSAGE="加载镜像失败"; return 1; }
  for i in "${!targets[@]}"; do
    docker image inspect "${targets[$i]}" >/dev/null 2>&1 || { CURRENT_MESSAGE="包内缺少镜像 ${targets[$i]}"; return 1; }
  done
  for i in "${!targets[@]}"; do
    [[ "${SERVICES[$i]}" == gateway ]] || continue
    validate_gateway_start_contract "${targets[$i]}" || return 1
  done
  # runtime-patch 涉及 gateway 重建时，共享 gateway 网络命名空间的 netmgrd/havipd 必须同步强制重建。
  if printf '%s\n' "${SERVICES[@]}" | grep -Fxq gateway; then
    local _gw_dep
    for _gw_dep in netmgrd havipd; do
      if ! printf '%s\n' "${SERVICES[@]}" | grep -Fxq "$_gw_dep" \
        && printf '%s\n' "${compose_services[@]}" | grep -Fxq "$_gw_dep"; then
        stable="$(compose config --format json | jq -er --arg s "$_gw_dep" '.services[$s].image | select(type == "string" and length > 0)')" \
          || { CURRENT_MESSAGE="无法读取 $_gw_dep 的 compose 镜像"; return 1; }
        old="$(docker image inspect "$stable" --format '{{.Id}}' 2>/dev/null)" \
          || { CURRENT_MESSAGE="无法读取当前 $_gw_dep 镜像"; return 1; }
        SERVICES+=("$_gw_dep")
        STABLE_IMAGES+=("$stable")
        OLD_IDS+=("$old")
        recreate_netmgrd=true
      fi
    done
  fi
  capture_api_extra_networks
  IMAGE_SWITCH_STARTED=true
  for i in "${!targets[@]}"; do
    docker tag "${targets[$i]}" "${STABLE_IMAGES[$i]}" || return 1
  done

  # API 镜像入口会在启动服务前执行 migrate up；这里保持 MIGRATING 状态，
  # 直到新容器成功启动，再进入健康检查阶段。
  CURRENT_STAGE="MIGRATING"
  if [[ "$recreate_netmgrd" == true ]]; then
    compose up -d --no-deps --force-recreate "${SERVICES[@]}" || { CURRENT_MESSAGE="启动新版本容器失败"; return 1; }
  else
    compose up -d --no-deps "${SERVICES[@]}" || { CURRENT_MESSAGE="启动新版本容器失败"; return 1; }
  fi
  reattach_api_extra_networks strict || return 1
  if printf '%s\n' "${SERVICES[@]}" | grep -Fxq api; then
    ensure_colocated_clickhouse_wdsp_schema "$package_root" || return 1
  fi
  CURRENT_STAGE="VERIFYING"
  wait_selected_services || return 1
  return 0
}

gateway_recovery_compose_is_safe() {
  jq -e '
    .services.gateway as $gateway |
    (($gateway.command // []) | map(tostring) | join(" ") | contains("--resume")) and
    ($gateway.environment.XDG_CONFIG_HOME == "/config") and
    ($gateway.environment.XDG_DATA_HOME == "/data") and
    (any(($gateway.volumes // [])[]; .target == "/config")) and
    (any(($gateway.volumes // [])[]; .target == "/data"))
  ' <<<"$1" >/dev/null
}

validate_gateway_start_contract() {
  local target="$1" image_entrypoint compose_json
  image_entrypoint="$(docker image inspect "$target" --format '{{json .Config.Entrypoint}}' 2>/dev/null)" \
    || { CURRENT_MESSAGE="无法读取 gateway 目标镜像入口"; return 1; }
  case "$image_entrypoint" in
    '["/usr/local/bin/docker-entrypoint.sh"]')
      compose_json="$(compose config --format json 2>/dev/null)" \
        || { CURRENT_MESSAGE="无法解析合并后的 Compose，拒绝启动旧 gateway"; return 1; }
      if ! jq -e '
        .services.gateway as $gateway |
        ($gateway.user == null or $gateway.user == "1000:1000" or $gateway.user == "caddy" or $gateway.user == "caddy:caddy") and
        ($gateway.entrypoint == null or $gateway.entrypoint == [] or $gateway.entrypoint == ["/usr/local/bin/docker-entrypoint.sh"]) and
        ($gateway.cap_add == null or $gateway.cap_add == [] or $gateway.cap_add == ["NET_BIND_SERVICE"]) and
        ($gateway.cap_drop == null or $gateway.cap_drop == [] or $gateway.cap_drop == ["ALL"]) and
        ((($gateway.security_opt // []) | type) == "array") and
        (($gateway.security_opt // []) | index("no-new-privileges:true") != null)
      ' <<<"$compose_json" >/dev/null; then
        CURRENT_MESSAGE="旧 gateway Compose 启动契约不安全（禁止旧 Caddy 常驻 root；要求 user 为空/1000:1000/caddy/caddy:caddy，entrypoint 为空或原入口，cap_add 为空或仅 NET_BIND_SERVICE，cap_drop 为空或 ALL，且启用 no-new-privileges）；禁止 retag/up"
        return 1
      fi
      if ! gateway_recovery_compose_is_safe "$compose_json"; then
        CURRENT_MESSAGE="旧 gateway Compose 缺少重启恢复契约（command 必须包含 --resume，XDG_CONFIG_HOME=/config、XDG_DATA_HOME=/data，且 /config 与 /data 均有持久化挂载）；禁止 retag/up"
        return 1
      fi
      return 0
      ;;
    '["/usr/local/bin/wdsp-gateway-bind"]') ;;
    *) CURRENT_MESSAGE="拒绝未知 gateway 镜像 Config.Entrypoint: $image_entrypoint"; return 1 ;;
  esac
  compose_json="$(compose config --format json 2>/dev/null)" \
    || { CURRENT_MESSAGE="无法解析合并后的 Compose，拒绝启动新 gateway"; return 1; }
  if ! jq -e '
    .services.gateway as $gateway |
    ($gateway.user == "0:0") and
    ($gateway.entrypoint == ["/usr/local/bin/wdsp-gateway-bind"]) and
    ($gateway.cap_drop == ["ALL"]) and
    ((($gateway.cap_add // []) | sort) == (["NET_BIND_SERVICE", "SETUID", "SETGID", "SETPCAP"] | sort)) and
    (($gateway.security_opt // []) | index("no-new-privileges:true") != null)
  ' <<<"$compose_json" >/dev/null; then
    CURRENT_MESSAGE="新 gateway 启动器与现有 Compose 启动契约不兼容（要求 user=0:0、entrypoint=/usr/local/bin/wdsp-gateway-bind、cap_drop=ALL、cap_add 恰好为 NET_BIND_SERVICE/SETUID/SETGID/SETPCAP、no-new-privileges）；请先使用完整包升级宿主 Compose"
    return 1
  fi
  if ! gateway_recovery_compose_is_safe "$compose_json"; then
    CURRENT_MESSAGE="新 gateway Compose 缺少重启恢复契约（command 必须包含 --resume，XDG_CONFIG_HOME=/config、XDG_DATA_HOME=/data，且 /config 与 /data 均有持久化挂载）；请先使用完整包升级宿主 Compose"
    return 1
  fi
}

validate_version_string() {
  local v="$1"
  [[ "$v" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[A-Za-z0-9._-]+)?$ && "$v" != *..* ]]
}

# 宿主机执行器独立 Ed25519 验签（fail-closed）：
#   验证包内 manifest.sig（base64 单行 64 字节 Ed25519 签名）覆盖 manifest.json 原始字节；
#   若 manifest.json 声明 files_manifest_sha256，则同步校验其与 files 紧凑 JSON 摘要一致。
#   信任根为内置 WDSP_RELEASE_PUBKEY_PEM；仅显式 CLI --test-pubkey 在非生产配置下可替换测试公钥。
verify_package_signature() {
  local package_root="$1" manifest="$2"
  local sig_file="$package_root/manifest.sig"
  local pub_tmp="" raw_sig="" pub_path="" verify_err=""
  if [[ ! -f "$sig_file" || -L "$sig_file" ]]; then
    CURRENT_MESSAGE="升级包缺少 Ed25519 签名（manifest.sig），宿主机执行器拒绝加载或切换镜像"
    return 1
  fi
  if [[ ! -f "$manifest" || -L "$manifest" ]]; then
    CURRENT_MESSAGE="升级包 manifest.json 无效或为符号链接"
    return 1
  fi
  raw_sig="$(mktemp "${STATE_DIR:-${TMPDIR:-/tmp}}/.sig.XXXXXX")"
  if ! python3 - "$sig_file" "$raw_sig" <<'PY'
import base64, pathlib, sys
sig_path, out_path = sys.argv[1:]
text = pathlib.Path(sig_path).read_text(encoding="ascii").strip()
if not text or "\n" in text or "\r" in text:
    raise SystemExit("manifest.sig 必须为单行 base64")
raw = base64.b64decode(text.encode("ascii"), validate=True)
if len(raw) != 64:
    raise SystemExit("manifest.sig 解码长度非 64 字节 Ed25519 签名")
pathlib.Path(out_path).write_bytes(raw)
PY
  then
    rm -f "$raw_sig"
    CURRENT_MESSAGE="升级包 manifest.sig 格式非法（期望单行 base64 64 字节 Ed25519 签名）"
    return 1
  fi

  if [[ -n "${TEST_PUBKEY_FILE:-}" ]]; then
    pub_path="$TEST_PUBKEY_FILE"
  else
    local default_pubkey="-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEAJBzjZs04R6NVLDuKoJsViPuBEGlo70z/zpnKi6ZHq2s=
-----END PUBLIC KEY-----"
    pub_tmp="$(mktemp "${STATE_DIR:-${TMPDIR:-/tmp}}/.pub.XXXXXX")"
    chmod 0600 "$pub_tmp"
    printf '%s\n' "${WDSP_RELEASE_PUBKEY_PEM:-$default_pubkey}" > "$pub_tmp"
    pub_path="$pub_tmp"
  fi

  if ! openssl pkeyutl -verify -pubin -inkey "$pub_path" -rawin -in "$manifest" -sigfile "$raw_sig" >/dev/null 2>&1; then
    rm -f "$raw_sig" ${pub_tmp:+"$pub_tmp"}
    CURRENT_MESSAGE="升级包 Ed25519 验签失败（manifest.json 与 manifest.sig 不匹配或非官方签发）"
    return 1
  fi
  rm -f "$raw_sig" ${pub_tmp:+"$pub_tmp"}

  # 若 manifest 含 files_manifest_sha256，校验其与 files 紧凑序列化摘要字节一致
  if ! verify_err="$(python3 - "$manifest" <<'PY' 2>&1
import hashlib, json, pathlib, re, sys
m = json.loads(pathlib.Path(sys.argv[1]).read_bytes().decode("utf-8"))
if "files_manifest_sha256" in m and m["files_manifest_sha256"] is not None:
    want = m["files_manifest_sha256"]
    if not isinstance(want, str) or not re.fullmatch(r"[0-9a-fA-F]{64}", want):
        raise SystemExit("manifest.files_manifest_sha256 格式非法")
    files = m.get("files")
    if not isinstance(files, list) or not files:
        raise SystemExit("manifest.files 缺失或为空")
    normalized = [
        {"path": item["path"], "sha256": item["sha256"], "size": item["size"]}
        for item in files
    ]
    compact = json.dumps(normalized, separators=(",", ":"), ensure_ascii=False)
    actual = hashlib.sha256(compact.encode("utf-8")).hexdigest()
    if actual.lower() != want.lower():
        raise SystemExit("manifest.files_manifest_sha256 摘要不匹配")
PY
  )"; then
    CURRENT_MESSAGE="${verify_err:-升级包 files_manifest_sha256 校验失败}"
    return 1
  fi
  return 0
}

resolve_image_delta_helper() {
  local self_dir cand owner mode
  if [[ -n "${IMAGE_DELTA_HELPER:-}" ]]; then
    cand="$IMAGE_DELTA_HELPER"
  else
    self_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" 2>/dev/null && pwd -P)" || return 1
    if [[ -f "$self_dir/jiuzhang-image-delta.py" ]]; then
      cand="$self_dir/jiuzhang-image-delta.py"
    elif [[ -f "$self_dir/image-delta.py" ]]; then
      cand="$self_dir/image-delta.py"
    elif [[ -f /usr/local/libexec/jiuzhang-image-delta.py ]]; then
      cand=/usr/local/libexec/jiuzhang-image-delta.py
    else
      CURRENT_MESSAGE="宿主机缺少镜像层差量重建工具（jiuzhang-image-delta.py），请重新运行 install-executor.sh"
      return 1
    fi
  fi
  [[ -f "$cand" && ! -L "$cand" ]] || { CURRENT_MESSAGE="差量重建工具不存在或为符号链接: $cand"; return 1; }
  if [[ "${CONFIG_FILE:-}" == "/etc/jiuzhang/upgrade-executor.conf" ]]; then
    owner="$(stat -c '%u' "$cand" 2>/dev/null || echo "")"
    mode="$(stat -c '%a' "$cand" 2>/dev/null || echo "")"
    if [[ "$owner" != "0" || ! "$mode" =~ ^[0-7]{3,4}$ ]] || (( (0$mode & 022) != 0 )); then
      CURRENT_MESSAGE="差量重建工具属主或权限不安全: $cand"
      return 1
    fi
  fi
  printf '%s\n' "$cand"
}

# 功能升级包（package_type=upgrade，build-upgrade-pack.sh 产物）：
#   支持全 12 个自研容器组件（api/web/gateway/netmgrd/mirrorcap/tproxyd/havipd/hasyncd/xdpguard/logrotator/containerops/pcapd）
#   以及完整组件镜像（full）与镜像层差量（layer-delta）两种交付形态：
#   逐组件验签、校验文件清单、差量基础层预检/重建并 docker load → 启动契约检查 → 统一 retag → compose up -d；
#   pcapd（request-pcap）与 hasyncd（ha-sync）均按各自 profile 守卫：原主机未运行时仅更新镜像标签，绝不擅自启动。
# 失败回滚语义沿用 runtime-patch（retag 回退）；新组件额外摘除片段并删除新镜像标签。
process_upgrade_pack() {
  local package_root="$1" manifest="$2" version_from="$3" version_to="$4"
  local host_arch service target stable old i f rel expected_size expected_sha actual_size actual_sha
  local delta_helper="" delta_work actual_layers check_err apply_err base_tar recon_tar pcapd_cid pcapd_state hasyncd_cid hasyncd_state
  local -a delivery_modes=() base_layers_list=() regular_up=()
  local pcapd_up=false hasyncd_up=false
  PCAPD_SKIP_START=false
  HASYNCD_SKIP_START=false

  validate_version_string "$version_from" || { CURRENT_MESSAGE="起始版本号格式非法"; return 1; }
  validate_version_string "$version_to" || { CURRENT_MESSAGE="目标版本号格式非法"; return 1; }
  verify_package_signature "$package_root" "$manifest" || return 1

  # 可选纵深：构建器总是产出 SHA256SUMS，存在即校验（manifest.files 才是主校验）
  if [[ -f "$package_root/SHA256SUMS" ]]; then
    (cd "$package_root" && sha256sum -c SHA256SUMS >/dev/null) || { CURRENT_MESSAGE="包内校验和失败"; return 1; }
  fi
  jq -e --arg from "$version_from" --arg to "$version_to" '
    def allowed_comp:
      . == "api" or . == "web" or . == "gateway" or . == "netmgrd" or
      . == "mirrorcap" or . == "tproxyd" or . == "havipd" or . == "hasyncd" or
      . == "xdpguard" or . == "logrotator" or . == "containerops" or . == "pcapd";
    .components as $comps | .images as $imgs | .files as $files |
    (.format_version == 1 or .format_version == "1") and
    .product == "wdsp" and .package_type == "upgrade" and
    (.change_type == "feature" or .change_type == "bugfix") and
    .version_from == $from and .version_to == $to and .version == $to and
    (.arch | type == "string") and
    ($comps | type == "array" and length >= 1 and (unique | length) == length and
      (all(.[]; allowed_comp))) and
    ($imgs | type == "array" and length == ($comps | length)) and
    (all($imgs[]; (.component == .service) and
      (.service | allowed_comp) and
      (.image | type == "string" and test("^[A-Za-z0-9._:/-]+$")) and
      (.tar | type == "string" and test("^images/[A-Za-z0-9._-]+\\.tar\\.gz$")) and
      ((.delivery_mode // "full") as $dm |
        ($dm == "full") or
        ($dm == "layer-delta" and
          (.base_layers | type == "array" and length >= 1 and
            all(.[]; type == "string" and test("^sha256:[0-9a-f]{64}$"))))) and
      ((.diff_ids == null) or
        (.diff_ids | type == "array" and
          all(.[]; type == "string" and test("^sha256:[0-9a-f]{64}$")))))) and
    (([$imgs[].component] | sort) == ($comps | sort)) and
    ($files | type == "array" and length >= 1) and
    (all($files[];
      (.path | type == "string" and . != "manifest.json" and . != "manifest.sig"
        and test("^[A-Za-z0-9._/-]+$")
        and (startswith("/") | not) and (contains("..") | not)) and
      (.sha256 | type == "string" and test("^[0-9a-fA-F]{64}$")) and
      (.size | type == "number" and . >= 0)))
  ' "$manifest" >/dev/null || { CURRENT_MESSAGE="升级包 manifest 不符合升级包协议"; return 1; }
  host_arch="$(uname -m)"; [[ "$host_arch" == x86_64 ]] && host_arch=amd64; [[ "$host_arch" == aarch64 ]] && host_arch=arm64
  [[ "$(jq -r '.arch' "$manifest")" == "$host_arch" ]] || { CURRENT_MESSAGE="升级包架构与宿主机不一致"; return 1; }

  # manifest.files 逐一校验（路径已经在上方 jq 白名单校验过）
  while IFS=$'\t' read -r rel expected_size expected_sha; do
    f="$package_root/$rel"
    [[ -f "$f" ]] || { CURRENT_MESSAGE="包内文件缺失: $rel"; return 1; }
    actual_size="$(stat -c%s "$f")"
    [[ "$actual_size" == "$expected_size" ]] || { CURRENT_MESSAGE="包内文件大小不符: $rel"; return 1; }
    actual_sha="$(sha256_file "$f")"
    [[ "$actual_sha" == "$(printf '%s' "$expected_sha" | tr 'A-F' 'a-f')" ]] || { CURRENT_MESSAGE="包内文件 SHA-256 不符: $rel"; return 1; }
  done < <(jq -er '.files[] | [.path, (.size | tostring), .sha256] | @tsv' "$manifest")
  # 反查：除 manifest.json/manifest.sig（保留根文件，不进 files 清单）外不得有未声明
  # 文件（与服务端「归档↔清单一一对应」同口径；manifest.sig 为包内签名，服务端上传时验签）
  local listed_tmp actual_tmp
  listed_tmp="$(mktemp "$STATE_DIR/.listed.XXXXXX")"
  actual_tmp="$(mktemp "$STATE_DIR/.actual.XXXXXX")"
  jq -r '.files[].path' "$manifest" | LC_ALL=C sort > "$listed_tmp"
  if ! (cd "$package_root" && find . -type f ! -name manifest.json ! -name manifest.sig -printf '%P\n' | LC_ALL=C sort) > "$actual_tmp"; then
    rm -f "$listed_tmp" "$actual_tmp"
    CURRENT_MESSAGE="包内文件枚举失败"
    return 1
  fi
  if ! diff -q "$listed_tmp" "$actual_tmp" >/dev/null 2>&1; then
    rm -f "$listed_tmp" "$actual_tmp"
    CURRENT_MESSAGE="包内文件与 manifest 声明不一致（存在未声明文件）"
    return 1
  fi
  rm -f "$listed_tmp" "$actual_tmp"

  mapfile -t SERVICES < <(jq -r '.images[].service' "$manifest")
  mapfile -t targets < <(jq -r '.images[].image' "$manifest")
  mapfile -t tars < <(jq -r '.images[].tar' "$manifest")
  mapfile -t delivery_modes < <(jq -r '.images[] | (.delivery_mode // "full")' "$manifest")
  mapfile -t base_layers_list < <(jq -c '.images[] | (.base_layers // [])' "$manifest")
  # 组件白名单（双重防御；jq 协议校验已约束）
  for service in "${SERVICES[@]}"; do
    case "$service" in
      api|web|gateway|netmgrd|mirrorcap|tproxyd|havipd|hasyncd|xdpguard|logrotator|containerops|pcapd) ;;
      *) CURRENT_MESSAGE="拒绝未知组件: $service"; return 1 ;;
    esac
  done

  # 新组件首次部署：宿主 compose（含已并入片段）缺失的服务须由包内片段恰好补齐
  mapfile -t compose_services < <(compose config --services)
  declare -a pcapd_profile_services=()
  if printf '%s\n' "${SERVICES[@]}" | grep -Fxq pcapd; then
    mapfile -t pcapd_profile_services < <(compose --profile request-pcap config --services 2>/dev/null || true)
  fi
  declare -a hasyncd_profile_services=()
  if printf '%s\n' "${SERVICES[@]}" | grep -Fxq hasyncd; then
    mapfile -t hasyncd_profile_services < <(compose --profile ha-sync config --services 2>/dev/null || true)
  fi
  declare -a missing=()
  local found c
  for service in "${SERVICES[@]}"; do
    found=0
    for c in "${compose_services[@]}"; do [[ "$c" == "$service" ]] && { found=1; break; }; done
    if ((found == 0)) && [[ "$service" == pcapd ]]; then
      for c in ${pcapd_profile_services[@]+"${pcapd_profile_services[@]}"}; do [[ "$c" == "pcapd" ]] && { found=1; break; }; done
    fi
    if ((found == 0)) && [[ "$service" == hasyncd ]]; then
      for c in ${hasyncd_profile_services[@]+"${hasyncd_profile_services[@]}"}; do [[ "$c" == "hasyncd" ]] && { found=1; break; }; done
    fi
    ((found == 1)) || missing+=("$service")
  done
  if ((${#missing[@]} > 0)); then
    local fragment="$package_root/compose/upgrade-services.yml"
    [[ -f "$fragment" ]] || { CURRENT_MESSAGE="升级包缺少新组件 compose 片段（缺失服务: ${missing[*]}）"; return 1; }
    local of merged_before merged_after before_services after_services added
    local args=(-f "$COMPOSE_FILE")
    local profile_args=()
    if printf '%s\n' "${missing[@]}" | grep -Fxq hasyncd; then
      profile_args+=(--profile ha-sync)
    fi
    if printf '%s\n' "${missing[@]}" | grep -Fxq pcapd; then
      profile_args+=(--profile request-pcap)
    fi
    for of in "$OVERRIDES_DIR"/*.yml; do
      [[ -e "$of" ]] || continue
      args+=(-f "$of")
    done
    merged_before="$(docker compose "${args[@]}" ${profile_args[@]+"${profile_args[@]}"} --env-file "$ENV_FILE" config --format json 2>/dev/null)" \
      || { CURRENT_MESSAGE="现有 compose 配置解析失败"; return 1; }
    merged_after="$(docker compose "${args[@]}" -f "$fragment" ${profile_args[@]+"${profile_args[@]}"} --env-file "$ENV_FILE" config --format json 2>/dev/null)" \
      || { CURRENT_MESSAGE="新组件 compose 片段无法并入解析"; return 1; }
    before_services="$(printf '%s' "$merged_before" | jq -r '.services | keys[]' | LC_ALL=C sort)"
    after_services="$(printf '%s' "$merged_after" | jq -r '.services | keys[]' | LC_ALL=C sort)"
    added="$(comm -13 <(printf '%s\n' "$before_services") <(printf '%s\n' "$after_services"))"
    [[ "$added" == "$(printf '%s\n' "${missing[@]}" | LC_ALL=C sort)" ]] \
      || { CURRENT_MESSAGE="compose 片段新增服务与缺失服务不一致"; return 1; }
    # 片段不得修改任何既有服务的任何字段（严格全量规范化 JSON 相等）
    if ! jq -ne --argjson before "$merged_before" --argjson after "$merged_after" '
      ($before.services | keys) as $existing |
      all($existing[]; $before.services[.] == $after.services[.])
    ' >/dev/null; then
      CURRENT_MESSAGE="compose 片段试图修改既有服务定义（禁止改写任何字段）"
      return 1
    fi
    # 新服务镜像必须与 manifest 声明一致，且禁止提权/宿主机命名空间/危险挂载/越权能力
    local sec_err="" merged_after_tmp=""
    merged_after_tmp="$(mktemp "$STATE_DIR/.merged-after.XXXXXX")"
    printf '%s' "$merged_after" > "$merged_after_tmp"
    if ! sec_err="$(python3 - "$manifest" "$added" "$merged_after_tmp" <<'PY' 2>&1
import json, pathlib, sys

manifest = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
added = [line.strip() for line in sys.argv[2].splitlines() if line.strip()]
merged_after = json.loads(pathlib.Path(sys.argv[3]).read_text(encoding="utf-8"))
services = merged_after.get("services") or {}

allowed_caps = {
    "netmgrd": {"NET_RAW", "NET_ADMIN"},
    "havipd": {"NET_ADMIN", "NET_RAW", "NET_BROADCAST"},
    "hasyncd": set(),
    "xdpguard": {"BPF", "NET_ADMIN", "SETUID", "SETGID", "SETPCAP"},
    "mirrorcap": {"NET_RAW", "NET_ADMIN", "SETUID", "SETGID", "SETPCAP"},
    "tproxyd": set(),
    "logrotator": set(),
    "pcapd": {"NET_RAW", "SETUID", "SETGID"},
    "gateway": {"NET_BIND_SERVICE", "SETUID", "SETGID", "SETPCAP"},
    "api": set(),
    "web": set(),
}
forbidden_bind_prefixes = (
    "/etc", "/proc", "/sys", "/dev", "/boot", "/root",
    "/usr", "/bin", "/sbin", "/lib", "/lib64",
    "/var/run", "/run", "/var", "/opt", "/home",
)
manifest_images = {item["service"]: item["image"] for item in manifest.get("images", [])}

for name in added:
    svc = services.get(name)
    if not isinstance(svc, dict):
        raise SystemExit(f"新增服务定义异常: {name}")
    if svc.get("image") != manifest_images.get(name):
        raise SystemExit(f"新服务 {name} 的 compose 镜像与 manifest 声明不一致")
    if svc.get("privileged") is True:
        raise SystemExit(f"拒绝新增服务 {name} 启用 privileged")
    for ns_field in ("pid", "ipc", "uts", "userns_mode", "cgroup"):
        val = svc.get(ns_field)
        if val:
            raise SystemExit(f"拒绝新增服务 {name} 使用宿主/共享命名空间字段 {ns_field}={val}")
    if svc.get("devices"):
        raise SystemExit(f"拒绝新增服务 {name} 挂载宿主机设备")
    for opt in (svc.get("security_opt") or []):
        opt_l = str(opt).lower()
        if "unconfined" in opt_l or "label:disable" in opt_l:
            raise SystemExit(f"拒绝新增服务 {name} 弱化安全配置: {opt}")
    caps = {str(c).upper().removeprefix("CAP_") for c in (svc.get("cap_add") or [])}
    allowed = allowed_caps.get(name, set())
    disallowed = sorted(caps - allowed)
    if disallowed:
        raise SystemExit(f"拒绝新增服务 {name} 申请越权 capability: {','.join(disallowed)}")
    for vol in (svc.get("volumes") or []):
        src = ""
        vtype = ""
        if isinstance(vol, dict):
            vtype = str(vol.get("type") or "")
            src = str(vol.get("source") or "")
        elif isinstance(vol, str):
            src = vol.split(":", 1)[0]
            if src.startswith("/") or src.startswith("."):
                vtype = "bind"
        if vtype == "bind" or src.startswith("/") or "docker.sock" in src:
            norm = "/" + src.lstrip("/") if src.startswith("/") else src
            norm_stripped = norm.rstrip("/") or "/"
            if norm_stripped == "/" or ".." in pathlib.PurePosixPath(norm).parts or "docker.sock" in norm:
                raise SystemExit(f"拒绝新增服务 {name} 绑定宿主机根路径或敏感路径: {src}")
            if any(norm_stripped == p or norm_stripped.startswith(p + "/") for p in forbidden_bind_prefixes):
                raise SystemExit(f"拒绝新增服务 {name} 绑定宿主机系统路径: {src}")
PY
    )"; then
      rm -f "$merged_after_tmp"
      CURRENT_MESSAGE="${sec_err:-compose 片段安全校验失败}"
      return 1
    fi
    rm -f "$merged_after_tmp"
    # 幂等安装片段：同名文件内容必须一致
    local target_override="$OVERRIDES_DIR/upgrade-${version_to}.yml"
    [[ ! -L "$target_override" ]] || { CURRENT_MESSAGE="compose 片段目标路径为符号链接"; return 1; }
    if [[ -f "$target_override" ]] && ! cmp -s "$fragment" "$target_override"; then
      CURRENT_MESSAGE="compose 片段与已安装的同名片段冲突: upgrade-${version_to}.yml"
      return 1
    fi
    install -m 0600 -o root -g root "$fragment" "$target_override" \
      || { CURRENT_MESSAGE="安装 compose 片段失败"; return 1; }
    INSTALLED_OVERRIDE="$target_override"
    mapfile -t NEW_SERVICES < <(printf '%s\n' "${missing[@]}")
  fi

  STABLE_IMAGES=(); OLD_IDS=()
  for i in "${!SERVICES[@]}"; do
    service="${SERVICES[$i]}"; target="${targets[$i]}"
    if [[ "$service" == pcapd ]]; then
      stable="$(compose --profile request-pcap config --format json | jq -er '.services.pcapd.image')" || return 1
      pcapd_cid="$(compose --profile request-pcap ps -q pcapd 2>/dev/null || true)"
      pcapd_state=""
      if [[ "$pcapd_cid" =~ ^[a-zA-Z0-9_-]+$ ]]; then
        pcapd_state="$(docker inspect --format '{{.State.Status}}' "$pcapd_cid" 2>/dev/null || true)"
      fi
      [[ "$pcapd_state" == running ]] || PCAPD_SKIP_START=true
    elif [[ "$service" == hasyncd ]]; then
      stable="$(compose --profile ha-sync config --format json | jq -er '.services.hasyncd.image')" || return 1
      hasyncd_cid="$(compose --profile ha-sync ps -q hasyncd 2>/dev/null || true)"
      hasyncd_state=""
      if [[ "$hasyncd_cid" =~ ^[a-zA-Z0-9_-]+$ ]]; then
        hasyncd_state="$(docker inspect --format '{{.State.Status}}' "$hasyncd_cid" 2>/dev/null || true)"
      fi
      [[ "$hasyncd_state" == running ]] || HASYNCD_SKIP_START=true
    else
      stable="$(compose config --format json | jq -er --arg s "$service" '.services[$s].image')" || return 1
    fi
    old=""
    if [[ " ${NEW_SERVICES[*]-} " == *" $service "* ]]; then
      # 新组件：compose 片段镜像即目标标签（已校验一致），无旧镜像可回退
      [[ "$stable" == "$target" ]] || { CURRENT_MESSAGE="新服务 $service 镜像口径异常"; return 1; }
    else
      old="$(docker image inspect "$stable" --format '{{.Id}}' 2>/dev/null)" || { CURRENT_MESSAGE="无法读取当前 $service 镜像"; return 1; }
    fi
    STABLE_IMAGES+=("$stable"); OLD_IDS+=("$old")
  done

  # 层差量预检（fail-closed：在加载或切换任何镜像之前校验宿主机基础层全部存在）
  for i in "${!targets[@]}"; do
    [[ "${delivery_modes[$i]}" == "layer-delta" ]] || continue
    service="${SERVICES[$i]}"
    if [[ " ${NEW_SERVICES[*]-} " == *" $service "* ]]; then
      CURRENT_MESSAGE="新组件 $service 不存在旧镜像，拒绝使用 layer-delta 差量升级包"
      return 1
    fi
    if [[ -z "$delta_helper" ]]; then
      delta_helper="$(resolve_image_delta_helper)" || return 1
    fi
    actual_layers="$(docker image inspect "${STABLE_IMAGES[$i]}" --format '{{json .RootFS.Layers}}' 2>/dev/null)" \
      || { CURRENT_MESSAGE="无法读取宿主机当前 $service 镜像层清单"; return 1; }
    if ! check_err="$(python3 "$delta_helper" check-base \
      --required-base-layers-json "${base_layers_list[$i]}" \
      --actual-layers-json "$actual_layers" 2>&1)"; then
      CURRENT_MESSAGE="宿主机当前 $service 镜像不满足差量升级基础层要求（期望起始版本 ${version_from}）：${check_err}"
      return 1
    fi
  done

  delta_work="${work:-$(dirname "$package_root")}"
  for i in "${!targets[@]}"; do
    service="${SERVICES[$i]}"
    if [[ "${delivery_modes[$i]}" == "layer-delta" ]]; then
      base_tar="$delta_work/base-${service}.tar"
      recon_tar="$delta_work/reconstructed-${service}.tar"
      rm -f "$base_tar" "$recon_tar"
      if ! docker save "${STABLE_IMAGES[$i]}" -o "$base_tar" >/dev/null 2>&1; then
        rm -f "$base_tar" "$recon_tar"
        CURRENT_MESSAGE="导出宿主机基准镜像失败（供层差量重建）: ${service}"
        return 1
      fi
      if ! apply_err="$(python3 "$delta_helper" apply \
        --delta-tar "$package_root/${tars[$i]}" \
        --base-tar "$base_tar" \
        --expected-base-layers-json "${base_layers_list[$i]}" \
        --expected-image "${targets[$i]}" \
        --output "$recon_tar" 2>&1)"; then
        rm -f "$base_tar" "$recon_tar"
        CURRENT_MESSAGE="差量镜像重建失败（${service}）：${apply_err}"
        return 1
      fi
      rm -f "$base_tar"
      if ! docker load -i "$recon_tar" >/dev/null; then
        rm -f "$recon_tar"
        CURRENT_MESSAGE="加载重建镜像失败: ${tars[$i]}"
        return 1
      fi
      rm -f "$recon_tar"
    else
      gzip -dc "$package_root/${tars[$i]}" | docker load >/dev/null \
        || { CURRENT_MESSAGE="加载镜像失败: ${tars[$i]}"; return 1; }
    fi
  done
  for i in "${!targets[@]}"; do
    docker image inspect "${targets[$i]}" >/dev/null 2>&1 || { CURRENT_MESSAGE="包内缺少镜像 ${targets[$i]}"; return 1; }
  done
  for i in "${!targets[@]}"; do
    [[ "${SERVICES[$i]}" == gateway ]] || continue
    validate_gateway_start_contract "${targets[$i]}" || return 1
  done
  capture_api_extra_networks

  # gateway 重建会使 network_mode: service:gateway 的 sidecar（netmgrd/havipd）失去原网络命名空间。
  # 即使升级包不更新其镜像，也要把现有服务纳入同次重建、健康检查与回滚。
  if printf '%s\n' "${SERVICES[@]}" | grep -Fxq gateway; then
    local _gw_dep
    for _gw_dep in netmgrd havipd; do
      if ! printf '%s\n' "${SERVICES[@]}" | grep -Fxq "$_gw_dep" \
        && printf '%s\n' "${compose_services[@]}" | grep -Fxq "$_gw_dep"; then
        stable="$(compose config --format json | jq -er --arg s "$_gw_dep" '.services[$s].image | select(type == "string" and length > 0)')" \
          || { CURRENT_MESSAGE="无法读取 $_gw_dep 的 compose 镜像"; return 1; }
        old="$(docker image inspect "$stable" --format '{{.Id}}' 2>/dev/null)" \
          || { CURRENT_MESSAGE="无法读取当前 $_gw_dep 镜像"; return 1; }
        SERVICES+=("$_gw_dep")
        STABLE_IMAGES+=("$stable")
        OLD_IDS+=("$old")
      fi
    done
  fi

  IMAGE_SWITCH_STARTED=true
  for i in "${!targets[@]}"; do
    docker tag "${targets[$i]}" "${STABLE_IMAGES[$i]}" || return 1
  done

  # API 镜像入口会在启动服务前执行 migrate up；这里保持 MIGRATING 状态，
  # 直到新容器成功启动，再进入健康检查阶段。强制重建覆盖镜像未变化的 netmgrd/havipd。
  CURRENT_STAGE="MIGRATING"
  for service in "${SERVICES[@]}"; do
    if [[ "$service" == pcapd ]]; then
      [[ "$PCAPD_SKIP_START" == true ]] || pcapd_up=true
    elif [[ "$service" == hasyncd ]]; then
      [[ "$HASYNCD_SKIP_START" == true ]] || hasyncd_up=true
    else
      regular_up+=("$service")
    fi
  done
  if ((${#regular_up[@]} > 0)); then
    compose up -d --no-deps --force-recreate "${regular_up[@]}" || { CURRENT_MESSAGE="启动新版本容器失败"; return 1; }
  fi
  if [[ "$pcapd_up" == true ]]; then
    compose --profile request-pcap up -d --no-deps --force-recreate pcapd || { CURRENT_MESSAGE="启动新版本 pcapd 容器失败"; return 1; }
  fi
  if [[ "$hasyncd_up" == true ]]; then
    compose --profile ha-sync up -d --no-deps --force-recreate hasyncd || { CURRENT_MESSAGE="启动新版本 hasyncd 容器失败"; return 1; }
  fi
  reattach_api_extra_networks strict || return 1
  if printf '%s\n' "${SERVICES[@]}" | grep -Fxq api; then
    ensure_colocated_clickhouse_wdsp_schema "$package_root" || return 1
  fi
  CURRENT_STAGE="VERIFYING"
  wait_selected_services || return 1
  return 0
}

# ---------- 宿主机布局推导、能力通告、WAL 2PC 全量升级与开机自愈（protocol_version=2） ----------

resolve_release_layout() {
  local compose_dir parent1 parent2
  compose_dir="$(cd "$(dirname "$COMPOSE_FILE")" && pwd -P)"
  CURRENT_RELEASE_RESOLVED="$compose_dir"
  parent1="$(dirname "$compose_dir")"
  parent2="$(dirname "$parent1")"
  if [[ "$(basename "$parent2")" == "releases" ]]; then
    RELEASE_LAYOUT_KIND="slots"
    INSTALL_ROOT_RESOLVED="${INSTALL_ROOT:-$(dirname "$parent2")}"
    RELEASES_PARENT_RESOLVED="$INSTALL_ROOT_RESOLVED/releases"
    CURRENT_LINK_RESOLVED="${CURRENT_LINK:-$INSTALL_ROOT_RESOLVED/current}"
  else
    RELEASE_LAYOUT_KIND="flat"
    INSTALL_ROOT_RESOLVED="${INSTALL_ROOT:-$parent1}"
    RELEASES_PARENT_RESOLVED="$parent1"
    CURRENT_LINK_RESOLVED="${CURRENT_LINK:-$parent1/current}"
  fi
}

detect_disk_free_bytes() {
  local path="$1"
  python3 - "$path" <<'PY' 2>/dev/null || printf '0\n'
import os, sys
p = sys.argv[1]
while p and not os.path.exists(p):
    parent = os.path.dirname(p)
    if parent == p:
        break
    p = parent
st = os.statvfs(p or "/")
print(int(st.f_bavail * st.f_frsize))
PY
}

detect_docker_root_dir() {
  local root_dir=""
  root_dir="$(timeout 5 docker info --format '{{.DockerRootDir}}' 2>/dev/null || true)"
  if [[ -n "$root_dir" && "$root_dir" == /* && -d "$root_dir" ]]; then
    printf '%s\n' "$root_dir"
    return 0
  fi
  if [[ -d /var/lib/docker ]]; then
    printf '/var/lib/docker\n'
    return 0
  fi
  printf '%s\n' "${RELEASES_PARENT_RESOLVED:-/}"
}

write_capabilities() {
  resolve_release_layout
  local systemd_ok=false exec_path_active=false hostctl_path_active=false
  local systemd_runtime="${SYSTEMD_RUNTIME_DIR:-/run/systemd/system}"
  if [[ -d "$systemd_runtime" ]] && command -v systemctl >/dev/null 2>&1; then
    systemd_ok=true
    systemctl is-active --quiet jiuzhang-upgrade-executor.path 2>/dev/null && exec_path_active=true || true
    systemctl is-active --quiet jiuzhang-hostctl.path 2>/dev/null && hostctl_path_active=true || true
  fi
  local docker_root rel_free docker_free
  docker_root="$(detect_docker_root_dir)"
  rel_free="$(detect_disk_free_bytes "$RELEASES_PARENT_RESOLVED")"
  docker_free="$(detect_disk_free_bytes "$docker_root")"
  [[ ! -L "$CAPABILITIES_FILE" ]] || return 1
  python3 - "$CAPABILITIES_FILE" "$EXECUTOR_VERSION" "$EXECUTOR_PROTOCOL_VERSION" \
    "$MAX_FULL_EXPANDED_BYTES" "$systemd_ok" "$exec_path_active" "$hostctl_path_active" \
    "$RELEASE_LAYOUT_KIND" "$rel_free" "$docker_free" <<'PY'
import datetime, json, os, pathlib, sys, tempfile
(
    cap_path, exec_ver, proto_ver, max_exp,
    sysd_s, exec_act_s, hostctl_act_s,
    layout, rel_free_s, docker_free_s,
) = sys.argv[1:]
target = pathlib.Path(cap_path)
if target.is_symlink():
    raise SystemExit("capabilities.json 不得为符号链接")
payload = {
    "schema_version": 1,
    "executor_version": exec_ver,
    "protocol_version": int(proto_ver),
    "supported_package_types": ["runtime-patch", "upgrade", "update-full"],
    "capabilities": [
        "layer-delta",
        "update-full",
        "existing-backup-id",
        "progress-reporting",
        "self-update",
        "boot-recovery",
    ],
    "max_expanded_bytes": int(max_exp),
    "systemd_available": sysd_s == "true",
    "executor_path_active": exec_act_s == "true",
    "hostctl_path_active": hostctl_act_s == "true",
    "release_layout": layout,
    "release_disk_free_bytes": int(rel_free_s),
    "docker_disk_free_bytes": int(docker_free_s),
    "updated_at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
}
parent = str(target.parent)
fd, tmp_name = tempfile.mkstemp(prefix=".capabilities.", dir=parent)
try:
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(payload, fh, ensure_ascii=False, separators=(",", ":"))
        fh.write("\n")
        fh.flush()
        os.fsync(fh.fileno())
    os.chmod(tmp_name, 0o640)
    try:
        os.chown(tmp_name, 0, 1000)
    except OSError:
        pass
    os.replace(tmp_name, str(target))
    dir_fd = os.open(parent, os.O_RDONLY)
    try:
        os.fsync(dir_fd)
    finally:
        os.close(dir_fd)
except Exception:
    try:
        os.unlink(tmp_name)
    except OSError:
        pass
    raise
PY
}

atomic_write_json_root() {
  local target_path="$1" content="$2"
  [[ ! -L "$target_path" ]] || return 1
  python3 - "$target_path" "$content" <<'PY'
import os, pathlib, sys, tempfile
target = pathlib.Path(sys.argv[1])
content = sys.argv[2]
if target.is_symlink():
    raise SystemExit("目标状态文件不得为符号链接")
parent = str(target.parent)
fd, tmp_name = tempfile.mkstemp(prefix=".tx.", dir=parent)
try:
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(content)
        if not content.endswith("\n"):
            fh.write("\n")
        fh.flush()
        os.fsync(fh.fileno())
    os.chmod(tmp_name, 0o600)
    try:
        os.chown(tmp_name, 0, 0)
    except OSError:
        pass
    os.replace(tmp_name, str(target))
    dir_fd = os.open(parent, os.O_RDONLY)
    try:
        os.fsync(dir_fd)
    finally:
        os.close(dir_fd)
except Exception:
    try:
        os.unlink(tmp_name)
    except OSError:
        pass
    raise
PY
}

atomic_symlink_replace() {
  local target_dir="$1" link_path="$2"
  local parent tmp_link
  parent="$(dirname "$link_path")"
  tmp_link="$parent/.$(basename "$link_path").upgrade.$$.$RANDOM"
  rm -f -- "$tmp_link"
  ln -s "$target_dir" "$tmp_link" || return 1
  if ! mv -Tf "$tmp_link" "$link_path" 2>/dev/null; then
    if ! python3 - "$tmp_link" "$link_path" <<'PY' 2>/dev/null
import os, sys
os.replace(sys.argv[1], sys.argv[2])
PY
    then
      rm -f -- "$tmp_link"
      return 1
    fi
  fi
  python3 - "$parent" <<'PY' 2>/dev/null || true
import os, sys
fd = os.open(sys.argv[1], os.O_RDONLY)
try:
    os.fsync(fd)
finally:
    os.close(fd)
PY
}

capture_pre_mutation_snapshot() {
  local old_compose_json="$1"
  local rules_vol="" rules_vol_name="" rules_mp="" rules_prev=""
  local admin_vol="" admin_vol_name="" admin_mp="" sidecars_dir="" sc_owner="" sc_mode=""
  rules_vol="$(jq -r '[.services.gateway.volumes[]? | select(.type == "volume" and .target == "/etc/caddy/rules") | .source] | if length == 1 then .[0] else empty end' <<<"$old_compose_json" 2>/dev/null || true)"
  if [[ -n "$rules_vol" ]]; then
    rules_vol_name="$(jq -r --arg k "$rules_vol" '(.volumes[$k].name // empty) as $e | (.name // empty) as $p | if ($e | length) > 0 then $e elif ($p | length) > 0 then ($p + "_" + $k) else $k end' <<<"$old_compose_json" 2>/dev/null || true)"
    if [[ -n "$rules_vol_name" ]]; then
      rules_mp="$(docker volume inspect --format '{{.Mountpoint}}' "$rules_vol_name" 2>/dev/null || true)"
      if [[ -n "$rules_mp" && -L "$rules_mp/current" ]]; then
        rules_prev="$(readlink "$rules_mp/current" 2>/dev/null || true)"
      fi
    fi
  fi
  admin_vol="$(jq -r '[.services.gateway.volumes[]? | select(.type == "volume" and .target == "/var/run/caddy") | .source] | if length == 1 then .[0] else empty end' <<<"$old_compose_json" 2>/dev/null || true)"
  if [[ -n "$admin_vol" ]]; then
    admin_vol_name="$(jq -r --arg k "$admin_vol" '(.volumes[$k].name // empty) as $e | (.name // empty) as $p | if ($e | length) > 0 then $e elif ($p | length) > 0 then ($p + "_" + $k) else $k end' <<<"$old_compose_json" 2>/dev/null || true)"
    if [[ -n "$admin_vol_name" ]]; then
      admin_mp="$(docker volume inspect --format '{{.Mountpoint}}' "$admin_vol_name" 2>/dev/null || true)"
      if [[ -n "$admin_mp" && -d "$admin_mp/sidecars" && ! -L "$admin_mp/sidecars" ]]; then
        sidecars_dir="$admin_mp/sidecars"
        sc_owner="$(stat -c '%u:%g' "$sidecars_dir" 2>/dev/null || stat -f '%u:%g' "$sidecars_dir" 2>/dev/null || true)"
        sc_mode="$(stat -c '%a' "$sidecars_dir" 2>/dev/null || stat -f '%Lp' "$sidecars_dir" 2>/dev/null || true)"
      fi
    fi
  fi
  jq -cn \
    --arg rvol "$rules_vol_name" --arg rprev "$rules_prev" \
    --arg sdir "$sidecars_dir" --arg sowner "$sc_owner" --arg smode "$sc_mode" \
    '{rules_volume_name:$rvol, rules_prev_target:$rprev, sidecars_dir:$sdir, sidecars_prev_owner:$sowner, sidecars_prev_mode:$smode}'
}

revert_pre_mutation_snapshot() {
  local tx_file="$1"
  local rvol rprev rmp sdir sowner smode
  rvol="$(jq -r '.rules_volume_name // empty' "$tx_file" 2>/dev/null || true)"
  rprev="$(jq -r '.rules_prev_target // empty' "$tx_file" 2>/dev/null || true)"
  if [[ -n "$rvol" && "$rprev" =~ ^releases/[0-9A-Za-z._-]+$ ]]; then
    rmp="$(docker volume inspect --format '{{.Mountpoint}}' "$rvol" 2>/dev/null || true)"
    if [[ -n "$rmp" && -d "$rmp/$rprev" && ! -L "$rmp/$rprev" ]]; then
      local cur_t
      cur_t="$(readlink "$rmp/current" 2>/dev/null || true)"
      if [[ "$cur_t" != "$rprev" ]]; then
        atomic_symlink_replace "$rprev" "$rmp/current" || true
      fi
    fi
  fi
  sdir="$(jq -r '.sidecars_dir // empty' "$tx_file" 2>/dev/null || true)"
  sowner="$(jq -r '.sidecars_prev_owner // empty' "$tx_file" 2>/dev/null || true)"
  smode="$(jq -r '.sidecars_prev_mode // empty' "$tx_file" 2>/dev/null || true)"
  if [[ -n "$sdir" && -d "$sdir" && ! -L "$sdir" ]]; then
    [[ "$sowner" =~ ^[0-9]+:[0-9]+$ ]] && chown "$sowner" "$sdir" 2>/dev/null || true
    [[ "$smode" =~ ^[0-7]{3,4}$ ]] && chmod "$smode" "$sdir" 2>/dev/null || true
  fi
}

cleanup_staged_release_dir() {
  local slot_dir="$1" new_release="$2"
  if [[ -n "$slot_dir" && -d "$slot_dir" && ! -L "$slot_dir" ]]; then
    rm -rf -- "$slot_dir" || true
  elif [[ -n "$new_release" && -d "$new_release" && ! -L "$new_release" ]]; then
    rm -rf -- "$new_release" || true
  fi
}

wait_compose_service_running() {
  local cmp_file="$1" env_f="$2" svc="$3" max_wait="${4:-60}"
  [[ -f "$cmp_file" && -f "$env_f" ]] || return 1
  local deadline=$((SECONDS + max_wait)) cid snap st hl
  while (( SECONDS <= deadline )); do
    cid="$(docker compose -f "$cmp_file" --env-file "$env_f" ps -q "$svc" 2>/dev/null | head -n 1 || true)"
    if [[ "$cid" =~ ^[a-zA-Z0-9_-]+$ ]]; then
      snap="$(timeout 5 docker inspect --format '{{.State.Status}}|{{if .State.Health}}{{.State.Health.Status}}{{end}}' "$cid" 2>/dev/null || true)"
      IFS='|' read -r st hl <<<"$snap"
      if [[ "$st" == "running" && ( -z "$hl" || "$hl" == "healthy" ) ]]; then
        return 0
      fi
    fi
    (( SECONDS >= deadline )) && break
    sleep 2
  done
  return 1
}

summarize_rollback_output() {
  local raw="$1"
  python3 - "$raw" <<'PY' 2>/dev/null || printf ''
import re, sys
text = re.sub(r"\s+", " ", sys.argv[1]).strip()
if len(text) > 280:
    text = "..." + text[-277:]
print(text)
PY
}

# 幂等前滚提交序列（6a–6f）：由正常 COMMITTING 路径与开机 --recover 共用。
# 严格顺序：6a 切换 current → 6b 归档旧 overrides → 6c 无死锁执行器自更新（失败记非致命告警，绝不回滚健康业务）
# → 6d 先原子落盘 results/<job_id>.json 并 fsync → 6e 移 .processing→.done → 6f 最后删除 active-tx.json 与 work。
run_update_full_commit_sequence() {
  local tx_file="$1"
  local job_id new_release new_compose new_env current_link install_root processing_file
  local warnings_json="[]" self_update_ok=true self_warn_msg=""
  job_id="$(jq -er '.job_id' "$tx_file")" || return 1
  new_release="$(jq -er '.new_release' "$tx_file")" || return 1
  new_compose="$(jq -er '.new_compose' "$tx_file")" || return 1
  new_env="$(jq -er '.new_env' "$tx_file")" || return 1
  current_link="$(jq -r '.current_link // empty' "$tx_file")"
  install_root="$(jq -r '.install_root // empty' "$tx_file")"
  processing_file="$(jq -r '.processing_file // empty' "$tx_file")"
  warnings_json="$(jq -c '.warnings // []' "$tx_file" 2>/dev/null || printf '[]')"

  # 6a. 原子切换 current 符号链接（幂等）
  write_progress "$job_id" "update-full" "VERIFY_HEALTH_SWITCH" 7 8 95 "正在原子切换当前发布目录" "切换 current 符号链接至目标版本目录"
  if [[ -n "$current_link" ]]; then
    local existing_target="" switch_err=""
    if [[ -L "$current_link" ]]; then
      existing_target="$(readlink "$current_link" 2>/dev/null || true)"
    fi
    if [[ "$existing_target" != "$new_release" ]]; then
      if [[ -e "$current_link" && ! -L "$current_link" ]]; then
        switch_err="current 路径已存在且不是符号链接（${current_link}），无法切换发布目录；容器已运行新版本，请人工修正 current 软链"
      elif ! atomic_symlink_replace "$new_release" "$current_link"; then
        switch_err="原子切换 current 符号链接失败（${current_link}）；容器已运行新版本，请人工修正 current 软链"
      fi
      if [[ -n "$switch_err" ]]; then
        CURRENT_ERROR_CODE="RELEASE_SWITCH_FAILED"
        CURRENT_MESSAGE="$switch_err"
        write_result "$job_id" FAILED VERIFYING RELEASE_SWITCH_FAILED "$switch_err" true NOT_NEEDED "" "$warnings_json" || true
        if [[ -n "$processing_file" && -f "$processing_file" && ! -L "$processing_file" ]]; then
          mv -f "$processing_file" "${processing_file%.processing}.failed" || true
        elif [[ -f "$JOBS_DIR/$job_id.processing" && ! -L "$JOBS_DIR/$job_id.processing" ]]; then
          mv -f "$JOBS_DIR/$job_id.processing" "$JOBS_DIR/$job_id.failed" || true
        fi
        mv -f "$tx_file" "$STATE_DIR/failed-tx-$job_id.json" 2>/dev/null || rm -f -- "$tx_file"
        rm -rf -- "$WORK_DIR/$job_id"
        RESULT_WRITTEN=true
        return 1
      fi
    fi
  fi

  # 6b. 归档已被新全量编排取代的旧 compose-overrides.d/*.yml（幂等）
  local retired_dir="$RETIRED_OVERRIDES_DIR/$job_id" f
  shopt -s nullglob
  local ov_files=("$OVERRIDES_DIR"/*.yml)
  shopt -u nullglob
  if (( ${#ov_files[@]} > 0 )); then
    mkdir -p "$retired_dir"
    chmod 0700 "$retired_dir"
    for f in "${ov_files[@]}"; do
      [[ -f "$f" && ! -L "$f" ]] || continue
      mv -f "$f" "$retired_dir/$(basename "$f")" || true
    done
  fi

  # 6c. 安全执行器自更新（--no-start-service：原子新 inode 替换 + daemon-reload，永不 start/restart 自身）
  write_progress "$job_id" "update-full" "SELF_UPDATE_EXECUTOR" 8 8 98 "正在执行宿主机升级执行器自更新" "原子替换执行器脚本、配置与单元并刷新能力快照"
  local new_installer="$new_release/ops/upgrade/install-executor.sh"
  local new_exec="$new_release/ops/upgrade/upgrade-executor.sh"
  local new_delta="$new_release/ops/upgrade/image-delta.py"
  local target_bin="/usr/local/libexec/jiuzhang-upgrade-executor"
  local target_delta="/usr/local/libexec/jiuzhang-image-delta.py"
  local target_conf="$CONFIG_FILE"
  local backup_dir="$STATE_DIR/self-update-backup-$job_id"
  local -a inst_args=(
    --compose-file "$new_compose"
    --env-file "$new_env"
    --host-state-dir "$HOST_STATE_DIR"
    --api-url "$API_URL"
    --timeout "$TIMEOUT"
    --no-start-service
  )
  [[ -n "$install_root" ]] && inst_args+=(--install-root "$install_root")
  [[ -n "$current_link" ]] && inst_args+=(--current-link "$current_link")
  if ! _is_prod_config_path "$CONFIG_FILE"; then
    # 非生产测试配置支持重定向安装目标目录，避免测试污染宿主机 /usr/local/libexec 与 /etc/systemd/system
    if [[ -n "${TEST_EXECUTOR_BIN_DIR:-}" ]]; then
      target_bin="$TEST_EXECUTOR_BIN_DIR/jiuzhang-upgrade-executor"
      target_delta="$TEST_EXECUTOR_BIN_DIR/jiuzhang-image-delta.py"
      inst_args+=(--bin-dir "$TEST_EXECUTOR_BIN_DIR")
    fi
    inst_args+=(--config-file "$CONFIG_FILE")
    if [[ -n "${TEST_SYSTEMD_UNIT_DIR:-}" ]]; then
      inst_args+=(--systemd-unit-dir "$TEST_SYSTEMD_UNIT_DIR")
    fi
  fi

  if [[ ! -f "$new_installer" || -L "$new_installer" || ! -f "$new_exec" || -L "$new_exec" || ! -f "$new_delta" || -L "$new_delta" ]]; then
    self_update_ok=false
    self_warn_msg="目标版本缺少有效的执行器安装或主程序脚本"
  elif ! bash -n "$new_installer" >/dev/null 2>&1 || ! bash -n "$new_exec" >/dev/null 2>&1 \
    || ! python3 -m py_compile "$new_delta" >/dev/null 2>&1; then
    self_update_ok=false
    self_warn_msg="目标版本执行器脚本语法预检失败"
  else
    rm -rf "$backup_dir"
    mkdir -p "$backup_dir"
    chmod 0700 "$backup_dir"
    [[ -f "$target_bin" && ! -L "$target_bin" ]] && cp -p "$target_bin" "$backup_dir/jiuzhang-upgrade-executor" 2>/dev/null || true
    [[ -f "$target_delta" && ! -L "$target_delta" ]] && cp -p "$target_delta" "$backup_dir/jiuzhang-image-delta.py" 2>/dev/null || true
    [[ -f "$target_conf" && ! -L "$target_conf" ]] && cp -p "$target_conf" "$backup_dir/upgrade-executor.conf" 2>/dev/null || true
    if [[ "${EXECUTOR_MODE:-run}" == "recover" ]]; then
      local rec_wait=60
      if ! _is_prod_config_path "$CONFIG_FILE" && [[ "${TEST_RECOVERY_WAIT_SECONDS:-}" =~ ^[0-9]+$ ]]; then
        rec_wait="$TEST_RECOVERY_WAIT_SECONDS"
      fi
      wait_compose_service_running "$new_compose" "$new_env" api "$rec_wait" || true
    fi
    if bash "$new_installer" "${inst_args[@]}" >/dev/null 2>&1 \
      && [[ -x "$target_bin" && ! -L "$target_bin" ]] \
      && "$target_bin" --config "$target_conf" --write-capabilities >/dev/null 2>&1; then
      self_update_ok=true
      rm -rf "$backup_dir"
    else
      self_update_ok=false
      self_warn_msg="宿主机执行器自更新或新二进制能力冒烟未通过，业务服务已成功升级，请按指引在宿主机补执行 install-executor.sh"
      # 恢复受损二进制与配置，绝不回滚已健康的业务容器
      if [[ -f "$backup_dir/jiuzhang-upgrade-executor" ]]; then
        install -m 0755 -o root -g root "$backup_dir/jiuzhang-upgrade-executor" "${target_bin}.restore.$$" 2>/dev/null \
          && mv -f "${target_bin}.restore.$$" "$target_bin" 2>/dev/null || true
      fi
      if [[ -f "$backup_dir/jiuzhang-image-delta.py" ]]; then
        install -m 0755 -o root -g root "$backup_dir/jiuzhang-image-delta.py" "${target_delta}.restore.$$" 2>/dev/null \
          && mv -f "${target_delta}.restore.$$" "$target_delta" 2>/dev/null || true
      fi
      if [[ -f "$backup_dir/upgrade-executor.conf" ]]; then
        install -m 0600 -o root -g root "$backup_dir/upgrade-executor.conf" "${target_conf}.restore.$$" 2>/dev/null \
          && mv -f "${target_conf}.restore.$$" "$target_conf" 2>/dev/null || true
      fi
      rm -rf "$backup_dir"
    fi
  fi

  if [[ "$self_update_ok" != true ]]; then
    warnings_json="$(jq -cn --argjson w "$warnings_json" --arg m "$self_warn_msg" \
      'if any($w[]; .code == "EXECUTOR_SELF_UPDATE_WARNING") then $w else $w + [{code:"EXECUTOR_SELF_UPDATE_WARNING",message:$m}] end')"
    local updated_tx
    updated_tx="$(jq --argjson w "$warnings_json" --arg ts "$(date -u '+%Y-%m-%dT%H:%M:%SZ')" \
      '.warnings = $w | .updated_at = $ts' "$tx_file" 2>/dev/null || true)"
    [[ -n "$updated_tx" ]] && atomic_write_json_root "$tx_file" "$updated_tx" || true
  fi

  # 6d. 严格先原子写终态 results/<job_id>.json 并 fsync 目录（绝不在删除 active-tx.json 之后写结果）
  local final_msg="全量编排升级已生效并通过健康检查"
  if [[ "$self_update_ok" != true ]]; then
    final_msg="全量编排升级已生效，但宿主机执行器自更新存在告警，请查看告警指引"
  fi
  write_result "$job_id" SUCCESS VERIFYING "" "$final_msg" true NOT_NEEDED "" "$warnings_json" || return 1

  # 6e. 归档 .processing -> .done（幂等）
  if [[ -n "$processing_file" && -f "$processing_file" && ! -L "$processing_file" ]]; then
    mv -f "$processing_file" "${processing_file%.processing}.done" || true
  elif [[ -f "$JOBS_DIR/$job_id.processing" && ! -L "$JOBS_DIR/$job_id.processing" ]]; then
    mv -f "$JOBS_DIR/$job_id.processing" "$JOBS_DIR/$job_id.done" || true
  fi

  # 6f. 最后清理 active-tx.json 与临时工作区
  rm -f -- "$tx_file"
  rm -rf -- "$WORK_DIR/$job_id"
  return 0
}

process_update_full_job() {
  local job_file="$1" work_pkg="$2" manifest="$3" version_from="$4" version_to="$5"
  local existing_backup_id="$6" expanded_bytes="$7" images_bytes="$8" archive_root="$9"
  local host_arch installed_version="" min_version_from=""
  local slot_dir="" extract_parent="" new_release=""
  local fail_code="UNPACK_FAILED" fail_msg=""

  _finish_full_pre_switch_fail() {
    local code="$1" msg="$2"
    CURRENT_ERROR_CODE="$code"
    CURRENT_MESSAGE="$msg"
    cleanup_staged_release_dir "$slot_dir" "$new_release"
    write_result "$CURRENT_JOB" FAILED "$CURRENT_STAGE" "$code" "$msg" false NOT_NEEDED "" ""
    if [[ -f "$job_file" && ! -L "$job_file" ]]; then
      mv -f "$job_file" "${job_file%.processing}.failed" || true
    fi
    rm -f -- "$TX_FILE"
    rm -rf -- "$WORK_DIR/$CURRENT_JOB"
    RESULT_WRITTEN=true
    return 1
  }

  write_progress "$CURRENT_JOB" "update-full" "VERIFY_PACKAGE" 1 8 5 "正在验证全量升级包清单与版本契约" "校验 Ed25519 签名、紧凑文件摘要与宿主机架构"

  if [[ ! "$existing_backup_id" =~ ^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$ ]]; then
    _finish_full_pre_switch_fail BACKUP_VERIFY_FAILED "全量升级任务缺少有效的 existing_backup_id（必须先完成并验证加密全量备份）"
    return 1
  fi

  host_arch="$(uname -m)"
  [[ "$host_arch" == x86_64 ]] && host_arch=amd64
  [[ "$host_arch" == aarch64 ]] && host_arch=arm64

  local expected_root="jiuzhang-wdsp-offline-${version_to}-${host_arch}"
  if [[ "$archive_root" != "$expected_root" ]]; then
    _finish_full_pre_switch_fail UNPACK_FAILED "全量升级包根目录与目标版本/架构不匹配（实际: ${archive_root}，预期: ${expected_root}）"
    return 1
  fi

  if ! jq -e --arg from "$version_from" --arg to "$version_to" --arg arch "$host_arch" '
    (.format_version == "1" or .format_version == 1) and
    .package_type == "update-full" and
    .edition == "wdsp" and
    .delivery_mode == "production" and
    .signed == true and
    (.image_mode // "full") == "full" and
    .version == $to and
    .version_to == $to and
    (.version_from == "*" or .version_from == $from) and
    .arch == $arch and
    (.files_manifest_sha256 | type == "string" and test("^[0-9a-fA-F]{64}$")) and
    (.files | type == "array" and length >= 6) and
    (all(.files[];
      (.path | type == "string" and . != "manifest.json" and . != "manifest.sig"
        and . != ".env" and (endswith("/.env") | not)
        and . != "runtime" and (startswith("runtime/") | not)
        and test("^[A-Za-z0-9._/-]+$")
        and (startswith("/") | not) and (contains("..") | not)) and
      (.sha256 | type == "string" and test("^[0-9a-fA-F]{64}$")) and
      (.size | type == "number" and . >= 0))) and
    (([.files[].path]) as $paths |
      ($paths | index("docker-compose.yml") != null) and
      ($paths | index("ops/upgrade/apply.sh") != null) and
      ($paths | index("ops/upgrade/rollback.sh") != null) and
      ($paths | index("ops/upgrade/install-executor.sh") != null) and
      ($paths | index("ops/upgrade/upgrade-executor.sh") != null) and
      ($paths | index("ops/install/install-hostctl.sh") != null))
  ' "$manifest" >/dev/null; then
    _finish_full_pre_switch_fail UNPACK_FAILED "全量升级包 manifest 不符合生产 update-full 协议（拒绝未签名/开发包/缺失关键脚本或含 .env/runtime 路径）"
    return 1
  fi

  # 宿主机根侧独立强制校验 min_executor_protocol 与 min_executor_version（不信任 API 预检结论）
  local cap_err=""
  if ! cap_err="$(python3 - "$manifest" "$EXECUTOR_PROTOCOL_VERSION" "$EXECUTOR_VERSION" <<'PY' 2>&1
import json, pathlib, re, sys
m = json.loads(pathlib.Path(sys.argv[1]).read_bytes().decode("utf-8"))
cur_proto = int(sys.argv[2])
cur_ver = sys.argv[3]
min_proto = m.get("min_executor_protocol")
if not isinstance(min_proto, int) or isinstance(min_proto, bool) or min_proto < 2:
    print("UNPACK_FAILED|升级包 manifest 缺少合法的 min_executor_protocol（要求整数 >= 2）")
    sys.exit(1)
if min_proto > cur_proto:
    print(f"EXECUTOR_CAPABILITY_MISMATCH|该全量升级包要求执行器协议版本 >= {min_proto}（当前宿主机执行器为 protocol_version={cur_proto}）")
    sys.exit(1)
min_ver = m.get("min_executor_version", "")
if min_ver is None:
    min_ver = ""
if not isinstance(min_ver, str):
    print("UNPACK_FAILED|升级包 manifest.min_executor_version 类型非法")
    sys.exit(1)
if min_ver:
    pat = re.compile(r"^(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z._-]+))?$")
    def parse_ver(v):
        mm = pat.fullmatch(v)
        if not mm:
            raise ValueError(v)
        return (int(mm.group(1)), int(mm.group(2)), int(mm.group(3)), 0 if mm.group(4) else 1, mm.group(4) or "")
    try:
        cv = parse_ver(cur_ver)
        mv = parse_ver(min_ver)
    except ValueError as exc:
        print(f"UNPACK_FAILED|执行器版本号格式非法: {exc}")
        sys.exit(1)
    if cv < mv:
        print(f"EXECUTOR_CAPABILITY_MISMATCH|该全量升级包要求宿主机执行器版本 >= {min_ver}（当前版本 {cur_ver}），请先按指引更新宿主机执行器")
        sys.exit(1)
PY
  )"; then
    local cap_code="EXECUTOR_CAPABILITY_MISMATCH" cap_msg="$cap_err"
    if [[ "$cap_err" == *"|"* ]]; then
      cap_code="${cap_err%%|*}"
      cap_msg="${cap_err#*|}"
    fi
    _finish_full_pre_switch_fail "$cap_code" "${cap_msg:-宿主机执行器能力版本不满足该全量升级包要求}"
    return 1
  fi

  # 宿主机独立读取当前运行 release 的 manifest.json，强制禁止同版本重装或版本降级
  resolve_release_layout
  local old_manifest="$CURRENT_RELEASE_RESOLVED/manifest.json"
  if [[ ! -f "$old_manifest" || -L "$old_manifest" ]]; then
    _finish_full_pre_switch_fail UNPACK_FAILED "当前运行目录缺少 manifest.json，无法验证版本防降级基线"
    return 1
  fi
  installed_version="$(jq -er '.version | strings' "$old_manifest" 2>/dev/null || true)"
  min_version_from="$(jq -r '.min_version_from // empty' "$manifest" 2>/dev/null || true)"
  local ver_err=""
  if ! ver_err="$(python3 - "$installed_version" "$version_to" "$min_version_from" <<'PY' 2>&1
import re, sys
cur, target, min_from = sys.argv[1:]
pat = re.compile(r"^(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z._-]+))?$")
def parse_ver(v):
    m = pat.fullmatch(v)
    if not m:
        raise SystemExit(f"版本号格式非法: {v!r}")
    return (int(m.group(1)), int(m.group(2)), int(m.group(3)), 0 if m.group(4) else 1, m.group(4) or "")
cv = parse_ver(cur)
tv = parse_ver(target)
if tv <= cv:
    raise SystemExit(f"目标版本（{target}）必须严格高于宿主机当前已安装版本（{cur}），拒绝同版本或降级升级")
if min_from:
    mv = parse_ver(min_from)
    if cv < mv:
        raise SystemExit(f"宿主机当前版本（{cur}）低于该全量升级包最低起始版本要求（{min_from}）")
PY
  )"; then
    _finish_full_pre_switch_fail UNPACK_FAILED "${ver_err:-版本防降级校验未通过}"
    return 1
  fi

  # 校验 current 符号链接状态（存在时必须指向当前 release）
  if [[ -e "$CURRENT_LINK_RESOLVED" || -L "$CURRENT_LINK_RESOLVED" ]]; then
    if [[ ! -L "$CURRENT_LINK_RESOLVED" ]]; then
      _finish_full_pre_switch_fail RELEASE_SWITCH_FAILED "current 已存在但不是符号链接，拒绝升级"
      return 1
    fi
    local cur_real
    cur_real="$(python3 -c 'import os,sys; print(os.path.realpath(sys.argv[1]))' "$CURRENT_LINK_RESOLVED" 2>/dev/null || true)"
    if [[ "$cur_real" != "$CURRENT_RELEASE_RESOLVED" ]]; then
      _finish_full_pre_switch_fail RELEASE_SWITCH_FAILED "current 符号链接未指向当前配置对应的发布目录，拒绝升级"
      return 1
    fi
  fi

  # 实时宿主机磁盘空间复核（释放目录与 Docker 数据目录双底线）
  local rel_free docker_root docker_free req_rel req_docker
  rel_free="$(detect_disk_free_bytes "$RELEASES_PARENT_RESOLVED")"
  docker_root="$(detect_docker_root_dir)"
  docker_free="$(detect_disk_free_bytes "$docker_root")"
  req_rel=$(( expanded_bytes + 2 * 1024 * 1024 * 1024 ))
  (( req_rel < 6 * 1024 * 1024 * 1024 )) && req_rel=$(( 6 * 1024 * 1024 * 1024 ))
  req_docker=$(( images_bytes + 4 * 1024 * 1024 * 1024 ))
  (( req_docker < 8 * 1024 * 1024 * 1024 )) && req_docker=$(( 8 * 1024 * 1024 * 1024 ))
  if ! _is_prod_config_path "$CONFIG_FILE"; then
    [[ -n "${TEST_MIN_RELEASE_FREE_BYTES:-}" ]] && req_rel="$TEST_MIN_RELEASE_FREE_BYTES"
    [[ -n "${TEST_MIN_DOCKER_FREE_BYTES:-}" ]] && req_docker="$TEST_MIN_DOCKER_FREE_BYTES"
  fi
  if (( rel_free < req_rel )); then
    _finish_full_pre_switch_fail DISK_SPACE_INSUFFICIENT "宿主机发布目录可用磁盘空间不足（可用 $((rel_free / 1048576)) MiB，至少需要 $((req_rel / 1048576)) MiB）"
    return 1
  fi
  if (( docker_free < req_docker )); then
    _finish_full_pre_switch_fail DISK_SPACE_INSUFFICIENT "宿主机 Docker 存储目录可用磁盘空间不足（可用 $((docker_free / 1048576)) MiB，至少需要 $((req_docker / 1048576)) MiB）"
    return 1
  fi

  # 规划 lifecycle.py 兼容的发布槽位（不留 .staging-* 垃圾目录）
  local ts_suffix
  ts_suffix="$(date -u '+%Y%m%d%H%M%S')-$$"
  if [[ "$RELEASE_LAYOUT_KIND" == "slots" ]]; then
    slot_dir="$RELEASES_PARENT_RESOLVED/${version_to}-${ts_suffix}"
    [[ ! -e "$slot_dir" && ! -L "$slot_dir" ]] || {
      _finish_full_pre_switch_fail UNPACK_FAILED "目标发布槽位已存在: $slot_dir"
      return 1
    }
    mkdir -m 0755 -- "$slot_dir" || {
      _finish_full_pre_switch_fail UNPACK_FAILED "无法创建目标发布槽位: $slot_dir"
      return 1
    }
    extract_parent="$slot_dir"
    new_release="$slot_dir/$expected_root"
  else
    extract_parent="$RELEASES_PARENT_RESOLVED"
    new_release="$RELEASES_PARENT_RESOLVED/$expected_root"
    if [[ -e "$new_release" || -L "$new_release" ]]; then
      _finish_full_pre_switch_fail UNPACK_FAILED "目标发布目录已存在，拒绝覆盖: $new_release"
      return 1
    fi
  fi

  write_progress "$CURRENT_JOB" "update-full" "UNPACK_RELEASE" 3 8 25 "正在安全解包目标发布版本" "按 0755/root:root 策略解包并逐文件核验 SHA-256"

  # 安全解包（剥离 SUID/SGID/全局写位，统一 root:root）+ 1:1 严格文件双射核验
  local unpack_err=""
  if ! unpack_err="$(python3 - "$work_pkg" "$extract_parent" "$expected_root" "$manifest" "$MAX_FULL_MEMBERS" "$MAX_FULL_EXPANDED_BYTES" <<'PY' 2>&1
import hashlib, json, os, pathlib, re, stat, sys, tarfile
archive, dest, expected_root, manifest_path, max_m_s, max_e_s = sys.argv[1:]
MAX_M, MAX_E = int(max_m_s), int(max_e_s)
root = pathlib.Path(dest).resolve()
pat = re.compile(r"^[A-Za-z0-9._/-]+$")

with tarfile.open(archive, "r:gz") as tf:
    member_count = 0
    expanded = 0
    for m in tf:
        member_count += 1
        if member_count > MAX_M:
            raise SystemExit("归档成员数量超限")
        raw_name = m.name
        if not raw_name or "\x00" in raw_name or "\\" in raw_name:
            raise SystemExit(f"归档含非法路径字符: {raw_name!r}")
        if not (m.isdir() or m.isfile()):
            raise SystemExit(f"归档含符号链接、硬链接或特殊文件: {raw_name}")
        norm = raw_name.rstrip("/") if m.isdir() else raw_name
        if norm.startswith("./"):
            norm = norm[2:]
        if not norm or norm == ".":
            continue
        rel = pathlib.PurePosixPath(norm)
        if rel.is_absolute() or ".." in rel.parts or not rel.parts or rel.parts[0] != expected_root or not pat.fullmatch(norm):
            raise SystemExit(f"归档路径非法或根目录不匹配: {raw_name}")
        if m.size < 0 or expanded > MAX_E - m.size:
            raise SystemExit("归档解压体积超限")
        expanded += m.size
        target = (root / rel).resolve()
        if root != target and root not in target.parents:
            raise SystemExit(f"归档路径越界: {raw_name}")
        safe_mode = (m.mode & 0o0755) | (0o0700 if m.isdir() else 0o0600)
        if m.isdir():
            target.mkdir(mode=safe_mode, parents=True, exist_ok=True)
            os.chmod(target, safe_mode)
            try:
                os.chown(target, 0, 0)
            except OSError:
                pass
        else:
            target.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
            flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
            fd = os.open(str(target), flags, safe_mode)
            written = 0
            try:
                src_fh = tf.extractfile(m)
                if src_fh is None:
                    raise SystemExit(f"无法读取归档文件流: {raw_name}")
                with src_fh:
                    while True:
                        chunk = src_fh.read(1 << 20)
                        if not chunk:
                            break
                        written += len(chunk)
                        if written > m.size:
                            raise SystemExit(f"归档文件流超出声明大小: {raw_name}")
                        view = memoryview(chunk)
                        while view:
                            n = os.write(fd, view)
                            view = view[n:]
                os.chmod(fd, safe_mode)
                try:
                    os.fchown(fd, 0, 0)
                except OSError:
                    pass
            finally:
                os.close(fd)
    if member_count == 0:
        raise SystemExit("归档为空")

pkg_root = root / expected_root
if not pkg_root.is_dir() or pkg_root.is_symlink():
    raise SystemExit("解包后发布根目录缺失")
if (pkg_root / ".env").exists() or (pkg_root / ".env").is_symlink():
    raise SystemExit("升级包违规包含 .env，已拒绝")
if (pkg_root / "runtime").exists() or (pkg_root / "runtime").is_symlink():
    raise SystemExit("升级包违规包含 runtime，已拒绝")

# 比对已签名 manifest.json 与解包目录文件 1:1 严格双射
signed_bytes = pathlib.Path(manifest_path).read_bytes()
extracted_manifest = pkg_root / "manifest.json"
if extracted_manifest.is_symlink() or not extracted_manifest.is_file():
    raise SystemExit("解包目录缺少 manifest.json")
if extracted_manifest.read_bytes() != signed_bytes:
    raise SystemExit("解包目录 manifest.json 与已验签字节不一致")

m_obj = json.loads(signed_bytes.decode("utf-8"))
expected_map = {}
for item in m_obj["files"]:
    p = item["path"]
    if p in expected_map:
        raise SystemExit(f"manifest.files 存在重复路径: {p}")
    expected_map[p] = (int(item["size"]), str(item["sha256"]).lower())

actual_files = set()
for dirpath, dirnames, filenames in os.walk(pkg_root, followlinks=False):
    for d in dirnames:
        dp = pathlib.Path(dirpath) / d
        if dp.is_symlink():
            raise SystemExit(f"解包目录含非法符号链接目录: {dp}")
    for fn in filenames:
        fp = pathlib.Path(dirpath) / fn
        st = os.lstat(fp)
        if not stat.S_ISREG(st.st_mode):
            raise SystemExit(f"解包目录含非普通文件: {fp}")
        rel = fp.relative_to(pkg_root).as_posix()
        if rel in ("manifest.json", "manifest.sig"):
            continue
        actual_files.add(rel)

if set(expected_map.keys()) != actual_files:
    missing = sorted(set(expected_map.keys()) - actual_files)[:3]
    extra = sorted(actual_files - set(expected_map.keys()))[:3]
    raise SystemExit(f"解包目录文件与 manifest.files 非严格 1:1 对应（缺失={missing} 多余={extra}）")

for rel, (exp_size, exp_sha) in expected_map.items():
    fp = pkg_root / rel
    st = os.lstat(fp)
    if st.st_size != exp_size:
        raise SystemExit(f"解包文件大小不符: {rel}")
    h = hashlib.sha256()
    with open(fp, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    if h.hexdigest().lower() != exp_sha:
        raise SystemExit(f"解包文件 SHA-256 不符: {rel}")
PY
  )"; then
    _finish_full_pre_switch_fail UNPACK_FAILED "${unpack_err:-全量升级包安全解包或 1:1 文件完整性核验失败}"
    return 1
  fi

  # 原子拷贝原 .env（权限 0600，修正历史回环 GATEWAY_PUBLISH_SMOKE_ADDR 并同步 CONTAINEROPS_DOCKER_GID）并软链 runtime
  local env_err=""
  if ! env_err="$(python3 - "$ENV_FILE" "$new_release/.env" <<'PY' 2>&1
import os, pathlib, re, stat, sys, tempfile
src, dst = sys.argv[1:]
content = pathlib.Path(src).read_text(encoding="utf-8")
docker_sock = os.environ.get("DOCKER_HOST_SOCKET") or "/var/run/docker.sock"
docker_gid = None
try:
    st = os.stat(docker_sock)
    if stat.S_ISSOCK(st.st_mode):
        docker_gid = str(st.st_gid)
except OSError:
    docker_gid = None
lines = []
gid_written = False
for line in content.splitlines(keepends=True):
    if re.match(r"^GATEWAY_PUBLISH_SMOKE_ADDR=(127\.0\.0\.1|localhost)(:[0-9]+)?\r?\n?$", line):
        lines.append("GATEWAY_PUBLISH_SMOKE_ADDR=host.docker.internal\n")
    elif docker_gid is not None and re.match(r"^CONTAINEROPS_DOCKER_GID=.*$", line.rstrip("\r\n")):
        if not gid_written:
            lines.append(f"CONTAINEROPS_DOCKER_GID={docker_gid}\n")
            gid_written = True
    else:
        lines.append(line)
if docker_gid is not None and not gid_written:
    if lines and not lines[-1].endswith(("\n", "\r")):
        lines[-1] = lines[-1] + "\n"
    lines.append(f"CONTAINEROPS_DOCKER_GID={docker_gid}\n")
parent = os.path.dirname(dst)
fd, tmp = tempfile.mkstemp(prefix=".env.tmp.", dir=parent)
try:
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.writelines(lines)
        fh.flush()
        os.fsync(fh.fileno())
    os.chmod(tmp, 0o600)
    try:
        os.chown(tmp, 0, 0)
    except OSError:
        pass
    os.replace(tmp, dst)
    dfd = os.open(parent, os.O_RDONLY)
    try:
        os.fsync(dfd)
    finally:
        os.close(dfd)
except Exception:
    try:
        os.unlink(tmp)
    except OSError:
        pass
    raise
PY
  )"; then
    _finish_full_pre_switch_fail UNPACK_FAILED "复制 .env 至新发布目录失败: $env_err"
    return 1
  fi

  local runtime_real=""
  runtime_real="$(python3 -c 'import os,sys; print(os.path.realpath(sys.argv[1]))' "$CURRENT_RELEASE_RESOLVED/runtime" 2>/dev/null || true)"
  if [[ -z "$runtime_real" || ! -d "$runtime_real" ]]; then
    _finish_full_pre_switch_fail UNPACK_FAILED "原发布目录 runtime 真实目录不存在，拒绝继续升级"
    return 1
  fi
  ln -s "$runtime_real" "$new_release/runtime" || {
    _finish_full_pre_switch_fail UNPACK_FAILED "无法在新发布目录建立 runtime 软链"
    return 1
  }

  # 写入 WAL active-tx.json（phase=PREPARING）并记录变更前快照，供断电恢复使用
  local old_compose_json="" pre_snap='{}' tx_json=""
  old_compose_json="$(compose config --format json 2>/dev/null || true)"
  [[ -n "$old_compose_json" ]] && pre_snap="$(capture_pre_mutation_snapshot "$old_compose_json")"
  tx_json="$(jq -cn \
    --arg job_id "$CURRENT_JOB" \
    --arg vfrom "$installed_version" \
    --arg vto "$version_to" \
    --arg old_rel "$CURRENT_RELEASE_RESOLVED" \
    --arg new_rel "$new_release" \
    --arg slot_dir "$slot_dir" \
    --arg old_cmp "$COMPOSE_FILE" \
    --arg new_cmp "$new_release/docker-compose.yml" \
    --arg old_env "$ENV_FILE" \
    --arg new_env "$new_release/.env" \
    --arg cur_link "$CURRENT_LINK_RESOLVED" \
    --arg inst_root "$INSTALL_ROOT_RESOLVED" \
    --arg backup_id "$existing_backup_id" \
    --arg proc_file "$job_file" \
    --arg prog_file "$PROGRESS_DIR/$CURRENT_JOB.json" \
    --argjson snap "$pre_snap" \
    --arg ts "$(date -u '+%Y-%m-%dT%H:%M:%SZ')" \
    '{
      schema_version: 1,
      job_id: $job_id,
      package_type: "update-full",
      phase: "PREPARING",
      version_from: $vfrom,
      version_to: $vto,
      old_release: $old_rel,
      new_release: $new_rel,
      slot_dir: $slot_dir,
      old_compose: $old_cmp,
      new_compose: $new_cmp,
      old_env: $old_env,
      new_env: $new_env,
      current_link: $cur_link,
      install_root: $inst_root,
      existing_backup_id: $backup_id,
      processing_file: $proc_file,
      progress_file: $prog_file,
      rules_volume_name: ($snap.rules_volume_name // ""),
      rules_prev_target: ($snap.rules_prev_target // ""),
      sidecars_dir: ($snap.sidecars_dir // ""),
      sidecars_prev_owner: ($snap.sidecars_prev_owner // ""),
      sidecars_prev_mode: ($snap.sidecars_prev_mode // ""),
      warnings: [],
      updated_at: $ts
    }')"
  atomic_write_json_root "$TX_FILE" "$tx_json" || {
    _finish_full_pre_switch_fail UNPACK_FAILED "无法写入 WAL 事务日志 active-tx.json"
    return 1
  }

  local apply_err_file="$WORK_DIR/$CURRENT_JOB/apply-error.json"
  rm -f -- "$apply_err_file"
  local apply_rc=0
  WDSP_EXECUTOR_ERROR_FILE="$apply_err_file" \
    bash "$new_release/ops/upgrade/apply.sh" \
      --full \
      --images-dir "$new_release/images" \
      --compose-file "$COMPOSE_FILE" \
      --env-file "$new_release/.env" \
      --new-compose-file "$new_release/docker-compose.yml" \
      --previous-compose-file "$COMPOSE_FILE" \
      --current-link "$CURRENT_LINK_RESOLVED" \
      --api-url "$API_URL" \
      --timeout "$TIMEOUT" \
      --existing-backup-id "$existing_backup_id" \
      --skip-executor-reinstall \
      --tx-file "$TX_FILE" \
      --progress-file "$PROGRESS_DIR/$CURRENT_JOB.json" \
      --job-id "$CURRENT_JOB" \
      --old-compose-overrides-dir "$OVERRIDES_DIR" || apply_rc=$?

  if (( apply_rc != 0 )); then
    local tx_phase="PREPARING" sw_started="false" rb_status="NOT_NEEDED" rb_msg=""
    local err_code="APPLY_FAILED" err_msg="全量编排升级执行失败（退出码 ${apply_rc}）"
    [[ -f "$TX_FILE" ]] && tx_phase="$(jq -r '.phase // "PREPARING"' "$TX_FILE" 2>/dev/null || echo PREPARING)"
    if [[ -f "$apply_err_file" && ! -L "$apply_err_file" ]]; then
      err_code="$(jq -r '.error_code // "APPLY_FAILED"' "$apply_err_file" 2>/dev/null || echo APPLY_FAILED)"
      err_msg="$(jq -r '.message // "全量编排升级执行失败"' "$apply_err_file" 2>/dev/null || echo "全量编排升级执行失败")"
      sw_started="$(jq -r 'if .switch_started == true then "true" else "false" end' "$apply_err_file" 2>/dev/null || echo false)"
      rb_status="$(jq -r '.rollback_status // ""' "$apply_err_file" 2>/dev/null || true)"
      rb_msg="$(jq -r '.rollback_message // ""' "$apply_err_file" 2>/dev/null || true)"
    fi
    if [[ "$tx_phase" == "SWITCHING" ]]; then
      sw_started="true"
    fi
    if [[ "$sw_started" == "false" ]]; then
      rb_status="NOT_NEEDED"
      revert_pre_mutation_snapshot "$TX_FILE"
      cleanup_staged_release_dir "$slot_dir" "$new_release"
    else
      # 若 apply.sh 未完成自动回滚（例如被信号中断），由执行器兜底执行 rollback.sh
      local state_env="$new_release/ops/upgrade/.upgrade-state.env"
      if [[ -z "$rb_status" ]]; then
        if [[ -f "$state_env" ]]; then
          write_progress "$CURRENT_JOB" "update-full" "ROLLING_BACK" 8 8 90 "升级失败，正在执行宿主机自动回滚" "恢复原版本容器、数据库迁移、卷权限与宿主控制单元"
          local rb_out=""
          if rb_out="$(bash "$new_release/ops/upgrade/rollback.sh" --yes --timeout "$TIMEOUT" --api-url "$API_URL" --skip-executor-reinstall 2>&1)"; then
            [[ -n "$rb_out" ]] && printf '%s\n' "$rb_out" >&2
            rb_status="SUCCEEDED"
            rb_msg="宿主机已自动回滚至升级前版本"
          else
            [[ -n "$rb_out" ]] && printf '%s\n' "$rb_out" >&2
            local rb_excerpt
            rb_excerpt="$(summarize_rollback_output "$rb_out")"
            rb_status="FAILED"
            rb_msg="宿主机自动回滚未完成，请结合升级前备份人工恢复${rb_excerpt:+（诊断：${rb_excerpt}）}"
            err_code="ROLLBACK_FAILED"
          fi
        elif compgen -G "${state_env}.rolled-back.*" >/dev/null 2>&1; then
          rb_status="SUCCEEDED"
          rb_msg="宿主机已自动回滚至升级前版本"
        else
          rb_status="FAILED"
          rb_msg="未找到回滚状态记录，无法确认回滚结果"
          err_code="ROLLBACK_FAILED"
        fi
      fi
    fi
    CURRENT_ERROR_CODE="$err_code"
    CURRENT_MESSAGE="$err_msg"
    write_result "$CURRENT_JOB" FAILED "$CURRENT_STAGE" "$err_code" "$err_msg" "$sw_started" "$rb_status" "$rb_msg" ""
    if [[ -f "$job_file" && ! -L "$job_file" ]]; then
      mv -f "$job_file" "${job_file%.processing}.failed" || true
    fi
    if [[ "$rb_status" == "FAILED" && -f "$TX_FILE" ]]; then
      mv -f "$TX_FILE" "$STATE_DIR/failed-tx-$CURRENT_JOB.json" || rm -f -- "$TX_FILE"
    else
      rm -f -- "$TX_FILE"
    fi
    rm -rf -- "$WORK_DIR/$CURRENT_JOB"
    RESULT_WRITTEN=true
    return 1
  fi

  # 5. COMMIT BARRIER：apply.sh 已完整通过健康检查与 hostctl 更新；写入 COMMITTING 并 fsync 后只向前幂等收敛
  local commit_tx
  commit_tx="$(jq --arg ts "$(date -u '+%Y-%m-%dT%H:%M:%SZ')" '.phase = "COMMITTING" | .updated_at = $ts' "$TX_FILE")" || {
    CURRENT_ERROR_CODE="RELEASE_SWITCH_FAILED"
    CURRENT_MESSAGE="写入 WAL COMMITTING 屏障失败"
    write_result "$CURRENT_JOB" FAILED VERIFYING RELEASE_SWITCH_FAILED "$CURRENT_MESSAGE" true FAILED "提交屏障落盘失败" ""
    mv -f "$job_file" "${job_file%.processing}.failed" || true
    RESULT_WRITTEN=true
    return 1
  }
  atomic_write_json_root "$TX_FILE" "$commit_tx" || {
    CURRENT_ERROR_CODE="RELEASE_SWITCH_FAILED"
    CURRENT_MESSAGE="落盘 WAL COMMITTING 屏障失败"
    write_result "$CURRENT_JOB" FAILED VERIFYING RELEASE_SWITCH_FAILED "$CURRENT_MESSAGE" true FAILED "提交屏障落盘失败" ""
    mv -f "$job_file" "${job_file%.processing}.failed" || true
    RESULT_WRITTEN=true
    return 1
  }

  # 6a–6f 幂等前滚提交
  run_update_full_commit_sequence "$TX_FILE" || return 1
  RESULT_WRITTEN=true
  SELF_UPDATE_NEED_EXIT=true
  return 0
}

recover_interrupted_transactions() {
  if [[ -f "$TX_FILE" && ! -L "$TX_FILE" ]]; then
    local tx_job_id tx_phase tx_slot tx_new_rel tx_proc
    tx_job_id="$(jq -r '.job_id // empty' "$TX_FILE" 2>/dev/null || true)"
    tx_phase="$(jq -r '.phase // empty' "$TX_FILE" 2>/dev/null || true)"
    tx_slot="$(jq -r '.slot_dir // empty' "$TX_FILE" 2>/dev/null || true)"
    tx_new_rel="$(jq -r '.new_release // empty' "$TX_FILE" 2>/dev/null || true)"
    tx_proc="$(jq -r '.processing_file // empty' "$TX_FILE" 2>/dev/null || true)"
    if [[ "$tx_job_id" =~ ^[0-9a-fA-F-]{36}$ ]]; then
      if [[ -f "$RESULTS_DIR/$tx_job_id.json" && ! -L "$RESULTS_DIR/$tx_job_id.json" ]]; then
        # 终态结果已写入：仅补齐 6e–6f 清理
        local res_status
        res_status="$(jq -r '.status // "FAILED"' "$RESULTS_DIR/$tx_job_id.json" 2>/dev/null || echo FAILED)"
        local suffix="failed"
        [[ "$res_status" == "SUCCESS" ]] && suffix="done"
        if [[ -n "$tx_proc" && -f "$tx_proc" && ! -L "$tx_proc" ]]; then
          mv -f "$tx_proc" "${tx_proc%.processing}.${suffix}" || true
        elif [[ -f "$JOBS_DIR/$tx_job_id.processing" && ! -L "$JOBS_DIR/$tx_job_id.processing" ]]; then
          mv -f "$JOBS_DIR/$tx_job_id.processing" "$JOBS_DIR/$tx_job_id.${suffix}" || true
        fi
        rm -f -- "$TX_FILE"
        rm -rf -- "$WORK_DIR/$tx_job_id"
      else
        case "$tx_phase" in
          PREPARING)
            revert_pre_mutation_snapshot "$TX_FILE"
            cleanup_staged_release_dir "$tx_slot" "$tx_new_rel"
            write_result "$tx_job_id" FAILED APPLYING EXECUTOR_INTERRUPTED \
              "宿主机升级在准备阶段异常中断，未切换容器；已清理半成品发布目录" false NOT_NEEDED "" ""
            if [[ -n "$tx_proc" && -f "$tx_proc" && ! -L "$tx_proc" ]]; then
              mv -f "$tx_proc" "${tx_proc%.processing}.failed" || true
            elif [[ -f "$JOBS_DIR/$tx_job_id.processing" && ! -L "$JOBS_DIR/$tx_job_id.processing" ]]; then
              mv -f "$JOBS_DIR/$tx_job_id.processing" "$JOBS_DIR/$tx_job_id.failed" || true
            fi
            rm -f -- "$TX_FILE"
            rm -rf -- "$WORK_DIR/$tx_job_id"
            ;;
          SWITCHING)
            local state_env="$tx_new_rel/ops/upgrade/.upgrade-state.env"
            local tx_old_cmp tx_old_env rec_wait=60
            tx_old_cmp="$(jq -r '.old_compose // empty' "$TX_FILE" 2>/dev/null || true)"
            tx_old_env="$(jq -r '.old_env // empty' "$TX_FILE" 2>/dev/null || true)"
            [[ -f "$tx_old_cmp" ]] || tx_old_cmp="$COMPOSE_FILE"
            [[ -f "$tx_old_env" ]] || tx_old_env="$ENV_FILE"
            if ! _is_prod_config_path "$CONFIG_FILE" && [[ "${TEST_RECOVERY_WAIT_SECONDS:-}" =~ ^[0-9]+$ ]]; then
              rec_wait="$TEST_RECOVERY_WAIT_SECONDS"
            fi
            local rb_ok=false rb_out="" rb_excerpt=""
            if [[ -n "$tx_new_rel" && -f "$state_env" && -f "$tx_new_rel/ops/upgrade/rollback.sh" ]]; then
              write_progress "$tx_job_id" "update-full" "ROLLING_BACK" 8 8 90 "检测到升级中断，开机自愈正在等待数据库并回滚" "等待 PostgreSQL 就绪后执行 rollback.sh 恢复原版本"
              wait_compose_service_running "$tx_old_cmp" "$tx_old_env" postgres "$rec_wait" || true
              if rb_out="$(bash "$tx_new_rel/ops/upgrade/rollback.sh" --yes --timeout "$TIMEOUT" --api-url "$API_URL" --skip-executor-reinstall 2>&1)"; then
                [[ -n "$rb_out" ]] && printf '%s\n' "$rb_out" >&2
                rb_ok=true
              else
                [[ -n "$rb_out" ]] && printf '%s\n' "$rb_out" >&2
                rb_excerpt="$(summarize_rollback_output "$rb_out")"
              fi
            elif [[ -n "$tx_new_rel" ]] && compgen -G "${state_env}.rolled-back.*" >/dev/null 2>&1; then
              rb_ok=true
            fi
            if [[ "$rb_ok" == true ]]; then
              write_result "$tx_job_id" FAILED APPLYING EXECUTOR_INTERRUPTED \
                "宿主机升级在切换阶段异常中断，开机恢复已自动回滚至升级前版本" true SUCCEEDED "开机自愈自动回滚成功" ""
              rm -f -- "$TX_FILE"
            else
              write_result "$tx_job_id" FAILED APPLYING ROLLBACK_FAILED \
                "宿主机升级在切换阶段异常中断且开机自动回滚失败，请结合升级前备份人工恢复" true FAILED \
                "开机自愈回滚失败，已归档事务文件防止重启循环${rb_excerpt:+（诊断：${rb_excerpt}）}" ""
              mv -f "$TX_FILE" "$STATE_DIR/failed-tx-$tx_job_id.json" || rm -f -- "$TX_FILE"
            fi
            if [[ -n "$tx_proc" && -f "$tx_proc" && ! -L "$tx_proc" ]]; then
              mv -f "$tx_proc" "${tx_proc%.processing}.failed" || true
            elif [[ -f "$JOBS_DIR/$tx_job_id.processing" && ! -L "$JOBS_DIR/$tx_job_id.processing" ]]; then
              mv -f "$JOBS_DIR/$tx_job_id.processing" "$JOBS_DIR/$tx_job_id.failed" || true
            fi
            rm -rf -- "$WORK_DIR/$tx_job_id"
            ;;
          COMMITTING)
            run_update_full_commit_sequence "$TX_FILE" || true
            ;;
          *)
            mv -f "$TX_FILE" "$STATE_DIR/failed-tx-${tx_job_id}-unknown.json" || rm -f -- "$TX_FILE"
            ;;
        esac
      fi
    else
      mv -f "$TX_FILE" "$STATE_DIR/failed-tx-corrupt-$(date -u '+%Y%m%dT%H%M%SZ').json" || rm -f -- "$TX_FILE"
    fi
  fi

  # 清理无 active-tx.json 且无终态结果的孤儿 .processing 任务
  shopt -s nullglob
  local orphan oid
  for orphan in "$JOBS_DIR"/*.processing; do
    [[ ! -L "$orphan" && -f "$orphan" ]] || continue
    oid="$(basename "$orphan" .processing)"
    [[ "$oid" =~ ^[0-9a-fA-F-]{36}$ ]] || continue
    if [[ -f "$RESULTS_DIR/$oid.json" && ! -L "$RESULTS_DIR/$oid.json" ]]; then
      local ost
      ost="$(jq -r '.status // "FAILED"' "$RESULTS_DIR/$oid.json" 2>/dev/null || echo FAILED)"
      if [[ "$ost" == "SUCCESS" ]]; then
        mv -f "$orphan" "${orphan%.processing}.done" || true
      else
        mv -f "$orphan" "${orphan%.processing}.failed" || true
      fi
      rm -rf -- "$WORK_DIR/$oid"
      continue
    fi
    rm -rf -- "$WORK_DIR/$oid"
    write_result "$oid" FAILED APPLYING EXECUTOR_INTERRUPTED \
      "宿主机升级执行器异常中断，未返回终态结果" false NOT_NEEDED "" ""
    mv -f "$orphan" "${orphan%.processing}.failed" || true
  done
  shopt -u nullglob
  write_capabilities || true
  return 0
}

if [[ "${EXECUTOR_MODE:-run}" == "write-capabilities" ]]; then
  write_capabilities
  exit $?
fi

exec 9>"$LOCK_FILE"
flock -n 9 || exit 0
if [[ "${EXECUTOR_MODE:-run}" == "recover" ]]; then
  recover_interrupted_transactions
  exit $?
fi
write_capabilities || true
shopt -s nullglob
for queued in "$JOBS_DIR"/*.json; do
  [[ ! -L "$queued" && -f "$queued" ]] || continue
  queued_id="$(basename "$queued" .json)"
  if [[ ! "$queued_id" =~ ^[A-Za-z0-9][A-Za-z0-9_-]*$ ]] \
    || [[ -n "${CONFIG_FILE:-}" && ! "$queued_id" =~ ^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$ ]]; then
    mv -f "$queued" "${queued%.json}.invalid" 2>/dev/null || true
    continue
  fi
  processing="${queued%.json}.processing"
  [[ ! -L "$processing" ]] || continue
  mv "$queued" "$processing" || continue
  CURRENT_JOB="$queued_id"; CURRENT_MESSAGE="执行器内部错误"
  CURRENT_PACKAGE_TYPE=""; CURRENT_ERROR_CODE="APPLY_FAILED"; RESULT_WRITTEN=false; SELF_UPDATE_NEED_EXIT=false
  if process_job "$processing"; then
    if [[ "$RESULT_WRITTEN" != true ]]; then
      write_result "$CURRENT_JOB" SUCCESS VERIFYING "" "升级已生效并通过健康检查"
      mv "$processing" "${processing%.processing}.done"
      rm -rf "$WORK_DIR/$CURRENT_JOB"
    fi
    if [[ "$SELF_UPDATE_NEED_EXIT" == true ]]; then
      break
    fi
  else
    if [[ "$RESULT_WRITTEN" != true ]]; then
      rollback_images
      if [[ "$IMAGE_SWITCH_STARTED" == true ]]; then
        CURRENT_MESSAGE+="；已尝试恢复原容器镜像"
      else
        CURRENT_MESSAGE+="；未切换镜像，现有容器未重建；已清理本轮新组件/临时资源"
      fi
      write_result "$CURRENT_JOB" FAILED "$CURRENT_STAGE" "${CURRENT_ERROR_CODE:-APPLY_FAILED}" "$CURRENT_MESSAGE"
      mv "$processing" "${processing%.processing}.failed"
      rm -rf "$WORK_DIR/$CURRENT_JOB"
    fi
  fi
done
