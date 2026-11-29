#!/usr/bin/env bash
# 安装/更新宿主机升级执行器（protocol_version=2）；支持 --no-start-service 无死锁自更新。
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
COMPOSE_FILE=""
ENV_FILE=""
PATCH_FILE=""
HOST_STATE_DIR="/var/lib/jiuzhang/upgrade-executor"
API_URL="http://127.0.0.1:18081"
TIMEOUT=600
NO_START_SERVICE=false
INSTALL_ROOT=""
CURRENT_LINK=""
BIN_DIR="/usr/local/libexec"
CONFIG_FILE="/etc/jiuzhang/upgrade-executor.conf"
SYSTEMD_UNIT_DIR="/etc/systemd/system"

usage() {
  cat <<'EOF'
用法:
  sudo ./install-executor.sh -c /绝对路径/docker-compose.yml -e /绝对路径/.env [选项]

选项:
  -c, --compose-file FILE    当前生产环境使用的 compose 文件（必填）
  -e, --env-file FILE        当前生产环境使用的 env 文件（必填）
      --host-state-dir DIR   宿主机 root 专用状态目录（默认 /var/lib/jiuzhang/upgrade-executor）
      --install-root DIR     发布安装根目录（可选，缺省按 compose 路径自动推导）
      --current-link FILE    current 符号链接路径（可选，缺省按安装根目录自动推导）
      --no-start-service     安全自更新模式：原子替换文件并 daemon-reload，绝不 start/restart 执行器 service
      --patch FILE           安装后立即应用 1.0.0 → 1.0.1 小补丁（首次引导推荐）
      --api-url URL          健康检查地址（默认 http://127.0.0.1:18081）
      --timeout SEC          健康检查/补丁等待超时（默认 600 秒）
  -h, --help                 显示帮助
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    -c|--compose-file) COMPOSE_FILE="${2:-}"; shift 2 ;;
    -e|--env-file) ENV_FILE="${2:-}"; shift 2 ;;
    --host-state-dir) HOST_STATE_DIR="${2:-}"; shift 2 ;;
    --install-root) INSTALL_ROOT="${2:-}"; shift 2 ;;
    --current-link) CURRENT_LINK="${2:-}"; shift 2 ;;
    --no-start-service) NO_START_SERVICE=true; shift ;;
    --bin-dir) BIN_DIR="${2:-}"; shift 2 ;;
    --config-file) CONFIG_FILE="${2:-}"; shift 2 ;;
    --systemd-unit-dir) SYSTEMD_UNIT_DIR="${2:-}"; shift 2 ;;
    --patch) PATCH_FILE="${2:-}"; shift 2 ;;
    --api-url) API_URL="${2:-}"; shift 2 ;;
    --timeout) TIMEOUT="${2:-}"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) printf '未知参数: %s\n' "$1" >&2; usage >&2; exit 2 ;;
  esac
done

[[ $EUID -eq 0 ]] || { printf '%s\n' '请使用 sudo 运行此脚本' >&2; exit 1; }
[[ -n "$COMPOSE_FILE" && -n "$ENV_FILE" ]] || { usage >&2; exit 2; }
[[ "$TIMEOUT" =~ ^[0-9]+$ ]] || { printf '%s\n' '--timeout 必须是整数' >&2; exit 2; }
_cfg_real="$(python3 -c 'import os,sys; print(os.path.realpath(sys.argv[1]))' "$CONFIG_FILE" 2>/dev/null || printf '%s' "$CONFIG_FILE")"
if [[ "$_cfg_real" == "/etc/jiuzhang/upgrade-executor.conf" ]]; then
  if [[ "$BIN_DIR" != "/usr/local/libexec" || "$SYSTEMD_UNIT_DIR" != "/etc/systemd/system" ]]; then
    printf '%s\n' '生产配置禁止覆写 --bin-dir 或 --systemd-unit-dir' >&2
    exit 1
  fi
fi
unset _cfg_real
# diff/cmp 属 diffutils：被安装的 upgrade-executor.sh 运行期必需，安装期一并核查。
for cmd in docker systemctl jq python3 curl flock install sha256sum realpath timeout diff cmp openssl; do
  command -v "$cmd" >/dev/null 2>&1 && continue
  case "$cmd" in
    diff|cmp) printf '缺少命令: %s（diffutils 包；升级执行器文件比对必需）\n' "$cmd" >&2 ;;
    *) printf '缺少命令: %s\n' "$cmd" >&2 ;;
  esac
  exit 1
done
[[ -f "$COMPOSE_FILE" && -f "$ENV_FILE" ]] || { printf '%s\n' 'compose 或 env 文件不存在' >&2; exit 1; }
[[ -x "$SCRIPT_DIR/upgrade-executor.sh" ]] || { printf '%s\n' 'upgrade-executor.sh 不存在或不可执行' >&2; exit 1; }
[[ -f "$SCRIPT_DIR/image-delta.py" ]] || { printf '%s\n' 'image-delta.py 不存在' >&2; exit 1; }
COMPOSE_FILE="$(realpath "$COMPOSE_FILE")"
ENV_FILE="$(realpath "$ENV_FILE")"
[[ -z "$PATCH_FILE" || -f "$PATCH_FILE" ]] || { printf '补丁不存在: %s\n' "$PATCH_FILE" >&2; exit 1; }
[[ -z "$PATCH_FILE" ]] || PATCH_FILE="$(realpath "$PATCH_FILE")"

# 自动推导 INSTALL_ROOT 与 CURRENT_LINK（兼容 slots 与 flat 两种发布布局）
_compose_dir="$(dirname "$COMPOSE_FILE")"
_parent1="$(dirname "$_compose_dir")"
_parent2="$(dirname "$_parent1")"
if [[ -z "$INSTALL_ROOT" ]]; then
  if [[ "$(basename "$_parent2")" == "releases" ]]; then
    INSTALL_ROOT="$(dirname "$_parent2")"
  else
    INSTALL_ROOT="$_parent1"
  fi
fi
if [[ -z "$CURRENT_LINK" ]]; then
  CURRENT_LINK="$INSTALL_ROOT/current"
fi
unset _compose_dir _parent1 _parent2

compose() { docker compose -f "$COMPOSE_FILE" --env-file "$ENV_FILE" "$@"; }
api_container="$(compose ps -q api)"
[[ -n "$api_container" ]] || { printf '%s\n' '找不到正在运行的 api 容器' >&2; exit 1; }
runtime_dir="$(docker inspect "$api_container" --format '{{range .Mounts}}{{if eq .Destination "/app/runtime"}}{{.Source}}{{end}}{{end}}')"
[[ -n "$runtime_dir" && -d "$runtime_dir" ]] || { printf '%s\n' 'api 容器未挂载 /app/runtime，无法建立安全共享通道' >&2; exit 1; }

# 原子新 inode 替换（同目录 mktemp + chmod/chown + fsync + os.replace + fsync 父目录），
# 确保正在执行的旧 bash 进程持续读取原 unlinked inode 不受干扰。
atomic_install_file() {
  local src="$1" dst="$2" mode="$3" uid="${4:-0}" gid="${5:-0}"
  python3 - "$src" "$dst" "$mode" "$uid" "$gid" <<'PY'
import os, pathlib, shutil, sys, tempfile
src, dst, mode_s, uid_s, gid_s = sys.argv[1:]
target = pathlib.Path(dst)
if target.is_symlink():
    raise SystemExit(f"目标路径不得为符号链接: {dst}")
parent = str(target.parent)
os.makedirs(parent, exist_ok=True)
fd, tmp = tempfile.mkstemp(prefix=f".{target.name}.tmp.", dir=parent)
try:
    with open(src, "rb") as sfh, os.fdopen(fd, "wb") as dfh:
        shutil.copyfileobj(sfh, dfh, 1 << 20)
        dfh.flush()
        os.fsync(dfh.fileno())
    os.chmod(tmp, int(mode_s, 8))
    try:
        os.chown(tmp, int(uid_s), int(gid_s))
    except OSError:
        pass
    os.replace(tmp, str(target))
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
}

install -d -m 0755 "$BIN_DIR" "$(dirname "$CONFIG_FILE")" "$SYSTEMD_UNIT_DIR"
EXECUTOR_BIN="$BIN_DIR/jiuzhang-upgrade-executor"
DELTA_BIN="$BIN_DIR/jiuzhang-image-delta.py"
atomic_install_file "$SCRIPT_DIR/upgrade-executor.sh" "$EXECUTOR_BIN" 0755 0 0
atomic_install_file "$SCRIPT_DIR/image-delta.py" "$DELTA_BIN" 0755 0 0

# 校验并初始化宿主机 root 专用状态目录（与 uid 1000 可写共享目录严格隔离，防止符号链接/compose 片段注入）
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
PY
install -d -m 0700 -o root -g root "$HOST_STATE_DIR" "$HOST_STATE_DIR/work" "$HOST_STATE_DIR/state" "$HOST_STATE_DIR/state/retired-overrides" "$HOST_STATE_DIR/compose-overrides.d"
install -d -m 0770 -o 1000 -g root "$runtime_dir/upgrade-packages" "$runtime_dir/upgrade-executor/jobs"
install -d -m 0750 -o root -g 1000 "$runtime_dir/upgrade-executor/results" "$runtime_dir/upgrade-executor/progress"

config_tmp="$(mktemp)"
path_tmp="$(mktemp)"
service_tmp="$(mktemp)"
cap_service_tmp="$(mktemp)"
cap_timer_tmp="$(mktemp)"
recovery_tmp="$(mktemp)"
trap 'rm -f "$config_tmp" "$path_tmp" "$service_tmp" "$cap_service_tmp" "$cap_timer_tmp" "$recovery_tmp"' EXIT

printf 'RUNTIME_DIR=%q\nHOST_STATE_DIR=%q\nCOMPOSE_FILE=%q\nENV_FILE=%q\nAPI_URL=%q\nTIMEOUT=%q\nINSTALL_ROOT=%q\nCURRENT_LINK=%q\n' \
  "$runtime_dir" "$HOST_STATE_DIR" "$COMPOSE_FILE" "$ENV_FILE" "$API_URL" "$TIMEOUT" "$INSTALL_ROOT" "$CURRENT_LINK" >"$config_tmp"
atomic_install_file "$config_tmp" "$CONFIG_FILE" 0600 0 0

cat >"$path_tmp" <<EOF
[Unit]
Description=JiuZhang WDSP Upgrade Job Watcher
[Path]
PathExistsGlob=$runtime_dir/upgrade-executor/jobs/*.json
Unit=jiuzhang-upgrade-executor.service
[Install]
WantedBy=multi-user.target
EOF

cat >"$service_tmp" <<EOF
[Unit]
Description=JiuZhang WDSP Host Upgrade Executor
After=docker.service
Wants=docker.service
[Service]
Type=oneshot
TimeoutStartSec=3600
ExecStart=$EXECUTOR_BIN --config $CONFIG_FILE
EOF

cat >"$cap_service_tmp" <<EOF
[Unit]
Description=JiuZhang WDSP Upgrade Capabilities Refresh
After=docker.service
[Service]
Type=oneshot
ExecStart=$EXECUTOR_BIN --config $CONFIG_FILE --write-capabilities
EOF

cat >"$cap_timer_tmp" <<'EOF'
[Unit]
Description=JiuZhang WDSP Upgrade Capabilities Timer
[Timer]
OnBootSec=15s
OnUnitActiveSec=2min
RandomizedDelaySec=10s
Unit=jiuzhang-upgrade-capabilities.service
[Install]
WantedBy=timers.target
EOF

cat >"$recovery_tmp" <<EOF
[Unit]
Description=JiuZhang WDSP Upgrade Boot Recovery
After=docker.service
Wants=docker.service
[Service]
Type=oneshot
TimeoutStartSec=3600
ExecStart=$EXECUTOR_BIN --config $CONFIG_FILE --recover
[Install]
WantedBy=multi-user.target
EOF

path_changed=false
install_unit_if_changed() {
  local src="$1" dst="$2"
  if [[ -f "$dst" && ! -L "$dst" ]] && cmp -s "$src" "$dst"; then
    return 0
  fi
  atomic_install_file "$src" "$dst" 0644 0 0
  return 2
}

if install_unit_if_changed "$path_tmp" "$SYSTEMD_UNIT_DIR/jiuzhang-upgrade-executor.path"; then :; else path_changed=true; fi
install_unit_if_changed "$service_tmp" "$SYSTEMD_UNIT_DIR/jiuzhang-upgrade-executor.service" || true
install_unit_if_changed "$cap_service_tmp" "$SYSTEMD_UNIT_DIR/jiuzhang-upgrade-capabilities.service" || true
install_unit_if_changed "$cap_timer_tmp" "$SYSTEMD_UNIT_DIR/jiuzhang-upgrade-capabilities.timer" || true
install_unit_if_changed "$recovery_tmp" "$SYSTEMD_UNIT_DIR/jiuzhang-upgrade-recovery.service" || true

systemctl daemon-reload
systemctl enable --now jiuzhang-upgrade-executor.path
if [[ "$NO_START_SERVICE" == true && "$path_changed" == true ]]; then
  systemctl restart jiuzhang-upgrade-executor.path
fi
systemctl enable --now jiuzhang-upgrade-capabilities.timer
systemctl enable jiuzhang-upgrade-recovery.service

# 立即刷新能力快照（不抢 executor.lock），并顺带验证新二进制可执行性
"$EXECUTOR_BIN" --config "$CONFIG_FILE" --write-capabilities

if [[ "$NO_START_SERVICE" != true ]]; then
  systemctl start jiuzhang-upgrade-executor.service
fi
printf '宿主机升级执行器安装完成，共享目录: %s\n' "$runtime_dir/upgrade-executor"

if [[ -n "$PATCH_FILE" ]]; then
  package_name="$(basename "$PATCH_FILE")"
  package_target="$runtime_dir/upgrade-packages/$package_name"
  install -m 0640 -o 1000 -g root "$PATCH_FILE" "$package_target"
  package_sha="$(sha256sum "$package_target" | awk '{print $1}')"
  readarray -t versions < <(python3 - "$PATCH_FILE" <<'PY'
import json, sys, tarfile
with tarfile.open(sys.argv[1], "r:gz") as tf:
    names = [n for n in tf.getnames() if n.endswith("/manifest.json") and ".." not in n.split("/")]
    if len(names) != 1:
        raise SystemExit("补丁 manifest 数量异常")
    f = tf.extractfile(names[0])
    manifest = json.load(f)
    print(manifest.get("version_from", ""))
    print(manifest.get("version_to", ""))
PY
  )
  [[ "${versions[0]:-}" == "1.0.0" && "${versions[1]:-}" == "1.0.1" ]] || {
    printf '%s\n' '--patch 仅用于首次引导 1.0.0 → 1.0.1' >&2; exit 1;
  }
  job_id="$(cat /proc/sys/kernel/random/uuid)"
  job_tmp="$(mktemp "$runtime_dir/upgrade-executor/jobs/.job.XXXXXX")"
  jq -n --arg id "$job_id" --arg file "$package_name" --arg sha "$package_sha" \
    '{job_id:$id,package_file:$file,package_sha256:$sha,version_from:"1.0.0",version_to:"1.0.1",requested_at:(now|todate)}' >"$job_tmp"
  chmod 0640 "$job_tmp"; chown 1000:root "$job_tmp"
  mv "$job_tmp" "$runtime_dir/upgrade-executor/jobs/$job_id.json"
  systemctl start jiuzhang-upgrade-executor.service
  elapsed=0; result="$runtime_dir/upgrade-executor/results/$job_id.json"
  while [[ ! -f "$result" && $elapsed -lt $TIMEOUT ]]; do sleep 2; elapsed=$((elapsed + 2)); done
  [[ -f "$result" ]] || { printf '%s\n' '等待首次补丁执行超时，请查看 journalctl -u jiuzhang-upgrade-executor' >&2; exit 1; }
  jq . "$result"
  [[ "$(jq -r '.status' "$result")" == SUCCESS ]] || exit 1
  printf '%s\n' '首次补丁已生效；以后可直接在 Web 升级页面上传并执行小补丁。'
fi
