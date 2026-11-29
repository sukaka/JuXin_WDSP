#!/usr/bin/env bash
# prepare-containerops.sh —— 探测宿主机 docker.sock 属组 gid，生成 CONTAINEROPS_DOCKER_GID。
#
# 背景：containerops sidecar 是全栈唯一挂载 /var/run/docker.sock 的组件（见
# docs/CONTAINER_OPS_DESIGN.md），镜像内以非 root（uid 1000）运行，访问 socket
# 所需的属组 gid 由 compose `group_add: ${CONTAINEROPS_DOCKER_GID}` 注入。
# 该 gid 因宿主机而异（Linux 通常为 docker 组；Docker Desktop / root -owned 场景为 0），
# 安装/升级前用本脚本探测并写入 .env，避免手工猜测。
#
# 用法:
#   prepare-containerops.sh                # 仅打印 CONTAINEROPS_DOCKER_GID=<gid>
#   prepare-containerops.sh -e .env        # 写入/更新 env 文件中的 CONTAINEROPS_DOCKER_GID 行
#
# 安全约束：只读探测（stat），不执行任何容器操作；写 env 文件时仅替换/追加
# CONTAINEROPS_DOCKER_GID 单行，不读取不回显其他键值。
# 退出码：0=成功 1=失败（socket 不存在/无法 stat/写入失败）2=用法错误
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=../lib/common.sh
source "$SCRIPT_DIR/../lib/common.sh"

ENV_FILE=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    -e|--env-file)
      [[ $# -ge 2 && -n "${2:-}" ]] || { log_err "$1 必须指定非空文件路径"; exit 2; }
      ENV_FILE="$2"; shift 2 ;;
    -h|--help)
      cat <<'EOF'
用法: prepare-containerops.sh [-e ENV_FILE]

探测宿主机 /var/run/docker.sock 属组 gid：
  无参数      打印 CONTAINEROPS_DOCKER_GID=<gid> 到 stdout
  -e FILE     将 CONTAINEROPS_DOCKER_GID=<gid> 写入/更新到 env 文件
              （已存在该行则原地替换，否则追加；不改动其他内容）

退出码: 0=成功 1=失败 2=用法错误
EOF
      exit 0 ;;
    *) log_err "未知参数: $1"; exit 2 ;;
  esac
done

SOCK="${DOCKER_HOST_SOCKET:-/var/run/docker.sock}"
[[ -S "$SOCK" ]] || die "Docker socket 不存在或不是 socket 文件: $SOCK（容器运维通道不可用，见 docs/CONTAINER_OPS_DESIGN.md「非容器部署」）"

# GNU stat 优先，BSD stat（macOS）兜底；输出必须是纯数字 gid
DOCKER_GID="$(stat -c '%g' "$SOCK" 2>/dev/null || stat -f '%g' "$SOCK" 2>/dev/null || true)"
[[ "$DOCKER_GID" =~ ^[0-9]+$ ]] || die "无法解析 $SOCK 的属组 gid（stat 输出异常）"

# SELinux Enforcing 且 Docker 启用 selinux 时的诊断提示（不改动宿主 SELinux 状态）
if command -v getenforce >/dev/null 2>&1 && [[ "$(getenforce 2>/dev/null || true)" == "Enforcing" ]]; then
  if command -v docker >/dev/null 2>&1 && docker info --format '{{json .SecurityOptions}}' 2>/dev/null | grep -qi 'selinux'; then
    log_warn "检测到宿主机 SELinux 处于 Enforcing 且 Docker 启用了 selinux；若 containerops 访问 $SOCK 仍报 permission denied，请核对 container_runtime_t 标签或容器安全标签策略"
  fi
fi

if [[ -z "$ENV_FILE" ]]; then
  printf 'CONTAINEROPS_DOCKER_GID=%s\n' "$DOCKER_GID"
  exit 0
fi

# 拒绝符号链接，同目录 mktemp + chmod 600 + mv -f 原子写入（无权限竞争窗口）
[[ ! -L "$ENV_FILE" ]] || die "env 文件不能为符号链接: $ENV_FILE"
env_dir="$(dirname "$ENV_FILE")"
[[ -d "$env_dir" ]] || mkdir -p "$env_dir" || die "无法创建 env 目录: $env_dir"
tmp="$(mktemp "$env_dir/.jzenv.XXXXXX")" || die "无法创建临时 env 文件: $env_dir"
trap 'rm -f "$tmp"' EXIT
chmod 600 "$tmp" || die "无法设置临时 env 文件权限: $tmp"

replaced=false
if [[ -f "$ENV_FILE" ]]; then
  while IFS= read -r line || [[ -n "$line" ]]; do
    case "$line" in
      CONTAINEROPS_DOCKER_GID=*)
        if [[ "$replaced" == false ]]; then
          printf 'CONTAINEROPS_DOCKER_GID=%s\n' "$DOCKER_GID"
          replaced=true
        fi
        ;;
      *)
        printf '%s\n' "$line"
        ;;
    esac
  done < "$ENV_FILE" > "$tmp" || die "生成临时 env 文件失败: $tmp"
fi
if [[ "$replaced" == false ]]; then
  printf 'CONTAINEROPS_DOCKER_GID=%s\n' "$DOCKER_GID" >> "$tmp" || die "写入临时 env 文件失败: $tmp"
fi
chmod 600 "$tmp" || die "无法设置临时 env 文件权限: $tmp"
mv -f "$tmp" "$ENV_FILE" || die "原子替换 env 文件失败: $ENV_FILE"
trap - EXIT
log_info "已写入 $ENV_FILE: CONTAINEROPS_DOCKER_GID=$DOCKER_GID"
