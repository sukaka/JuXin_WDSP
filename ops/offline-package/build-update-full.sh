#!/usr/bin/env bash
# build-update-full.sh —— 从干净提交构建完整 WDSP amd64 升级介质。
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
source "$REPO_ROOT/ops/lib/common.sh"
source "$REPO_ROOT/ops/lib/signing.sh"
TRUSTED_PUBLIC_KEY="$SCRIPT_DIR/release-signing.pub"
VERSION=""
OUTPUT_DIR=""
DEVELOPMENT=false
SIGNING_KEY=""

usage() {
  cat <<'EOF'
用法: build-update-full.sh --version X.Y.Z [选项]
  -v, --version X.Y.Z    目标版本，必填；工作区必须干净且 VERSION.md 已发布该版本
  -o, --output DIR       新的输出目录（缺省 dist/update-full-X.Y.Z-amd64）
      --signing-key FILE 已受信任的发布私钥；也可使用 WDSP_SIGNING_KEY
      --development      仅完整产物验证，生成明确标记的未签名 development 包
      --dry-run          仅检查构建计划，不构建镜像或写输出
  -h, --help             显示帮助
EOF
}
while [[ $# -gt 0 ]]; do
  case "$1" in
    -v|--version) VERSION="${2:-}"; shift 2 ;;
    -o|--output) OUTPUT_DIR="${2:-}"; shift 2 ;;
    --signing-key) SIGNING_KEY="${2:-}"; shift 2 ;;
    --development) DEVELOPMENT=true; shift ;;
    --dry-run) DRY_RUN=true; shift ;;
    -h|--help) usage; exit 0 ;;
    *) usage >&2; die "未知参数: $1" ;;
  esac
done
[[ "$VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || die "必须提供 X.Y.Z 版本号"
[[ -n "${DRY_RUN:-}" ]] || DRY_RUN=false
[[ -z "$OUTPUT_DIR" ]] && OUTPUT_DIR="$REPO_ROOT/dist/update-full-$VERSION-amd64"
if [[ "$DEVELOPMENT" == true && ( -n "$SIGNING_KEY" || -n "${WDSP_SIGNING_KEY:-}" ) ]]; then
  die "--development 禁止与生产私钥同用"
fi
if [[ -n "$SIGNING_KEY" ]]; then
  [[ -f "$SIGNING_KEY" ]] || die "签名私钥不存在"
  export WDSP_SIGNING_KEY="$SIGNING_KEY"
fi
if [[ "$DEVELOPMENT" != true ]]; then
  [[ -n "${WDSP_SIGNING_KEY:-}" ]] || die "正式升级介质必须配置受信任的 WDSP_SIGNING_KEY"
  require_cmd openssl
  expected="$(ed25519_pubkey_fingerprint "$TRUSTED_PUBLIC_KEY")"
  derived="$(mktemp "${TMPDIR:-/tmp}/wdsp-update-pub.XXXXXX")"
  openssl pkey -in "$WDSP_SIGNING_KEY" -pubout -out "$derived" >/dev/null 2>&1 || die "发布私钥不可解析"
  actual="$(ed25519_pubkey_fingerprint "$derived")"
  rm -f "$derived"
  [[ -n "$expected" && "$actual" == "$expected" ]] || die "私钥与交付信任根不匹配，拒绝打包"
fi
for cmd in docker go file jq python3 openssl tar; do require_cmd "$cmd"; done
[[ -z "$(git -C "$REPO_ROOT" status --porcelain=v1 --untracked-files=all)" ]] || die "正式快照必须从干净工作区构建，请先提交全部发布文件"
PUBLISHED="$(awk -F'`' '/当前已发布版本/ { print $2; exit }' "$REPO_ROOT/VERSION.md")"
[[ "$PUBLISHED" == "$VERSION" ]] || die "VERSION.md 当前发布版本与 --version 不一致"
[[ "$(git -C "$REPO_ROOT" rev-parse 'wdsp-v'"$VERSION"'^{commit}')" == "$(git -C "$REPO_ROOT" rev-parse HEAD)" ]] || die "当前 HEAD 与版本标签不一致"
docker info >/dev/null 2>&1 || die "Docker daemon 不可用"
docker buildx version >/dev/null 2>&1 || die "Docker buildx 不可用"
FREE_KIB="$(df -Pk "$(dirname "$OUTPUT_DIR")" | awk 'NR==2 {print $4}')"
[[ "$FREE_KIB" -ge $((20 * 1024 * 1024)) ]] || die "构建目录至少需要 20 GiB 可用空间"
[[ ! -e "$OUTPUT_DIR" ]] || die "输出目录已存在，拒绝覆盖"
require_report_font_asset "$REPO_ROOT"

build_image() {
  printf '+ docker buildx build --platform linux/amd64 --load -f %q -t %q:%s %q\n' "$2" "$1" "$VERSION" "$3"
  [[ "$DRY_RUN" == true ]] || docker buildx build --platform linux/amd64 --load -f "$2" -t "$1:$VERSION" "$3"
}
cd "$REPO_ROOT"
build_image jiuzhang-server server/Dockerfile .
build_image jiuzhang-web web/Dockerfile web
build_image jiuzhang-gateway gateway/Dockerfile gateway
build_image jiuzhang-netmgrd gateway/images/netmgrd/Dockerfile gateway
build_image jiuzhang-mirrorcap gateway/images/mirrorcap/Dockerfile gateway
build_image jiuzhang-tproxyd gateway/images/tproxyd/Dockerfile gateway
build_image jiuzhang-havipd gateway/images/havipd/Dockerfile gateway
build_image jiuzhang-hasyncd gateway/images/hasyncd/Dockerfile gateway
build_image jiuzhang-xdpguard gateway/images/xdpguard/Dockerfile gateway
build_image jiuzhang-logrotator gateway/images/logrotator/Dockerfile gateway/images/logrotator
build_image jiuzhang-containerops deployment/containerops/Dockerfile .
build_image jiuzhang-pcapd gateway/images/pcapd/Dockerfile gateway
if [[ "$DRY_RUN" == true ]]; then
  log_info "干运行完成；未生成镜像或交付文件"
  exit 0
fi
mkdir -p "$OUTPUT_DIR"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/wdsp-update-full.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT
AGENT="$WORK/wdsp-agent"
(
  cd "$REPO_ROOT/wdsp-agent"
  CGO_ENABLED=0 GOOS=linux GOARCH=amd64 GOAMD64=v1 \
    go build -trimpath -ldflags="-s -w -X main.version=$VERSION" -o "$AGENT" ./cmd/agent
)
file "$AGENT" | grep -q 'ELF 64-bit.*x86-64' || die "Agent 不是 linux/amd64 ELF"
export WDSP_AGENT_BINARY="$AGENT"
if [[ -x "$REPO_ROOT/packaging/wdsp-agent/build-packages.sh" ]]; then
  AGENT_PACKAGES_DIR="$WORK/agent-packages"
  bash "$REPO_ROOT/packaging/wdsp-agent/build-packages.sh" \
    --version "$VERSION" --output "$AGENT_PACKAGES_DIR"
  export WDSP_AGENT_PACKAGES_DIR="$AGENT_PACKAGES_DIR"
fi
BUILD_ARGS=(--version "$VERSION" --product wdsp --arch amd64 --runtime-only --output "$OUTPUT_DIR")
[[ "$DEVELOPMENT" != true ]] || BUILD_ARGS+=(--development)
bash "$SCRIPT_DIR/build.sh" "${BUILD_ARGS[@]}"

ARCHIVE="$OUTPUT_DIR/jiuzhang-wdsp-update-full-$VERSION-amd64.tar.gz"
ORIGINAL="$OUTPUT_DIR/jiuzhang-wdsp-offline-$VERSION-amd64.tar.gz"
[[ -f "$ARCHIVE" && -f "$ORIGINAL" ]] || die "缺少完整升级交付归档"
[[ "$(sha256_of "$ARCHIVE" | awk '{print $1}')" == "$(sha256_of "$ORIGINAL" | awk '{print $1}')" ]] || die "交付别名与原始包内容不同"
sha256_check_sidecar "$ARCHIVE" || die "完整升级别名摘要无效"
if [[ "$DEVELOPMENT" == true ]]; then
  [[ ! -e "${ARCHIVE}.sig" ]] || die "development 包不应带生产签名"
else
  ed25519_verify_file "$TRUSTED_PUBLIC_KEY" "$ARCHIVE" "${ARCHIVE}.sig" || die "完整升级别名验签失败"
fi
LAUNCHER="$OUTPUT_DIR/jiuzhang-wdsp-update-full-$VERSION-amd64.sh"
[[ -x "$LAUNCHER" ]] || die "缺少独立升级启动脚本"
bash -n "$LAUNCHER" && bash "$LAUNCHER" --help >/dev/null || die "独立升级启动脚本不可用"
sha256_check_sidecar "$LAUNCHER" || die "独立升级启动脚本摘要无效"
if [[ "$DEVELOPMENT" == true ]]; then
  [[ ! -e "${LAUNCHER}.sig" ]] || die "development 启动脚本不应带生产签名"
else
  ed25519_verify_file "$TRUSTED_PUBLIC_KEY" "$LAUNCHER" "${LAUNCHER}.sig" || die "独立升级启动脚本验签失败"
fi
VERIFY="$WORK/verify"
mkdir -p "$VERIFY"
COPYFILE_DISABLE=1 tar -xzf "$ARCHIVE" -C "$VERIFY"
ROOT_DIR="$VERIFY/jiuzhang-wdsp-offline-$VERSION-amd64"
[[ -f "$ROOT_DIR/manifest.json" && -f "$ROOT_DIR/ops/upgrade/update-full.sh" ]] || die "归档缺少升级入口或 manifest"
manifest_files_verify "$ROOT_DIR/manifest.json" "$ROOT_DIR" || die "从交付归档解出的文件清单校验失败"
EXPECTED_MODE=production; EXPECTED_SIGNED=true
[[ "$DEVELOPMENT" != true ]] || { EXPECTED_MODE=development; EXPECTED_SIGNED=false; }
jq -e --arg version "$VERSION" --arg commit "$(git rev-parse HEAD)" --arg mode "$EXPECTED_MODE" \
  --argjson signed "$EXPECTED_SIGNED" '
  .format_version == "1" and .package_type == "update-full" and .image_mode == "full" and
  .edition == "wdsp" and .version == $version and .version_from == "*" and .version_to == $version and
  .arch == "amd64" and
  (.target_schema_version | type == "number" and . >= 1) and
  (.min_executor_protocol | type == "number" and . >= 2) and
  (.min_executor_version | type == "string" and length > 0) and
  (.compose_changes | type == "array") and (.host_components | type == "array") and
  .delivery_mode == $mode and .signed == $signed and .traceability.build_commit == $commit and
  .traceability.signature.key_id == "wdsp-release-ed25519-0db8c1fc0fe556fd" and
  (.images | length) == 16 and all(.images[]; (.image | contains(":latest") | not)) and
  ([.images[].image] | unique | length) == 16' "$ROOT_DIR/manifest.json" >/dev/null \
  || die "manifest 的版本、提交、Web update-full 协议字段、签名状态或 16 个镜像清单不合格"
# 验证 files_manifest_sha256 与 Go json.Marshal 紧凑序列化一致，且不含保留根文件 manifest.json/manifest.sig
python3 - "$ROOT_DIR/manifest.json" <<'PY' || die "manifest.files_manifest_sha256 与 Go 紧凑 JSON 口径不一致"
import hashlib, json, pathlib, re, sys
m = json.loads(pathlib.Path(sys.argv[1]).read_bytes().decode("utf-8"))
want = m.get("files_manifest_sha256")
files = m.get("files")
if not isinstance(want, str) or not re.fullmatch(r"[0-9a-f]{64}", want):
    raise SystemExit("files_manifest_sha256 格式非法")
if not isinstance(files, list) or not files:
    raise SystemExit("files 清单为空")
pat = re.compile(r"^[A-Za-z0-9._/-]+$")
normalized = []
for item in files:
    p = item.get("path")
    if p in ("manifest.json", "manifest.sig") or not isinstance(p, str) or not pat.match(p):
        raise SystemExit(f"files 清单含保留或非法路径: {p!r}")
    normalized.append({"path": p, "sha256": item["sha256"], "size": item["size"]})
compact = json.dumps(normalized, separators=(",", ":"), ensure_ascii=False)
actual = hashlib.sha256(compact.encode("utf-8")).hexdigest()
if actual != want.lower():
    raise SystemExit(f"files_manifest_sha256 摘要不一致: actual={actual} want={want}")
PY
if [[ "$DEVELOPMENT" == true ]]; then
  [[ ! -e "$ROOT_DIR/manifest.sig" ]] || die "development 包不应带内嵌 manifest.sig"
else
  [[ -f "$ROOT_DIR/manifest.sig" && ! -L "$ROOT_DIR/manifest.sig" ]] || die "正式包缺少内嵌 manifest.sig"
  python3 - "$ROOT_DIR/manifest.sig" <<'PY' || die "内嵌 manifest.sig 必须为单行 64 字节 base64 Ed25519 签名"
import base64, pathlib, sys
raw_text = pathlib.Path(sys.argv[1]).read_text(encoding="ascii")
text = raw_text.strip()
if not text or "\n" in text or "\r" in text:
    raise SystemExit("manifest.sig 含折行")
sig = base64.b64decode(text.encode("ascii"), validate=True)
if len(sig) != 64:
    raise SystemExit(f"manifest.sig 长度异常: {len(sig)}")
PY
  ed25519_verify_file "$TRUSTED_PUBLIC_KEY" "$ROOT_DIR/manifest.json" "$ROOT_DIR/manifest.sig" \
    || die "内嵌 manifest.sig 验签失败"
fi
COMPOSE_JSON="$(POSTGRES_PASSWORD=verify-only VALKEY_PASSWORD=verify-only JIUZHANG_MASTER_KEY=verify-only \
  docker compose -f "$ROOT_DIR/docker-compose.yml" --env-file /dev/null config --format json)" \
  || die "交付 Compose 无法渲染"
jq -e '(.services | has("pcapd") | not) and
  (.services | has("hasyncd") | not) and
  .services.gateway.user == "0:0" and
  .services.gateway.entrypoint == ["/usr/local/bin/wdsp-gateway-bind"] and
  .services.gateway.cap_drop == ["ALL"] and
  (.services.gateway.cap_add | sort == (["NET_BIND_SERVICE", "SETUID", "SETGID", "SETPCAP"] | sort)) and
  (.services.containerops.tmpfs == ["/tmp:size=8m,mode=1777"]) and
  (.services.netmgrd.network_mode == "service:gateway") and
  ((.services.netmgrd.group_add // []) | map(tostring) | index("1000") != null) and
  (.services.mirrorcap.network_mode == "host") and
  (.services.mirrorcap.read_only == true) and
  (.services.mirrorcap.cap_drop == ["ALL"]) and
  (.services.mirrorcap.cap_add | sort == (["NET_RAW", "NET_ADMIN", "SETUID", "SETGID", "SETPCAP"] | sort)) and
  (.services.mirrorcap.environment.MIRROR_DROP_PRIVS == "1") and
  (.services.mirrorcap.environment.MIRROR_RULES_DIR == "/etc/caddy/rules/current") and
  (.services.tproxyd.network_mode == "host") and
  (.services.tproxyd.user == "1000:1000") and
  (.services.tproxyd.read_only == true) and
  (.services.tproxyd.cap_drop == ["ALL"]) and
  ((.services.tproxyd.cap_add // []) | length == 0) and
  ((.services.tproxyd.security_opt // []) | index("no-new-privileges:true") != null) and
  (.services.havipd.network_mode == "service:gateway") and
  ((.services.havipd.group_add // []) | map(tostring) | index("1000") != null) and
  (.services.havipd.read_only == true) and
  (.services.havipd.cap_drop == ["ALL"]) and
  (.services.havipd.cap_add | sort == (["NET_ADMIN", "NET_BROADCAST", "NET_RAW"] | sort)) and
  ((.services.havipd.security_opt // []) | index("no-new-privileges:true") != null) and
  (.services.xdpguard.network_mode == "host") and
  (.services.xdpguard.user == "0:0") and
  (.services.xdpguard.read_only == true) and
  (.services.xdpguard.cap_drop == ["ALL"]) and
  (.services.xdpguard.cap_add | sort == (["BPF", "NET_ADMIN", "SETUID", "SETGID", "SETPCAP"] | sort)) and
  ((.services.xdpguard.security_opt // []) | index("no-new-privileges:true") != null) and
  (.services.xdpguard.ulimits.memlock.soft == -1 and .services.xdpguard.ulimits.memlock.hard == -1) and
  (.services.xdpguard.environment.XDPGUARD_DROP_PRIVS == "1") and
  (.services.xdpguard.environment.XDPGUARD_SOCKET == "/var/run/caddy/sidecars/xdpguard.sock") and
  any(.services.xdpguard.volumes[]?; .source == "gateway-admin" and .target == "/var/run/caddy" and (.read_only // false) == false) and
  (.services.api.environment.REPORT_FONT_PATH == "/app/assets/fonts/NotoSansCJKsc-VF.ttf") and
  any(.services.api.volumes[]?; .source == "gateway-certs" and .target == "/app/runtime/certificates") and
  any(.services.gateway.volumes[]?; .source == "gateway-certs" and .target == "/etc/caddy/certs" and .read_only == true) and
  any(.services.api.volumes[]?; .source == "gateway-rules" and .target == "/app/runtime/rules" and (.read_only // false) == false) and
  any(.services.gateway.volumes[]?; .source == "gateway-rules" and .target == "/etc/caddy/rules" and .read_only == true) and
  any(.services.mirrorcap.volumes[]?; .source == "gateway-rules" and .target == "/etc/caddy/rules" and .read_only == true)' <<<"$COMPOSE_JSON" >/dev/null \
  || die "交付 Compose 的低端口、REPORT_FONT_PATH、证书/规则卷下发、sidecar、mirrorcap、tproxyd、havipd、xdpguard 或默认关闭 hasyncd/PCAP 契约不合格"
COMPOSE_HASYNC_JSON="$(POSTGRES_PASSWORD=verify-only VALKEY_PASSWORD=verify-only JIUZHANG_MASTER_KEY=verify-only \
  docker compose -f "$ROOT_DIR/docker-compose.yml" --profile ha-sync --env-file /dev/null config --format json)" \
  || die "交付 Compose（ha-sync profile）无法渲染"
jq -e '.services.hasyncd.user == "1000:1000" and
  .services.hasyncd.read_only == true and
  .services.hasyncd.cap_drop == ["ALL"] and
  ((.services.hasyncd.cap_add // []) | length == 0) and
  ((.services.hasyncd.security_opt // []) | index("no-new-privileges:true") != null) and
  .services.hasyncd.environment.HASYNC_RULES_DIR == "/app/runtime/rules" and
  any(.services.hasyncd.volumes[]?; .source == "gateway-rules" and .target == "/app/runtime/rules" and (.read_only // false) == false)' <<<"$COMPOSE_HASYNC_JSON" >/dev/null \
  || die "交付 Compose 的 hasyncd 安全与规则卷契约不合格"
SCAN="$OUTPUT_DIR/jiuzhang-wdsp-offline-$VERSION-amd64.scan.json"
jq -e --arg digest "$(sha256_of "$ARCHIVE" | awk '{print $1}')" '.result == "PASS" and .input.sha256 == $digest' "$SCAN" >/dev/null \
  || die "最终内容扫描未绑定本次交付归档"
SIZE="$(stat -f%z "$ARCHIVE" 2>/dev/null || stat -c%s "$ARCHIVE")"
log_info "完整升级介质已校验: ${ARCHIVE}（${SIZE} 字节）"
if [[ "$DEVELOPMENT" == true ]]; then
  log_warn "development 未签名产物只用于本地验证，不能用于正式升级"
else
  log_info "生产签名、别名摘要、16 镜像、交付 Compose、清单及扫描均通过；目标 Linux 升级/回滚与外部访问仍须单独验收"
fi
