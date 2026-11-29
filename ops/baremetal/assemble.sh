#!/bin/bash
# assemble.sh —— 九章 WDSP 裸机安装包组装脚本（macOS 上运行，可重复执行）。
#
# 职责：构建前端 SPA + 刷新 dist/jiuzhang-wdsp-baremetal-linux-amd64/ 下除 bin/
# 以外的全部内容（bin/ 由 build-runtimes.sh / build-binaries.sh 产出，本脚本
# 【不删除 bin/】），最后打 tar.gz 并生成 .sha256 旁车。
#
# 用法：bash ops/baremetal/assemble.sh
# 前置：bin/ 下已具备 caddy / jiuzhang-api / netmgrd / mirrorcap / tproxyd / havipd / hasyncd / xdpguard / logrotator.sh / pg/ / valkey/
# 兼容 macOS /bin/bash 3.2。
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
PKG_SRC="${REPO_ROOT}/ops/baremetal/package"
SCANNER_FILE="${REPO_ROOT}/ops/offline-package/scan.py"
DIST_PARENT="${REPO_ROOT}/dist"
PKG_NAME="jiuzhang-wdsp-baremetal-linux-amd64"
DIST_DIR="${DIST_PARENT}/${PKG_NAME}"
TARBALL="${DIST_PARENT}/${PKG_NAME}.tar.gz"

log_info() { printf '[INFO]  %s %s\n' "$(date '+%Y-%m-%d %H:%M:%S')" "$*"; }
log_err()  { printf '[ERROR] %s %s\n' "$(date '+%Y-%m-%d %H:%M:%S')" "$*" >&2; }
die() { log_err "${1:-未知错误}"; exit "${2:-1}"; }

runtime_copy() {
  local src="$1" dst="$2"
  mkdir -p "$dst"
  COPYFILE_DISABLE=1 tar --no-xattrs --exclude='*.md' --exclude='README*' --exclude='INSTALL' \
    --exclude='*.conf.example' --exclude='.git*' --exclude='test' --exclude='tests' \
    --exclude='testdata' --exclude='__tests__' --exclude='__pycache__' \
    -cf - -C "$src" . | tar -xf - -C "$dst"
}

# ---------- 0. 前置检查：bin/ 半成品必须已就绪（保留，不删） ----------
log_info "==> [0/6] 前置检查（bin/ 半成品）"
for f in caddy jiuzhang-api netmgrd mirrorcap tproxyd havipd hasyncd xdpguard logrotator.sh; do
  [[ -f "${DIST_DIR}/bin/${f}" ]] || die "缺少 ${DIST_DIR}/bin/${f}——请先执行 ops/baremetal/build-binaries.sh"
done
[[ -x "${DIST_DIR}/bin/pg/lib/postgresql/16/bin/postgres" ]] || die "缺少 bin/pg 运行库——请先执行 ops/baremetal/build-runtimes.sh"
[[ -f "${DIST_DIR}/bin/valkey/valkey-server" ]] || die "缺少 bin/valkey 运行库——请先执行 ops/baremetal/build-runtimes.sh"
[[ -d "${PKG_SRC}" ]] || die "缺少包源目录 ${PKG_SRC}"
FONT_TTF="${REPO_ROOT}/server/assets/fonts/NotoSansCJKsc-VF.ttf"
if [[ -L "${FONT_TTF}" ]]; then
  die "PDF 报告中文字体资产不能是符号链接：${FONT_TTF}；请复制真实文件（参见 server/assets/fonts/README.md）"
fi
[[ -f "${FONT_TTF}" ]] || die "缺少 PDF 报告中文字体资产：${FONT_TTF}（被 .gitignore 排除，新建 worktree 默认不含；请从主工作区复制或按 server/assets/fonts/README.md 下载后放入，大小须 >= 1 MiB）"
FONT_BYTES="$(stat -f%z "${FONT_TTF}" 2>/dev/null || stat -c%s "${FONT_TTF}" 2>/dev/null || echo 0)"
if [[ ! "${FONT_BYTES}" =~ ^[0-9]+$ ]] || (( FONT_BYTES < 1048576 )); then
  die "PDF 报告中文字体资产不完整：${FONT_TTF}（当前 ${FONT_BYTES} 字节，要求 >= 1048576 字节 / 1 MiB；参见 server/assets/fonts/README.md）"
fi
command -v npm >/dev/null 2>&1 || die "缺少 npm"
command -v python3 >/dev/null 2>&1 || die "缺少 python3"
[[ -f "${SCANNER_FILE}" ]] || die "缺少交付内容安全扫描器：${SCANNER_FILE}"

# ---------- 1. 构建前端 SPA ----------
log_info "==> [1/6] 构建管理前端（web/，npm ci + npm run build）"
(cd "${REPO_ROOT}/web" && npm ci --no-audit --no-fund && npm run build)
[[ -f "${REPO_ROOT}/web/dist/index.html" ]] || die "web 构建产物缺失：web/dist/index.html"

# ---------- 2. 清理非 bin 旧内容（绝不触碰 bin/） ----------
log_info "==> [2/6] 刷新包目录（保留 bin/）"
for item in web console gateway migrations assets geoip compliance ops systemd tmpfiles.d \
            env.template install.sh uninstall.sh backup.sh restore.sh README.md; do
  rm -rf "${DIST_DIR:?}/${item}"
done

# ---------- 3. 拷贝动态内容（仓库构建/配置产物） ----------
log_info "==> [3/6] 汇集仓库产物"
cp -R "${REPO_ROOT}/web/dist" "${DIST_DIR}/web"
find "${DIST_DIR}/web" \( -name '.gitkeep' -o -name '.DS_Store' \) -delete 2>/dev/null || true

mkdir -p "${DIST_DIR}/gateway"
runtime_copy "${REPO_ROOT}/gateway/rules" "${DIST_DIR}/gateway/rules"
cp "${REPO_ROOT}/gateway/configs/blockpage.html" "${DIST_DIR}/gateway/blockpage.html"

cp -R "${REPO_ROOT}/server/migrations" "${DIST_DIR}/migrations"

mkdir -p "${DIST_DIR}/assets/fonts"
# 仅拷入运行时实际使用的可变 TTF；NotoSansCJKsc-Regular.otf 仅存档备用（gofpdf 不支持 CFF OTF）
cp "${FONT_TTF}" "${DIST_DIR}/assets/fonts/NotoSansCJKsc-VF.ttf"

mkdir -p "${DIST_DIR}/geoip"
cp "${REPO_ROOT}/server/assets/geoip/ip2region_v4.xdb" "${DIST_DIR}/geoip/ip2region_v4.xdb"
cp "${REPO_ROOT}/web/public/assets/geo/city-ipv6.mmdb" "${DIST_DIR}/geoip/city-ipv6.mmdb"
cp "${REPO_ROOT}/web/public/assets/geo/country.mmdb" "${DIST_DIR}/geoip/country.mmdb"

# ops/：console-cert.sh 依赖 ops/lib/common.sh——拷入库并改写引用路径为包内相对位置
mkdir -p "${DIST_DIR}/ops/lib"
sed 's|source "$SCRIPT_DIR/../lib/common.sh"|source "$SCRIPT_DIR/lib/common.sh"|' \
  "${REPO_ROOT}/ops/install/console-cert.sh" > "${DIST_DIR}/ops/console-cert.sh"
grep -q 'source "$SCRIPT_DIR/lib/common.sh"' "${DIST_DIR}/ops/console-cert.sh" \
  || die "console-cert.sh 的 common.sh 引用路径改写失败"
cp "${REPO_ROOT}/ops/lib/fingerprint.sh" "${DIST_DIR}/ops/fingerprint.sh"
cp "${REPO_ROOT}/ops/lib/pg-tune.sh" "${DIST_DIR}/ops/pg-tune.sh"
cp "${REPO_ROOT}/ops/lib/common.sh" "${DIST_DIR}/ops/lib/common.sh"

# 合规运行态资产（THIRD_PARTY_NOTICES、SBOM.spdx.json 与构建期 delivery-attestation.json）
mkdir -p "${DIST_DIR}/compliance"
[[ -s "${REPO_ROOT}/THIRD_PARTY_NOTICES.md" ]] || die "缺少 ${REPO_ROOT}/THIRD_PARTY_NOTICES.md"
[[ -s "${REPO_ROOT}/docs/SBOM.spdx.json" ]] || die "缺少 ${REPO_ROOT}/docs/SBOM.spdx.json"
cp "${REPO_ROOT}/THIRD_PARTY_NOTICES.md" "${DIST_DIR}/compliance/THIRD_PARTY_NOTICES"
cp "${REPO_ROOT}/docs/SBOM.spdx.json" "${DIST_DIR}/compliance/SBOM.spdx.json"
if [[ -n "${DELIVERYATTEST_BIN:-}" ]]; then
  [[ -x "${DELIVERYATTEST_BIN}" ]] || die "DELIVERYATTEST_BIN 不可执行：${DELIVERYATTEST_BIN}"
  "${DELIVERYATTEST_BIN}" --root "${REPO_ROOT}" --out "${DIST_DIR}/compliance/delivery-attestation.json"
else
  command -v go >/dev/null 2>&1 || die "缺少 go（或设置 DELIVERYATTEST_BIN）以生成 compliance/delivery-attestation.json"
  (cd "${REPO_ROOT}/server" && go run ./cmd/deliveryattest --root "${REPO_ROOT}" --out "${DIST_DIR}/compliance/delivery-attestation.json")
fi

# ---------- 4. 拷贝静态包源（模板/单元/脚本/README） ----------
log_info "==> [4/6] 汇集包源（ops/baremetal/package/）"
# 注意：gateway/ 已在第 3 步创建（rules/blockpage），其模板须按文件拷入，
# 不能 cp -R 目录（目标已存在时会嵌套成 gateway/gateway）
for item in console env.template systemd tmpfiles.d \
            install.sh uninstall.sh backup.sh restore.sh README.md; do
  cp -R "${PKG_SRC}/${item}" "${DIST_DIR}/${item}"
done
cp "${PKG_SRC}/gateway/Caddyfile.bootstrap.template" \
  "${DIST_DIR}/gateway/Caddyfile.bootstrap.template"

# 可执行位与 macOS 杂物清理
chmod 755 "${DIST_DIR}/install.sh" "${DIST_DIR}/uninstall.sh" \
  "${DIST_DIR}/backup.sh" "${DIST_DIR}/restore.sh" \
  "${DIST_DIR}/ops/console-cert.sh" "${DIST_DIR}/ops/fingerprint.sh" \
  "${DIST_DIR}/ops/pg-tune.sh" \
  "${DIST_DIR}/bin/logrotator.sh"
find "${DIST_DIR}" -name '.DS_Store' -delete 2>/dev/null || true

# ---------- 5. 打包、安全扫描与旁车哈希 ----------
log_info "==> [5/6] 打包 ${TARBALL}"
rm -f "${TARBALL}" "${TARBALL}.sha256"
# COPYFILE_DISABLE=1：防止 macOS bsdtar 夹带 ._ AppleDouble 文件
(cd "${DIST_PARENT}" && COPYFILE_DISABLE=1 tar -czf "${TARBALL}" \
  --exclude='.DS_Store' "${PKG_NAME}")

BAREMETAL_VERSION="0.0.0"
if [[ -f "${REPO_ROOT}/VERSION.md" ]]; then
  parsed_ver="$(awk -F'`' '/当前已发布版本/ { print $2; exit }' "${REPO_ROOT}/VERSION.md" || true)"
  [[ -n "${parsed_ver}" ]] && BAREMETAL_VERSION="${parsed_ver}"
fi
SCAN_REPORT="$(mktemp "${TMPDIR:-/tmp}/jz-baremetal-scan.XXXXXX")"
trap 'rm -f "${SCAN_REPORT}"' EXIT
log_info "执行裸机包内容安全扫描（scan.py，拦截测试代码/源码/sourcemap/硬编码凭据）..."
if ! python3 "${SCANNER_FILE}" \
  --root "${TARBALL}" \
  --output "${SCAN_REPORT}" \
  --product wdsp \
  --version "${BAREMETAL_VERSION}" \
  --platform amd64 \
  --max-member-bytes 1073741824 \
  --max-total-bytes 8589934592 \
  --timeout-seconds 300; then
  rm -f "${TARBALL}"
  die "裸机交付包内容安全扫描未通过，已删除不合格归档"
fi
rm -f "${SCAN_REPORT}"
trap - EXIT

(cd "${DIST_PARENT}" && shasum -a 256 "${PKG_NAME}.tar.gz" > "${PKG_NAME}.tar.gz.sha256")

# ---------- 6. 清单与体积 ----------
log_info "==> [6/6] 产物清单"
echo ""
echo "==> 包目录树（前两级）："
(cd "${DIST_DIR}" && find . -maxdepth 2 -mindepth 1 ! -path './bin/*' | LC_ALL=C sort \
  | sed 's|^\./|  |')
echo "  bin/（保留，未刷新）:"
(cd "${DIST_DIR}/bin" && ls -1 | sed 's/^/    /')
echo ""
echo "==> 体积："
du -sh "${DIST_DIR}" "${TARBALL}"
echo ""
echo "==> 旁车哈希："
cat "${TARBALL}.sha256"
echo ""
log_info "组装完成：${DIST_DIR}"
