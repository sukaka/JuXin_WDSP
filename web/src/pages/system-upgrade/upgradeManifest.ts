import type { UpgradeJobItem, UpgradePackageItem, UpgradePackageType } from '../../types'

export interface UpgradeManifestMeta {
  packageType: UpgradePackageType
  components: string[]
  hasLayerDelta: boolean
  imageMode: 'full' | 'layer-delta'
  composeChanges: string[]
  hostComponents: string[]
  volumeMigrations: string[]
  minExecutorProtocol?: number
  minExecutorVersion?: string
  estimatedDurationText: string
}

export function normalizeUpgradePackageType(raw?: unknown): UpgradePackageType {
  if (typeof raw === 'string') {
    const normalized = raw.trim().toLowerCase()
    if (normalized === 'update-full') return 'update-full'
    if (normalized === 'runtime-patch') return 'runtime-patch'
  }
  return 'upgrade'
}

export function isUpdateFullPackageType(raw?: unknown): boolean {
  return normalizeUpgradePackageType(raw) === 'update-full'
}

/** 仅按明确 `update-full` 命名启发式提示上传页（不误判历史测试常用的 `offline` 样例名） */
export function isLikelyUpdateFullFileName(fileName?: string | null): boolean {
  if (!fileName) return false
  return /update-full/i.test(fileName)
}

/** 严格白名单净化 CLI 命令中展示的升级包文件名，杜绝命令拼接注入字符 */
export function sanitizeCliFileName(fileName?: string | null): string {
  const trimmed = (fileName ?? '').trim()
  if (trimmed && /^[A-Za-z0-9._-]+\.tar\.gz$/.test(trimmed)) {
    return trimmed
  }
  return 'jiuzhang-wdsp-update-full-X.Y.Z-amd64.tar.gz'
}

export function buildCliFullUpgradeCommand(fileName?: string | null): string {
  return `sudo bash /opt/jiuzhang-wdsp/current/ops/upgrade/update-full.sh --package /path/to/${sanitizeCliFileName(fileName)} --current-release "$(readlink -f /opt/jiuzhang-wdsp/current)"`
}

export const CLI_INSTALL_EXECUTOR_COMMAND =
  'sudo bash /opt/jiuzhang-wdsp/current/ops/upgrade/install-executor.sh -c "$(readlink -f /opt/jiuzhang-wdsp/current)/docker-compose.yml" -e "$(readlink -f /opt/jiuzhang-wdsp/current)/.env"'

export const CLI_HOST_ROLLBACK_COMMAND =
  'sudo bash /opt/jiuzhang-wdsp/current/ops/upgrade/rollback.sh --restore-backup'

export function parseUpgradeManifestMeta(
  manifest: unknown,
  fallbackPackageType?: unknown,
): UpgradeManifestMeta {
  if (!manifest || typeof manifest !== 'object') {
    const packageType = normalizeUpgradePackageType(fallbackPackageType)
    return {
      packageType,
      components: [],
      hasLayerDelta: false,
      imageMode: 'full',
      composeChanges: packageType === 'update-full' ? ['docker-compose.yml'] : [],
      hostComponents: packageType === 'update-full' ? ['hostctl', 'upgrade-executor'] : [],
      volumeMigrations:
        packageType === 'update-full' ? ['gateway-certs', 'gateway-rules', 'sidecars'] : [],
      minExecutorProtocol: packageType === 'update-full' ? 2 : undefined,
      estimatedDurationText: packageType === 'update-full' ? '约 3–8 分钟' : '约 1–3 分钟',
    }
  }
  const m = manifest as {
    package_type?: unknown
    components?: unknown
    image_mode?: unknown
    compose_changes?: unknown
    host_components?: unknown
    volume_migrations?: unknown
    min_executor_protocol?: unknown
    min_executor_version?: unknown
    images?: Array<{
      component?: unknown
      service?: unknown
      name?: unknown
      delivery_mode?: unknown
    }>
  }
  const packageType = normalizeUpgradePackageType(m.package_type ?? fallbackPackageType)
  const rawComponents = Array.isArray(m.components)
    ? m.components.filter((c): c is string => typeof c === 'string' && c.length > 0)
    : []
  const derivedComponents =
    rawComponents.length > 0
      ? rawComponents
      : Array.isArray(m.images)
        ? Array.from(
            new Set(
              m.images
                .map((img) =>
                  typeof img?.component === 'string' && img.component
                    ? img.component
                    : typeof img?.service === 'string' && img.service
                      ? img.service
                      : typeof img?.name === 'string' && img.name
                        ? img.name
                        : '',
                )
                .filter(Boolean),
            ),
          )
        : []

  const hasLayerDelta =
    m.image_mode === 'layer-delta' ||
    (Array.isArray(m.images) &&
      m.images.some((img) => Boolean(img && img.delivery_mode === 'layer-delta')))

  const composeChanges = Array.isArray(m.compose_changes)
    ? m.compose_changes.filter((c): c is string => typeof c === 'string' && c.length > 0)
    : packageType === 'update-full'
      ? ['docker-compose.yml']
      : []

  const hostComponents = Array.isArray(m.host_components)
    ? m.host_components.filter((c): c is string => typeof c === 'string' && c.length > 0)
    : packageType === 'update-full'
      ? ['hostctl', 'upgrade-executor']
      : []

  const volumeMigrations = Array.isArray(m.volume_migrations)
    ? m.volume_migrations.filter((c): c is string => typeof c === 'string' && c.length > 0)
    : packageType === 'update-full'
      ? ['gateway-certs', 'gateway-rules', 'sidecars']
      : []

  const minExecutorProtocol =
    typeof m.min_executor_protocol === 'number' && Number.isFinite(m.min_executor_protocol)
      ? m.min_executor_protocol
      : packageType === 'update-full'
        ? 2
        : undefined

  const minExecutorVersion =
    typeof m.min_executor_version === 'string' && m.min_executor_version.trim()
      ? m.min_executor_version.trim()
      : undefined

  return {
    packageType,
    components: derivedComponents,
    hasLayerDelta,
    imageMode: hasLayerDelta ? 'layer-delta' : 'full',
    composeChanges,
    hostComponents,
    volumeMigrations,
    minExecutorProtocol,
    minExecutorVersion,
    estimatedDurationText: packageType === 'update-full' ? '约 3–8 分钟' : '约 1–3 分钟',
  }
}

export function formatPackageVersionPath(versionFrom?: string | null, versionTo?: string | null): string {
  const from = (versionFrom ?? '').trim()
  const to = (versionTo ?? '').trim()
  if (!from && !to) return '-'
  if (from === '*') {
    return to ? `任意旧版本 → ${to}` : '任意旧版本'
  }
  return `${from || '-'} → ${to || '-'}`
}

export function formatManifestSuffix(manifest: unknown, fallbackPackageType?: unknown): string {
  const meta = parseUpgradeManifestMeta(manifest, fallbackPackageType)
  if (meta.packageType === 'update-full') {
    return `（全量编排升级，${meta.hasLayerDelta ? '全量层差量包' : '全量镜像包'}，预计 ${meta.estimatedDurationText}）`
  }
  if (meta.components.length === 0) return ''
  return `（变更组件：${meta.components.join('、')}${meta.hasLayerDelta ? '，镜像层差量包' : ''}）`
}

export function resolveJobPackageType(
  job: Pick<UpgradeJobItem, 'package_id' | 'package_type'>,
  packageMap: Map<string, UpgradePackageItem>,
): UpgradePackageType {
  if (job.package_type) {
    return normalizeUpgradePackageType(job.package_type)
  }
  const pkg = job.package_id ? packageMap.get(job.package_id) : undefined
  if (!pkg) return 'upgrade'
  return parseUpgradeManifestMeta(pkg.manifest, pkg.package_type).packageType
}
