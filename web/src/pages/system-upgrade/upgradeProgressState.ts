import { ApiError } from '../../api/client'
import type { UpgradeClusterMode, UpgradePackageType } from '../../types'
import { normalizeUpgradePackageType } from './upgradeManifest'

const ACTIVE_UPGRADE_STORAGE_KEY = 'jiuzhang_wdsp_active_upgrade'

export interface ActiveUpgradeContext {
  jobId: string
  initialStatus?: string
  packageType?: UpgradePackageType
  versionFrom?: string
  versionTo?: string
  components?: string[]
  hostComponents?: string[]
  hasLayerDelta?: boolean
  hasVolumeMigration?: boolean
  clusterMode?: UpgradeClusterMode
  startedAtMs: number
}

export function saveActiveUpgrade(ctx: ActiveUpgradeContext): void {
  try {
    window.sessionStorage.setItem(ACTIVE_UPGRADE_STORAGE_KEY, JSON.stringify(ctx))
  } catch {
    // 隐私模式或禁用 storage 时忽略，内存态仍正常工作
  }
}

export function loadActiveUpgrade(): ActiveUpgradeContext | null {
  try {
    const raw = window.sessionStorage.getItem(ACTIVE_UPGRADE_STORAGE_KEY)
    if (!raw) return null
    const parsed = JSON.parse(raw) as Partial<ActiveUpgradeContext>
    if (!parsed || typeof parsed.jobId !== 'string' || !parsed.jobId) return null
    // 超过 2 小时的陈旧记录不自动接管，交由正常列表拉取判定
    const startedAtMs = typeof parsed.startedAtMs === 'number' ? parsed.startedAtMs : Date.now()
    if (Date.now() - startedAtMs > 2 * 60 * 60 * 1000) {
      clearActiveUpgrade()
      return null
    }
    return {
      jobId: parsed.jobId,
      initialStatus: typeof parsed.initialStatus === 'string' ? parsed.initialStatus : undefined,
      packageType: parsed.packageType ? normalizeUpgradePackageType(parsed.packageType) : undefined,
      versionFrom: typeof parsed.versionFrom === 'string' ? parsed.versionFrom : undefined,
      versionTo: typeof parsed.versionTo === 'string' ? parsed.versionTo : undefined,
      components: Array.isArray(parsed.components)
        ? parsed.components.filter((c): c is string => typeof c === 'string')
        : undefined,
      hostComponents: Array.isArray(parsed.hostComponents)
        ? parsed.hostComponents.filter((c): c is string => typeof c === 'string')
        : undefined,
      hasLayerDelta: Boolean(parsed.hasLayerDelta),
      hasVolumeMigration: Boolean(parsed.hasVolumeMigration),
      clusterMode: parsed.clusterMode === 'HA_ROLLING' ? 'HA_ROLLING' : 'LOCAL',
      startedAtMs,
    }
  } catch {
    return null
  }
}

export function clearActiveUpgrade(): void {
  try {
    window.sessionStorage.removeItem(ACTIVE_UPGRADE_STORAGE_KEY)
  } catch {
    // ignore
  }
}

/**
 * 判断升级状态轮询遇到的异常是否属于「服务重启切换期间的可恢复瞬时断连」。
 * 仅对网络断连、超时、502/503/504 及代理 5xx 静默重试；401/403/404 等确定性错误不吞掉。
 */
export function isTransientUpgradePollError(err: unknown): boolean {
  if (err instanceof ApiError) {
    if (err.code === 'NETWORK_ERROR' || err.code === 'TIMEOUT') return true
    if (err.status === 0 || err.status === 502 || err.status === 503 || err.status === 504) {
      return true
    }
    if (err.code === 'HTTP_ERROR' && err.status >= 500) return true
    return false
  }
  return true
}

/** 将 canonical 8 阶段宿主机枚举（#11 §1.4）+ 任务状态映射到全量编排升级 7 步时间轴索引 */
export function resolveFullUpgradeStepIndex(
  status: string,
  stage: string | undefined,
  reconnecting: boolean,
  verifiedSuccess: boolean,
): number {
  if (verifiedSuccess) return 6
  if (status === 'ROLLING_BACK' || status === 'ROLLED_BACK' || stage === 'ROLLING_BACK') return 6
  if (stage === 'SELF_UPDATE_EXECUTOR') return 5
  if (
    stage === 'VERIFY_HEALTH_SWITCH' ||
    status === 'MIGRATING' ||
    status === 'VERIFYING' ||
    status === 'SUCCESS'
  ) {
    return 4
  }
  if (stage === 'LOAD_IMAGES' || stage === 'RECREATE_SERVICES' || reconnecting) return 3
  if (stage === 'UNPACK_RELEASE' || stage === 'MIGRATE_VOLUMES') return 2
  if (stage === 'PRECHECK_BACKUP' || status === 'BACKUP') return 1
  if (stage === 'VERIFY_PACKAGE' || status === 'PENDING' || status === 'PRECHECK') return 0
  if (status === 'APPLYING' || status === 'RUNNING') return 2
  return 0
}

/**
 * 升级成功后重载前的管理前端资源就绪探测：
 * 主动以 no-store 拉取 /index.html 并确认返回 200 text/html，
 * 避免全量重建期间 api 已就绪但 web 容器仍在切换时重载命中 502 或旧版静态分片。
 */
export async function defaultProbeFrontendReady(): Promise<boolean> {
  try {
    const resp = await fetch('/index.html', {
      method: 'GET',
      cache: 'no-store',
      credentials: 'include',
      signal: AbortSignal.timeout(5_000),
    })
    if (!resp.ok) return false
    const contentType = (resp.headers.get('content-type') ?? '').toLowerCase()
    return contentType.includes('text/html')
  } catch {
    return false
  }
}
