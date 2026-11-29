import { useEffect, useMemo, useRef, useState } from 'react'
import {
  Alert,
  Button,
  Card,
  Descriptions,
  Progress,
  Result,
  Space,
  Spin,
  Steps,
  Table,
  Tag,
  Typography,
} from 'antd'
import type { ColumnsType } from 'antd/es/table'
import {
  CheckCircleOutlined,
  CloudSyncOutlined,
  ExclamationCircleOutlined,
  LoadingOutlined,
  SafetyCertificateOutlined,
  SyncOutlined,
} from '@ant-design/icons'
import { ApiError } from '../../api/client'
import { upgradesApi, type UpgradeServerStatus } from '../../api/upgrades'
import StatusTag from '../../components/StatusTag'
import { formatDateTime } from '../../utils/format'
import { UPGRADE_STATUS_META } from '../../utils/stage6'
import type {
  UpgradeExecutorProgress,
  UpgradeJobItem,
  UpgradeJobWarning,
  UpgradeNodeExecution,
} from '../../types'
import {
  clearActiveUpgrade,
  defaultProbeFrontendReady,
  isTransientUpgradePollError,
  resolveFullUpgradeStepIndex,
  type ActiveUpgradeContext,
} from './upgradeProgressState'
import UpgradeFailureGuidePanel from './UpgradeFailureGuidePanel'
import {
  formatNodeErrorText,
  formatUpgradeFailureCode,
  formatUpgradeFailureMessage,
  resolveUpgradeFailureGuides,
  resolveUpgradeWarningGuides,
} from './upgradeFailureGuide'
import { CLI_INSTALL_EXECUTOR_COMMAND } from './upgradeManifest'

const EXECUTOR_STAGE_LABELS: Record<string, string> = {
  VERIFY_PACKAGE: '签名与包校验',
  PRECHECK_BACKUP: '全量备份复核',
  UNPACK_RELEASE: '解包至发布槽位',
  MIGRATE_VOLUMES: '持久化卷与权限迁移',
  LOAD_IMAGES: '加载容器镜像',
  RECREATE_SERVICES: 'Compose 编排重建',
  VERIFY_HEALTH_SWITCH: '健康检查与版本切换',
  SELF_UPDATE_EXECUTOR: '宿主机执行器自更新',
  ROLLING_BACK: '宿主机自动回滚',
}

const FULL_UPGRADE_STEP_TITLES = [
  '签名与包校验',
  '全量加密备份',
  '解包与卷权限迁移',
  '镜像加载与编排重建',
  '健康检查与版本切换',
  '执行器自更新',
  '完成 / 自动回滚',
]

function formatElapsed(seconds: number): string {
  const safe = Math.max(0, Math.floor(seconds))
  const m = Math.floor(safe / 60)
  const s = safe % 60
  return `${String(m).padStart(2, '0')}:${String(s).padStart(2, '0')}`
}

function resolveIncrementalStepIndex(
  status: string,
  reconnecting: boolean,
  verifiedSuccess: boolean,
): number {
  if (verifiedSuccess) return 4
  if (status === 'SUCCESS') return 3
  if (status === 'VERIFYING' || status === 'MIGRATING') return 3
  if (status === 'APPLYING' || status === 'RUNNING' || reconnecting) return 2
  if (status === 'BACKUP') return 1
  return 0
}

function formatExecutorStage(stage?: string | null): string {
  const key = (stage ?? '').trim().toUpperCase()
  if (!key) return ''
  return EXECUTOR_STAGE_LABELS[key] ?? key
}

function stageHintText(
  status: string,
  isRolling: boolean,
  isRollback: boolean,
  isFullUpgrade: boolean,
  executorProgress?: UpgradeExecutorProgress | null,
): string {
  if (isRollback) {
    return isFullUpgrade
      ? '宿主机正在自动回滚全量编排、容器镜像、数据库迁移与持久化卷权限，请勿关闭页面，回滚完成后将展示最终结果。'
      : '正在恢复升级前加密全量备份与组件状态，请勿关闭页面，回滚完成后将展示最终结果。'
  }
  if (isFullUpgrade && executorProgress?.stage) {
    switch (executorProgress.stage) {
      case 'VERIFY_PACKAGE':
        return '宿主机执行器正在独立校验升级包 Ed25519 数字签名与 1:1 文件清单…'
      case 'PRECHECK_BACKUP':
        return '宿主机正在独立复核数据库加密全量备份记录与备份文件哈希…'
      case 'UNPACK_RELEASE':
        return '正在将全量编排升级包安全解包至独立发布槽位并同步环境变量配置…'
      case 'MIGRATE_VOLUMES':
        return '正在执行 gateway-certs / gateway-rules / sidecars 持久化卷与非 root 权限迁移…'
      case 'LOAD_IMAGES':
        return '正在加载全量新版本容器镜像并校验 Compose 安全底线，耗时视磁盘与镜像体积约 1–3 分钟…'
      case 'RECREATE_SERVICES':
        return '正在重建管理面（web / api）与转发面（gateway / 边车）容器并恢复附加网络，短暂断连属正常现象…'
      case 'VERIFY_HEALTH_SWITCH':
        return '容器已重建，正在执行全组件健康探针、10 秒稳定性检验、hostctl 更新与 current 发布目录原子切换…'
      case 'SELF_UPDATE_EXECUTOR':
        return '业务升级与版本切换已完成，正在以无死锁新 inode 方式更新宿主机升级执行器…'
      default:
        break
    }
  }
  switch (status) {
    case 'PENDING':
    case 'PRECHECK':
      return '正在执行升级前环境、签名、磁盘与版本兼容性检查…'
    case 'BACKUP':
      return '正在创建并验证升级前加密全量备份，确保异常时可安全回滚…'
    case 'APPLYING':
    case 'RUNNING':
      if (isFullUpgrade) {
        return '宿主机执行器正在推进全量编排升级（验签解包、卷迁移、镜像加载与 Compose 重建），请保持页面打开…'
      }
      return isRolling
        ? '正在按「先备后主」顺序推进节点镜像切换与服务重启，宿主机执行器正在校验所有组件健康状态…'
        : '宿主机升级执行器正在应用新版本镜像、重启受影响服务并执行 10 秒连续稳定性检查…'
    case 'MIGRATING':
      return '正在执行数据库结构迁移与初始化校验…'
    case 'VERIFYING':
      return '镜像已切换，后端正在自检数据库连接、缓存服务与迁移版本一致性…'
    default:
      return '升级任务已提交，后端将自动检测各阶段执行与健康状态，仅在确认升级成功后返回正常页面。'
  }
}

const NODE_STATUS_META: Record<string, { color: string; label: string }> = {
  PENDING: { color: 'default', label: '待执行' },
  TRANSFERRING: { color: 'cyan', label: '传输升级包' },
  APPLYING: { color: 'geekblue', label: '执行升级' },
  VERIFYING: { color: 'gold', label: '健康验证' },
  SUCCESS: { color: 'green', label: '成功' },
  FAILED: { color: 'red', label: '失败' },
  SKIPPED: { color: 'default', label: '已跳过' },
}

const RECONNECT_DIAGNOSTIC_THRESHOLD_SEC = 180
const RECONNECT_JOURNALCTL_CMD = 'sudo journalctl -u jiuzhang-upgrade-executor -n 100 --no-pager'

export interface UpgradeProgressScreenProps {
  context: ActiveUpgradeContext
  /** 状态探测轮询周期（毫秒，默认 2500） */
  pollIntervalMs?: number
  /** 后端确认升级成功后自动返回正常页的延迟（毫秒，默认 1500） */
  successRedirectDelayMs?: number
  /** 升级成功后重载前的管理前端静态资源就绪探测（生产默认 fetch('/index.html', { cache: 'no-store' })；测试可注入） */
  probeFrontendReady?: () => Promise<boolean>
  /** 前端资源探测间隔（毫秒，默认 1500） */
  frontendProbeIntervalMs?: number
  /** 前端资源探测最大次数（默认 10） */
  frontendProbeMaxAttempts?: number
  /** 返回正常页回调：succeeded=true 表示后端已确认升级成功且核心服务健康就绪 */
  onFinish: (succeeded: boolean) => void
}

/**
 * 独立全页「系统正在升级」视图：
 * - 增量升级保留 5 步时间轴；全量编排升级（update-full）渲染 7 步宿主机阶段时间轴并展示实时 executor_progress；
 * - 容器重建窗口静默吸收网络断连/超时/502/503/504，并在全量升级断连超过 180s 时给出宿主机 journalctl 诊断命令；
 * - 仅在 status === SUCCESS 且 server_status.ready === true 且 /index.html 探测 200 text/html 后自动刷新；
 * - 若携带非致命 EXECUTOR_SELF_UPDATE_WARNING，暂停自动跳转并展示「业务服务已成功升级，请勿回滚」与可复制补装命令。
 */
export default function UpgradeProgressScreen({
  context,
  pollIntervalMs = 2500,
  successRedirectDelayMs = 1500,
  probeFrontendReady = defaultProbeFrontendReady,
  frontendProbeIntervalMs = 1500,
  frontendProbeMaxAttempts = 10,
  onFinish,
}: UpgradeProgressScreenProps) {
  const [job, setJob] = useState<UpgradeJobItem | null>(null)
  const [serverStatus, setServerStatus] = useState<UpgradeServerStatus | null>(null)
  const [executorProgress, setExecutorProgress] = useState<UpgradeExecutorProgress | null>(null)
  const [reconnecting, setReconnecting] = useState(false)
  const [reconnectAttempts, setReconnectAttempts] = useState(0)
  const [reconnectElapsedSec, setReconnectElapsedSec] = useState(0)
  const [fatalPollError, setFatalPollError] = useState<string | null>(null)
  const [elapsedSec, setElapsedSec] = useState(() =>
    Math.max(0, Math.floor((Date.now() - context.startedAtMs) / 1000)),
  )
  const [frontendProbeState, setFrontendProbeState] = useState<'idle' | 'probing' | 'ready' | 'failed'>('idle')
  const [probeRetryNonce, setProbeRetryNonce] = useState(0)

  const onFinishRef = useRef(onFinish)
  onFinishRef.current = onFinish
  const probeFrontendReadyRef = useRef(probeFrontendReady)
  probeFrontendReadyRef.current = probeFrontendReady
  const finishedTriggeredRef = useRef(false)
  const reconnectStartedAtRef = useRef<number | null>(null)

  const currentStatus = job?.status ?? context.initialStatus ?? 'PENDING'
  const isFullUpgrade = (job?.package_type ?? context.packageType) === 'update-full'
  const isRollback = currentStatus === 'ROLLING_BACK' || executorProgress?.stage === 'ROLLING_BACK'
  const isTerminalFailure =
    currentStatus === 'FAILED' || currentStatus === 'ROLLED_BACK' || currentStatus === 'CANCELLED'
  const isBackendVerifiedSuccess = currentStatus === 'SUCCESS' && serverStatus?.ready === true
  const isAwaitingHealthAfterSuccess = currentStatus === 'SUCCESS' && serverStatus?.ready !== true
  const isStopped = isBackendVerifiedSuccess || isTerminalFailure || fatalPollError !== null

  const jobWarnings: UpgradeJobWarning[] = useMemo(() => job?.warnings ?? [], [job?.warnings])
  const selfUpdateWarning = useMemo(
    () => jobWarnings.find((w) => w.code === 'EXECUTOR_SELF_UPDATE_WARNING'),
    [jobWarnings],
  )
  const hasNonFatalWarning = jobWarnings.length > 0
  const warningGuides = useMemo(
    () => (hasNonFatalWarning ? resolveUpgradeWarningGuides(jobWarnings) : []),
    [hasNonFatalWarning, jobWarnings],
  )

  // 已耗时与重连耗时秒表（进入终态后停止）
  useEffect(() => {
    if (isStopped) return
    const timer = window.setInterval(() => {
      const now = Date.now()
      setElapsedSec(Math.max(0, Math.floor((now - context.startedAtMs) / 1000)))
      if (reconnectStartedAtRef.current !== null) {
        setReconnectElapsedSec(Math.max(0, Math.floor((now - reconnectStartedAtRef.current) / 1000)))
      }
    }, 1000)
    return () => window.clearInterval(timer)
  }, [context.startedAtMs, isStopped])

  // 后端状态探测主循环（串行 setTimeout，杜绝并发堆叠；服务重启窗口静默重连）
  useEffect(() => {
    let cancelled = false
    let timer: number | undefined

    const pollOnce = async () => {
      try {
        const res = await upgradesApi.getStatus(context.jobId)
        if (cancelled) return
        reconnectStartedAtRef.current = null
        setReconnecting(false)
        setReconnectAttempts(0)
        setReconnectElapsedSec(0)
        setFatalPollError(null)
        setJob(res.job)
        setServerStatus(res.server_status ?? null)
        setExecutorProgress(res.executor_progress ?? res.job.executor_progress ?? null)

        const status = res.job.status
        const readySuccess = status === 'SUCCESS' && res.server_status?.ready === true
        const terminalFail =
          status === 'FAILED' || status === 'ROLLED_BACK' || status === 'CANCELLED'
        if (readySuccess || terminalFail) {
          clearActiveUpgrade()
          return
        }
      } catch (err) {
        if (cancelled) return
        if (err instanceof ApiError && err.status === 401) {
          return
        }
        if (isTransientUpgradePollError(err)) {
          if (reconnectStartedAtRef.current === null) {
            reconnectStartedAtRef.current = Date.now()
          }
          setReconnecting(true)
          setReconnectAttempts((n) => n + 1)
          setReconnectElapsedSec(
            Math.max(0, Math.floor((Date.now() - reconnectStartedAtRef.current) / 1000)),
          )
        } else {
          const msg = err instanceof ApiError ? err.message : '无法查询升级任务状态'
          clearActiveUpgrade()
          setFatalPollError(msg)
          return
        }
      }
      if (!cancelled) {
        timer = window.setTimeout(() => {
          void pollOnce()
        }, pollIntervalMs)
      }
    }

    void pollOnce()
    return () => {
      cancelled = true
      if (timer !== undefined) {
        window.clearTimeout(timer)
      }
    }
  }, [context.jobId, pollIntervalMs])

  // 后端确认 SUCCESS + ready=true 后，先探测 /index.html 返回 200 text/html，确认 web 容器就绪
  useEffect(() => {
    if (!isBackendVerifiedSuccess) return
    let cancelled = false
    let timer: number | undefined
    let attempts = 0
    setFrontendProbeState('probing')

    const runProbe = async () => {
      attempts += 1
      let ok = false
      try {
        ok = await probeFrontendReadyRef.current()
      } catch {
        ok = false
      }
      if (cancelled) return
      if (ok) {
        setFrontendProbeState('ready')
        return
      }
      if (attempts >= frontendProbeMaxAttempts) {
        setFrontendProbeState('failed')
        return
      }
      timer = window.setTimeout(() => {
        void runProbe()
      }, frontendProbeIntervalMs)
    }

    void runProbe()
    return () => {
      cancelled = true
      if (timer !== undefined) {
        window.clearTimeout(timer)
      }
    }
  }, [isBackendVerifiedSuccess, frontendProbeIntervalMs, frontendProbeMaxAttempts, probeRetryNonce])

  // 仅在后端健康就绪 + /index.html 探测就绪 + 无非致命告警时自动延迟重载返回正常页
  useEffect(() => {
    if (!isBackendVerifiedSuccess || frontendProbeState !== 'ready' || hasNonFatalWarning) return
    if (finishedTriggeredRef.current) return
    const timer = window.setTimeout(() => {
      if (finishedTriggeredRef.current) return
      finishedTriggeredRef.current = true
      clearActiveUpgrade()
      onFinishRef.current(true)
    }, successRedirectDelayMs)
    return () => window.clearTimeout(timer)
  }, [isBackendVerifiedSuccess, frontendProbeState, hasNonFatalWarning, successRedirectDelayMs])

  const triggerExit = (succeeded: boolean) => {
    if (finishedTriggeredRef.current) return
    finishedTriggeredRef.current = true
    clearActiveUpgrade()
    onFinishRef.current(succeeded)
  }

  const effectiveClusterMode = job?.cluster_mode ?? context.clusterMode ?? 'LOCAL'
  const isRolling = effectiveClusterMode === 'HA_ROLLING'
  const displayVersion = serverStatus?.current_version || context.versionTo || ''
  const versionRangeText = (() => {
    if (context.versionFrom && context.versionTo) {
      if (context.versionFrom === '*') return `全量 → V${context.versionTo}`
      return `V${context.versionFrom} → V${context.versionTo}`
    }
    return displayVersion ? `V${displayVersion}` : ''
  })()

  const currentStep = isFullUpgrade
    ? resolveFullUpgradeStepIndex(
        currentStatus,
        executorProgress?.stage,
        reconnecting,
        isBackendVerifiedSuccess,
      )
    : resolveIncrementalStepIndex(currentStatus, reconnecting, isBackendVerifiedSuccess)

  const formattedFailureCode = formatUpgradeFailureCode(job?.failure_code)
  const formattedFailureMessage = formatUpgradeFailureMessage(job?.failure_message)
  const failureGuides = useMemo(
    () => (isTerminalFailure ? resolveUpgradeFailureGuides(job) : []),
    [isTerminalFailure, job],
  )

  const nodeColumns: ColumnsType<UpgradeNodeExecution> = useMemo(
    () => [
      { title: '顺序', dataIndex: 'seq', width: 64 },
      {
        title: '节点',
        key: 'node',
        width: 170,
        render: (_, row) => (
          <Space size={4} wrap>
            <Typography.Text strong>{row.node_name}</Typography.Text>
            <Tag color={row.role === 'PRIMARY' ? 'gold' : 'blue'}>
              {row.role === 'PRIMARY' ? '主节点' : '备节点'}
            </Tag>
          </Space>
        ),
      },
      {
        title: '状态',
        dataIndex: 'status',
        width: 120,
        render: (v: string) => <StatusTag value={v} map={NODE_STATUS_META} />,
      },
      {
        title: '版本',
        key: 'ver',
        width: 150,
        render: (_, row) =>
          row.from_version || row.to_version ? `${row.from_version || '-'} → ${row.to_version || '-'}` : '-',
      },
      {
        title: '说明',
        key: 'err',
        render: (_, row) =>
          row.error_message || row.error_code ? (
            <Typography.Text type="danger" style={{ fontSize: 12 }}>
              {formatNodeErrorText(row.error_code, row.error_message)}
            </Typography.Text>
          ) : (
            <Typography.Text type="secondary" style={{ fontSize: 12 }}>
              {row.finished_at
                ? `完成于 ${formatDateTime(row.finished_at)}`
                : row.started_at
                  ? `开始于 ${formatDateTime(row.started_at)}`
                  : '等待调度'}
            </Typography.Text>
          ),
      },
    ],
    [],
  )

  const renderSuccessView = () => {
    if (hasNonFatalWarning) {
      const otherWarnings = jobWarnings.filter((w) => w.code !== 'EXECUTOR_SELF_UPDATE_WARNING')
      const warningSummaryHint = selfUpdateWarning
        ? '但检测到宿主机执行器自更新提示，已暂停自动刷新以便您记录补装命令。'
        : '但存在需关注的后续提示，已暂停自动刷新以便您查看详情。'

      return (
        <Space orientation="vertical" size={20} style={{ width: '100%' }}>
          <Result
            status="success"
            icon={<CheckCircleOutlined />}
            title="系统升级成功"
            subTitle={
              displayVersion
                ? `业务服务与管理面已成功升级至 V${displayVersion}，${warningSummaryHint}`
                : `业务服务与管理面已成功升级，${warningSummaryHint}`
            }
            extra={
              <Button
                type="primary"
                loading={frontendProbeState === 'probing'}
                onClick={() => triggerExit(true)}
              >
                刷新并进入新版页面
              </Button>
            }
          />
          {selfUpdateWarning && (
            <Alert
              type="warning"
              showIcon
              data-testid="executor-self-update-warning-alert"
              title="业务服务已成功升级，请勿回滚"
              description={
                <Space orientation="vertical" size={8} style={{ width: '100%' }}>
                  <Typography.Text>
                    {selfUpdateWarning.message ||
                      '宿主机执行器自更新未完成，但核心业务服务与版本目录已成功切换并运行健康。请在宿主机补执行以下命令完成执行器更新：'}
                  </Typography.Text>
                  <Typography.Paragraph
                    code
                    copyable={{ text: CLI_INSTALL_EXECUTOR_COMMAND, tooltips: ['复制命令', '已复制'] }}
                    style={{
                      margin: 0,
                      padding: '8px 12px',
                      background: '#ffffff',
                      border: '1px solid #ffe58f',
                      borderRadius: 6,
                      fontFamily: 'monospace',
                      fontSize: 12,
                      wordBreak: 'break-all',
                    }}
                  >
                    {CLI_INSTALL_EXECUTOR_COMMAND}
                  </Typography.Paragraph>
                </Space>
              }
            />
          )}
          {otherWarnings.length > 0 && (
            <Alert
              type="warning"
              showIcon
              data-testid="upgrade-generic-warning-alert"
              title="业务服务已成功升级，请留意以下非致命告警"
              description={
                <Space orientation="vertical" size={4} style={{ width: '100%' }}>
                  {otherWarnings.map((w, idx) => (
                    <Typography.Text key={`${w.code}-${idx}`}>
                      {formatUpgradeFailureCode(w.code)}
                      {w.message ? `：${formatUpgradeFailureMessage(w.message)}` : ''}
                    </Typography.Text>
                  ))}
                </Space>
              }
            />
          )}
          <UpgradeFailureGuidePanel guides={warningGuides} heading="后续处置建议" />
        </Space>
      )
    }

    const subTitle =
      frontendProbeState === 'probing'
        ? '后端健康检查与组件校验已通过，正在确认管理前端新版本静态资源就绪…'
        : frontendProbeState === 'failed'
          ? '后端升级已确认成功，但管理前端容器静态资源探测暂未响应 200，可稍候点击重新探测或手动刷新页面。'
          : displayVersion
            ? `系统已升级至 V${displayVersion}，后端健康检查与全部组件校验已通过，正在自动刷新并返回正常页面…`
            : '后端健康检查与全部组件校验已通过，正在自动刷新并返回正常页面…'

    return (
      <Result
        status="success"
        icon={<CheckCircleOutlined />}
        title="系统升级成功"
        subTitle={subTitle}
        extra={
          frontendProbeState === 'failed' ? (
            <Space>
              <Button onClick={() => setProbeRetryNonce((n) => n + 1)}>重新探测前端资源</Button>
              <Button type="primary" onClick={() => triggerExit(true)}>
                立即返回正常页
              </Button>
            </Space>
          ) : (
            <Button type="primary" onClick={() => triggerExit(true)}>
              立即返回正常页
            </Button>
          )
        }
      />
    )
  }

  return (
    <div
      data-testid="upgrade-progress-screen"
      role="status"
      aria-live="polite"
      style={{
        position: 'fixed',
        inset: 0,
        zIndex: 1000,
        background: 'linear-gradient(180deg, #eef4ff 0%, #f5f7fa 42%, #f5f7fa 100%)',
        overflowY: 'auto',
        padding: '48px 20px',
      }}
    >
      <div style={{ maxWidth: 880, margin: '0 auto' }}>
        <Card
          styles={{ body: { padding: '32px 36px' } }}
          style={{
            borderRadius: 12,
            boxShadow: '0 10px 30px rgba(15, 23, 42, 0.08)',
            borderColor: '#e2e8f0',
          }}
        >
          {isBackendVerifiedSuccess ? (
            renderSuccessView()
          ) : isTerminalFailure ? (
            <Space orientation="vertical" size={20} style={{ width: '100%' }}>
              <Result
                status={currentStatus === 'ROLLED_BACK' ? 'warning' : 'error'}
                title={
                  currentStatus === 'ROLLED_BACK'
                    ? '升级未成功，系统已自动回滚'
                    : currentStatus === 'CANCELLED'
                      ? '升级任务已取消'
                      : '系统升级失败'
                }
                subTitle={
                  formattedFailureMessage ||
                  (currentStatus === 'ROLLED_BACK'
                    ? '升级过程中检测到异常，系统已自动恢复至升级前状态。'
                    : '升级过程发生异常，请查看下方失败原因与解决方案并排查后重试。')
                }
                extra={
                  <Button type="primary" onClick={() => triggerExit(false)}>
                    返回系统升级页
                  </Button>
                }
              />
              <Descriptions bordered size="small" column={2}>
                <Descriptions.Item label="任务 ID">{context.jobId}</Descriptions.Item>
                <Descriptions.Item label="最终状态">
                  <StatusTag value={currentStatus} map={UPGRADE_STATUS_META} />
                </Descriptions.Item>
                <Descriptions.Item label="升级类型">
                  {isFullUpgrade ? (
                    <Tag color="volcano" style={{ marginInlineEnd: 0 }}>
                      全量编排升级（update-full）
                    </Tag>
                  ) : (
                    <Tag color="blue" style={{ marginInlineEnd: 0 }}>
                      应用增量升级
                    </Tag>
                  )}
                </Descriptions.Item>
                {versionRangeText && (
                  <Descriptions.Item label="目标版本">{versionRangeText}</Descriptions.Item>
                )}
                {formattedFailureCode && (
                  <Descriptions.Item label="失败码">
                    <Tag color="red" style={{ marginInlineEnd: 0 }}>
                      {formattedFailureCode}
                    </Tag>
                  </Descriptions.Item>
                )}
                {job?.finished_at && (
                  <Descriptions.Item label="结束时间">{formatDateTime(job.finished_at)}</Descriptions.Item>
                )}
              </Descriptions>
              <UpgradeFailureGuidePanel guides={failureGuides} />
              {(job?.node_executions?.length ?? 0) > 0 && (
                <Table<UpgradeNodeExecution>
                  size="small"
                  rowKey="id"
                  columns={nodeColumns}
                  dataSource={job?.node_executions ?? []}
                  pagination={false}
                />
              )}
            </Space>
          ) : fatalPollError ? (
            <Result
              status="error"
              title="无法继续获取升级任务状态"
              subTitle={fatalPollError}
              extra={
                <Button type="primary" onClick={() => triggerExit(false)}>
                  返回系统升级页
                </Button>
              }
            />
          ) : (
            <Space orientation="vertical" size={24} style={{ width: '100%' }}>
              <div style={{ textAlign: 'center', paddingTop: 8 }}>
                <Spin indicator={<LoadingOutlined style={{ fontSize: 40, color: '#1677ff' }} spin />} />
                <Typography.Title level={3} style={{ marginTop: 16, marginBottom: 8 }}>
                  {isRollback
                    ? '系统正在回滚，请稍候…'
                    : isFullUpgrade
                      ? '正在执行全量编排升级，请稍候…'
                      : '系统正在升级，请稍候…'}
                </Typography.Title>
                <Space size={8} wrap style={{ justifyContent: 'center' }}>
                  {isFullUpgrade && <Tag color="volcano">全量编排升级（update-full）</Tag>}
                  {versionRangeText && <Tag color="processing">{versionRangeText}</Tag>}
                  <Tag icon={<SyncOutlined spin />} color="blue">
                    {UPGRADE_STATUS_META[currentStatus]?.label ?? currentStatus}
                  </Tag>
                  <Tag color={isRolling ? 'purple' : 'default'}>
                    {isRolling ? 'HA 集群滚动升级（先备后主）' : '单节点升级'}
                  </Tag>
                  {context.hasLayerDelta && <Tag color="cyan">镜像层差量</Tag>}
                  <Tag>已用时 {formatElapsed(elapsedSec)}</Tag>
                </Space>
              </div>

              {reconnecting ? (
                <Space orientation="vertical" size={12} style={{ width: '100%' }}>
                  <Alert
                    type="info"
                    showIcon
                    icon={<CloudSyncOutlined />}
                    title={
                      isFullUpgrade
                        ? 'Compose 编排与容器正在重建切换中，请勿关闭页面'
                        : '服务正在重启切换中，请勿关闭页面'
                    }
                    description={
                      isFullUpgrade
                        ? `全量编排升级正在依次重建管理前端（web）、管理 API（api）与防护网关容器，出现 30–120 秒短暂断连属于正常现象。页面正持续自动探测恢复与核验结果（已自动重连 ${reconnectAttempts} 次），请勿手动刷新或关闭浏览器。`
                        : `后端 API 与管理前端容器正在切换至新版本，出现短暂断连属于正常现象。页面将自动持续探测后端恢复与核验结果（已自动重连 ${reconnectAttempts} 次），仅在后端确认升级成功后返回正常页。`
                    }
                  />
                  {isFullUpgrade && reconnectElapsedSec >= RECONNECT_DIAGNOSTIC_THRESHOLD_SEC && (
                    <Alert
                      type="warning"
                      showIcon
                      icon={<ExclamationCircleOutlined />}
                      data-testid="full-upgrade-long-reconnect-hint"
                      title="容器重建断连已超过 3 分钟（页面仍在持续自动重连）"
                      description={
                        <Space orientation="vertical" size={6} style={{ width: '100%' }}>
                          <Typography.Text>
                            大镜像加载或健康自检耗时较长时可能出现更长等待窗口。如需排查宿主机实时进度，可登录宿主机执行：
                          </Typography.Text>
                          <Typography.Paragraph
                            code
                            copyable={{ text: RECONNECT_JOURNALCTL_CMD, tooltips: ['复制命令', '已复制'] }}
                            style={{ margin: 0, fontFamily: 'monospace', fontSize: 12 }}
                          >
                            {RECONNECT_JOURNALCTL_CMD}
                          </Typography.Paragraph>
                        </Space>
                      }
                    />
                  )}
                </Space>
              ) : isAwaitingHealthAfterSuccess ? (
                <Alert
                  type="info"
                  showIcon
                  icon={<SafetyCertificateOutlined />}
                  title="镜像切换已完成，正在等待后端健康自检通过"
                  description={
                    serverStatus?.health_detail
                      ? `后端正在等待核心依赖恢复就绪：${serverStatus.health_detail}`
                      : '后端正在复核数据库连接、缓存服务与迁移版本一致性，通过后将自动返回正常页。'
                  }
                />
              ) : (
                <Alert
                  type="info"
                  showIcon
                  title="升级期间请勿刷新或关闭页面"
                  description={stageHintText(
                    currentStatus,
                    isRolling,
                    isRollback,
                    isFullUpgrade,
                    executorProgress,
                  )}
                />
              )}

              {isFullUpgrade ? (
                <div data-testid="full-upgrade-steps">
                  <Steps
                    size="small"
                    current={currentStep}
                    status={isRollback ? 'error' : 'process'}
                    items={FULL_UPGRADE_STEP_TITLES.map((title) => ({ title }))}
                  />
                </div>
              ) : (
                !isRollback && (
                  <Steps
                    size="small"
                    current={currentStep}
                    items={[
                      { title: '升级前检查' },
                      { title: '全量备份' },
                      { title: '切换镜像与重启' },
                      { title: '迁移与后端自检' },
                      { title: '升级完成' },
                    ]}
                  />
                )
              )}

              {isFullUpgrade && executorProgress && typeof executorProgress.percent === 'number' && (
                <div data-testid="executor-live-progress">
                  <Progress
                    percent={Math.min(100, Math.max(0, Math.round(executorProgress.percent)))}
                    status={isRollback ? 'exception' : 'active'}
                  />
                </div>
              )}

              <Descriptions bordered size="small" column={2}>
                <Descriptions.Item label="任务 ID">
                  <Typography.Text code>{context.jobId}</Typography.Text>
                </Descriptions.Item>
                <Descriptions.Item label="当前阶段">
                  <Space size={6} wrap>
                    <StatusTag value={currentStatus} map={UPGRADE_STATUS_META} />
                    {executorProgress?.stage && (
                      <Tag color="geekblue">{formatExecutorStage(executorProgress.stage)}</Tag>
                    )}
                  </Space>
                </Descriptions.Item>
                {executorProgress && (executorProgress.detail || executorProgress.message) && (
                  <Descriptions.Item label="宿主机实时进度" span={2}>
                    <Typography.Text data-testid="executor-progress-detail">
                      {executorProgress.detail || executorProgress.message}
                    </Typography.Text>
                  </Descriptions.Item>
                )}
                {context.components && context.components.length > 0 && (
                  <Descriptions.Item label="更新组件" span={2}>
                    <Space size={4} wrap>
                      {context.components.map((comp) => (
                        <Tag key={comp}>{comp}</Tag>
                      ))}
                    </Space>
                  </Descriptions.Item>
                )}
                {isFullUpgrade && context.hostComponents && context.hostComponents.length > 0 && (
                  <Descriptions.Item label="宿主与编排变更" span={2}>
                    <Space size={4} wrap>
                      {context.hostComponents.map((hc) => (
                        <Tag key={hc} color="volcano">
                          {hc}
                        </Tag>
                      ))}
                    </Space>
                  </Descriptions.Item>
                )}
                <Descriptions.Item label="后端检测状态" span={2}>
                  {reconnecting
                    ? '等待服务重启完成并恢复连接…'
                    : isAwaitingHealthAfterSuccess
                      ? '等待核心服务健康检查通过…'
                      : '已连接后端，正在持续同步执行器与服务自检状态'}
                </Descriptions.Item>
              </Descriptions>

              {(job?.node_executions?.length ?? 0) > 0 && (
                <div>
                  <Typography.Text strong style={{ display: 'block', marginBottom: 8 }}>
                    集群逐节点升级进度
                  </Typography.Text>
                  <Table<UpgradeNodeExecution>
                    size="small"
                    rowKey="id"
                    columns={nodeColumns}
                    dataSource={job?.node_executions ?? []}
                    pagination={false}
                  />
                </div>
              )}
            </Space>
          )}
        </Card>
      </div>
    </div>
  )
}
