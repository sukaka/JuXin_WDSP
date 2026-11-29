import { useEffect, useMemo, useRef, useState } from 'react'
import dayjs, { type Dayjs } from 'dayjs'
import {
  Alert,
  App as AntdApp,
  Button,
  DatePicker,
  Modal,
  Progress,
  Radio,
  Space,
  Tag,
  Typography,
  Upload,
} from 'antd'
import { InboxOutlined, ReloadOutlined, StopOutlined } from '@ant-design/icons'
import { ApiError, type UploadProgress } from '../../api/client'
import {
  CHUNKED_UPLOAD_THRESHOLD_BYTES,
  clearSavedChunkedSession,
  loadSavedChunkedSession,
  uploadPackageChunked,
  upgradesApi,
  type ChunkedUploadProgressInfo,
  type UpgradePackageResp,
} from '../../api/upgrades'
import { formatBytes, formatBytesPerSecond } from '../../utils/format'
import type { UpgradeClusterMode, UpgradeExecutorCapabilities } from '../../types'
import { isLikelyUpdateFullFileName } from './upgradeManifest'

type UpgradeTiming = 'NOW' | 'SCHEDULED'

const DEFAULT_MAX_UPLOAD_BYTES = 4 * 1024 * 1024 * 1024
const LARGE_FILE_NOTICE_BYTES = 200 * 1024 * 1024

const CLUSTER_MODE_OPTIONS: { value: UpgradeClusterMode; label: string }[] = [
  { value: 'HA_ROLLING', label: 'HA 集群滚动升级（先备后主，推荐）' },
  { value: 'LOCAL', label: '仅升级本节点' },
]

interface SpeedSample {
  timeMs: number
  loaded: number
}

interface ActiveTransferState {
  loaded: number
  total: number
  lengthComputable: boolean
  phase: 'uploading' | 'verifying'
  isChunked: boolean
  completedChunks?: number
  totalChunks?: number
  speedBps?: number
  etaSeconds?: number
}

export interface UpgradeUploadModalProps {
  open: boolean
  hasClusterNodes: boolean
  capabilities?: UpgradeExecutorCapabilities | null
  onClose: () => void
  onUploaded: (resp: UpgradePackageResp) => void
}

function formatEta(seconds: number): string {
  const safe = Math.max(1, Math.ceil(seconds))
  if (safe < 60) return `约 ${safe} 秒`
  const mins = Math.floor(safe / 60)
  const remSec = safe % 60
  if (mins < 60) return remSec > 0 ? `约 ${mins} 分 ${remSec} 秒` : `约 ${mins} 分钟`
  const hours = Math.floor(mins / 60)
  const remMin = mins % 60
  return remMin > 0 ? `约 ${hours} 小时 ${remMin} 分` : `约 ${hours} 小时`
}

function validateUpgradeFile(file: File, maxUploadBytes: number): string | null {
  const name = file.name
  const lower = name.toLowerCase()
  if (lower.endsWith('.run')) {
    return '不支持上传 .run 安装器，请上传 .tar.gz 格式的升级包（upgrade 或 update-full）'
  }
  if (lower.endsWith('.sig')) {
    return '无需单独上传 .sig 签名文件，升级包已内嵌数字签名'
  }
  if (!lower.endsWith('.tar.gz')) {
    return '仅支持 .tar.gz 格式的升级包'
  }
  if (name.length > 255 || /[\\/\0]/.test(name) || name.startsWith('.')) {
    return '文件名不合法，不能包含路径分隔符、以点号开头或超过 255 字符'
  }
  if (file.size <= 0) {
    return '升级包文件为空，请重新选择有效的升级包'
  }
  if (file.size > maxUploadBytes) {
    return `升级包大小（${formatBytes(file.size)}）超过上传上限（${formatBytes(maxUploadBytes)}）`
  }
  return null
}

/**
 * 升级包上传弹窗：
 * - 客户端前置校验（.tar.gz / 非空 / 拒绝 .run 与 .sig / 文件名规范 / 大小上限）；
 * - <= 64 MiB 保持单流 multipart 上传；> 64 MiB（支持分片时）自动切换 16 MiB 分片断点续传；
 * - 实时展示百分比、已传输字节、吞吐速率（formatBytesPerSecond）、ETA、分片计数与独立「服务端验签中」状态；
 * - 上传中支持点击「取消上传」即时中止并清理服务端暂存分片；瞬时失败支持「继续上传（断点续传）」与「重新上传」；
 * - 全量编排升级包（update-full）绝不上传即自动执行。
 */
export default function UpgradeUploadModal({
  open,
  hasClusterNodes,
  capabilities,
  onClose,
  onUploaded,
}: UpgradeUploadModalProps) {
  const { message } = AntdApp.useApp()
  const [uploadFile, setUploadFile] = useState<File | null>(null)
  const [uploadTiming, setUploadTiming] = useState<UpgradeTiming>('NOW')
  const [uploadScheduledAt, setUploadScheduledAt] = useState<Dayjs | null>(null)
  const [clusterModeChoice, setClusterModeChoice] = useState<UpgradeClusterMode | null>(null)
  const [uploading, setUploading] = useState(false)
  const [transfer, setTransfer] = useState<ActiveTransferState | null>(null)
  const [uploadError, setUploadError] = useState<string | null>(null)
  const [resumableUploadId, setResumableUploadId] = useState<string | null>(null)

  const abortControllerRef = useRef<AbortController | null>(null)
  const activeUploadIdRef = useRef<string | null>(null)
  const samplesRef = useRef<SpeedSample[]>([])

  const maxUploadBytes =
    capabilities?.max_upload_bytes && capabilities.max_upload_bytes > 0
      ? capabilities.max_upload_bytes
      : DEFAULT_MAX_UPLOAD_BYTES
  const supportsChunked = capabilities?.supports_chunked_upload !== false
  const effectiveClusterMode: UpgradeClusterMode = hasClusterNodes
    ? (clusterModeChoice ?? 'HA_ROLLING')
    : 'LOCAL'
  const isLikelyFull = useMemo(() => isLikelyUpdateFullFileName(uploadFile?.name), [uploadFile?.name])
  const willUseChunked = Boolean(
    uploadFile && uploadFile.size > CHUNKED_UPLOAD_THRESHOLD_BYTES && supportsChunked,
  )

  const resetAll = () => {
    abortControllerRef.current = null
    activeUploadIdRef.current = null
    samplesRef.current = []
    setUploadFile(null)
    setUploadTiming('NOW')
    setUploadScheduledAt(null)
    setClusterModeChoice(null)
    setUploading(false)
    setTransfer(null)
    setUploadError(null)
    setResumableUploadId(null)
  }

  useEffect(() => {
    if (!open) {
      resetAll()
    }
  }, [open])

  const computeTelemetry = (loaded: number, total: number): { speedBps?: number; etaSeconds?: number } => {
    const now = Date.now()
    const samples = samplesRef.current
    samples.push({ timeMs: now, loaded })
    const cutoff = now - 5_000
    while (samples.length > 2 && samples[0].timeMs < cutoff) {
      samples.shift()
    }
    if (samples.length < 2) return {}
    const first = samples[0]
    const dtMs = now - first.timeMs
    const dBytes = loaded - first.loaded
    if (dtMs < 200 || dBytes <= 0) return {}
    const speedBps = (dBytes * 1000) / dtMs
    const remaining = Math.max(0, total - loaded)
    const etaSeconds = total > 0 && remaining > 0 ? remaining / speedBps : undefined
    return { speedBps, etaSeconds }
  }

  const startUpload = async (mode: 'normal' | 'resume' | 'restart') => {
    if (!uploadFile || uploading) return

    if (!isLikelyFull && uploadTiming === 'SCHEDULED' && !uploadScheduledAt) {
      message.warning('请选择升级开始时间')
      return
    }

    const scheduledAt =
      !isLikelyFull && uploadTiming === 'SCHEDULED' && uploadScheduledAt
        ? uploadScheduledAt.toISOString()
        : undefined
    const clusterMode: UpgradeClusterMode | undefined =
      !isLikelyFull && hasClusterNodes && effectiveClusterMode === 'HA_ROLLING'
        ? 'HA_ROLLING'
        : undefined

    if (mode === 'restart') {
      const oldId = resumableUploadId ?? loadSavedChunkedSession(uploadFile)?.uploadId
      clearSavedChunkedSession()
      setResumableUploadId(null)
      if (oldId) {
        void upgradesApi.cancelChunkedUpload(oldId).catch(() => undefined)
      }
    }

    const controller = new AbortController()
    abortControllerRef.current = controller
    activeUploadIdRef.current = null
    samplesRef.current = []
    setUploading(true)
    setUploadError(null)
    setTransfer(null)

    try {
      let resp: UpgradePackageResp
      if (willUseChunked) {
        const resumeId =
          mode === 'restart'
            ? undefined
            : (resumableUploadId ?? loadSavedChunkedSession(uploadFile)?.uploadId)
        resp = await uploadPackageChunked(uploadFile, {
          scheduledAt,
          clusterMode,
          signal: controller.signal,
          resumeUploadId: resumeId,
          onSessionReady: (session) => {
            activeUploadIdRef.current = session.upload_id
          },
          onProgress: (p: ChunkedUploadProgressInfo) => {
            if (p.uploadId) activeUploadIdRef.current = p.uploadId
            const telemetry =
              p.phase === 'uploading' ? computeTelemetry(p.loaded, p.total) : {}
            setTransfer({
              loaded: p.loaded,
              total: p.total,
              lengthComputable: p.lengthComputable,
              phase: p.phase,
              isChunked: true,
              completedChunks: p.completedChunks,
              totalChunks: p.totalChunks,
              speedBps: telemetry.speedBps,
              etaSeconds: telemetry.etaSeconds,
            })
          },
        })
      } else {
        resp = await upgradesApi.uploadPackage(
          uploadFile,
          scheduledAt,
          (p: UploadProgress) => {
            const doneTransfer = p.lengthComputable && p.total > 0 && p.loaded >= p.total
            const telemetry =
              !doneTransfer && p.lengthComputable ? computeTelemetry(p.loaded, p.total) : {}
            setTransfer({
              loaded: p.loaded,
              total: p.total,
              lengthComputable: p.lengthComputable,
              phase: doneTransfer ? 'verifying' : 'uploading',
              isChunked: false,
              speedBps: telemetry.speedBps,
              etaSeconds: telemetry.etaSeconds,
            })
          },
          clusterMode,
          controller.signal,
        )
      }

      setUploading(false)
      resetAll()
      onUploaded(resp)
    } catch (err) {
      setUploading(false)
      setTransfer(null)
      abortControllerRef.current = null

      if (err instanceof ApiError && err.code === 'UPLOAD_CANCELLED') {
        const cancelId = activeUploadIdRef.current
        activeUploadIdRef.current = null
        clearSavedChunkedSession()
        setResumableUploadId(null)
        if (cancelId) {
          void upgradesApi.cancelChunkedUpload(cancelId).catch(() => undefined)
        }
        message.info('已取消升级包上传')
        return
      }

      const errMsg = err instanceof ApiError ? err.message : '操作失败'
      setUploadError(errMsg)
      message.error(errMsg)

      if (willUseChunked && uploadFile) {
        const saved = loadSavedChunkedSession(uploadFile)
        setResumableUploadId(saved?.uploadId ?? activeUploadIdRef.current)
      }
    }
  }

  const handleCancelActiveUpload = () => {
    abortControllerRef.current?.abort()
  }

  const handleModalClose = () => {
    if (uploading) return
    resetAll()
    onClose()
  }

  const percent =
    transfer?.lengthComputable && transfer.total > 0
      ? Math.min(100, Math.round((transfer.loaded / transfer.total) * 100))
      : transfer?.phase === 'verifying'
        ? 100
        : 0

  const primaryProgressText = (() => {
    if (!transfer) return '正在准备上传…'
    if (transfer.phase === 'verifying') {
      return transfer.isChunked
        ? '分片传输完成，服务端正在校验 SHA-256 与 Ed25519 数字签名…'
        : '升级包已上传，正在等待服务端验签并创建升级任务…'
    }
    return `正在上传：${formatBytes(transfer.loaded)}${transfer.lengthComputable ? ` / ${formatBytes(transfer.total)}` : ''}`
  })()

  const telemetryParts: string[] = []
  if (transfer && transfer.phase === 'uploading') {
    if (transfer.speedBps && transfer.speedBps > 0) {
      telemetryParts.push(`速率：${formatBytesPerSecond(transfer.speedBps)}`)
    }
    if (transfer.etaSeconds && transfer.etaSeconds > 0) {
      telemetryParts.push(`预计剩余：${formatEta(transfer.etaSeconds)}`)
    }
    if (transfer.isChunked && transfer.totalChunks && transfer.totalChunks > 0) {
      telemetryParts.push(`分片 ${transfer.completedChunks ?? 0} / ${transfer.totalChunks}`)
    }
  }

  const footerButtons = uploading ? (
    <Space>
      <Button danger icon={<StopOutlined />} onClick={handleCancelActiveUpload}>
        取消上传
      </Button>
      <Button type="primary" disabled loading>
        确认上传
      </Button>
    </Space>
  ) : resumableUploadId && willUseChunked ? (
    <Space>
      <Button onClick={handleModalClose}>关闭</Button>
      <Button icon={<ReloadOutlined />} onClick={() => void startUpload('restart')}>
        重新上传
      </Button>
      <Button type="primary" onClick={() => void startUpload('resume')}>
        继续上传（断点续传）
      </Button>
    </Space>
  ) : (
    <Space>
      <Button onClick={handleModalClose}>取消</Button>
      <Button
        type="primary"
        disabled={!uploadFile}
        onClick={() => void startUpload('normal')}
      >
        确认上传
      </Button>
    </Space>
  )

  return (
    <Modal
      title="上传升级包"
      open={open}
      onCancel={handleModalClose}
      footer={footerButtons}
      closable={!uploading}
      maskClosable={false}
      keyboard={!uploading}
      destroyOnHidden
    >
      <Typography.Paragraph type="secondary" style={{ fontSize: 12 }}>
        升级仅可通过本页面发起，支持应用增量升级包（精确差量组件/镜像层）与全量编排升级包（update-full）。上传后系统自动校验签名与版本；增量升级包可选择立即更新或定时更新，全量编排升级包上传验签后不会自动执行，需完成预检与风险确认后再手动启动。上传大小上限默认{' '}
        {formatBytes(maxUploadBytes)}。
      </Typography.Paragraph>

      <Upload.Dragger
        accept=".tar.gz"
        maxCount={1}
        disabled={uploading}
        beforeUpload={(file) => {
          if (uploading) return Upload.LIST_IGNORE
          const validationErr = validateUpgradeFile(file, maxUploadBytes)
          if (validationErr) {
            message.error(validationErr)
            return Upload.LIST_IGNORE
          }
          setUploadFile(file)
          setUploadError(null)
          const saved = loadSavedChunkedSession(file)
          setResumableUploadId(saved?.uploadId ?? null)
          return false
        }}
        onRemove={() => {
          if (uploading) return false
          setUploadFile(null)
          setUploadError(null)
          setResumableUploadId(null)
          return true
        }}
      >
        <p className="ant-upload-drag-icon">
          <InboxOutlined />
        </p>
        <p className="ant-upload-text">点击或拖拽升级包文件到此区域</p>
        <p className="ant-upload-hint">
          仅支持 .tar.gz 格式，如：jiuzhang-wdsp-upgrade-1.3.0-amd64.tar.gz 或
          jiuzhang-wdsp-update-full-1.23.0-amd64.tar.gz
        </p>
      </Upload.Dragger>

      {uploadFile && !uploading && (
        <Space orientation="vertical" size={8} style={{ width: '100%', marginTop: 12 }}>
          <Space size={6} wrap>
            <Tag color={isLikelyFull ? 'volcano' : 'blue'}>
              {isLikelyFull ? '全量编排升级（update-full）' : '应用增量升级包'}
            </Tag>
            <Tag>{formatBytes(uploadFile.size)}</Tag>
            {willUseChunked && <Tag color="geekblue">分片断点续传模式</Tag>}
          </Space>
          {isLikelyFull && (
            <Alert
              type="info"
              showIcon
              title="全量编排升级包不会上传即自动执行"
              description="上传并完成签名校验后将自动选中该升级包，请查看变更范围披露并执行「升级前检查」，通过后勾选维护窗口确认再启动升级。"
            />
          )}
          {uploadFile.size >= LARGE_FILE_NOTICE_BYTES && (
            <Typography.Text type="secondary" style={{ fontSize: 12 }}>
              文件体积较大（{formatBytes(uploadFile.size)}
              ），系统将按 16 MiB 分片流式上传并自动支持瞬时断网重试与断点续传；上传期间可随时点击「取消上传」。
            </Typography.Text>
          )}
          {resumableUploadId && willUseChunked && !uploadError && (
            <Alert
              type="info"
              showIcon
              title="检测到未完成的断点续传会话，点击「继续上传（断点续传）」将跳过已传输分片。"
            />
          )}
        </Space>
      )}

      {uploadError && !uploading && (
        <Alert
          type="error"
          showIcon
          style={{ marginTop: 12 }}
          title="上传未完成"
          description={
            resumableUploadId && willUseChunked
              ? `${uploadError}。已保留断点会话，可直接点击「继续上传（断点续传）」继续传输剩余分片，或点击「重新上传」。`
              : uploadError
          }
        />
      )}

      {uploading && (
        <div style={{ marginTop: 16 }} role="status" aria-live="polite">
          <Progress percent={percent} status="active" />
          <Space orientation="vertical" size={4} style={{ width: '100%' }}>
            <Typography.Text type="secondary">{primaryProgressText}</Typography.Text>
            {telemetryParts.length > 0 && (
              <Typography.Text type="secondary" style={{ fontSize: 12 }} data-testid="upload-telemetry">
                {telemetryParts.join(' · ')}
              </Typography.Text>
            )}
          </Space>
        </div>
      )}

      {!isLikelyFull && (
        <div style={{ marginTop: 16 }}>
          <Typography.Text strong>更新时机</Typography.Text>
          <div style={{ marginTop: 8 }}>
            <Radio.Group
              value={uploadTiming}
              disabled={uploading}
              onChange={(e) => setUploadTiming(e.target.value as UpgradeTiming)}
              options={[
                { value: 'NOW', label: '立即更新' },
                { value: 'SCHEDULED', label: '定时更新' },
              ]}
            />
          </div>
          {uploadTiming === 'SCHEDULED' && (
            <DatePicker
              showTime
              format="YYYY-MM-DD HH:mm"
              placeholder="选择升级开始时间"
              style={{ width: '100%', marginTop: 8 }}
              value={uploadScheduledAt}
              disabled={uploading}
              onChange={(v) => setUploadScheduledAt(v)}
              disabledDate={(current) => current.isBefore(dayjs().startOf('day'))}
              disabledTime={(date) => {
                const now = dayjs()
                if (!date || !date.isSame(now, 'day')) return {}
                return {
                  disabledHours: () => Array.from({ length: now.hour() }, (_, i) => i),
                  disabledMinutes: (hour) =>
                    hour === now.hour() ? Array.from({ length: now.minute() }, (_, i) => i) : [],
                }
              }}
            />
          )}
        </div>
      )}

      {hasClusterNodes && !isLikelyFull && (
        <div style={{ marginTop: 16 }}>
          <Typography.Text strong>升级模式</Typography.Text>
          <div style={{ marginTop: 8 }}>
            <Radio.Group
              value={effectiveClusterMode}
              disabled={uploading}
              onChange={(e) => setClusterModeChoice(e.target.value as UpgradeClusterMode)}
              options={CLUSTER_MODE_OPTIONS}
            />
          </div>
        </div>
      )}
    </Modal>
  )
}
