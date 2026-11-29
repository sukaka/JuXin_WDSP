import {
  ApiError,
  DEFAULT_CHUNK_UPLOAD_TIMEOUT_MS,
  request,
  upload,
  uploadBinaryWithProgress,
  type UploadProgress,
} from './client'
import { summarizeCheckResult } from '../utils/stage6'
import type {
  ChunkedUploadSession,
  PageResult,
  UpgradeClusterMode,
  UpgradeClusterNodesResult,
  UpgradeExecutorCapabilities,
  UpgradeJobItem,
  UpgradeJobStatusResp,
  UpgradeNodeExecution,
  UpgradePackageItem,
  UpgradePackageResp,
  UpgradePrecheckItem,
  UpgradePrecheckResult,
  UpgradeServerStatus,
} from '../types'

export type { UpgradeJobStatusResp, UpgradePackageResp, UpgradeServerStatus }

/** 超过 64 MiB 且后端支持分片上传时，自动切换为 16 MiB 分片断点续传 */
export const CHUNKED_UPLOAD_THRESHOLD_BYTES = 64 * 1024 * 1024
export const DEFAULT_CHUNK_SIZE_BYTES = 16 * 1024 * 1024
export const CHUNK_UPLOAD_MAX_RETRIES = 3
export const CHUNK_UPLOAD_RETRY_BASE_MS = 1_000
const CHUNKED_SESSION_STORAGE_KEY = 'jiuzhang_wdsp_chunked_upload_session'
const CHUNKED_SESSION_MAX_AGE_MS = 24 * 60 * 60 * 1000

export interface UpgradeListParams {
  status?: string
  page: number
  page_size: number
}

export interface RegisterUpgradePackageBody {
  file_name: string
  version_from: string
  version_to: string
  file_hash: string
  file_size: number
}

export interface InitChunkedUploadBody {
  file_name: string
  file_size: number
  chunk_size?: number
  file_fingerprint?: string
}

export interface CompleteChunkedUploadBody {
  scheduled_at?: string
  cluster_mode?: UpgradeClusterMode
}

export type ChunkedUploadCompleteResp = UpgradePackageResp | ChunkedUploadSession

export interface ChunkedUploadProgressInfo {
  loaded: number
  total: number
  lengthComputable: boolean
  phase: 'uploading' | 'verifying'
  completedChunks: number
  totalChunks: number
  uploadId?: string
}

export interface SavedChunkedUploadMeta {
  uploadId: string
  fingerprint: string
  fileName: string
  fileSize: number
  chunkSize: number
  totalChunks: number
  createdAtMs: number
}

export interface ChunkedUploadRunOptions {
  scheduledAt?: string
  clusterMode?: UpgradeClusterMode
  signal?: AbortSignal
  resumeUploadId?: string
  chunkSize?: number
  maxRetries?: number
  retryBaseDelayMs?: number
  verifyPollIntervalMs?: number
  onProgress?: (progress: ChunkedUploadProgressInfo) => void
  onSessionReady?: (session: ChunkedUploadSession) => void
}

/** 后端预检原始响应（data 为 {precheck, passed}） */
interface PrecheckRawResp {
  precheck?: UpgradePrecheckItem[] | null
  passed?: boolean
}

export function buildFileFingerprint(file: Pick<File, 'name' | 'size' | 'lastModified'>): string {
  return `${file.name}:${file.size}:${file.lastModified}`
}

export function loadSavedChunkedSession(
  file?: Pick<File, 'name' | 'size' | 'lastModified'> | null,
): SavedChunkedUploadMeta | null {
  try {
    const raw = window.sessionStorage.getItem(CHUNKED_SESSION_STORAGE_KEY)
    if (!raw) return null
    const parsed = JSON.parse(raw) as Partial<SavedChunkedUploadMeta>
    if (
      !parsed ||
      typeof parsed.uploadId !== 'string' ||
      !parsed.uploadId ||
      typeof parsed.fingerprint !== 'string'
    ) {
      return null
    }
    const createdAtMs = typeof parsed.createdAtMs === 'number' ? parsed.createdAtMs : 0
    if (createdAtMs <= 0 || Date.now() - createdAtMs > CHUNKED_SESSION_MAX_AGE_MS) {
      clearSavedChunkedSession()
      return null
    }
    if (file && parsed.fingerprint !== buildFileFingerprint(file)) {
      return null
    }
    return {
      uploadId: parsed.uploadId,
      fingerprint: parsed.fingerprint,
      fileName: typeof parsed.fileName === 'string' ? parsed.fileName : '',
      fileSize: typeof parsed.fileSize === 'number' ? parsed.fileSize : 0,
      chunkSize: typeof parsed.chunkSize === 'number' ? parsed.chunkSize : DEFAULT_CHUNK_SIZE_BYTES,
      totalChunks: typeof parsed.totalChunks === 'number' ? parsed.totalChunks : 0,
      createdAtMs,
    }
  } catch {
    return null
  }
}

export function saveSavedChunkedSession(meta: SavedChunkedUploadMeta): void {
  try {
    window.sessionStorage.setItem(CHUNKED_SESSION_STORAGE_KEY, JSON.stringify(meta))
  } catch {
    // 隐私模式或禁用 storage 时忽略
  }
}

export function clearSavedChunkedSession(): void {
  try {
    window.sessionStorage.removeItem(CHUNKED_SESSION_STORAGE_KEY)
  } catch {
    // ignore
  }
}

async function readBlobAsArrayBuffer(blob: Blob): Promise<ArrayBuffer> {
  if (typeof blob.arrayBuffer === 'function') {
    return blob.arrayBuffer()
  }
  return new Promise<ArrayBuffer>((resolve, reject) => {
    const reader = new FileReader()
    reader.onload = () => resolve(reader.result as ArrayBuffer)
    reader.onerror = () => reject(reader.error ?? new Error('Failed to read blob'))
    reader.readAsArrayBuffer(blob)
  })
}

/**
 * 仅在浏览器安全上下文（HTTPS / localhost）且 crypto.subtle 可用时计算分片 SHA-256；
 * 控制台支持 HTTP :8080 非安全上下文，此时平滑降级返回 undefined（跳过 X-Chunk-SHA256，绝不抛错）。
 */
export async function computeChunkSha256(chunk: Blob): Promise<string | undefined> {
  if (
    typeof window === 'undefined' ||
    !window.isSecureContext ||
    typeof globalThis.crypto?.subtle?.digest !== 'function'
  ) {
    return undefined
  }
  try {
    const buffer = await readBlobAsArrayBuffer(chunk)
    const digest = await globalThis.crypto.subtle.digest('SHA-256', buffer)
    return Array.from(new Uint8Array(digest))
      .map((b) => b.toString(16).padStart(2, '0'))
      .join('')
  } catch {
    return undefined
  }
}

export function isTransientChunkUploadError(err: unknown): boolean {
  if (err instanceof ApiError) {
    if (err.code === 'UPLOAD_CANCELLED') return false
    if (err.code === 'NETWORK_ERROR' || err.code === 'TIMEOUT') return true
    if (err.status === 0 || err.status === 429 || err.status === 502 || err.status === 503 || err.status === 504) {
      return true
    }
    if (err.code === 'HTTP_ERROR' && err.status >= 500) return true
    return false
  }
  return false
}

function waitCancellable(ms: number, signal?: AbortSignal): Promise<void> {
  if (ms <= 0) return Promise.resolve()
  return new Promise<void>((resolve, reject) => {
    if (signal?.aborted) {
      reject(new ApiError('上传已取消', 'UPLOAD_CANCELLED', 0))
      return
    }
    const timer = globalThis.setTimeout(() => {
      signal?.removeEventListener('abort', onAbort)
      resolve()
    }, ms)
    const onAbort = () => {
      globalThis.clearTimeout(timer)
      reject(new ApiError('上传已取消', 'UPLOAD_CANCELLED', 0))
    }
    signal?.addEventListener('abort', onAbort, { once: true })
  })
}

function isUpgradePackageResp(val: unknown): val is UpgradePackageResp {
  return Boolean(
    val &&
      typeof val === 'object' &&
      'package' in val &&
      (val as { package?: unknown }).package &&
      typeof (val as { package?: unknown }).package === 'object',
  )
}

function extractCompletedPackageResp(session: ChunkedUploadSession): UpgradePackageResp | null {
  if (session.result && session.result.package) {
    return session.result
  }
  if (session.package) {
    return {
      package: session.package,
      execution: session.execution ?? null,
      requires_confirmation: session.requires_confirmation,
      warning: session.warning,
    }
  }
  return null
}

/**
 * 系统升级（upgrades.read / upgrades.precheck / upgrades.execute / upgrades.rollback）。
 * 执行升级与回滚为高危操作，页面层必须二次确认。
 */
export const upgradesApi = {
  /** 宿主机升级执行器能力与上传限制（GET /upgrades/capabilities） */
  getCapabilities: async (): Promise<UpgradeExecutorCapabilities> => {
    return request<UpgradeExecutorCapabilities>('/upgrades/capabilities')
  },
  /** 集群节点升级版本与就绪度总览（GET /upgrades/nodes） */
  listClusterNodes: async (): Promise<UpgradeClusterNodesResult> => {
    const data = await request<UpgradeClusterNodesResult>('/upgrades/nodes')
    return { ...data, items: data.items ?? [] }
  },
  list: async (params: UpgradeListParams) => {
    const data = await request<PageResult<UpgradeJobItem>>('/upgrades', { query: { ...params } })
    return { ...data, items: data.items ?? [] }
  },
  /** 升级包分页列表 */
  listPackages: async (params: UpgradeListParams) => {
    const data = await request<PageResult<UpgradePackageItem>>('/upgrade-packages', { query: { ...params } })
    return { ...data, items: data.items ?? [] }
  },
  /**
   * 上传升级包（<= 64 MiB 单流 multipart 兼容路径）：携带 file；
   * scheduledAt（RFC3339 带时区）存在时创建定时升级任务；
   * clusterMode 为 HA_ROLLING 时启用先备后主滚动升级；
   * update-full 服务端强制返回 execution=null, requires_confirmation=true。
   */
  uploadPackage: (
    file: File,
    scheduledAt?: string,
    onProgress?: (progress: UploadProgress) => void,
    clusterMode?: UpgradeClusterMode,
    signal?: AbortSignal,
  ) => {
    const form = new FormData()
    form.append('file', file)
    if (scheduledAt) form.append('scheduled_at', scheduledAt)
    if (clusterMode === 'HA_ROLLING') form.append('cluster_mode', clusterMode)
    const opts = signal ? { onProgress, signal } : { onProgress }
    return upload<UpgradePackageResp>('/upgrades/packages/upload', form, opts)
  },
  /** 初始化大包分片断点续传会话（POST /upgrades/packages/uploads） */
  initChunkedUpload: async (
    body: InitChunkedUploadBody,
    signal?: AbortSignal,
  ): Promise<ChunkedUploadSession> => {
    const data = await request<ChunkedUploadSession>('/upgrades/packages/uploads', {
      method: 'POST',
      body,
      signal,
    })
    return { ...data, uploaded_chunks: data.uploaded_chunks ?? [] }
  },
  /** 查询分片会话断点状态或异步验签结果（GET /upgrades/packages/uploads/{id}） */
  getChunkedUpload: async (uploadId: string, signal?: AbortSignal): Promise<ChunkedUploadSession> => {
    const data = await request<ChunkedUploadSession>(
      `/upgrades/packages/uploads/${encodeURIComponent(uploadId)}`,
      { signal },
    )
    return { ...data, uploaded_chunks: data.uploaded_chunks ?? [] }
  },
  /** 上传单个二进制分片（PUT /upgrades/packages/uploads/{id}/chunks/{index}，单分片 120s 超时） */
  uploadChunk: (
    uploadId: string,
    index: number,
    chunk: Blob,
    options: {
      chunkSha256?: string
      onProgress?: (progress: UploadProgress) => void
      signal?: AbortSignal
      timeoutMs?: number
    } = {},
  ) => {
    const headers: Record<string, string> = {}
    if (options.chunkSha256) {
      headers['X-Chunk-SHA256'] = options.chunkSha256
    }
    return uploadBinaryWithProgress<{ index?: number; uploaded_chunks?: number[] } | null>(
      `/upgrades/packages/uploads/${encodeURIComponent(uploadId)}/chunks/${index}`,
      chunk,
      {
        method: 'PUT',
        contentType: 'application/octet-stream',
        headers,
        timeoutMs: options.timeoutMs ?? DEFAULT_CHUNK_UPLOAD_TIMEOUT_MS,
        onProgress: options.onProgress,
        signal: options.signal,
      },
    )
  },
  /** 提交分片会话并触发服务端单遍流式验签与登记（POST /upgrades/packages/uploads/{id}/complete） */
  completeChunkedUpload: (
    uploadId: string,
    body: CompleteChunkedUploadBody = {},
    signal?: AbortSignal,
  ) => {
    return request<ChunkedUploadCompleteResp>(
      `/upgrades/packages/uploads/${encodeURIComponent(uploadId)}/complete`,
      {
        method: 'POST',
        body,
        timeoutMs: 600_000,
        signal,
      },
    )
  },
  /** 取消分片会话并清理服务端暂存文件与磁盘预留（DELETE /upgrades/packages/uploads/{id}） */
  cancelChunkedUpload: (uploadId: string) =>
    request<null>(`/upgrades/packages/uploads/${encodeURIComponent(uploadId)}`, {
      method: 'DELETE',
    }),
  /** 登记升级包元数据（文件经离线介质拷贝到服务端升级包目录） */
  registerPackage: (body: RegisterUpgradePackageBody) =>
    request<UpgradePackageResp>('/upgrades/packages', { method: 'POST', body }),
  precheck: async (
    packageId: string,
    clusterMode?: UpgradeClusterMode,
  ): Promise<UpgradePrecheckResult> => {
    const body: Record<string, unknown> = { package_id: packageId }
    if (clusterMode) body.cluster_mode = clusterMode
    const data = await request<PrecheckRawResp>('/upgrades/precheck', {
      method: 'POST',
      body,
    })
    const items = data.precheck ?? []
    return { package_id: packageId, overall_result: summarizeCheckResult(items), items }
  },
  /** 执行升级（可选 cluster_mode: LOCAL | HA_ROLLING） */
  execute: async (packageId: string, clusterMode?: UpgradeClusterMode) => {
    const body: Record<string, unknown> = { package_id: packageId }
    if (clusterMode) body.cluster_mode = clusterMode
    const data = await request<{ job: UpgradeJobItem }>('/upgrades', { method: 'POST', body })
    return data.job
  },
  get: async (id: string) => {
    const data = await request<UpgradeJobStatusResp>(`/upgrades/${id}`)
    const executorProgress = data.executor_progress ?? data.job?.executor_progress ?? null
    const warnings = data.warnings ?? data.job?.warnings ?? null
    return {
      ...data.job,
      ...(executorProgress !== null ? { executor_progress: executorProgress } : {}),
      ...(warnings !== null ? { warnings } : {}),
    }
  },
  /** 查询单条升级任务、宿主实时阶段及后端实时就绪态（短超时 8s，供「系统正在升级」页快速重连探测） */
  getStatus: async (id: string): Promise<UpgradeJobStatusResp> => {
    const data = await request<UpgradeJobStatusResp>(`/upgrades/${id}`, { timeoutMs: 8_000 })
    const executorProgress = data.executor_progress ?? data.job?.executor_progress ?? null
    const warnings = data.warnings ?? data.job?.warnings ?? null
    const job: UpgradeJobItem = {
      ...data.job,
      ...(executorProgress !== null ? { executor_progress: executorProgress } : {}),
      ...(warnings !== null ? { warnings } : {}),
    }
    return {
      job,
      server_status: data.server_status,
      executor_progress: executorProgress,
      warnings,
    }
  },
  rollback: async (id: string) => {
    const data = await request<{ job: UpgradeJobItem }>(`/upgrades/${id}/rollback`, { method: 'POST' })
    return data.job
  },
  /** 取消定时升级任务（仅 SCHEDULED 状态可取消；已开始的任务服务端返回 409） */
  cancelUpgrade: async (id: string) => {
    const data = await request<{ job: UpgradeJobItem }>(`/upgrades/${id}/cancel`, { method: 'POST' })
    return data.job
  },
  /** 重试单个失败/跳过的备节点升级（POST /upgrades/{id}/retry-node） */
  retryNode: async (jobId: string, nodeId: string): Promise<UpgradeNodeExecution> => {
    const data = await request<{ node_execution: UpgradeNodeExecution }>(
      `/upgrades/${jobId}/retry-node`,
      {
        method: 'POST',
        body: { node_id: nodeId },
      },
    )
    return data.node_execution
  },
}

/**
 * 大包分片断点续传编排器：
 * - 按片懒加载 `file.slice(start, end)`，避免将 700 MiB+ 整包读入浏览器内存；
 * - 支持 `sessionStorage` 断点续传恢复，跳过服务端已接收分片；
 * - 单分片瞬时错误（断网/超时/502/503/504/429）自动指数退避重试（默认 3 次）；
 * - 显式取消（AbortSignal）时自动调用 DELETE 释放服务端暂存目录与磁盘预留。
 */
export async function uploadPackageChunked(
  file: File,
  options: ChunkedUploadRunOptions = {},
): Promise<UpgradePackageResp> {
  const {
    scheduledAt,
    clusterMode,
    signal,
    resumeUploadId,
    chunkSize: requestedChunkSize = DEFAULT_CHUNK_SIZE_BYTES,
    maxRetries = CHUNK_UPLOAD_MAX_RETRIES,
    retryBaseDelayMs = CHUNK_UPLOAD_RETRY_BASE_MS,
    verifyPollIntervalMs = 1_500,
    onProgress,
    onSessionReady,
  } = options

  if (signal?.aborted) {
    throw new ApiError('上传已取消', 'UPLOAD_CANCELLED', 0)
  }

  const fingerprint = buildFileFingerprint(file)
  let session: ChunkedUploadSession | null = null
  const candidateId = resumeUploadId ?? loadSavedChunkedSession(file)?.uploadId

  if (candidateId) {
    try {
      const existing = await upgradesApi.getChunkedUpload(candidateId, signal)
      if (
        existing.upload_id &&
        existing.file_size === file.size &&
        existing.status !== 'FAILED' &&
        existing.status !== 'CANCELLED'
      ) {
        session = existing
      } else {
        clearSavedChunkedSession()
      }
    } catch (err) {
      if (err instanceof ApiError && err.code === 'UPLOAD_CANCELLED') {
        throw err
      }
      clearSavedChunkedSession()
    }
  }

  if (!session) {
    session = await upgradesApi.initChunkedUpload(
      {
        file_name: file.name,
        file_size: file.size,
        chunk_size: requestedChunkSize,
        file_fingerprint: fingerprint,
      },
      signal,
    )
  }

  const uploadId = session.upload_id
  const effectiveChunkSize = session.chunk_size > 0 ? session.chunk_size : requestedChunkSize
  const totalChunks =
    session.total_chunks > 0 ? session.total_chunks : Math.max(1, Math.ceil(file.size / effectiveChunkSize))

  saveSavedChunkedSession({
    uploadId,
    fingerprint,
    fileName: file.name,
    fileSize: file.size,
    chunkSize: effectiveChunkSize,
    totalChunks,
    createdAtMs: Date.now(),
  })
  onSessionReady?.({ ...session, chunk_size: effectiveChunkSize, total_chunks: totalChunks })

  const uploadedSet = new Set<number>(
    (session.uploaded_chunks ?? []).filter((idx) => Number.isInteger(idx) && idx >= 0 && idx < totalChunks),
  )

  const calcChunkByteSize = (idx: number): number => {
    const start = idx * effectiveChunkSize
    const end = Math.min(file.size, start + effectiveChunkSize)
    return Math.max(0, end - start)
  }

  let completedBytes = 0
  for (const idx of uploadedSet) {
    completedBytes += calcChunkByteSize(idx)
  }

  const emitProgress = (loaded: number, phase: 'uploading' | 'verifying') => {
    onProgress?.({
      loaded: Math.min(file.size, Math.max(0, loaded)),
      total: file.size,
      lengthComputable: true,
      phase,
      completedChunks: uploadedSet.size,
      totalChunks,
      uploadId,
    })
  }

  const abortAndCleanup = async () => {
    clearSavedChunkedSession()
    await upgradesApi.cancelChunkedUpload(uploadId).catch(() => undefined)
  }

  emitProgress(completedBytes, 'uploading')

  // 若断点会话已处于 VERIFYING / COMPLETED，直接收口
  if (session.status === 'COMPLETED') {
    const completed = extractCompletedPackageResp(session)
    if (completed) {
      clearSavedChunkedSession()
      return completed
    }
  }

  if (session.status !== 'VERIFYING') {
    for (let index = 0; index < totalChunks; index += 1) {
      if (uploadedSet.has(index)) continue
      if (signal?.aborted) {
        await abortAndCleanup()
        throw new ApiError('上传已取消', 'UPLOAD_CANCELLED', 0)
      }

      const start = index * effectiveChunkSize
      const end = Math.min(file.size, start + effectiveChunkSize)
      const chunkBlob = file.slice(start, end)
      const chunkLen = end - start
      const chunkSha256 = await computeChunkSha256(chunkBlob)

      let attempt = 0
      for (;;) {
        try {
          await upgradesApi.uploadChunk(uploadId, index, chunkBlob, {
            chunkSha256,
            signal,
            onProgress: (p) => {
              const inFlight = Math.min(chunkLen, p.loaded)
              emitProgress(completedBytes + inFlight, 'uploading')
            },
          })
          uploadedSet.add(index)
          completedBytes += chunkLen
          emitProgress(completedBytes, 'uploading')
          break
        } catch (err) {
          if (err instanceof ApiError && err.code === 'UPLOAD_CANCELLED') {
            await abortAndCleanup()
            throw err
          }
          if (attempt < maxRetries && isTransientChunkUploadError(err)) {
            const delayMs = retryBaseDelayMs * 2 ** attempt
            attempt += 1
            try {
              await waitCancellable(delayMs, signal)
            } catch (cancelErr) {
              await abortAndCleanup()
              throw cancelErr
            }
            continue
          }
          throw err
        }
      }
    }
  }

  emitProgress(file.size, 'verifying')

  const completeBody: CompleteChunkedUploadBody = {}
  if (scheduledAt) completeBody.scheduled_at = scheduledAt
  if (clusterMode === 'HA_ROLLING') completeBody.cluster_mode = clusterMode

  let completeResp: ChunkedUploadCompleteResp
  try {
    completeResp = await upgradesApi.completeChunkedUpload(uploadId, completeBody, signal)
  } catch (err) {
    if (err instanceof ApiError && err.code === 'UPLOAD_CANCELLED') {
      await abortAndCleanup()
    }
    throw err
  }

  if (isUpgradePackageResp(completeResp)) {
    clearSavedChunkedSession()
    return completeResp
  }

  // 兼容慢速 CPU 下后端 202 异步验签：轮询 GET /uploads/{id} 直至 COMPLETED 或 FAILED
  let current = completeResp
  for (;;) {
    if (current.status === 'COMPLETED') {
      const done = extractCompletedPackageResp(current)
      if (!done) {
        clearSavedChunkedSession()
        throw new ApiError('分片上传完成但服务端未返回升级包信息', 'UPLOAD_INCOMPLETE', 500)
      }
      clearSavedChunkedSession()
      return done
    }
    if (current.status === 'FAILED' || current.status === 'CANCELLED') {
      clearSavedChunkedSession()
      throw new ApiError(
        current.error_message || '升级包验签失败',
        current.error_code || 'VERIFY_FAILED',
        400,
      )
    }
    try {
      await waitCancellable(verifyPollIntervalMs, signal)
      current = await upgradesApi.getChunkedUpload(uploadId, signal)
    } catch (err) {
      if (err instanceof ApiError && err.code === 'UPLOAD_CANCELLED') {
        await abortAndCleanup()
      }
      throw err
    }
  }
}
