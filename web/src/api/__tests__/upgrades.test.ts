import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import {
  clearSavedChunkedSession,
  computeChunkSha256,
  loadSavedChunkedSession,
  saveSavedChunkedSession,
  uploadPackageChunked,
  upgradesApi,
} from '../upgrades'
import { ApiError, setCsrfToken, setSessionExpiredHandler } from '../client'

function jsonResponse(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  })
}

function stubFetch(body: unknown, status = 200) {
  const fn = vi.fn<(input: RequestInfo | URL, init?: RequestInit) => Promise<Response>>(() =>
    Promise.resolve(jsonResponse(status, { code: 'SUCCESS', message: 'ok', data: body })),
  )
  vi.stubGlobal('fetch', fn)
  return fn
}

class MockChunkXHR {
  static handler: ((xhr: MockChunkXHR) => void) | null = null
  static calls: MockChunkXHR[] = []

  upload: { onprogress: ((event: ProgressEvent) => void) | null } = { onprogress: null }
  onreadystatechange: (() => void) | null = null
  onprogress: ((event: ProgressEvent) => void) | null = null
  onload: (() => void) | null = null
  onerror: (() => void) | null = null
  ontimeout: (() => void) | null = null
  onabort: (() => void) | null = null
  withCredentials = false
  timeout = 0
  readyState = 0
  status = 0
  responseText = ''
  method = ''
  path = ''
  body?: unknown
  headers: Record<string, string> = {}
  aborted = false

  constructor() {
    MockChunkXHR.calls.push(this)
  }

  open(method: string, path: string) {
    this.method = method
    this.path = path
  }

  setRequestHeader(name: string, value: string) {
    this.headers[name] = value
  }

  getResponseHeader() {
    return null
  }

  abort() {
    this.aborted = true
    this.status = 0
    this.onabort?.()
  }

  send(body: unknown) {
    this.body = body
    MockChunkXHR.handler?.(this)
  }

  respond(status: number, body: unknown) {
    this.status = status
    this.responseText = body === null ? '' : JSON.stringify(body)
    this.onload?.()
  }
}

describe('upgradesApi', () => {
  beforeEach(() => {
    window.sessionStorage.clear()
    setCsrfToken(null)
    setSessionExpiredHandler(null)
    MockChunkXHR.calls = []
    MockChunkXHR.handler = null
  })

  afterEach(() => {
    window.sessionStorage.clear()
    vi.unstubAllGlobals()
    vi.restoreAllMocks()
    setCsrfToken(null)
    setSessionExpiredHandler(null)
  })

  it('list：GET /api/v1/upgrades 返回 UpgradeJobItem（requested_at/package_id），items 为 null 时归一为空数组', async () => {
    const fetchMock = stubFetch({ items: null, total: 0, page: 1, page_size: 20 })
    const data = await upgradesApi.list({ status: 'SUCCESS', page: 1, page_size: 20 })
    expect(data.items).toEqual([])
    const url = String(fetchMock.mock.calls[0][0])
    expect(url.startsWith('/api/v1/upgrades?')).toBe(true)
    expect(url).toContain('status=SUCCESS')
    expect(url).toContain('page=1')
    expect(url).toContain('page_size=20')
  })

  it('listPackages：GET /api/v1/upgrade-packages items 为 null 时归一为空数组', async () => {
    const fetchMock = stubFetch({ items: null, total: 0, page: 1, page_size: 50 })
    const data = await upgradesApi.listPackages({ page: 1, page_size: 50 })
    expect(data.items).toEqual([])
    expect(String(fetchMock.mock.calls[0][0])).toBe('/api/v1/upgrade-packages?page=1&page_size=50')
  })

  it('getCapabilities：GET /api/v1/upgrades/capabilities 返回执行器能力与上传限制', async () => {
    const caps = {
      executor_ready: true,
      executor_version: '1.23.0',
      protocol_version: 2,
      min_full_upgrade_protocol: 2,
      supports_update_full: true,
      supports_chunked_upload: true,
      max_upload_bytes: 4 * 1024 ** 3,
      supported_package_types: ['runtime-patch', 'upgrade', 'update-full'],
      host_disk: {
        release_free_bytes: 40 * 1024 ** 3,
        docker_free_bytes: 40 * 1024 ** 3,
        stale: false,
      },
    }
    const fetchMock = stubFetch(caps)
    const res = await upgradesApi.getCapabilities()
    expect(String(fetchMock.mock.calls[0][0])).toBe('/api/v1/upgrades/capabilities')
    expect(res.supports_update_full).toBe(true)
    expect(res.protocol_version).toBe(2)
    expect(res.host_disk?.release_free_bytes).toBe(40 * 1024 ** 3)
    expect(res.host_disk?.docker_free_bytes).toBe(40 * 1024 ** 3)
  })

  it('getStatus：合并顶层 executor_progress 与 warnings 到响应与 job 对象', async () => {
    stubFetch({
      job: { id: 'job-full-1', package_id: 'pkg-1', status: 'APPLYING', requested_at: '2026-11-29T00:00:00Z' },
      server_status: { ready: false, current_version: '1.22.0', health_ok: true },
      executor_progress: { stage: 'LOAD_IMAGES', percent: 50, detail: 'loading gateway' },
      warnings: [{ code: 'EXECUTOR_SELF_UPDATE_WARNING', message: 'self-update skipped' }],
    })
    const res = await upgradesApi.getStatus('job-full-1')
    expect(res.executor_progress?.stage).toBe('LOAD_IMAGES')
    expect(res.job.executor_progress?.detail).toBe('loading gateway')
    expect(res.warnings).toHaveLength(1)
    expect(res.job.warnings?.[0].code).toBe('EXECUTOR_SELF_UPDATE_WARNING')
  })

  it('execute / get / rollback / cancelUpgrade：解包 data.job 并保留 requested_at 与 package_id', async () => {
    const job = {
      id: 'job-1',
      package_id: 'pkg-1',
      status: 'PENDING',
      requested_at: '2026-09-14T00:00:00Z',
      scheduled_at: null,
      started_at: null,
      finished_at: null,
    }
    const fetchMock = stubFetch({ job })
    const executed = await upgradesApi.execute('pkg-1')
    expect(executed.requested_at).toBe('2026-09-14T00:00:00Z')
    expect(executed.package_id).toBe('pkg-1')
    expect(String(fetchMock.mock.calls[0][0])).toBe('/api/v1/upgrades')

    const got = await upgradesApi.get('job-1')
    expect(got.id).toBe('job-1')
    expect(String(fetchMock.mock.calls[1][0])).toBe('/api/v1/upgrades/job-1')

    const rolled = await upgradesApi.rollback('job-1')
    expect(rolled.id).toBe('job-1')
    expect(String(fetchMock.mock.calls[2][0])).toBe('/api/v1/upgrades/job-1/rollback')

    const cancelled = await upgradesApi.cancelUpgrade('job-1')
    expect(cancelled.id).toBe('job-1')
    expect(String(fetchMock.mock.calls[3][0])).toBe('/api/v1/upgrades/job-1/cancel')
  })

  it('precheck：POST /api/v1/upgrades/precheck 将 precheck null 安全归一为 PASS 且 items=[]', async () => {
    stubFetch({ precheck: null, passed: true })
    const res = await upgradesApi.precheck('pkg-1')
    expect(res).toEqual({ package_id: 'pkg-1', overall_result: 'PASS', items: [] })
  })

  it('computeChunkSha256：非安全上下文（HTTP :8080）平滑降级返回 undefined，安全上下文正常计算 SHA-256', async () => {
    const blob = new Blob(['hello-wdsp'])
    const origSecure = Object.getOwnPropertyDescriptor(window, 'isSecureContext')
    Object.defineProperty(window, 'isSecureContext', { value: false, configurable: true })
    await expect(computeChunkSha256(blob)).resolves.toBeUndefined()

    Object.defineProperty(window, 'isSecureContext', { value: true, configurable: true })
    const digestSpy = vi.fn(async () => new Uint8Array(32).fill(0xab).buffer)
    vi.stubGlobal('crypto', { subtle: { digest: digestSpy } })
    const sha = await computeChunkSha256(blob)
    expect(digestSpy).toHaveBeenCalledTimes(1)
    expect(sha).toBe('ab'.repeat(32))

    if (origSecure) Object.defineProperty(window, 'isSecureContext', origSecure)
  })

  it('uploadPackageChunked：支持断点续传跳过已传分片、瞬时 502 自动重试与异步 202 验签轮询', async () => {
    const file = new File(['abcdefghij'], 'jiuzhang-wdsp-update-full-1.23.0-amd64.tar.gz', {
      lastModified: 1700000000000,
    })
    // 预写入断点会话，模拟 chunk 0 已上传
    saveSavedChunkedSession({
      uploadId: 'up-resume-1',
      fingerprint: `${file.name}:${file.size}:${file.lastModified}`,
      fileName: file.name,
      fileSize: file.size,
      chunkSize: 5,
      totalChunks: 2,
      createdAtMs: Date.now(),
    })

    let pollCount = 0
    const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input)
      const method = init?.method ?? 'GET'
      if (method === 'GET' && url === '/api/v1/upgrades/packages/uploads/up-resume-1') {
        pollCount += 1
        if (pollCount === 1) {
          return jsonResponse(200, {
            code: 'SUCCESS',
            message: 'ok',
            data: {
              upload_id: 'up-resume-1',
              file_name: file.name,
              file_size: file.size,
              chunk_size: 5,
              total_chunks: 2,
              uploaded_chunks: [0],
              status: 'UPLOADING',
            },
          })
        }
        return jsonResponse(200, {
          code: 'SUCCESS',
          message: 'ok',
          data: {
            upload_id: 'up-resume-1',
            file_name: file.name,
            file_size: file.size,
            chunk_size: 5,
            total_chunks: 2,
            uploaded_chunks: [0, 1],
            status: 'COMPLETED',
            result: {
              package: {
                id: 'pkg-full-1',
                file_name: file.name,
                package_type: 'update-full',
                version_from: '*',
                version_to: '1.23.0',
                file_hash: 'f'.repeat(64),
                file_size: file.size,
                status: 'VERIFIED',
                uploaded_at: '2026-11-29T00:00:00Z',
              },
              execution: null,
              requires_confirmation: true,
            },
          },
        })
      }
      if (method === 'POST' && url === '/api/v1/upgrades/packages/uploads/up-resume-1/complete') {
        return jsonResponse(202, {
          code: 'SUCCESS',
          message: 'verifying',
          data: {
            upload_id: 'up-resume-1',
            file_name: file.name,
            file_size: file.size,
            chunk_size: 5,
            total_chunks: 2,
            uploaded_chunks: [0, 1],
            status: 'VERIFYING',
          },
        })
      }
      throw new Error(`unexpected fetch: ${method} ${url}`)
    })
    vi.stubGlobal('fetch', fetchMock)
    vi.stubGlobal('XMLHttpRequest', MockChunkXHR)

    // chunk 1 首次返回 502，重试后 200 成功
    let chunkAttempt = 0
    MockChunkXHR.handler = (xhr) => {
      chunkAttempt += 1
      queueMicrotask(() => {
        if (chunkAttempt === 1) {
          xhr.respond(502, null)
          return
        }
        xhr.upload.onprogress?.({ loaded: 5, total: 5, lengthComputable: true } as ProgressEvent)
        xhr.respond(200, { code: 'SUCCESS', message: 'ok', data: { index: 1 } })
      })
    }

    const phases: string[] = []
    const resp = await uploadPackageChunked(file, {
      chunkSize: 5,
      retryBaseDelayMs: 5,
      verifyPollIntervalMs: 5,
      onProgress: (p) => phases.push(p.phase),
    })

    // 只上传了 chunk 1（含 1 次 502 重试 = 2 次 XHR，未重复上传 chunk 0）
    expect(MockChunkXHR.calls.map((c) => c.path)).toEqual([
      '/api/v1/upgrades/packages/uploads/up-resume-1/chunks/1',
      '/api/v1/upgrades/packages/uploads/up-resume-1/chunks/1',
    ])
    expect(phases).toContain('uploading')
    expect(phases).toContain('verifying')
    expect(resp.package.id).toBe('pkg-full-1')
    expect(resp.requires_confirmation).toBe(true)
    expect(resp.execution).toBeNull()
    expect(loadSavedChunkedSession(file)).toBeNull()
  })

  it('uploadPackageChunked：AbortSignal 取消时触发 DELETE 清理会话并抛 UPLOAD_CANCELLED', async () => {
    clearSavedChunkedSession()
    const file = new File(['abcdefghij'], 'jiuzhang-wdsp-update-full-1.23.0-amd64.tar.gz')
    const deleteCalls: string[] = []
    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
        const url = String(input)
        const method = init?.method ?? 'GET'
        if (method === 'POST' && url === '/api/v1/upgrades/packages/uploads') {
          return jsonResponse(200, {
            code: 'SUCCESS',
            message: 'ok',
            data: {
              upload_id: 'up-cancel-1',
              file_name: file.name,
              file_size: file.size,
              chunk_size: 5,
              total_chunks: 2,
              uploaded_chunks: [],
              status: 'UPLOADING',
            },
          })
        }
        if (method === 'DELETE' && url === '/api/v1/upgrades/packages/uploads/up-cancel-1') {
          deleteCalls.push(url)
          return new Response(null, { status: 204 })
        }
        throw new Error(`unexpected fetch: ${method} ${url}`)
      }),
    )
    vi.stubGlobal('XMLHttpRequest', MockChunkXHR)

    const ctrl = new AbortController()
    MockChunkXHR.handler = () => {
      // 收到首个分片请求后立即触发用户取消
      queueMicrotask(() => ctrl.abort())
    }

    const err = await uploadPackageChunked(file, { chunkSize: 5, signal: ctrl.signal }).catch(
      (e: unknown) => e,
    )
    expect(err).toBeInstanceOf(ApiError)
    expect((err as ApiError).code).toBe('UPLOAD_CANCELLED')
    expect(deleteCalls).toEqual(['/api/v1/upgrades/packages/uploads/up-cancel-1'])
    expect(loadSavedChunkedSession(file)).toBeNull()
  })
})
