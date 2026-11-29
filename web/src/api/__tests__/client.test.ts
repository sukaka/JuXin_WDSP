import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import {
  ApiError,
  DEFAULT_CHUNK_UPLOAD_TIMEOUT_MS,
  buildUrl,
  request,
  upload,
  uploadBinaryWithProgress,
  setCsrfToken,
  setLicenseInvalidHandler,
  setSessionExpiredHandler,
} from '../client'

function jsonResponse(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  })
}

function stubFetch(handler: (input: RequestInfo | URL, init?: RequestInit) => Promise<Response>) {
  const fn = vi.fn(handler)
  vi.stubGlobal('fetch', fn)
  return fn
}

class MockXMLHttpRequest {
  static instances: MockXMLHttpRequest[] = []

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
  body?: FormData
  headers: Record<string, string> = {}
  responseHeaders: Record<string, string> = {}
  aborted = false

  constructor() {
    MockXMLHttpRequest.instances.push(this)
  }

  open(method: string, path: string) {
    this.method = method
    this.path = path
  }

  setRequestHeader(name: string, value: string) {
    this.headers[name] = value
  }

  getResponseHeader(name: string) {
    return this.responseHeaders[name.toLowerCase()] ?? this.responseHeaders[name] ?? null
  }

  abort() {
    this.aborted = true
    this.status = 0
    this.onabort?.()
  }

  send(body: FormData) {
    this.body = body
  }

  respond(status: number, body: unknown) {
    this.status = status
    this.responseText = JSON.stringify(body)
    this.onload?.()
  }
}

describe('api client', () => {
  beforeEach(() => {
    setCsrfToken(null)
    setSessionExpiredHandler(null)
    setLicenseInvalidHandler(null)
  })

  afterEach(() => {
    vi.unstubAllGlobals()
    setCsrfToken(null)
    setSessionExpiredHandler(null)
    setLicenseInvalidHandler(null)
  })

  it('成功响应解包 data 字段', async () => {
    stubFetch(() =>
      Promise.resolve(jsonResponse(200, { code: 'SUCCESS', message: 'ok', data: { a: 1 } })),
    )
    await expect(request<{ a: number }>('/test')).resolves.toEqual({ a: 1 })
  })

  it('POST 请求自动携带 X-CSRF-Token', async () => {
    setCsrfToken('csrf-abc')
    const fetchMock = stubFetch(() =>
      Promise.resolve(jsonResponse(200, { code: 'SUCCESS', message: 'ok', data: null })),
    )
    await request('/test', { method: 'POST', body: { x: 1 } })
    const init = fetchMock.mock.calls[0][1] as RequestInit
    expect((init.headers as Record<string, string>)['X-CSRF-Token']).toBe('csrf-abc')
  })

  it('GET 请求不携带 X-CSRF-Token', async () => {
    setCsrfToken('csrf-abc')
    const fetchMock = stubFetch(() =>
      Promise.resolve(jsonResponse(200, { code: 'SUCCESS', message: 'ok', data: null })),
    )
    await request('/test')
    const init = fetchMock.mock.calls[0][1] as RequestInit
    expect((init.headers as Record<string, string>)['X-CSRF-Token']).toBeUndefined()
  })

  it('401 触发会话失效回调并抛出 UNAUTHENTICATED', async () => {
    const onExpired = vi.fn()
    setSessionExpiredHandler(onExpired)
    stubFetch(() =>
      Promise.resolve(
        jsonResponse(401, { code: 'UNAUTHENTICATED', message: '未登录或会话已过期' }),
      ),
    )
    const err = await request('/test').catch((e: unknown) => e)
    expect(onExpired).toHaveBeenCalledTimes(1)
    expect(err).toBeInstanceOf(ApiError)
    expect((err as ApiError).code).toBe('UNAUTHENTICATED')
    expect((err as ApiError).status).toBe(401)
  })

  it('423 触发授权失效回调并抛出 LICENSE_INVALID（不触发会话失效回调）', async () => {
    const onLicenseInvalid = vi.fn()
    const onExpired = vi.fn()
    setLicenseInvalidHandler(onLicenseInvalid)
    setSessionExpiredHandler(onExpired)
    stubFetch(() =>
      Promise.resolve(
        jsonResponse(423, { code: 'LICENSE_INVALID', message: '授权无效，系统已锁定' }),
      ),
    )
    const err = await request('/test').catch((e: unknown) => e)
    expect(onLicenseInvalid).toHaveBeenCalledTimes(1)
    expect(onExpired).not.toHaveBeenCalled()
    expect(err).toBeInstanceOf(ApiError)
    expect((err as ApiError).code).toBe('LICENSE_INVALID')
    expect((err as ApiError).status).toBe(423)
  })

  it('403 抛出 PERMISSION_DENIED 并保留后端 message', async () => {
    stubFetch(() =>
      Promise.resolve(
        jsonResponse(403, { code: 'PERMISSION_DENIED', message: '无权限执行该操作' }),
      ),
    )
    const err = await request('/test').catch((e: unknown) => e)
    expect(err).toBeInstanceOf(ApiError)
    expect((err as ApiError).code).toBe('PERMISSION_DENIED')
    expect((err as ApiError).message).toBe('无权限执行该操作')
  })

  it('始终使用 credentials: include', async () => {
    const fetchMock = stubFetch(() =>
      Promise.resolve(jsonResponse(200, { code: 'SUCCESS', message: 'ok', data: null })),
    )
    await request('/test')
    const init = fetchMock.mock.calls[0][1] as RequestInit
    expect(init.credentials).toBe('include')
  })

  it('buildUrl 拼接查询参数并忽略空值', () => {
    expect(buildUrl('/users', { page: 1, username: 'admin', status: undefined, role_code: '' })).toBe(
      '/api/v1/users?page=1&username=admin',
    )
  })

  it('204 No Content（空 body 的 2xx）按成功处理，返回 null', async () => {
    stubFetch(() => Promise.resolve(new Response(null, { status: 204 })))
    await expect(request<null>('/test', { method: 'DELETE' })).resolves.toBeNull()
  })

  it('空 body 的非 2xx 仍按错误抛出（不静默吞错）', async () => {
    stubFetch(() => Promise.resolve(new Response(null, { status: 500 })))
    const err = await request('/test').catch((e: unknown) => e)
    expect(err).toBeInstanceOf(ApiError)
    expect((err as ApiError).status).toBe(500)
  })

  it('/auth/* 端点 401 不触发全局会话失效回调（登录密码错误等未登录态预期 401），仍按错误抛出', async () => {
    const onExpired = vi.fn()
    setSessionExpiredHandler(onExpired)
    stubFetch(() =>
      Promise.resolve(jsonResponse(401, { code: 'UNAUTHENTICATED', message: '用户名或密码错误' })),
    )
    const err = await request('/auth/login', { method: 'POST', body: {} }).catch((e: unknown) => e)
    expect(onExpired).not.toHaveBeenCalled()
    expect(err).toBeInstanceOf(ApiError)
    expect((err as ApiError).status).toBe(401)
    expect((err as ApiError).message).toBe('用户名或密码错误')
  })

  it('/auth/me 启动探测 401 不触发全局会话失效回调', async () => {
    const onExpired = vi.fn()
    setSessionExpiredHandler(onExpired)
    stubFetch(() =>
      Promise.resolve(jsonResponse(401, { code: 'UNAUTHENTICATED', message: '未登录或会话已过期' })),
    )
    await expect(request('/auth/me')).rejects.toBeInstanceOf(ApiError)
    expect(onExpired).not.toHaveBeenCalled()
  })

  it('请求携带 AbortSignal（默认超时挂起防护）', async () => {
    const fetchMock = stubFetch(() =>
      Promise.resolve(jsonResponse(200, { code: 'SUCCESS', message: 'ok', data: null })),
    )
    await request('/test')
    const init = fetchMock.mock.calls[0][1] as RequestInit
    expect(init.signal).toBeInstanceOf(AbortSignal)
  })

  it('fetch 超时拒绝映射为 ApiError(code=TIMEOUT)', async () => {
    stubFetch(() => Promise.reject(new DOMException('The operation timed out', 'TimeoutError')))
    const err = await request('/test').catch((e: unknown) => e)
    expect(err).toBeInstanceOf(ApiError)
    expect((err as ApiError).code).toBe('TIMEOUT')
  })

  it('网络异常仍映射为 ApiError(code=NETWORK_ERROR)', async () => {
    stubFetch(() => Promise.reject(new TypeError('fetch failed')))
    const err = await request('/test').catch((e: unknown) => e)
    expect(err).toBeInstanceOf(ApiError)
    expect((err as ApiError).code).toBe('NETWORK_ERROR')
  })

  it('响应体超过 10MiB 上限（无 Content-Length 声明）中断接收并抛 RESPONSE_TOO_LARGE', async () => {
    const big = 'x'.repeat(10 * 1024 * 1024 + 1)
    stubFetch(() => Promise.resolve(new Response(big, { status: 200 })))
    const err = await request('/test').catch((e: unknown) => e)
    expect(err).toBeInstanceOf(ApiError)
    expect((err as ApiError).code).toBe('RESPONSE_TOO_LARGE')
  })

  it('Content-Length 声明超过 10MiB 上限直接拒收（不读取 body）', async () => {
    stubFetch(() =>
      Promise.resolve(
        new Response('{}', {
          status: 200,
          headers: { 'Content-Length': String(10 * 1024 * 1024 + 1) },
        }),
      ),
    )
    const err = await request('/test').catch((e: unknown) => e)
    expect(err).toBeInstanceOf(ApiError)
    expect((err as ApiError).code).toBe('RESPONSE_TOO_LARGE')
  })

  it('upload 携带 AbortSignal 与 CSRF 头，解包信封 data', async () => {
    setCsrfToken('csrf-up')
    const fetchMock = stubFetch(() =>
      Promise.resolve(jsonResponse(200, { code: 'SUCCESS', message: 'ok', data: { id: 'p1' } })),
    )
    const form = new FormData()
    form.append('file', new Blob(['x']), 'x.bin')
    await expect(upload<{ id: string }>('/upgrades/packages/upload', form)).resolves.toEqual({
      id: 'p1',
    })
    const init = fetchMock.mock.calls[0][1] as RequestInit
    expect(init.signal).toBeInstanceOf(AbortSignal)
    expect((init.headers as Record<string, string>)['X-CSRF-Token']).toBe('csrf-up')
  })

  it('upload 超时映射为 ApiError(code=TIMEOUT)', async () => {
    stubFetch(() => Promise.reject(new DOMException('The operation timed out', 'TimeoutError')))
    const err = await upload('/upgrades/packages/upload', new FormData()).catch((e: unknown) => e)
    expect(err).toBeInstanceOf(ApiError)
    expect((err as ApiError).code).toBe('TIMEOUT')
  })

  it('upload 传 onProgress 时使用 XHR 返回真实进度并保留 CSRF 与 cookie', async () => {
    setCsrfToken('csrf-xhr')
    MockXMLHttpRequest.instances = []
    vi.stubGlobal('XMLHttpRequest', MockXMLHttpRequest)
    const onProgress = vi.fn()
    const form = new FormData()
    form.append('file', new Blob(['x']), 'x.tar.gz')
    const pending = upload<{ id: string }>('/upgrades/packages/upload', form, {
      timeoutMs: 1234,
      onProgress,
    })
    const xhr = MockXMLHttpRequest.instances[0]
    expect(xhr.method).toBe('POST')
    expect(xhr.path).toBe('/api/v1/upgrades/packages/upload')
    expect(xhr.withCredentials).toBe(true)
    expect(xhr.timeout).toBe(1234)
    expect(xhr.headers['X-CSRF-Token']).toBe('csrf-xhr')
    expect(xhr.body).toBe(form)

    xhr.upload.onprogress?.({ loaded: 50, total: 100, lengthComputable: true } as ProgressEvent)
    expect(onProgress).toHaveBeenCalledWith({ loaded: 50, total: 100, lengthComputable: true })
    xhr.respond(200, { code: 'SUCCESS', message: 'ok', data: { id: 'p1' } })
    await expect(pending).resolves.toEqual({ id: 'p1' })
  })

  it('XHR 上传超时与 502 均映射为明确的 ApiError', async () => {
    MockXMLHttpRequest.instances = []
    vi.stubGlobal('XMLHttpRequest', MockXMLHttpRequest)
    const timedOut = upload('/upgrades/packages/upload', new FormData(), { onProgress: vi.fn() })
    MockXMLHttpRequest.instances[0].ontimeout?.()
    const timeoutError = await timedOut.catch((e: unknown) => e)
    expect(timeoutError).toBeInstanceOf(ApiError)
    expect((timeoutError as ApiError).code).toBe('TIMEOUT')

    const badGateway = upload('/upgrades/packages/upload', new FormData(), { onProgress: vi.fn() })
    MockXMLHttpRequest.instances[1].respond(502, '<html>Bad Gateway</html>')
    const gatewayError = await badGateway.catch((e: unknown) => e)
    expect(gatewayError).toBeInstanceOf(ApiError)
    expect((gatewayError as ApiError).status).toBe(502)
    expect((gatewayError as ApiError).message).toBe('请求失败（HTTP 502）')
  })

  it('公开/探测认证端点 401 不触发全局会话失效回调，已认证 /auth/* 端点 401 必须触发', async () => {
    const onExpired = vi.fn()
    setSessionExpiredHandler(onExpired)
    stubFetch(() =>
      Promise.resolve(jsonResponse(401, { code: 'UNAUTHENTICATED', message: '未登录或会话已过期' })),
    )
    for (const pubPath of ['/auth/login', '/auth/me', '/auth/logout', '/auth/captcha', '/auth/totp-verify']) {
      await expect(request(pubPath)).rejects.toBeInstanceOf(ApiError)
    }
    expect(onExpired).not.toHaveBeenCalled()

    await expect(request('/auth/password', { method: 'POST', body: {} })).rejects.toBeInstanceOf(ApiError)
    expect(onExpired).toHaveBeenCalledTimes(1)

    await expect(request('/auth/totp/setup', { method: 'POST' })).rejects.toBeInstanceOf(ApiError)
    expect(onExpired).toHaveBeenCalledTimes(2)
  })

  it('XHR 上传响应体在 onprogress / Content-Length 超限时立即 abort 并抛 RESPONSE_TOO_LARGE', async () => {
    MockXMLHttpRequest.instances = []
    vi.stubGlobal('XMLHttpRequest', MockXMLHttpRequest)

    // 场景1：无 Content-Length 但 onprogress 已加载字节数超过 10MiB
    const p1 = upload('/upgrades/packages/upload', new FormData(), { onProgress: vi.fn() })
    const xhr1 = MockXMLHttpRequest.instances[0]
    xhr1.status = 200
    xhr1.onprogress?.({ loaded: 10 * 1024 * 1024 + 1, total: 0, lengthComputable: false } as ProgressEvent)
    const err1 = await p1.catch((e: unknown) => e)
    expect(xhr1.aborted).toBe(true)
    expect(err1).toBeInstanceOf(ApiError)
    expect((err1 as ApiError).code).toBe('RESPONSE_TOO_LARGE')
    expect((err1 as ApiError).status).toBe(200)

    // 场景2：Content-Length 超过 10MiB，在收到响应头/首次进度时即刻 abort
    const p2 = upload('/upgrades/packages/upload', new FormData(), { onProgress: vi.fn() })
    const xhr2 = MockXMLHttpRequest.instances[1]
    xhr2.status = 200
    xhr2.readyState = 2
    xhr2.responseHeaders['content-length'] = String(10 * 1024 * 1024 + 100)
    xhr2.onreadystatechange?.()
    const err2 = await p2.catch((e: unknown) => e)
    expect(xhr2.aborted).toBe(true)
    expect(err2).toBeInstanceOf(ApiError)
    expect((err2 as ApiError).code).toBe('RESPONSE_TOO_LARGE')
    expect((err2 as ApiError).status).toBe(200)
  })

  it('upload 传入 AbortSignal 取消时立即中止 XHR 并抛 UPLOAD_CANCELLED', async () => {
    MockXMLHttpRequest.instances = []
    vi.stubGlobal('XMLHttpRequest', MockXMLHttpRequest)
    const controller = new AbortController()
    const pending = upload('/upgrades/packages/upload', new FormData(), {
      onProgress: vi.fn(),
      signal: controller.signal,
    })
    const xhr = MockXMLHttpRequest.instances[0]
    expect(xhr.aborted).toBe(false)
    controller.abort()
    expect(xhr.aborted).toBe(true)
    const err = await pending.catch((e: unknown) => e)
    expect(err).toBeInstanceOf(ApiError)
    expect((err as ApiError).code).toBe('UPLOAD_CANCELLED')

    // 预取消信号直接拒绝且不创建 XHR
    const preAborted = new AbortController()
    preAborted.abort()
    const countBefore = MockXMLHttpRequest.instances.length
    const err2 = await upload('/upgrades/packages/upload', new FormData(), {
      onProgress: vi.fn(),
      signal: preAborted.signal,
    }).catch((e: unknown) => e)
    expect(MockXMLHttpRequest.instances.length).toBe(countBefore)
    expect((err2 as ApiError).code).toBe('UPLOAD_CANCELLED')
  })

  it('uploadBinaryWithProgress 使用 PUT octet-stream、120s 超时、CSRF 与 X-Chunk-SHA256 头并支持取消与 204', async () => {
    setCsrfToken('csrf-bin')
    MockXMLHttpRequest.instances = []
    vi.stubGlobal('XMLHttpRequest', MockXMLHttpRequest)
    const onProgress = vi.fn()
    const chunk = new Blob(['chunk-data'])
    const pending = uploadBinaryWithProgress<null>('/upgrades/packages/uploads/u1/chunks/0', chunk, {
      headers: { 'X-Chunk-SHA256': 'a'.repeat(64) },
      onProgress,
    })
    const xhr = MockXMLHttpRequest.instances[0]
    expect(xhr.method).toBe('PUT')
    expect(xhr.path).toBe('/api/v1/upgrades/packages/uploads/u1/chunks/0')
    expect(xhr.timeout).toBe(DEFAULT_CHUNK_UPLOAD_TIMEOUT_MS)
    expect(xhr.withCredentials).toBe(true)
    expect(xhr.headers['Content-Type']).toBe('application/octet-stream')
    expect(xhr.headers['X-CSRF-Token']).toBe('csrf-bin')
    expect(xhr.headers['X-Chunk-SHA256']).toBe('a'.repeat(64))

    xhr.upload.onprogress?.({ loaded: 5, total: 10, lengthComputable: true } as ProgressEvent)
    expect(onProgress).toHaveBeenCalledWith({ loaded: 5, total: 10, lengthComputable: true })
    xhr.status = 204
    xhr.responseText = ''
    xhr.onload?.()
    await expect(pending).resolves.toBeNull()

    // 取消二进制分片上传
    const ctrl = new AbortController()
    const pending2 = uploadBinaryWithProgress('/upgrades/packages/uploads/u1/chunks/1', chunk, {
      signal: ctrl.signal,
    })
    ctrl.abort()
    const cancelErr = await pending2.catch((e: unknown) => e)
    expect(MockXMLHttpRequest.instances[1].aborted).toBe(true)
    expect((cancelErr as ApiError).code).toBe('UPLOAD_CANCELLED')
  })
})
