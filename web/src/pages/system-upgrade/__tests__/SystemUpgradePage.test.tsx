import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { act, fireEvent, render, screen, waitFor } from '@testing-library/react'
import { App as AntdApp } from 'antd'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import dayjs from 'dayjs'
import SystemUpgradePage, { type SystemUpgradePageProps } from '../SystemUpgradePage'
import { defaultProbeFrontendReady, resolveFullUpgradeStepIndex } from '../upgradeProgressState'
import { useAuthStore } from '../../../stores/auth'
import { ApiError, type BinaryUploadOptions, type UploadProgress } from '../../../api/client'
import { formatDateTime } from '../../../utils/format'
import type { CurrentUser } from '../../../types'

// 在 client 层打桩：保留 upgradesApi.uploadPackage 真实的 FormData 组装逻辑，直接断言最终请求体
vi.mock('../../../api/client', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../../../api/client')>()
  return { ...actual, request: vi.fn(), upload: vi.fn(), uploadBinaryWithProgress: vi.fn() }
})

import { request, upload, uploadBinaryWithProgress } from '../../../api/client'

const requestMock = vi.mocked(
  request as unknown as (
    path: string,
    options?: { method?: string; body?: unknown; signal?: AbortSignal },
  ) => Promise<unknown>,
)
const uploadMock = vi.mocked(
  upload as unknown as (
    path: string,
    form: FormData,
    options?: { onProgress?: (progress: UploadProgress) => void; signal?: AbortSignal },
  ) => Promise<unknown>,
)
const uploadBinaryMock = vi.mocked(
  uploadBinaryWithProgress as unknown as (
    path: string,
    body: Blob | ArrayBuffer,
    options?: BinaryUploadOptions,
  ) => Promise<unknown>,
)

function makeUser(permissions: string[]): CurrentUser {
  return {
    id: 'u1',
    username: 'ops',
    display_name: '系统管理员',
    status: 'ACTIVE',
    roles: [{ code: 'SYSTEM_ADMIN', name: '系统管理员' }],
    permissions,
    must_change_password: false,
  }
}

function uploadedPackage() {
  return {
    id: 'pkg-1',
    file_name: 'jiuzhang-wdsp-offline-2.6.0-amd64.tar.gz',
    version_from: '2.5.5',
    version_to: '2.6.0',
    file_size: 1024,
    file_hash: 'a'.repeat(64),
    status: 'VERIFIED',
    uploaded_at: '2026-09-14T00:00:00Z',
  }
}

function startedExecution() {
  return {
    id: 'job-1',
    package_id: 'pkg-1',
    status: 'PRECHECK',
    requested_at: '2026-09-14T00:00:00Z',
    scheduled_at: null,
    started_at: null,
    finished_at: null,
  }
}

function renderPage(props?: SystemUpgradePageProps) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  return render(
    <QueryClientProvider client={qc}>
      <AntdApp>
        <SystemUpgradePage
          onReloadAfterUpgrade={props?.onReloadAfterUpgrade ?? vi.fn()}
          upgradePollIntervalMs={props?.upgradePollIntervalMs ?? 30}
          upgradeSuccessRedirectDelayMs={props?.upgradeSuccessRedirectDelayMs ?? 30}
          probeFrontendReady={props?.probeFrontendReady ?? (() => Promise.resolve(true))}
          frontendProbeIntervalMs={props?.frontendProbeIntervalMs ?? 20}
          frontendProbeMaxAttempts={props?.frontendProbeMaxAttempts ?? 5}
        />
      </AntdApp>
    </QueryClientProvider>,
  )
}

/** 全量并行跑时机器负载高，关键异步等待在全局 10s 基础上再放宽 */
const SLOW = { timeout: 30000 }

/** 打开上传弹窗并返回升级包文件输入框（accept=".tar.gz"） */
async function openUploadModal() {
  fireEvent.click(screen.getByRole('button', { name: /上传升级包/ }))
  await screen.findByText('点击或拖拽升级包文件到此区域', undefined, SLOW)
  const pkgInput = document.querySelector<HTMLInputElement>('input[type="file"][accept=".tar.gz"]')
  expect(pkgInput).toBeTruthy()
  return pkgInput as HTMLInputElement
}

function okButton() {
  return screen.getByRole('button', { name: /确认上传/ })
}

function selectPackageFile(input: HTMLInputElement) {
  const file = new File(['pkg-bytes'], 'jiuzhang-wdsp-offline-2.6.0-amd64.tar.gz')
  fireEvent.change(input, { target: { files: [file] } })
  return file
}

/** 选择「定时更新」时机并等待 DatePicker 出现 */
async function chooseScheduledTiming() {
  fireEvent.click(screen.getByLabelText('定时更新'))
  await screen.findByPlaceholderText('选择升级开始时间', undefined, SLOW)
}

/**
 * 在定时 DatePicker 面板点「此刻」提交一个有效时间并关闭面板
 * （focus + mouseDown 容器 + click 输入框组合为 antd 6 下可靠打开面板的方式，与 ApiScanPage 用例一致）
 */
async function pickTimeViaNowButton() {
  const pickerInput = screen.getByPlaceholderText('选择升级开始时间')
  const picker = pickerInput.closest('.ant-picker') as HTMLElement
  expect(picker).toBeTruthy()
  fireEvent.focus(pickerInput)
  fireEvent.mouseDown(picker)
  fireEvent.click(pickerInput)
  const nowBtn = await waitFor(() => {
    const el = document.querySelector('.ant-picker-now-btn')
    expect(el).toBeTruthy()
    return el as HTMLElement
  }, SLOW)
  fireEvent.click(nowBtn)
}

describe('SystemUpgradePage 升级包上传（单文件 + 自动识别版本 + 自动升级）', () => {
  beforeEach(() => {
    window.sessionStorage.clear()
    requestMock.mockImplementation(async (path, options) => {
      const method = options?.method ?? 'GET'
      if (method === 'GET' && path === '/upgrades') {
        return { items: [], page: 1, page_size: 20, total: 0 }
      }
      if (method === 'GET' && path === '/upgrade-packages') {
        return { items: [], page: 1, page_size: 50, total: 0 }
      }
      if (method === 'GET' && path === '/upgrades/nodes') {
        return { items: [], current_version: '1.12.0', split_brain: false, cluster_ready: false }
      }
      if (method === 'GET' && path === '/upgrades/job-1') {
        return {
          job: startedExecution(),
          server_status: { ready: false, current_version: '2.5.5', health_ok: true },
        }
      }
      throw new ApiError(`未打桩的请求：${method} ${path}`, 'MOCK_MISS', 500)
    })
    uploadMock.mockResolvedValue({ package: uploadedPackage(), execution: startedExecution() })
    useAuthStore.setState({
      user: makeUser(['upgrades.execute', 'upgrades.precheck', 'upgrades.rollback']),
      csrfToken: null,
      initialized: true,
    })
  })

  afterEach(() => {
    window.sessionStorage.clear()
    vi.clearAllMocks()
    useAuthStore.getState().reset()
  })

  it('只选文件即可提交：FormData 仅含 file，不含 signature/version 字段', async () => {
    renderPage()
    const pkgInput = await openUploadModal()

    // 旧交互已移除：签名文件选择区、旧/新版本输入框
    expect(document.querySelector('input[type="file"][accept=".sig"]')).toBeNull()
    expect(screen.queryByPlaceholderText('如：2.5.5')).toBeNull()
    expect(screen.queryByPlaceholderText('如：2.6.0')).toBeNull()

    // 未选文件时上传按钮不可用
    expect(okButton()).toBeDisabled()

    const file = selectPackageFile(pkgInput)
    await waitFor(() => expect(okButton()).toBeEnabled(), SLOW)
    fireEvent.click(okButton())

    await waitFor(() => expect(uploadMock).toHaveBeenCalledTimes(1), SLOW)
    const [path, form] = uploadMock.mock.calls[0]
    expect(path).toBe('/upgrades/packages/upload')
    expect(Array.from(form.keys())).toEqual(['file'])
    expect(form.get('signature')).toBeNull()
    expect(form.get('version_from')).toBeNull()
    expect(form.get('version_to')).toBeNull()
    expect(form.get('manifest')).toBeNull()
    expect((form.get('file') as File).name).toBe(file.name)
  })

  it('上传入口明确升级仅可从本页面发起，并展示升级包命名示例', async () => {
    renderPage()
    await openUploadModal()

    expect(screen.getByText(/升级仅可通过本页面发起/)).toBeInTheDocument()
    expect(screen.getByText(/jiuzhang-wdsp-upgrade-1\.3\.0-amd64\.tar\.gz/)).toBeInTheDocument()
  })

  it('成功响应带 execution：立即切换至「系统正在升级」页面并持续向后端探测状态', async () => {
    renderPage()
    const pkgInput = await openUploadModal()

    selectPackageFile(pkgInput)
    await waitFor(() => expect(okButton()).toBeEnabled(), SLOW)
    fireEvent.click(okButton())

    expect(await screen.findByTestId('upgrade-progress-screen', undefined, SLOW)).toBeInTheDocument()
    expect(screen.getByText('系统正在升级，请稍候…')).toBeInTheDocument()
    expect(screen.getByText('V2.5.5 → V2.6.0')).toBeInTheDocument()
    // 进入升级中视图后主动调用 GET /upgrades/job-1 探测后端状态
    await waitFor(
      () => expect(requestMock.mock.calls.some(([p]) => p === '/upgrades/job-1')).toBe(true),
      SLOW,
    )
  })

  it('execution 为 null 且带 warning：黄色警告展示未自动开始的原因', async () => {
    uploadMock.mockResolvedValue({
      package: uploadedPackage(),
      execution: null,
      warning: '已有执行中的升级任务，完成后可手动执行',
    })
    renderPage()
    const pkgInput = await openUploadModal()
    selectPackageFile(pkgInput)
    await waitFor(() => expect(okButton()).toBeEnabled(), SLOW)
    fireEvent.click(okButton())

    expect(await screen.findByText('检测到的版本：从 2.5.5 → 2.6.0', undefined, SLOW)).toBeInTheDocument()
    expect(await screen.findByText('已有执行中的升级任务，完成后可手动执行', undefined, SLOW)).toBeInTheDocument()
    expect(document.querySelector('.ant-alert-warning')).toBeTruthy()
  })

  it('上传失败：展示服务端错误 message（如验签失败），弹窗保持打开', async () => {
    uploadMock.mockRejectedValue(new ApiError('升级包签名校验失败', 'SIGNATURE_VERIFY_FAILED', 400))
    renderPage()
    const pkgInput = await openUploadModal()
    selectPackageFile(pkgInput)
    await waitFor(() => expect(okButton()).toBeEnabled(), SLOW)
    fireEvent.click(okButton())

    expect(await screen.findByText('升级包签名校验失败', undefined, SLOW)).toBeInTheDocument()
    expect(screen.getByText('点击或拖拽升级包文件到此区域')).toBeInTheDocument()
  })

  it('上传中显示真实字节与百分比，100% 后提示等待验签而非升级成功', async () => {
    let reportProgress: ((progress: UploadProgress) => void) | undefined
    let resolveUpload: ((value: unknown) => void) | undefined
    uploadMock.mockImplementation((_path, _form, options) => {
      reportProgress = options?.onProgress
      return new Promise((resolve) => {
        resolveUpload = resolve
      })
    })
    renderPage()
    const pkgInput = await openUploadModal()
    selectPackageFile(pkgInput)
    await waitFor(() => expect(okButton()).toBeEnabled(), SLOW)
    fireEvent.click(okButton())

    await waitFor(() => expect(reportProgress).toBeDefined(), SLOW)
    act(() => reportProgress?.({ loaded: 50, total: 100, lengthComputable: true }))
    expect(await screen.findByText('50%', undefined, SLOW)).toBeInTheDocument()
    expect(screen.getByText('正在上传：50 B / 100 B')).toBeInTheDocument()

    act(() => reportProgress?.({ loaded: 100, total: 100, lengthComputable: true }))
    expect(await screen.findByText('100%', undefined, SLOW)).toBeInTheDocument()
    expect(screen.getByText('升级包已上传，正在等待服务端验签并创建升级任务…')).toBeInTheDocument()
    expect(screen.queryByText('已开始自动升级，可在下方列表查看进度')).toBeNull()
    expect(okButton()).toBeDisabled()

    act(() => resolveUpload?.({ package: uploadedPackage(), execution: startedExecution() }))
    expect(await screen.findByTestId('upgrade-progress-screen', undefined, SLOW)).toBeInTheDocument()
    expect(screen.getByText('系统正在升级，请稍候…')).toBeInTheDocument()
  })

  it('非 .tar.gz 文件：拒绝选择并提示，不发起上传', async () => {
    renderPage()
    const pkgInput = await openUploadModal()

    fireEvent.change(pkgInput, { target: { files: [new File(['pkg-bytes'], 'pkg.zip')] } })

    expect(await screen.findByText('仅支持 .tar.gz 格式的升级包', undefined, SLOW)).toBeInTheDocument()
    expect(okButton()).toBeDisabled()
    fireEvent.click(okButton())
    expect(uploadMock).not.toHaveBeenCalled()
  })
})

/** 打桩 GET 列表请求；execution 任务清单可自定义 */
function stubListRequests(
  jobs: Record<string, unknown>[],
  packages: Record<string, unknown>[] = [],
) {
  requestMock.mockImplementation(async (path, options) => {
    const method = options?.method ?? 'GET'
    if (method === 'GET' && path === '/upgrades') {
      return { items: jobs, page: 1, page_size: 20, total: jobs.length }
    }
    if (method === 'GET' && path === '/upgrade-packages') {
      return { items: packages, page: 1, page_size: 50, total: packages.length }
    }
    if (method === 'GET' && path === '/upgrades/nodes') {
      return { items: [], current_version: '1.12.0', split_brain: false, cluster_ready: false }
    }
    if (method === 'GET' && path.startsWith('/upgrades/')) {
      const id = path.slice('/upgrades/'.length)
      const matched = jobs.find((j) => j.id === id) ?? { ...startedExecution(), id }
      return {
        job: matched,
        server_status: { ready: matched.status === 'SUCCESS', current_version: '1.12.0', health_ok: true },
      }
    }
    if (method === 'POST' && path === '/upgrades/job-sched-1/cancel') {
      return { job: { ...scheduledJob(), status: 'CANCELLED' } }
    }
    if (method === 'POST' && path === '/upgrades/job-success-1/rollback') {
      return { job: { id: 'job-success-1', package_id: 'pkg-1', status: 'ROLLING_BACK', requested_at: '2026-09-14T00:00:00Z' } }
    }
    throw new ApiError(`未打桩的请求：${method} ${path}`, 'MOCK_MISS', 500)
  })
}

function scheduledJob() {
  return {
    id: 'job-sched-1',
    package_id: 'pkg-1',
    status: 'SCHEDULED',
    scheduled_at: '2026-09-15T02:00:00Z',
    requested_at: '2026-09-14T00:00:00Z',
  }
}

describe('SystemUpgradePage 定时更新（scheduled_at + SCHEDULED 任务取消）', () => {
  beforeEach(() => {
    window.sessionStorage.clear()
    stubListRequests([])
    uploadMock.mockResolvedValue({ package: uploadedPackage(), execution: startedExecution() })
    useAuthStore.setState({
      user: makeUser(['upgrades.execute', 'upgrades.precheck', 'upgrades.rollback']),
      csrfToken: null,
      initialized: true,
    })
  })

  afterEach(() => {
    window.sessionStorage.clear()
    vi.clearAllMocks()
    useAuthStore.getState().reset()
  })

  it('定时更新但未选择时间：提示「请选择升级开始时间」且不提交', async () => {
    renderPage()
    const pkgInput = await openUploadModal()
    selectPackageFile(pkgInput)
    await waitFor(() => expect(okButton()).toBeEnabled(), SLOW)
    await chooseScheduledTiming()

    fireEvent.click(okButton())

    expect(await screen.findByText('请选择升级开始时间', undefined, SLOW)).toBeInTheDocument()
    expect(uploadMock).not.toHaveBeenCalled()
    // 弹窗保持打开
    expect(screen.getByText('点击或拖拽升级包文件到此区域')).toBeInTheDocument()
  })

  it('定时更新并选择时间：FormData 追加 scheduled_at（RFC3339 带时区 ISO 串）', async () => {
    renderPage()
    const pkgInput = await openUploadModal()
    const file = selectPackageFile(pkgInput)
    await waitFor(() => expect(okButton()).toBeEnabled(), SLOW)
    await chooseScheduledTiming()
    await pickTimeViaNowButton()

    fireEvent.click(okButton())

    await waitFor(() => expect(uploadMock).toHaveBeenCalledTimes(1), SLOW)
    const [path, form] = uploadMock.mock.calls[0]
    expect(path).toBe('/upgrades/packages/upload')
    expect(Array.from(form.keys())).toEqual(['file', 'scheduled_at'])
    expect((form.get('file') as File).name).toBe(file.name)
    const scheduledAt = form.get('scheduled_at')
    expect(typeof scheduledAt).toBe('string')
    expect(String(scheduledAt)).toMatch(/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/)
    expect(dayjs(String(scheduledAt)).isValid()).toBe(true)
  })

  it('execution.status=SCHEDULED：蓝色 info 提示已创建定时升级，含本地化计划时间', async () => {
    uploadMock.mockResolvedValue({
      package: uploadedPackage(),
      execution: { ...startedExecution(), status: 'SCHEDULED', scheduled_at: '2026-09-15T02:00:00Z' },
    })
    renderPage()
    const pkgInput = await openUploadModal()
    selectPackageFile(pkgInput)
    await waitFor(() => expect(okButton()).toBeEnabled(), SLOW)
    await chooseScheduledTiming()
    await pickTimeViaNowButton()
    fireEvent.click(okButton())

    expect(
      await screen.findByText('已创建定时升级：检测版本 2.5.5 → 2.6.0', undefined, SLOW),
    ).toBeInTheDocument()
    expect(
      screen.getByText(`将于 ${formatDateTime('2026-09-15T02:00:00Z')} 自动开始；开始升级前会自动创建全量备份`),
    ).toBeInTheDocument()
    expect(document.querySelector('.ant-alert-info')).toBeTruthy()
    // 立即升级的成功提示不出现
    expect(screen.queryByText('已开始自动升级，可在下方列表查看进度')).toBeNull()
  })

  it('列表 SCHEDULED 行：蓝色「定时中」标签、本地化计划时间与取消按钮，确认后调用取消接口并刷新列表', async () => {
    stubListRequests([scheduledJob()])
    renderPage()

    expect(await screen.findByText('定时中', undefined, SLOW)).toBeInTheDocument()
    expect(screen.getByText(formatDateTime('2026-09-15T02:00:00Z'))).toBeInTheDocument()

    const listCallsBefore = requestMock.mock.calls.filter(([p]) => p === '/upgrades').length
    fireEvent.click(screen.getByRole('button', { name: '取消' }))
    // Popconfirm 确认（autoInsertSpace 下「确 定」带空格，正则兼容）
    fireEvent.click(await screen.findByRole('button', { name: /确\s*定/ }, SLOW))

    await waitFor(
      () =>
        expect(
          requestMock.mock.calls.some(
            ([p, o]) => p === '/upgrades/job-sched-1/cancel' && (o?.method ?? 'GET') === 'POST',
          ),
        ).toBe(true),
      SLOW,
    )
    // 取消成功后失效并重新拉取执行列表
    await waitFor(
      () => expect(requestMock.mock.calls.filter(([p]) => p === '/upgrades').length).toBeGreaterThan(listCallsBefore),
      SLOW,
    )
  })

  it('PENDING 活动任务进入页面时自动切入「系统正在升级」视图且不展示取消按钮', async () => {
    stubListRequests([{ ...startedExecution(), id: 'job-pending-1', status: 'PENDING' }])
    renderPage()

    expect(await screen.findByTestId('upgrade-progress-screen', undefined, SLOW)).toBeInTheDocument()
    expect(screen.getAllByText('排队中').length).toBeGreaterThan(0)
    expect(screen.queryByRole('button', { name: '取消' })).toBeNull()
  })

  it('预检竞态防护：切换升级包后，旧包在途预检晚到不得覆盖新包或启用执行按钮', async () => {
    const pkgA = { ...uploadedPackage(), id: 'pkg-a', file_name: 'pkg-a.tar.gz', version_to: '2.6.0' }
    const pkgB = { ...uploadedPackage(), id: 'pkg-b', file_name: 'pkg-b.tar.gz', version_to: '2.7.0' }
    let resolvePrecheckA: ((value: unknown) => void) | undefined

    requestMock.mockImplementation((path, options) => {
      const method = options?.method ?? 'GET'
      if (method === 'GET' && path === '/upgrades') {
        return Promise.resolve({ items: [], page: 1, page_size: 20, total: 0 })
      }
      if (method === 'GET' && path === '/upgrade-packages') {
        return Promise.resolve({ items: [pkgA, pkgB], page: 1, page_size: 50, total: 2 })
      }
      if (method === 'GET' && path === '/upgrades/nodes') {
        return Promise.resolve({
          items: [],
          current_version: '1.12.0',
          split_brain: false,
          cluster_ready: false,
        })
      }
      if (method === 'POST' && path === '/upgrades/precheck') {
        return new Promise((resolve) => {
          resolvePrecheckA = resolve
        })
      }
      return Promise.reject(new ApiError(`未打桩的请求：${method} ${path}`, 'MOCK_MISS', 500))
    })

    renderPage()
    const select = await screen.findByRole('combobox', undefined, SLOW)

    // 选择 pkg-a 并触发预检（请求挂起）
    fireEvent.mouseDown(select)
    fireEvent.click(await screen.findByText(/pkg-a\.tar\.gz/, undefined, SLOW))
    const precheckBtn = screen.getByRole('button', { name: /执行预检/ })
    const executeBtn = screen.getByRole('button', { name: /执行升级/ })
    expect(executeBtn).toBeDisabled()
    fireEvent.click(precheckBtn)
    await waitFor(() => expect(resolvePrecheckA).toBeDefined(), SLOW)

    // 预检返回前切换为 pkg-b
    fireEvent.mouseDown(select)
    fireEvent.click(await screen.findByText(/pkg-b\.tar\.gz/, undefined, SLOW))

    // 旧包 pkg-a 的预检结果延迟返回 PASS（后端 PrecheckRawResp 原始载荷）
    act(() => {
      resolvePrecheckA?.({
        passed: true,
        precheck: [{ name: 'disk_space', result: 'PASS', message: 'ok' }],
      })
    })

    // 执行升级按钮必须继续保持禁用，且不得渲染 pkg-a 的预检结果
    await waitFor(() => {
      expect(screen.getByRole('button', { name: /执行升级/ })).toBeDisabled()
    }, SLOW)
    expect(screen.queryByText(/预检结果：通过/)).toBeNull()
    expect(screen.queryByText('磁盘空间检查')).toBeNull()
  })

  it('预检列表将后端英文检查项编码映射为中文名称展示', async () => {
    const pkg = uploadedPackage()
    requestMock.mockImplementation(async (path, options) => {
      const method = options?.method ?? 'GET'
      if (method === 'GET' && path === '/upgrades') {
        return { items: [], page: 1, page_size: 20, total: 0 }
      }
      if (method === 'GET' && path === '/upgrade-packages') {
        return { items: [pkg], page: 1, page_size: 50, total: 1 }
      }
      if (method === 'GET' && path === '/upgrades/nodes') {
        return { items: [], current_version: '1.12.0', split_brain: false, cluster_ready: false }
      }
      if (method === 'POST' && path === '/upgrades/precheck') {
        return {
          passed: true,
          precheck: [
            { name: 'version_match', result: 'PASS', critical: true, message: '版本兼容' },
            { name: 'disk_space', result: 'PASS', critical: true, message: '剩余空间充足' },
            { name: 'postgres_reachable', result: 'PASS', critical: true, message: '连接正常' },
            { name: 'valkey_reachable', result: 'PASS', critical: true, message: '连接正常' },
            { name: 'package_artifact', result: 'PASS', critical: true, message: '签名校验通过' },
          ],
        }
      }
      throw new ApiError(`未打桩的请求：${method} ${path}`, 'MOCK_MISS', 500)
    })

    renderPage()
    const select = await screen.findByRole('combobox', undefined, SLOW)
    fireEvent.mouseDown(select)
    fireEvent.click(await screen.findByText(/jiuzhang-wdsp-offline-2\.6\.0-amd64\.tar\.gz/, undefined, SLOW))
    fireEvent.click(screen.getByRole('button', { name: /执行预检/ }))

    expect(await screen.findByText('版本兼容性检查', undefined, SLOW)).toBeInTheDocument()
    expect(screen.getByText('磁盘空间检查')).toBeInTheDocument()
    expect(screen.getByText('数据库连接检查')).toBeInTheDocument()
    expect(screen.getByText('缓存服务连接检查')).toBeInTheDocument()
    expect(screen.getByText('升级包产物校验')).toBeInTheDocument()
    expect(screen.queryByText('version_match')).not.toBeInTheDocument()
    expect(screen.queryByText('postgres_reachable')).not.toBeInTheDocument()
  })

  it('升级任务列表：展示 requested_at，通过 package_id 关联版本并在缺失时回退为 "-"，移除不存在的进度/当前步骤列', async () => {
    stubListRequests(
      [
        {
          id: 'job-success-1',
          package_id: 'pkg-1',
          status: 'SUCCESS',
          requested_at: '2026-09-14T01:00:00Z',
          scheduled_at: null,
          started_at: '2026-09-14T01:00:05Z',
          finished_at: '2026-09-14T01:05:00Z',
        },
        {
          id: 'job-missing-pkg',
          package_id: null,
          status: 'FAILED',
          requested_at: '2026-09-13T01:00:00Z',
          scheduled_at: null,
          started_at: null,
          finished_at: null,
          failure_message: '预检失败',
        },
      ],
      [uploadedPackage()],
    )
    renderPage()

    expect(await screen.findByText('2.5.5 → 2.6.0', undefined, SLOW)).toBeInTheDocument()
    expect(screen.getByText(formatDateTime('2026-09-14T01:00:00Z'))).toBeInTheDocument()
    expect(screen.getByText(formatDateTime('2026-09-14T01:00:05Z'))).toBeInTheDocument()
    expect(screen.getByText(formatDateTime('2026-09-14T01:05:00Z'))).toBeInTheDocument()
    expect(screen.getByText(formatDateTime('2026-09-13T01:00:00Z'))).toBeInTheDocument()
    expect(screen.queryByText('当前步骤')).not.toBeInTheDocument()

    // package_id=null 的行版本列回退为 '-'
    const missingRow = screen.getByText('job-miss').closest('tr')!
    expect(missingRow.textContent).toContain('-')

    // 回滚弹窗使用 packageMap 解析的版本信息
    const successRow = screen.getByText('job-succ').closest('tr')!
    const rollbackBtn = successRow.querySelector('button')!
    fireEvent.click(rollbackBtn)
    expect(
      await screen.findByText(/确定回滚升级任务「job-succ」（版本：2\.5\.5 → 2\.6\.0）吗/, undefined, SLOW),
    ).toBeInTheDocument()
  })

  it('差量升级包在「系统正在升级」视图展示变更组件清单与镜像层差量标记', async () => {
    const deltaPkg = {
      ...uploadedPackage(),
      id: 'pkg-delta-1',
      file_name: 'jiuzhang-wdsp-upgrade-1.11.2-amd64.tar.gz',
      version_from: '1.11.1',
      version_to: '1.11.2',
      manifest: {
        package_type: 'upgrade',
        components: ['api', 'web'],
        images: [
          { component: 'api', service: 'api', delivery_mode: 'layer-delta' },
          { component: 'web', service: 'web', delivery_mode: 'layer-delta' },
        ],
      },
    }
    stubListRequests([], [deltaPkg])
    uploadMock.mockResolvedValue({ package: deltaPkg, execution: startedExecution() })
    renderPage()

    const pkgInput = await openUploadModal()
    fireEvent.change(pkgInput, {
      target: { files: [new File(['delta-bytes'], 'jiuzhang-wdsp-upgrade-1.11.2-amd64.tar.gz')] },
    })
    await waitFor(() => expect(okButton()).toBeEnabled(), SLOW)
    fireEvent.click(okButton())

    expect(await screen.findByTestId('upgrade-progress-screen', undefined, SLOW)).toBeInTheDocument()
    expect(screen.getByText('V1.11.1 → V1.11.2')).toBeInTheDocument()
    expect(screen.getByText('镜像层差量')).toBeInTheDocument()
    expect(screen.getByText('api')).toBeInTheDocument()
    expect(screen.getByText('web')).toBeInTheDocument()
  })
})

describe('SystemUpgradePage HA 集群滚动升级（节点版本、模式选择、逐节点进度与备节点重试）', () => {
  const clusterNodesResp = {
    current_version: '1.12.0',
    split_brain: false,
    cluster_ready: true,
    items: [
      {
        node_id: 'node-a',
        node_name: 'gw-a',
        role: 'PRIMARY',
        sync_agent_addr: '',
        sync_enabled: false,
        reported_version: '1.12.0',
        version_aligned: true,
        reachable: true,
        caddy_reachable: true,
        hostctl_ready: true,
        upgrade_ready: true,
      },
      {
        node_id: 'node-b',
        node_name: 'gw-b',
        role: 'STANDBY',
        sync_agent_addr: 'https://10.0.0.12:18443',
        sync_enabled: true,
        reported_version: '1.11.9',
        version_aligned: false,
        reachable: true,
        caddy_reachable: true,
        hostctl_ready: true,
        upgrade_ready: true,
      },
    ],
  }

  beforeEach(() => {
    window.sessionStorage.clear()
    uploadMock.mockResolvedValue({ package: uploadedPackage(), execution: startedExecution() })
    useAuthStore.setState({
      user: makeUser(['upgrades.execute', 'upgrades.precheck', 'upgrades.rollback']),
      csrfToken: null,
      initialized: true,
    })
  })

  afterEach(() => {
    window.sessionStorage.clear()
    vi.clearAllMocks()
    useAuthStore.getState().reset()
  })

  it('存在远端备节点时展示集群节点版本卡片与脑裂告警，默认选中 HA 集群滚动升级并透传 cluster_mode', async () => {
    const pkg = uploadedPackage()
    requestMock.mockImplementation(async (path, options) => {
      const method = options?.method ?? 'GET'
      if (method === 'GET' && path === '/upgrades') {
        return { items: [], page: 1, page_size: 20, total: 0 }
      }
      if (method === 'GET' && path === '/upgrade-packages') {
        return { items: [pkg], page: 1, page_size: 50, total: 1 }
      }
      if (method === 'GET' && path === '/upgrades/nodes') {
        return { ...clusterNodesResp, split_brain: true }
      }
      if (method === 'POST' && path === '/upgrades/precheck') {
        return {
          passed: true,
          precheck: [
            { name: 'cluster_standby_nodes', result: 'PASS', critical: true, message: '备节点数量正常' },
            { name: 'cluster_node_gw-b', result: 'PASS', critical: true, message: '备节点就绪' },
          ],
        }
      }
      if (method === 'POST' && path === '/upgrades') {
        return { job: { ...startedExecution(), cluster_mode: 'HA_ROLLING' } }
      }
      if (method === 'GET' && path === '/upgrades/job-1') {
        return {
          job: { ...startedExecution(), cluster_mode: 'HA_ROLLING' },
          server_status: { ready: false, current_version: '1.12.0', health_ok: true },
        }
      }
      throw new ApiError(`未打桩的请求：${method} ${path}`, 'MOCK_MISS', 500)
    })

    renderPage()
    expect(await screen.findByText('集群节点版本', undefined, SLOW)).toBeInTheDocument()
    expect(screen.getByText('gw-b')).toBeInTheDocument()
    expect(screen.getByText('版本不一致')).toBeInTheDocument()
    expect(screen.getByText(/检测到主备双主脑裂（HA_SPLIT_BRAIN）/)).toBeInTheDocument()

    // 先验证上传弹窗在集群模式下携带 cluster_mode=HA_ROLLING（定时更新不切入升级中页，便于同用例继续验预检与立即执行）
    uploadMock.mockResolvedValueOnce({
      package: uploadedPackage(),
      execution: { ...startedExecution(), status: 'SCHEDULED', scheduled_at: '2026-09-15T02:00:00Z' },
    })
    const pkgInput = await openUploadModal()
    selectPackageFile(pkgInput)
    await waitFor(() => expect(okButton()).toBeEnabled(), SLOW)
    fireEvent.click(okButton())
    await waitFor(() => expect(uploadMock).toHaveBeenCalledTimes(1), SLOW)
    const [, form] = uploadMock.mock.calls[0]
    expect(form.get('cluster_mode')).toBe('HA_ROLLING')

    // 上传成功后自动选中该升级包，执行预检并透传 cluster_mode: HA_ROLLING
    await waitFor(() => expect(screen.getByRole('button', { name: /执行预检/ })).toBeEnabled(), SLOW)
    fireEvent.click(screen.getByRole('button', { name: /执行预检/ }))

    await waitFor(
      () =>
        expect(
          requestMock.mock.calls.some(
            ([p, o]) =>
              p === '/upgrades/precheck' &&
              (o?.body as Record<string, unknown>)?.cluster_mode === 'HA_ROLLING',
          ),
        ).toBe(true),
      SLOW,
    )
    expect(await screen.findByText('备节点健康与数量检查', undefined, SLOW)).toBeInTheDocument()
    expect(screen.getByText('备节点升级就绪检查（gw-b）')).toBeInTheDocument()

    // 点击执行升级 → 确认升级透传 cluster_mode=HA_ROLLING 并进入「系统正在升级」页
    await waitFor(() => expect(screen.getByRole('button', { name: /执行升级/ })).toBeEnabled(), SLOW)
    fireEvent.click(screen.getByRole('button', { name: /执行升级/ }))
    expect(await screen.findByText(/将按「先备后主」顺序执行 HA 集群滚动升级/, undefined, SLOW)).toBeInTheDocument()
    fireEvent.click(screen.getByRole('button', { name: /确认升级/ }))

    await waitFor(
      () =>
        expect(
          requestMock.mock.calls.some(
            ([p, o]) =>
              p === '/upgrades' &&
              o?.method === 'POST' &&
              (o?.body as Record<string, unknown>)?.cluster_mode === 'HA_ROLLING',
          ),
        ).toBe(true),
      SLOW,
    )
    expect(await screen.findByTestId('upgrade-progress-screen', undefined, SLOW)).toBeInTheDocument()
    expect(screen.getByText('HA 集群滚动升级（先备后主）')).toBeInTheDocument()
  })

  it('任务详情抽屉展示逐节点执行明细并支持失败备节点「重试节点升级」', async () => {
    const rollingJob = {
      id: 'job-ha-1',
      package_id: 'pkg-1',
      status: 'FAILED',
      cluster_mode: 'HA_ROLLING',
      requested_at: '2026-11-24T12:00:00Z',
      started_at: '2026-11-24T12:00:05Z',
      finished_at: '2026-11-24T12:02:00Z',
      failure_code: 'STANDBY_UPGRADE_FAILED',
      failure_message: '备节点 gw-b 升级失败，已中止主节点升级',
      node_executions: [
        {
          id: 'ne-1',
          job_id: 'job-ha-1',
          node_id: 'node-b',
          node_name: 'gw-b',
          role: 'STANDBY',
          seq: 1,
          status: 'FAILED',
          from_version: '1.12.0',
          to_version: '1.12.1',
          error_code: 'EXECUTOR_FAILED',
          error_message: 'compose pull error',
          started_at: '2026-11-24T12:00:10Z',
          finished_at: '2026-11-24T12:01:55Z',
          created_at: '2026-11-24T12:00:05Z',
          updated_at: '2026-11-24T12:01:55Z',
        },
        {
          id: 'ne-2',
          job_id: 'job-ha-1',
          node_id: 'node-a',
          node_name: 'gw-a',
          role: 'PRIMARY',
          seq: 2,
          status: 'SKIPPED',
          from_version: '1.12.0',
          to_version: '1.12.1',
          error_code: '',
          error_message: '',
          started_at: null,
          finished_at: null,
          created_at: '2026-11-24T12:00:05Z',
          updated_at: '2026-11-24T12:01:55Z',
        },
      ],
    }

    requestMock.mockImplementation(async (path, options) => {
      const method = options?.method ?? 'GET'
      if (method === 'GET' && path === '/upgrades') {
        return { items: [rollingJob], page: 1, page_size: 20, total: 1 }
      }
      if (method === 'GET' && path === '/upgrade-packages') {
        return { items: [uploadedPackage()], page: 1, page_size: 50, total: 1 }
      }
      if (method === 'GET' && path === '/upgrades/nodes') {
        return clusterNodesResp
      }
      if (method === 'GET' && path === '/upgrades/job-ha-1') {
        return { job: rollingJob }
      }
      if (method === 'POST' && path === '/upgrades/job-ha-1/retry-node') {
        return {
          node_execution: {
            ...rollingJob.node_executions[0],
            status: 'SUCCESS',
            error_code: '',
            error_message: '',
          },
        }
      }
      throw new ApiError(`未打桩的请求：${method} ${path}`, 'MOCK_MISS', 500)
    })

    renderPage()
    expect(await screen.findByText('HA滚动', undefined, SLOW)).toBeInTheDocument()

    // 打开任务详情抽屉
    fireEvent.click(screen.getByRole('button', { name: '节点明细' }))
    expect(await screen.findByText('逐节点执行明细', undefined, SLOW)).toBeInTheDocument()
    expect(screen.getByText('备节点升级失败')).toBeInTheDocument()
    expect(screen.queryByText('STANDBY_UPGRADE_FAILED')).toBeNull()
    expect(screen.getByText(/宿主机执行器执行失败：compose pull error/)).toBeInTheDocument()
    expect(screen.getByTestId('upgrade-failure-guide-panel')).toBeInTheDocument()
    expect(screen.getByText(/点击「重试节点升级」完成补升/)).toBeInTheDocument()

    // 仅 STANDBY FAILED 节点展示「重试节点升级」，PRIMARY SKIPPED 不展示
    const retryBtns = screen.getAllByRole('button', { name: /重试节点升级/ })
    expect(retryBtns).toHaveLength(1)
    fireEvent.click(retryBtns[0])

    await waitFor(
      () =>
        expect(
          requestMock.mock.calls.some(
            ([p, o]) =>
              p === '/upgrades/job-ha-1/retry-node' &&
              o?.method === 'POST' &&
              (o?.body as Record<string, unknown>)?.node_id === 'node-b',
          ),
        ).toBe(true),
      SLOW,
    )
  })
})

describe('SystemUpgradePage 独立「系统正在升级」页面与后端自主成功检测', () => {
  beforeEach(() => {
    window.sessionStorage.clear()
    useAuthStore.setState({
      user: makeUser(['upgrades.execute', 'upgrades.precheck', 'upgrades.rollback']),
      csrfToken: null,
      initialized: true,
    })
  })

  afterEach(() => {
    window.sessionStorage.clear()
    vi.clearAllMocks()
    useAuthStore.getState().reset()
  })

  it('服务重启期间静默吸收网络断连/502 报错，仅在后端确认 SUCCESS 且 ready=true 后才退回正常页并触发重载', async () => {
    const reloadSpy = vi.fn()
    let pollStep = 0
    const pkg = uploadedPackage()

    requestMock.mockImplementation(async (path, options) => {
      const method = options?.method ?? 'GET'
      if (method === 'GET' && path === '/upgrades') {
        return { items: [], page: 1, page_size: 20, total: 0 }
      }
      if (method === 'GET' && path === '/upgrade-packages') {
        return { items: [pkg], page: 1, page_size: 50, total: 1 }
      }
      if (method === 'GET' && path === '/upgrades/nodes') {
        return { items: [], current_version: '2.5.5', split_brain: false, cluster_ready: false }
      }
      if (method === 'GET' && path === '/upgrades/job-1') {
        pollStep += 1
        if (pollStep === 1) {
          return {
            job: { ...startedExecution(), status: 'APPLYING' },
            server_status: { ready: false, current_version: '2.5.5', health_ok: true },
          }
        }
        if (pollStep === 2) {
          throw new ApiError('网络异常，请检查网络连接后重试', 'NETWORK_ERROR', 0)
        }
        if (pollStep === 3) {
          throw new ApiError('请求失败（HTTP 502）', 'HTTP_ERROR', 502)
        }
        if (pollStep === 4) {
          // 任务已标记 SUCCESS，但后端健康检查尚未通过：不得提前退出升级中页
          return {
            job: { ...startedExecution(), status: 'SUCCESS' },
            server_status: {
              ready: false,
              current_version: '2.6.0',
              health_ok: false,
              health_detail: 'postgres ping: starting',
            },
          }
        }
        // 第 5 次探测：后端自检全部通过（status=SUCCESS 且 ready=true）
        return {
          job: { ...startedExecution(), status: 'SUCCESS' },
          server_status: { ready: true, current_version: '2.6.0', health_ok: true },
        }
      }
      throw new ApiError(`未打桩的请求：${method} ${path}`, 'MOCK_MISS', 500)
    })
    uploadMock.mockResolvedValue({ package: pkg, execution: startedExecution() })

    renderPage({
      onReloadAfterUpgrade: reloadSpy,
      upgradePollIntervalMs: 40,
      upgradeSuccessRedirectDelayMs: 40,
    })

    const pkgInput = await openUploadModal()
    selectPackageFile(pkgInput)
    await waitFor(() => expect(okButton()).toBeEnabled(), SLOW)
    fireEvent.click(okButton())

    expect(await screen.findByTestId('upgrade-progress-screen', undefined, SLOW)).toBeInTheDocument()
    // 升级重启期间绝不出现旧版红色列表报错
    expect(screen.queryByText('加载升级任务失败')).toBeNull()

    // 经历网络断连、502、health未就绪后，直到后端确认 ready=true 才自动退回正常页并触发重载
    await waitFor(() => expect(reloadSpy).toHaveBeenCalledTimes(1), SLOW)
    expect(pollStep).toBeGreaterThanOrEqual(5)
    // 回到正常页面，sessionStorage 已清空
    expect(await screen.findByText('升级包与预检', undefined, SLOW)).toBeInTheDocument()
    expect(screen.queryByTestId('upgrade-progress-screen')).toBeNull()
    expect(window.sessionStorage.getItem('jiuzhang_wdsp_active_upgrade')).toBeNull()
  })

  it('升级失败并自动回滚时展示回滚原因且不自动刷新，点击「返回系统升级页」后回到正常页', async () => {
    const reloadSpy = vi.fn()
    const pkg = uploadedPackage()

    requestMock.mockImplementation(async (path, options) => {
      const method = options?.method ?? 'GET'
      if (method === 'GET' && path === '/upgrades') {
        return { items: [], page: 1, page_size: 20, total: 0 }
      }
      if (method === 'GET' && path === '/upgrade-packages') {
        return { items: [pkg], page: 1, page_size: 50, total: 1 }
      }
      if (method === 'GET' && path === '/upgrades/nodes') {
        return { items: [], current_version: '2.5.5', split_brain: false, cluster_ready: false }
      }
      if (method === 'GET' && path === '/upgrades/job-1') {
        return {
          job: {
            ...startedExecution(),
            status: 'ROLLED_BACK',
            failure_code: 'APPLY_FAILED',
            failure_message: '宿主机镜像校验失败，已自动恢复原版本',
          },
          server_status: { ready: false, current_version: '2.5.5', health_ok: true },
        }
      }
      throw new ApiError(`未打桩的请求：${method} ${path}`, 'MOCK_MISS', 500)
    })
    uploadMock.mockResolvedValue({ package: pkg, execution: startedExecution() })

    renderPage({
      onReloadAfterUpgrade: reloadSpy,
      upgradePollIntervalMs: 30,
      upgradeSuccessRedirectDelayMs: 30,
    })

    const pkgInput = await openUploadModal()
    selectPackageFile(pkgInput)
    await waitFor(() => expect(okButton()).toBeEnabled(), SLOW)
    fireEvent.click(okButton())

    expect(await screen.findByText('升级未成功，系统已自动回滚', undefined, SLOW)).toBeInTheDocument()
    expect(screen.getByText('宿主机镜像校验失败，已自动恢复原版本')).toBeInTheDocument()
    expect(screen.getByText('镜像切换或组件更新失败')).toBeInTheDocument()
    expect(screen.queryByText('APPLY_FAILED')).toBeNull()
    expect(screen.getByTestId('upgrade-failure-guide-panel')).toBeInTheDocument()
    expect(reloadSpy).not.toHaveBeenCalled()

    fireEvent.click(screen.getByRole('button', { name: '返回系统升级页' }))
    expect(await screen.findByText('升级包与预检', undefined, SLOW)).toBeInTheDocument()
    expect(screen.queryByTestId('upgrade-progress-screen')).toBeNull()
    expect(reloadSpy).not.toHaveBeenCalled()
  })

  it('预检失败（严重告警阻断）在升级结果页展示全中文失败码、中文原因与 4 步详细解决方案', async () => {
    const pkg = uploadedPackage()

    requestMock.mockImplementation(async (path, options) => {
      const method = options?.method ?? 'GET'
      if (method === 'GET' && path === '/upgrades') {
        return { items: [], page: 1, page_size: 20, total: 0 }
      }
      if (method === 'GET' && path === '/upgrade-packages') {
        return { items: [pkg], page: 1, page_size: 50, total: 1 }
      }
      if (method === 'GET' && path === '/upgrades/nodes') {
        return { items: [], current_version: '1.21.1', split_brain: false, cluster_ready: false }
      }
      if (method === 'GET' && path === '/upgrades/job-1') {
        return {
          job: {
            ...startedExecution(),
            status: 'FAILED',
            failure_code: 'PRECHECK_FAILED',
            failure_message: '升级前检查未通过：no_critical_alerts: 存在 1 条未处置的严重告警，须先处置',
          },
          server_status: { ready: false, current_version: '1.21.1', health_ok: true },
        }
      }
      throw new ApiError(`未打桩的请求：${method} ${path}`, 'MOCK_MISS', 500)
    })
    uploadMock.mockResolvedValue({ package: pkg, execution: startedExecution() })

    renderPage({
      upgradePollIntervalMs: 30,
      upgradeSuccessRedirectDelayMs: 30,
    })

    const pkgInput = await openUploadModal()
    selectPackageFile(pkgInput)
    await waitFor(() => expect(okButton()).toBeEnabled(), SLOW)
    fireEvent.click(okButton())

    expect(await screen.findByText('系统升级失败', undefined, SLOW)).toBeInTheDocument()
    // 失败码与失败原因均为中文，不再暴露 PRECHECK_FAILED / no_critical_alerts
    expect(screen.getByText('升级前检查未通过')).toBeInTheDocument()
    expect(
      screen.getByText('升级前检查未通过：严重告警检查：存在 1 条未处置的严重告警，须先处置'),
    ).toBeInTheDocument()
    expect(screen.queryByText(/PRECHECK_FAILED/)).toBeNull()
    expect(screen.queryByText(/no_critical_alerts/)).toBeNull()

    // 展示 4 步详细解决方案与角色切换提醒
    expect(screen.getByTestId('upgrade-failure-guide-panel')).toBeInTheDocument()
    expect(screen.getByText(/如何处置未处理的严重告警并继续升级（4 步搞定）/)).toBeInTheDocument()
    expect(screen.getByText(/切换运维管理员账号/)).toBeInTheDocument()
    expect(screen.getByText(/筛选定位未处理的严重告警/)).toBeInTheDocument()
    expect(screen.getByText(/核查内容并完成处置/)).toBeInTheDocument()
    expect(screen.getByText(/切回系统管理员重新升级/)).toBeInTheDocument()
  })

  it('在系统升级页「执行预检」命中严重告警失败项时直接展示详细解决方案', async () => {
    const pkg = uploadedPackage()

    requestMock.mockImplementation(async (path, options) => {
      const method = options?.method ?? 'GET'
      if (method === 'GET' && path === '/upgrades') {
        return { items: [], page: 1, page_size: 20, total: 0 }
      }
      if (method === 'GET' && path === '/upgrade-packages') {
        return { items: [pkg], page: 1, page_size: 50, total: 1 }
      }
      if (method === 'GET' && path === '/upgrades/nodes') {
        return { items: [], current_version: '1.21.1', split_brain: false, cluster_ready: false }
      }
      if (method === 'POST' && path === '/upgrades/precheck') {
        return {
          passed: false,
          precheck: [
            { name: 'version_match', result: 'PASS', message: '版本路径 1.21.1 -> 1.22.0' },
            {
              name: 'no_critical_alerts',
              result: 'FAIL',
              message: '存在 1 条未处置的严重告警，须先由运维管理员处置',
            },
          ],
        }
      }
      throw new ApiError(`未打桩的请求：${method} ${path}`, 'MOCK_MISS', 500)
    })

    renderPage()
    const select = await screen.findByRole('combobox', undefined, SLOW)
    fireEvent.mouseDown(select)
    fireEvent.click(await screen.findByText(/jiuzhang-wdsp-offline-2\.6\.0-amd64\.tar\.gz/, undefined, SLOW))
    fireEvent.click(screen.getByRole('button', { name: /执行预检/ }))

    expect(await screen.findByText('严重告警检查', undefined, SLOW)).toBeInTheDocument()
    expect(screen.getByTestId('upgrade-failure-guide-panel')).toBeInTheDocument()
    expect(screen.getByText(/如何处置未处理的严重告警并继续升级（4 步搞定）/)).toBeInTheDocument()
  })
})

describe('SystemUpgradePage 全量编排升级（update-full）、分片续传、7 步进度与前端资源探测重载', () => {
  function fullPackage() {
    return {
      id: 'pkg-full-1',
      file_name: 'jiuzhang-wdsp-update-full-1.23.0-amd64.tar.gz',
      package_type: 'update-full' as const,
      version_from: '*',
      version_to: '1.23.0',
      file_size: 700 * 1024 * 1024,
      file_hash: 'b'.repeat(64),
      status: 'VERIFIED',
      uploaded_at: '2026-11-29T00:00:00Z',
      manifest: {
        format_version: '1',
        package_type: 'update-full',
        image_mode: 'full',
        version_from: '*',
        version_to: '1.23.0',
        min_executor_protocol: 2,
        compose_changes: ['docker-compose.yml'],
        host_components: ['hostctl', 'upgrade-executor'],
        images: [
          { component: 'api', service: 'api' },
          { component: 'web', service: 'web' },
          { component: 'gateway', service: 'gateway' },
        ],
      },
    }
  }

  function readyCapabilities() {
    return {
      executor_ready: true,
      executor_version: '1.23.0',
      protocol_version: 2,
      min_full_upgrade_protocol: 2,
      supports_update_full: true,
      supports_chunked_upload: true,
      max_upload_bytes: 4 * 1024 ** 3,
      supported_package_types: ['runtime-patch', 'upgrade', 'update-full'],
    }
  }

  beforeEach(() => {
    window.sessionStorage.clear()
    useAuthStore.setState({
      user: makeUser(['upgrades.execute', 'upgrades.precheck', 'upgrades.rollback']),
      csrfToken: null,
      initialized: true,
    })
  })

  afterEach(() => {
    window.sessionStorage.clear()
    vi.clearAllMocks()
    vi.unstubAllGlobals()
    useAuthStore.getState().reset()
  })

  it('上传前置校验拒绝 .run 安装器、.sig 文件与空文件，并支持上传中点击「取消上传」中止', async () => {
    requestMock.mockImplementation(async (path, options) => {
      const method = options?.method ?? 'GET'
      if (method === 'GET' && path === '/upgrades/capabilities') return readyCapabilities()
      if (method === 'GET' && path === '/upgrades') return { items: [], page: 1, page_size: 20, total: 0 }
      if (method === 'GET' && path === '/upgrade-packages') return { items: [], page: 1, page_size: 50, total: 0 }
      if (method === 'GET' && path === '/upgrades/nodes') {
        return { items: [], current_version: '1.22.0', split_brain: false, cluster_ready: false }
      }
      throw new ApiError(`未打桩的请求：${method} ${path}`, 'MOCK_MISS', 500)
    })

    let capturedSignal: AbortSignal | undefined
    uploadMock.mockImplementation((_path, _form, options) => {
      capturedSignal = options?.signal
      return new Promise((_resolve, reject) => {
        options?.signal?.addEventListener('abort', () => {
          reject(new ApiError('上传已取消', 'UPLOAD_CANCELLED', 0))
        })
      })
    })

    renderPage()
    await openUploadModal()
    const getPkgInput = () =>
      document.querySelector<HTMLInputElement>('input[type="file"][accept=".tar.gz"]')!

    // 拒绝 .run 安装器
    fireEvent.change(getPkgInput(), {
      target: { files: [new File(['bin'], 'jiuzhang-wdsp-install-1.23.0-amd64.run')] },
    })
    expect(await screen.findByText(/不支持上传 \.run 安装器/, undefined, SLOW)).toBeInTheDocument()

    // 拒绝 .sig 文件（rc-upload 在 LIST_IGNORE 后可能重建 input，重新获取 DOM 节点）
    fireEvent.change(getPkgInput(), {
      target: { files: [new File(['sig'], 'pkg.tar.gz.sig')] },
    })
    expect(await screen.findByText(/无需单独上传 \.sig 签名文件/, undefined, SLOW)).toBeInTheDocument()

    // 拒绝空文件
    fireEvent.change(getPkgInput(), {
      target: { files: [new File([], 'empty.tar.gz')] },
    })
    expect(await screen.findByText(/升级包文件为空/, undefined, SLOW)).toBeInTheDocument()

    // 选中合法文件并开始上传，随后点击「取消上传」
    selectPackageFile(getPkgInput())
    await waitFor(() => expect(okButton()).toBeEnabled(), SLOW)
    fireEvent.click(okButton())

    const cancelBtn = await screen.findByRole('button', { name: /取消上传/ }, SLOW)
    fireEvent.click(cancelBtn)
    await waitFor(() => expect(capturedSignal?.aborted).toBe(true), SLOW)
    expect(await screen.findByText('已取消升级包上传', undefined, SLOW)).toBeInTheDocument()
  })

  it('update-full 包上传后绝不自动执行，展示全量编排披露卡、老执行器引导横幅与 HA 一期拦截提示', async () => {
    const pkg = fullPackage()
    let packagesList: unknown[] = []
    requestMock.mockImplementation(async (path, options) => {
      const method = options?.method ?? 'GET'
      if (method === 'GET' && path === '/upgrades/capabilities') {
        return {
          executor_ready: true,
          executor_version: '1.22.0',
          protocol_version: 1,
          min_full_upgrade_protocol: 2,
          supports_update_full: false,
          supports_chunked_upload: true,
          max_upload_bytes: 4 * 1024 ** 3,
          reason: 'protocol_version=1 < 2',
        }
      }
      if (method === 'GET' && path === '/upgrades') return { items: [], page: 1, page_size: 20, total: 0 }
      if (method === 'GET' && path === '/upgrade-packages') {
        return { items: packagesList, page: 1, page_size: 50, total: packagesList.length }
      }
      if (method === 'GET' && path === '/upgrades/nodes') {
        return {
          current_version: '1.22.0',
          split_brain: false,
          cluster_ready: true,
          items: [
            {
              node_id: 'n1',
              node_name: 'gw-a',
              role: 'PRIMARY',
              sync_agent_addr: '',
              sync_enabled: false,
              reported_version: '1.22.0',
              version_aligned: true,
              reachable: true,
              caddy_reachable: true,
              hostctl_ready: true,
              upgrade_ready: true,
            },
            {
              node_id: 'n2',
              node_name: 'gw-b',
              role: 'STANDBY',
              sync_agent_addr: 'https://10.0.0.2:18443',
              sync_enabled: true,
              reported_version: '1.22.0',
              version_aligned: true,
              reachable: true,
              caddy_reachable: true,
              hostctl_ready: true,
              upgrade_ready: true,
            },
          ],
        }
      }
      throw new ApiError(`未打桩的请求：${method} ${path}`, 'MOCK_MISS', 500)
    })

    uploadMock.mockImplementation(async () => {
      packagesList = [pkg]
      return { package: pkg, execution: null, requires_confirmation: true }
    })

    renderPage()
    const pkgInput = await openUploadModal()
    fireEvent.change(pkgInput, {
      target: { files: [new File(['full-bytes'], pkg.file_name)] },
    })

    // 弹窗检测到 update-full 后隐藏「立即更新 / 定时更新」并给出提示
    expect(await screen.findByText('全量编排升级包不会上传即自动执行', undefined, SLOW)).toBeInTheDocument()
    expect(screen.queryByLabelText('定时更新')).toBeNull()

    fireEvent.click(okButton())

    // 上传后不切入全屏进度页，自动选中该包并渲染全量编排风险披露 + 老执行器引导 + HA 一期提示
    expect(await screen.findByTestId('upgrade-package-inspect-card', undefined, SLOW)).toBeInTheDocument()
    expect(screen.queryByTestId('upgrade-progress-screen')).toBeNull()
    expect(screen.getAllByText('全量编排升级（update-full）').length).toBeGreaterThanOrEqual(1)
    expect(screen.getByTestId('executor-bootstrap-banner')).toBeInTheDocument()
    expect(screen.getByTestId('ha-full-upgrade-banner')).toBeInTheDocument()
    expect(
      screen.getAllByText(
        /sudo bash \/opt\/jiuzhang-wdsp\/current\/ops\/upgrade\/update-full\.sh --package \/path\/to\/jiuzhang-wdsp-update-full-1\.23\.0-amd64\.tar\.gz --current-release "\$\(readlink -f \/opt\/jiuzhang-wdsp\/current\)"/,
      ).length,
    ).toBeGreaterThanOrEqual(2)

    // HA_ROLLING 单选在 update-full 下被禁用
    const haRadio = screen.getByLabelText(/HA 集群滚动升级（全量编排升级一期暂不支持/)
    expect(haRadio).toBeDisabled()
  })

  it('超过 64 MiB 大包走分片上传，瞬时失败后展示断点续传按钮并成功续传', async () => {
    const pkg = fullPackage()
    const bigFile = new File(['x'], pkg.file_name, { lastModified: 1700000001000 })
    Object.defineProperty(bigFile, 'size', { value: 80 * 1024 * 1024 })

    let packagesList: unknown[] = []
    let uploadedChunks: number[] = []
    let failChunk1Once = true

    requestMock.mockImplementation(async (path, options) => {
      const method = options?.method ?? 'GET'
      if (method === 'GET' && path === '/upgrades/capabilities') return readyCapabilities()
      if (method === 'GET' && path === '/upgrades') return { items: [], page: 1, page_size: 20, total: 0 }
      if (method === 'GET' && path === '/upgrade-packages') {
        return { items: packagesList, page: 1, page_size: 50, total: packagesList.length }
      }
      if (method === 'GET' && path === '/upgrades/nodes') {
        return { items: [], current_version: '1.22.0', split_brain: false, cluster_ready: false }
      }
      if (method === 'POST' && path === '/upgrades/packages/uploads') {
        return {
          upload_id: 'up-big-1',
          file_name: pkg.file_name,
          file_size: bigFile.size,
          chunk_size: 40 * 1024 * 1024,
          total_chunks: 2,
          uploaded_chunks: [],
          status: 'UPLOADING',
        }
      }
      if (method === 'GET' && path === '/upgrades/packages/uploads/up-big-1') {
        return {
          upload_id: 'up-big-1',
          file_name: pkg.file_name,
          file_size: bigFile.size,
          chunk_size: 40 * 1024 * 1024,
          total_chunks: 2,
          uploaded_chunks: [...uploadedChunks],
          status: 'UPLOADING',
        }
      }
      if (method === 'POST' && path === '/upgrades/packages/uploads/up-big-1/complete') {
        packagesList = [pkg]
        return { package: pkg, execution: null, requires_confirmation: true }
      }
      throw new ApiError(`未打桩的请求：${method} ${path}`, 'MOCK_MISS', 500)
    })

    uploadBinaryMock.mockImplementation(async (path) => {
      if (path.endsWith('/chunks/0')) {
        uploadedChunks = [0]
        return { index: 0 }
      }
      if (path.endsWith('/chunks/1')) {
        if (failChunk1Once) {
          failChunk1Once = false
          // 返回非瞬时 400（避免 3x backoff 等待），测试 UI 保留断点会话并手动「继续上传（断点续传）」
          throw new ApiError('分片校验暂时异常，请续传', 'CHUNK_ERROR', 400)
        }
        uploadedChunks = [0, 1]
        return { index: 1 }
      }
      throw new ApiError(`unexpected chunk path: ${path}`, 'MOCK_MISS', 500)
    })

    renderPage()
    const pkgInput = await openUploadModal()
    fireEvent.change(pkgInput, { target: { files: [bigFile] } })
    expect(await screen.findByText('分片断点续传模式', undefined, SLOW)).toBeInTheDocument()

    fireEvent.click(okButton())
    const resumeBtn = await screen.findByRole('button', { name: /继续上传（断点续传）/ }, SLOW)
    expect(screen.getByRole('button', { name: /重新上传/ })).toBeInTheDocument()

    // 点击断点续传：跳过 chunk 0，只重传 chunk 1
    const chunk0CallsBefore = uploadBinaryMock.mock.calls.filter(([p]) => p.endsWith('/chunks/0')).length
    expect(chunk0CallsBefore).toBe(1)
    fireEvent.click(resumeBtn)

    expect(await screen.findByTestId('upgrade-package-inspect-card', undefined, SLOW)).toBeInTheDocument()
    const chunk0CallsAfter = uploadBinaryMock.mock.calls.filter(([p]) => p.endsWith('/chunks/0')).length
    expect(chunk0CallsAfter).toBe(1)
    expect(uploadMock).not.toHaveBeenCalled()
  })

  it('全量升级必须勾选维护窗口确认、展示 7 步宿主机阶段、探测 /index.html 后重载；带自更新告警时暂停自动刷新', async () => {
    const pkg = fullPackage()
    const reloadSpy = vi.fn()
    let pollStep = 0

    // 先验证 canonical 8 阶段映射到 7 步索引的纯函数契约
    expect(resolveFullUpgradeStepIndex('PRECHECK', 'VERIFY_PACKAGE', false, false)).toBe(0)
    expect(resolveFullUpgradeStepIndex('BACKUP', 'PRECHECK_BACKUP', false, false)).toBe(1)
    expect(resolveFullUpgradeStepIndex('APPLYING', 'UNPACK_RELEASE', false, false)).toBe(2)
    expect(resolveFullUpgradeStepIndex('APPLYING', 'MIGRATE_VOLUMES', false, false)).toBe(2)
    expect(resolveFullUpgradeStepIndex('APPLYING', 'LOAD_IMAGES', false, false)).toBe(3)
    expect(resolveFullUpgradeStepIndex('APPLYING', 'RECREATE_SERVICES', false, false)).toBe(3)
    expect(resolveFullUpgradeStepIndex('VERIFYING', 'VERIFY_HEALTH_SWITCH', false, false)).toBe(4)
    expect(resolveFullUpgradeStepIndex('APPLYING', 'SELF_UPDATE_EXECUTOR', false, false)).toBe(5)
    expect(resolveFullUpgradeStepIndex('ROLLING_BACK', 'ROLLING_BACK', false, false)).toBe(6)
    expect(resolveFullUpgradeStepIndex('SUCCESS', undefined, false, true)).toBe(6)

    // 验证默认 /index.html 探针：先 502 返回 false，再 200 text/html 返回 true
    const fetchProbeMock = vi
      .fn()
      .mockResolvedValueOnce(new Response('bad gateway', { status: 502, headers: { 'Content-Type': 'text/html' } }))
      .mockResolvedValueOnce(new Response('<html></html>', { status: 200, headers: { 'Content-Type': 'text/html; charset=utf-8' } }))
    vi.stubGlobal('fetch', fetchProbeMock)
    expect(await defaultProbeFrontendReady()).toBe(false)
    expect(await defaultProbeFrontendReady()).toBe(true)

    requestMock.mockImplementation(async (path, options) => {
      const method = options?.method ?? 'GET'
      if (method === 'GET' && path === '/upgrades/capabilities') return readyCapabilities()
      if (method === 'GET' && path === '/upgrades') {
        return {
          items: [
            {
              id: 'job-hist-full',
              package_id: pkg.id,
              package_type: 'update-full',
              status: 'SUCCESS',
              requested_at: '2026-11-28T00:00:00Z',
              warnings: [
                {
                  code: 'EXECUTOR_SELF_UPDATE_WARNING',
                  message: '宿主机执行器自更新未完成',
                },
              ],
            },
          ],
          page: 1,
          page_size: 20,
          total: 1,
        }
      }
      if (method === 'GET' && path === '/upgrade-packages') {
        return { items: [pkg], page: 1, page_size: 50, total: 1 }
      }
      if (method === 'GET' && path === '/upgrades/nodes') {
        return { items: [], current_version: '1.22.0', split_brain: false, cluster_ready: false }
      }
      if (method === 'POST' && path === '/upgrades/precheck') {
        return {
          passed: true,
          precheck: [
            { name: 'executor_capability', result: 'PASS', critical: true, message: 'protocol v2 就绪' },
            { name: 'host_disk_space', result: 'PASS', critical: true, message: '宿主机磁盘充足' },
            { name: 'hostctl_ready', result: 'PASS', critical: true, message: 'hostctl 就绪' },
          ],
        }
      }
      if (method === 'POST' && path === '/upgrades') {
        return {
          job: {
            id: 'job-full-run',
            package_id: pkg.id,
            package_type: 'update-full',
            status: 'APPLYING',
            requested_at: '2026-11-29T00:00:00Z',
          },
        }
      }
      if (method === 'GET' && path === '/upgrades/job-full-run') {
        pollStep += 1
        if (pollStep === 1) {
          return {
            job: {
              id: 'job-full-run',
              package_id: pkg.id,
              package_type: 'update-full',
              status: 'APPLYING',
              requested_at: '2026-11-29T00:00:00Z',
            },
            server_status: { ready: false, current_version: '1.22.0', health_ok: true },
            executor_progress: {
              stage: 'LOAD_IMAGES',
              percent: 55,
              detail: '正在加载镜像 8/15（gateway）',
            },
          }
        }
        return {
          job: {
            id: 'job-full-run',
            package_id: pkg.id,
            package_type: 'update-full',
            status: 'SUCCESS',
            requested_at: '2026-11-29T00:00:00Z',
          },
          server_status: { ready: true, current_version: '1.23.0', health_ok: true },
          warnings: [
            {
              code: 'EXECUTOR_SELF_UPDATE_WARNING',
              message: '执行器自更新未完成，业务已成功升级',
            },
          ],
        }
      }
      throw new ApiError(`未打桩的请求：${method} ${path}`, 'MOCK_MISS', 500)
    })

    const probeSpy = vi.fn().mockResolvedValue(true)
    renderPage({
      onReloadAfterUpgrade: reloadSpy,
      probeFrontendReady: probeSpy,
      upgradePollIntervalMs: 30,
      upgradeSuccessRedirectDelayMs: 30,
    })

    // 历史全量任务行：带「全量编排」与「执行器待补升」标签，且 Web 回滚按钮禁用
    expect(await screen.findByText('全量编排', undefined, SLOW)).toBeInTheDocument()
    expect(screen.getByText('执行器待补升')).toBeInTheDocument()
    const histRow = screen.getByText('job-hist').closest('tr')!
    const histRollbackBtn = Array.from(histRow.querySelectorAll('button')).find((b) =>
      b.textContent?.includes('回滚'),
    )
    expect(histRollbackBtn).toBeDisabled()

    // 选择全量包并执行预检（有历史任务行时分页器也含 combobox，取首个升级包选择器）
    const select = (await screen.findAllByRole('combobox', undefined, SLOW))[0]
    fireEvent.mouseDown(select)
    fireEvent.click(await screen.findByText(/\[全量编排\] jiuzhang-wdsp-update-full-1\.23\.0/, undefined, SLOW))
    fireEvent.click(screen.getByRole('button', { name: /执行预检/ }))
    expect(await screen.findByText('宿主机执行器能力检查', undefined, SLOW)).toBeInTheDocument()
    expect(screen.getByText('宿主机磁盘空间检查')).toBeInTheDocument()
    expect(screen.getByText('宿主控制与服务单元检查')).toBeInTheDocument()

    // 点击执行升级弹出强化确认框：未勾选维护窗口前确认按钮禁用
    fireEvent.click(screen.getByRole('button', { name: /执行升级/ }))
    const confirmFullBtn = await screen.findByRole('button', { name: /确认执行全量升级/ }, SLOW)
    expect(confirmFullBtn).toBeDisabled()

    fireEvent.click(screen.getByLabelText(/我已确认当前处于维护窗口/))
    await waitFor(() => expect(confirmFullBtn).toBeEnabled(), SLOW)
    fireEvent.click(confirmFullBtn)

    // 进入 7 步全屏进度视图，随后收到 SUCCESS + EXECUTOR_SELF_UPDATE_WARNING
    expect(await screen.findByTestId('upgrade-progress-screen', undefined, SLOW)).toBeInTheDocument()
    expect(await screen.findByTestId('executor-self-update-warning-alert', undefined, SLOW)).toBeInTheDocument()
    expect(screen.getByText('业务服务已成功升级，请勿回滚')).toBeInTheDocument()
    expect(
      screen.getAllByText(
        /sudo bash \/opt\/jiuzhang-wdsp\/current\/ops\/upgrade\/install-executor\.sh -c "\$\(readlink -f \/opt\/jiuzhang-wdsp\/current\)\/docker-compose\.yml" -e "\$\(readlink -f \/opt\/jiuzhang-wdsp\/current\)\/\.env"/,
      ).length,
    ).toBeGreaterThanOrEqual(1)

    // 携带自更新告警时不得自动刷新，需用户手动点击「刷新并进入新版页面」
    await new Promise((r) => setTimeout(r, 80))
    expect(reloadSpy).not.toHaveBeenCalled()
    expect(probeSpy).toHaveBeenCalled()

    fireEvent.click(screen.getByRole('button', { name: /刷新并进入新版页面/ }))
    await waitFor(() => expect(reloadSpy).toHaveBeenCalledTimes(1), SLOW)
  })

  it('全量升级进行中渲染 7 步宿主机阶段与实时详情，无告警 SUCCESS 必须等 /index.html 探针就绪后再自动重载', async () => {
    const pkg = fullPackage()
    const reloadSpy = vi.fn()
    let pollStep = 0
    let probeCalls = 0
    const probeSpy = vi.fn(async () => {
      probeCalls += 1
      return probeCalls >= 2
    })

    requestMock.mockImplementation(async (path, options) => {
      const method = options?.method ?? 'GET'
      if (method === 'GET' && path === '/upgrades/capabilities') return readyCapabilities()
      if (method === 'GET' && path === '/upgrades') {
        return {
          items: [
            {
              id: 'job-full-live',
              package_id: pkg.id,
              package_type: 'update-full',
              status: 'APPLYING',
              requested_at: '2026-11-29T00:00:00Z',
            },
          ],
          page: 1,
          page_size: 20,
          total: 1,
        }
      }
      if (method === 'GET' && path === '/upgrade-packages') {
        return { items: [pkg], page: 1, page_size: 50, total: 1 }
      }
      if (method === 'GET' && path === '/upgrades/nodes') {
        return { items: [], current_version: '1.22.0', split_brain: false, cluster_ready: false }
      }
      if (method === 'GET' && path === '/upgrades/job-full-live') {
        pollStep += 1
        if (pollStep <= 2) {
          return {
            job: {
              id: 'job-full-live',
              package_id: pkg.id,
              package_type: 'update-full',
              status: 'APPLYING',
              requested_at: '2026-11-29T00:00:00Z',
            },
            server_status: { ready: false, current_version: '1.22.0', health_ok: true },
            executor_progress: {
              stage: 'LOAD_IMAGES',
              percent: 55,
              detail: '正在加载镜像 8/15（gateway）',
            },
          }
        }
        return {
          job: {
            id: 'job-full-live',
            package_id: pkg.id,
            package_type: 'update-full',
            status: 'SUCCESS',
            requested_at: '2026-11-29T00:00:00Z',
          },
          server_status: { ready: true, current_version: '1.23.0', health_ok: true },
        }
      }
      throw new ApiError(`未打桩的请求：${method} ${path}`, 'MOCK_MISS', 500)
    })

    renderPage({
      onReloadAfterUpgrade: reloadSpy,
      probeFrontendReady: probeSpy,
      upgradePollIntervalMs: 30,
      upgradeSuccessRedirectDelayMs: 30,
      frontendProbeIntervalMs: 25,
    })

    expect(await screen.findByTestId('full-upgrade-steps', undefined, SLOW)).toBeInTheDocument()
    expect(screen.getByText('解包与卷权限迁移')).toBeInTheDocument()
    expect(screen.getByText('镜像加载与编排重建')).toBeInTheDocument()
    expect(screen.getByText('执行器自更新')).toBeInTheDocument()
    expect(await screen.findByTestId('executor-progress-detail', undefined, SLOW)).toHaveTextContent(
      '正在加载镜像 8/15（gateway）',
    )

    // 等到 SUCCESS + ready=true + 第 2 次 /index.html 探针返回 true 后才自动重载
    await waitFor(() => expect(reloadSpy).toHaveBeenCalledTimes(1), SLOW)
    expect(probeCalls).toBeGreaterThanOrEqual(2)
  })

  it('SUCCESS 携带非执行器自更新告警时展示通用告警提示，不误渲染 install-executor.sh 补装横幅', async () => {
    const pkg = fullPackage()
    const reloadSpy = vi.fn()
    requestMock.mockImplementation(async (path, options) => {
      const method = options?.method ?? 'GET'
      if (method === 'GET' && path === '/upgrades/capabilities') return readyCapabilities()
      if (method === 'GET' && path === '/upgrades') {
        return {
          items: [
            {
              id: 'job-generic-warn',
              package_id: pkg.id,
              package_type: 'update-full',
              status: 'APPLYING',
              requested_at: '2026-11-29T00:00:00Z',
            },
          ],
          page: 1,
          page_size: 20,
          total: 1,
        }
      }
      if (method === 'GET' && path === '/upgrade-packages') {
        return { items: [pkg], page: 1, page_size: 50, total: 1 }
      }
      if (method === 'GET' && path === '/upgrades/nodes') {
        return { items: [], current_version: '1.22.0', split_brain: false, cluster_ready: false }
      }
      if (method === 'GET' && path === '/upgrades/job-generic-warn') {
        return {
          job: {
            id: 'job-generic-warn',
            package_id: pkg.id,
            package_type: 'update-full',
            status: 'SUCCESS',
            requested_at: '2026-11-29T00:00:00Z',
          },
          server_status: { ready: true, current_version: '1.23.0', health_ok: true },
          warnings: [
            {
              code: 'CUSTOM_POST_UPGRADE_NOTICE',
              message: '建议确认旧版临时覆盖文件已归档',
            },
          ],
        }
      }
      throw new ApiError(`未打桩的请求：${method} ${path}`, 'MOCK_MISS', 500)
    })

    renderPage({
      onReloadAfterUpgrade: reloadSpy,
      upgradePollIntervalMs: 30,
      upgradeSuccessRedirectDelayMs: 30,
    })

    expect(await screen.findByTestId('upgrade-generic-warning-alert', undefined, SLOW)).toBeInTheDocument()
    expect(screen.getByText(/建议确认旧版临时覆盖文件已归档/)).toBeInTheDocument()
    expect(screen.queryByTestId('executor-self-update-warning-alert')).toBeNull()
    expect(screen.queryByText(/install-executor\.sh/)).toBeNull()
    expect(reloadSpy).not.toHaveBeenCalled()
  })
})
