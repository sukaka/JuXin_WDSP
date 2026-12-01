import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { act, fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'
import { App as AntdApp } from 'antd'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import ApiSensitiveFieldsPage from '../ApiSensitiveFieldsPage'
import { useAuthStore } from '../../../stores/auth'
import type { ApiSensitiveField, ApiSensitiveFieldRevealResult } from '../../../api/apiSecurity'
import type { CurrentUser } from '../../../types'

function makeUser(permissions: string[]): CurrentUser {
  return {
    id: 'u1',
    username: 'sec',
    display_name: '安全管理员',
    status: 'ACTIVE',
    roles: [{ code: 'SECURITY_ADMIN', name: '安全管理员' }],
    permissions,
    must_change_password: false,
  }
}

function jsonResponse(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  })
}

const fieldNameHit: ApiSensitiveField = {
  id: '11111111-1111-4111-8111-111111111111',
  endpoint_id: '22222222-2222-4222-8222-222222222222',
  endpoint_key: 'POST /v1/orders',
  direction: 'REQUEST',
  structured_path: 'query.phone',
  data_type: 'phone',
  confidence: 0.8,
  detection_source: 'RUNTIME',
  occurrence_count: 3,
  first_seen: '2026-08-01T10:00:00Z',
  last_seen: '2026-08-20T09:00:00Z',
  source_detail: { location: 'query', rule_id: 'sensitive.in_query', event_id: 'ev-1', data_type: 'phone' },
  masked_sample: '',
  has_raw_sample: false,
  created_at: '2026-08-01T10:00:00Z',
  updated_at: '2026-08-20T09:00:00Z',
}

const fieldValueHit: ApiSensitiveField = {
  ...fieldNameHit,
  id: '33333333-3333-4333-8333-333333333333',
  structured_path: 'json.contact',
  confidence: 1.0,
  occurrence_count: 1,
  source_detail: {
    location: 'json',
    rule_id: 'sensitive.value',
    event_id: 'ev-2',
    data_type: 'phone',
    masked_sample: '138****8000',
  },
  masked_sample: '138****8000',
  has_raw_sample: true,
}

const fieldCredentialHit: ApiSensitiveField = {
  ...fieldNameHit,
  id: '44444444-4444-4444-8444-444444444444',
  endpoint_key: 'POST /v1/auth/login',
  structured_path: 'json.password',
  data_type: 'credential',
  confidence: 0.8,
  occurrence_count: 5,
  source_detail: {
    location: 'json',
    rule_id: 'sensitive.field',
    event_id: 'ev-3',
    data_type: 'credential',
    masked_sample: '******',
  },
  masked_sample: '******',
  has_raw_sample: true,
}

const fieldEmptyShape: ApiSensitiveField = {
  ...fieldNameHit,
  id: '55555555-5555-4555-8555-555555555555',
  structured_path: 'json.token',
  data_type: 'credential',
  source_detail: {
    location: 'json',
    rule_id: 'sensitive.field',
    event_id: 'ev-4',
    data_type: 'credential',
    value_shape: 'empty',
  },
  masked_sample: '',
  has_raw_sample: false,
}

const fieldObjectShape: ApiSensitiveField = {
  ...fieldNameHit,
  id: '66666666-6666-4666-8666-666666666666',
  structured_path: 'json.secret',
  data_type: 'credential',
  source_detail: {
    location: 'json',
    rule_id: 'sensitive.field',
    event_id: 'ev-5',
    data_type: 'credential',
    value_shape: 'object',
  },
  masked_sample: '',
  has_raw_sample: false,
}

const fieldNullShape: ApiSensitiveField = {
  ...fieldNameHit,
  id: '77777777-7777-4777-8777-777777777777',
  structured_path: 'json.pwd_null',
  data_type: 'credential',
  source_detail: { location: 'json', rule_id: 'sensitive.field', event_id: 'ev-6', value_shape: 'null' },
  masked_sample: '',
  has_raw_sample: false,
}

const fieldArrayShape: ApiSensitiveField = {
  ...fieldNameHit,
  id: '88888888-8888-4888-8888-888888888888',
  structured_path: 'json.tokens',
  data_type: 'credential',
  source_detail: { location: 'json', rule_id: 'sensitive.field', event_id: 'ev-7', value_shape: 'array' },
  masked_sample: '',
  has_raw_sample: false,
}

const fieldRedactedShape: ApiSensitiveField = {
  ...fieldNameHit,
  id: '99999999-9999-4999-8999-999999999999',
  structured_path: 'header.authorization',
  data_type: 'credential',
  source_detail: { location: 'header', rule_id: 'sensitive.field', event_id: 'ev-8', value_shape: 'redacted' },
  masked_sample: '',
  has_raw_sample: false,
}

function makeRevealResult(
  field: ApiSensitiveField,
  rawSample: string,
  truncated = false,
): ApiSensitiveFieldRevealResult {
  return {
    id: field.id,
    endpoint_id: field.endpoint_id,
    endpoint_key: field.endpoint_key,
    direction: field.direction,
    structured_path: field.structured_path,
    data_type: field.data_type,
    masked_sample: field.masked_sample ?? '',
    raw_sample: rawSample,
    truncated,
    revealed_at: '2026-12-01T12:00:00Z',
    audit_recorded: true,
  }
}

function renderPage() {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  return render(
    <QueryClientProvider client={qc}>
      <MemoryRouter>
        <AntdApp>
          <ApiSensitiveFieldsPage />
        </AntdApp>
      </MemoryRouter>
    </QueryClientProvider>,
  )
}

interface MockFetchController {
  items: ApiSensitiveField[]
  total?: number
  revealMap: Record<string, ApiSensitiveFieldRevealResult>
  revealError?: { status: number; code: string; message: string }
  revealCalls: string[]
  batchDeleteBodies: unknown[]
  listCalls: string[]
}

function installFetchMock(ctrl: MockFetchController) {
  vi.stubGlobal(
    'fetch',
    vi.fn((input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input)
      const method = (init?.method ?? 'GET').toUpperCase()
      if (method === 'POST' && url.includes('/sensitive-fields/batch-delete')) {
        ctrl.batchDeleteBodies.push(init?.body ? JSON.parse(String(init.body)) : undefined)
        return Promise.resolve(
          jsonResponse(200, { code: 'SUCCESS', message: 'ok', data: { deleted: 2 } }),
        )
      }
      const revealMatch = url.match(/\/api-security\/sensitive-fields\/([^/?]+)\/reveal$/)
      if (method === 'POST' && revealMatch) {
        const id = revealMatch[1]
        ctrl.revealCalls.push(id)
        if (ctrl.revealError) {
          return Promise.resolve(
            jsonResponse(ctrl.revealError.status, {
              code: ctrl.revealError.code,
              message: ctrl.revealError.message,
            }),
          )
        }
        const result = ctrl.revealMap[id]
        if (!result) {
          return Promise.resolve(
            jsonResponse(404, { code: 'NOT_FOUND', message: '记录不存在' }),
          )
        }
        return Promise.resolve(jsonResponse(200, { code: 'SUCCESS', message: 'ok', data: result }))
      }
      if (method === 'GET' && url.includes('/api-security/sensitive-fields')) {
        ctrl.listCalls.push(url)
        return Promise.resolve(
          jsonResponse(200, {
            code: 'SUCCESS',
            message: 'ok',
            data: {
              items: ctrl.items,
              page: 1,
              page_size: 20,
              total: ctrl.total ?? ctrl.items.length,
            },
          }),
        )
      }
      return Promise.reject(new Error(`unexpected request: ${method} ${url}`))
    }),
  )
}

describe('ApiSensitiveFieldsPage', () => {
  let ctrl: MockFetchController

  beforeEach(() => {
    localStorage.clear()
    ctrl = {
      items: [fieldNameHit, fieldValueHit, fieldCredentialHit],
      revealMap: {
        [fieldValueHit.id]: makeRevealResult(fieldValueHit, '13800138000'),
        [fieldCredentialHit.id]: makeRevealResult(fieldCredentialHit, 'SuperSecret#2026', true),
      },
      revealCalls: [],
      batchDeleteBodies: [],
      listCalls: [],
    }
    installFetchMock(ctrl)
  })

  afterEach(() => {
    vi.useRealTimers()
    vi.unstubAllGlobals()
    useAuthStore.getState().reset()
  })

  it('默认展示脱敏样本（****** / 138****8000）与全部无值形态特征，且不发揭秘请求', async () => {
    ctrl.items = [
      fieldNameHit,
      fieldValueHit,
      fieldCredentialHit,
      fieldEmptyShape,
      fieldObjectShape,
      fieldNullShape,
      fieldArrayShape,
      fieldRedactedShape,
    ]
    useAuthStore.setState({ user: makeUser(['api_runtime.read']), csrfToken: null, initialized: true })
    renderPage()

    expect((await screen.findAllByText('POST /v1/orders')).length).toBeGreaterThan(0)
    expect(screen.getByText('138****8000')).toBeInTheDocument()
    expect(screen.getByText('******')).toBeInTheDocument()
    expect(screen.getByText('空值（仅字段名识别）')).toBeInTheDocument()
    expect(screen.getByText('对象结构（仅字段名识别）')).toBeInTheDocument()
    expect(screen.getByText('空值 null（仅字段名识别）')).toBeInTheDocument()
    expect(screen.getByText('数组结构（仅字段名识别）')).toBeInTheDocument()
    expect(screen.getByText('请求头已脱敏（仅字段名识别）')).toBeInTheDocument()
    expect(screen.getByText('仅字段名识别')).toBeInTheDocument()
    expect(screen.getAllByText('80%').length).toBeGreaterThan(0)
    expect(screen.getByText('100%')).toBeInTheDocument()
    expect(ctrl.revealCalls).toEqual([])
  })

  it('无 api_data.raw_sample.read 权限：列表与详情抽屉均不渲染任何眼睛按钮', async () => {
    useAuthStore.setState({
      user: makeUser(['api_runtime.read', 'api_data.manage']),
      csrfToken: null,
      initialized: true,
    })
    renderPage()
    await screen.findAllByText('POST /v1/orders')

    expect(screen.queryByRole('button', { name: '查看未脱敏数据' })).not.toBeInTheDocument()
    expect(screen.queryByRole('button', { name: '隐藏未脱敏数据' })).not.toBeInTheDocument()

    // 打开详情抽屉也绝不出现眼睛按钮
    const detailButtons = screen.getAllByRole('button', { name: '详情' })
    fireEvent.click(detailButtons[1])
    const drawer = await screen.findByRole('dialog')
    expect(within(drawer).getByText('138****8000')).toBeInTheDocument()
    expect(within(drawer).queryByRole('button', { name: '查看未脱敏数据' })).not.toBeInTheDocument()
  })

  it('有 api_data.raw_sample.read 权限：点击单行眼睛按需揭秘并展示原文与已审计标记，再点闭眼立即恢复且不再请求', async () => {
    useAuthStore.setState({
      user: makeUser(['api_runtime.read', 'api_data.raw_sample.read']),
      csrfToken: 'csrf-1',
      initialized: true,
    })
    renderPage()
    await screen.findByText('138****8000')

    const eyeButtons = screen.getAllByRole('button', { name: '查看未脱敏数据' })
    expect(eyeButtons).toHaveLength(3)
    // fieldNameHit 无加密原始样本 → 禁用
    expect(eyeButtons[0]).toBeDisabled()
    expect(eyeButtons[1]).not.toBeDisabled()
    expect(eyeButtons[2]).not.toBeDisabled()

    // 点击第 2 行（fieldValueHit）眼睛按钮：发起单条 POST /reveal
    fireEvent.click(eyeButtons[1])
    expect(await screen.findByText('13800138000')).toBeInTheDocument()
    expect(screen.getByText('原文 · 已审计')).toBeInTheDocument()
    expect(ctrl.revealCalls).toEqual([fieldValueHit.id])
    // 点击眼睛不打开详情抽屉
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument()

    // 再点闭眼按钮：立即隐藏恢复脱敏样本，且不再发请求
    const hideBtn = screen.getByRole('button', { name: '隐藏未脱敏数据' })
    fireEvent.click(hideBtn)
    expect(screen.queryByText('13800138000')).not.toBeInTheDocument()
    expect(screen.getByText('138****8000')).toBeInTheDocument()
    expect(ctrl.revealCalls).toEqual([fieldValueHit.id])
  })

  it('单条互斥：展开 A 行后再点 B 行眼睛，A 行立即恢复脱敏，仅 B 行显示原文（含截断标记）', async () => {
    useAuthStore.setState({
      user: makeUser(['api_runtime.read', 'api_data.raw_sample.read']),
      csrfToken: 'csrf-1',
      initialized: true,
    })
    renderPage()
    await screen.findByText('138****8000')

    // 展开 A 行（fieldValueHit）
    const eyeButtons = screen.getAllByRole('button', { name: '查看未脱敏数据' })
    fireEvent.click(eyeButtons[1])
    expect(await screen.findByText('13800138000')).toBeInTheDocument()

    // 再点 B 行（fieldCredentialHit）眼睛：A 行恢复脱敏，仅 B 行展示原文与内容已截断标记
    const rowB = screen.getByText('json.password').closest('tr') as HTMLElement
    fireEvent.click(within(rowB).getByRole('button', { name: '查看未脱敏数据' }))

    expect(await screen.findByText('SuperSecret#2026')).toBeInTheDocument()
    expect(screen.getByText('内容已截断')).toBeInTheDocument()
    expect(screen.queryByText('13800138000')).not.toBeInTheDocument()
    expect(screen.getByText('138****8000')).toBeInTheDocument()
    expect(ctrl.revealCalls).toEqual([fieldValueHit.id, fieldCredentialHit.id])
  })

  it('has_raw_sample=false 时眼睛按钮禁用且不发请求', async () => {
    useAuthStore.setState({
      user: makeUser(['api_runtime.read', 'api_data.raw_sample.read']),
      csrfToken: 'csrf-1',
      initialized: true,
    })
    renderPage()
    await screen.findByText('query.phone')

    const rowNoSample = screen.getByText('query.phone').closest('tr') as HTMLElement
    const disabledEye = within(rowNoSample).getByRole('button', { name: '查看未脱敏数据' })
    expect(disabledEye).toBeDisabled()
    fireEvent.click(disabledEye)
    expect(ctrl.revealCalls).toEqual([])
  })

  it('详情抽屉：展示完整字段与特征、支持抽屉内按需揭秘，关闭或切换记录时自动清零明文', async () => {
    useAuthStore.setState({
      user: makeUser(['api_runtime.read', 'api_data.raw_sample.read']),
      csrfToken: 'csrf-1',
      initialized: true,
    })
    renderPage()
    const detailButtons = await screen.findAllByRole('button', { name: '详情' })

    // 第 1 条：仅字段名识别兜底文案与基础字段展示
    fireEvent.click(detailButtons[0])
    const drawer = await screen.findByRole('dialog')
    expect(within(drawer).getByText('敏感字段详情')).toBeInTheDocument()
    expect(within(drawer).getByText('query.phone')).toBeInTheDocument()
    expect(within(drawer).getByText('仅字段名识别，暂无值级脱敏样本')).toBeInTheDocument()
    expect(within(drawer).getByText('sensitive.in_query')).toBeInTheDocument()
    expect(within(drawer).getByText('运行时识别')).toBeInTheDocument()
    expect(within(drawer).getByText('查询参数')).toBeInTheDocument()
    expect(within(drawer).getByText('ev-1')).toBeInTheDocument()
    expect(within(drawer).getByRole('button', { name: '查看未脱敏数据' })).toBeDisabled()

    // 切换查看第 2 条并在抽屉内点击眼睛揭秘
    fireEvent.click(detailButtons[1])
    expect(within(drawer).getByText('json.contact')).toBeInTheDocument()
    expect(within(drawer).getByText('138****8000')).toBeInTheDocument()
    fireEvent.click(within(drawer).getByRole('button', { name: '查看未脱敏数据' }))
    expect(await within(drawer).findByText('13800138000')).toBeInTheDocument()
    expect(within(drawer).getByText('原文 · 已审计')).toBeInTheDocument()

    // 关闭详情抽屉：抽屉关闭且列表中内存明文同步清零，恢复脱敏样本
    const closeBtn = within(drawer).getByRole('button', { name: 'Close' })
    fireEvent.click(closeBtn)
    await waitFor(() => {
      expect(screen.queryByText('13800138000')).not.toBeInTheDocument()
    })
    expect(screen.getByText('138****8000')).toBeInTheDocument()
  })

  it('筛选条件或翻页变化时自动清零内存明文', async () => {
    ctrl.total = 40
    useAuthStore.setState({
      user: makeUser(['api_runtime.read', 'api_data.raw_sample.read']),
      csrfToken: 'csrf-1',
      initialized: true,
    })
    renderPage()
    await screen.findByText('138****8000')

    // 先展开明文
    const row = screen.getByText('json.contact').closest('tr') as HTMLElement
    fireEvent.click(within(row).getByRole('button', { name: '查看未脱敏数据' }))
    expect(await screen.findByText('13800138000')).toBeInTheDocument()

    // 切换第 2 页：明文立即清除，待第 2 页数据返回后展示脱敏样本
    const page2 = screen.getByTitle('2')
    fireEvent.click(page2)
    await waitFor(() => {
      expect(screen.queryByText('13800138000')).not.toBeInTheDocument()
    })
    expect(await screen.findByText('138****8000')).toBeInTheDocument()
    expect(ctrl.listCalls.some((u) => u.includes('page=2'))).toBe(true)

    // 再次展开明文后切换方向筛选：明文立即清除
    const rowAgain = screen.getByText('json.contact').closest('tr') as HTMLElement
    fireEvent.click(within(rowAgain).getByRole('button', { name: '查看未脱敏数据' }))
    expect(await screen.findByText('13800138000')).toBeInTheDocument()

    const directionCandidates = screen.getAllByText('方向')
    const directionPlaceholder =
      directionCandidates.find((el) => el.closest('.ant-select-placeholder')) ?? directionCandidates[0]
    fireEvent.mouseDown(directionPlaceholder)
    const reqOptions = await screen.findAllByText('请求')
    const reqOption = reqOptions.find((el) => el.closest('.ant-select-item-option-content'))
    expect(reqOption).toBeTruthy()
    fireEvent.click(reqOption as HTMLElement)

    await waitFor(() => {
      expect(screen.queryByText('13800138000')).not.toBeInTheDocument()
    })
    expect(await screen.findByText('138****8000')).toBeInTheDocument()
    expect(ctrl.listCalls.some((u) => u.includes('direction=REQUEST'))).toBe(true)
  })

  it.each([
    { status: 403, code: 'FORBIDDEN', msg: '无权限查看未脱敏样本' },
    { status: 409, code: 'NO_SAMPLE', msg: '该字段暂无可查看的加密原始样本' },
    { status: 503, code: 'KEY_UNAVAILABLE', msg: '敏感样本解密密钥不可用' },
  ])('揭秘返回 $status 时通过错误提示明确反馈且不展示明文', async ({ status, code, msg }) => {
    ctrl.revealError = { status, code, message: msg }
    useAuthStore.setState({
      user: makeUser(['api_runtime.read', 'api_data.raw_sample.read']),
      csrfToken: 'csrf-1',
      initialized: true,
    })
    renderPage()
    await screen.findByText('138****8000')

    const row = screen.getByText('json.contact').closest('tr') as HTMLElement
    fireEvent.click(within(row).getByRole('button', { name: '查看未脱敏数据' }))

    expect(await screen.findByText(msg)).toBeInTheDocument()
    expect(screen.queryByText('13800138000')).not.toBeInTheDocument()
    expect(screen.getByText('138****8000')).toBeInTheDocument()
  })

  it('揭秘后满 60 秒自动隐藏并清空内存明文', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true })
    useAuthStore.setState({
      user: makeUser(['api_runtime.read', 'api_data.raw_sample.read']),
      csrfToken: 'csrf-1',
      initialized: true,
    })
    renderPage()
    await screen.findByText('138****8000')

    const row = screen.getByText('json.contact').closest('tr') as HTMLElement
    fireEvent.click(within(row).getByRole('button', { name: '查看未脱敏数据' }))
    expect(await screen.findByText('13800138000')).toBeInTheDocument()

    // 59 秒时仍可见
    act(() => {
      vi.advanceTimersByTime(59_000)
    })
    expect(screen.getByText('13800138000')).toBeInTheDocument()

    // 满 60 秒自动隐藏并恢复脱敏样本
    act(() => {
      vi.advanceTimersByTime(1_000)
    })
    expect(screen.queryByText('13800138000')).not.toBeInTheDocument()
    expect(screen.getByText('138****8000')).toBeInTheDocument()
  })

  it('无 api_data.manage 权限：不显示勾选列与批量删除按钮', async () => {
    useAuthStore.setState({ user: makeUser(['api_runtime.read']), csrfToken: null, initialized: true })
    renderPage()
    await screen.findAllByText('POST /v1/orders')
    expect(screen.queryByRole('checkbox')).not.toBeInTheDocument()
    expect(screen.queryByRole('button', { name: /批量删除/ })).not.toBeInTheDocument()
  })

  it('有 api_data.manage 权限：勾选后批量删除一次提交全部 ID', async () => {
    ctrl.items = [fieldNameHit, fieldValueHit]
    useAuthStore.setState({
      user: makeUser(['api_runtime.read', 'api_data.manage']),
      csrfToken: null,
      initialized: true,
    })
    renderPage()
    await screen.findAllByText('POST /v1/orders')
    const checkboxes = screen.getAllByRole('checkbox')
    fireEvent.click(checkboxes[1])
    fireEvent.click(checkboxes[2])
    fireEvent.click(screen.getByRole('button', { name: /批量删除（2）/ }))
    const okBtn = await screen.findByRole('button', { name: /^删\s*除$/ })
    fireEvent.click(okBtn)
    await screen.findByText('已删除 2 条敏感字段')
    expect(ctrl.batchDeleteBodies).toEqual([
      { ids: [fieldNameHit.id, fieldValueHit.id] },
    ])
  })
})
