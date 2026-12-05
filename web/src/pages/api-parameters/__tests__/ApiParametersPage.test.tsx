import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import {
  fireEvent,
  render,
  screen,
  waitFor,
  within,
} from '@testing-library/react'
import { MemoryRouter, useNavigate } from 'react-router-dom'
import { App as AntdApp } from 'antd'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import ApiParametersPage from '../ApiParametersPage'
import { useAuthStore } from '../../../stores/auth'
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

const endpointsData = {
  items: [
    {
      id: 'e1',
      http_method: 'POST',
      normalized_path: '/v1/orders',
      endpoint_key: 'POST /v1/orders',
      api_confidence: 0.9,
      asset_status: 'CONFIRMED',
      learning_status: 'LEARNED',
      is_api: true,
      hit_count: 8,
      first_seen_at: '2026-07-01T10:00:00Z',
      last_seen_at: '2026-07-22T09:00:00Z',
    },
  ],
  page: 1,
  page_size: 100,
  total: 1,
}

const versionsData = {
  items: [
    {
      id: 'm1',
      api_endpoint_id: 'e1',
      endpoint_key: 'POST /v1/orders',
      status: 'FORMAL',
      schema: { note: 'string' },
      content_hash: 'abcdef1234567890',
      version_number: 1,
      change_summary: '',
      created_reason: 'MANUAL',
      created_at: '2026-07-19T02:00:00Z',
      confirmed_at: '2026-07-19T03:00:00Z',
    },
  ],
  page: 1,
  page_size: 100,
  total: 1,
}

const parameter = {
  id: 'p1',
  model_version_id: 'm1',
  direction: 'REQUEST',
  location: 'BODY',
  structured_path: 'note',
  parameter_name: 'note',
  base_type: 'string',
  semantic_type: '',
  required: true,
  nullable: true,
  empty_allowed: true,
  observed_constraints: {},
  recommended_constraints: {},
  confirmed_constraints: { max_length: 32, enum: ['A', 'B'] },
  sensitivity_level: 'LOW',
  confidence: 1,
  created_at: '2026-07-20T02:00:00Z',
}

const siteSummaryData = {
  items: [],
  unassigned: 1,
}

function renderPage(initialEntries?: string[]) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  return render(
    <QueryClientProvider client={qc}>
      <MemoryRouter initialEntries={initialEntries}>
        <AntdApp>
          <ApiParametersPage />
        </AntdApp>
      </MemoryRouter>
    </QueryClientProvider>,
  )
}

function NavHelper({ to, label }: { to: string; label: string }) {
  const navigate = useNavigate()
  return (
    <button type="button" onClick={() => navigate(to)}>
      {label}
    </button>
  )
}

describe('ApiParametersPage', () => {
  let patchBodies: unknown[]

  beforeEach(() => {
    patchBodies = []
    vi.stubGlobal(
      'fetch',
      vi.fn((input: RequestInfo | URL, init?: RequestInit) => {
        const url = String(input)
        if (
          url.includes('/api-security/parameters/p1') &&
          init?.method === 'PATCH'
        ) {
          patchBodies.push(JSON.parse(String(init.body)))
          return Promise.resolve(
            jsonResponse(200, {
              code: 'SUCCESS',
              message: '已保存',
              data: { parameter },
            }),
          )
        }
        if (url.includes('/api-security/models/m1/parameters')) {
          return Promise.resolve(
            jsonResponse(200, {
              code: 'SUCCESS',
              message: 'ok',
              data: { items: [parameter], page: 1, page_size: 20, total: 1 },
            }),
          )
        }
        if (url.includes('/api-security/endpoints/site-summary')) {
          return Promise.resolve(
            jsonResponse(200, {
              code: 'SUCCESS',
              message: 'ok',
              data: siteSummaryData,
            }),
          )
        }
        if (url.includes('/api-security/endpoints/e1/models')) {
          return Promise.resolve(
            jsonResponse(200, {
              code: 'SUCCESS',
              message: 'ok',
              data: versionsData,
            }),
          )
        }
        if (url.includes('/api-security/endpoints')) {
          return Promise.resolve(
            jsonResponse(200, {
              code: 'SUCCESS',
              message: 'ok',
              data: endpointsData,
            }),
          )
        }
        return Promise.reject(new Error(`unexpected url: ${url}`))
      }),
    )
  })

  afterEach(() => {
    vi.unstubAllGlobals()
  })

  it('编辑抽屉：预填确认约束，PATCH 提交体含 confirmed_constraints（钉死词汇）', async () => {
    useAuthStore.setState({
      user: makeUser(['api_parameter.read', 'api_parameter.edit']),
      csrfToken: null,
      initialized: true,
    })
    renderPage()

    // 打开编辑抽屉
    fireEvent.click(await screen.findByRole('button', { name: '编辑' }))
    const drawer = await screen.findByRole('dialog')

    // 预填：max_length=32、enum 标签 A/B
    await waitFor(() => {
      expect(screen.getByLabelText('最大长度（字符数）')).toHaveValue('32')
    })
    expect(drawer.textContent).toContain('A')
    expect(drawer.textContent).toContain('B')

    // 修改：填入数值下界 minimum=5，清空 max_length
    fireEvent.change(screen.getByLabelText('数值下界'), {
      target: { value: '5' },
    })
    fireEvent.change(screen.getByLabelText('最大长度（字符数）'), {
      target: { value: '' },
    })

    fireEvent.click(screen.getByRole('button', { name: '保 存' }))

    await waitFor(() => expect(patchBodies).toHaveLength(1))
    const body = patchBodies[0] as Record<string, unknown>
    expect(body.required).toBe(true)
    expect(body.nullable).toBe(true)
    expect(body.empty_allowed).toBe(true)
    expect(body.sensitivity_level).toBe('LOW')
    expect(body.confirmed_constraints).toEqual({ minimum: 5, enum: ['A', 'B'] })
  })

  it('语义类型：预填、修改后随 PATCH 透传', async () => {
    useAuthStore.setState({
      user: makeUser(['api_parameter.read', 'api_parameter.edit']),
      csrfToken: null,
      initialized: true,
    })
    const semParameter = { ...parameter, semantic_type: 'email' }
    ;(fetch as unknown as ReturnType<typeof vi.fn>).mockImplementation(
      (input: RequestInfo | URL, init?: RequestInit) => {
        const url = String(input)
        if (
          url.includes('/api-security/parameters/p1') &&
          init?.method === 'PATCH'
        ) {
          patchBodies.push(JSON.parse(String(init.body)))
          return Promise.resolve(
            jsonResponse(200, {
              code: 'SUCCESS',
              message: '已保存',
              data: { parameter: semParameter },
            }),
          )
        }
        if (url.includes('/api-security/models/m1/parameters')) {
          return Promise.resolve(
            jsonResponse(200, {
              code: 'SUCCESS',
              message: 'ok',
              data: { items: [semParameter], page: 1, page_size: 20, total: 1 },
            }),
          )
        }
        if (url.includes('/api-security/endpoints/site-summary')) {
          return Promise.resolve(
            jsonResponse(200, {
              code: 'SUCCESS',
              message: 'ok',
              data: siteSummaryData,
            }),
          )
        }
        if (url.includes('/api-security/endpoints/e1/models')) {
          return Promise.resolve(
            jsonResponse(200, {
              code: 'SUCCESS',
              message: 'ok',
              data: versionsData,
            }),
          )
        }
        if (url.includes('/api-security/endpoints')) {
          return Promise.resolve(
            jsonResponse(200, {
              code: 'SUCCESS',
              message: 'ok',
              data: endpointsData,
            }),
          )
        }
        return Promise.reject(new Error(`unexpected url: ${url}`))
      },
    )
    renderPage()

    fireEvent.click(await screen.findByRole('button', { name: '编辑' }))
    await screen.findByRole('dialog')
    // 预填 email；改为 phone 后提交
    await waitFor(() => {
      expect(screen.getByLabelText('语义类型')).toHaveValue('email')
    })
    fireEvent.change(screen.getByLabelText('语义类型'), {
      target: { value: 'phone' },
    })
    fireEvent.click(screen.getByRole('button', { name: '保 存' }))

    await waitFor(() => expect(patchBodies).toHaveLength(1))
    expect((patchBodies[0] as Record<string, unknown>).semantic_type).toBe(
      'phone',
    )
  })

  it('全部约束留空时 confirmed_constraints 提交为 {}（清空语义）', async () => {
    useAuthStore.setState({
      user: makeUser(['api_parameter.read', 'api_parameter.edit']),
      csrfToken: null,
      initialized: true,
    })
    renderPage()

    fireEvent.click(await screen.findByRole('button', { name: '编辑' }))
    await screen.findByRole('dialog')
    await waitFor(() => {
      expect(screen.getByLabelText('最大长度（字符数）')).toHaveValue('32')
    })

    // 清空 max_length 与 enum 后提交
    fireEvent.change(screen.getByLabelText('最大长度（字符数）'), {
      target: { value: '' },
    })
    for (const close of document.querySelectorAll(
      '.ant-select-selection-item-remove',
    )) {
      fireEvent.click(close)
    }
    fireEvent.click(screen.getByRole('button', { name: '保 存' }))

    await waitFor(() => expect(patchBodies).toHaveLength(1))
    expect(
      (patchBodies[0] as Record<string, unknown>).confirmed_constraints,
    ).toEqual({})
  })

  it('无 edit 权限：不显示行内编辑入口', async () => {
    useAuthStore.setState({
      user: makeUser(['api_parameter.read']),
      csrfToken: null,
      initialized: true,
    })
    renderPage()
    expect(await screen.findByText('note')).toBeInTheDocument()
    expect(
      screen.queryByRole('button', { name: '编辑' }),
    ).not.toBeInTheDocument()
  })

  it('四层视图：观测/推荐/确认/运行时生效约束四列同屏展示中文约束键与布尔值', async () => {
    useAuthStore.setState({
      user: makeUser(['api_parameter.read']),
      csrfToken: null,
      initialized: true,
    })
    const richParameter = {
      ...parameter,
      observed_constraints: { max_length: 64, enum_suspected: true },
      recommended_constraints: { max_length: 48, nullable: false },
      confirmed_constraints: { max_length: 32 },
    }
    ;(fetch as unknown as ReturnType<typeof vi.fn>).mockImplementation(
      (input: RequestInfo | URL) => {
        const url = String(input)
        if (url.includes('/api-security/models/m1/parameters')) {
          return Promise.resolve(
            jsonResponse(200, {
              code: 'SUCCESS',
              message: 'ok',
              data: {
                items: [richParameter],
                page: 1,
                page_size: 20,
                total: 1,
              },
            }),
          )
        }
        if (url.includes('/api-security/endpoints/site-summary')) {
          return Promise.resolve(
            jsonResponse(200, {
              code: 'SUCCESS',
              message: 'ok',
              data: siteSummaryData,
            }),
          )
        }
        if (url.includes('/api-security/endpoints/e1/models')) {
          return Promise.resolve(
            jsonResponse(200, {
              code: 'SUCCESS',
              message: 'ok',
              data: versionsData,
            }),
          )
        }
        if (url.includes('/api-security/endpoints')) {
          return Promise.resolve(
            jsonResponse(200, {
              code: 'SUCCESS',
              message: 'ok',
              data: endpointsData,
            }),
          )
        }
        return Promise.reject(new Error(`unexpected url: ${url}`))
      },
    )
    renderPage()

    const table = (await screen.findAllByRole('table'))[0]
    const headers = within(table)
      .getAllByRole('columnheader')
      .map((th) => th.textContent ?? '')
    expect(headers.some((h) => h.includes('观测约束'))).toBe(true)
    expect(headers.some((h) => h.includes('推荐约束'))).toBe(true)
    expect(headers.some((h) => h.includes('确认约束'))).toBe(true)
    expect(headers.some((h) => h.includes('运行时生效约束'))).toBe(true)

    // 行内容：中文约束键 + 布尔转「是/否」；运行时生效约束 = 确认约束（最大长度：32 出现两次）
    await waitFor(() => expect(table.textContent).toContain('最大长度：64'))
    expect(table.textContent).toContain('疑似枚举：是')
    expect(table.textContent).toContain('最大长度：48')
    expect(table.textContent).toContain('允许为空：否')
    expect(table.textContent?.match(/最大长度：32/g)).toHaveLength(2)
    expect(table.textContent).not.toContain('max_length')
  })

  it('默认启用「仅看有模型的接口」并优先选择正式版而非最新候选版', async () => {
    useAuthStore.setState({
      user: makeUser(['api_parameter.read']),
      csrfToken: null,
      initialized: true,
    })
    const requestedUrls: string[] = []
    const multiVersions = {
      items: [
        {
          id: 'm2',
          api_endpoint_id: 'e1',
          endpoint_key: 'POST /v1/orders',
          status: 'CANDIDATE',
          schema: {},
          content_hash: '2222222222222222',
          version_number: 2,
          change_summary: '',
          created_reason: 'manual',
          created_at: '2026-07-21T02:00:00Z',
        },
        versionsData.items[0],
      ],
      page: 1,
      page_size: 100,
      total: 2,
    }
    ;(fetch as unknown as ReturnType<typeof vi.fn>).mockImplementation(
      (input: RequestInfo | URL) => {
        const url = String(input)
        requestedUrls.push(url)
        if (url.includes('/api-security/endpoints/site-summary')) {
          return Promise.resolve(
            jsonResponse(200, {
              code: 'SUCCESS',
              message: 'ok',
              data: { items: [], unassigned: 1 },
            }),
          )
        }
        if (url.includes('/api-security/models/m1/parameters')) {
          return Promise.resolve(
            jsonResponse(200, {
              code: 'SUCCESS',
              message: 'ok',
              data: { items: [parameter], page: 1, page_size: 20, total: 1 },
            }),
          )
        }
        if (url.includes('/api-security/endpoints/e1/models')) {
          return Promise.resolve(
            jsonResponse(200, {
              code: 'SUCCESS',
              message: 'ok',
              data: multiVersions,
            }),
          )
        }
        if (url.includes('/api-security/endpoints')) {
          return Promise.resolve(
            jsonResponse(200, {
              code: 'SUCCESS',
              message: 'ok',
              data: {
                ...endpointsData,
                items: [{ ...endpointsData.items[0], model_version_count: 2 }],
              },
            }),
          )
        }
        return Promise.reject(new Error(`unexpected url: ${url}`))
      },
    )

    renderPage()

    expect(await screen.findByText('note')).toBeInTheDocument()
    expect(
      screen.getByRole('checkbox', { name: '仅看有模型的接口' }),
    ).toBeChecked()
    expect(
      requestedUrls.some(
        (u) =>
          u.includes('/api-security/endpoints?') &&
          u.includes('has_model=true'),
      ),
    ).toBe(true)
    expect(
      requestedUrls.some((u) =>
        u.includes('/api-security/models/m1/parameters'),
      ),
    ).toBe(true)
    expect(
      requestedUrls.some((u) =>
        u.includes('/api-security/models/m2/parameters'),
      ),
    ).toBe(false)
  })

  it('尚无已建模接口时提示发现接口总数，点击「查看全部接口」可切换并展示单接口无模型引导与启动学习', async () => {
    useAuthStore.setState({
      user: makeUser([
        'api_parameter.read',
        'api_asset.read',
        'api_learning.read',
        'api_learning.start',
        'api_model.read',
      ]),
      csrfToken: null,
      initialized: true,
    })
    const startedUrls: string[] = []
    const heartbeatEndpoint = {
      id: 'e-hb',
      http_method: 'POST',
      normalized_path: '/admin-api/customer/messages/heartbeat',
      endpoint_key: 'POST /admin-api/customer/messages/heartbeat',
      api_confidence: 0.9,
      asset_status: 'DISCOVERED',
      learning_status: 'NOT_STARTED',
      is_api: true,
      hit_count: 42,
      first_seen_at: '2026-07-01T10:00:00Z',
      last_seen_at: '2026-07-22T09:00:00Z',
    }
    ;(fetch as unknown as ReturnType<typeof vi.fn>).mockImplementation(
      (input: RequestInfo | URL, init?: RequestInit) => {
        const url = String(input)
        if (url.includes('/api-security/endpoints/site-summary')) {
          return Promise.resolve(
            jsonResponse(200, {
              code: 'SUCCESS',
              message: 'ok',
              data: {
                items: [
                  {
                    application_id: 'a1',
                    application_name: '后台',
                    endpoint_count: 12,
                  },
                ],
                unassigned: 3,
              },
            }),
          )
        }
        if (
          url.includes('/api-security/endpoints/e-hb/learning/start') &&
          init?.method === 'POST'
        ) {
          startedUrls.push(url)
          return Promise.resolve(
            jsonResponse(200, {
              code: 'SUCCESS',
              message: '已启动学习',
              data: { message: '已启动学习' },
            }),
          )
        }
        if (url.includes('/api-security/endpoints/e-hb/models')) {
          return Promise.resolve(
            jsonResponse(200, {
              code: 'SUCCESS',
              message: 'ok',
              data: { items: [], page: 1, page_size: 100, total: 0 },
            }),
          )
        }
        if (
          url.includes('/api-security/endpoints?') &&
          url.includes('has_model=true')
        ) {
          return Promise.resolve(
            jsonResponse(200, {
              code: 'SUCCESS',
              message: 'ok',
              data: { items: [], page: 1, page_size: 100, total: 0 },
            }),
          )
        }
        if (url.includes('/api-security/endpoints?')) {
          return Promise.resolve(
            jsonResponse(200, {
              code: 'SUCCESS',
              message: 'ok',
              data: {
                items: [heartbeatEndpoint],
                page: 1,
                page_size: 100,
                total: 1,
              },
            }),
          )
        }
        return Promise.reject(new Error(`unexpected url: ${url}`))
      },
    )

    renderPage()

    expect(
      await screen.findByText('暂无已生成模型版本的接口'),
    ).toBeInTheDocument()
    expect(
      screen.getByText(/当前已发现 15 个 API 接口，但均未生成模型版本/),
    ).toBeInTheDocument()

    // 切换到查看全部接口
    fireEvent.click(screen.getByRole('button', { name: '查看全部接口' }))

    expect(
      await screen.findByText('当前接口尚未生成模型版本'),
    ).toBeInTheDocument()
    expect(
      screen.getByText(
        /接口「POST \/admin-api\/customer\/messages\/heartbeat」/,
      ),
    ).toBeInTheDocument()

    // 点击启动学习并确认弹窗
    fireEvent.click(screen.getByRole('button', { name: '启动学习' }))
    const dialog = await screen.findByRole('dialog')
    fireEvent.click(within(dialog).getByRole('button', { name: /确\s*定|OK/i }))

    await waitFor(() => expect(startedUrls).toHaveLength(1))
    expect(startedUrls[0]).toContain(
      '/api-security/endpoints/e-hb/learning/start',
    )
  })

  it('接口学习中无模型版本时展示学习中提示；支持 URL endpoint_id 深链定位', async () => {
    useAuthStore.setState({
      user: makeUser([
        'api_parameter.read',
        'api_learning.read',
        'api_model.read',
      ]),
      csrfToken: null,
      initialized: true,
    })
    const learningEp = {
      ...endpointsData.items[0],
      id: 'e-learn',
      endpoint_key: 'POST /v1/login',
      learning_status: 'LEARNING',
    }
    ;(fetch as unknown as ReturnType<typeof vi.fn>).mockImplementation(
      (input: RequestInfo | URL) => {
        const url = String(input)
        if (url.includes('/api-security/endpoints/site-summary')) {
          return Promise.resolve(
            jsonResponse(200, {
              code: 'SUCCESS',
              message: 'ok',
              data: { items: [], unassigned: 1 },
            }),
          )
        }
        if (url.includes('/api-security/endpoints/e-learn/models')) {
          return Promise.resolve(
            jsonResponse(200, {
              code: 'SUCCESS',
              message: 'ok',
              data: { items: [], page: 1, page_size: 100, total: 0 },
            }),
          )
        }
        if (url.includes('/api-security/endpoints')) {
          return Promise.resolve(
            jsonResponse(200, {
              code: 'SUCCESS',
              message: 'ok',
              data: { items: [learningEp], page: 1, page_size: 100, total: 1 },
            }),
          )
        }
        return Promise.reject(new Error(`unexpected url: ${url}`))
      },
    )

    renderPage(['/api-parameters?endpoint_id=e-learn'])

    expect(
      screen.getByRole('checkbox', { name: '仅看有模型的接口' }),
    ).not.toBeChecked()
    expect(
      await screen.findByText('当前接口正在学习中，尚未生成模型版本'),
    ).toBeInTheDocument()
    expect(
      screen.getByRole('button', { name: '查看学习进度' }),
    ).toBeInTheDocument()
  })

  it('候选版本参数为空时按 confirm 权限展示「前往确认冻结」', async () => {
    useAuthStore.setState({
      user: makeUser([
        'api_parameter.read',
        'api_model.read',
        'api_model.confirm',
      ]),
      csrfToken: null,
      initialized: true,
    })
    const candidateOnly = {
      items: [
        {
          id: 'm-cand',
          api_endpoint_id: 'e1',
          endpoint_key: 'POST /v1/orders',
          status: 'CANDIDATE',
          schema: { id: 'string' },
          content_hash: '3333333333333333',
          version_number: 1,
          change_summary: '',
          created_reason: 'manual',
          created_at: '2026-07-21T02:00:00Z',
        },
      ],
      page: 1,
      page_size: 100,
      total: 1,
    }
    ;(fetch as unknown as ReturnType<typeof vi.fn>).mockImplementation(
      (input: RequestInfo | URL) => {
        const url = String(input)
        if (url.includes('/api-security/endpoints/site-summary')) {
          return Promise.resolve(
            jsonResponse(200, {
              code: 'SUCCESS',
              message: 'ok',
              data: { items: [], unassigned: 1 },
            }),
          )
        }
        if (url.includes('/api-security/models/m-cand/parameters')) {
          return Promise.resolve(
            jsonResponse(200, {
              code: 'SUCCESS',
              message: 'ok',
              data: { items: [], page: 1, page_size: 20, total: 0 },
            }),
          )
        }
        if (url.includes('/api-security/endpoints/e1/models')) {
          return Promise.resolve(
            jsonResponse(200, {
              code: 'SUCCESS',
              message: 'ok',
              data: candidateOnly,
            }),
          )
        }
        if (url.includes('/api-security/endpoints')) {
          return Promise.resolve(
            jsonResponse(200, {
              code: 'SUCCESS',
              message: 'ok',
              data: endpointsData,
            }),
          )
        }
        return Promise.reject(new Error(`unexpected url: ${url}`))
      },
    )

    renderPage()

    expect(
      await screen.findByText('当前候选版本（v1）暂无参数记录'),
    ).toBeInTheDocument()
    expect(
      screen.getByRole('button', { name: '前往确认冻结' }),
    ).toBeInTheDocument()
  })

  it('评审中版本（IN_REVIEW）参数为空时提示确认冻结物化，无 confirm 权限显示「查看模型版本」', async () => {
    const inReviewOnly = {
      items: [
        {
          id: 'm-rev',
          api_endpoint_id: 'e1',
          endpoint_key: 'POST /v1/orders',
          status: 'IN_REVIEW',
          schema: { id: 'string' },
          content_hash: '4444444444444444',
          version_number: 2,
          change_summary: '',
          created_reason: 'manual',
          created_at: '2026-07-21T02:00:00Z',
        },
      ],
      page: 1,
      page_size: 100,
      total: 1,
    }
    ;(fetch as unknown as ReturnType<typeof vi.fn>).mockImplementation(
      (input: RequestInfo | URL) => {
        const url = String(input)
        if (url.includes('/api-security/endpoints/site-summary')) {
          return Promise.resolve(
            jsonResponse(200, {
              code: 'SUCCESS',
              message: 'ok',
              data: siteSummaryData,
            }),
          )
        }
        if (url.includes('/api-security/models/m-rev/parameters')) {
          return Promise.resolve(
            jsonResponse(200, {
              code: 'SUCCESS',
              message: 'ok',
              data: { items: [], page: 1, page_size: 20, total: 0 },
            }),
          )
        }
        if (url.includes('/api-security/endpoints/e1/models')) {
          return Promise.resolve(
            jsonResponse(200, {
              code: 'SUCCESS',
              message: 'ok',
              data: inReviewOnly,
            }),
          )
        }
        if (url.includes('/api-security/endpoints')) {
          return Promise.resolve(
            jsonResponse(200, {
              code: 'SUCCESS',
              message: 'ok',
              data: endpointsData,
            }),
          )
        }
        return Promise.reject(new Error(`unexpected url: ${url}`))
      },
    )

    // 1. 有 confirm 权限：展示「前往确认冻结」
    useAuthStore.setState({
      user: makeUser([
        'api_parameter.read',
        'api_model.read',
        'api_model.confirm',
      ]),
      csrfToken: null,
      initialized: true,
    })
    const first = renderPage()
    expect(
      await screen.findByText('当前评审中版本（v2）暂无参数记录'),
    ).toBeInTheDocument()
    expect(
      screen.getByRole('button', { name: '前往确认冻结' }),
    ).toBeInTheDocument()
    first.unmount()

    // 2. 只读用户（无 api_model.confirm）：仅展示「查看模型版本」
    useAuthStore.setState({
      user: makeUser(['api_parameter.read', 'api_model.read']),
      csrfToken: null,
      initialized: true,
    })
    renderPage()
    expect(
      await screen.findByText('当前评审中版本（v2）暂无参数记录'),
    ).toBeInTheDocument()
    expect(
      screen.getByRole('button', { name: '查看模型版本' }),
    ).toBeInTheDocument()
    expect(
      screen.queryByRole('button', { name: '前往确认冻结' }),
    ).not.toBeInTheDocument()
  })

  it('只读权限无 api_learning.start 时空列表 CTA 展示「前往接口资产」而非「前往接口资产启动学习」', async () => {
    useAuthStore.setState({
      user: makeUser([
        'api_parameter.read',
        'api_asset.read',
        'api_model.read',
      ]),
      csrfToken: null,
      initialized: true,
    })
    ;(fetch as unknown as ReturnType<typeof vi.fn>).mockImplementation(
      (input: RequestInfo | URL) => {
        const url = String(input)
        if (url.includes('/api-security/endpoints/site-summary')) {
          return Promise.resolve(
            jsonResponse(200, {
              code: 'SUCCESS',
              message: 'ok',
              data: { items: [], unassigned: 5 },
            }),
          )
        }
        if (url.includes('/api-security/endpoints')) {
          return Promise.resolve(
            jsonResponse(200, {
              code: 'SUCCESS',
              message: 'ok',
              data: { items: [], page: 1, page_size: 100, total: 0 },
            }),
          )
        }
        return Promise.reject(new Error(`unexpected url: ${url}`))
      },
    )

    renderPage()

    expect(
      await screen.findByText('暂无已生成模型版本的接口'),
    ).toBeInTheDocument()
    expect(
      screen.getByRole('button', { name: '前往接口资产' }),
    ).toBeInTheDocument()
    expect(
      screen.queryByRole('button', { name: '前往接口资产启动学习' }),
    ).not.toBeInTheDocument()
  })

  it('深链超出前 100 条接口时通过单接口详情回补，不展示原始 UUID 也不误判空列表或错误展示启动学习', async () => {
    useAuthStore.setState({
      user: makeUser([
        'api_parameter.read',
        'api_learning.read',
        'api_learning.start',
        'api_model.read',
      ]),
      csrfToken: null,
      initialized: true,
    })
    const deepEp = {
      ...endpointsData.items[0],
      id: 'e-deep-101',
      endpoint_key: 'POST /v1/deep-learning',
      learning_status: 'LEARNING',
    }
    ;(fetch as unknown as ReturnType<typeof vi.fn>).mockImplementation(
      (input: RequestInfo | URL) => {
        const url = String(input)
        if (url.includes('/api-security/endpoints/site-summary')) {
          return Promise.resolve(
            jsonResponse(200, {
              code: 'SUCCESS',
              message: 'ok',
              data: { items: [], unassigned: 120 },
            }),
          )
        }
        if (url.includes('/api-security/endpoints/e-deep-101/models')) {
          return Promise.resolve(
            jsonResponse(200, {
              code: 'SUCCESS',
              message: 'ok',
              data: { items: [], page: 1, page_size: 100, total: 0 },
            }),
          )
        }
        if (url.includes('/api-security/endpoints/e-deep-101')) {
          return Promise.resolve(
            jsonResponse(200, {
              code: 'SUCCESS',
              message: 'ok',
              data: { endpoint: deepEp, daily_requests: 8 },
            }),
          )
        }
        if (url.includes('/api-security/endpoints?')) {
          // 故意返回空列表以验证深链显式 endpointId 不会被空列表分支和禁用下拉框拦截
          return Promise.resolve(
            jsonResponse(200, {
              code: 'SUCCESS',
              message: 'ok',
              data: { items: [], page: 1, page_size: 100, total: 0 },
            }),
          )
        }
        return Promise.reject(new Error(`unexpected url: ${url}`))
      },
    )

    renderPage(['/api-parameters?endpoint_id=e-deep-101'])

    expect(
      await screen.findByText('当前接口正在学习中，尚未生成模型版本'),
    ).toBeInTheDocument()
    expect(
      screen.getByText(/接口「POST \/v1\/deep-learning」正在采集有效样本/),
    ).toBeInTheDocument()
    expect(
      screen.getByText('POST /v1/deep-learning · 学习中'),
    ).toBeInTheDocument()
    expect(screen.queryByText('e-deep-101')).not.toBeInTheDocument()
    expect(screen.queryByText(/暂无已发现的 API 接口/)).not.toBeInTheDocument()
    expect(
      screen.queryByRole('button', { name: '启动学习' }),
    ).not.toBeInTheDocument()
  })

  it('深链激活版本竞态保护：versions 先于 endpoints 返回时等待元数据并优先选中激活版，不误查非激活版', async () => {
    useAuthStore.setState({
      user: makeUser(['api_parameter.read']),
      csrfToken: null,
      initialized: true,
    })
    const requestedUrls: string[] = []
    let resolveEndpoints!: (resp: Response) => void
    const endpointsPromise = new Promise<Response>((resolve) => {
      resolveEndpoints = resolve
    })

    const raceVersions = {
      items: [
        {
          ...versionsData.items[0],
          id: 'm2',
          status: 'FORMAL',
          version_number: 2,
          content_hash: '2222222222222222',
        },
        {
          ...versionsData.items[0],
          id: 'm1',
          status: 'FORMAL',
          version_number: 1,
          content_hash: '1111111111111111',
        },
      ],
      page: 1,
      page_size: 100,
      total: 2,
    }
    ;(fetch as unknown as ReturnType<typeof vi.fn>).mockImplementation(
      (input: RequestInfo | URL) => {
        const url = String(input)
        requestedUrls.push(url)
        if (url.includes('/api-security/endpoints/site-summary')) {
          return Promise.resolve(
            jsonResponse(200, {
              code: 'SUCCESS',
              message: 'ok',
              data: siteSummaryData,
            }),
          )
        }
        if (url.includes('/api-security/endpoints/e1/models')) {
          return Promise.resolve(
            jsonResponse(200, {
              code: 'SUCCESS',
              message: 'ok',
              data: raceVersions,
            }),
          )
        }
        if (url.includes('/api-security/models/m1/parameters')) {
          return Promise.resolve(
            jsonResponse(200, {
              code: 'SUCCESS',
              message: 'ok',
              data: { items: [parameter], page: 1, page_size: 20, total: 1 },
            }),
          )
        }
        if (url.includes('/api-security/models/m2/parameters')) {
          return Promise.resolve(
            jsonResponse(200, {
              code: 'SUCCESS',
              message: 'ok',
              data: { items: [], page: 1, page_size: 20, total: 0 },
            }),
          )
        }
        if (url.includes('/api-security/endpoints?')) {
          return endpointsPromise
        }
        return Promise.reject(new Error(`unexpected url: ${url}`))
      },
    )

    renderPage(['/api-parameters?endpoint_id=e1'])

    // 等待 versionsQuery 先完成
    await waitFor(() => {
      expect(
        requestedUrls.some((u) =>
          u.includes('/api-security/endpoints/e1/models'),
        ),
      ).toBe(true)
    })
    // 在 endpoints 元数据返回前，不应提前锁定非激活版 m2
    expect(
      requestedUrls.some((u) =>
        u.includes('/api-security/models/m2/parameters'),
      ),
    ).toBe(false)
    expect(
      requestedUrls.some((u) =>
        u.includes('/api-security/models/m1/parameters'),
      ),
    ).toBe(false)

    // endpoints 返回 current_model_version_id=m1
    resolveEndpoints(
      jsonResponse(200, {
        code: 'SUCCESS',
        message: 'ok',
        data: {
          ...endpointsData,
          items: [
            {
              ...endpointsData.items[0],
              current_model_version_id: 'm1',
              model_version_count: 2,
            },
          ],
        },
      }),
    )

    expect(await screen.findByText('note')).toBeInTheDocument()
    expect(
      requestedUrls.some((u) =>
        u.includes('/api-security/models/m1/parameters'),
      ),
    ).toBe(true)
    expect(
      requestedUrls.some((u) =>
        u.includes('/api-security/models/m2/parameters'),
      ),
    ).toBe(false)
  })

  it('深链竞态下用户手动选版后，endpoints 返回不应覆盖用户已选版本', async () => {
    useAuthStore.setState({
      user: makeUser(['api_parameter.read']),
      csrfToken: null,
      initialized: true,
    })
    const requestedUrls: string[] = []
    let resolveEndpoints!: (resp: Response) => void
    const endpointsPromise = new Promise<Response>((resolve) => {
      resolveEndpoints = resolve
    })
    const raceVersions = {
      items: [
        {
          ...versionsData.items[0],
          id: 'm2',
          status: 'FORMAL',
          version_number: 2,
          content_hash: '2222222222222222',
        },
        {
          ...versionsData.items[0],
          id: 'm1',
          status: 'FORMAL',
          version_number: 1,
          content_hash: '1111111111111111',
        },
      ],
      page: 1,
      page_size: 100,
      total: 2,
    }
    const paramM2 = {
      ...parameter,
      id: 'p-m2',
      model_version_id: 'm2',
      parameter_name: 'manual_picked_param',
    }
    ;(fetch as unknown as ReturnType<typeof vi.fn>).mockImplementation(
      (input: RequestInfo | URL) => {
        const url = String(input)
        requestedUrls.push(url)
        if (url.includes('/api-security/endpoints/site-summary')) {
          return Promise.resolve(
            jsonResponse(200, {
              code: 'SUCCESS',
              message: 'ok',
              data: siteSummaryData,
            }),
          )
        }
        if (url.includes('/api-security/endpoints/e1/models')) {
          return Promise.resolve(
            jsonResponse(200, {
              code: 'SUCCESS',
              message: 'ok',
              data: raceVersions,
            }),
          )
        }
        if (url.includes('/api-security/models/m2/parameters')) {
          return Promise.resolve(
            jsonResponse(200, {
              code: 'SUCCESS',
              message: 'ok',
              data: { items: [paramM2], page: 1, page_size: 20, total: 1 },
            }),
          )
        }
        if (url.includes('/api-security/models/m1/parameters')) {
          return Promise.resolve(
            jsonResponse(200, {
              code: 'SUCCESS',
              message: 'ok',
              data: { items: [parameter], page: 1, page_size: 20, total: 1 },
            }),
          )
        }
        if (url.includes('/api-security/endpoints?')) {
          return endpointsPromise
        }
        return Promise.reject(new Error(`unexpected url: ${url}`))
      },
    )

    renderPage(['/api-parameters?endpoint_id=e1'])

    await waitFor(() => {
      expect(
        requestedUrls.some((u) =>
          u.includes('/api-security/endpoints/e1/models'),
        ),
      ).toBe(true)
    })

    // 在 endpoints 尚未返回时，用户显式选择 v2 正式（第 3 个 combobox：站点 / 接口 / 模型版本）
    const comboboxes = screen.getAllByRole('combobox')
    fireEvent.mouseDown(comboboxes[2])
    fireEvent.click(await screen.findByText('v2 正式'))

    expect(await screen.findByText('manual_picked_param')).toBeInTheDocument()

    // endpoints 返回 current_model_version_id=m1，不应覆盖用户手动选中的 m2
    resolveEndpoints(
      jsonResponse(200, {
        code: 'SUCCESS',
        message: 'ok',
        data: {
          ...endpointsData,
          items: [
            {
              ...endpointsData.items[0],
              current_model_version_id: 'm1',
              model_version_count: 2,
            },
          ],
        },
      }),
    )

    await waitFor(() => {
      expect(screen.getByText('POST /v1/orders · 2 个版本')).toBeInTheDocument()
    })
    expect(screen.getByText('manual_picked_param')).toBeInTheDocument()
    expect(
      requestedUrls.some((u) =>
        u.includes('/api-security/models/m1/parameters'),
      ),
    ).toBe(false)
  })

  it('启动学习弹窗样本目标对越界与小数执行整数钳位（[10, 100000]）', async () => {
    useAuthStore.setState({
      user: makeUser(['api_parameter.read', 'api_learning.start']),
      csrfToken: null,
      initialized: true,
    })
    const startBodies: unknown[] = []
    const unmodeledEp = {
      ...endpointsData.items[0],
      id: 'e-clamp',
      endpoint_key: 'POST /v1/clamp-test',
      learning_status: 'NOT_STARTED',
    }
    ;(fetch as unknown as ReturnType<typeof vi.fn>).mockImplementation(
      (input: RequestInfo | URL, init?: RequestInit) => {
        const url = String(input)
        if (url.includes('/api-security/endpoints/site-summary')) {
          return Promise.resolve(
            jsonResponse(200, {
              code: 'SUCCESS',
              message: 'ok',
              data: siteSummaryData,
            }),
          )
        }
        if (
          url.includes('/api-security/endpoints/e-clamp/learning/start') &&
          init?.method === 'POST'
        ) {
          startBodies.push(JSON.parse(String(init.body)))
          return Promise.resolve(
            jsonResponse(200, {
              code: 'SUCCESS',
              message: '已启动学习',
              data: { message: '已启动学习' },
            }),
          )
        }
        if (url.includes('/api-security/endpoints/e-clamp/models')) {
          return Promise.resolve(
            jsonResponse(200, {
              code: 'SUCCESS',
              message: 'ok',
              data: { items: [], page: 1, page_size: 100, total: 0 },
            }),
          )
        }
        if (url.includes('/api-security/endpoints')) {
          return Promise.resolve(
            jsonResponse(200, {
              code: 'SUCCESS',
              message: 'ok',
              data: { items: [unmodeledEp], page: 1, page_size: 100, total: 1 },
            }),
          )
        }
        return Promise.reject(new Error(`unexpected url: ${url}`))
      },
    )

    renderPage(['/api-parameters?endpoint_id=e-clamp'])

    fireEvent.click(await screen.findByRole('button', { name: '启动学习' }))
    const dialog = await screen.findByRole('dialog')
    const spin = within(dialog).getByRole('spinbutton')
    fireEvent.change(spin, { target: { value: '5.7' } })
    fireEvent.click(within(dialog).getByRole('button', { name: /确\s*定|OK/i }))

    await waitFor(() => expect(startBodies).toHaveLength(1))
    expect(startBodies[0]).toEqual({ sample_target: 10 })
  })

  it('挂载后 URL ?endpoint_id= 变化时同步切换接口，且 site-summary 失败展示错误提示', async () => {
    useAuthStore.setState({
      user: makeUser(['api_parameter.read']),
      csrfToken: null,
      initialized: true,
    })
    const ep2 = {
      ...endpointsData.items[0],
      id: 'e2',
      endpoint_key: 'GET /v1/users',
    }
    const ver2 = {
      ...versionsData.items[0],
      id: 'm2',
      api_endpoint_id: 'e2',
      endpoint_key: 'GET /v1/users',
    }
    const param2 = {
      ...parameter,
      id: 'p2',
      model_version_id: 'm2',
      parameter_name: 'user_id',
    }
    ;(fetch as unknown as ReturnType<typeof vi.fn>).mockImplementation(
      (input: RequestInfo | URL) => {
        const url = String(input)
        if (url.includes('/api-security/endpoints/site-summary')) {
          return Promise.resolve(
            jsonResponse(500, {
              code: 'INTERNAL_ERROR',
              message: '站点汇总失败',
            }),
          )
        }
        if (url.includes('/api-security/endpoints/e1/models')) {
          return Promise.resolve(
            jsonResponse(200, {
              code: 'SUCCESS',
              message: 'ok',
              data: versionsData,
            }),
          )
        }
        if (url.includes('/api-security/endpoints/e2/models')) {
          return Promise.resolve(
            jsonResponse(200, {
              code: 'SUCCESS',
              message: 'ok',
              data: { items: [ver2], page: 1, page_size: 100, total: 1 },
            }),
          )
        }
        if (url.includes('/api-security/models/m1/parameters')) {
          return Promise.resolve(
            jsonResponse(200, {
              code: 'SUCCESS',
              message: 'ok',
              data: { items: [parameter], page: 1, page_size: 20, total: 1 },
            }),
          )
        }
        if (url.includes('/api-security/models/m2/parameters')) {
          return Promise.resolve(
            jsonResponse(200, {
              code: 'SUCCESS',
              message: 'ok',
              data: { items: [param2], page: 1, page_size: 20, total: 1 },
            }),
          )
        }
        if (url.includes('/api-security/endpoints')) {
          return Promise.resolve(
            jsonResponse(200, {
              code: 'SUCCESS',
              message: 'ok',
              data: {
                items: [endpointsData.items[0], ep2],
                page: 1,
                page_size: 100,
                total: 2,
              },
            }),
          )
        }
        return Promise.reject(new Error(`unexpected url: ${url}`))
      },
    )

    const qc = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    })
    render(
      <QueryClientProvider client={qc}>
        <MemoryRouter initialEntries={['/api-parameters?endpoint_id=e1']}>
          <AntdApp>
            <NavHelper to="/api-parameters?endpoint_id=e2" label="切到e2" />
            <ApiParametersPage />
          </AntdApp>
        </MemoryRouter>
      </QueryClientProvider>,
    )

    expect(await screen.findByText('note')).toBeInTheDocument()
    expect(await screen.findByText('站点汇总失败')).toBeInTheDocument()

    fireEvent.click(screen.getByRole('button', { name: '切到e2' }))
    expect(await screen.findByText('user_id')).toBeInTheDocument()
  })
})
