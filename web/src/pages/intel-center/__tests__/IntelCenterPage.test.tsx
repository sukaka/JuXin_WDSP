import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import { App as AntdApp } from 'antd'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { MemoryRouter } from 'react-router-dom'
import IntelCenterPage from '../IntelCenterPage'
import { setCsrfToken } from '../../../api/client'
import type {
  OutboundSettings,
  ThreatIntelFeedsResponse,
} from '../../../api/ipLibraries'
import type { VulnAdvisory, VulnIntelOverview } from '../../../api/vulnIntel'
import { useAuthStore } from '../../../stores/auth'
import type { CurrentUser } from '../../../types'

function makeUser(roleCode: string, permissions: string[]): CurrentUser {
  return {
    id: 'u1',
    username: roleCode === 'AUDIT_ADMIN' ? 'auditor' : 'secops',
    display_name: roleCode === 'AUDIT_ADMIN' ? '审计管理员' : '运维管理员',
    status: 'ACTIVE',
    roles: [{ code: roleCode, name: roleCode }],
    permissions,
    must_change_password: false,
  }
}

const OUTBOUND_SETTINGS: OutboundSettings = {
  outbound_allowlist: '10.20.0.0/16, mirror.corp.local',
  allow_insecure_http_mirror: false,
  proxy_url: 'http://proxy.corp.local:3128',
  has_proxy_auth: true,
  http_timeout_seconds: 120,
}

const THREAT_FEEDS_DATA: ThreatIntelFeedsResponse = {
  settings: {
    auto_update_enabled: false,
    circuit_threshold: 5,
  },
  summary: {
    enabled_count: 1,
    total_active_rules: 320,
    circuit_open_count: 1,
  },
  presets: [
    {
      key: 'ipsum_l5',
      name: 'IPsum 高置信恶意 IP 清单 (Level 5)',
      description: '每日更新的高置信恶意 IPv4 清单，收录同时被至少 5 个公开黑名单标记的攻击源',
      url: 'https://raw.githubusercontent.com/stamparm/ipsum/master/levels/5.txt',
      format: 'text',
      license: 'Unlicense',
      default_ttl_days: 7,
      default_cron: '0 4 * * *',
      allow_cidr: false,
    },
    {
      key: 'spamhaus_drop',
      name: 'Spamhaus DROP 恶意网段清单',
      description: 'Spamhaus 劫持与僵尸网络恶意网段清单（/16–/32 CIDR）',
      url: 'https://www.spamhaus.org/drop/drop.txt',
      format: 'text',
      license: 'Spamhaus DROP (Free/Permissive)',
      default_ttl_days: 30,
      default_cron: '0 */12 * * *',
      allow_cidr: true,
    },
    {
      key: 'et_compromised',
      name: 'Emerging Threats 失陷攻击主机清单',
      description: 'Emerging Threats 活跃失陷攻击主机 IPv4 列表',
      url: 'https://rules.emergingthreats.net/blockrules/compromised-ips.txt',
      format: 'text',
      license: 'BSD-3-Clause',
      default_ttl_days: 14,
      default_cron: '0 */6 * * *',
      allow_cidr: false,
    },
    {
      key: 'feodo',
      name: 'abuse.ch Feodo C2 IP 清单',
      description: 'abuse.ch 活跃僵尸网络控制端（C2）精选 IPv4 列表（通常 1–50 条）',
      url: 'https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.txt',
      format: 'text',
      license: 'CC0-1.0',
      default_ttl_days: 30,
      default_cron: '0 */6 * * *',
      allow_cidr: false,
    },
  ],
  feeds: [
    {
      id: 'feed-feodo',
      feed_key: 'feodo',
      name: 'abuse.ch Feodo C2 IP 清单',
      description: 'abuse.ch 活跃僵尸网络控制端（C2）精选 IPv4 列表（通常 1–50 条）',
      is_builtin: true,
      enabled: true,
      source_mode: 'OFFICIAL',
      official_preset: 'feodo',
      custom_url: '',
      format: 'text',
      allow_cidr: false,
      ttl_days: 30,
      schedule_cron: '0 */6 * * *',
      min_entries_guard: true,
      max_drop_ratio: 0.8,
      active_rule_count: 200,
      consecutive_failures: 0,
      circuit_open: false,
      last_sync_at: '2026-11-28T05:00:00Z',
      last_status: 'GUARD_ABORTED',
      last_error: '新批次条目缩水 92%，触发骤降保护',
    },
    {
      id: 'feed-ipsum',
      feed_key: 'ipsum_l5',
      name: 'IPsum 高置信恶意 IP 清单 (Level 5)',
      description: '每日更新的高置信恶意 IPv4 清单',
      is_builtin: true,
      enabled: false,
      source_mode: 'OFFICIAL',
      official_preset: 'ipsum_l5',
      custom_url: '',
      format: 'text',
      allow_cidr: false,
      ttl_days: 7,
      schedule_cron: '0 4 * * *',
      min_entries_guard: true,
      max_drop_ratio: 0.8,
      active_rule_count: 0,
      consecutive_failures: 0,
      circuit_open: false,
      last_sync_at: null,
      last_status: 'IDLE',
      last_error: '',
    },
    {
      id: 'feed-soc',
      feed_key: 'corp_soc',
      name: '企业内网 SOC 黑名单',
      description: '内部威胁情报推送源',
      is_builtin: false,
      enabled: true,
      source_mode: 'CUSTOM_URL',
      official_preset: '',
      custom_url: 'https://mirror.corp.local/soc/ips.txt',
      format: 'text',
      allow_cidr: true,
      ttl_days: 7,
      schedule_cron: '0 */2 * * *',
      min_entries_guard: true,
      max_drop_ratio: 0.8,
      active_rule_count: 120,
      consecutive_failures: 5,
      circuit_open: true,
      last_sync_at: '2026-11-28T04:00:00Z',
      last_status: 'FAILED',
      last_error: '上游连接超时',
    },
  ],
}

const VULN_ADVISORY: VulnAdvisory = {
  id: 'adv-1',
  cve_id: 'CVE-2026-4577',
  source: 'NVD',
  title: 'PHP CGI 参数注入远程代码执行漏洞',
  summary: 'Windows 环境下 PHP-CGI 参数处理不当导致命令注入。',
  severity: 'CRITICAL',
  cvss_score: 9.8,
  tech_tags: ['php'],
  published_at: '2026-10-15T08:00:00Z',
  last_modified_at: '2026-10-16T09:00:00Z',
  references: ['https://nvd.nist.gov/vuln/detail/CVE-2026-4577'],
  created_at: '2026-10-16T10:00:00Z',
  updated_at: '2026-10-16T10:00:00Z',
}

const VULN_OVERVIEW: VulnIntelOverview = {
  total: 128,
  new_last_7d: 6,
  critical_count: 5,
  high_count: 9,
  watch_techs: ['php'],
  min_severity: 'HIGH',
  sync_enabled: false,
  sync_state: {
    source: 'NVD',
    status: 'SUCCESS',
    last_sync_at: '2026-11-28T02:00:00Z',
    records_upserted: 12,
    failure_message: '',
    updated_at: '2026-11-28T02:00:00Z',
  },
}

function jsonResponse(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  })
}

function createFetchMock() {
  return vi.fn((input: RequestInfo | URL, init?: RequestInit) => {
    const url = String(input)
    const method = (init?.method ?? 'GET').toUpperCase()
    const ok = (data: unknown) =>
      Promise.resolve(jsonResponse(200, { code: 'SUCCESS', message: 'ok', data }))

    if (url.includes('/ip-libraries/outbound-settings')) {
      if (method === 'PUT') return ok({ ...OUTBOUND_SETTINGS, has_proxy_auth: false })
      return ok(OUTBOUND_SETTINGS)
    }
    if (url.includes('/threat-intel/feeds/feed-feodo/sync') && method === 'POST') {
      const reqBody = init?.body ? JSON.parse(String(init.body)) : {}
      const forced = Boolean(reqBody.force_ignore_guard)
      return ok({
        run: {
          id: 'ti-sync-1',
          feed_key: 'feodo',
          trigger_type: 'MANUAL',
          batch_id: forced ? 'batch-force-1' : '',
          status: forced ? 'SUCCESS' : 'GUARD_ABORTED',
          total_parsed: 15,
          added: forced ? 5 : 0,
          refreshed: forced ? 10 : 0,
          expired: forced ? 2 : 0,
          skipped_conflict: 0,
          invalid_count: 0,
          published: forced,
          error_message: forced ? '' : '新批次条目缩水 92%，触发骤降保护',
          started_at: '2026-11-28T07:00:00Z',
          finished_at: '2026-11-28T07:00:01Z',
        },
        feed: THREAT_FEEDS_DATA.feeds[0],
        guard_triggered: !forced,
        guard_reason: forced ? '' : '新批次条目缩水 92%，触发骤降保护',
        circuit_opened: false,
        changed_rules: forced ? 17 : 0,
      })
    }
    if (url.includes('/threat-intel/import') && method === 'POST') {
      return ok({
        batch_id: 'imp-20261128',
        feed: 'feodo',
        ttl_days: 30,
        total_parsed: 3,
        added: 2,
        refreshed: 0,
        expired: 1,
        skipped_conflict: 1,
        invalid: 1,
        truncated: false,
        conflicts: [{ address: '203.0.113.99', reason: '命中保护地址，禁止加入黑名单' }],
        invalid_entries: [{ line: 4, content: 'not-an-ip', error: '非法 IPv4 地址' }],
      })
    }
    if (url.includes('/threat-intel/settings') && method === 'PUT') {
      return ok({ auto_update_enabled: true, circuit_threshold: 5 })
    }
    if (url.includes('/threat-intel/feeds') && method === 'POST') {
      const reqBody = init?.body ? JSON.parse(String(init.body)) : {}
      return ok({
        id: 'feed-created',
        ...reqBody,
        is_builtin: false,
        active_rule_count: 0,
        consecutive_failures: 0,
        circuit_open: false,
        last_status: 'IDLE',
        last_error: '',
      })
    }
    if (url.includes('/threat-intel/feeds') && method === 'GET') {
      return ok(THREAT_FEEDS_DATA)
    }
    if (url.includes('/threat-intel/runs') && method === 'GET') {
      return ok({ items: [], total: 0, page: 1, page_size: 10 })
    }
    if (url.includes('/vuln-intel/overview')) return ok(VULN_OVERVIEW)
    if (url.includes('/vuln-intel/advisories')) {
      return ok({ items: [VULN_ADVISORY], total: 1, page: 1, page_size: 20 })
    }
    return Promise.reject(new Error(`unexpected request: ${method} ${url}`))
  })
}

function renderPage(initialEntry = '/intel-center') {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  return render(
    <QueryClientProvider client={qc}>
      <AntdApp>
        <MemoryRouter initialEntries={[initialEntry]}>
          <IntelCenterPage />
        </MemoryRouter>
      </AntdApp>
    </QueryClientProvider>,
  )
}

describe('IntelCenterPage 情报中心', () => {
  let fetchMock: ReturnType<typeof createFetchMock>

  beforeEach(() => {
    setCsrfToken('csrf-ui-token')
    useAuthStore.setState({
      user: makeUser('SECURITY_ADMIN', [
        'geoip.manage',
        'threat_intel.read',
        'threat_intel.manage',
        'access_rules.import',
        'vuln_intel.read',
        'vuln_intel.manage',
      ]),
      csrfToken: 'csrf-ui-token',
      initialized: true,
    })
    fetchMock = createFetchMock()
    vi.stubGlobal('fetch', fetchMock)
  })

  afterEach(() => {
    vi.unstubAllGlobals()
    setCsrfToken(null)
    useAuthStore.getState().reset()
  })

  it('威胁情报页签展示熔断横幅、支持护栏中止后二次确认强制同步与离线快照导入', async () => {
    renderPage()

    expect(await screen.findByText('abuse.ch Feodo C2 IP 清单')).toBeInTheDocument()
    expect(screen.getByText('IPsum 高置信恶意 IP 清单 (Level 5)')).toBeInTheDocument()
    expect(screen.queryByText('内置 CC0')).not.toBeInTheDocument()
    expect(screen.getAllByText('内置').length).toBeGreaterThanOrEqual(2)
    expect(screen.getByText('Unlicense')).toBeInTheDocument()
    expect(screen.getByText('CC0-1.0')).toBeInTheDocument()
    expect(screen.getByText(/共有 1 个威胁情报源处于熔断状态/)).toBeInTheDocument()

    // 护栏中止源显示强制同步按钮，二次确认后调用 force_ignore_guard: true
    fireEvent.click(screen.getByRole('button', { name: /强制同步/ }))
    const confirmModal = await screen.findByRole('dialog')
    fireEvent.click(within(confirmModal).getByRole('button', { name: /确认强制同步/ }))

    await waitFor(() => {
      const call = fetchMock.mock.calls.find(
        (c) =>
          String(c[0]).includes('/threat-intel/feeds/feed-feodo/sync') &&
          c[1]?.method === 'POST' &&
          JSON.parse(String(c[1]?.body)).force_ignore_guard === true,
      )
      expect(call).toBeDefined()
    })

    // 点击普通「立即拉取」触发护栏中止时，二次确认后同样以 force_ignore_guard: true 重试
    const pullButtons = screen.getAllByRole('button', { name: /立即拉取/ })
    fireEvent.click(pullButtons[0])
    const guardModal = await screen.findByRole('dialog')
    expect(within(guardModal).getAllByText(/安全护栏已中止对账/).length).toBeGreaterThan(0)
    fireEvent.click(within(guardModal).getByRole('button', { name: /忽略保护强制同步/ }))

    await waitFor(() => {
      const forcedCalls = fetchMock.mock.calls.filter(
        (c) =>
          String(c[0]).includes('/threat-intel/feeds/feed-feodo/sync') &&
          c[1]?.method === 'POST' &&
          JSON.parse(String(c[1]?.body)).force_ignore_guard === true,
      )
      expect(forcedCalls.length).toBeGreaterThanOrEqual(2)
    })

    // 离线快照导入抽屉
    fireEvent.click(screen.getByRole('button', { name: /离线快照导入/ }))
    const drawer = await screen.findByRole('dialog')
    fireEvent.change(within(drawer).getByPlaceholderText(/每行一个 IPv4/), {
      target: { value: '203.0.113.10\n203.0.113.99\nnot-an-ip' },
    })
    fireEvent.click(within(drawer).getByRole('button', { name: /执行对账导入/ }))

    expect(await within(drawer).findByText(/对账导入结果（批次 imp-20261128）/)).toBeInTheDocument()
    expect(within(drawer).getByText('203.0.113.99')).toBeInTheDocument()
    expect(within(drawer).getByText(/命中保护地址/)).toBeInTheDocument()
  })

  it('威胁情报新建弹窗切换官方预置源自动联动 allow_cidr / ttl_days / schedule_cron 默认值', async () => {
    renderPage()
    expect(await screen.findByText('abuse.ch Feodo C2 IP 清单')).toBeInTheDocument()

    fireEvent.click(screen.getByRole('button', { name: /新建自定义源/ }))
    const dialog = await screen.findByRole('dialog')

    fireEvent.change(within(dialog).getByPlaceholderText(/corp_soc_blocklist/), {
      target: { value: 'custom_drop' },
    })
    const modeSelect = within(dialog).getByLabelText('来源模式')
    fireEvent.mouseDown(modeSelect)
    fireEvent.click(await screen.findByText('官方源（硬编码域名白名单 HTTPS）'))

    await waitFor(() => {
      expect((within(dialog).getByLabelText('定时 Cron（5 位）') as HTMLInputElement).value).toBe(
        '0 4 * * *',
      )
      expect(
        (within(dialog).getByLabelText('规则有效期（天，0=永久）') as HTMLInputElement).value,
      ).toBe('7')
      expect(within(dialog).getByLabelText('允许解析 IPv4 CIDR')).toHaveAttribute(
        'aria-checked',
        'false',
      )
    })

    const presetSelect = within(dialog).getByLabelText('官方预置源（宽松许可）')
    fireEvent.mouseDown(presetSelect)
    fireEvent.click(
      await screen.findByText('Spamhaus DROP 恶意网段清单（Spamhaus DROP (Free/Permissive)）'),
    )

    await waitFor(() => {
      expect((within(dialog).getByLabelText('定时 Cron（5 位）') as HTMLInputElement).value).toBe(
        '0 */12 * * *',
      )
      expect(
        (within(dialog).getByLabelText('规则有效期（天，0=永久）') as HTMLInputElement).value,
      ).toBe('30')
      expect(within(dialog).getByLabelText('允许解析 IPv4 CIDR')).toHaveAttribute(
        'aria-checked',
        'true',
      )
    })

    fireEvent.click(within(dialog).getByRole('button', { name: /保\s*存/ }))
    await waitFor(() => {
      const postCall = fetchMock.mock.calls.find(
        (c) => String(c[0]).includes('/threat-intel/feeds') && c[1]?.method === 'POST',
      )
      expect(postCall).toBeDefined()
      expect(JSON.parse(String(postCall?.[1]?.body))).toMatchObject({
        feed_key: 'custom_drop',
        source_mode: 'OFFICIAL',
        official_preset: 'spamhaus_drop',
        format: 'text',
        allow_cidr: true,
        ttl_days: 30,
        schedule_cron: '0 */12 * * *',
      })
    })
  })

  it('切换至漏洞情报页签后展示 CVE 概览与列表，并自动隐藏仅用于威胁情报的出站代理按钮', async () => {
    renderPage()
    expect(await screen.findByText('abuse.ch Feodo C2 IP 清单')).toBeInTheDocument()
    expect(screen.getByRole('button', { name: /出站代理与镜像白名单/ })).toBeInTheDocument()

    fireEvent.click(screen.getByRole('tab', { name: /漏洞情报/ }))
    expect(await screen.findByText('CVE-2026-4577')).toBeInTheDocument()
    expect(screen.getByText('漏洞情报概览')).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: /出站代理与镜像白名单/ })).not.toBeInTheDocument()
  })

  it('支持 URL ?tab=vuln-intel 直达漏洞情报页签且不触发威胁情报接口请求', async () => {
    renderPage('/intel-center?tab=vuln-intel')
    expect(await screen.findByText('CVE-2026-4577')).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: /出站代理与镜像白名单/ })).not.toBeInTheDocument()
    expect(
      fetchMock.mock.calls.some((c) => String(c[0]).includes('/threat-intel/')),
    ).toBe(false)
  })

  it('单边权限门控：仅持有 vuln_intel.read 时仅渲染漏洞情报页签且不展示出站代理按钮', async () => {
    useAuthStore.setState({
      user: makeUser('AUDIT_ADMIN', ['vuln_intel.read']),
      csrfToken: 'csrf-vuln-only',
      initialized: true,
    })

    renderPage()
    expect(await screen.findByText('CVE-2026-4577')).toBeInTheDocument()
    expect(screen.queryByRole('tab', { name: /威胁情报 IP 黑名单库/ })).not.toBeInTheDocument()
    expect(screen.queryByRole('button', { name: /出站代理与镜像白名单/ })).not.toBeInTheDocument()
    expect(screen.queryByRole('button', { name: /手动同步/ })).not.toBeInTheDocument()
  })

  it('RBAC 只读用户（AUDIT_ADMIN）在两个页签均隐藏全部写操作按钮，出站代理抽屉只读', async () => {
    useAuthStore.setState({
      user: makeUser('AUDIT_ADMIN', ['threat_intel.read', 'vuln_intel.read']),
      csrfToken: 'csrf-audit',
      initialized: true,
    })

    renderPage()
    expect(await screen.findByText('abuse.ch Feodo C2 IP 清单')).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: /新建自定义源/ })).not.toBeInTheDocument()
    expect(screen.queryByRole('button', { name: /离线快照导入/ })).not.toBeInTheDocument()
    expect(screen.queryByRole('button', { name: /强制同步/ })).not.toBeInTheDocument()
    expect(screen.queryByRole('button', { name: /保存调度设置/ })).not.toBeInTheDocument()

    // 出站代理抽屉只读
    fireEvent.click(screen.getByRole('button', { name: /出站代理与镜像白名单/ }))
    const drawer = await screen.findByRole('dialog')
    expect(await within(drawer).findByText('已保存凭据')).toBeInTheDocument()
    expect(within(drawer).queryByRole('button', { name: /保存配置/ })).not.toBeInTheDocument()
    fireEvent.click(within(drawer).getByRole('button', { name: 'Close' }))

    // 切到漏洞情报页签同样只读
    fireEvent.click(screen.getByRole('tab', { name: /漏洞情报/ }))
    expect(await screen.findByText('CVE-2026-4577')).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: /手动同步/ })).not.toBeInTheDocument()
    expect(screen.queryByRole('button', { name: /手动导入/ })).not.toBeInTheDocument()
    expect(screen.queryByRole('button', { name: /技术资产/ })).not.toBeInTheDocument()
    expect(screen.queryByRole('button', { name: /订阅设置/ })).not.toBeInTheDocument()
  })
})
