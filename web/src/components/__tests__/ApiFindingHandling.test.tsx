import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { render, screen, within } from '@testing-library/react'
import { App as AntdApp } from 'antd'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { ApiFindingDetailDrawer } from '../ApiFindingHandling'
import type { ApiFinding } from '../../api/apiSecurity'

function jsonResponse(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  })
}

const longFinding: ApiFinding = {
  id: 'fa637f41-7c5b-4c25-8c77-46a0672d1043',
  endpoint_id: '1511f80d-c94f-496e-b433-156057166ffa',
  endpoint_key: 'POST /admin-api/customer/messages/heartbeat',
  request_id: '54721014-8951-4b64-a2d2-1f1e8d29f938',
  finding_type: 'ENCRYPTED_C2_SESSION',
  severity: 'MEDIUM',
  status: 'NEW',
  title: '疑似加密 WebShell/远控通信会话',
  detail: { detector: 'webshell_c2' },
  first_seen_at: '2026-12-01T04:02:42Z',
  last_seen_at: '2026-12-01T04:02:46Z',
}

const detailPayload = {
  finding: {
    ...longFinding,
    subject_type: 'AUTH',
    subject_id: 'auth:8034cf5b560d1d0f40b24c21f38e92dc',
    risk_score: 20,
    risk_level: 'MEDIUM',
    count: 2,
    evidence: { channel: 'heartbeat' },
    model_version: '',
    policy_version:
      'af0a4d2529664132a8baf333bcdfe6d056a437d3a9ac80eff8633443897731ba',
  },
  related_request_ids: ['54721014-8951-4b64-a2d2-1f1e8d29f938'],
  related_request_note: '同 API（同身份）近期运行时事件的请求 ID，近似关联',
}

function renderDrawer(props: {
  finding: ApiFinding | null
  canViewRisk: boolean
  canHandle?: boolean
}) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  return render(
    <QueryClientProvider client={qc}>
      <AntdApp>
        <ApiFindingDetailDrawer
          finding={props.finding}
          onClose={() => {}}
          canViewRisk={props.canViewRisk}
          canHandle={props.canHandle ?? false}
          onAction={() => {}}
        />
      </AntdApp>
    </QueryClientProvider>,
  )
}

/** 根据 bordered Descriptions 的标签单元格找到紧邻的内容单元格（<td>） */
function getDescriptionValueCell(
  drawer: HTMLElement,
  label: string,
): HTMLTableCellElement {
  const th = Array.from(
    drawer.querySelectorAll('th.ant-descriptions-item-label'),
  ).find((el) => el.textContent?.trim() === label)
  expect(th, `未找到标签「${label}」`).toBeTruthy()
  const td = th?.nextElementSibling as HTMLTableCellElement | null
  expect(td?.tagName).toBe('TD')
  return td!
}

describe('ApiFindingDetailDrawer', () => {
  beforeEach(() => {
    vi.stubGlobal(
      'fetch',
      vi.fn(() =>
        Promise.resolve(
          jsonResponse(200, {
            code: 'SUCCESS',
            message: 'ok',
            data: detailPayload,
          }),
        ),
      ),
    )
  })

  afterEach(() => {
    vi.unstubAllGlobals()
    vi.restoreAllMocks()
  })

  it('长字段（接口/请求 ID/接口 ID/发现 ID/主体标识/策略版本/标题）均独占整行，且无 antd Descriptions span 告警', async () => {
    const errorSpy = vi.spyOn(console, 'error').mockImplementation(() => {})
    renderDrawer({ finding: longFinding, canViewRisk: true })

    const drawer = await screen.findByRole('dialog')
    expect(
      await within(drawer).findByText(detailPayload.finding.policy_version),
    ).toBeInTheDocument()

    // bordered column=2 表格共 4 列（th|td|th|td），span=2 对应 td colSpan=3
    for (const fullRowLabel of [
      '风险类型',
      '接口',
      '请求 ID',
      '接口 ID',
      '发现 ID',
      '主体标识',
      '策略版本',
      '标题',
    ]) {
      const td = getDescriptionValueCell(drawer, fullRowLabel)
      expect(td.colSpan, `「${fullRowLabel}」应占满整行`).toBe(3)
    }

    // 短字段两两成对，各自 colSpan=1
    for (const halfRowLabel of [
      '严重级别',
      '处置状态',
      '首次发现',
      '最近发现',
      '风险分',
      '累计命中',
      '主体类型',
      '模型版本',
    ]) {
      const td = getDescriptionValueCell(drawer, halfRowLabel)
      expect(td.colSpan, `「${halfRowLabel}」应为半行`).toBe(1)
    }

    // 完整展示接口与请求 ID，不截断
    expect(
      within(getDescriptionValueCell(drawer, '接口')).getByText(
        longFinding.endpoint_key!,
      ),
    ).toBeInTheDocument()
    expect(
      within(getDescriptionValueCell(drawer, '请求 ID')).getByText(
        longFinding.request_id,
      ),
    ).toBeInTheDocument()

    const antdSpanWarnings = errorSpy.mock.calls
      .flat()
      .map(String)
      .filter(
        (msg) =>
          msg.includes('Sum of column') ||
          msg.includes('`width` is deprecated'),
      )
    expect(antdSpanWarnings).toHaveLength(0)
  })

  it('仅列表行数据（canViewRisk=false）且部分长字段为空时：空值降级为 -，且无 span 告警', async () => {
    const errorSpy = vi.spyOn(console, 'error').mockImplementation(() => {})
    renderDrawer({
      finding: {
        ...longFinding,
        endpoint_key: '',
        endpoint_id: null,
        request_id: '',
      },
      canViewRisk: false,
    })

    const drawer = await screen.findByRole('dialog')
    expect(getDescriptionValueCell(drawer, '接口').textContent?.trim()).toBe(
      '-',
    )
    expect(getDescriptionValueCell(drawer, '请求 ID').textContent?.trim()).toBe(
      '-',
    )
    expect(getDescriptionValueCell(drawer, '接口 ID').textContent?.trim()).toBe(
      '-',
    )
    expect(getDescriptionValueCell(drawer, '标题').colSpan).toBe(3)

    const antdWarnings = errorSpy.mock.calls
      .flat()
      .map(String)
      .filter(
        (msg) =>
          msg.includes('Sum of column') ||
          msg.includes('`width` is deprecated'),
      )
    expect(antdWarnings).toHaveLength(0)
  })
})
