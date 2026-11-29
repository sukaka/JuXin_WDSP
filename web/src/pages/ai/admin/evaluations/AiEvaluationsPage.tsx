import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import {
  App as AntdApp,
  Button,
  Card,
  Descriptions,
  Drawer,
  Form,
  Input,
  Modal,
  Segmented,
  Space,
  Tag,
  Typography,
} from 'antd'
import { DeleteOutlined, PlusOutlined } from '@ant-design/icons'
import SmartTable from '../../../../components/SmartTable'
import type { ColumnsType } from 'antd/es/table'
import { useMemo, useState } from 'react'
import { ApiError } from '../../../../api/client'
import { aiEvaluationsApi, aiFeedbackApi } from '../../../../api/ai'
import type { AiEvalCase, AiEvalRun, AiEvalSet, AiFeedbackSummaryItem } from '../../../../api/ai'
import QueryErrorAlert from '../../../../components/QueryErrorAlert'
import StatusTag from '../../../../components/StatusTag'
import { formatDateTime } from '../../../../utils/format'
import { AI_TASK_STATUS_META, AI_TASK_TYPE_META, formatEvalSetName } from '../../../../utils/ai'
import { COMMON_DETAIL_FIELD_LABELS, COMMON_DETAIL_VALUE_LABELS } from '../../../../utils/i18nLabels'
import { useAuthStore } from '../../../../stores/auth'
import { hasPermission } from '../../../../utils/permission'

/** 反馈类型 → 中文标签（与 server chat_handler 允许的 feedback_type 取值一致） */
const FEEDBACK_TYPE_LABEL: Record<string, string> = {
  GENERAL: '一般',
  WRONG_FACT: '事实错误',
  MISSING_EVIDENCE: '缺少依据',
  HALLUCINATION: '幻觉',
  OTHER: '其他',
}

interface EvalRunCaseDetail {
  question?: string
  expected_contains?: string
  passed?: boolean
  answer_excerpt?: string
  error?: string
}

interface ParsedEvalRunDetails {
  total?: number
  passed?: number
  truncated?: boolean
  case_errors?: number
  case_error_messages?: string[]
  cases?: EvalRunCaseDetail[]
}

function safeParseJsonString(raw: unknown): unknown {
  let cur = raw
  for (let i = 0; i < 2; i += 1) {
    if (typeof cur !== 'string') break
    const trimmed = cur.trim()
    const isObjectOrArray = trimmed.startsWith('{') || trimmed.startsWith('[')
    const isQuoted = trimmed.startsWith('"')
    if (!isObjectOrArray && !isQuoted) break
    try {
      const parsed = JSON.parse(trimmed)
      if (isQuoted) {
        if (typeof parsed !== 'string') break
        const innerTrimmed = parsed.trim()
        if (
          !innerTrimmed.startsWith('{') &&
          !innerTrimmed.startsWith('[') &&
          !innerTrimmed.startsWith('"')
        ) {
          break
        }
      }
      cur = parsed
    } catch {
      break
    }
  }
  return cur
}

function parseRunDetails(raw: unknown): ParsedEvalRunDetails | null {
  const parsed = safeParseJsonString(raw)
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return null
  const obj = parsed as Record<string, unknown>
  const hasKnownKey =
    'total' in obj || 'passed' in obj || 'cases' in obj || 'case_errors' in obj || 'truncated' in obj
  if (!hasKnownKey) return null

  let caseErrors: number | undefined
  let caseErrorMessages: string[] | undefined
  if (typeof obj.case_errors === 'number') {
    caseErrors = obj.case_errors
  } else if (Array.isArray(obj.case_errors)) {
    caseErrors = obj.case_errors.length
    const msgs = obj.case_errors
      .map((item) => {
        if (typeof item === 'string') return item.trim()
        if (item && typeof item === 'object') {
          const rec = item as Record<string, unknown>
          if (typeof rec.error === 'string' && rec.error.trim()) return rec.error.trim()
          if (typeof rec.message === 'string' && rec.message.trim()) return rec.message.trim()
          return formatUnknownDetailValue('case_errors', item)
        }
        return item == null ? '' : String(item)
      })
      .filter((s) => s.length > 0 && s !== '-')
    if (msgs.length > 0) {
      caseErrorMessages = msgs
    }
  }

  return {
    total: typeof obj.total === 'number' ? obj.total : undefined,
    passed: typeof obj.passed === 'number' ? obj.passed : undefined,
    truncated: typeof obj.truncated === 'boolean' ? obj.truncated : undefined,
    case_errors: caseErrors,
    case_error_messages: caseErrorMessages,
    cases: Array.isArray(obj.cases) ? (obj.cases as EvalRunCaseDetail[]) : undefined,
  }
}

interface CreateEvalSetFormValues {
  name: string
  description?: string
  cases: AiEvalCase[]
}

function formatUnknownDetailValue(key: string, value: unknown): string {
  if (value === null || value === undefined || value === '') return '-'
  if (typeof value === 'boolean') return value ? '是' : '否'
  if (Array.isArray(value)) {
    if (value.length === 0) return '-'
    return value.map((item) => formatUnknownDetailValue(key, item)).join('、')
  }
  if (typeof value === 'object') {
    const entries = Object.entries(value as Record<string, unknown>)
    if (entries.length === 0) return '-'
    return entries
      .map(([k, v]) => `${COMMON_DETAIL_FIELD_LABELS[k] ?? k}：${formatUnknownDetailValue(k, v)}`)
      .join('；')
  }
  const text = String(value)
  return COMMON_DETAIL_VALUE_LABELS[key]?.[text] ?? text
}

/** AI 质量评估：评估集管理 + 运行记录 + 反馈质量 */
export default function AiEvaluationsPage() {
  const { message } = AntdApp.useApp()
  const queryClient = useQueryClient()
  const permissions = useAuthStore((s) => s.user?.permissions)
  const canRun = hasPermission(permissions, 'ai.evaluations.run')
  const canViewFeedback = hasPermission(permissions, 'ai.usage.read')
  const [createOpen, setCreateOpen] = useState(false)
  const [detailSet, setDetailSet] = useState<AiEvalSet | null>(null)
  const [detailRun, setDetailRun] = useState<AiEvalRun | null>(null)
  const [feedbackDays, setFeedbackDays] = useState<7 | 30>(7)
  const [form] = Form.useForm<CreateEvalSetFormValues>()

  const setsQuery = useQuery({
    queryKey: ['ai-evaluation-sets'],
    queryFn: aiEvaluationsApi.listSets,
  })
  const runsQuery = useQuery({
    queryKey: ['ai-evaluation-runs'],
    queryFn: () => aiEvaluationsApi.listRuns({ page: 1, page_size: 20 }),
  })
  /** 用户反馈聚合（按任务类型 × 反馈类型；不含 comment 明细；后端权限 ai.usage.read） */
  const feedbackQuery = useQuery({
    queryKey: ['ai-feedback-summary', feedbackDays],
    queryFn: () => aiFeedbackApi.summary(feedbackDays),
    enabled: canViewFeedback,
  })

  const setNameByCode = useMemo(() => {
    const map: Record<string, string> = {}
    for (const s of setsQuery.data ?? []) {
      map[s.code] = formatEvalSetName(s.code, s.name)
    }
    return map
  }, [setsQuery.data])

  const resolveRunSetName = (run: AiEvalRun) =>
    formatEvalSetName(run.set_code, run.set_name || setNameByCode[run.set_code])

  const createMutation = useMutation({
    mutationFn: aiEvaluationsApi.createSet,
    onSuccess: () => {
      message.success('评估集已创建')
      setCreateOpen(false)
      form.resetFields()
      void queryClient.invalidateQueries({ queryKey: ['ai-evaluation-sets'] })
    },
    onError: (e) => message.error(e instanceof ApiError ? e.message : '创建失败'),
  })

  const runMutation = useMutation({
    mutationFn: (id: string) => aiEvaluationsApi.run(id),
    onSuccess: (run) => {
      message.success(`评估完成：得分 ${run.score}（${run.passed}/${run.total}）`)
      void queryClient.invalidateQueries({ queryKey: ['ai-evaluation-runs'] })
    },
    onError: (e) => message.error(e instanceof ApiError ? e.message : '运行失败'),
  })

  const setColumns: ColumnsType<AiEvalSet> = [
    {
      title: '名称',
      dataIndex: 'name',
      width: 200,
      render: (_: string, r) => formatEvalSetName(r.code, r.name),
    },
    { title: '说明', dataIndex: 'description', ellipsis: true },
    {
      title: '用例数',
      key: 'case_count',
      width: 90,
      render: (_, r) => r.cases?.length ?? 0,
    },
    {
      title: '创建时间',
      dataIndex: 'created_at',
      width: 180,
      render: (v: string) => formatDateTime(v),
    },
    {
      title: '操作',
      key: 'actions',
      width: 150,
      render: (_, r) => (
        <Space size={4}>
          <Button type="link" size="small" onClick={() => setDetailSet(r)}>
            详情
          </Button>
          {canRun ? (
            <Button
              type="link"
              size="small"
              loading={runMutation.isPending && runMutation.variables === r.id}
              onClick={() => runMutation.mutate(r.id)}
            >
              运行评估
            </Button>
          ) : null}
        </Space>
      ),
    },
  ]

  const runColumns: ColumnsType<AiEvalRun> = [
    {
      title: '评估集',
      dataIndex: 'set_code',
      width: 200,
      render: (_: string, r) => resolveRunSetName(r),
    },
    {
      title: '状态',
      dataIndex: 'status',
      width: 100,
      render: (v: string) => <StatusTag value={v} map={AI_TASK_STATUS_META} />,
    },
    {
      title: '得分',
      dataIndex: 'score',
      width: 90,
      render: (v: number | null | undefined) => (v == null ? '-' : v.toFixed(2)),
    },
    {
      title: '开始时间',
      dataIndex: 'started_at',
      width: 180,
      render: (v: string) => formatDateTime(v),
    },
    {
      title: '结束时间',
      dataIndex: 'finished_at',
      width: 180,
      render: (v: string | null | undefined) => (v ? formatDateTime(v) : '-'),
    },
    {
      title: '操作',
      key: 'actions',
      width: 90,
      render: (_, r) => (
        <Button type="link" size="small" onClick={() => setDetailRun(r)}>
          详情
        </Button>
      ),
    },
  ]

  const feedbackColumns: ColumnsType<AiFeedbackSummaryItem> = [
    {
      title: '任务类型',
      dataIndex: 'task_type',
      width: 160,
      render: (v: string) => AI_TASK_TYPE_META[v]?.label ?? v,
    },
    {
      title: '反馈类型',
      dataIndex: 'feedback_type',
      width: 130,
      render: (v: string) => FEEDBACK_TYPE_LABEL[v] ?? v,
    },
    { title: '反馈总数', dataIndex: 'total', width: 100 },
    {
      title: '负向数',
      dataIndex: 'negative',
      width: 100,
      render: (v: number) =>
        v > 0 ? <Typography.Text type="danger">{v}</Typography.Text> : v,
    },
    {
      title: '负向率',
      dataIndex: 'negative_rate',
      width: 100,
      render: (v: number) => `${v.toFixed(1)}%`,
    },
  ]

  const onCreate = async () => {
    const v = await form.validateFields()
    const cases = (v.cases ?? [])
      .map((c) => ({
        question: (c?.question ?? '').trim(),
        expected_contains: (c?.expected_contains ?? '').trim() || undefined,
      }))
      .filter((c) => c.question.length > 0)
    if (cases.length === 0) {
      message.warning('请至少填写一条测试用例')
      return
    }
    createMutation.mutate({
      name: v.name.trim(),
      description: v.description?.trim(),
      cases,
    })
  }

  const normalizedRunDetails = detailRun ? safeParseJsonString(detailRun.details) : null
  const parsedRunDetails = detailRun ? parseRunDetails(normalizedRunDetails) : null

  return (
    <Space direction="vertical" size={16} style={{ display: 'flex' }}>
      <Card
        title="评估集"
        extra={
          canRun ? (
            <Button type="primary" onClick={() => setCreateOpen(true)}>
              新建评估集
            </Button>
          ) : null
        }
      >
        <Typography.Paragraph type="secondary">
          模型、提示词、智能体或工具变更后应运行回归评估；高风险集未通过不得发布到生产。
        </Typography.Paragraph>
        {setsQuery.isError ? (
          <QueryErrorAlert error={setsQuery.error} message="加载评估集失败" />
        ) : (
          <SmartTable
            storageKey="ai-admin-evaluations"
            rowKey="id"
            size="middle"
            loading={setsQuery.isLoading}
            columns={setColumns}
            dataSource={setsQuery.data ?? []}
            pagination={false}
            onRow={(record) => ({
              onDoubleClick: () => setDetailSet(record),
              style: { cursor: 'pointer' },
            })}
          />
        )}
      </Card>

      <Card title="运行记录">
        {runsQuery.isError ? (
          <QueryErrorAlert error={runsQuery.error} message="加载运行记录失败" />
        ) : (
          <SmartTable
            storageKey="ai-admin-evaluations-2"
            rowKey="id"
            size="middle"
            loading={runsQuery.isLoading}
            columns={runColumns}
            dataSource={runsQuery.data?.items ?? []}
            pagination={false}
            onRow={(record) => ({
              onDoubleClick: () => setDetailRun(record),
              style: { cursor: 'pointer' },
            })}
          />
        )}
      </Card>

      {canViewFeedback && (
        <Card
          title="反馈质量"
          extra={
            <Segmented<7 | 30>
              value={feedbackDays}
              options={[
                { label: '近 7 天', value: 7 },
                { label: '近 30 天', value: 30 },
              ]}
              onChange={setFeedbackDays}
            />
          }
        >
          <Typography.Paragraph type="secondary">
            按任务类型与反馈类型聚合的用户评价（有用/无用）统计，仅展示聚合计数，不含反馈原文。
          </Typography.Paragraph>
          {feedbackQuery.isError ? (
            <QueryErrorAlert error={feedbackQuery.error} message="加载反馈质量统计失败" />
          ) : (
            <SmartTable<AiFeedbackSummaryItem>
              storageKey="ai-admin-feedback-summary"
              rowKey={(r) => `${r.task_type}-${r.feedback_type}`}
              size="middle"
              loading={feedbackQuery.isLoading}
              columns={feedbackColumns}
              dataSource={feedbackQuery.data ?? []}
              pagination={false}
            />
          )}
        </Card>
      )}

      <Drawer
        title="评估集详情"
        open={detailSet !== null}
        onClose={() => setDetailSet(null)}
        width={680}
        destroyOnHidden
      >
        {detailSet && (
          <Space direction="vertical" size={16} style={{ display: 'flex' }}>
            <Descriptions column={1} bordered size="small">
              <Descriptions.Item label="评估集名称">
                {formatEvalSetName(detailSet.code, detailSet.name)}
              </Descriptions.Item>
              <Descriptions.Item label="说明">{detailSet.description || '-'}</Descriptions.Item>
              <Descriptions.Item label="用例数">{detailSet.cases?.length ?? 0}</Descriptions.Item>
              <Descriptions.Item label="创建时间">
                {formatDateTime(detailSet.created_at)}
              </Descriptions.Item>
            </Descriptions>

            <div>
              <Typography.Text strong>测试用例清单</Typography.Text>
              <Space direction="vertical" size={8} style={{ display: 'flex', marginTop: 8 }}>
                {(detailSet.cases ?? []).length === 0 ? (
                  <Typography.Text type="secondary">暂无测试用例</Typography.Text>
                ) : (
                  (detailSet.cases ?? []).map((c, idx) => (
                    <Card key={idx} size="small" title={`用例 #${idx + 1}`}>
                      <Descriptions column={1} size="small">
                        <Descriptions.Item label="测试问题">{c.question}</Descriptions.Item>
                        <Descriptions.Item label="期望包含关键字">
                          {c.expected_contains ? (
                            <Tag color="blue">{c.expected_contains}</Tag>
                          ) : (
                            <Typography.Text type="secondary">不限</Typography.Text>
                          )}
                        </Descriptions.Item>
                      </Descriptions>
                    </Card>
                  ))
                )}
              </Space>
            </div>
          </Space>
        )}
      </Drawer>

      <Drawer
        title="评估运行详情"
        open={detailRun !== null}
        onClose={() => setDetailRun(null)}
        width={720}
        destroyOnHidden
      >
        {detailRun && (
          <Space direction="vertical" size={16} style={{ display: 'flex' }}>
            <Descriptions column={1} bordered size="small">
              <Descriptions.Item label="评估集名称">{resolveRunSetName(detailRun)}</Descriptions.Item>
              <Descriptions.Item label="状态">
                <StatusTag value={detailRun.status} map={AI_TASK_STATUS_META} />
              </Descriptions.Item>
              <Descriptions.Item label="得分">
                {detailRun.score == null ? '-' : detailRun.score.toFixed(2)}
              </Descriptions.Item>
              {parsedRunDetails && (
                <Descriptions.Item label="通过情况">
                  <Space size={8} wrap>
                    <span>
                      {parsedRunDetails.passed ?? 0} / {parsedRunDetails.total ?? 0}
                    </span>
                    {(parsedRunDetails.case_errors ?? 0) > 0 && (
                      <Tag color="red">用例异常 {parsedRunDetails.case_errors}</Tag>
                    )}
                    {parsedRunDetails.truncated && <Tag color="orange">超单次上限已截断</Tag>}
                  </Space>
                </Descriptions.Item>
              )}
              <Descriptions.Item label="开始时间">
                {formatDateTime(detailRun.started_at)}
              </Descriptions.Item>
              <Descriptions.Item label="结束时间">
                {detailRun.finished_at ? formatDateTime(detailRun.finished_at) : '-'}
              </Descriptions.Item>
            </Descriptions>

            {parsedRunDetails !== null ? (
              <Space direction="vertical" size={12} style={{ display: 'flex' }}>
                {parsedRunDetails.case_error_messages &&
                  parsedRunDetails.case_error_messages.length > 0 && (
                    <div>
                      <Typography.Text strong>用例异常信息</Typography.Text>
                      <Space direction="vertical" size={6} style={{ display: 'flex', marginTop: 8 }}>
                        {parsedRunDetails.case_error_messages.map((errMsg, idx) => (
                          <Card key={idx} size="small">
                            <Typography.Text type="danger">{errMsg}</Typography.Text>
                          </Card>
                        ))}
                      </Space>
                    </div>
                  )}
                {parsedRunDetails.cases && parsedRunDetails.cases.length > 0 ? (
                  <div>
                    <Typography.Text strong>逐用例评估明细</Typography.Text>
                    <Space direction="vertical" size={8} style={{ display: 'flex', marginTop: 8 }}>
                      {parsedRunDetails.cases.map((c, idx) => (
                        <Card
                          key={idx}
                          size="small"
                          title={
                            <Space size={8}>
                              <span>用例 #{idx + 1}</span>
                              {c.passed ? <Tag color="green">通过</Tag> : <Tag color="red">未通过</Tag>}
                            </Space>
                          }
                        >
                          <Descriptions column={1} size="small">
                            <Descriptions.Item label="测试问题">{c.question || '-'}</Descriptions.Item>
                            <Descriptions.Item label="期望包含关键字">
                              {c.expected_contains ? (
                                <Tag color="blue">{c.expected_contains}</Tag>
                              ) : (
                                <Typography.Text type="secondary">不限</Typography.Text>
                              )}
                            </Descriptions.Item>
                            {c.answer_excerpt && (
                              <Descriptions.Item label="回答摘要">
                                <Typography.Paragraph
                                  ellipsis={{ rows: 3, expandable: true, symbol: '展开' }}
                                  style={{ marginBottom: 0, whiteSpace: 'pre-wrap' }}
                                >
                                  {c.answer_excerpt}
                                </Typography.Paragraph>
                              </Descriptions.Item>
                            )}
                            {c.error && (
                              <Descriptions.Item label="异常信息">
                                <Typography.Text type="danger">{c.error}</Typography.Text>
                              </Descriptions.Item>
                            )}
                          </Descriptions>
                        </Card>
                      ))}
                    </Space>
                  </div>
                ) : (
                  <div>
                    <Typography.Text strong>逐用例评估明细</Typography.Text>
                    <div style={{ marginTop: 8 }}>
                      <Typography.Text type="secondary">暂无逐用例明细</Typography.Text>
                    </div>
                  </div>
                )}
              </Space>
            ) : normalizedRunDetails != null ? (
              <div>
                <Typography.Text strong>运行明细</Typography.Text>
                {typeof normalizedRunDetails === 'object' && !Array.isArray(normalizedRunDetails) ? (
                  Object.keys(normalizedRunDetails as Record<string, unknown>).length === 0 ? (
                    <div style={{ marginTop: 8 }}>
                      <Typography.Text type="secondary">暂无逐用例明细</Typography.Text>
                    </div>
                  ) : (
                    <Descriptions column={1} bordered size="small" style={{ marginTop: 8 }}>
                      {Object.entries(normalizedRunDetails as Record<string, unknown>).map(([k, v]) => (
                        <Descriptions.Item key={k} label={COMMON_DETAIL_FIELD_LABELS[k] ?? k}>
                          {formatUnknownDetailValue(k, v)}
                        </Descriptions.Item>
                      ))}
                    </Descriptions>
                  )
                ) : (
                  <div style={{ marginTop: 8 }}>
                    <Typography.Text>{formatUnknownDetailValue('details', normalizedRunDetails)}</Typography.Text>
                  </div>
                )}
              </div>
            ) : null}
          </Space>
        )}
      </Drawer>

      <Modal
        title="新建评估集"
        open={createOpen}
        okText="确定"
        cancelText="取消"
        onCancel={() => {
          setCreateOpen(false)
          form.resetFields()
        }}
        onOk={() => void onCreate()}
        confirmLoading={createMutation.isPending}
        width={680}
        destroyOnHidden
      >
        <Form
          form={form}
          layout="vertical"
          initialValues={{
            cases: [{ question: '', expected_contains: '' }],
          }}
        >
          <Form.Item name="name" label="名称" rules={[{ required: true, message: '请填写评估集名称' }]}>
            <Input placeholder="如：登录异常分析评估集" maxLength={100} />
          </Form.Item>
          <Form.Item name="description" label="说明">
            <Input.TextArea rows={2} placeholder="说明该评估集的测试范围与判定口径" maxLength={500} />
          </Form.Item>
          <Form.List name="cases">
            {(fields, { add, remove }) => (
              <div>
                <div
                  style={{
                    display: 'flex',
                    justifyContent: 'space-between',
                    alignItems: 'center',
                    marginBottom: 8,
                  }}
                >
                  <Typography.Text strong>测试用例（至少 1 条，最多 50 条）</Typography.Text>
                  <Button
                    type="dashed"
                    size="small"
                    icon={<PlusOutlined />}
                    disabled={fields.length >= 50}
                    onClick={() => add({ question: '', expected_contains: '' })}
                  >
                    添加用例
                  </Button>
                </div>
                <Space direction="vertical" size={8} style={{ display: 'flex' }}>
                  {fields.map((field, index) => (
                    <Card
                      key={field.key}
                      size="small"
                      title={`用例 #${index + 1}`}
                      extra={
                        fields.length > 1 ? (
                          <Button
                            type="link"
                            size="small"
                            danger
                            icon={<DeleteOutlined />}
                            onClick={() => remove(field.name)}
                          >
                            删除
                          </Button>
                        ) : null
                      }
                    >
                      <Form.Item
                        name={[field.name, 'question']}
                        label="测试问题"
                        rules={[{ required: true, whitespace: true, message: '请填写测试问题' }]}
                        style={{ marginBottom: 8 }}
                      >
                        <Input.TextArea
                          rows={2}
                          maxLength={1000}
                          placeholder="如：解释 CRS 规则 942100 的检测目标与常见触发场景"
                        />
                      </Form.Item>
                      <Form.Item
                        name={[field.name, 'expected_contains']}
                        label="期望回答包含关键字（选填）"
                        style={{ marginBottom: 0 }}
                      >
                        <Input placeholder="如：SQL注入、误报、权限" maxLength={200} />
                      </Form.Item>
                    </Card>
                  ))}
                </Space>
              </div>
            )}
          </Form.List>
        </Form>
      </Modal>
    </Space>
  )
}
