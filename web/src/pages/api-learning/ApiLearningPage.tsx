import { useEffect, useMemo, useRef, useState } from 'react'
import { useSearchParams } from 'react-router-dom'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import {
  App as AntdApp,
  Button,
  Card,
  Descriptions,
  Empty,
  InputNumber,
  Select,
  Space,
  Tag,
  Typography,
} from 'antd'
import type { ColumnsType } from 'antd/es/table'
import { apiEndpointsApi, type ApiEndpointItem } from '../../api/apiAssets'
import { apiLearningApi, type ApiLearningSample } from '../../api/apiSecurity'
import { ApiError } from '../../api/client'
import QueryErrorAlert from '../../components/QueryErrorAlert'
import RecordDetailDrawer from '../../components/RecordDetailDrawer'
import SmartTable from '../../components/SmartTable'
import StatusTag from '../../components/StatusTag'
import { useAuthStore } from '../../stores/auth'
import { formatDateTime } from '../../utils/format'
import { formatLearningExcludeReason } from '../../utils/i18nLabels'
import { hasPermission } from '../../utils/permission'
import { API_LEARNING_STATUS_META } from '../../utils/stage8'

/** 学习任务（job）状态，与 server/internal/apiassets LearningJob.Status 枚举一致 */
const LEARNING_JOB_STATUS_META: Record<
  string,
  { color: string; label: string }
> = {
  RUNNING: { color: 'processing', label: '运行中' },
  STOPPED: { color: 'default', label: '已停止' },
  COMPLETED: { color: 'green', label: '已完成' },
  FAILED: { color: 'red', label: '失败' },
}

const EMPTY_ENDPOINTS: ApiEndpointItem[] = []
const MIN_SAMPLE_TARGET = 10
const MAX_SAMPLE_TARGET = 100000
const DEFAULT_SAMPLE_TARGET = 100

/** 规范化学习样本目标为 [10, 100000] 整数 */
function normalizeSampleTarget(
  value: number | string | null | undefined,
): number {
  if (value === null || value === undefined || value === '')
    return DEFAULT_SAMPLE_TARGET
  const numeric = typeof value === 'number' ? value : Number(value)
  if (!Number.isFinite(numeric)) return DEFAULT_SAMPLE_TARGET
  return Math.min(
    MAX_SAMPLE_TARGET,
    Math.max(MIN_SAMPLE_TARGET, Math.round(numeric)),
  )
}

/** API 学习中心（WDSP / 阶段8）：按接口查看学习状态、学习任务与采集样本，可启动/停止学习 */
export default function ApiLearningPage() {
  const { message, modal } = AntdApp.useApp()
  const qc = useQueryClient()
  const permissions = useAuthStore((s) => s.user?.permissions)
  const canStart = hasPermission(permissions, 'api_learning.start')
  const canStop = hasPermission(permissions, 'api_learning.stop')

  const [searchParams] = useSearchParams()
  const urlEndpointId = searchParams.get('endpoint_id') || undefined
  const prevUrlEndpointIdRef = useRef<string | undefined>(urlEndpointId)
  const [endpointId, setEndpointId] = useState<string | undefined>(
    urlEndpointId,
  )
  const [accepted, setAccepted] = useState<string | undefined>()
  const [page, setPage] = useState(1)
  const [pageSize, setPageSize] = useState(20)
  const [detailRecord, setDetailRecord] = useState<ApiLearningSample | null>(
    null,
  )

  /** URL ?endpoint_id= 在组件已挂载期间变化时同步选中接口（不覆盖用户手动切换） */
  useEffect(() => {
    if (urlEndpointId === prevUrlEndpointIdRef.current) return
    prevUrlEndpointIdRef.current = urlEndpointId
    setEndpointId(urlEndpointId)
    setPage(1)
  }, [urlEndpointId])

  /** 接口选择器数据源（学习按接口查看） */
  const endpointsQuery = useQuery({
    queryKey: ['api-endpoints', 'options'],
    queryFn: () => apiEndpointsApi.list({ page: 1, page_size: 100 }),
  })

  const endpoints = endpointsQuery.data?.items ?? EMPTY_ENDPOINTS
  const endpointInList = endpoints.find((e) => e.id === endpointId)
  const needFallbackEndpoint = Boolean(
    endpointId && endpointsQuery.isSuccess && !endpointInList,
  )

  /** 深链接口超出首页 100 条范围时，按 ID 回补单条接口详情供选择器与确认弹窗展示 */
  const fallbackEndpointQuery = useQuery({
    queryKey: ['api-endpoints', 'detail', endpointId],
    queryFn: () => apiEndpointsApi.get(endpointId as string),
    enabled: needFallbackEndpoint,
  })

  const fallbackEndpointData = fallbackEndpointQuery.data?.endpoint
  const fallbackEndpoint =
    needFallbackEndpoint && fallbackEndpointData?.id === endpointId
      ? fallbackEndpointData
      : undefined

  const selectedEndpoint = endpointInList ?? fallbackEndpoint

  const endpointOptions = useMemo(() => {
    if (!fallbackEndpoint) return endpoints
    if (endpoints.some((e) => e.id === fallbackEndpoint.id)) return endpoints
    return [fallbackEndpoint, ...endpoints]
  }, [endpoints, fallbackEndpoint])

  /** 接口列表加载后默认选中第一个，避免页面空白 */
  useEffect(() => {
    if (!endpointId && endpoints.length > 0) {
      setEndpointId(endpoints[0].id)
    }
  }, [endpointId, endpoints])

  const statusQuery = useQuery({
    queryKey: ['api-learning', 'status', endpointId],
    queryFn: () => apiLearningApi.status(endpointId as string),
    enabled: !!endpointId,
  })

  const samplesQuery = useQuery({
    queryKey: ['api-learning', 'samples', endpointId, accepted, page, pageSize],
    queryFn: () =>
      apiLearningApi.samples(endpointId as string, {
        accepted,
        page,
        page_size: pageSize,
      }),
    enabled: !!endpointId,
  })

  const startMut = useMutation({
    mutationFn: (sampleTarget?: number) =>
      apiLearningApi.start(
        endpointId as string,
        sampleTarget ? { sample_target: sampleTarget } : undefined,
      ),
    onSuccess: (r) => {
      message.success(r.message || '已启动学习')
      void qc.invalidateQueries({ queryKey: ['api-learning'] })
      void qc.invalidateQueries({ queryKey: ['api-endpoints'] })
    },
    onError: (e: unknown) =>
      message.error(e instanceof ApiError ? e.message : '启动学习失败'),
  })

  const stopMut = useMutation({
    mutationFn: () => apiLearningApi.stop(endpointId as string),
    onSuccess: (r) => {
      message.success(r.message || '已停止学习')
      void qc.invalidateQueries({ queryKey: ['api-learning'] })
      void qc.invalidateQueries({ queryKey: ['api-endpoints'] })
    },
    onError: (e: unknown) =>
      message.error(e instanceof ApiError ? e.message : '停止学习失败'),
  })

  const learningStatus =
    statusQuery.data?.learning_status ?? selectedEndpoint?.learning_status ?? ''
  const job = statusQuery.data?.job ?? null

  /** 变更类操作统一二次确认 */
  const startLearning = () => {
    let sampleTarget = DEFAULT_SAMPLE_TARGET
    modal.confirm({
      title: '启动学习',
      content: (
        <Space orientation="vertical" size={8} style={{ width: '100%' }}>
          <span>
            确定启动接口「{selectedEndpoint?.endpoint_key ?? endpointId ?? '-'}
            」的模型学习吗？
          </span>
          <span>
            样本目标：
            <InputNumber
              min={MIN_SAMPLE_TARGET}
              max={MAX_SAMPLE_TARGET}
              precision={0}
              defaultValue={DEFAULT_SAMPLE_TARGET}
              onInput={(text) => {
                sampleTarget = normalizeSampleTarget(text)
              }}
              onChange={(v) => {
                sampleTarget = normalizeSampleTarget(v)
              }}
            />
          </span>
          <Typography.Text type="secondary">
            有效样本达到目标后自动完成学习并生成模型候选（候选仍需人工完善并确认后才生效）。
          </Typography.Text>
        </Space>
      ),
      onOk: () => startMut.mutate(normalizeSampleTarget(sampleTarget)),
    })
  }

  const stopLearning = () => {
    modal.confirm({
      title: '停止学习',
      content: `确定停止接口「${selectedEndpoint?.endpoint_key ?? endpointId ?? '-'}」的模型学习吗？停止后已采集样本保留，可再次启动继续学习。`,
      onOk: () => stopMut.mutate(),
    })
  }

  const columns: ColumnsType<ApiLearningSample> = [
    {
      title: '样本哈希',
      dataIndex: 'sample_hash',
      width: 140,
      render: (v: string) =>
        v ? <Typography.Text code>{v.slice(0, 10)}…</Typography.Text> : '-',
    },
    {
      title: '响应状态码',
      dataIndex: 'response_status',
      width: 110,
      render: (v?: number | null) => v ?? '-',
    },
    {
      title: '样本状态',
      dataIndex: 'accepted',
      width: 100,
      render: (v: boolean) =>
        v ? <Tag color="green">已采纳</Tag> : <Tag>已排除</Tag>,
    },
    {
      title: '排除原因',
      dataIndex: 'exclude_reason',
      ellipsis: true,
      render: (v: string) => formatLearningExcludeReason(v),
    },
    {
      title: '采集时间',
      dataIndex: 'collected_at',
      width: 170,
      render: (v: string) => formatDateTime(v),
    },
  ]

  return (
    <Card
      title="API 学习中心"
      extra={
        <Space>
          {canStart && learningStatus !== 'LEARNING' ? (
            <Button
              type="primary"
              onClick={startLearning}
              loading={startMut.isPending}
              disabled={!endpointId}
            >
              启动学习
            </Button>
          ) : null}
          {canStop && learningStatus === 'LEARNING' ? (
            <Button
              danger
              onClick={stopLearning}
              loading={stopMut.isPending}
              disabled={!endpointId}
            >
              停止学习
            </Button>
          ) : null}
        </Space>
      }
    >
      <Typography.Paragraph type="secondary">
        选择接口后查看其学习状态、学习任务与采集样本；启动学习后网关按样本目标采集流量，样本经有效性校验后用于生成模型候选。批量启动学习可在「API
        接口资产」页勾选接口操作。
      </Typography.Paragraph>
      <QueryErrorAlert
        error={
          endpointsQuery.error ??
          fallbackEndpointQuery.error ??
          statusQuery.error ??
          samplesQuery.error
        }
      />
      <Space style={{ marginBottom: 16 }} wrap>
        <Select
          placeholder="选择接口"
          showSearch
          optionFilterProp="label"
          style={{ width: 320 }}
          loading={
            endpointsQuery.isLoading ||
            (needFallbackEndpoint && fallbackEndpointQuery.isLoading)
          }
          value={endpointId}
          options={endpointOptions.map((e) => ({
            value: e.id,
            label: e.endpoint_key,
          }))}
          onChange={(v) => {
            setEndpointId(v)
            setPage(1)
          }}
        />
        <Select
          placeholder="样本状态"
          allowClear
          style={{ width: 140 }}
          value={accepted}
          options={[
            { value: 'true', label: '已采纳' },
            { value: 'false', label: '已排除' },
          ]}
          onChange={(v) => {
            setAccepted(v)
            setPage(1)
          }}
        />
        {learningStatus ? (
          <span>
            学习状态：
            <StatusTag value={learningStatus} map={API_LEARNING_STATUS_META} />
          </span>
        ) : null}
      </Space>

      <Card size="small" title="学习任务" style={{ marginBottom: 16 }}>
        {job ? (
          <Descriptions size="small" column={{ xs: 1, sm: 2, md: 3 }}>
            <Descriptions.Item label="任务状态">
              <StatusTag value={job.status} map={LEARNING_JOB_STATUS_META} />
            </Descriptions.Item>
            <Descriptions.Item label="样本目标">
              {job.sample_target}
            </Descriptions.Item>
            <Descriptions.Item label="已采集">
              {job.collected_count}
            </Descriptions.Item>
            <Descriptions.Item label="有效">
              {job.valid_count}
            </Descriptions.Item>
            <Descriptions.Item label="排除">
              {job.excluded_count}
            </Descriptions.Item>
            <Descriptions.Item label="最近错误">
              {job.last_error || '-'}
            </Descriptions.Item>
          </Descriptions>
        ) : (
          <Empty description="暂无学习任务，启动学习后此处展示任务进度" />
        )}
      </Card>

      <SmartTable<ApiLearningSample>
        storageKey="api-learning"
        rowKey="id"
        loading={samplesQuery.isLoading}
        columns={columns}
        dataSource={samplesQuery.data?.items ?? []}
        locale={endpointId ? undefined : { emptyText: '请先选择接口查看样本' }}
        scroll={{ x: 1000 }}
        onRow={(record) => ({
          onDoubleClick: () => setDetailRecord(record),
          style: { cursor: 'pointer' },
        })}
        pagination={{
          current: page,
          pageSize,
          total: samplesQuery.data?.total ?? 0,
          showSizeChanger: true,
          showTotal: (t) => `共 ${t} 条`,
          onChange: (p, ps) => {
            setPage(p)
            setPageSize(ps)
          },
        }}
      />
      <RecordDetailDrawer
        open={detailRecord !== null}
        title="学习样本详情"
        record={detailRecord as Record<string, unknown> | null}
        onClose={() => setDetailRecord(null)}
      />
    </Card>
  )
}
