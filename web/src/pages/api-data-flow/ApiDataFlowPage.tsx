import { useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { Link } from 'react-router-dom'
import {
  Alert,
  Button,
  Card,
  DatePicker,
  Empty,
  InputNumber,
  Radio,
  Select,
  Space,
  Spin,
  Tag,
  Typography,
} from 'antd'
import type { ColumnsType } from 'antd/es/table'
import dayjs, { type Dayjs } from 'dayjs'
import {
  apiDataFlowApi,
  normalizeDataTypeFilter,
  type DataFlowEdge,
  type DataFlowNode,
  type DataFlowQuery,
  type DataFlowStorageStatus,
} from '../../api/apiDataFlow'
import { applicationsApi } from '../../api/applications'
import { ApiError } from '../../api/client'
import QueryErrorAlert from '../../components/QueryErrorAlert'
import SmartTable from '../../components/SmartTable'
import { useAuthStore } from '../../stores/auth'
import { hasPermission } from '../../utils/permission'
import DataFlowCanvas from './DataFlowCanvas'
import { EvidenceDrawer, NodeDetailDrawer } from './DataFlowDetails'
import { DATA_TYPE_LABELS, dataFlowDataTypes, dataFlowFields } from '../../utils/dataFlowCharts'
import './api-data-flow.css'

function percent(value: number): string {
  return `${(value * 100).toFixed(2)}%`
}

function shouldRetryDataFlow(failureCount: number, error: Error): boolean {
  if (error instanceof ApiError && ((error.status >= 400 && error.status < 500) || error.status === 503)) {
    return false
  }
  return failureCount < 1
}

function resolveStorageStatus(
  storageStatus?: DataFlowStorageStatus,
  dataSource?: string,
): DataFlowStorageStatus {
  if (storageStatus) return storageStatus
  if (dataSource === 'not_configured') return 'NOT_CONFIGURED'
  if (dataSource === 'unavailable') return 'UNAVAILABLE'
  if (dataSource === 'schema_missing') return 'SCHEMA_MISSING'
  return 'READY'
}

const DATA_TYPE_OPTIONS = Object.entries(DATA_TYPE_LABELS).map(([value, label]) => ({
  value,
  label: `${label} (${value})`,
}))

export default function ApiDataFlowPage() {
  const permissions = useAuthStore((s) => s.user?.permissions)
  const canReadSystemSettings = hasPermission(permissions, 'system_settings.read')
  const [range, setRange] = useState<[Dayjs, Dayjs]>(() => [dayjs().subtract(1, 'hour'), dayjs()])
  const [applicationId, setApplicationId] = useState<string>()
  const [method, setMethod] = useState<string>()
  const [dataType, setDataType] = useState<string | undefined>()
  const [maxEdges, setMaxEdges] = useState(50)
  const [presentation, setPresentation] = useState<'graph' | 'table'>('graph')
  const [topology, setTopology] = useState<NonNullable<DataFlowQuery['view']>>('service')
  const [applied, setApplied] = useState<DataFlowQuery>(() => ({
    start: dayjs().subtract(1, 'hour').toISOString(),
    end: dayjs().toISOString(),
    max_edges: 50,
    view: 'service',
  }))
  const [selectedNode, setSelectedNode] = useState<DataFlowNode | null>(null)
  const [selectedEdge, setSelectedEdge] = useState<DataFlowEdge | null>(null)

  const applicationsQuery = useQuery({
    queryKey: ['applications', 'api-data-flow-options'],
    queryFn: () => applicationsApi.list({ page: 1, page_size: 100 }),
  })
  const graphQuery = useQuery({
    queryKey: ['api-data-flow', applied],
    queryFn: () => apiDataFlowApi.graph(applied),
    retry: shouldRetryDataFlow,
  })
  const nodeQuery = useQuery({
    queryKey: ['api-data-flow-node', selectedNode?.id, applied],
    queryFn: () => apiDataFlowApi.node(selectedNode!.id, applied),
    enabled: selectedNode !== null,
    retry: shouldRetryDataFlow,
  })
  const evidenceQuery = useQuery({
    queryKey: ['api-data-flow-evidence', selectedEdge?.id, applied],
    queryFn: () => apiDataFlowApi.evidence(selectedEdge!.id, { ...applied, limit: 100 }),
    enabled: selectedEdge !== null,
    retry: shouldRetryDataFlow,
  })
  const graph = graphQuery.data
  const storageStatus = resolveStorageStatus(graph?.quality.storage_status, graph?.quality.data_source)
  const isStorageDegraded = !!graph && storageStatus !== 'READY'
  const isKafkaDisabled =
    !!graph &&
    storageStatus === 'READY' &&
    graph.quality.pipeline_status === 'KAFKA_DISABLED' &&
    graph.edges.length === 0

  const applyFilters = () => {
    setSelectedNode(null)
    setSelectedEdge(null)
    setApplied({
      start: range[0].toISOString(),
      end: range[1].toISOString(),
      application_id: applicationId || undefined,
      method: method || undefined,
      data_type: normalizeDataTypeFilter(dataType),
      max_edges: maxEdges,
      view: topology,
    })
  }
  const resetFilters = () => {
    const nextRange: [Dayjs, Dayjs] = [dayjs().subtract(1, 'hour'), dayjs()]
    setRange(nextRange)
    setApplicationId(undefined)
    setMethod(undefined)
    setDataType(undefined)
    setMaxEdges(50)
    setTopology('service')
    setSelectedNode(null)
    setSelectedEdge(null)
    setApplied({ start: nextRange[0].toISOString(), end: nextRange[1].toISOString(), max_edges: 50, view: 'service' })
  }

  const sensitiveTags = (edge: DataFlowEdge, side: 'REQUEST' | 'RESPONSE' | 'MESSAGE') => {
    const color = side === 'MESSAGE' ? 'green' : side === 'REQUEST' ? 'gold' : 'purple'
    const fields = dataFlowFields(edge, side)
    if (fields.length) {
      return <div className="data-flow-sensitive-fields">{fields.map((field, index) => (
        <Tag key={`${field.data_type}:${field.path}:${index}`} color={color}>
          <span>{DATA_TYPE_LABELS[field.data_type] ?? field.data_type}</span>
          <Typography.Text code>{field.path}</Typography.Text>
        </Tag>
      ))}</div>
    }
    const types = dataFlowDataTypes(edge, side)
    return types.length
      ? types.map((value) => <Tag key={value} color={color}>{DATA_TYPE_LABELS[value] ?? value}</Tag>)
      : <Typography.Text type="secondary">未识别</Typography.Text>
  }
  const hasMessageFields = (graph?.edges ?? []).some((edge) => dataFlowDataTypes(edge, 'MESSAGE').length > 0)
  const columns: ColumnsType<DataFlowEdge> = [
    { title: '调用系统', dataIndex: 'source_name', ellipsis: true },
    { title: '被调用系统', dataIndex: 'target_name', ellipsis: true },
    {
      title: 'API',
      dataIndex: 'apis',
      render: (values: string[]) => values.length
        ? <div className="data-flow-api-list">{values.map((value) => <Typography.Text code key={value}>{value}</Typography.Text>)}</div>
        : <Typography.Text type="secondary">未知</Typography.Text>,
    },
    { title: '调用量', dataIndex: 'calls', width: 90 },
    { title: '请求敏感数据', key: 'request_data', render: (_, record) => sensitiveTags(record, 'REQUEST') },
    { title: '响应敏感数据', key: 'response_data', render: (_, record) => sensitiveTags(record, 'RESPONSE') },
    { title: '消息敏感数据', key: 'message_data', hidden: !hasMessageFields, render: (_, record) => sensitiveTags(record, 'MESSAGE') },
    {
      title: '操作',
      key: 'actions',
      width: 100,
      render: (_, record) => <Button type="link" size="small" onClick={() => setSelectedEdge(record)}>查看详情</Button>,
    },
  ]

  return (
    <Card
      className="api-data-flow-page"
      title="数据流向"
      extra={
        <Radio.Group
          className="data-flow-presentation"
          value={presentation}
          onChange={(event) => setPresentation(event.target.value as 'graph' | 'table')}
          options={[{ value: 'graph', label: '应用流向' }, { value: 'table', label: '边明细' }]}
          optionType="button"
          size="small"
        />
      }
    >
      <div className="data-flow-scope">
        <Typography.Text type="secondary">{graph?.view === 'boundary'
          ? '内外网边界仅依据观测地址范围与客户端来源证据展示方向；代理、NAT 或证据不足时显示边界未知，不猜测真实公网客户端。点击节点或调用关系可查看地址与证据。'
          : '基于 Agent 的 HTTP 配对观测，展示独立业务系统之间的 API 调用与敏感数据流向；每个节点代表一个独立系统，点击系统或调用关系可查看上下游 API 与字段证据。'}</Typography.Text>
      </div>
      <div className="data-flow-filters">
        <label className="data-flow-filter data-flow-filter-range">
          <span className="data-flow-filter-label">观测时间</span>
          <DatePicker.RangePicker
            showTime
            value={range}
            onChange={(value) => {
              if (value?.[0] && value[1]) setRange([value[0], value[1]])
            }}
          />
        </label>
        <label className="data-flow-filter">
          <span className="data-flow-filter-label">拓扑视图</span>
          <Select
            aria-label="拓扑视图"
            value={topology}
            onChange={setTopology}
            options={[{ value: 'service', label: '独立系统视图' }, { value: 'network', label: '网络拓扑' }, { value: 'boundary', label: '内外网边界' }]}
          />
        </label>
        <label className="data-flow-filter">
          <span className="data-flow-filter-label">应用</span>
          <Select
            aria-label="应用"
            value={applicationId}
            onChange={setApplicationId}
            allowClear
            showSearch
            optionFilterProp="label"
            loading={applicationsQuery.isLoading}
            placeholder="全部应用"
            options={(applicationsQuery.data?.items ?? []).map((application) => ({ value: application.id, label: `${application.name} (${application.code})` }))}
          />
        </label>
        <label className="data-flow-filter">
          <span className="data-flow-filter-label">请求方法</span>
          <Select
            aria-label="请求方法"
            value={method}
            onChange={setMethod}
            allowClear
            placeholder="全部请求方法"
            options={['GET', 'POST', 'PUT', 'PATCH', 'DELETE'].map((value) => ({ value, label: value }))}
          />
        </label>
        <label className="data-flow-filter">
          <span className="data-flow-filter-label">数据类型</span>
          <Select
            aria-label="数据类型"
            value={dataType}
            onChange={setDataType}
            allowClear
            showSearch
            optionFilterProp="label"
            placeholder="全部数据类型"
            options={DATA_TYPE_OPTIONS}
          />
        </label>
        <label className="data-flow-filter">
          <span className="data-flow-filter-label">最大边数</span>
          <InputNumber aria-label="最大边数" value={maxEdges} onChange={(value) => setMaxEdges(value ?? 50)} min={1} max={200} />
        </label>
        <div className="data-flow-filter-actions">
          <Button onClick={resetFilters}>重置</Button>
          <Button type="primary" loading={graphQuery.isFetching} onClick={applyFilters}>查询</Button>
        </div>
      </div>

      <QueryErrorAlert error={applicationsQuery.error} message="加载应用列表失败" />
      <QueryErrorAlert error={graphQuery.error} message="加载系统间 API 调用失败" />
      {!graphQuery.isError && graph && !isStorageDegraded && (
        <div className="data-flow-quality-strip" aria-label="数据质量概览">
          <span>业务观测 <strong>{graph.quality.observations.toLocaleString()}</strong></span>
          <span>Trace 关联 <strong>{percent(graph.quality.trace_coverage)}</strong></span>
          <span>字段截断 <strong>{graph.quality.truncated.toLocaleString()}</strong></span>
        </div>
      )}
      {!graphQuery.isError && graph && !isStorageDegraded && graph.quality.partial && (
        <Alert
          type="warning"
          showIcon
          style={{ marginBottom: 12 }}
          message="调用证据不完整"
          description={`${graph.quality.message}；Trace 关联覆盖率 ${percent(graph.quality.trace_coverage)}，未关联部分不会被推断为确定的系统间 API 调用。`}
        />
      )}
      {!graphQuery.isError && graph?.truncated && !isStorageDegraded && (
        <Alert type="info" showIcon style={{ marginBottom: 12 }} message={`仅展示前 ${maxEdges} 条系统间 API 调用关系，请缩小时间窗或增加过滤条件。`} />
      )}
      {graphQuery.isLoading ? (
        <div style={{ textAlign: 'center', padding: 80 }}><Spin /></div>
      ) : graphQuery.isError ? (
        <div className="data-flow-degraded-state" style={{ marginTop: 12 }}>
          <Space>
            <Button type="primary" loading={graphQuery.isFetching} onClick={() => void graphQuery.refetch()}>
              重试加载
            </Button>
            {canReadSystemSettings && (
              <Link to="/system-settings">
                <Button>检查 ClickHouse 配置</Button>
              </Link>
            )}
          </Space>
        </div>
      ) : storageStatus === 'NOT_CONFIGURED' ? (
        <Alert
          type="info"
          showIcon
          style={{ marginTop: 16 }}
          message="未配置 ClickHouse 数据流存储"
          description={
            <Space direction="vertical" size={8}>
              <span>{graph?.quality.message || '当前环境尚未配置 ClickHouse 数据面连接串（APM_CLICKHOUSE_DSN），请部署独立 APM ClickHouse 组件或在系统设置中完成配置。'}</span>
              <Typography.Text type="secondary">
                提示：标准部署默认不启用可选 ClickHouse 组件（deployment/docker-compose.apm.yml）。完成部署后，可在「系统设置 → APM 性能监控」填写具有 wdsp.* 读写权限的 ClickHouse 连接串。
              </Typography.Text>
              {canReadSystemSettings && (
                <Link to="/system-settings">
                  <Button type="primary" size="small">前往系统设置配置 ClickHouse</Button>
                </Link>
              )}
            </Space>
          }
        />
      ) : storageStatus === 'UNAVAILABLE' ? (
        <Alert
          type="warning"
          showIcon
          style={{ marginTop: 16 }}
          message="ClickHouse 数据流存储暂不可达"
          description={
            <Space direction="vertical" size={8}>
              <span>{graph?.quality.message || '已配置 ClickHouse 连接串，但当前无法连接 ClickHouse 服务。请检查 ClickHouse 容器状态、Docker 网络连通性及系统设置中的连接串配置。'}</span>
              <Space>
                <Button size="small" type="primary" loading={graphQuery.isFetching} onClick={() => void graphQuery.refetch()}>
                  重试
                </Button>
                {canReadSystemSettings && (
                  <Link to="/system-settings">
                    <Button size="small">检查系统设置</Button>
                  </Link>
                )}
              </Space>
            </Space>
          }
        />
      ) : storageStatus === 'SCHEMA_MISSING' ? (
        <Alert
          type="warning"
          showIcon
          style={{ marginTop: 16 }}
          message="ClickHouse 数据流表未初始化或权限不足"
          description={
            <Space direction="vertical" size={8}>
              <span>{graph?.quality.message || 'ClickHouse 已连接，但 wdsp.data_flow_contributions / wdsp.api_observations 表未初始化或当前账号缺少 wdsp.* 查询/建表权限。'}</span>
              <Typography.Text type="secondary">
                请执行 ClickHouse 初始化或升级脚本（004_api_observations.sql、005_data_flow_contributions.sql、006_network_boundary.sql），并确认连接串未使用仅限写入 apm.otel_* 的受限账号。
              </Typography.Text>
              <Space>
                <Button size="small" type="primary" loading={graphQuery.isFetching} onClick={() => void graphQuery.refetch()}>
                  重试
                </Button>
                {canReadSystemSettings && (
                  <Link to="/system-settings">
                    <Button size="small">检查系统设置</Button>
                  </Link>
                )}
              </Space>
            </Space>
          }
        />
      ) : isKafkaDisabled ? (
        <Alert
          type="info"
          showIcon
          style={{ marginTop: 16 }}
          message="Kafka 观测事件总线未启用（KAFKA_ENABLED=false）"
          description={
            <Space direction="vertical" size={6}>
              <span>{graph?.quality.message || 'ClickHouse 数据流存储已就绪，但当前环境未启用 Kafka 观测事件总线（KAFKA_ENABLED=false），暂无分布式 API 数据流采集数据。'}</span>
              <Typography.Text type="secondary">
                如需采集云 API Sensor 与网关配对观测数据，请启用 Kafka 观测总线并完成应用 Agent 接入。
              </Typography.Text>
            </Space>
          }
        />
      ) : !graph || graph.edges.length === 0 ? (
        <Empty description={graph?.quality.message || '当前时间窗暂无独立系统之间的 API 调用证据'} style={{ padding: 64 }}>
          <Typography.Text type="secondary">请至少在调用方系统接入 Agent 并完成应用绑定；只有具备可靠的 HTTP 配对与 Trace 证据时，才展示系统间调用关系。</Typography.Text>
        </Empty>
      ) : presentation === 'graph' ? (
        <DataFlowCanvas graph={graph} onNode={setSelectedNode} onEdge={setSelectedEdge} />
      ) : (
        <SmartTable<DataFlowEdge>
          storageKey="api-data-flow"
          rowKey="id"
          loading={graphQuery.isFetching}
          columns={columns}
          dataSource={graph.edges}
          scroll={{ x: 1320 }}
          onRow={(record) => ({
            onDoubleClick: (event) => {
              if ((event.target as HTMLElement).closest('button')) return
              const source = graph.nodes.find((node) => node.id === record.source_id)
              if (source) setSelectedNode(source)
            },
          })}
          pagination={{ pageSize: 20, showSizeChanger: false, showTotal: (total) => `共 ${total} 条` }}
        />
      )}
      {!graphQuery.isError && presentation === 'graph' && graph && graph.edges.length > 0 && (
        <div className="data-flow-node-index">
          <span className="data-flow-node-index-label">系统索引</span>
          {graph.nodes.map((node) => (
            <Button key={node.id} size="small" onClick={() => setSelectedNode(node)}>
              {node.name} · {node.calls} 次
            </Button>
          ))}
        </div>
      )}

      <NodeDetailDrawer
        node={selectedNode}
        detail={nodeQuery.data}
        error={nodeQuery.error}
        onClose={() => setSelectedNode(null)}
        onEdge={(edge) => {
          setSelectedNode(null)
          setSelectedEdge(edge)
        }}
      />
      <EvidenceDrawer edge={selectedEdge} items={evidenceQuery.data?.items} loading={evidenceQuery.isLoading} error={evidenceQuery.error} onClose={() => setSelectedEdge(null)} />
    </Card>
  )
}
