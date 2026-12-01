import { useCallback, useEffect, useRef, useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import {
  App as AntdApp,
  Button,
  Card,
  Descriptions,
  Drawer,
  Select,
  Space,
  Tag,
  Tooltip,
  Typography,
} from 'antd'
import type { ColumnsType } from 'antd/es/table'
import { EyeInvisibleOutlined, EyeOutlined } from '@ant-design/icons'
import { ApiError } from '../../api/client'
import { apiSensitiveFieldsApi, type ApiSensitiveField } from '../../api/apiSecurity'
import QueryErrorAlert from '../../components/QueryErrorAlert'
import SmartTable from '../../components/SmartTable'
import StatusTag from '../../components/StatusTag'
import useBatchDelete from '../../hooks/useBatchDelete'
import { useAuthStore } from '../../stores/auth'
import { formatDateTime } from '../../utils/format'
import { formatLocation } from '../../utils/i18nLabels'
import { hasPermission } from '../../utils/permission'
import { API_SENSITIVE_TYPE_META } from '../../utils/stage8'

/** 方向词表（api_sensitive_fields.direction） */
const DIRECTION_LABEL: Record<string, string> = { REQUEST: '请求', RESPONSE: '响应' }

/** 识别来源词表（api_sensitive_fields.detection_source） */
const DETECTION_SOURCE_META: Record<string, { color: string; label: string }> = {
  AUTO: { color: 'cyan', label: '自动识别' },
  MANUAL: { color: 'purple', label: '人工标记' },
  RUNTIME: { color: 'blue', label: '运行时识别' },
}

/** 无标量值时的值形态特征词表（source_detail.value_shape） */
const VALUE_SHAPE_LABELS: Record<string, string> = {
  empty: '空值（仅字段名识别）',
  null: '空值 null（仅字段名识别）',
  object: '对象结构（仅字段名识别）',
  array: '数组结构（仅字段名识别）',
  redacted: '请求头已脱敏（仅字段名识别）',
}

/** 已揭秘未脱敏样本自动隐藏时间（60 秒） */
const REVEAL_AUTO_HIDE_MS = 60_000

const MASKED_SAMPLE_TOOLTIP =
  '默认展示脱敏样本（原始明文仅加密存储，查看原文将记录高危操作审计）'
const EMPTY_SAMPLE_TOOLTIP = '当前未捕获到可用标量值，仅展示字段名识别与值形态特征'
const NO_RAW_SAMPLE_TOOLTIP =
  '当前记录暂无可查看的加密原始样本（可能为无值字段、历史记录或尚未启用密封公钥）'

/** 仅保存在组件内存中的单条未脱敏样本（严禁写入 QueryCache 或浏览器存储） */
interface RevealedSampleState {
  id: string
  raw_sample: string
  truncated: boolean
  revealed_at: string
}

/** 取最新脱敏样本（优先独立列，兼容旧版 source_detail） */
function getMaskedSample(record: ApiSensitiveField): string {
  return (record.masked_sample || record.source_detail?.masked_sample || '').trim()
}

/** 无脱敏样本时的特征文案（按 source_detail.value_shape 区分形态） */
function getEmptySampleLabel(record: ApiSensitiveField, inDrawer = false): string {
  const shape = (record.source_detail?.value_shape ?? '').trim().toLowerCase()
  if (shape && VALUE_SHAPE_LABELS[shape]) {
    return VALUE_SHAPE_LABELS[shape]
  }
  return inDrawer ? '仅字段名识别，暂无值级脱敏样本' : '仅字段名识别'
}

/** 揭秘错误文案格式化 */
function formatRevealError(err: unknown): string {
  if (err instanceof ApiError) {
    if (err.message) return err.message
    if (err.status === 403) return '无权限查看未脱敏原始数据'
    if (err.status === 409) return '当前记录暂无可查看的加密原始样本'
    if (err.status === 422) return '加密样本失效或校验失败，无法解密'
    if (err.status === 503) return '服务端解密密钥未配置或不可用'
  }
  return '查看未脱敏数据失败'
}

/** 置信度展示（0-1 → 百分比）与口径说明 */
function ConfidenceCell({ value }: { value: number }) {
  return (
    <Tooltip title="置信度口径：字段名词表命中约 80%；值级正则验证命中 100%；同一字段重复命中取较高值">
      <span>{(value * 100).toFixed(0)}%</span>
    </Tooltip>
  )
}

/** 敏感数据（WDSP / 阶段8）：学习过程中识别出的敏感字段，按方向与数据类型筛选；
 *  默认展示脱敏样本或值形态特征，具备 api_data.raw_sample.read 权限的管理员可按需单条揭秘并写入高危审计；
 *  支持详情查看与批量删除（api_data.manage）。 */
export default function ApiSensitiveFieldsPage() {
  const { message } = AntdApp.useApp()
  const permissions = useAuthStore((s) => s.user?.permissions)
  const canManage = hasPermission(permissions, 'api_data.manage')
  const canRevealRawSample = hasPermission(permissions, 'api_data.raw_sample.read')

  const [direction, setDirection] = useState<string | undefined>()
  const [dataType, setDataType] = useState<string | undefined>()
  const [page, setPage] = useState(1)
  const [pageSize, setPageSize] = useState(20)
  const [selected, setSelected] = useState<ApiSensitiveField | null>(null)
  const [revealed, setRevealed] = useState<RevealedSampleState | null>(null)
  const [revealingId, setRevealingId] = useState<string | null>(null)

  const revealSeqRef = useRef(0)
  const autoHideTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null)
  const prevDataUpdatedAtRef = useRef(0)

  const clearRevealed = useCallback(() => {
    revealSeqRef.current += 1
    if (autoHideTimerRef.current !== null) {
      clearTimeout(autoHideTimerRef.current)
      autoHideTimerRef.current = null
    }
    setRevealed(null)
    setRevealingId(null)
  }, [])

  // 组件卸载时取消自动隐藏定时器并作废在途揭秘响应
  useEffect(() => {
    return () => {
      revealSeqRef.current += 1
      if (autoHideTimerRef.current !== null) {
        clearTimeout(autoHideTimerRef.current)
        autoHideTimerRef.current = null
      }
    }
  }, [])

  // 筛选或翻页切换时立即清除内存明文
  useEffect(() => {
    clearRevealed()
  }, [direction, dataType, page, pageSize, clearRevealed])

  // 权限变化失去查看权限时立即清除内存明文
  useEffect(() => {
    if (!canRevealRawSample) {
      clearRevealed()
    }
  }, [canRevealRawSample, clearRevealed])

  const listQuery = useQuery({
    queryKey: ['api-sensitive-fields', direction, dataType, page, pageSize],
    queryFn: () =>
      apiSensitiveFieldsApi.list({ direction, data_type: dataType, page, page_size: pageSize }),
  })

  // 列表刷新/失效重拉后清除内存明文，避免旧明文残留
  useEffect(() => {
    const updatedAt = listQuery.dataUpdatedAt
    if (prevDataUpdatedAtRef.current !== 0 && updatedAt !== prevDataUpdatedAtRef.current) {
      clearRevealed()
    }
    prevDataUpdatedAtRef.current = updatedAt
  }, [listQuery.dataUpdatedAt, clearRevealed])

  const { rowSelection, batchDeleteButton } = useBatchDelete<ApiSensitiveField>({
    removeMany: (ids) => apiSensitiveFieldsApi.batchDelete(ids),
    invalidateKeys: [['api-sensitive-fields']],
    entityName: '敏感字段',
    canDelete: canManage,
  })

  const openDetail = (record: ApiSensitiveField) => {
    clearRevealed()
    setSelected(record)
  }

  const closeDetail = () => {
    clearRevealed()
    setSelected(null)
  }

  const handleToggleReveal = async (record: ApiSensitiveField) => {
    if (!canRevealRawSample || record.has_raw_sample !== true) return
    if (revealingId === record.id) return
    // 已揭秘状态再次点击：直接本地隐藏清空内存，不再发后端请求
    if (revealed?.id === record.id) {
      clearRevealed()
      return
    }
    // 单条互斥：点击新行前立即清空上一条内存明文，屏幕同一时刻最多保留 1 条原文
    clearRevealed()
    const seq = revealSeqRef.current
    setRevealingId(record.id)
    try {
      const result = await apiSensitiveFieldsApi.revealRawSample(record.id)
      if (revealSeqRef.current !== seq) return
      setRevealed({
        id: record.id,
        raw_sample: result.raw_sample,
        truncated: Boolean(result.truncated),
        revealed_at: result.revealed_at,
      })
      autoHideTimerRef.current = setTimeout(() => {
        if (revealSeqRef.current === seq) {
          clearRevealed()
        }
      }, REVEAL_AUTO_HIDE_MS)
    } catch (err: unknown) {
      if (revealSeqRef.current !== seq) return
      message.error(formatRevealError(err))
    } finally {
      if (revealSeqRef.current === seq) {
        setRevealingId(null)
      }
    }
  }

  const renderEyeButton = (record: ApiSensitiveField) => {
    if (!canRevealRawSample) return null
    const hasRawSample = record.has_raw_sample === true
    const isRevealed = revealed?.id === record.id
    const isLoading = revealingId === record.id
    const tooltipTitle = !hasRawSample
      ? NO_RAW_SAMPLE_TOOLTIP
      : isRevealed
        ? '隐藏未脱敏数据'
        : '点击查看未脱敏数据（将记录操作审计）'
    const ariaLabel = isRevealed ? '隐藏未脱敏数据' : '查看未脱敏数据'

    return (
      <Tooltip title={tooltipTitle}>
        <span
          style={{ display: 'inline-flex', flexShrink: 0 }}
          onClick={(e) => e.stopPropagation()}
          onDoubleClick={(e) => e.stopPropagation()}
        >
          <Button
            type="text"
            size="small"
            aria-label={ariaLabel}
            disabled={!hasRawSample}
            loading={isLoading}
            icon={isRevealed ? <EyeInvisibleOutlined /> : <EyeOutlined />}
            onClick={(e) => {
              e.stopPropagation()
              void handleToggleReveal(record)
            }}
            onDoubleClick={(e) => e.stopPropagation()}
          />
        </span>
      </Tooltip>
    )
  }

  const renderSampleContent = (record: ApiSensitiveField, inDrawer = false) => {
    const sample = getMaskedSample(record)
    const isRevealed = revealed !== null && revealed.id === record.id
    const eyeButton = renderEyeButton(record)

    const content = isRevealed ? (
      <Space size={6} wrap>
        <Typography.Text
          code
          style={{
            background: '#fffbe6',
            borderColor: '#ffe58f',
            color: '#614700',
            wordBreak: 'break-all',
          }}
        >
          {revealed.raw_sample}
        </Typography.Text>
        <Tag color="gold" style={{ marginInlineEnd: 0 }}>
          原文 · 已审计
        </Tag>
        {revealed.truncated ? (
          <Tag color="orange" style={{ marginInlineEnd: 0 }}>
            内容已截断
          </Tag>
        ) : null}
        {inDrawer ? (
          <Typography.Text type="secondary" style={{ fontSize: 12 }}>
            已记录高危操作审计，60 秒后自动隐藏
          </Typography.Text>
        ) : null}
      </Space>
    ) : sample ? (
      inDrawer ? (
        <Space size={8} wrap>
          <Typography.Text code>{sample}</Typography.Text>
          <Typography.Text type="secondary" style={{ fontSize: 12 }}>
            {MASKED_SAMPLE_TOOLTIP}
          </Typography.Text>
        </Space>
      ) : (
        <Tooltip title={MASKED_SAMPLE_TOOLTIP}>
          <Typography.Text
            code
            style={{
              display: 'inline-block',
              maxWidth: '100%',
              overflow: 'hidden',
              textOverflow: 'ellipsis',
              verticalAlign: 'bottom',
            }}
          >
            {sample}
          </Typography.Text>
        </Tooltip>
      )
    ) : inDrawer ? (
      <Typography.Text type="secondary">{getEmptySampleLabel(record, true)}</Typography.Text>
    ) : (
      <Tooltip title={EMPTY_SAMPLE_TOOLTIP}>
        <Typography.Text type="secondary">{getEmptySampleLabel(record, false)}</Typography.Text>
      </Tooltip>
    )

    return (
      <div
        style={{
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'space-between',
          gap: 6,
          minWidth: 0,
          width: '100%',
        }}
      >
        <div style={{ minWidth: 0, flex: 1 }}>{content}</div>
        {eyeButton}
      </div>
    )
  }

  const columns: ColumnsType<ApiSensitiveField> = [
    {
      title: '接口',
      dataIndex: 'endpoint_key',
      width: 200,
      ellipsis: true,
      render: (v: string, record) =>
        v ? (
          <Tooltip title={`接口 ID：${record.endpoint_id}`}>
            <Typography.Text code>{v}</Typography.Text>
          </Tooltip>
        ) : (
          <Tooltip title={`接口 ID：${record.endpoint_id}`}>
            <Typography.Text type="secondary">未知接口</Typography.Text>
          </Tooltip>
        ),
    },
    {
      title: '方向',
      dataIndex: 'direction',
      width: 80,
      render: (v: string) => DIRECTION_LABEL[v] ?? v,
    },
    {
      title: '字段路径',
      dataIndex: 'structured_path',
      ellipsis: true,
      render: (v: string) => (v ? <Typography.Text code>{v}</Typography.Text> : '-'),
    },
    {
      title: '数据类型',
      dataIndex: 'data_type',
      width: 110,
      render: (v: string) => <StatusTag value={v} map={API_SENSITIVE_TYPE_META} />,
    },
    {
      title: '脱敏样本',
      dataIndex: 'masked_sample',
      width: 260,
      render: (_: string | undefined, record) => renderSampleContent(record, false),
    },
    {
      title: '置信度',
      dataIndex: 'confidence',
      width: 90,
      render: (v: number) => <ConfidenceCell value={v} />,
    },
    {
      title: '识别来源',
      dataIndex: 'detection_source',
      width: 110,
      render: (v: string) => (v ? <StatusTag value={v} map={DETECTION_SOURCE_META} /> : '-'),
    },
    {
      title: '命中次数',
      dataIndex: 'occurrence_count',
      width: 90,
    },
    {
      title: '最近发现',
      dataIndex: 'last_seen',
      width: 170,
      render: (v: string | null, record) => formatDateTime(v ?? record.updated_at),
    },
    {
      title: '操作',
      key: 'actions',
      width: 70,
      fixed: 'right',
      render: (_, record) => (
        <Button type="link" size="small" onClick={() => openDetail(record)}>
          详情
        </Button>
      ),
    },
  ]

  return (
    <Card title="敏感数据">
      <Typography.Paragraph type="secondary">
        学习过程中从请求与响应样本里识别出的敏感字段（手机号、证件号、凭据等），默认展示脱敏样本或值形态特征；具备权限的管理员可单条按需查看未脱敏原文并记录操作审计。
      </Typography.Paragraph>
      <QueryErrorAlert error={listQuery.error} />
      <Space style={{ marginBottom: 16 }} wrap>
        <Select
          placeholder="方向"
          allowClear
          style={{ width: 140 }}
          value={direction}
          options={[
            { value: 'REQUEST', label: '请求' },
            { value: 'RESPONSE', label: '响应' },
          ]}
          onChange={(v) => {
            clearRevealed()
            setDirection(v)
            setPage(1)
          }}
        />
        <Select
          placeholder="数据类型"
          allowClear
          style={{ width: 160 }}
          value={dataType}
          options={Object.entries(API_SENSITIVE_TYPE_META).map(([value, meta]) => ({
            value,
            label: meta.label,
          }))}
          onChange={(v) => {
            clearRevealed()
            setDataType(v)
            setPage(1)
          }}
        />
        {batchDeleteButton}
      </Space>
      <SmartTable<ApiSensitiveField>
        storageKey="api-sensitive-fields"
        rowKey="id"
        rowSelection={rowSelection}
        loading={listQuery.isLoading}
        columns={columns}
        dataSource={listQuery.data?.items ?? []}
        scroll={{ x: 1520 }}
        onRefresh={() => {
          clearRevealed()
          return listQuery.refetch()
        }}
        onRow={(record) => ({
          onDoubleClick: () => openDetail(record),
          style: { cursor: 'pointer' },
        })}
        pagination={{
          current: page,
          pageSize,
          total: listQuery.data?.total ?? 0,
          showSizeChanger: true,
          showTotal: (t) => `共 ${t} 条`,
          onChange: (p, ps) => {
            clearRevealed()
            setPage(p)
            setPageSize(ps)
          },
        }}
      />
      <Drawer
        title="敏感字段详情"
        open={selected !== null}
        onClose={closeDetail}
        width={640}
        destroyOnHidden
      >
        {selected ? (
          <Descriptions column={2} size="small" bordered>
            <Descriptions.Item label="接口" span={2}>
              {selected.endpoint_key ? (
                <Typography.Text code>{selected.endpoint_key}</Typography.Text>
              ) : (
                <Typography.Text type="secondary">未知接口</Typography.Text>
              )}
            </Descriptions.Item>
            <Descriptions.Item label="接口 ID" span={2}>
              <Typography.Text code>{selected.endpoint_id}</Typography.Text>
            </Descriptions.Item>
            <Descriptions.Item label="方向">
              {DIRECTION_LABEL[selected.direction] ?? selected.direction}
            </Descriptions.Item>
            <Descriptions.Item label="数据类型">
              <StatusTag value={selected.data_type} map={API_SENSITIVE_TYPE_META} />
            </Descriptions.Item>
            <Descriptions.Item label="字段路径" span={2}>
              <Typography.Text code>{selected.structured_path}</Typography.Text>
            </Descriptions.Item>
            <Descriptions.Item label="脱敏样本（最新）" span={2}>
              {renderSampleContent(selected, true)}
            </Descriptions.Item>
            <Descriptions.Item label="置信度">
              <ConfidenceCell value={selected.confidence} />
            </Descriptions.Item>
            <Descriptions.Item label="识别来源">
              {selected.detection_source ? (
                <StatusTag value={selected.detection_source} map={DETECTION_SOURCE_META} />
              ) : (
                '-'
              )}
            </Descriptions.Item>
            <Descriptions.Item label="累计命中">{selected.occurrence_count}</Descriptions.Item>
            <Descriptions.Item label="记录 ID">
              <Typography.Text code>{selected.id}</Typography.Text>
            </Descriptions.Item>
            <Descriptions.Item label="首次发现">{formatDateTime(selected.first_seen)}</Descriptions.Item>
            <Descriptions.Item label="最近发现">
              {formatDateTime(selected.last_seen ?? selected.updated_at)}
            </Descriptions.Item>
            <Descriptions.Item label="创建时间">{formatDateTime(selected.created_at)}</Descriptions.Item>
            <Descriptions.Item label="更新时间">{formatDateTime(selected.updated_at)}</Descriptions.Item>
            <Descriptions.Item label="命中规则">
              {selected.source_detail?.rule_id ? (
                <Typography.Text code>{selected.source_detail.rule_id}</Typography.Text>
              ) : (
                '-'
              )}
            </Descriptions.Item>
            <Descriptions.Item label="命中位置">
              {formatLocation(selected.source_detail?.location)}
            </Descriptions.Item>
            <Descriptions.Item label="来源事件 ID" span={2}>
              {selected.source_detail?.event_id ? (
                <Typography.Text code>{selected.source_detail.event_id}</Typography.Text>
              ) : (
                '-'
              )}
            </Descriptions.Item>
          </Descriptions>
        ) : null}
      </Drawer>
    </Card>
  )
}
