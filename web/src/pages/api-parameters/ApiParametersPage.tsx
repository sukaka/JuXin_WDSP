import { useEffect, useMemo, useRef, useState, type ReactNode } from 'react'
import { useNavigate, useSearchParams } from 'react-router-dom'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import {
  App as AntdApp,
  AutoComplete,
  Button,
  Card,
  Checkbox,
  Drawer,
  Empty,
  Form,
  InputNumber,
  Select,
  Space,
  Switch,
  Tag,
  Tooltip,
  Typography,
} from 'antd'
import type { ColumnsType } from 'antd/es/table'
import {
  apiEndpointsApi,
  apiModelsApi,
  type ApiEndpointItem,
  type ApiModelVersion,
} from '../../api/apiAssets'
import {
  apiLearningApi,
  apiParametersApi,
  type ApiParameter,
} from '../../api/apiSecurity'
import { ApiError } from '../../api/client'
import QueryErrorAlert from '../../components/QueryErrorAlert'
import RecordDetailDrawer from '../../components/RecordDetailDrawer'
import SmartTable from '../../components/SmartTable'
import StatusTag from '../../components/StatusTag'
import { useAuthStore } from '../../stores/auth'
import { PARAM_CONSTRAINT_LABELS } from '../../utils/i18nLabels'
import { hasPermission } from '../../utils/permission'
import {
  API_BASE_TYPE_META,
  API_MODEL_VERSION_STATUS_META,
  API_PARAM_DIRECTION_META,
  API_PARAM_LOCATION_META,
  API_SEMANTIC_TYPE_META,
} from '../../utils/stage8'

/** 参数敏感级别（与 server/internal/apimodels sensitivity_level 枚举一致） */
const SENSITIVITY_LEVEL_META: Record<string, { color: string; label: string }> =
  {
    UNKNOWN: { color: 'default', label: '未知' },
    LOW: { color: 'blue', label: '低' },
    MEDIUM: { color: 'orange', label: '中' },
    HIGH: { color: 'red', label: '高' },
  }

function formatConstraintValue(v: unknown): string {
  if (typeof v === 'boolean') return v ? '是' : '否'
  if (typeof v === 'string') return v
  if (Array.isArray(v)) {
    return v
      .map((item) =>
        typeof item === 'boolean' ? (item ? '是' : '否') : String(item),
      )
      .join('、')
  }
  return JSON.stringify(v)
}

/** 约束内容紧凑展示：每行一条「中文键：值」，空约束显示占位符（四层视图单元格共用） */
function ConstraintLines({
  value,
}: {
  value: Record<string, unknown> | null | undefined
}) {
  const entries = Object.entries(value ?? {})
  if (entries.length === 0)
    return <Typography.Text type="secondary">—</Typography.Text>
  return (
    <div style={{ fontSize: 12, lineHeight: '20px' }}>
      {entries.map(([k, v]) => (
        <div key={k}>
          <Typography.Text type="secondary" style={{ fontSize: 12 }}>
            {PARAM_CONSTRAINT_LABELS[k] ?? k}：
          </Typography.Text>
          <Typography.Text style={{ fontSize: 12 }}>
            {formatConstraintValue(v)}
          </Typography.Text>
        </div>
      ))}
    </div>
  )
}

/** 语义类型预设选项（自由输入，与 server/internal/apimodels statistics.go 推断词表对齐） */
const SEMANTIC_TYPE_OPTIONS = [
  'id',
  'uuid',
  'email',
  'phone',
  'token',
  'secret',
  'money',
  'captcha',
  'username',
  'id_card',
  'bank_card',
].map((v) => ({ value: v, label: API_SEMANTIC_TYPE_META[v]?.label ?? v }))

interface EditFormValues {
  required: boolean
  nullable: boolean
  empty_allowed: boolean
  sensitivity_level: string
  /** 语义类型（自由输入，清空即提交空串） */
  semantic_type?: string
  /** 确认约束（钉死词汇 min_length/max_length/minimum/maximum/enum），空值不写入 */
  min_length?: number | null
  max_length?: number | null
  minimum?: number | null
  maximum?: number | null
  enum?: string[]
}

/** PATCH 提交体：4 个既有字段 + semantic_type + confirmed_constraints（整体覆盖语义，与后端一致） */
interface UpdatePayload {
  required: boolean
  nullable: boolean
  empty_allowed: boolean
  sensitivity_level: string
  semantic_type?: string
  confirmed_constraints: Record<string, unknown>
}

/** 由表单值组装 confirmed_constraints（仅收纳非空项；全空即 {}，表示清空确认约束） */
function buildConfirmedConstraints(v: EditFormValues): Record<string, unknown> {
  const cc: Record<string, unknown> = {}
  if (typeof v.min_length === 'number') cc.min_length = v.min_length
  if (typeof v.max_length === 'number') cc.max_length = v.max_length
  if (typeof v.minimum === 'number') cc.minimum = v.minimum
  if (typeof v.maximum === 'number') cc.maximum = v.maximum
  if (v.enum && v.enum.length > 0) cc.enum = v.enum
  return cc
}

/** 默认优先选择已有模型的接口（避免高频无参/未建模心跳接口排首位导致页面空白） */
function pickPreferredEndpoint(
  items: ApiEndpointItem[],
): ApiEndpointItem | undefined {
  if (items.length === 0) return undefined
  return (
    items.find((e) => Boolean(e.current_model_version_id)) ??
    items.find((e) => (e.model_version_count ?? 0) > 0) ??
    items.find((e) => e.learning_status === 'LEARNED') ??
    items[0]
  )
}

/** 默认优先选择当前激活版 → 正式版 → 评审中 → 候选版 → 最新版本 */
function pickPreferredVersion(
  versions: ApiModelVersion[],
  currentModelVersionId?: string | null,
): ApiModelVersion | undefined {
  if (versions.length === 0) return undefined
  if (currentModelVersionId) {
    const active = versions.find((v) => v.id === currentModelVersionId)
    if (active) return active
  }
  return (
    versions.find((v) => v.status === 'FORMAL') ??
    versions.find((v) => v.status === 'IN_REVIEW') ??
    versions.find((v) => v.status === 'CANDIDATE') ??
    versions[0]
  )
}

/** 接口下拉项文案：展示站点与建模状态，便于快速识别已有模型的接口 */
function formatEndpointOptionLabel(e: ApiEndpointItem): string {
  const site = e.application_domain || e.application_name
  const base = site ? `${e.endpoint_key}（${site}）` : e.endpoint_key
  if ((e.model_version_count ?? 0) > 0) {
    return `${base} · ${e.model_version_count} 个版本`
  }
  if (e.current_model_version_id) {
    return `${base} · 已建模`
  }
  if (e.learning_status === 'LEARNING') {
    return `${base} · 学习中`
  }
  if (e.learning_status === 'LEARNED') {
    return `${base} · 已学习`
  }
  return `${base} · 未建模`
}

const EMPTY_ENDPOINTS: ApiEndpointItem[] = []
const EMPTY_VERSIONS: ApiModelVersion[] = []
const MIN_SAMPLE_TARGET = 10
const MAX_SAMPLE_TARGET = 100000
const DEFAULT_SAMPLE_TARGET = 100

/** 规范化学习样本目标为 [10, 100000] 整数，避免浮点或失焦前越界值提交给后端 */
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

/** 参数模型（WDSP / 阶段8）：按接口与模型版本查看参数约束，可人工修正与采纳推荐约束 */
export default function ApiParametersPage() {
  const { message, modal } = AntdApp.useApp()
  const navigate = useNavigate()
  const [searchParams] = useSearchParams()
  const qc = useQueryClient()
  const permissions = useAuthStore((s) => s.user?.permissions)
  const canEdit = hasPermission(permissions, 'api_parameter.edit')
  const canStartLearning = hasPermission(permissions, 'api_learning.start')
  const canReadAssets = hasPermission(permissions, 'api_asset.read')
  const canReadLearning = hasPermission(permissions, 'api_learning.read')
  const canReadModels = hasPermission(permissions, 'api_model.read')
  const canConfirmModels = hasPermission(permissions, 'api_model.confirm')

  const urlEndpointId = searchParams.get('endpoint_id') || undefined
  const prevUrlEndpointIdRef = useRef<string | undefined>(urlEndpointId)
  const [applicationId, setApplicationId] = useState<string | undefined>()
  const [onlyWithModel, setOnlyWithModel] = useState<boolean>(
    () => !urlEndpointId,
  )
  const [endpointId, setEndpointId] = useState<string | undefined>(
    urlEndpointId,
  )
  const [modelVersionId, setModelVersionId] = useState<string | undefined>()
  const [page, setPage] = useState(1)
  const [pageSize, setPageSize] = useState(20)
  const [editing, setEditing] = useState<ApiParameter | null>(null)
  const [detailRecord, setDetailRecord] = useState<ApiParameter | null>(null)
  const [form] = Form.useForm<EditFormValues>()

  /** URL ?endpoint_id= 在组件已挂载期间变化时同步选中接口（不覆盖用户手动切换） */
  useEffect(() => {
    if (urlEndpointId === prevUrlEndpointIdRef.current) return
    prevUrlEndpointIdRef.current = urlEndpointId
    if (urlEndpointId) {
      setOnlyWithModel(false)
      setApplicationId(undefined)
      setEndpointId(urlEndpointId)
      setModelVersionId(undefined)
      setPage(1)
    } else {
      setEndpointId(undefined)
      setModelVersionId(undefined)
      setPage(1)
    }
  }, [urlEndpointId])

  /** 站点选择器数据源（各站点接口数汇总） */
  const siteSummaryQuery = useQuery({
    queryKey: ['api-endpoints', 'site-summary'],
    queryFn: () => apiEndpointsApi.siteSummary(),
  })

  /** 接口选择器数据源（参数按站点 → 接口 → 模型版本三级定位；默认仅查已建模接口） */
  const endpointsQuery = useQuery({
    queryKey: ['api-endpoints', 'options', applicationId, onlyWithModel],
    queryFn: () =>
      apiEndpointsApi.list({
        page: 1,
        page_size: 100,
        application_id: applicationId || undefined,
        has_model: onlyWithModel || undefined,
      }),
  })

  const endpoints = endpointsQuery.data?.items ?? EMPTY_ENDPOINTS
  const endpointInList = endpoints.find((e) => e.id === endpointId)
  const needFallbackEndpoint = Boolean(
    endpointId && endpointsQuery.isSuccess && !endpointInList,
  )

  /** 深链接口超出首页 100 条范围时，按 ID 回补单条接口详情供选择器与状态判定使用 */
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

  /** 深链接口元数据仍在加载时暂缓自动选版与状态分支，避免误选非激活版或闪现原始 UUID */
  const endpointMetaPending = Boolean(
    endpointId &&
    !selectedEndpoint &&
    (endpointsQuery.isPending ||
      (needFallbackEndpoint && fallbackEndpointQuery.isPending)),
  )

  /** 接口列表加载后默认优先选中已有模型版本的接口，避免落到无模型的轮询接口 */
  useEffect(() => {
    if (!endpointId && endpoints.length > 0) {
      const preferred = pickPreferredEndpoint(endpoints)
      if (preferred) {
        setEndpointId(preferred.id)
      }
    }
  }, [endpointId, endpoints])

  /** 模型版本选择器数据源 */
  const versionsQuery = useQuery({
    queryKey: ['api-models', 'versions', endpointId],
    queryFn: () =>
      apiModelsApi.list(endpointId as string, { page: 1, page_size: 100 }),
    enabled: !!endpointId,
  })

  const versions = versionsQuery.data?.items ?? EMPTY_VERSIONS
  const selectedVersion = versions.find((v) => v.id === modelVersionId)

  /** 版本列表加载后默认优先选中激活版 / 正式版 / 评审中版本（深链等待接口元数据以拿到 current_model_version_id；不覆盖人工选择） */
  useEffect(() => {
    if (modelVersionId || versions.length === 0 || endpointMetaPending) return
    const preferred = pickPreferredVersion(
      versions,
      selectedEndpoint?.current_model_version_id,
    )
    if (preferred) {
      setModelVersionId(preferred.id)
    }
  }, [
    modelVersionId,
    versions,
    endpointMetaPending,
    selectedEndpoint?.current_model_version_id,
  ])

  const listQuery = useQuery({
    queryKey: ['api-parameters', modelVersionId, page, pageSize],
    queryFn: () =>
      apiParametersApi.listByModel(modelVersionId as string, {
        page,
        page_size: pageSize,
      }),
    enabled: !!modelVersionId,
  })

  const startLearningMut = useMutation({
    mutationFn: (sampleTarget?: number) =>
      apiLearningApi.start(
        endpointId as string,
        sampleTarget ? { sample_target: sampleTarget } : undefined,
      ),
    onSuccess: (r) => {
      message.success(r.message || '已启动学习')
      void qc.invalidateQueries({ queryKey: ['api-endpoints'] })
      void qc.invalidateQueries({ queryKey: ['api-learning'] })
      void qc.invalidateQueries({ queryKey: ['api-models'] })
    },
    onError: (e: unknown) =>
      message.error(e instanceof ApiError ? e.message : '启动学习失败'),
  })

  const openStartLearningModal = () => {
    if (!endpointId) return
    let sampleTarget = DEFAULT_SAMPLE_TARGET
    modal.confirm({
      title: '启动接口学习',
      content: (
        <Space orientation="vertical" size={8} style={{ width: '100%' }}>
          <span>
            确定启动接口「{selectedEndpoint?.endpoint_key ?? endpointId}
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
            有效样本达到目标后将自动生成候选模型版本并提取参数约束。
          </Typography.Text>
        </Space>
      ),
      onOk: () => startLearningMut.mutate(normalizeSampleTarget(sampleTarget)),
    })
  }

  const updateMut = useMutation({
    mutationFn: (body: UpdatePayload) =>
      apiParametersApi.update(editing?.id as string, body),
    onSuccess: (r) => {
      message.success(r.message || '已保存')
      setEditing(null)
      void qc.invalidateQueries({ queryKey: ['api-parameters'] })
    },
    onError: (e: unknown) =>
      message.error(e instanceof ApiError ? e.message : '保存失败'),
  })

  const confirmMut = useMutation({
    mutationFn: (id: string) => apiParametersApi.confirm(id),
    onSuccess: (r) => {
      message.success(r.message || '已采纳推荐约束')
      void qc.invalidateQueries({ queryKey: ['api-parameters'] })
    },
    onError: (e: unknown) =>
      message.error(e instanceof ApiError ? e.message : '采纳失败'),
  })

  const batchConfirmMut = useMutation({
    mutationFn: () => apiParametersApi.confirmBatch(modelVersionId as string),
    onSuccess: (r) => {
      message.success(
        r.message || `批量确认：成功 ${r.confirmed}，跳过 ${r.skipped}`,
      )
      void qc.invalidateQueries({ queryKey: ['api-parameters'] })
      void qc.invalidateQueries({ queryKey: ['api-model-maturity'] })
    },
    onError: (e: unknown) =>
      message.error(e instanceof ApiError ? e.message : '批量确认失败'),
  })

  /** 行内操作统一二次确认：采纳后以推荐约束作为确认约束 */
  const confirmRecommended = (record: ApiParameter) => {
    modal.confirm({
      title: '采纳推荐约束',
      content: `确定采纳参数「${record.parameter_name}」的推荐约束吗？采纳后以推荐约束作为该参数的确认约束。`,
      onOk: () => confirmMut.mutate(record.id),
    })
  }

  const confirmBatchAll = () => {
    modal.confirm({
      title: '批量采纳推荐约束',
      content:
        '将对本模型版本中全部「有推荐约束」的参数执行采纳（推荐为空的会跳过）。确认后请再发布配置到网关。',
      onOk: () => batchConfirmMut.mutate(),
    })
  }

  const openEdit = (record: ApiParameter) => {
    setEditing(record)
    const cc = (record.confirmed_constraints ?? {}) as Record<string, unknown>
    form.setFieldsValue({
      required: record.required,
      nullable: record.nullable,
      empty_allowed: record.empty_allowed,
      sensitivity_level: record.sensitivity_level || 'UNKNOWN',
      semantic_type: record.semantic_type || undefined,
      min_length: typeof cc.min_length === 'number' ? cc.min_length : undefined,
      max_length: typeof cc.max_length === 'number' ? cc.max_length : undefined,
      minimum: typeof cc.minimum === 'number' ? cc.minimum : undefined,
      maximum: typeof cc.maximum === 'number' ? cc.maximum : undefined,
      enum: Array.isArray(cc.enum)
        ? (cc.enum as unknown[]).filter(
            (x): x is string => typeof x === 'string',
          )
        : undefined,
    })
  }

  /** 提交：5 个约束控件归并进 confirmed_constraints，与既有 4 字段及语义类型一起 PATCH。
   *  semantic_type 清空后按空串提交（后端指针语义：省略=保留，空串=清空） */
  const submitEdit = (v: EditFormValues) => {
    updateMut.mutate({
      required: v.required,
      nullable: v.nullable,
      empty_allowed: v.empty_allowed,
      sensitivity_level: v.sensitivity_level,
      semantic_type: v.semantic_type ?? '',
      confirmed_constraints: buildConfirmedConstraints(v),
    })
  }

  const columns: ColumnsType<ApiParameter> = [
    {
      title: '方向',
      dataIndex: 'direction',
      width: 90,
      render: (v: string) => (
        <StatusTag value={v} map={API_PARAM_DIRECTION_META} />
      ),
    },
    {
      title: '位置',
      dataIndex: 'location',
      width: 100,
      render: (v: string) => (
        <StatusTag value={v} map={API_PARAM_LOCATION_META} />
      ),
    },
    {
      title: '参数名',
      dataIndex: 'parameter_name',
      ellipsis: true,
      render: (v: string) => <Typography.Text code>{v}</Typography.Text>,
    },
    {
      title: '基础类型',
      dataIndex: 'base_type',
      width: 100,
      render: (v: string) => <StatusTag value={v} map={API_BASE_TYPE_META} />,
    },
    {
      title: '语义类型',
      dataIndex: 'semantic_type',
      width: 110,
      render: (v: string) =>
        v ? (
          <StatusTag value={v} map={API_SEMANTIC_TYPE_META} />
        ) : (
          <Typography.Text type="secondary">—</Typography.Text>
        ),
    },
    {
      title: '必填',
      dataIndex: 'required',
      width: 80,
      render: (v: boolean) => (v ? <Tag color="green">是</Tag> : <Tag>否</Tag>),
    },
    {
      title: '可空',
      dataIndex: 'nullable',
      width: 80,
      render: (v: boolean) => (v ? <Tag color="green">是</Tag> : <Tag>否</Tag>),
    },
    {
      title: '敏感级别',
      dataIndex: 'sensitivity_level',
      width: 100,
      render: (v: string) => (
        <StatusTag value={v} map={SENSITIVITY_LEVEL_META} />
      ),
    },
    {
      title: '置信度',
      dataIndex: 'confidence',
      width: 90,
      render: (v: number) => (v * 100).toFixed(0) + '%',
    },
    // —— 四层视图：观测 / 推荐 / 确认 / 运行时生效 同屏对比 ——
    {
      title: '观测约束',
      dataIndex: 'observed_constraints',
      width: 170,
      render: (v: Record<string, unknown>) => <ConstraintLines value={v} />,
    },
    {
      title: '推荐约束',
      dataIndex: 'recommended_constraints',
      width: 170,
      render: (v: Record<string, unknown>) => <ConstraintLines value={v} />,
    },
    {
      title: '确认约束',
      dataIndex: 'confirmed_constraints',
      width: 170,
      render: (v: Record<string, unknown>) => <ConstraintLines value={v} />,
    },
    {
      // 运行时生效约束 = 已下发网关的确认约束快照：当前无独立运行时快照接口，
      // 以确认约束作为「运行时生效约束」展示（配置发布后网关即按确认约束检测）。
      title: (
        <Tooltip title="运行时生效约束为已确认约束的发布快照，随配置发布下发网关后生效；当前无独立运行时快照接口">
          <span>运行时生效约束</span>
        </Tooltip>
      ),
      key: 'runtime_constraints',
      width: 170,
      render: (_, record) => (
        <ConstraintLines value={record.confirmed_constraints} />
      ),
    },
    {
      title: '操作',
      key: 'actions',
      width: 180,
      fixed: 'right',
      render: (_, record) =>
        canEdit ? (
          <Space size={0}>
            <Button type="link" size="small" onClick={() => openEdit(record)}>
              编辑
            </Button>
            <Button
              type="link"
              size="small"
              onClick={() => confirmRecommended(record)}
            >
              采纳推荐约束
            </Button>
          </Space>
        ) : null,
    },
  ]

  /** 当前站点/全局已发现接口总数（用于空态说明“已发现但未建模”） */
  const totalDiscoveredInScope = (() => {
    const summary = siteSummaryQuery.data
    if (!summary) return 0
    if (applicationId) {
      const site = summary.items.find((s) => s.application_id === applicationId)
      return typeof site?.endpoint_count === 'number' ? site.endpoint_count : 0
    }
    const siteTotal = summary.items.reduce(
      (sum, s) =>
        sum + (typeof s.endpoint_count === 'number' ? s.endpoint_count : 0),
      0,
    )
    const unassigned =
      typeof summary.unassigned === 'number' ? summary.unassigned : 0
    return siteTotal + unassigned
  })()

  const endpointLinkQuery = endpointId
    ? `?endpoint_id=${encodeURIComponent(endpointId)}`
    : ''

  /** 分场景空态说明：区分“尚无已建模接口 / 当前接口未建模 / 当前接口学习中 / 当前版本无参数” */
  const renderEmptyText = (): ReactNode => {
    // 1. 仅看有模型模式下无任何已建模接口（存在显式深链 endpointId 时走单接口分支）
    if (
      !endpointId &&
      onlyWithModel &&
      endpointsQuery.isSuccess &&
      endpointOptions.length === 0
    ) {
      const heading = applicationId
        ? '当前站点下暂无已生成模型版本的接口'
        : '暂无已生成模型版本的接口'
      const detail = siteSummaryQuery.isLoading
        ? '正在统计已发现的 API 接口数量…'
        : totalDiscoveredInScope > 0
          ? `当前已发现 ${totalDiscoveredInScope} 个 API 接口，但均未生成模型版本。参数模型依附于模型版本，请先启动学习待样本达标，或在「API 模型版本」中手工创建并确认冻结模型版本。`
          : '参数模型依附于接口的模型版本（不会仅因发现接口自动生成）。请先在接口资产页启动学习，或在「API 模型版本」中手工创建并确认冻结模型版本。'
      return (
        <Empty
          image={Empty.PRESENTED_IMAGE_SIMPLE}
          style={{ margin: '12px 0' }}
          description={
            <Space orientation="vertical" size={4}>
              <Typography.Text strong>{heading}</Typography.Text>
              <Typography.Text
                type="secondary"
                style={{ maxWidth: 560, display: 'inline-block' }}
              >
                {detail}
              </Typography.Text>
            </Space>
          }
        >
          <Space wrap>
            {canReadAssets ? (
              <Button
                type="primary"
                size="small"
                onClick={() => navigate('/api-endpoints')}
              >
                {canStartLearning ? '前往接口资产启动学习' : '前往接口资产'}
              </Button>
            ) : null}
            {canReadModels ? (
              <Button size="small" onClick={() => navigate('/api-models')}>
                前往 API 模型版本
              </Button>
            ) : null}
            <Button
              size="small"
              onClick={() => {
                setOnlyWithModel(false)
                setEndpointId(undefined)
                setModelVersionId(undefined)
                setPage(1)
              }}
            >
              查看全部接口
            </Button>
          </Space>
        </Empty>
      )
    }

    // 2. 全部接口模式下无已发现接口（存在显式深链 endpointId 时走单接口分支）
    if (
      !endpointId &&
      !onlyWithModel &&
      endpointsQuery.isSuccess &&
      endpointOptions.length === 0
    ) {
      return (
        <Empty
          image={Empty.PRESENTED_IMAGE_SIMPLE}
          style={{ margin: '12px 0' }}
          description={
            applicationId
              ? '当前站点下暂无已发现的 API 接口'
              : '暂无已发现的 API 接口，请先接入流量或前往接口资产页查看'
          }
        >
          {canReadAssets ? (
            <Button
              type="primary"
              size="small"
              onClick={() => navigate('/api-endpoints')}
            >
              前往接口资产
            </Button>
          ) : null}
        </Empty>
      )
    }

    if (endpointMetaPending) {
      return '正在加载接口信息…'
    }

    // 3. 已选中接口，但该接口暂无模型版本
    if (endpointId && versionsQuery.isSuccess && versions.length === 0) {
      const epName = selectedEndpoint?.endpoint_key ?? endpointId
      if (selectedEndpoint?.learning_status === 'LEARNING') {
        return (
          <Empty
            image={Empty.PRESENTED_IMAGE_SIMPLE}
            style={{ margin: '12px 0' }}
            description={
              <Space orientation="vertical" size={4}>
                <Typography.Text strong>
                  当前接口正在学习中，尚未生成模型版本
                </Typography.Text>
                <Typography.Text
                  type="secondary"
                  style={{ maxWidth: 560, display: 'inline-block' }}
                >
                  接口「{epName}
                  」正在采集有效样本，达标后将自动生成候选模型版本并提取参数约束。
                </Typography.Text>
              </Space>
            }
          >
            <Space wrap>
              {canReadLearning ? (
                <Button
                  type="primary"
                  size="small"
                  onClick={() => navigate(`/api-learning${endpointLinkQuery}`)}
                >
                  查看学习进度
                </Button>
              ) : null}
              {canReadModels ? (
                <Button
                  size="small"
                  onClick={() => navigate(`/api-models${endpointLinkQuery}`)}
                >
                  前往 API 模型版本
                </Button>
              ) : null}
            </Space>
          </Empty>
        )
      }
      return (
        <Empty
          image={Empty.PRESENTED_IMAGE_SIMPLE}
          style={{ margin: '12px 0' }}
          description={
            <Space orientation="vertical" size={4}>
              <Typography.Text strong>当前接口尚未生成模型版本</Typography.Text>
              <Typography.Text
                type="secondary"
                style={{ maxWidth: 560, display: 'inline-block' }}
              >
                接口「{epName}
                」还没有模型版本，因此暂无参数模型数据。可启动学习自动建模，或前往「API
                模型版本」手工创建并确认冻结。
              </Typography.Text>
            </Space>
          }
        >
          <Space wrap>
            {canStartLearning ? (
              <Button
                type="primary"
                size="small"
                loading={startLearningMut.isPending}
                onClick={openStartLearningModal}
              >
                启动学习
              </Button>
            ) : null}
            {canReadLearning ? (
              <Button
                size="small"
                onClick={() => navigate(`/api-learning${endpointLinkQuery}`)}
              >
                前往学习中心
              </Button>
            ) : null}
            {canReadModels ? (
              <Button
                size="small"
                onClick={() => navigate(`/api-models${endpointLinkQuery}`)}
              >
                前往 API 模型版本
              </Button>
            ) : null}
          </Space>
        </Empty>
      )
    }

    // 4. 已选中接口和模型版本，但该版本下无参数记录
    if (
      modelVersionId &&
      listQuery.isSuccess &&
      (listQuery.data?.items.length ?? 0) === 0
    ) {
      const versionLabel = selectedVersion
        ? `v${selectedVersion.version_number}`
        : ''
      if (
        selectedVersion?.status === 'CANDIDATE' ||
        selectedVersion?.status === 'IN_REVIEW'
      ) {
        const statusTitle =
          selectedVersion.status === 'IN_REVIEW' ? '评审中版本' : '候选版本'
        return (
          <Empty
            image={Empty.PRESENTED_IMAGE_SIMPLE}
            style={{ margin: '12px 0' }}
            description={
              <Space orientation="vertical" size={4}>
                <Typography.Text strong>
                  当前{statusTitle}（{versionLabel}）暂无参数记录
                </Typography.Text>
                <Typography.Text
                  type="secondary"
                  style={{ maxWidth: 560, display: 'inline-block' }}
                >
                  手工创建的候选/评审中版本会在确认冻结为正式版（FORMAL）后物化请求参数；若由学习生成，说明学习期间未观测到请求参数。
                </Typography.Text>
              </Space>
            }
          >
            {canReadModels ? (
              <Button
                type={canConfirmModels ? 'primary' : 'default'}
                size="small"
                onClick={() => navigate(`/api-models${endpointLinkQuery}`)}
              >
                {canConfirmModels ? '前往确认冻结' : '查看模型版本'}
              </Button>
            ) : null}
          </Empty>
        )
      }
      return (
        <Empty
          image={Empty.PRESENTED_IMAGE_SIMPLE}
          style={{ margin: '12px 0' }}
          description={
            <Space orientation="vertical" size={4}>
              <Typography.Text strong>
                当前模型版本{versionLabel ? `（${versionLabel}）` : ''}
                下暂无请求参数
              </Typography.Text>
              <Typography.Text
                type="secondary"
                style={{ maxWidth: 560, display: 'inline-block' }}
              >
                该接口可能不含请求体或查询参数（如无参心跳/状态接口），或观测期间未采集到有效参数。
              </Typography.Text>
            </Space>
          }
        >
          {canReadModels ? (
            <Button
              size="small"
              onClick={() => navigate(`/api-models${endpointLinkQuery}`)}
            >
              查看模型版本
            </Button>
          ) : null}
        </Empty>
      )
    }

    return '请先选择接口与模型版本查看参数'
  }

  return (
    <Card
      title="参数模型"
      extra={
        canReadLearning || canReadModels ? (
          <Space>
            {canReadLearning ? (
              <Button
                size="small"
                onClick={() => navigate(`/api-learning${endpointLinkQuery}`)}
              >
                学习中心
              </Button>
            ) : null}
            {canReadModels ? (
              <Button
                size="small"
                onClick={() => navigate(`/api-models${endpointLinkQuery}`)}
              >
                API 模型版本
              </Button>
            ) : null}
          </Space>
        ) : null
      }
    >
      <Typography.Paragraph type="secondary">
        这个接口该收什么参数？该长什么样
      </Typography.Paragraph>
      <QueryErrorAlert
        error={
          endpointsQuery.error ??
          fallbackEndpointQuery.error ??
          versionsQuery.error ??
          listQuery.error ??
          siteSummaryQuery.error
        }
      />
      <Space style={{ marginBottom: 16 }} wrap align="center">
        <Typography.Text>站点选择：</Typography.Text>
        <Select
          placeholder="全部站点"
          allowClear
          showSearch
          optionFilterProp="label"
          style={{ width: 240 }}
          value={applicationId}
          loading={siteSummaryQuery.isLoading}
          options={(siteSummaryQuery.data?.items ?? []).map((s) => ({
            value: s.application_id,
            label: `${s.application_domain || s.application_name}（${s.endpoint_count}）`,
          }))}
          onChange={(v) => {
            setApplicationId(v)
            setEndpointId(undefined)
            setModelVersionId(undefined)
            setPage(1)
          }}
        />
        <Checkbox
          checked={onlyWithModel}
          onChange={(e) => {
            setOnlyWithModel(e.target.checked)
            setEndpointId(undefined)
            setModelVersionId(undefined)
            setPage(1)
          }}
        >
          仅看有模型的接口
        </Checkbox>
        <Select
          placeholder={
            endpointsQuery.isSuccess &&
            endpointOptions.length === 0 &&
            !endpointId
              ? onlyWithModel
                ? '暂无已建模接口'
                : '暂无已发现接口'
              : '选择接口'
          }
          showSearch
          optionFilterProp="label"
          style={{ width: 420 }}
          loading={
            endpointsQuery.isLoading ||
            (needFallbackEndpoint && fallbackEndpointQuery.isLoading)
          }
          disabled={
            !endpointsQuery.isLoading &&
            !(needFallbackEndpoint && fallbackEndpointQuery.isLoading) &&
            endpointOptions.length === 0 &&
            !endpointId
          }
          value={endpointId}
          options={endpointOptions.map((e) => ({
            value: e.id,
            label: formatEndpointOptionLabel(e),
          }))}
          onChange={(v) => {
            setEndpointId(v)
            setModelVersionId(undefined)
            setPage(1)
          }}
        />
        <Select
          placeholder={
            endpointId && versionsQuery.isSuccess && versions.length === 0
              ? '当前接口暂无模型版本'
              : '模型版本'
          }
          style={{ width: 200 }}
          loading={versionsQuery.isLoading}
          disabled={
            !endpointId || (versionsQuery.isSuccess && versions.length === 0)
          }
          value={modelVersionId}
          options={versions.map((m) => ({
            value: m.id,
            label: `v${m.version_number} ${API_MODEL_VERSION_STATUS_META[m.status]?.label ?? m.status}`,
          }))}
          onChange={(v) => {
            setModelVersionId(v)
            setPage(1)
          }}
        />
        {canEdit && modelVersionId ? (
          <Button
            type="primary"
            loading={batchConfirmMut.isPending}
            onClick={confirmBatchAll}
          >
            批量采纳推荐约束
          </Button>
        ) : null}
      </Space>
      <SmartTable<ApiParameter>
        storageKey="api-parameters"
        rowKey="id"
        loading={
          endpointsQuery.isLoading ||
          (needFallbackEndpoint && fallbackEndpointQuery.isLoading) ||
          versionsQuery.isLoading ||
          listQuery.isLoading
        }
        columns={columns}
        dataSource={listQuery.data?.items ?? []}
        locale={{ emptyText: renderEmptyText() }}
        scroll={{ x: 1900 }}
        onRow={(record) => ({
          onDoubleClick: () => setDetailRecord(record),
          style: { cursor: 'pointer' },
        })}
        pagination={{
          current: page,
          pageSize,
          total: listQuery.data?.total ?? 0,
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
        title="参数详情"
        record={detailRecord as Record<string, unknown> | null}
        onClose={() => setDetailRecord(null)}
      />

      <Drawer
        title="编辑参数"
        open={!!editing}
        onClose={() => setEditing(null)}
        width={480}
        destroyOnHidden
        footer={
          <Space style={{ display: 'flex', justifyContent: 'flex-end' }}>
            <Button onClick={() => setEditing(null)}>取消</Button>
            <Button
              type="primary"
              loading={updateMut.isPending}
              onClick={() => form.submit()}
            >
              保存
            </Button>
          </Space>
        }
      >
        <Typography.Paragraph type="secondary">
          参数：
          <Typography.Text code>
            {editing?.parameter_name ?? '-'}
          </Typography.Text>
        </Typography.Paragraph>
        <Form<EditFormValues>
          form={form}
          layout="vertical"
          onFinish={submitEdit}
        >
          <Form.Item name="required" label="必填" valuePropName="checked">
            <Switch />
          </Form.Item>
          <Form.Item name="nullable" label="可空" valuePropName="checked">
            <Switch />
          </Form.Item>
          <Form.Item
            name="empty_allowed"
            label="允许空值"
            valuePropName="checked"
          >
            <Switch />
          </Form.Item>
          <Form.Item
            name="sensitivity_level"
            label="敏感级别"
            rules={[{ required: true, message: '请选择敏感级别' }]}
          >
            <Select
              options={Object.entries(SENSITIVITY_LEVEL_META).map(
                ([value, meta]) => ({
                  value,
                  label: meta.label,
                }),
              )}
            />
          </Form.Item>
          <Form.Item
            name="semantic_type"
            label="语义类型"
            tooltip="可自由输入；语义类型用于参数画像与敏感级别自动标注兜底"
          >
            <AutoComplete
              allowClear
              options={SEMANTIC_TYPE_OPTIONS}
              placeholder="选择或输入语义类型"
            />
          </Form.Item>
          <Typography.Paragraph type="secondary">
            确认约束随发布通道下发网关并参与运行时检测；留空的约束项不生效，全部留空即清空确认约束。
          </Typography.Paragraph>
          <Form.Item name="min_length" label="最小长度（字符数）">
            <InputNumber
              min={0}
              precision={0}
              style={{ width: '100%' }}
              placeholder="不限制"
            />
          </Form.Item>
          <Form.Item name="max_length" label="最大长度（字符数）">
            <InputNumber
              min={0}
              precision={0}
              style={{ width: '100%' }}
              placeholder="不限制"
            />
          </Form.Item>
          <Form.Item name="minimum" label="数值下界">
            <InputNumber style={{ width: '100%' }} placeholder="不限制" />
          </Form.Item>
          <Form.Item name="maximum" label="数值上界">
            <InputNumber style={{ width: '100%' }} placeholder="不限制" />
          </Form.Item>
          <Form.Item name="enum" label="枚举值（回车添加）">
            <Select
              mode="tags"
              open={false}
              placeholder="输入取值后回车"
              tokenSeparators={[',']}
            />
          </Form.Item>
        </Form>
      </Drawer>
    </Card>
  )
}
