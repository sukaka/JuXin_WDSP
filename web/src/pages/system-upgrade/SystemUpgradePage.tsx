import { useEffect, useMemo, useRef, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import {
  Alert,
  App as AntdApp,
  Button,
  Card,
  Checkbox,
  Descriptions,
  Drawer,
  Form,
  Input,
  InputNumber,
  Modal,
  Popconfirm,
  Radio,
  Select,
  Space,
  Table,
  Tag,
  Tooltip,
  Typography,
} from 'antd'
import SmartTable from '../../components/SmartTable'
import type { ColumnsType } from 'antd/es/table'
import {
  PlusOutlined,
  ReloadOutlined,
  RollbackOutlined,
  UploadOutlined,
} from '@ant-design/icons'
import { ApiError } from '../../api/client'
import { upgradesApi, type UpgradePackageResp } from '../../api/upgrades'
import QueryErrorAlert from '../../components/QueryErrorAlert'
import RecordDetailDrawer from '../../components/RecordDetailDrawer'
import StatusTag from '../../components/StatusTag'
import { useAuthStore } from '../../stores/auth'
import { formatBytes, formatDateTime } from '../../utils/format'
import { hasPermission } from '../../utils/permission'
import { truncateHash } from '../../utils/stage3'
import {
  CHECK_RESULT_META,
  UPGRADE_PACKAGE_STATUS_META,
  UPGRADE_STATUS_META,
  isActiveUpgradingStatus,
  isTerminalUpgradeStatus,
} from '../../utils/stage6'
import UpgradeFailureGuidePanel from './UpgradeFailureGuidePanel'
import UpgradePackageInspectCard from './UpgradePackageInspectCard'
import UpgradeProgressScreen from './UpgradeProgressScreen'
import UpgradeUploadModal from './UpgradeUploadModal'
import {
  formatNodeErrorText,
  formatUpgradeFailureCode,
  formatUpgradeFailureMessage,
  formatUpgradePrecheckName,
  resolvePrecheckFailureGuides,
  resolveUpgradeFailureGuides,
  resolveUpgradeWarningGuides,
} from './upgradeFailureGuide'
import {
  formatManifestSuffix,
  formatPackageVersionPath,
  parseUpgradeManifestMeta,
  resolveJobPackageType,
} from './upgradeManifest'
import {
  clearActiveUpgrade,
  loadActiveUpgrade,
  saveActiveUpgrade,
  type ActiveUpgradeContext,
} from './upgradeProgressState'
import type {
  UpgradeClusterMode,
  UpgradeClusterNode,
  UpgradeJobItem,
  UpgradeNodeExecution,
  UpgradePrecheckItem,
  UpgradePrecheckResult,
} from '../../types'

interface PackageFormValues {
  file_name: string
  version_from: string
  version_to: string
  file_hash: string
  file_size: number
}

/** 逐节点升级执行状态词表（upgrade_node_executions.status） */
const NODE_EXECUTION_STATUS_META: Record<string, { color: string; label: string }> = {
  PENDING: { color: 'default', label: '待执行' },
  TRANSFERRING: { color: 'cyan', label: '传输升级包' },
  APPLYING: { color: 'geekblue', label: '执行升级' },
  VERIFYING: { color: 'gold', label: '健康验证' },
  SUCCESS: { color: 'green', label: '成功' },
  FAILED: { color: 'red', label: '失败' },
  SKIPPED: { color: 'default', label: '已跳过' },
}

const CLUSTER_MODE_LABELS: Record<string, string> = {
  LOCAL: '仅升级本节点',
  HA_ROLLING: 'HA 集群滚动升级（先备后主）',
}

const FULL_UPGRADE_WEB_ROLLBACK_TOOLTIP =
  '全量编排升级涉及 Compose 编排、持久化卷与宿主组件变更，Web 端不支持纯数据库回滚；如需手工回退请在宿主机执行 ops/upgrade/rollback.sh --restore-backup'

export interface SystemUpgradePageProps {
  /** 升级成功确认后的整页刷新钩子（生产默认 window.location.reload 以加载新版本静态资源；测试可注入桩函数） */
  onReloadAfterUpgrade?: () => void
  /** 「系统正在升级」页的后端状态轮询间隔（毫秒），默认 2500 */
  upgradePollIntervalMs?: number
  /** 升级成功后自动返回正常页前的停留时间（毫秒），默认 1500 */
  upgradeSuccessRedirectDelayMs?: number
  /** 升级成功后重载前的管理前端资源就绪探测钩子（测试可注入桩函数） */
  probeFrontendReady?: () => Promise<boolean>
  /** 前端资源探测间隔（毫秒），默认 1500 */
  frontendProbeIntervalMs?: number
  /** 前端资源探测最大重试次数，默认 10 */
  frontendProbeMaxAttempts?: number
}

function normalizeClusterMode(mode?: string | null): UpgradeClusterMode {
  return mode === 'HA_ROLLING' ? 'HA_ROLLING' : 'LOCAL'
}

function defaultReloadBrowserPage(): void {
  try {
    window.location.reload()
  } catch {
    // 忽略测试环境（jsdom）不支持 location.reload 时的异常
  }
}

/** 系统升级：升级包上传/登记 → 变更披露与预检 → 执行升级（独立升级中视图 + 后端自检）→ 失败回滚 */
export default function SystemUpgradePage({
  onReloadAfterUpgrade,
  upgradePollIntervalMs,
  upgradeSuccessRedirectDelayMs,
  probeFrontendReady,
  frontendProbeIntervalMs,
  frontendProbeMaxAttempts,
}: SystemUpgradePageProps = {}) {
  const { message, modal } = AntdApp.useApp()
  const queryClient = useQueryClient()
  const permissions = useAuthStore((s) => s.user?.permissions)
  const canPrecheck = hasPermission(permissions, 'upgrades.precheck')
  const canExecute = hasPermission(permissions, 'upgrades.execute')
  const canRollback = hasPermission(permissions, 'upgrades.rollback')

  const [activeUpgrade, setActiveUpgrade] = useState<ActiveUpgradeContext | null>(() => loadActiveUpgrade())
  const isUpgradingView = activeUpgrade !== null

  const [page, setPage] = useState(1)
  const [pageSize, setPageSize] = useState(20)
  const [registerOpen, setRegisterOpen] = useState(false)
  const [uploadOpen, setUploadOpen] = useState(false)
  const [uploadResult, setUploadResult] = useState<UpgradePackageResp | null>(null)
  const [selectedPackageId, setSelectedPackageId] = useState<string>()
  const selectedPackageIdRef = useRef<string | undefined>(undefined)
  selectedPackageIdRef.current = selectedPackageId
  const [precheck, setPrecheck] = useState<UpgradePrecheckResult | null>(null)
  const [fullConfirmOpen, setFullConfirmOpen] = useState(false)
  const [fullConfirmChecked, setFullConfirmChecked] = useState(false)

  const selectPackage = (nextId: string | undefined) => {
    selectedPackageIdRef.current = nextId
    setSelectedPackageId(nextId)
    setPrecheck(null)
  }

  const [detailJob, setDetailJob] = useState<UpgradeJobItem | null>(null)
  const [detailPrecheck, setDetailPrecheck] = useState<UpgradePrecheckItem | null>(null)
  const [clusterModeChoice, setClusterModeChoice] = useState<UpgradeClusterMode | null>(null)
  const [retryingNodeId, setRetryingNodeId] = useState<string | null>(null)
  const [form] = Form.useForm<PackageFormValues>()

  const capabilitiesQuery = useQuery({
    queryKey: ['upgrade-capabilities'],
    queryFn: () => upgradesApi.getCapabilities(),
    enabled: !isUpgradingView,
    retry: false,
  })

  const clusterNodesQuery = useQuery({
    queryKey: ['upgrade-cluster-nodes'],
    queryFn: () => upgradesApi.listClusterNodes(),
    enabled: !isUpgradingView,
    retry: false,
  })
  const clusterNodesData = clusterNodesQuery.data
  const clusterNodes = useMemo(() => clusterNodesData?.items ?? [], [clusterNodesData?.items])
  const remoteStandbyNodes = useMemo(
    () => clusterNodes.filter((n) => n.role === 'STANDBY'),
    [clusterNodes],
  )
  const hasClusterNodes = remoteStandbyNodes.length > 0

  const detailJobQuery = useQuery({
    queryKey: ['upgrade-job', detailJob?.id],
    queryFn: () => upgradesApi.get(detailJob!.id),
    enabled: detailJob !== null && !isUpgradingView,
    retry: false,
    refetchInterval: (query) =>
      query.state.data && !isTerminalUpgradeStatus(query.state.data.status) ? 3000 : false,
  })
  const activeDetailJob = detailJobQuery.data ?? detailJob

  const packagesQuery = useQuery({
    queryKey: ['upgrade-packages'],
    queryFn: () => upgradesApi.listPackages({ page: 1, page_size: 50 }),
    enabled: !isUpgradingView,
  })
  const packages = useMemo(() => packagesQuery.data?.items ?? [], [packagesQuery.data?.items])
  const packageMap = useMemo(() => new Map(packages.map((p) => [p.id, p])), [packages])
  const selectedPackage = selectedPackageId ? packageMap.get(selectedPackageId) : undefined
  const selectedManifestMeta = useMemo(
    () => parseUpgradeManifestMeta(selectedPackage?.manifest, selectedPackage?.package_type),
    [selectedPackage?.manifest, selectedPackage?.package_type],
  )
  const selectedPackageIsFull = Boolean(selectedPackage && selectedManifestMeta.packageType === 'update-full')

  // 全量编排升级一期仅支持单节点模式，选中 update-full 时强制禁选 HA_ROLLING
  const effectiveClusterMode: UpgradeClusterMode = selectedPackageIsFull
    ? 'LOCAL'
    : hasClusterNodes
      ? (clusterModeChoice ?? 'HA_ROLLING')
      : 'LOCAL'

  const clusterModeOptions = useMemo(
    () => [
      {
        value: 'HA_ROLLING' as UpgradeClusterMode,
        label: selectedPackageIsFull
          ? 'HA 集群滚动升级（全量编排升级一期暂不支持，将于二期提供）'
          : 'HA 集群滚动升级（先备后主，推荐）',
        disabled: selectedPackageIsFull,
      },
      { value: 'LOCAL' as UpgradeClusterMode, label: '仅升级本节点' },
    ],
    [selectedPackageIsFull],
  )

  const formatJobVersion = (job: UpgradeJobItem) => {
    const pkg = job.package_id ? packageMap.get(job.package_id) : undefined
    return pkg ? formatPackageVersionPath(pkg.version_from, pkg.version_to) : '-'
  }

  const listQuery = useQuery({
    queryKey: ['upgrades', page, pageSize],
    queryFn: () => upgradesApi.list({ page, page_size: pageSize }),
    enabled: !isUpgradingView,
    refetchInterval: (query) =>
      (query.state.data?.items ?? []).some((j) => !isTerminalUpgradeStatus(j.status)) ? 3000 : false,
  })

  const enterUpgradingView = (ctx: ActiveUpgradeContext) => {
    saveActiveUpgrade(ctx)
    setActiveUpgrade(ctx)
  }

  // 页面加载或刷新时若检测到后端已有正在执行的升级/回滚任务（不含 SCHEDULED 定时等待），自动进入升级中视图
  useEffect(() => {
    if (activeUpgrade !== null) return
    const runningJob = (listQuery.data?.items ?? []).find((j) => isActiveUpgradingStatus(j.status))
    if (!runningJob) return
    const pkg = runningJob.package_id ? packageMap.get(runningJob.package_id) : undefined
    const meta = parseUpgradeManifestMeta(pkg?.manifest, runningJob.package_type ?? pkg?.package_type)
    enterUpgradingView({
      jobId: runningJob.id,
      initialStatus: runningJob.status,
      packageType: meta.packageType,
      versionFrom: pkg?.version_from,
      versionTo: pkg?.version_to,
      components: meta.components,
      hostComponents: [...meta.composeChanges, ...meta.hostComponents],
      hasLayerDelta: meta.hasLayerDelta,
      hasVolumeMigration: meta.volumeMigrations.length > 0,
      clusterMode: normalizeClusterMode(runningJob.cluster_mode),
      startedAtMs: runningJob.started_at ? Date.parse(runningJob.started_at) || Date.now() : Date.now(),
    })
  }, [activeUpgrade, listQuery.data?.items, packageMap])

  const handleUpgradeFinished = (succeeded: boolean) => {
    clearActiveUpgrade()
    setActiveUpgrade(null)
    setUploadResult(null)
    invalidatePackages()
    invalidate()
    void queryClient.invalidateQueries({ queryKey: ['product-edition'] })
    void queryClient.invalidateQueries({ queryKey: ['upgrade-capabilities'] })
    if (succeeded) {
      if (onReloadAfterUpgrade) {
        onReloadAfterUpgrade()
      } else {
        defaultReloadBrowserPage()
      }
    }
  }

  const invalidate = () => {
    void queryClient.invalidateQueries({ queryKey: ['upgrades'] })
    void queryClient.invalidateQueries({ queryKey: ['upgrade-job'] })
    void queryClient.invalidateQueries({ queryKey: ['upgrade-cluster-nodes'] })
  }
  const invalidatePackages = () => void queryClient.invalidateQueries({ queryKey: ['upgrade-packages'] })
  const onError = (e: unknown) => {
    message.error(e instanceof ApiError ? e.message : '操作失败')
  }

  // 登记成功后处理：REJECTED 时后端带 message 说明原因
  const onPackageRegistered = (resp: UpgradePackageResp) => {
    const pkg = resp.package
    if (resp.message) {
      message.warning(resp.message)
    } else {
      message.success('升级包已登记，请执行升级前检查')
    }
    invalidatePackages()
    if (pkg.status !== 'REJECTED') {
      selectPackage(pkg.id)
    }
  }

  const registerMutation = useMutation({
    mutationFn: (values: PackageFormValues) => upgradesApi.registerPackage(values),
    onSuccess: (resp) => {
      onPackageRegistered(resp)
      setRegisterOpen(false)
      form.resetFields()
    },
    onError,
  })

  const handlePackageUploaded = (resp: UpgradePackageResp) => {
    setUploadOpen(false)
    if (resp.package.status !== 'REJECTED') {
      selectPackage(resp.package.id)
    }
    const meta = parseUpgradeManifestMeta(resp.package.manifest, resp.package.package_type)
    const isFull = meta.packageType === 'update-full'
    // 全量编排升级包（update-full）或后端声明 requires_confirmation 时严禁上传后直接切入执行
    if (
      !isFull &&
      !resp.requires_confirmation &&
      resp.execution &&
      isActiveUpgradingStatus(resp.execution.status)
    ) {
      setUploadResult(null)
      enterUpgradingView({
        jobId: resp.execution.id,
        initialStatus: resp.execution.status,
        packageType: meta.packageType,
        versionFrom: resp.package.version_from,
        versionTo: resp.package.version_to,
        components: meta.components,
        hostComponents: [...meta.composeChanges, ...meta.hostComponents],
        hasLayerDelta: meta.hasLayerDelta,
        hasVolumeMigration: meta.volumeMigrations.length > 0,
        clusterMode: normalizeClusterMode(resp.execution.cluster_mode),
        startedAtMs: Date.now(),
      })
      return
    }
    setUploadResult(resp)
    invalidatePackages()
    invalidate()
  }

  const precheckMutation = useMutation({
    mutationFn: (vars: { packageId: string; clusterMode?: UpgradeClusterMode }) =>
      upgradesApi.precheck(vars.packageId, vars.clusterMode),
    onSuccess: (result, vars) => {
      const resultPackageId = result.package_id ?? vars.packageId
      // 防竞态：若用户在预检请求在途期间切换了升级包，丢弃过期的预检结果，避免跨包误启用执行按钮
      if (resultPackageId !== selectedPackageIdRef.current) return
      setPrecheck({ ...result, package_id: resultPackageId })
      if (result.overall_result === 'FAIL') message.error('预检存在失败项，禁止执行升级')
      else if (result.overall_result === 'WARNING') message.warning('预检存在警告项，请确认后再执行升级')
      else message.success('预检全部通过')
    },
    onError: (e, vars) => {
      if (vars.packageId !== selectedPackageIdRef.current) return
      onError(e)
    },
  })

  const executeMutation = useMutation({
    mutationFn: (vars: { packageId: string; clusterMode?: UpgradeClusterMode }) =>
      upgradesApi.execute(vars.packageId, vars.clusterMode),
    onSuccess: (job, vars) => {
      setFullConfirmOpen(false)
      setFullConfirmChecked(false)
      if (job && isActiveUpgradingStatus(job.status)) {
        const pkg = packageMap.get(vars.packageId)
        const meta = parseUpgradeManifestMeta(pkg?.manifest, job.package_type ?? pkg?.package_type)
        enterUpgradingView({
          jobId: job.id,
          initialStatus: job.status,
          packageType: meta.packageType,
          versionFrom: pkg?.version_from,
          versionTo: pkg?.version_to,
          components: meta.components,
          hostComponents: [...meta.composeChanges, ...meta.hostComponents],
          hasLayerDelta: meta.hasLayerDelta,
          hasVolumeMigration: meta.volumeMigrations.length > 0,
          clusterMode: normalizeClusterMode(job.cluster_mode ?? vars.clusterMode),
          startedAtMs: Date.now(),
        })
        return
      }
      message.success('升级任务已启动')
      invalidate()
    },
    onError,
  })

  const retryNodeMutation = useMutation({
    mutationFn: async (vars: { jobId: string; nodeId: string }) => {
      setRetryingNodeId(vars.nodeId)
      return upgradesApi.retryNode(vars.jobId, vars.nodeId)
    },
    onSuccess: (updatedExec) => {
      message.success(`节点「${updatedExec.node_name}」重试升级已触发`)
      invalidate()
    },
    onError,
    onSettled: () => setRetryingNodeId(null),
  })

  const rollbackMutation = useMutation({
    mutationFn: (id: string) => upgradesApi.rollback(id),
    onSuccess: (job) => {
      if (job && isActiveUpgradingStatus(job.status)) {
        const pkg = job.package_id ? packageMap.get(job.package_id) : undefined
        const meta = parseUpgradeManifestMeta(pkg?.manifest, job.package_type ?? pkg?.package_type)
        enterUpgradingView({
          jobId: job.id,
          initialStatus: job.status,
          packageType: meta.packageType,
          versionFrom: pkg?.version_from,
          versionTo: pkg?.version_to,
          clusterMode: normalizeClusterMode(job.cluster_mode),
          startedAtMs: Date.now(),
        })
        return
      }
      message.success('回滚任务已启动')
      invalidate()
    },
    onError,
  })

  const cancelMutation = useMutation({
    mutationFn: (id: string) => upgradesApi.cancelUpgrade(id),
    onSuccess: () => {
      message.success('定时升级已取消')
      invalidate()
    },
    onError,
  })

  const precheckMatchesSelected = Boolean(
    selectedPackageId && precheck && precheck.package_id === selectedPackageId,
  )
  const precheckBlocked = (precheck?.items ?? []).some((i) => i.result === 'FAIL')

  const confirmExecute = () => {
    if (!selectedPackageId || !precheckMatchesSelected || precheckBlocked) return
    if (selectedPackageIsFull) {
      setFullConfirmChecked(false)
      setFullConfirmOpen(true)
      return
    }
    const modeArg = hasClusterNodes ? effectiveClusterMode : undefined
    const isRolling = modeArg === 'HA_ROLLING'
    modal.confirm({
      title: '高风险操作确认',
      content: isRolling
        ? '将按「先备后主」顺序执行 HA 集群滚动升级：先推送并升级备节点，任一备节点失败立即中止且不触碰主节点；全部备节点验证通过后再升级主节点，升级前将自动执行全量备份。确定执行升级吗？'
        : '执行升级将进入维护窗口并更新系统组件与数据库，升级前将自动执行全量备份。确定执行升级吗？',
      okText: '确认升级',
      okButtonProps: { danger: true },
      onOk: () => executeMutation.mutate({ packageId: selectedPackageId, clusterMode: modeArg }),
    })
  }

  const confirmRollback = (record: UpgradeJobItem) => {
    const versionText = formatJobVersion(record)
    modal.confirm({
      title: '高风险操作确认',
      content: `确定回滚升级任务「${record.id.slice(0, 8)}」（版本：${versionText}）吗？回滚将恢复旧版本组件、数据库迁移与配置。`,
      okText: '确认回滚',
      okButtonProps: { danger: true },
      onOk: () => rollbackMutation.mutate(record.id),
    })
  }

  const clusterNodeColumns: ColumnsType<UpgradeClusterNode> = [
    {
      title: '节点',
      key: 'node',
      width: 200,
      render: (_, n) => (
        <Space size={6} wrap>
          <Typography.Text strong>{n.node_name}</Typography.Text>
          <Tag color={n.role === 'PRIMARY' ? 'gold' : 'blue'}>
            {n.role === 'PRIMARY' ? '主节点' : '备节点'}
          </Tag>
        </Space>
      ),
    },
    {
      title: '当前版本',
      dataIndex: 'reported_version',
      width: 170,
      render: (v: string, n) => (
        <Space size={6} wrap>
          <Typography.Text code>{v || '-'}</Typography.Text>
          <Tag color={n.version_aligned ? 'green' : 'orange'}>
            {n.version_aligned ? '版本一致' : '版本不一致'}
          </Tag>
        </Space>
      ),
    },
    {
      title: '通道与就绪态',
      key: 'readiness',
      render: (_, n) => (
        <Space size={6} wrap>
          <Tag color={n.reachable ? 'green' : 'red'}>{n.reachable ? '在线可达' : '不可达'}</Tag>
          <Tag color={n.caddy_reachable ? 'green' : 'red'}>
            Caddy {n.caddy_reachable ? '正常' : '异常'}
          </Tag>
          <Tag color={n.upgrade_ready ? 'green' : 'orange'}>
            执行器{n.upgrade_ready ? '就绪' : '未就绪'}
          </Tag>
          {n.error && (
            <Typography.Text type="danger" style={{ fontSize: 12 }}>
              {n.error}
            </Typography.Text>
          )}
        </Space>
      ),
    },
  ]

  const nodeExecutionColumns: ColumnsType<UpgradeNodeExecution> = [
    { title: '顺序', dataIndex: 'seq', width: 64 },
    {
      title: '节点',
      key: 'node',
      width: 160,
      render: (_, row) => (
        <Space size={4} wrap>
          <Typography.Text strong>{row.node_name}</Typography.Text>
          <Tag color={row.role === 'PRIMARY' ? 'gold' : 'blue'}>
            {row.role === 'PRIMARY' ? '主节点' : '备节点'}
          </Tag>
        </Space>
      ),
    },
    {
      title: '状态',
      dataIndex: 'status',
      width: 110,
      render: (v: string) => <StatusTag value={v} map={NODE_EXECUTION_STATUS_META} />,
    },
    {
      title: '版本变更',
      key: 'versions',
      width: 140,
      render: (_, row) =>
        row.from_version || row.to_version ? `${row.from_version || '-'} → ${row.to_version || '-'}` : '-',
    },
    {
      title: '时间',
      key: 'time',
      width: 170,
      render: (_, row) => (
        <Typography.Text type="secondary" style={{ fontSize: 12 }}>
          {row.finished_at
            ? formatDateTime(row.finished_at)
            : row.started_at
              ? formatDateTime(row.started_at)
              : '-'}
        </Typography.Text>
      ),
    },
    {
      title: '错误信息',
      key: 'error',
      render: (_, row) =>
        row.error_message || row.error_code ? (
          <Typography.Text type="danger" style={{ fontSize: 12 }}>
            {formatNodeErrorText(row.error_code, row.error_message)}
          </Typography.Text>
        ) : (
          '-'
        ),
    },
    {
      title: '操作',
      key: 'action',
      width: 120,
      render: (_, row) => {
        const canRetryNode =
          canExecute &&
          activeDetailJob != null &&
          isTerminalUpgradeStatus(activeDetailJob.status) &&
          row.role === 'STANDBY' &&
          (row.status === 'FAILED' || row.status === 'SKIPPED') &&
          Boolean(row.node_id)
        if (!canRetryNode) return '-'
        return (
          <Button
            type="link"
            size="small"
            icon={<ReloadOutlined />}
            loading={retryingNodeId === row.node_id}
            onClick={() =>
              row.node_id &&
              retryNodeMutation.mutate({ jobId: activeDetailJob.id, nodeId: row.node_id })
            }
          >
            重试节点升级
          </Button>
        )
      },
    },
  ]

  const columns: ColumnsType<UpgradeJobItem> = [
    { title: '任务ID', dataIndex: 'id', width: 110, render: (v: string) => v.slice(0, 8) },
    {
      title: '版本',
      key: 'version',
      width: 170,
      render: (_, r) => <Typography.Text>{formatJobVersion(r)}</Typography.Text>,
    },
    {
      title: '状态',
      dataIndex: 'status',
      width: 210,
      render: (v: string, r) => {
        const jobPkgType = resolveJobPackageType(r, packageMap)
        const hasSelfUpdateWarn = (r.warnings ?? []).some(
          (w) => w.code === 'EXECUTOR_SELF_UPDATE_WARNING',
        )
        return (
          <Space size={4} wrap>
            <StatusTag value={v} map={UPGRADE_STATUS_META} />
            {jobPkgType === 'update-full' ? (
              <Tag color="volcano">全量编排</Tag>
            ) : (
              <Tag color="blue">增量</Tag>
            )}
            {r.cluster_mode === 'HA_ROLLING' && <Tag color="purple">HA滚动</Tag>}
            {hasSelfUpdateWarn && <Tag color="gold">执行器待补升</Tag>}
          </Space>
        )
      },
    },
    {
      title: '计划时间',
      dataIndex: 'scheduled_at',
      width: 170,
      render: (v: string | null | undefined) => formatDateTime(v),
    },
    {
      title: '开始时间',
      dataIndex: 'started_at',
      width: 170,
      render: (v: string | null | undefined) => formatDateTime(v),
    },
    {
      title: '完成时间',
      dataIndex: 'finished_at',
      width: 170,
      render: (v: string | null | undefined) => formatDateTime(v),
    },
    {
      title: '创建时间',
      dataIndex: 'requested_at',
      width: 170,
      render: (v: string) => formatDateTime(v),
    },
    {
      title: '操作',
      key: 'actions',
      width: 200,
      fixed: 'right',
      render: (_, record) => {
        const formattedFailureMsg = formatUpgradeFailureMessage(record.failure_message)
        const jobPkgType = resolveJobPackageType(record, packageMap)
        const isFullJob = jobPkgType === 'update-full'
        const hasNodeDetails =
          record.cluster_mode === 'HA_ROLLING' || (record.node_executions?.length ?? 0) > 0
        const hasFailureDetail =
          record.status === 'FAILED' || record.status === 'ROLLED_BACK'
        const hasWarnings = (record.warnings?.length ?? 0) > 0
        return (
          <Space size={0} wrap>
            {record.status === 'FAILED' && formattedFailureMsg && (
              <Typography.Text
                type="danger"
                style={{ fontSize: 12 }}
                ellipsis={{ tooltip: formattedFailureMsg }}
              >
                {formattedFailureMsg}
              </Typography.Text>
            )}
            {canRollback && (record.status === 'FAILED' || record.status === 'SUCCESS') &&
              (isFullJob ? (
                <Tooltip title={FULL_UPGRADE_WEB_ROLLBACK_TOOLTIP}>
                  <span style={{ display: 'inline-block' }}>
                    <Button type="link" size="small" disabled icon={<RollbackOutlined />}>
                      回滚
                    </Button>
                  </span>
                </Tooltip>
              ) : (
                <Button
                  type="link"
                  size="small"
                  danger
                  icon={<RollbackOutlined />}
                  onClick={() => confirmRollback(record)}
                >
                  回滚
                </Button>
              ))}
            {canExecute && record.status === 'SCHEDULED' && (
              <Popconfirm
                title="确定取消该定时升级？"
                okText="确定"
                onConfirm={() => cancelMutation.mutate(record.id)}
              >
                <Button type="link" size="small" danger>
                  取消
                </Button>
              </Popconfirm>
            )}
            {hasNodeDetails ? (
              <Button type="link" size="small" onClick={() => setDetailJob(record)}>
                节点明细
              </Button>
            ) : hasFailureDetail ? (
              <Button type="link" size="small" onClick={() => setDetailJob(record)}>
                失败详情
              </Button>
            ) : hasWarnings ? (
              <Button type="link" size="small" onClick={() => setDetailJob(record)}>
                告警详情
              </Button>
            ) : null}
          </Space>
        )
      },
    },
  ]

  if (activeUpgrade) {
    return (
      <UpgradeProgressScreen
        context={activeUpgrade}
        pollIntervalMs={upgradePollIntervalMs}
        successRedirectDelayMs={upgradeSuccessRedirectDelayMs}
        probeFrontendReady={probeFrontendReady}
        frontendProbeIntervalMs={frontendProbeIntervalMs}
        frontendProbeMaxAttempts={frontendProbeMaxAttempts}
        onFinish={handleUpgradeFinished}
      />
    )
  }

  const renderUploadResultAlert = () => {
    if (!uploadResult) return null
    const uploadedMeta = parseUpgradeManifestMeta(
      uploadResult.package.manifest,
      uploadResult.package.package_type,
    )
    const isFull = uploadedMeta.packageType === 'update-full'
    if (isFull || uploadResult.requires_confirmation) {
      return (
        <Alert
          type="info"
          showIcon
          closable
          onClose={() => setUploadResult(null)}
          title={`已上传并校验全量编排升级包：${formatPackageVersionPath(uploadResult.package.version_from, uploadResult.package.version_to)}`}
          description={
            uploadResult.warning ||
            `全量编排升级包禁止自动执行；请查看下方变更影响披露，先点击「执行预检」确认全部通过，再手动勾选维护窗口确认后发起升级${formatManifestSuffix(uploadResult.package.manifest, uploadResult.package.package_type)}`
          }
        />
      )
    }
    if (uploadResult.execution?.status === 'SCHEDULED') {
      return (
        <Alert
          type="info"
          showIcon
          closable
          onClose={() => setUploadResult(null)}
          title={`已创建定时升级：检测版本 ${uploadResult.package.version_from} → ${uploadResult.package.version_to}`}
          description={`将于 ${formatDateTime(uploadResult.execution.scheduled_at)} 自动开始；开始升级前会自动创建全量备份${formatManifestSuffix(uploadResult.package.manifest, uploadResult.package.package_type)}`}
        />
      )
    }
    return (
      <Alert
        type={uploadResult.execution ? 'success' : 'warning'}
        showIcon
        closable
        onClose={() => setUploadResult(null)}
        title={`检测到的版本：从 ${uploadResult.package.version_from} → ${uploadResult.package.version_to}`}
        description={
          uploadResult.execution
            ? `已开始自动升级，可在下方列表查看进度${formatManifestSuffix(uploadResult.package.manifest, uploadResult.package.package_type)}`
            : `${uploadResult.warning ?? '可稍后手动执行升级'}${formatManifestSuffix(uploadResult.package.manifest, uploadResult.package.package_type)}`
        }
      />
    )
  }

  const detailJobPkg = activeDetailJob?.package_id ? packageMap.get(activeDetailJob.package_id) : undefined
  const detailJobPkgType = activeDetailJob
    ? resolveJobPackageType(activeDetailJob, packageMap)
    : 'upgrade'

  return (
    <Space orientation="vertical" size={16} style={{ display: 'flex' }}>
      {hasClusterNodes && clusterNodesData && (
        <Card
          size="small"
          title="集群节点版本"
          extra={
            <Space size={8} wrap>
              <Typography.Text type="secondary" style={{ fontSize: 12 }}>
                主节点当前版本：{clusterNodesData.current_version}
              </Typography.Text>
              <Tag color={clusterNodesData.cluster_ready ? 'green' : 'orange'}>
                {clusterNodesData.cluster_ready ? '集群升级就绪' : '存在未就绪节点'}
              </Tag>
              <Button
                size="small"
                icon={<ReloadOutlined />}
                loading={clusterNodesQuery.isFetching}
                onClick={() => void clusterNodesQuery.refetch()}
              >
                刷新
              </Button>
            </Space>
          }
        >
          <Space orientation="vertical" size={12} style={{ width: '100%' }}>
            {clusterNodesData.split_brain && (
              <Alert
                type="error"
                showIcon
                title="检测到主备双主脑裂（HA_SPLIT_BRAIN），已禁止启动 HA 集群滚动升级"
                description="请先在「主备高可用」页面排查并恢复单主状态后，再重新执行集群滚动升级。"
              />
            )}
            <Table<UpgradeClusterNode>
              size="small"
              rowKey={(n) => n.node_id || n.node_name}
              columns={clusterNodeColumns}
              dataSource={clusterNodes}
              pagination={false}
            />
          </Space>
        </Card>
      )}

      <Card
        title="升级包与预检"
        extra={
          canExecute && (
            <Space>
              <Button icon={<PlusOutlined />} onClick={() => setRegisterOpen(true)}>
                登记升级包
              </Button>
              <Button type="primary" icon={<UploadOutlined />} onClick={() => setUploadOpen(true)}>
                上传升级包
              </Button>
            </Space>
          )
        }
      >
        <Space orientation="vertical" size={16} style={{ display: 'flex' }}>
          {renderUploadResultAlert()}
          <Space wrap>
            <Select
              style={{ minWidth: 460 }}
              placeholder="选择升级包"
              loading={packagesQuery.isLoading}
              value={selectedPackageId}
              onChange={(v) => {
                selectPackage(v)
              }}
              options={packages.map((p) => {
                const meta = parseUpgradeManifestMeta(p.manifest, p.package_type)
                const typePrefix = meta.packageType === 'update-full' ? '[全量编排] ' : '[增量升级] '
                const diffInfo =
                  meta.packageType === 'update-full'
                    ? meta.hasLayerDelta
                      ? '，全量层差量'
                      : '，全量镜像'
                    : meta.components.length > 0
                      ? `，组件 ${meta.components.join('/')}${meta.hasLayerDelta ? '，层差量' : ''}`
                      : ''
                return {
                  value: p.id,
                  disabled: p.status === 'REJECTED',
                  label: `${typePrefix}${p.file_name}（${formatPackageVersionPath(p.version_from, p.version_to)}，${formatBytes(p.file_size)}${diffInfo}，哈希 ${truncateHash(p.file_hash, 8)}，${UPGRADE_PACKAGE_STATUS_META[p.status]?.label ?? p.status}）`,
                }
              })}
              notFoundContent="请先上传或登记升级包"
            />
            {canPrecheck && (
              <Button
                disabled={!selectedPackageId}
                loading={precheckMutation.isPending}
                onClick={() =>
                  selectedPackageId &&
                  precheckMutation.mutate({
                    packageId: selectedPackageId,
                    clusterMode: hasClusterNodes ? effectiveClusterMode : undefined,
                  })
                }
              >
                执行预检
              </Button>
            )}
            {canExecute && (
              <Button
                type="primary"
                danger
                disabled={!selectedPackageId || precheck?.package_id !== selectedPackageId || precheckBlocked}
                loading={executeMutation.isPending}
                onClick={confirmExecute}
              >
                执行升级
              </Button>
            )}
          </Space>

          {hasClusterNodes && (
            <Space wrap align="center">
              <Typography.Text strong>升级模式：</Typography.Text>
              <Radio.Group
                value={effectiveClusterMode}
                onChange={(e) => {
                  setClusterModeChoice(e.target.value as UpgradeClusterMode)
                  setPrecheck(null)
                }}
                options={clusterModeOptions}
              />
            </Space>
          )}

          {selectedPackage && (
            <UpgradePackageInspectCard
              pkg={selectedPackage}
              capabilities={capabilitiesQuery.data ?? null}
              hasClusterNodes={hasClusterNodes}
            />
          )}

          {precheckMatchesSelected && precheck && (
            <>
              <Alert
                type={
                  precheck.overall_result === 'PASS'
                    ? 'success'
                    : precheck.overall_result === 'WARNING'
                      ? 'warning'
                      : 'error'
                }
                showIcon
                title={`预检结果：${CHECK_RESULT_META[precheck.overall_result]?.label ?? precheck.overall_result}`}
                description={precheckBlocked ? '存在失败项，禁止执行升级。' : undefined}
              />
              <SmartTable
                storageKey="system-upgrade"
                size="small"
                rowKey="name"
                pagination={false}
                dataSource={precheck.items ?? []}
                onRow={(record) => ({
                  onDoubleClick: () => setDetailPrecheck(record),
                  style: { cursor: 'pointer' },
                })}
                columns={[
                  {
                    title: '检查项',
                    dataIndex: 'name',
                    width: 240,
                    render: (v: string) => formatUpgradePrecheckName(v),
                  },
                  {
                    title: '结果',
                    dataIndex: 'result',
                    width: 110,
                    render: (v: string, record) => (
                      <Space size={4}>
                        <StatusTag value={v} map={CHECK_RESULT_META} />
                        {record.critical && <Tag color="red">关键项</Tag>}
                      </Space>
                    ),
                  },
                  {
                    title: '说明',
                    dataIndex: 'message',
                    ellipsis: true,
                    render: (v: string) => formatUpgradeFailureMessage(v) || '-',
                  },
                ]}
              />
              {precheckBlocked && (
                <UpgradeFailureGuidePanel
                  guides={resolvePrecheckFailureGuides(precheck.items, selectedPackage?.file_name)}
                />
              )}
            </>
          )}
        </Space>
      </Card>

      <Card title="升级任务">
        {listQuery.isError ? (
          <QueryErrorAlert error={listQuery.error} message="加载升级任务失败" />
        ) : (
          <SmartTable<UpgradeJobItem>
            storageKey="system-upgrade-2"
            rowKey="id"
            loading={listQuery.isLoading}
            columns={columns}
            dataSource={listQuery.data?.items}
            scroll={{ x: 1360 }}
            onRow={(record) => ({
              onDoubleClick: () => setDetailJob(record),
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
        )}
      </Card>

      <UpgradeUploadModal
        open={uploadOpen}
        hasClusterNodes={hasClusterNodes}
        capabilities={capabilitiesQuery.data ?? null}
        onClose={() => setUploadOpen(false)}
        onUploaded={handlePackageUploaded}
      />

      <Modal
        title="全量编排升级高风险确认"
        open={fullConfirmOpen}
        onCancel={() => {
          if (executeMutation.isPending) return
          setFullConfirmOpen(false)
          setFullConfirmChecked(false)
        }}
        onOk={() => {
          if (!selectedPackageId || !fullConfirmChecked) return
          executeMutation.mutate({ packageId: selectedPackageId, clusterMode: 'LOCAL' })
        }}
        okText="确认执行全量升级"
        okButtonProps={{
          danger: true,
          disabled: !fullConfirmChecked,
          loading: executeMutation.isPending,
        }}
        cancelButtonProps={{ disabled: executeMutation.isPending }}
        maskClosable={false}
        destroyOnHidden
      >
        <Space orientation="vertical" size={14} style={{ width: '100%' }}>
          <Alert
            type="warning"
            showIcon
            title="即将执行全量编排升级（update-full）"
            description="本次操作将更新 Compose 编排、持久化卷权限、宿主 hostctl 与执行器，并在约 3–8 分钟内重建管理面（web / api）与防护网关（gateway / 边车）容器。"
          />
          {selectedPackage && (
            <Descriptions bordered size="small" column={1}>
              <Descriptions.Item label="升级包">{selectedPackage.file_name}</Descriptions.Item>
              <Descriptions.Item label="目标版本">
                {formatPackageVersionPath(selectedPackage.version_from, selectedPackage.version_to)}
              </Descriptions.Item>
              <Descriptions.Item label="变更范围">
                {[
                  ...selectedManifestMeta.composeChanges,
                  ...selectedManifestMeta.volumeMigrations,
                  ...selectedManifestMeta.hostComponents,
                ].join('、')}
              </Descriptions.Item>
              <Descriptions.Item label="安全保障">
                升级前自动执行加密全量备份并由宿主机独立复核；关键阶段失败时自动回滚至原版本。
              </Descriptions.Item>
            </Descriptions>
          )}
          <Checkbox
            checked={fullConfirmChecked}
            onChange={(e) => setFullConfirmChecked(e.target.checked)}
          >
            我已确认当前处于维护窗口，了解管理面与防护网关将短暂重建，并同意执行全量编排升级
          </Checkbox>
        </Space>
      </Modal>

      <Modal
        title="登记升级包"
        open={registerOpen}
        onCancel={() => setRegisterOpen(false)}
        onOk={() => form.submit()}
        confirmLoading={registerMutation.isPending}
        destroyOnHidden
      >
        <Typography.Paragraph type="secondary" style={{ fontSize: 12 }}>
          适用于升级包已拷贝至服务端升级包目录的场景：仅登记元数据，登记时校验哈希与大小格式，
          升级前检查会核验目录中文件与登记信息一致。
        </Typography.Paragraph>
        <Form<PackageFormValues>
          form={form}
          layout="vertical"
          onFinish={(values) => registerMutation.mutate(values)}
        >
          <Form.Item name="file_name" label="文件名" rules={[{ required: true, message: '请输入文件名' }, { max: 200 }]}>
            <Input placeholder="如：jiuzhang-waf-v2.1.0-upgrade.tar.gz" />
          </Form.Item>
          <Space.Compact block>
            <Form.Item name="version_from" label="当前版本" style={{ width: '50%', marginRight: 8 }} rules={[{ required: true, message: '请输入当前版本' }, { max: 50 }]}>
              <Input placeholder="如：2.0.0" />
            </Form.Item>
            <Form.Item name="version_to" label="目标版本" style={{ width: '50%' }} rules={[{ required: true, message: '请输入目标版本' }, { max: 50 }]}>
              <Input placeholder="如：2.1.0" />
            </Form.Item>
          </Space.Compact>
          <Form.Item
            name="file_hash"
            label="文件哈希（SHA-256）"
            rules={[
              { required: true, message: '请输入文件哈希' },
              { pattern: /^[0-9a-fA-F]{64}$/, message: '须为 64 位十六进制摘要（SHA-256）' },
            ]}
          >
            <Input placeholder="64 位十六进制" autoComplete="off" />
          </Form.Item>
          <Form.Item name="file_size" label="文件大小（字节）" rules={[{ required: true, message: '请输入文件大小' }]}>
            <InputNumber min={1} precision={0} style={{ width: '100%' }} />
          </Form.Item>
        </Form>
      </Modal>

      <RecordDetailDrawer
        open={detailPrecheck !== null}
        title="预检项详情"
        record={
          detailPrecheck
            ? ({
                ...detailPrecheck,
                name: formatUpgradePrecheckName(detailPrecheck.name),
                message: formatUpgradeFailureMessage(detailPrecheck.message),
              } as Record<string, unknown>)
            : null
        }
        fieldLabels={{ name: '检查项', result: '结果', critical: '关键项', message: '说明' }}
        onClose={() => setDetailPrecheck(null)}
      />
      <Drawer
        title="升级任务详情"
        open={detailJob !== null}
        onClose={() => setDetailJob(null)}
        width={820}
        destroyOnHidden
      >
        {activeDetailJob && (
          <Space orientation="vertical" size={16} style={{ width: '100%' }}>
            <Descriptions column={2} bordered size="small">
              <Descriptions.Item label="任务ID">{activeDetailJob.id}</Descriptions.Item>
              <Descriptions.Item label="版本">{formatJobVersion(activeDetailJob)}</Descriptions.Item>
              <Descriptions.Item label="升级类型">
                {detailJobPkgType === 'update-full' ? (
                  <Tag color="volcano" style={{ marginInlineEnd: 0 }}>
                    全量编排升级（update-full）
                  </Tag>
                ) : (
                  <Tag color="blue" style={{ marginInlineEnd: 0 }}>
                    应用增量升级
                  </Tag>
                )}
              </Descriptions.Item>
              <Descriptions.Item label="升级模式">
                {CLUSTER_MODE_LABELS[activeDetailJob.cluster_mode ?? 'LOCAL'] ??
                  activeDetailJob.cluster_mode ??
                  '仅升级本节点'}
              </Descriptions.Item>
              <Descriptions.Item label="状态">
                <StatusTag value={activeDetailJob.status} map={UPGRADE_STATUS_META} />
              </Descriptions.Item>
              <Descriptions.Item label="创建时间">
                {formatDateTime(activeDetailJob.requested_at)}
              </Descriptions.Item>
              <Descriptions.Item label="计划时间">
                {formatDateTime(activeDetailJob.scheduled_at)}
              </Descriptions.Item>
              <Descriptions.Item label="开始时间">
                {formatDateTime(activeDetailJob.started_at)}
              </Descriptions.Item>
              <Descriptions.Item label="完成时间">
                {formatDateTime(activeDetailJob.finished_at)}
              </Descriptions.Item>
              {activeDetailJob.failure_code && (
                <Descriptions.Item label="失败码">
                  <Tag color="red" style={{ marginInlineEnd: 0 }}>
                    {formatUpgradeFailureCode(activeDetailJob.failure_code)}
                  </Tag>
                </Descriptions.Item>
              )}
              {activeDetailJob.failure_message && (
                <Descriptions.Item label="失败原因" span={2}>
                  <Typography.Text type="danger">
                    {formatUpgradeFailureMessage(activeDetailJob.failure_message)}
                  </Typography.Text>
                </Descriptions.Item>
              )}
            </Descriptions>

            {(activeDetailJob.warnings?.length ?? 0) > 0 && (
              <UpgradeFailureGuidePanel
                guides={resolveUpgradeWarningGuides(
                  activeDetailJob.warnings,
                  detailJobPkg?.file_name,
                )}
                heading="后续处置建议"
              />
            )}

            {(activeDetailJob.status === 'FAILED' || activeDetailJob.status === 'ROLLED_BACK') && (
              <UpgradeFailureGuidePanel
                guides={resolveUpgradeFailureGuides(activeDetailJob, detailJobPkg?.file_name)}
              />
            )}

            {(activeDetailJob.node_executions?.length ?? 0) > 0 && (
              <div>
                <Typography.Title level={5} style={{ marginTop: 0 }}>
                  逐节点执行明细
                </Typography.Title>
                <Table<UpgradeNodeExecution>
                  size="small"
                  rowKey="id"
                  columns={nodeExecutionColumns}
                  dataSource={activeDetailJob.node_executions ?? []}
                  pagination={false}
                />
              </div>
            )}
          </Space>
        )}
      </Drawer>
    </Space>
  )
}
