import { useMemo, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { App as AntdApp } from 'antd'
import { ApiError } from '../../api/client'
import { networkConfigApi } from '../../api/networkConfig'
import { nodeInterfacesApi } from '../../api/nodeInterfaces'
import QueryErrorAlert from '../../components/QueryErrorAlert'
import RecordDetailDrawer from '../../components/RecordDetailDrawer'
import { useAuthStore } from '../../stores/auth'
import { hasPermission } from '../../utils/permission'
import { isValidIPv4 } from '../../utils/stage5'
import type {
  NetworkBridgeConfig,
  NetworkBridgeStatus,
  NetworkDesiredConfig,
  NetworkLinkPairConfig,
  NetworkLinkPairStatus,
  NetworkRouteConfig,
  NetworkRouteStatus,
} from '../../types'
import {
  BRIDGE_NAME_PATTERN,
  DETAIL_FIELD_LABELS,
  DETAIL_VALUE_LABELS,
  isIPv4CIDR,
  MEDIA_TYPE_META,
  normalizeDesired,
  suggestBridgeName,
} from './constants'
import CommandHeader from './components/CommandHeader'
import TelemetryStrip from './components/TelemetryStrip'
import PortAllocationStrip from './components/PortAllocationStrip'
import BridgesPanel from './components/BridgesPanel'
import RoutesPanel from './components/RoutesPanel'
import ExecutionStatusPanel from './components/ExecutionStatusPanel'
import UnsavedChangesDock from './components/UnsavedChangesDock'
import './network-config.css'

type DetailRecord =
  | NetworkBridgeConfig
  | NetworkRouteConfig
  | NetworkBridgeStatus
  | NetworkRouteStatus
  | NetworkLinkPairStatus

interface DetailState {
  title: string
  record: DetailRecord
}

/** 网络配置：节点网桥与路由牵引的期望配置编辑、全量保存与执行状态展示 */
export default function NetworkConfigPage() {
  const { message, modal } = AntdApp.useApp()
  const queryClient = useQueryClient()
  const permissions = useAuthStore((s) => s.user?.permissions)
  const canUpdate = hasPermission(permissions, 'system_settings.update')

  const interfacesQuery = useQuery({
    queryKey: ['node-interfaces'],
    queryFn: () => nodeInterfacesApi.list(),
  })

  const nodes = useMemo(() => interfacesQuery.data?.nodes ?? [], [interfacesQuery.data])
  const [activeNode, setActiveNode] = useState<string>()
  const currentNode = activeNode ?? nodes[0]?.node_name ?? ''

  const configQuery = useQuery({
    queryKey: ['network-config', currentNode],
    queryFn: () => networkConfigApi.get(currentNode),
    enabled: currentNode !== '',
  })

  const serverDesired = useMemo(() => normalizeDesired(configQuery.data?.desired), [configQuery.data])
  const status = configQuery.data?.status ?? null
  // 服务端返回本网关默认节点名；缺省时回落首个上报节点（兼容旧版接口）
  const defaultNode = configQuery.data?.default_node?.trim() || nodes[0]?.node_name || ''
  const isNonDefaultNode = Boolean(currentNode && defaultNode && currentNode !== defaultNode)
  const remoteEditable = configQuery.data?.remote_editable === true
  const isReadOnlyRemoteNode = isNonDefaultNode && !remoteEditable
  const canEditCurrentNode = canUpdate && !isReadOnlyRemoteNode
  const hasSuppressedLinkPair = useMemo(
    () => (status?.link_pairs ?? []).some((lp) => lp.state === 'SUPPRESSED'),
    [status],
  )

  // 本地未保存的期望配置修改（仅跟踪当前节点；保存成功或放弃后清空）
  const [edit, setEdit] = useState<{ nodeName: string; desired: NetworkDesiredConfig } | null>(null)
  const desired = edit && edit.nodeName === currentNode ? edit.desired : serverDesired
  const dirty = edit != null && edit.nodeName === currentNode
  const updateDesired = (next: NetworkDesiredConfig) => {
    if (!canEditCurrentNode) return
    setEdit({ nodeName: currentNode, desired: next })
  }

  // 新建网桥表单（bridgeName 为 null 表示未手动输入，展示自动建议名）
  const [bridgeName, setBridgeName] = useState<string | null>(null)
  const [bridgePorts, setBridgePorts] = useState<string[]>([])
  // 新建静态路由表单
  const [routeDst, setRouteDst] = useState('')
  const [routeVia, setRouteVia] = useState('')

  // 行详情抽屉（5 张表共用，支持双击与显式查看按钮）
  const [detailState, setDetailState] = useState<DetailState | null>(null)

  const currentNodeInterfaces = useMemo(() => {
    const node = nodes.find((n) => n.node_name === currentNode)
    return node?.interfaces ?? []
  }, [nodes, currentNode])

  /** 已分配给现有网桥的成员口映射（ifname -> 所属网桥名） */
  const usedBridgePorts = useMemo(() => {
    const map = new Map<string, string>()
    for (const b of desired.bridges) {
      for (const p of b.ports) {
        map.set(p, b.name)
      }
    }
    return map
  }, [desired.bridges])

  /** 可选成员口：该节点在线（present）、非管理口且非镜像口；已加入其他网桥的端口禁用并标注 */
  const portOptions = useMemo(
    () =>
      currentNodeInterfaces
        .filter((it) => it.present && it.role !== 'MANAGEMENT' && it.role !== 'MIRROR')
        .map((it) => {
          const meta = MEDIA_TYPE_META[it.media_type] ?? MEDIA_TYPE_META.UNKNOWN
          const usedBy = usedBridgePorts.get(it.ifname)
          return {
            value: it.ifname,
            label: usedBy
              ? `${it.ifname}（${meta.label} · 已用于 ${usedBy}）`
              : `${it.ifname}（${meta.label}）`,
            disabled: Boolean(usedBy),
          }
        }),
    [currentNodeInterfaces, usedBridgePorts],
  )

  const suggestedBridgeName = suggestBridgeName(desired.bridges)

  /** 点击物理网口面板中可用端口时，快速切换加入/移出下方新建网桥成员口选择 */
  const toggleBridgePort = (ifname: string) => {
    if (!canEditCurrentNode || usedBridgePorts.has(ifname)) return
    setBridgePorts((prev) =>
      prev.includes(ifname) ? prev.filter((p) => p !== ifname) : [...prev, ifname],
    )
  }

  const resetComposerInputs = () => {
    setBridgeName(null)
    setBridgePorts([])
    setRouteDst('')
    setRouteVia('')
  }

  const discardChanges = () => {
    setEdit(null)
    resetComposerInputs()
  }

  const addBridge = () => {
    if (!canEditCurrentNode) return
    const name = (bridgeName ?? suggestedBridgeName).trim()
    if (!BRIDGE_NAME_PATTERN.test(name)) {
      message.error('网桥名称仅允许 br0 ~ br99（如 br0、br1）')
      return
    }
    if (desired.bridges.some((b) => b.name === name)) {
      message.error(`网桥 ${name} 已存在`)
      return
    }
    if (bridgePorts.length < 2) {
      message.error('成员口至少选择 2 个')
      return
    }
    const conflictPort = bridgePorts.find((p) => usedBridgePorts.has(p))
    if (conflictPort) {
      message.error(
        `接口 ${conflictPort} 已分配给网桥 ${usedBridgePorts.get(conflictPort)}，不可重复加入`,
      )
      return
    }
    updateDesired({
      ...desired,
      bridges: [...desired.bridges, { name, ports: [...bridgePorts] }],
    })
    setBridgeName(null)
    setBridgePorts([])
  }

  const removeBridge = (name: string) => {
    if (!canEditCurrentNode) return
    updateDesired({ ...desired, bridges: desired.bridges.filter((b) => b.name !== name) })
  }

  /** 开启/关闭/调整指定网桥的端口联动配置 */
  const setBridgeLinkPair = (name: string, lp: NetworkLinkPairConfig | null) => {
    if (!canEditCurrentNode) return
    updateDesired({
      ...desired,
      bridges: desired.bridges.map((b) => (b.name === name ? { ...b, link_pair: lp } : b)),
    })
  }

  const addRoute = () => {
    if (!canEditCurrentNode) return
    const dst = routeDst.trim()
    const via = routeVia.trim()
    if (!isIPv4CIDR(dst)) {
      message.error('目的网段必须为合法 IPv4 CIDR（仅支持 IPv4，如 10.10.0.0/16）')
      return
    }
    if (!isValidIPv4(via)) {
      message.error('下一跳必须为合法 IPv4 地址（仅支持 IPv4，不支持 IPv6/域名/端口）')
      return
    }
    if (desired.routes.some((r) => r.dst === dst)) {
      message.error(`目的网段 ${dst} 的路由已存在`)
      return
    }
    updateDesired({ ...desired, routes: [...desired.routes, { dst, via }] })
    setRouteDst('')
    setRouteVia('')
  }

  const removeRoute = (dst: string) => {
    if (!canEditCurrentNode) return
    updateDesired({ ...desired, routes: desired.routes.filter((r) => r.dst !== dst) })
  }

  const saveMutation = useMutation({
    mutationFn: () => networkConfigApi.save(desired, currentNode),
    onSuccess: () => {
      message.success(
        isNonDefaultNode && remoteEditable
          ? `网络配置已保存并下发至远端节点「${currentNode}」`
          : '网络配置已保存',
      )
      setEdit(null)
      void queryClient.invalidateQueries({ queryKey: ['network-config'] })
    },
    onError: (e) => {
      message.error(e instanceof ApiError ? e.message : '保存网络配置失败')
    },
  })

  /** 保存前二次确认（高危：保存即下发网关节点执行，错误配置可致流量中断） */
  const confirmSave = () => {
    if (!canEditCurrentNode) return
    const isResetSuppressed = !dirty && hasSuppressedLinkPair
    const targetDesc =
      isNonDefaultNode && remoteEditable
        ? `将通过节点协同代理（hasyncd）下发到远端节点「${currentNode}」立即执行`
        : `下发到节点「${currentNode}」立即执行`
    modal.confirm({
      title: '高风险操作确认',
      content: isResetSuppressed
        ? `当前存在处于抑制态（SUPPRESSED）的端口联动网桥，重新保存将刷新配置时间戳并${targetDesc}（网桥 ${desired.bridges.length} 个、静态路由 ${desired.routes.length} 条、内核三层转发${desired.ip_forward ? '开启' : '关闭'}），以复位端口联动抑制态。确定重新下发吗？`
        : `保存将把当前期望配置（网桥 ${desired.bridges.length} 个、静态路由 ${desired.routes.length} 条、内核三层转发${desired.ip_forward ? '开启' : '关闭'}）${targetDesc}，错误配置可能导致业务流量中断。确定保存吗？`,
      okText: '确认保存',
      cancelText: '取消',
      okButtonProps: { danger: true },
      onOk: () => saveMutation.mutate(),
    })
  }

  /** 有未保存修改时切换节点需确认（确认后丢弃本地修改与表单内容） */
  const switchNode = (key: string) => {
    if (key === currentNode) return
    const doSwitch = () => {
      setEdit(null)
      resetComposerInputs()
      setActiveNode(key)
    }
    if (!dirty) {
      doSwitch()
      return
    }
    modal.confirm({
      title: '放弃未保存的修改？',
      content: '当前节点有未保存的网络配置修改，切换节点将丢弃这些修改。',
      okText: '放弃修改',
      cancelText: '继续编辑',
      okButtonProps: { danger: true },
      onOk: doSwitch,
    })
  }

  const jumpToStatus = () => {
    document
      .getElementById('nc-runtime-status')
      ?.scrollIntoView({ behavior: 'smooth', block: 'start' })
  }

  return (
    <div className="nc-page">
      <CommandHeader
        nodes={nodes}
        currentNode={currentNode}
        defaultNode={defaultNode}
        interfacesLoading={interfacesQuery.isLoading}
        interfacesError={interfacesQuery.isError ? interfacesQuery.error : null}
        refreshLoading={configQuery.isFetching || interfacesQuery.isFetching}
        isNonDefaultNode={isNonDefaultNode}
        remoteEditable={remoteEditable}
        isReadOnlyRemoteNode={isReadOnlyRemoteNode}
        canUpdate={canUpdate}
        canEditCurrentNode={canEditCurrentNode}
        dirty={dirty}
        hasSuppressedLinkPair={hasSuppressedLinkPair}
        saving={saveMutation.isPending}
        onSwitchNode={switchNode}
        onRefresh={() => Promise.all([configQuery.refetch(), interfacesQuery.refetch()])}
        onSave={confirmSave}
        telemetrySlot={
          <TelemetryStrip
            desired={desired}
            status={status}
            isNonDefaultNode={isNonDefaultNode}
            onJumpToStatus={jumpToStatus}
          />
        }
      />

      {configQuery.isError ? (
        <div className="nc-panel" style={{ padding: 16 }}>
          <QueryErrorAlert error={configQuery.error} message="加载网络配置失败" />
        </div>
      ) : (
        <>
          <PortAllocationStrip
            interfaces={currentNodeInterfaces}
            usedBridgePorts={usedBridgePorts}
            selectedPorts={bridgePorts}
            linkPairStatuses={status?.link_pairs}
            canEditCurrentNode={canEditCurrentNode}
            loading={interfacesQuery.isLoading}
            onTogglePort={toggleBridgePort}
          />

          <BridgesPanel
            bridges={desired.bridges}
            bridgeStatuses={status?.bridges}
            interfaces={currentNodeInterfaces}
            loading={configQuery.isLoading}
            canUpdate={canUpdate}
            canEditCurrentNode={canEditCurrentNode}
            bridgeName={bridgeName}
            suggestedBridgeName={suggestedBridgeName}
            bridgePorts={bridgePorts}
            portOptions={portOptions}
            onBridgeNameChange={setBridgeName}
            onBridgePortsChange={setBridgePorts}
            onAddBridge={addBridge}
            onRemoveBridge={removeBridge}
            onSetBridgeLinkPair={setBridgeLinkPair}
            onInspect={(record) => setDetailState({ title: '网桥配置详情', record })}
          />

          <RoutesPanel
            ipForward={desired.ip_forward}
            routes={desired.routes}
            routeStatuses={status?.routes}
            statusReported={status != null}
            loading={configQuery.isLoading}
            canUpdate={canUpdate}
            canEditCurrentNode={canEditCurrentNode}
            routeDst={routeDst}
            routeVia={routeVia}
            onToggleIpForward={(v) => updateDesired({ ...desired, ip_forward: v })}
            onRouteDstChange={setRouteDst}
            onRouteViaChange={setRouteVia}
            onAddRoute={addRoute}
            onRemoveRoute={removeRoute}
            onInspect={(record) => setDetailState({ title: '静态路由详情', record })}
          />

          <ExecutionStatusPanel
            status={status}
            defaultNode={defaultNode}
            isNonDefaultNode={isNonDefaultNode}
            remoteEditable={remoteEditable}
            isReadOnlyRemoteNode={isReadOnlyRemoteNode}
            hasSuppressedLinkPair={hasSuppressedLinkPair}
            onInspectBridgeStatus={(record) =>
              setDetailState({ title: '网桥执行回执详情', record })
            }
            onInspectRouteStatus={(record) =>
              setDetailState({ title: '路由执行回执详情', record })
            }
            onInspectLinkPairStatus={(record) =>
              setDetailState({ title: '端口联动状态详情', record })
            }
          />
        </>
      )}

      <UnsavedChangesDock
        visible={dirty}
        serverDesired={serverDesired}
        desired={desired}
        saving={saveMutation.isPending}
        onDiscard={discardChanges}
        onSave={confirmSave}
      />

      {detailState !== null && (
        <RecordDetailDrawer
          open
          title={detailState.title}
          record={detailState.record as unknown as Record<string, unknown>}
          fieldLabels={DETAIL_FIELD_LABELS}
          valueLabels={DETAIL_VALUE_LABELS}
          onClose={() => setDetailState(null)}
        />
      )}
    </div>
  )
}
