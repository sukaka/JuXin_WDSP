import { Fragment, useMemo } from 'react'
import { Button, Input, InputNumber, Popover, Select, Switch, Table, Tooltip, Typography } from 'antd'
import type { ColumnsType } from 'antd/es/table'
import {
  DeleteOutlined,
  EyeOutlined,
  PlusOutlined,
  QuestionCircleOutlined,
  SettingOutlined,
} from '@ant-design/icons'
import { DEFAULT_LINK_PAIR, formatLinkSpeed, MEDIA_TYPE_META } from '../constants'
import type {
  NetworkBridgeConfig,
  NetworkBridgeStatus,
  NetworkLinkPairConfig,
  NodeInterfaceItem,
} from '../../../types'

export interface PortSelectOption {
  value: string
  label: string
  disabled: boolean
}

export interface BridgesPanelProps {
  bridges: NetworkBridgeConfig[]
  bridgeStatuses?: NetworkBridgeStatus[] | null
  interfaces: NodeInterfaceItem[]
  loading: boolean
  canUpdate: boolean
  canEditCurrentNode: boolean
  bridgeName: string | null
  suggestedBridgeName: string
  bridgePorts: string[]
  portOptions: PortSelectOption[]
  onBridgeNameChange: (value: string) => void
  onBridgePortsChange: (ports: string[]) => void
  onAddBridge: () => void
  onRemoveBridge: (name: string) => void
  onSetBridgeLinkPair: (name: string, lp: NetworkLinkPairConfig | null) => void
  onInspect: (record: NetworkBridgeConfig) => void
}

const BRIDGE_RULES_POPOVER = (
  <div className="nc-popover-rules">
    <div>网桥用于透明串接等二层部署模式，遵循以下约束：</div>
    <ul>
      <li>桥名仅允许 br0 ~ br99，成员口至少 2 个且不可跨桥复用。</li>
      <li>仅可选该节点在线、未分配为管理口或镜像口的物理网口。</li>
      <li>
        开启端口联动（需恰好 2 个成员口）后，任一成员口链路故障将联动断开配对口引导上游切路，故障恢复后自动复通；频率超限将进入抑制态。
      </li>
    </ul>
  </div>
)

/** L2 网桥配置面板：支持硬件富语义成员口芯片、双口联动耦合箭头、联动参数 Popover 与内联新建条 */
export default function BridgesPanel({
  bridges,
  bridgeStatuses,
  interfaces,
  loading,
  canUpdate,
  canEditCurrentNode,
  bridgeName,
  suggestedBridgeName,
  bridgePorts,
  portOptions,
  onBridgeNameChange,
  onBridgePortsChange,
  onAddBridge,
  onRemoveBridge,
  onSetBridgeLinkPair,
  onInspect,
}: BridgesPanelProps) {
  const interfaceMap = useMemo(() => {
    const map = new Map<string, NodeInterfaceItem>()
    for (const it of interfaces) map.set(it.ifname, it)
    return map
  }, [interfaces])

  const runtimeMap = useMemo(() => {
    const map = new Map<string, NetworkBridgeStatus>()
    for (const st of bridgeStatuses ?? []) map.set(st.name, st)
    return map
  }, [bridgeStatuses])

  const columns: ColumnsType<NetworkBridgeConfig> = [
    {
      title: '网桥名称',
      dataIndex: 'name',
      width: 148,
      render: (v: string) => {
        const rt = runtimeMap.get(v)
        const dotClass =
          rt?.state === 'ok'
            ? 'nc-state-dot--ok'
            : rt?.state === 'error'
              ? 'nc-state-dot--err'
              : 'nc-state-dot--muted'
        const tip =
          rt?.state === 'ok'
            ? '运行态已生效'
            : rt?.state === 'error'
              ? '运行态执行异常（详见下方执行状态）'
              : '待下发同步或尚未上报'
        return (
          <span className="nc-bridge-cell">
            <Tooltip title={tip}>
              <span className={`nc-state-dot ${dotClass}`} aria-hidden="true" />
            </Tooltip>
            <span className="nc-bridge-name">{v}</span>
          </span>
        )
      },
    },
    {
      title: '成员口',
      dataIndex: 'ports',
      render: (ports: string[], record) => {
        const isLinkedPair = record.link_pair?.enabled === true && ports.length === 2
        return (
          <div className="nc-port-flow">
            {ports.map((p, idx) => {
              const nic = interfaceMap.get(p)
              const mediaMeta = nic
                ? (MEDIA_TYPE_META[nic.media_type] ?? MEDIA_TYPE_META.UNKNOWN)
                : null
              const speed = nic
                ? formatLinkSpeed(nic.link_speed, nic.operstate, nic.present)
                : null
              const isUp = nic ? nic.present && (nic.operstate ?? '').toLowerCase() === 'up' : true
              return (
                <Fragment key={p}>
                  {idx === 1 && isLinkedPair && (
                    <span
                      className="nc-pair-arrow"
                      title="已开启双口端口联动"
                      aria-hidden="true"
                    >
                      ⇄
                    </span>
                  )}
                  <span
                    className={`nc-port-chip ${
                      mediaMeta ? `nc-port-chip--${mediaMeta.tone}` : ''
                    }`}
                  >
                    <span
                      className={`nc-state-dot ${isUp ? 'nc-state-dot--ok' : 'nc-state-dot--muted'}`}
                      aria-hidden="true"
                    />
                    <span className="nc-port-chip-name">{p}</span>
                    {mediaMeta && (
                      <span className="nc-port-chip-meta">
                        {speed ? `${mediaMeta.label} ${speed}` : mediaMeta.label}
                      </span>
                    )}
                  </span>
                </Fragment>
              )
            })}
          </div>
        )
      },
    },
    {
      title: '端口联动',
      key: 'link_pair',
      width: 316,
      render: (_, record) => {
        const lp = record.link_pair
        const enabled = lp?.enabled === true
        const updateParam = (patch: Partial<NetworkLinkPairConfig>) => {
          if (lp) onSetBridgeLinkPair(record.name, { ...lp, ...patch })
        }
        return (
          <div
            className="nc-linkpair-cell"
            onDoubleClick={(e) => e.stopPropagation()}
          >
            <Switch
              size="small"
              checked={enabled}
              disabled={!canEditCurrentNode || (!enabled && record.ports.length !== 2)}
              onChange={(v) =>
                onSetBridgeLinkPair(record.name, v ? { ...DEFAULT_LINK_PAIR } : null)
              }
              aria-label={`端口联动-${record.name}`}
            />
            {enabled && lp ? (
              <Popover
                trigger="click"
                title="联动参数"
                content={
                  <div className="nc-popover-grid">
                    <div className="nc-popover-row">
                      <div className="nc-popover-field-meta">
                        <span className="nc-popover-field-label">故障判定（ms）</span>
                        <span className="nc-popover-field-hint">范围 200–10000 ms</span>
                      </div>
                      <InputNumber
                        size="small"
                        min={200}
                        max={10000}
                        step={100}
                        disabled={!canEditCurrentNode}
                        value={lp.hold_down_ms}
                        onChange={(v) => updateParam({ hold_down_ms: v ?? 1000 })}
                        style={{ width: '100%' }}
                        aria-label={`故障判定-${record.name}`}
                      />
                    </div>
                    <div className="nc-popover-row">
                      <div className="nc-popover-field-meta">
                        <span className="nc-popover-field-label">恢复判定（ms）</span>
                        <span className="nc-popover-field-hint">范围 1000–60000 ms</span>
                      </div>
                      <InputNumber
                        size="small"
                        min={1000}
                        max={60000}
                        step={500}
                        disabled={!canEditCurrentNode}
                        value={lp.hold_up_ms}
                        onChange={(v) => updateParam({ hold_up_ms: v ?? 5000 })}
                        style={{ width: '100%' }}
                        aria-label={`恢复判定-${record.name}`}
                      />
                    </div>
                    <div className="nc-popover-row">
                      <div className="nc-popover-field-meta">
                        <span className="nc-popover-field-label">每小时联动上限</span>
                        <span className="nc-popover-field-hint">范围 1–200 次/h</span>
                      </div>
                      <InputNumber
                        size="small"
                        min={1}
                        max={200}
                        disabled={!canEditCurrentNode}
                        value={lp.max_flaps_per_hour}
                        onChange={(v) => updateParam({ max_flaps_per_hour: v ?? 20 })}
                        style={{ width: '100%' }}
                        aria-label={`每小时联动上限-${record.name}`}
                      />
                    </div>
                  </div>
                }
              >
                <Button
                  size="small"
                  className="nc-linkpair-param-btn"
                  icon={<SettingOutlined />}
                >
                  {`${lp.hold_down_ms}ms / ${lp.hold_up_ms}ms / ${lp.max_flaps_per_hour}次/h`}
                </Button>
              </Popover>
            ) : (
              !enabled &&
              record.ports.length !== 2 && (
                <Typography.Text type="secondary" style={{ fontSize: 12 }}>
                  需恰好 2 个成员口
                </Typography.Text>
              )
            )}
          </div>
        )
      },
    },
    {
      title: '操作',
      key: 'action',
      width: 92,
      align: 'right',
      render: (_, record) => (
        <div
          className="nc-row-actions"
          onDoubleClick={(e) => e.stopPropagation()}
        >
          <Tooltip title="查看详情">
            <Button
              type="text"
              size="small"
              icon={<EyeOutlined />}
              aria-label={`查看网桥详情-${record.name}`}
              onClick={() => onInspect(record)}
            />
          </Tooltip>
          <Button
            type="text"
            size="small"
            danger
            icon={<DeleteOutlined />}
            aria-label={`删除网桥-${record.name}`}
            disabled={!canEditCurrentNode}
            onClick={() => onRemoveBridge(record.name)}
          />
        </div>
      ),
    },
  ]

  return (
    <section className="nc-panel" aria-label="网桥配置">
      <div className="nc-panel-head">
        <div className="nc-panel-head-left">
          <div className="nc-panel-title-wrap">
            <span className="nc-kicker">L2 BRIDGE FABRIC</span>
            <h2 className="nc-panel-title">网桥</h2>
            <span className="nc-panel-count">{bridges.length}</span>
          </div>
          <span className="nc-panel-caption">透明串接二层桥接与双口故障联动（br0 ~ br99）</span>
        </div>

        <div className="nc-panel-head-right">
          <Popover
            trigger={['hover', 'click']}
            placement="bottomRight"
            title="网桥与端口联动说明"
            content={BRIDGE_RULES_POPOVER}
          >
            <Button
              type="text"
              size="small"
              className="nc-help-trigger"
              icon={<QuestionCircleOutlined />}
            >
              规则说明
            </Button>
          </Popover>
        </div>
      </div>

      <div className="nc-panel-table">
        <Table<NetworkBridgeConfig>
          rowKey="name"
          size="small"
          loading={loading}
          columns={columns}
          dataSource={bridges}
          pagination={false}
          scroll={{ x: 'max-content' }}
          locale={{ emptyText: '尚未配置网桥' }}
          onRow={(record) => ({
            onDoubleClick: () => onInspect(record),
            style: { cursor: 'pointer' },
          })}
        />
      </div>

      {canUpdate && (
        <div className="nc-composer">
          <div className="nc-composer-field">
            <span className="nc-composer-label">网桥名称</span>
            <Input
              className="nc-mono-input"
              style={{ width: 124 }}
              value={bridgeName ?? suggestedBridgeName}
              disabled={!canEditCurrentNode}
              onChange={(e) => onBridgeNameChange(e.target.value)}
              onPressEnter={onAddBridge}
              aria-label="网桥名称"
            />
          </div>

          <div className="nc-composer-field nc-composer-field--grow">
            <span className="nc-composer-label">成员口（至少 2 个可用业务口）</span>
            <Select
              mode="multiple"
              style={{ width: '100%' }}
              placeholder="选择至少 2 个可用业务口，或直接点击上方网口面板"
              disabled={!canEditCurrentNode}
              value={bridgePorts}
              options={portOptions}
              onChange={(values: string[]) => onBridgePortsChange(values)}
              aria-label="成员口"
            />
          </div>

          <Button
            className="nc-composer-btn"
            icon={<PlusOutlined />}
            disabled={!canEditCurrentNode}
            onClick={onAddBridge}
          >
            新建网桥
          </Button>
        </div>
      )}
    </section>
  )
}
