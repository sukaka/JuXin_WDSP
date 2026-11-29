import { useMemo } from 'react'
import { Button, Input, Switch, Table, Tooltip } from 'antd'
import type { ColumnsType } from 'antd/es/table'
import { DeleteOutlined, EyeOutlined, PlusOutlined } from '@ant-design/icons'
import type { NetworkRouteConfig, NetworkRouteStatus } from '../../../types'

export interface RoutesPanelProps {
  ipForward: boolean
  routes: NetworkRouteConfig[]
  routeStatuses?: NetworkRouteStatus[] | null
  statusReported: boolean
  loading: boolean
  canUpdate: boolean
  canEditCurrentNode: boolean
  routeDst: string
  routeVia: string
  onToggleIpForward: (enabled: boolean) => void
  onRouteDstChange: (value: string) => void
  onRouteViaChange: (value: string) => void
  onAddRoute: () => void
  onRemoveRoute: (dst: string) => void
  onInspect: (record: NetworkRouteConfig) => void
}

/** L3 路由牵引面板：顶栏集成内核三层转发特性开关、方向流向静态路由表及无截断 IPv4 内联添加条 */
export default function RoutesPanel({
  ipForward,
  routes,
  routeStatuses,
  statusReported,
  loading,
  canUpdate,
  canEditCurrentNode,
  routeDst,
  routeVia,
  onToggleIpForward,
  onRouteDstChange,
  onRouteViaChange,
  onAddRoute,
  onRemoveRoute,
  onInspect,
}: RoutesPanelProps) {
  const runtimeMap = useMemo(() => {
    const map = new Map<string, NetworkRouteStatus>()
    for (const st of routeStatuses ?? []) map.set(st.dst, st)
    return map
  }, [routeStatuses])

  const columns: ColumnsType<NetworkRouteConfig> = [
    {
      title: '目的网段',
      dataIndex: 'dst',
      width: 240,
      render: (v: string) => <span className="nc-route-code">{v}</span>,
    },
    {
      title: '下一跳',
      dataIndex: 'via',
      width: 240,
      render: (v: string) => (
        <span className="nc-route-via-cell">
          <span className="nc-route-arrow" aria-hidden="true">
            →
          </span>
          <span className="nc-route-code">{v}</span>
        </span>
      ),
    },
    {
      title: '运行同步',
      key: 'sync',
      render: (_, record) => {
        if (!statusReported) {
          return (
            <span className="nc-sync-cell">
              <span className="nc-state-dot nc-state-dot--muted" aria-hidden="true" />
              <span>待上报</span>
            </span>
          )
        }
        const rt = runtimeMap.get(record.dst)
        if (!rt) {
          return (
            <span className="nc-sync-cell">
              <span className="nc-state-dot nc-state-dot--warn" aria-hidden="true" />
              <span>待下发</span>
            </span>
          )
        }
        if (rt.state === 'error') {
          return (
            <span className="nc-sync-cell" style={{ color: 'var(--nc-err-ink)' }}>
              <span className="nc-state-dot nc-state-dot--err" aria-hidden="true" />
              <span>执行异常</span>
            </span>
          )
        }
        if (rt.state === 'ok') {
          return (
            <span className="nc-sync-cell" style={{ color: 'var(--nc-ok-ink)' }}>
              <span className="nc-state-dot nc-state-dot--ok" aria-hidden="true" />
              <span>已同步</span>
            </span>
          )
        }
        return (
          <span className="nc-sync-cell">
            <span className="nc-state-dot nc-state-dot--muted" aria-hidden="true" />
            <span>已忽略</span>
          </span>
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
              aria-label={`查看路由详情-${record.dst}`}
              onClick={() => onInspect(record)}
            />
          </Tooltip>
          <Button
            type="text"
            size="small"
            danger
            icon={<DeleteOutlined />}
            aria-label={`删除路由-${record.dst}`}
            disabled={!canEditCurrentNode}
            onClick={() => onRemoveRoute(record.dst)}
          />
        </div>
      ),
    },
  ]

  return (
    <section className="nc-panel" aria-label="路由牵引配置">
      <div className="nc-panel-head">
        <div className="nc-panel-head-left">
          <div className="nc-panel-title-wrap">
            <span className="nc-kicker">L3 TRAFFIC STEERING</span>
            <h2 className="nc-panel-title">路由牵引</h2>
            <span className="nc-panel-count">{routes.length}</span>
          </div>
          <span className="nc-panel-caption">静态回程路由（仅支持 IPv4），避免三角传输</span>
        </div>

        <div className="nc-panel-head-right">
          <div className={`nc-forward-pill ${ipForward ? 'nc-forward-pill--on' : ''}`}>
            <span
              className={`nc-state-dot ${ipForward ? 'nc-state-dot--ok' : 'nc-state-dot--muted'}`}
              aria-hidden="true"
            />
            <span className="nc-forward-pill-label">内核三层转发</span>
            <Switch
              size="small"
              checked={ipForward}
              disabled={!canEditCurrentNode}
              onChange={onToggleIpForward}
              aria-label="内核三层转发"
            />
          </div>
        </div>
      </div>

      <div className="nc-panel-table">
        <Table<NetworkRouteConfig>
          rowKey="dst"
          size="small"
          loading={loading}
          columns={columns}
          dataSource={routes}
          pagination={false}
          scroll={{ x: 'max-content' }}
          locale={{ emptyText: '尚未配置静态路由' }}
          onRow={(record) => ({
            onDoubleClick: () => onInspect(record),
            style: { cursor: 'pointer' },
          })}
        />
      </div>

      {canUpdate && (
        <div className="nc-composer">
          <div className="nc-composer-field">
            <span className="nc-composer-label">目的网段（IPv4 CIDR）</span>
            <Input
              className="nc-mono-input"
              style={{ width: 230 }}
              placeholder="如 10.10.0.0/16"
              disabled={!canEditCurrentNode}
              value={routeDst}
              onChange={(e) => onRouteDstChange(e.target.value)}
              onPressEnter={onAddRoute}
              aria-label="目的网段"
            />
          </div>

          <div className="nc-composer-field">
            <span className="nc-composer-label">下一跳网关（IPv4）</span>
            <Input
              className="nc-mono-input"
              style={{ width: 200 }}
              placeholder="如 172.30.10.2"
              disabled={!canEditCurrentNode}
              value={routeVia}
              onChange={(e) => onRouteViaChange(e.target.value)}
              onPressEnter={onAddRoute}
              aria-label="下一跳"
            />
          </div>

          <Button
            className="nc-composer-btn"
            icon={<PlusOutlined />}
            disabled={!canEditCurrentNode}
            onClick={onAddRoute}
          >
            添加路由
          </Button>
        </div>
      )}
    </section>
  )
}
