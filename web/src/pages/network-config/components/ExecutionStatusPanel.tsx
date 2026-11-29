import { Alert, Button, Table, Tag, Tooltip, Typography } from 'antd'
import type { ColumnsType } from 'antd/es/table'
import { EyeOutlined } from '@ant-design/icons'
import dayjs from 'dayjs'
import {
  LINK_PAIR_STATE_META,
  STATE_META,
  TRANSPARENT_STATE_META,
} from '../constants'
import type {
  NetworkBridgeStatus,
  NetworkConfigStatus,
  NetworkLinkPairStatus,
  NetworkRouteStatus,
} from '../../../types'

export interface ExecutionStatusPanelProps {
  status: NetworkConfigStatus | null
  defaultNode: string
  isNonDefaultNode: boolean
  remoteEditable: boolean
  isReadOnlyRemoteNode: boolean
  hasSuppressedLinkPair: boolean
  onInspectBridgeStatus: (record: NetworkBridgeStatus) => void
  onInspectRouteStatus: (record: NetworkRouteStatus) => void
  onInspectLinkPairStatus: (record: NetworkLinkPairStatus) => void
}

function stateTag(state: string | undefined) {
  const meta = (state ? STATE_META[state] : undefined) ?? { label: state || '未知' }
  return <Tag color={meta.color} style={{ marginInlineEnd: 0 }}>{meta.label}</Tag>
}

/** 执行信息列：失败时以紧凑红色 Alert 展示原因，保留 .ant-alert-error 结构且零废弃告警 */
function statusMessage(record: { state: string; message?: string }) {
  if (record.state === 'error' && record.message) {
    return (
      <Alert
        className="nc-table-error-alert"
        type="error"
        showIcon
        title={record.message}
      />
    )
  }
  return record.message || '-'
}

/**
 * 运行态执行状态面板（去套娃扁平设计）：
 * - 单一外层面板，内部以发丝线分区（无嵌套 Card）；
 * - 透明串接牵引采用嵌入态遥测带（严格门控 INACTIVE 时不渲染任何探活关键字）；
 * - 网桥与路由执行回执基于 @container 容器查询在宽屏自动双列并排；
 * - 端口联动状态机表全宽展示并附带单行详情按钮。
 */
export default function ExecutionStatusPanel({
  status,
  defaultNode,
  isNonDefaultNode,
  remoteEditable,
  isReadOnlyRemoteNode,
  hasSuppressedLinkPair,
  onInspectBridgeStatus,
  onInspectRouteStatus,
  onInspectLinkPairStatus,
}: ExecutionStatusPanelProps) {
  const bridgeStatusColumns: ColumnsType<NetworkBridgeStatus> = [
    {
      title: '网桥名称',
      dataIndex: 'name',
      width: 82,
      render: (v: string) => <span className="nc-mono" style={{ fontWeight: 600 }}>{v}</span>,
    },
    {
      title: '状态',
      dataIndex: 'state',
      width: 68,
      render: (v: string) => stateTag(v),
    },
    {
      title: '信息',
      dataIndex: 'message',
      render: (_, record) => statusMessage(record),
    },
  ]

  const routeStatusColumns: ColumnsType<NetworkRouteStatus> = [
    {
      title: '目的网段',
      dataIndex: 'dst',
      width: 158,
      render: (v: string) => <span className="nc-route-code">{v}</span>,
    },
    {
      title: '下一跳',
      dataIndex: 'via',
      width: 124,
      render: (v?: string) => (v ? <span className="nc-mono" style={{ whiteSpace: 'nowrap' }}>{v}</span> : '-'),
    },
    {
      title: '状态',
      dataIndex: 'state',
      width: 68,
      render: (v: string) => stateTag(v),
    },
    {
      title: '信息',
      dataIndex: 'message',
      render: (_, record) => statusMessage(record),
    },
  ]

  const linkPairStatusColumns: ColumnsType<NetworkLinkPairStatus> = [
    {
      title: '网桥',
      dataIndex: 'bridge',
      width: 96,
      render: (v: string) => <span className="nc-mono" style={{ fontWeight: 600 }}>{v}</span>,
    },
    {
      title: '联动状态',
      dataIndex: 'state',
      width: 118,
      render: (v: string) => {
        const meta = LINK_PAIR_STATE_META[v] ?? { label: v || '未知' }
        return <Tag color={meta.color} style={{ marginInlineEnd: 0 }}>{meta.label}</Tag>
      },
    },
    {
      title: '故障口 / 配对口',
      key: 'ports',
      width: 156,
      render: (_, record) => (
        <span className="nc-mono">
          {record.down_port
            ? `${record.down_port} / ${record.propagated_port || '-'}`
            : '-'}
        </span>
      ),
    },
    {
      title: '近 1h 联动',
      dataIndex: 'flap_count_hour',
      width: 102,
      render: (v?: number) => <span className="nc-mono">{`${v ?? 0} 次`}</span>,
    },
    {
      title: '最近事件',
      dataIndex: 'last_event_at',
      width: 168,
      render: (v?: string) => (
        <span className="nc-mono">{v ? dayjs(v).format('YYYY-MM-DD HH:mm:ss') : '-'}</span>
      ),
    },
    {
      title: '信息',
      dataIndex: 'message',
      render: (v?: string) => v || '-',
    },
    {
      title: '',
      key: 'inspect',
      width: 48,
      align: 'right',
      render: (_, record) => (
        <div onDoubleClick={(e) => e.stopPropagation()}>
          <Tooltip title="查看详情">
            <Button
              type="text"
              size="small"
              icon={<EyeOutlined />}
              aria-label={`查看联动详情-${record.bridge}`}
              onClick={() => onInspectLinkPairStatus(record)}
            />
          </Tooltip>
        </div>
      ),
    },
  ]

  const tp = status?.transparent
  const showProbeHealth = Boolean(tp && tp.state !== 'INACTIVE' && tp.enabled !== false)
  const tpMeta = tp
    ? (TRANSPARENT_STATE_META[tp.state] ?? { label: tp.state || '未知' })
    : null

  return (
    <section id="nc-runtime-status" className="nc-panel" aria-label="执行状态">
      <div className="nc-panel-head">
        <div className="nc-panel-head-left">
          <div className="nc-panel-title-wrap">
            <span className="nc-kicker">RUNTIME TELEMETRY</span>
            <h2 className="nc-panel-title">执行状态</h2>
          </div>
          {isNonDefaultNode && status != null && (
            <span className="nc-panel-caption">经 hasyncd 协同代理同步回传</span>
          )}
        </div>

        {status != null && (
          <div className="nc-panel-head-right">
            <div className="nc-status-forward-meta">
              <Typography.Text strong style={{ fontSize: 12.5 }}>
                内核三层转发：
              </Typography.Text>
              {stateTag(status.ip_forward ?? 'skipped')}
            </div>
          </div>
        )}
      </div>

      <div className="nc-status-body">
        {status == null ? (
          isReadOnlyRemoteNode ? (
            <Alert
              type="info"
              showIcon
              title="非本网关节点暂不支持通过本地边车卷读取执行状态"
              description={`当前执行状态仅采集本网关节点「${defaultNode}」的本地边车状态文件（network-status.json）；如需远程汇聚状态，请先为该节点配置协同代理（hasyncd）。`}
            />
          ) : isNonDefaultNode && remoteEditable ? (
            <Alert
              type="info"
              showIcon
              title="远端节点尚未上报网络执行状态"
              description="请确认该远端节点的 hasyncd 协同代理与 netmgrd 边车正常运行，遥测周期汇聚后将在此展示。"
            />
          ) : (
            <Alert type="info" showIcon title="节点尚未上报执行状态" />
          )
        ) : (
          <>
            {status.message && (
              <Alert
                className="nc-compact-alert"
                type={status.ok ? 'info' : 'error'}
                showIcon
                title={status.message}
              />
            )}

            {tp && tpMeta && (
              <div
                className={`nc-inset-band ${
                  tp.state === 'DEGRADED' ? 'nc-inset-band--degraded' : ''
                }`}
              >
                <div className="nc-inset-head">
                  <div className="nc-inset-title-row">
                    <h3 className="nc-inset-title">透明串接牵引</h3>
                    <Tag color={tpMeta.color} style={{ marginInlineEnd: 0 }}>
                      {tpMeta.label}
                    </Tag>
                    {showProbeHealth && typeof tp.redirect_active === 'boolean' && (
                      <Tag
                        color={tp.redirect_active ? 'green' : 'default'}
                        style={{ marginInlineEnd: 0 }}
                      >
                        {tp.redirect_active ? 'REDIRECT 已生效' : 'REDIRECT 未生效'}
                      </Tag>
                    )}
                  </div>
                  {tp.updated_at && (
                    <span className="nc-inset-updated">
                      更新时间：{dayjs(tp.updated_at).format('YYYY-MM-DD HH:mm:ss')}
                    </span>
                  )}
                </div>

                {((tp.bridges?.length ?? 0) > 0 ||
                  (tp.ports?.length ?? 0) > 0 ||
                  Boolean(tp.listen_port) ||
                  showProbeHealth) && (
                  <div className="nc-inset-meta-row">
                    {(tp.bridges?.length ?? 0) > 0 && (
                      <span className="nc-mono">网桥：{tp.bridges?.join('、')}</span>
                    )}
                    {(tp.ports?.length ?? 0) > 0 && (
                      <span className="nc-mono">{`牵引端口：${tp.ports?.join(', ')}`}</span>
                    )}
                    {tp.listen_port ? (
                      <span className="nc-mono">{`监听端口：${tp.listen_port}`}</span>
                    ) : null}

                    {showProbeHealth && (
                      <div className="nc-inset-probes">
                        {typeof tp.tproxyd_healthy === 'boolean' && (
                          <Tag color={tp.tproxyd_healthy ? 'green' : 'red'}>
                            tproxyd {tp.tproxyd_healthy ? '正常' : '异常'}
                          </Tag>
                        )}
                        {typeof tp.caddy_healthy === 'boolean' && (
                          <Tag color={tp.caddy_healthy ? 'green' : 'red'}>
                            Caddy {tp.caddy_healthy ? '正常' : '异常'}
                          </Tag>
                        )}
                        {typeof tp.bridge_nf_ready === 'boolean' && (
                          <Tag color={tp.bridge_nf_ready ? 'green' : 'red'}>
                            br_netfilter {tp.bridge_nf_ready ? '就绪' : '未就绪'}
                          </Tag>
                        )}
                      </div>
                    )}
                  </div>
                )}

                {tp.message &&
                  (tp.state === 'DEGRADED' ? (
                    <Alert
                      className="nc-compact-alert"
                      type="error"
                      showIcon
                      title={tp.message}
                    />
                  ) : (
                    <Typography.Text type="secondary" style={{ fontSize: 12.5 }}>
                      {tp.message}
                    </Typography.Text>
                  ))}
              </div>
            )}

            <div className="nc-receipts-container">
              <div className="nc-receipts-grid">
                <div className="nc-subband">
                  <div className="nc-subband-head">
                    <span className="nc-subband-title">
                      <span>网桥执行回执</span>
                      <span className="nc-panel-count">{status.bridges?.length ?? 0}</span>
                    </span>
                  </div>
                  <div className="nc-subband-table">
                    <Table<NetworkBridgeStatus>
                      rowKey="name"
                      size="small"
                      tableLayout="fixed"
                      columns={bridgeStatusColumns}
                      dataSource={status.bridges ?? []}
                      pagination={false}
                      locale={{ emptyText: '无网桥执行记录' }}
                      onRow={(record) => ({
                        onDoubleClick: () => onInspectBridgeStatus(record),
                        style: { cursor: 'pointer' },
                      })}
                    />
                  </div>
                </div>

                <div className="nc-subband">
                  <div className="nc-subband-head">
                    <span className="nc-subband-title">
                      <span>静态路由执行回执</span>
                      <span className="nc-panel-count">{status.routes?.length ?? 0}</span>
                    </span>
                  </div>
                  <div className="nc-subband-table">
                    <Table<NetworkRouteStatus>
                      rowKey="dst"
                      size="small"
                      tableLayout="fixed"
                      columns={routeStatusColumns}
                      dataSource={status.routes ?? []}
                      pagination={false}
                      locale={{ emptyText: '无路由执行记录' }}
                      onRow={(record) => ({
                        onDoubleClick: () => onInspectRouteStatus(record),
                        style: { cursor: 'pointer' },
                      })}
                    />
                  </div>
                </div>
              </div>
            </div>

            {(status.link_pairs?.length ?? 0) > 0 && (
              <div className="nc-subband nc-subband--divided">
                <div className="nc-subband-head">
                  <span className="nc-subband-title">
                    <span>端口联动</span>
                    <span className="nc-panel-count">{status.link_pairs?.length ?? 0}</span>
                  </span>
                </div>
                {hasSuppressedLinkPair && (
                  <Alert
                    className="nc-compact-alert"
                    type="warning"
                    showIcon
                    title="存在处于抑制态（SUPPRESSED）的端口联动网桥"
                    description="可点击上方「重新下发 / 复位抑制」或「保存配置」刷新配置时间戳以复位抑制态。"
                  />
                )}
                <div className="nc-subband-table">
                  <Table<NetworkLinkPairStatus>
                    rowKey="bridge"
                    size="small"
                    columns={linkPairStatusColumns}
                    dataSource={status.link_pairs ?? []}
                    pagination={false}
                    scroll={{ x: 'max-content' }}
                    onRow={(record) => ({
                      onDoubleClick: () => onInspectLinkPairStatus(record),
                      style: { cursor: 'pointer' },
                    })}
                  />
                </div>
              </div>
            )}
          </>
        )}
      </div>
    </section>
  )
}
