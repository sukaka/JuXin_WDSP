import { useMemo } from 'react'
import { Tooltip } from 'antd'
import { CheckOutlined, LockOutlined } from '@ant-design/icons'
import { formatLinkSpeed, MEDIA_TYPE_META, PORT_ROLE_LABEL } from '../constants'
import type { NetworkLinkPairStatus, NodeInterfaceItem } from '../../../types'

export interface PortAllocationStripProps {
  interfaces: NodeInterfaceItem[]
  usedBridgePorts: Map<string, string>
  selectedPorts: string[]
  linkPairStatuses?: NetworkLinkPairStatus[] | null
  canEditCurrentNode: boolean
  loading?: boolean
  onTogglePort: (ifname: string) => void
}

/**
 * 物理网口面板（Hardware Switch Faceplate）：
 * - 实时呈现节点物理口链路 LED、介质、速率、归属网桥或锁定用途（管理口/镜像口）；
 * - 可编辑态下点击「可用」物理口可直接勾选/取消加入下方「新建网桥」成员口选择；
 * - 严格保持文本组合格式（`eth1 · 电口`、`已入 br0`），避免与网桥表格内的精确文本断言碰撞。
 */
export default function PortAllocationStrip({
  interfaces,
  usedBridgePorts,
  selectedPorts,
  linkPairStatuses,
  canEditCurrentNode,
  loading = false,
  onTogglePort,
}: PortAllocationStripProps) {
  const sortedInterfaces = useMemo(
    () =>
      [...interfaces].sort((a, b) =>
        a.sort_order !== b.sort_order
          ? a.sort_order - b.sort_order
          : a.ifname.localeCompare(b.ifname),
      ),
    [interfaces],
  )

  const selectedSet = useMemo(() => new Set(selectedPorts), [selectedPorts])

  const faultPortMap = useMemo(() => {
    const map = new Map<string, { role: 'down' | 'propagated'; state: string }>()
    for (const lp of linkPairStatuses ?? []) {
      if (lp.state === 'PROPAGATED_DOWN' || lp.state === 'SUPPRESSED') {
        if (lp.down_port) map.set(lp.down_port, { role: 'down', state: lp.state })
        if (lp.propagated_port) map.set(lp.propagated_port, { role: 'propagated', state: lp.state })
      }
    }
    return map
  }, [linkPairStatuses])

  const availableCount = useMemo(
    () =>
      sortedInterfaces.filter(
        (it) =>
          it.present &&
          it.role !== 'MANAGEMENT' &&
          it.role !== 'MIRROR' &&
          !usedBridgePorts.has(it.ifname),
      ).length,
    [sortedInterfaces, usedBridgePorts],
  )

  if (!loading && sortedInterfaces.length === 0) {
    return null
  }

  return (
    <section className="nc-faceplate" aria-label="物理网口面板">
      <div className="nc-faceplate-head">
        <div className="nc-faceplate-title-group">
          <span className="nc-kicker">PHYSICAL INTERFACES</span>
          <span className="nc-faceplate-title">物理网口面板</span>
          <span className="nc-faceplate-ratio">
            {availableCount} 可用 / {sortedInterfaces.length} 口
          </span>
        </div>

        <div className="nc-faceplate-legend">
          {canEditCurrentNode && availableCount > 0 && (
            <span className="nc-faceplate-hint">点击可用口可快速勾选至新建网桥</span>
          )}
          <span className="nc-legend-item">
            <span className="nc-state-dot nc-state-dot--ok" aria-hidden="true" />
            <span>在线</span>
          </span>
          <span className="nc-legend-item">
            <span className="nc-state-dot nc-state-dot--accent" aria-hidden="true" />
            <span>已入桥</span>
          </span>
          <span className="nc-legend-item">
            <span className="nc-state-dot nc-state-dot--err" aria-hidden="true" />
            <span>联动告警</span>
          </span>
          <span className="nc-legend-item">
            <span className="nc-state-dot nc-state-dot--muted" aria-hidden="true" />
            <span>离线/断开</span>
          </span>
        </div>
      </div>

      <div className="nc-port-grid">
        {sortedInterfaces.map((it) => {
          const mediaMeta = MEDIA_TYPE_META[it.media_type] ?? MEDIA_TYPE_META.UNKNOWN
          const usedBy = usedBridgePorts.get(it.ifname)
          const isMgmt = it.role === 'MANAGEMENT'
          const isMirror = it.role === 'MIRROR'
          const isLocked = isMgmt || isMirror
          const isOffline = !it.present
          const isSelected = selectedSet.has(it.ifname)
          const isSelectable = canEditCurrentNode && !isOffline && !isLocked && !usedBy
          const faultInfo = faultPortMap.get(it.ifname)
          const isUp = it.present && (it.operstate ?? '').toLowerCase() === 'up'
          const speedLabel = formatLinkSpeed(it.link_speed, it.operstate, it.present)

          const ledClass = faultInfo
            ? faultInfo.state === 'SUPPRESSED' || faultInfo.role === 'down'
              ? 'nc-state-dot--err'
              : 'nc-state-dot--warn'
            : isUp
              ? 'nc-state-dot--ok'
              : 'nc-state-dot--muted'

          const tileStateClass = isSelected
            ? 'nc-port-tile--selected'
            : faultInfo
              ? 'nc-port-tile--fault'
              : isOffline
                ? 'nc-port-tile--offline'
                : isLocked
                  ? 'nc-port-tile--locked'
                  : usedBy
                    ? 'nc-port-tile--assigned'
                    : ''

          const tooltipLines = [
            `${it.ifname}（${mediaMeta.label} · ${speedLabel}）`,
            it.mac ? `MAC: ${it.mac}` : null,
            it.driver ? `驱动: ${it.driver}${it.pci_path ? ` (${it.pci_path})` : ''}` : null,
            it.role ? `用途: ${PORT_ROLE_LABEL[it.role] ?? it.role}` : null,
            it.ip_addresses && it.ip_addresses.length > 0
              ? `地址: ${it.ip_addresses.join(', ')}`
              : null,
            usedBy ? `当前归属: ${usedBy}` : null,
            faultInfo
              ? faultInfo.role === 'down'
                ? '联动告警: 本口链路故障'
                : '联动告警: 配对口已联动断开'
              : null,
            isSelectable ? (isSelected ? '点击取消勾选' : '点击勾选为新建网桥成员口') : null,
          ].filter(Boolean)

          const inner = (
            <>
              <div className="nc-port-tile-top">
                <span className="nc-port-identity">
                  <span className={`nc-state-dot ${ledClass}`} aria-hidden="true" />
                  <span className="nc-port-name">{`${it.ifname} · ${speedLabel}`}</span>
                </span>
              </div>

              <div className="nc-port-tile-bottom">
                {isOffline ? (
                  <span className="nc-port-badge nc-port-badge--offline">已离线</span>
                ) : isMgmt ? (
                  <span className="nc-port-badge nc-port-badge--locked">
                    <LockOutlined style={{ fontSize: 10 }} aria-hidden="true" />
                    <span>管理口</span>
                  </span>
                ) : isMirror ? (
                  <span className="nc-port-badge nc-port-badge--locked">
                    <LockOutlined style={{ fontSize: 10 }} aria-hidden="true" />
                    <span>镜像口</span>
                  </span>
                ) : usedBy ? (
                  <span
                    className={`nc-port-badge ${
                      faultInfo ? 'nc-port-badge--fault' : 'nc-port-badge--bridge'
                    }`}
                  >
                    {`已入 ${usedBy}`}
                  </span>
                ) : isSelected ? (
                  <span className="nc-port-badge nc-port-badge--selected">
                    <CheckOutlined style={{ fontSize: 10 }} aria-hidden="true" />
                    <span>待入桥</span>
                  </span>
                ) : (
                  <span className="nc-port-badge nc-port-badge--available">可用</span>
                )}
                <span className="nc-port-media-tag">
                  <span
                    className={`nc-port-media-dot nc-port-media-dot--${mediaMeta.tone}`}
                    aria-hidden="true"
                  />
                  <span>{mediaMeta.label}</span>
                </span>
              </div>
            </>
          )

          return (
            <Tooltip
              key={it.ifname}
              title={
                <div style={{ fontSize: 12, lineHeight: 1.5 }}>
                  {tooltipLines.map((line) => (
                    <div key={line}>{line}</div>
                  ))}
                </div>
              }
            >
              {isSelectable ? (
                <button
                  type="button"
                  className={`nc-port-tile nc-port-tile--interactive ${tileStateClass}`}
                  aria-pressed={isSelected}
                  aria-label={`选择网口-${it.ifname}`}
                  onClick={() => onTogglePort(it.ifname)}
                >
                  {inner}
                </button>
              ) : (
                <div className={`nc-port-tile ${tileStateClass}`} data-port={it.ifname}>
                  {inner}
                </div>
              )}
            </Tooltip>
          )
        })}
      </div>
    </section>
  )
}
