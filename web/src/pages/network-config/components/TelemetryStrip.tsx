import { Badge, Tag } from 'antd'
import { ArrowDownOutlined } from '@ant-design/icons'
import dayjs from 'dayjs'
import type { NetworkConfigStatus, NetworkDesiredConfig } from '../../../types'

export interface TelemetryStripProps {
  desired: NetworkDesiredConfig
  status: NetworkConfigStatus | null
  isNonDefaultNode: boolean
  onJumpToStatus: () => void
}

/**
 * 5 段式控制面遥测轨道：首屏呈现整体运行态、应用时间、网桥/联动异常直达、三层转发、静态路由及透明牵引摘要。
 * 保持文本唯一性契约：整体状态徽标、应用时间、远端汇聚均仅在此权威渲染一次；不输出透明探活关键字。
 */
export default function TelemetryStrip({
  desired,
  status,
  isNonDefaultNode,
  onJumpToStatus,
}: TelemetryStripProps) {
  const linkPairs = status?.link_pairs ?? []
  const suppressedCount = linkPairs.filter((lp) => lp.state === 'SUPPRESSED').length
  const propagatedDownCount = linkPairs.filter((lp) => lp.state === 'PROPAGATED_DOWN').length
  const faultCount = suppressedCount + propagatedDownCount
  const configuredLinkPairCount = desired.bridges.filter((b) => b.link_pair?.enabled).length

  const tp = status?.transparent
  const tpState = tp?.state
  const tpActive = tpState === 'ACTIVE' && tp?.enabled !== false
  const tpDegraded = tpState === 'DEGRADED'

  return (
    <div className="nc-telemetry-rail" role="region" aria-label="节点网络遥测概览">
      {/* Segment 1: Canonical Runtime Health Anchor */}
      <div className="nc-telemetry-seg">
        <div className="nc-telemetry-label">
          <span>运行状态</span>
          {isNonDefaultNode && status != null && <Tag color="blue" style={{ marginInlineEnd: 0 }}>远端汇聚</Tag>}
        </div>
        <div className="nc-telemetry-main">
          {status != null ? (
            <span className="nc-telemetry-badge-row">
              <Badge
                status={status.ok ? 'success' : 'error'}
                text={status.ok ? '整体执行成功' : '整体执行失败'}
              />
            </span>
          ) : (
            <span className="nc-telemetry-badge-row">
              <span className="nc-state-dot nc-state-dot--muted" aria-hidden="true" />
              <span style={{ fontSize: 13, fontWeight: 600, color: 'var(--nc-ink-secondary)' }}>
                待采集
              </span>
            </span>
          )}
        </div>
        <div className="nc-telemetry-sub">
          {status?.applied_at
            ? `应用时间：${dayjs(status.applied_at).format('YYYY-MM-DD HH:mm:ss')}`
            : '等待 netmgrd 状态上报'}
        </div>
      </div>

      {/* Segment 2: L2 Bridges & Above-the-Fold Link-Pair Fault Jump */}
      <div className="nc-telemetry-seg">
        <div className="nc-telemetry-label">二层网桥</div>
        <div className="nc-telemetry-main">
          <span className="nc-telemetry-value">{desired.bridges.length}</span>
          <span className="nc-telemetry-unit">个</span>
          {faultCount > 0 && (
            <button
              type="button"
              className={`nc-telemetry-pill nc-jump-pill ${
                suppressedCount > 0 ? 'nc-telemetry-pill--err' : 'nc-telemetry-pill--warn'
              }`}
              onClick={onJumpToStatus}
              title="跳转查看端口联动异常详情"
            >
              <span
                className={`nc-state-dot ${
                  suppressedCount > 0 ? 'nc-state-dot--err' : 'nc-state-dot--warn'
                }`}
                aria-hidden="true"
              />
              <span>
                {suppressedCount > 0
                  ? `联动抑制 ${suppressedCount}`
                  : `联动异常 ${propagatedDownCount}`}
              </span>
              <ArrowDownOutlined style={{ fontSize: 10 }} aria-hidden="true" />
            </button>
          )}
        </div>
        <div className="nc-telemetry-sub">
          {configuredLinkPairCount > 0
            ? `已启用 ${configuredLinkPairCount} 组端口联动`
            : '透明串接二层桥接'}
        </div>
      </div>

      {/* Segment 3: Kernel L3 IP Forward */}
      <div className="nc-telemetry-seg">
        <div className="nc-telemetry-label">三层转发</div>
        <div className="nc-telemetry-main">
          <span
            className={`nc-state-dot ${
              desired.ip_forward ? 'nc-state-dot--ok' : 'nc-state-dot--muted'
            }`}
            aria-hidden="true"
          />
          <span style={{ fontSize: 13.5, fontWeight: 600 }}>
            {desired.ip_forward ? '期望开启' : '期望关闭'}
          </span>
        </div>
        <div className="nc-telemetry-sub">
          {desired.ip_forward ? '已开启内核路由转发' : '仅二层桥接转发'}
        </div>
      </div>

      {/* Segment 4: Static Routes */}
      <div className="nc-telemetry-seg">
        <div className="nc-telemetry-label">静态路由</div>
        <div className="nc-telemetry-main">
          <span className="nc-telemetry-value">{desired.routes.length}</span>
          <span className="nc-telemetry-unit">条</span>
        </div>
        <div className="nc-telemetry-sub">IPv4 回程策略路由</div>
      </div>

      {/* Segment 5: Transparent Redirect Summary (strictly free of probe keywords) */}
      <div className="nc-telemetry-seg">
        <div className="nc-telemetry-label">透明牵引</div>
        <div className="nc-telemetry-main">
          {tpDegraded ? (
            <button
              type="button"
              className="nc-telemetry-pill nc-telemetry-pill--err nc-jump-pill"
              onClick={onJumpToStatus}
              title="跳转查看透明牵引降级详情"
            >
              <span className="nc-state-dot nc-state-dot--err" aria-hidden="true" />
              <span>牵引降级</span>
              <ArrowDownOutlined style={{ fontSize: 10 }} aria-hidden="true" />
            </button>
          ) : tpActive ? (
            <>
              <span className="nc-state-dot nc-state-dot--ok" aria-hidden="true" />
              <span style={{ fontSize: 13.5, fontWeight: 600, color: 'var(--nc-ok-ink)' }}>
                牵引运行中
              </span>
            </>
          ) : (
            <>
              <span className="nc-state-dot nc-state-dot--muted" aria-hidden="true" />
              <span style={{ fontSize: 13.5, fontWeight: 600, color: 'var(--nc-ink-secondary)' }}>
                牵引待命
              </span>
            </>
          )}
        </div>
        <div className="nc-telemetry-sub">
          {tpDegraded
            ? '已切直通保护，点击查看'
            : tpActive && (tp?.ports?.length ?? 0) > 0
              ? `接管 ${tp?.ports?.length ?? 0} 个业务端口`
              : '未启用透明流量劫持'}
        </div>
      </div>
    </div>
  )
}
