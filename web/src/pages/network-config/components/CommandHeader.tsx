import type { ReactNode } from 'react'
import { Alert, Button, Popover, Select } from 'antd'
import {
  ReloadOutlined,
  SaveOutlined,
  WarningOutlined,
} from '@ant-design/icons'
import QueryErrorAlert from '../../../components/QueryErrorAlert'
import TableRefreshControl from '../../../components/TableRefreshControl'
import type { NodeInterfacesNode } from '../../../types'

export interface CommandHeaderProps {
  nodes: NodeInterfacesNode[]
  currentNode: string
  defaultNode: string
  interfacesLoading: boolean
  interfacesError: unknown
  refreshLoading: boolean
  isNonDefaultNode: boolean
  remoteEditable: boolean
  isReadOnlyRemoteNode: boolean
  canUpdate: boolean
  canEditCurrentNode: boolean
  dirty: boolean
  hasSuppressedLinkPair: boolean
  saving: boolean
  onSwitchNode: (nodeName: string) => void
  onRefresh: () => Promise<unknown>
  onSave: () => void
  telemetrySlot: ReactNode
}

const SAFETY_POPOVER_CONTENT = (
  <div className="nc-popover-rules">
    <div>网桥与路由牵引配置保存后将立即下发到目标网关节点执行，错误配置可能导致业务流量中断。</div>
    <ul>
      <li>提交前请核对成员口映射、端口联动阈值与 IPv4 回程路由。</li>
      <li>远端协同节点将通过 hasyncd 推送配置并自动回传执行回执。</li>
    </ul>
  </div>
)

/** 顶部控制面指令栏：页面标识、紧凑高危安全胶囊、节点切换、刷新与下发入口 + 遥测轨道 + 条件上下文告警 */
export default function CommandHeader({
  nodes,
  currentNode,
  defaultNode,
  interfacesLoading,
  interfacesError,
  refreshLoading,
  isNonDefaultNode,
  remoteEditable,
  isReadOnlyRemoteNode,
  canUpdate,
  canEditCurrentNode,
  dirty,
  hasSuppressedLinkPair,
  saving,
  onSwitchNode,
  onRefresh,
  onSave,
  telemetrySlot,
}: CommandHeaderProps) {
  const modePill = isReadOnlyRemoteNode
    ? { label: '只读模式', cls: 'nc-mode-pill--readonly' }
    : isNonDefaultNode && remoteEditable
      ? { label: '远端协同', cls: 'nc-mode-pill--remote' }
      : { label: '本机节点', cls: 'nc-mode-pill--local' }

  return (
    <>
      <header className="nc-header-shell">
        <div className="nc-command-bar">
          <div className="nc-command-left">
            <h1 className="nc-page-title">网络配置</h1>
            <Popover
              trigger={['hover', 'click']}
              placement="bottomLeft"
              title="网络配置属高危操作"
              content={SAFETY_POPOVER_CONTENT}
            >
              <button
                type="button"
                className="nc-safety-pill"
                aria-label="网络配置高危提示说明"
              >
                <WarningOutlined aria-hidden="true" />
                <span>高危下发 · 保存立即生效</span>
              </button>
            </Popover>
          </div>

          <div className="nc-command-right">
            <div className="nc-node-group">
              <span className="nc-node-label">节点</span>
              <Select
                className="nc-node-select"
                placeholder="选择节点"
                loading={interfacesLoading}
                value={currentNode || undefined}
                options={nodes.map((n) => ({ value: n.node_name, label: n.node_name }))}
                onChange={onSwitchNode}
                aria-label="节点"
              />
              {currentNode && (
                <span className={`nc-mode-pill ${modePill.cls}`}>{modePill.label}</span>
              )}
            </div>

            <span className="nc-vdivider" aria-hidden="true" />

            <TableRefreshControl
              storageKey="network-config"
              loading={refreshLoading}
              onRefresh={onRefresh}
            />

            {canEditCurrentNode && hasSuppressedLinkPair && !dirty && (
              <Button
                icon={<ReloadOutlined />}
                loading={saving}
                onClick={onSave}
              >
                重新下发 / 复位抑制
              </Button>
            )}

            {canUpdate && (
              <Button
                type="primary"
                icon={<SaveOutlined />}
                disabled={!canEditCurrentNode || (!dirty && !hasSuppressedLinkPair)}
                loading={saving}
                onClick={onSave}
              >
                保存配置
              </Button>
            )}
          </div>
        </div>

        {telemetrySlot}
      </header>

      {(isReadOnlyRemoteNode || (isNonDefaultNode && remoteEditable) || Boolean(interfacesError)) && (
        <div className="nc-context-banners">
          {isReadOnlyRemoteNode && (
            <Alert
              type="info"
              showIcon
              title={`当前节点「${currentNode}」仅支持只读查看`}
              description={`该远端节点尚未配置或启用节点协同代理（hasyncd），暂不支持远程编辑下发；请先在节点管理页配置协同代理地址并启用同步，或切换回本网关节点「${defaultNode}」。`}
              action={
                nodes.some((n) => n.node_name === defaultNode) ? (
                  <Button size="small" type="link" onClick={() => onSwitchNode(defaultNode)}>
                    切换到本网关节点
                  </Button>
                ) : undefined
              }
            />
          )}
          {isNonDefaultNode && remoteEditable && (
            <Alert
              type="info"
              showIcon
              title={`正在编辑远端节点「${currentNode}」的网络配置`}
              description="该节点已启用节点协同代理（hasyncd），保存后将自动推送 network.json 至远端节点生效，并在此页汇聚展示其执行状态与端口联动明细。"
            />
          )}
          {Boolean(interfacesError) && (
            <QueryErrorAlert error={interfacesError} message="加载网口清单失败" />
          )}
        </div>
      )}
    </>
  )
}
