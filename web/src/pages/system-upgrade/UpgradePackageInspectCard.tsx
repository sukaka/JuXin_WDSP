import { Alert, Card, Descriptions, Space, Tag, Typography } from 'antd'
import { formatBytes } from '../../utils/format'
import type { UpgradeExecutorCapabilities, UpgradePackageItem } from '../../types'
import {
  buildCliFullUpgradeCommand,
  CLI_INSTALL_EXECUTOR_COMMAND,
  formatPackageVersionPath,
  parseUpgradeManifestMeta,
} from './upgradeManifest'

export interface UpgradePackageInspectCardProps {
  pkg: UpgradePackageItem
  capabilities?: UpgradeExecutorCapabilities | null
  hasClusterNodes: boolean
}

/**
 * 升级包类型识别与风险披露卡片：
 * - 清晰区分「应用增量升级（upgrade/runtime-patch）」与「全量编排升级（update-full）」；
 * - 对 update-full 完整披露 Compose 编排、持久化卷迁移、宿主 hostctl / 执行器自更新、预计耗时及管理面/转发面重建影响；
 * - 若宿主机执行器版本过旧（supports_update_full === false）或处于 HA 集群（一期单节点），在预检前即展示引导横幅与可复制 CLI 命令。
 */
export default function UpgradePackageInspectCard({
  pkg,
  capabilities,
  hasClusterNodes,
}: UpgradePackageInspectCardProps) {
  const meta = parseUpgradeManifestMeta(pkg.manifest, pkg.package_type)
  const isFull = meta.packageType === 'update-full'
  const versionPath = formatPackageVersionPath(pkg.version_from, pkg.version_to)

  if (!isFull) {
    if (meta.components.length === 0) {
      return (
        <Space wrap size={6} data-testid="upgrade-package-inspect-card">
          <Tag color="blue">应用增量升级</Tag>
          <Typography.Text type="secondary">
            版本路径：{versionPath}（{formatBytes(pkg.file_size)}）
          </Typography.Text>
        </Space>
      )
    }
    return (
      <Space wrap size={6} data-testid="upgrade-package-inspect-card">
        <Tag color="blue">应用增量升级</Tag>
        <Typography.Text type="secondary">
          精确差量路径：{pkg.version_from} → {pkg.version_to}
        </Typography.Text>
        {meta.hasLayerDelta && <Tag color="cyan">镜像层差量</Tag>}
        {meta.components.map((comp) => (
          <Tag key={comp}>{comp}</Tag>
        ))}
      </Space>
    )
  }

  const cliFullCmd = buildCliFullUpgradeCommand(pkg.file_name)
  const requiredProtocol = meta.minExecutorProtocol ?? 2
  const executorTooOld =
    capabilities != null &&
    (!capabilities.supports_update_full ||
      (typeof capabilities.protocol_version === 'number' &&
        capabilities.protocol_version < requiredProtocol))

  return (
    <Card
      size="small"
      data-testid="upgrade-package-inspect-card"
      style={{ borderColor: '#ffbb96', background: '#fff9f5' }}
      title={
        <Space size={8} wrap>
          <Tag color="volcano" style={{ marginInlineEnd: 0 }}>
            全量编排升级（update-full）
          </Tag>
          {meta.hasLayerDelta ? (
            <Tag color="geekblue" style={{ marginInlineEnd: 0 }}>
              全量层差量
            </Tag>
          ) : (
            <Tag style={{ marginInlineEnd: 0 }}>完整离线镜像</Tag>
          )}
          <Typography.Text strong>{versionPath}</Typography.Text>
        </Space>
      }
    >
      <Space orientation="vertical" size={12} style={{ width: '100%' }}>
        <Alert
          type="warning"
          showIcon
          title="全量编排升级风险与维护窗口告知"
          description="本次升级将同步更新 Compose 编排定义、持久化卷与非 root 权限迁移、宿主控制组件（hostctl）及宿主机执行器，管理面（web / api）与转发面（gateway / 边车）容器将发生短暂重建（预计耗时约 3–8 分钟，管理台会短暂断连约 30–120 秒并自动重连）。升级前会自动创建并复核加密全量备份，关键阶段失败时宿主机将自动回滚。"
        />

        <Descriptions bordered size="small" column={2}>
          <Descriptions.Item label="升级类型">全量编排升级（update-full）</Descriptions.Item>
          <Descriptions.Item label="版本路径">{versionPath}</Descriptions.Item>
          <Descriptions.Item label="包体积">{formatBytes(pkg.file_size)}</Descriptions.Item>
          <Descriptions.Item label="预计耗时">{meta.estimatedDurationText}</Descriptions.Item>
          <Descriptions.Item label="编排与宿主组件变更">
            <Space size={4} wrap>
              {meta.composeChanges.map((item) => (
                <Tag key={`compose-${item}`} color="orange">
                  {item}
                </Tag>
              ))}
              {meta.hostComponents.map((item) => (
                <Tag key={`host-${item}`} color="volcano">
                  {item}
                </Tag>
              ))}
            </Space>
          </Descriptions.Item>
          <Descriptions.Item label="持久化卷与权限迁移">
            <Space size={4} wrap>
              {meta.volumeMigrations.map((vol) => (
                <Tag key={`vol-${vol}`}>{vol}</Tag>
              ))}
            </Space>
          </Descriptions.Item>
          {meta.components.length > 0 && (
            <Descriptions.Item label="包含容器组件" span={2}>
              <Space size={4} wrap>
                {meta.components.map((comp) => (
                  <Tag key={`comp-${comp}`}>{comp}</Tag>
                ))}
              </Space>
            </Descriptions.Item>
          )}
        </Descriptions>

        {executorTooOld && (
          <Alert
            type="warning"
            showIcon
            data-testid="executor-bootstrap-banner"
            title="宿主机执行器版本过旧，需先在宿主机完成一次性引导升级"
            description={
              <Space orientation="vertical" size={8} style={{ width: '100%' }}>
                <Typography.Text>
                  当前宿主机执行器（版本：{capabilities.executor_version || 'v1 / 未上报'}，协议 v
                  {capabilities.protocol_version ?? 1}）暂不支持通过 Web 触发全量编排升级（要求协议 v
                  {requiredProtocol}+
                  {capabilities.reason ? `；原因：${capabilities.reason}` : ''}
                  ）。请在宿主机以 root 执行一次命令行全量升级完成执行器自举，此后所有版本均可直接在 Web 页面完成：
                </Typography.Text>
                <Typography.Paragraph
                  code
                  copyable={{ text: cliFullCmd, tooltips: ['复制命令', '已复制'] }}
                  style={{
                    margin: 0,
                    padding: '8px 12px',
                    background: '#ffffff',
                    border: '1px solid #ffe58f',
                    borderRadius: 6,
                    fontFamily: 'monospace',
                    fontSize: 12,
                    wordBreak: 'break-all',
                  }}
                >
                  {cliFullCmd}
                </Typography.Paragraph>
                <Typography.Text type="secondary" style={{ fontSize: 12 }}>
                  若宿主机已就位新版本发布目录，也可直接补装执行器：
                  <Typography.Text
                    code
                    copyable={{ text: CLI_INSTALL_EXECUTOR_COMMAND, tooltips: ['复制命令', '已复制'] }}
                    style={{ marginLeft: 4 }}
                  >
                    {CLI_INSTALL_EXECUTOR_COMMAND}
                  </Typography.Text>
                </Typography.Text>
              </Space>
            }
          />
        )}

        {hasClusterNodes && (
          <Alert
            type="warning"
            showIcon
            data-testid="ha-full-upgrade-banner"
            title="HA 集群全量编排升级一期暂不支持 Web 发起（将于二期支持）"
            description={
              <Space orientation="vertical" size={8} style={{ width: '100%' }}>
                <Typography.Text>
                  检测到当前已部署 HA 主备集群。一期 Web 全量编排升级仅支持单节点模式，对存在活跃主备节点的集群会执行安全拦截，避免主备版本撕裂。请按「先备后主」顺序在各节点宿主机通过命令行完成全量升级：
                </Typography.Text>
                <Typography.Paragraph
                  code
                  copyable={{ text: cliFullCmd, tooltips: ['复制命令', '已复制'] }}
                  style={{
                    margin: 0,
                    padding: '8px 12px',
                    background: '#ffffff',
                    border: '1px solid #ffe58f',
                    borderRadius: 6,
                    fontFamily: 'monospace',
                    fontSize: 12,
                    wordBreak: 'break-all',
                  }}
                >
                  {cliFullCmd}
                </Typography.Paragraph>
              </Space>
            }
          />
        )}
      </Space>
    </Card>
  )
}
