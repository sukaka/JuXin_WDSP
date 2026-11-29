import { Alert, Card, Space, Typography } from 'antd'
import { BulbOutlined, ExclamationCircleOutlined, InfoCircleOutlined } from '@ant-design/icons'
import type { UpgradeResolutionGuide } from './upgradeFailureGuide'

export interface UpgradeFailureGuidePanelProps {
  guides: UpgradeResolutionGuide[]
  /** 面板标题前缀，默认「详细解决方案」 */
  heading?: string
}

function resolveSeverityStyle(severity?: UpgradeResolutionGuide['severity']) {
  if (severity === 'warning') {
    return {
      borderColor: '#ffe58f',
      headerBg: '#fffbe6',
      headerBorder: '#ffe58f',
      icon: <ExclamationCircleOutlined style={{ color: '#faad14' }} />,
    }
  }
  if (severity === 'info') {
    return {
      borderColor: '#91caff',
      headerBg: '#f0f7ff',
      headerBorder: '#bae0ff',
      icon: <InfoCircleOutlined style={{ color: '#1677ff' }} />,
    }
  }
  return {
    borderColor: '#cbd5e1',
    headerBg: '#f8fafc',
    headerBorder: '#e2e8f0',
    icon: <BulbOutlined style={{ color: '#1677ff' }} />,
  }
}

/**
 * 升级失败 / 预检失败 / 非致命告警分步骤中文解决方案面板：
 * 用于「系统升级失败」全屏结果页、升级任务详情抽屉以及「执行预检」失败区域，
 * 支持复制宿主机 CLI 引导或应急命令，让运维人员无需查代码即可按步骤完成处置。
 */
export default function UpgradeFailureGuidePanel({
  guides,
  heading = '详细解决方案',
}: UpgradeFailureGuidePanelProps) {
  if (!guides || guides.length === 0) return null

  return (
    <Space
      orientation="vertical"
      size={12}
      style={{ width: '100%' }}
      data-testid="upgrade-failure-guide-panel"
    >
      {guides.map((guide) => {
        const theme = resolveSeverityStyle(guide.severity)
        return (
          <Card
            key={guide.key}
            size="small"
            styles={{
              header: {
                background: theme.headerBg,
                borderBottom: `1px solid ${theme.headerBorder}`,
                padding: '10px 16px',
              },
              body: {
                padding: '14px 16px',
              },
            }}
            style={{
              borderColor: theme.borderColor,
              borderRadius: 8,
              textAlign: 'left',
            }}
            title={
              <Space size={8}>
                {theme.icon}
                <Typography.Text strong>
                  {heading}：{guide.title}
                </Typography.Text>
              </Space>
            }
          >
            <Space orientation="vertical" size={12} style={{ width: '100%' }}>
              <Typography.Text type="secondary" style={{ fontSize: 13 }}>
                {guide.summary}
              </Typography.Text>

              {guide.notice && (
                <Alert
                  type={guide.severity === 'info' ? 'info' : 'warning'}
                  showIcon
                  title={guide.notice}
                  style={{ fontSize: 13 }}
                />
              )}

              {guide.copyableCommand && (
                <div>
                  {guide.copyableCommandLabel && (
                    <Typography.Text
                      type="secondary"
                      style={{ display: 'block', fontSize: 12, marginBottom: 4 }}
                    >
                      {guide.copyableCommandLabel}
                    </Typography.Text>
                  )}
                  <Typography.Paragraph
                    code
                    copyable={{ text: guide.copyableCommand, tooltips: ['复制命令', '已复制'] }}
                    style={{
                      margin: 0,
                      padding: '8px 12px',
                      background: '#f8fafc',
                      border: '1px solid #e2e8f0',
                      borderRadius: 6,
                      fontFamily: 'monospace',
                      fontSize: 12,
                      whiteSpace: 'pre-wrap',
                      wordBreak: 'break-all',
                    }}
                  >
                    {guide.copyableCommand}
                  </Typography.Paragraph>
                </div>
              )}

              <ol
                style={{
                  margin: 0,
                  padding: 0,
                  listStyle: 'none',
                  display: 'flex',
                  flexDirection: 'column',
                  gap: 10,
                }}
              >
                {guide.steps.map((step, idx) => (
                  <li
                    key={`${guide.key}-step-${idx + 1}`}
                    style={{
                      display: 'flex',
                      alignItems: 'flex-start',
                      gap: 10,
                    }}
                  >
                    <span
                      style={{
                        display: 'inline-flex',
                        alignItems: 'center',
                        justifyContent: 'center',
                        width: 22,
                        height: 22,
                        borderRadius: '50%',
                        background: guide.severity === 'warning' ? '#fff7e6' : '#e6f4ff',
                        color: guide.severity === 'warning' ? '#d48806' : '#1677ff',
                        fontWeight: 600,
                        fontSize: 12,
                        flexShrink: 0,
                        marginTop: 1,
                      }}
                    >
                      {idx + 1}
                    </span>
                    <div style={{ minWidth: 0, flex: 1, lineHeight: 1.6 }}>
                      <div>
                        <Typography.Text strong style={{ marginRight: 6 }}>
                          {step.title}：
                        </Typography.Text>
                        <Typography.Text>{step.detail}</Typography.Text>
                      </div>
                      {step.command && (
                        <Typography.Paragraph
                          code
                          copyable={{ text: step.command, tooltips: ['复制命令', '已复制'] }}
                          style={{
                            margin: '6px 0 0',
                            padding: '6px 10px',
                            background: '#f8fafc',
                            border: '1px solid #e2e8f0',
                            borderRadius: 6,
                            fontFamily: 'monospace',
                            fontSize: 12,
                            whiteSpace: 'pre-wrap',
                            wordBreak: 'break-all',
                          }}
                        >
                          {step.command}
                        </Typography.Paragraph>
                      )}
                    </div>
                  </li>
                ))}
              </ol>
            </Space>
          </Card>
        )
      })}
    </Space>
  )
}
