import { Alert, Card, Space, Typography } from 'antd'
import { BulbOutlined } from '@ant-design/icons'
import type { UpgradeResolutionGuide } from './upgradeFailureGuide'

export interface UpgradeFailureGuidePanelProps {
  guides: UpgradeResolutionGuide[]
  /** 面板标题前缀，默认「详细解决方案」 */
  heading?: string
}

/**
 * 升级失败 / 预检失败分步骤中文解决方案面板：
 * 用于「系统升级失败」全屏结果页、升级任务详情抽屉以及「执行预检」失败区域，
 * 让运维人员无需查代码或翻手册即可按步骤完成处置并重新发起升级。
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
      {guides.map((guide) => (
        <Card
          key={guide.key}
          size="small"
          styles={{
            header: {
              background: '#f8fafc',
              borderBottom: '1px solid #e2e8f0',
              padding: '10px 16px',
            },
            body: {
              padding: '14px 16px',
            },
          }}
          style={{
            borderColor: '#cbd5e1',
            borderRadius: 8,
            textAlign: 'left',
          }}
          title={
            <Space size={8}>
              <BulbOutlined style={{ color: '#1677ff' }} />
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
                type="warning"
                showIcon
                title={guide.notice}
                style={{ fontSize: 13 }}
              />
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
                      background: '#e6f4ff',
                      color: '#1677ff',
                      fontWeight: 600,
                      fontSize: 12,
                      flexShrink: 0,
                      marginTop: 1,
                    }}
                  >
                    {idx + 1}
                  </span>
                  <div style={{ minWidth: 0, flex: 1, lineHeight: 1.6 }}>
                    <Typography.Text strong style={{ marginRight: 6 }}>
                      {step.title}：
                    </Typography.Text>
                    <Typography.Text>{step.detail}</Typography.Text>
                  </div>
                </li>
              ))}
            </ol>
          </Space>
        </Card>
      ))}
    </Space>
  )
}
