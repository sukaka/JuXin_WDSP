import { useMemo, useState } from 'react'
import { useSearchParams } from 'react-router-dom'
import { Button, Card, Space, Tabs, Typography } from 'antd'
import type { TabsProps } from 'antd'
import { BugOutlined, SafetyOutlined, SettingOutlined } from '@ant-design/icons'
import { useAuthStore } from '../../stores/auth'
import { hasPermission } from '../../utils/permission'
import OutboundSettingsDrawer from '../ip-libraries/OutboundSettingsDrawer'
import ThreatIntelTab from '../ip-libraries/ThreatIntelTab'
import VulnIntelPage from '../vuln-intel/VulnIntelPage'

type IntelTabKey = 'threat-intel' | 'vuln-intel'

/**
 * 情报中心统一管理页（路由：/intel-center，菜单归属：安全运营）。
 * 前端聚合威胁情报 IP 黑名单库与漏洞情报两个页签，后端接口、数据模型与三权权限各自保持独立：
 * - 威胁情报：threat_intel.read（查看）/ threat_intel.manage（增改删订阅源、定时与拉取）/ access_rules.import（离线导入）
 * - 出站代理与镜像白名单：threat_intel.read 或 geoip.read（查看）/ geoip.manage（修改），仅作用于威胁情报与 GeoIP
 * - 漏洞情报：vuln_intel.read（查看）/ vuln_intel.manage（同步、导入、订阅设置与技术资产维护）
 */
export default function IntelCenterPage() {
  const [searchParams, setSearchParams] = useSearchParams()
  const permissions = useAuthStore((s) => s.user?.permissions)
  const canReadThreat = hasPermission(permissions, 'threat_intel.read')
  const canManageThreat = hasPermission(permissions, 'threat_intel.manage')
  const canImportThreat = hasPermission(permissions, 'access_rules.import')
  const canManageGeo = hasPermission(permissions, 'geoip.manage')
  const canReadVuln = hasPermission(permissions, 'vuln_intel.read')

  const [outboundOpen, setOutboundOpen] = useState(false)

  const tabItems = useMemo<NonNullable<TabsProps['items']>>(() => {
    const items: NonNullable<TabsProps['items']> = []
    if (canReadThreat) {
      items.push({
        key: 'threat-intel',
        label: (
          <Space size={6}>
            <SafetyOutlined />
            <span>威胁情报 IP 黑名单库</span>
          </Space>
        ),
        children: (
          <ThreatIntelTab canManage={canManageThreat} canImport={canImportThreat} />
        ),
      })
    }
    if (canReadVuln) {
      items.push({
        key: 'vuln-intel',
        label: (
          <Space size={6}>
            <BugOutlined />
            <span>漏洞情报</span>
          </Space>
        ),
        children: <VulnIntelPage embedded />,
      })
    }
    return items
  }, [canReadThreat, canManageThreat, canImportThreat, canReadVuln])

  const requestedTab = searchParams.get('tab') as IntelTabKey | null
  const effectiveTab =
    requestedTab && tabItems.some((item) => item.key === requestedTab)
      ? requestedTab
      : (tabItems[0]?.key ?? 'threat-intel')

  const handleTabChange = (key: string) => {
    const next = new URLSearchParams(searchParams)
    next.set('tab', key)
    setSearchParams(next, { replace: true })
  }

  return (
    <Space direction="vertical" size="middle" style={{ width: '100%' }}>
      <Card size="small">
        <Space
          style={{ width: '100%', justifyContent: 'space-between' }}
          align="center"
          wrap
        >
          <div>
            <Typography.Title level={4} style={{ margin: 0 }}>
              情报中心
            </Typography.Title>
            <Typography.Text type="secondary">
              统一管理威胁情报 IP 黑名单库（多源订阅对账并自动发布拦截）与漏洞情报（CVE 同步、技术资产映射与告警提醒）。
            </Typography.Text>
          </div>
          {effectiveTab === 'threat-intel' && canReadThreat && (
            <Button
              icon={<SettingOutlined />}
              onClick={() => setOutboundOpen(true)}
            >
              出站代理与镜像白名单
            </Button>
          )}
        </Space>
      </Card>

      <Card size="small">
        <Tabs
          activeKey={effectiveTab}
          onChange={handleTabChange}
          items={tabItems}
        />
      </Card>

      <OutboundSettingsDrawer
        open={outboundOpen}
        canManage={canManageGeo}
        onClose={() => setOutboundOpen(false)}
      />
    </Space>
  )
}
