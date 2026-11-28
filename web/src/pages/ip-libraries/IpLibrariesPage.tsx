import { useState } from 'react'
import { Link, Navigate, useSearchParams } from 'react-router-dom'
import { Button, Card, Space, Typography } from 'antd'
import { SafetyOutlined, SettingOutlined } from '@ant-design/icons'
import { useAuthStore } from '../../stores/auth'
import { hasPermission } from '../../utils/permission'
import GeoIpTab from './GeoIpTab'
import OutboundSettingsDrawer from './OutboundSettingsDrawer'

/**
 * GeoIP 归属地库管理页（路由：/ip-libraries，菜单归属：访问控制）。
 * 威胁情报 IP 黑名单库已聚合至「安全运营 → 情报中心」（/intel-center）。
 * 权限（遵循 000232 三权边界）：
 * - GeoIP：geoip.read（查看）/ geoip.manage（上传、同步、回滚、配置、HA 重同步及出站代理设置）
 */
export default function IpLibrariesPage() {
  const [searchParams] = useSearchParams()
  const permissions = useAuthStore((s) => s.user?.permissions)
  const canReadGeo = hasPermission(permissions, 'geoip.read')
  const canManageGeo = hasPermission(permissions, 'geoip.manage')
  const canReadIntel =
    hasPermission(permissions, 'threat_intel.read') ||
    hasPermission(permissions, 'vuln_intel.read')

  const [outboundOpen, setOutboundOpen] = useState(false)

  // 兼容历史上指向威胁情报页签的书签链接
  if (searchParams.get('tab') === 'threat-intel' && hasPermission(permissions, 'threat_intel.read')) {
    return <Navigate to="/intel-center?tab=threat-intel" replace />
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
              GeoIP 归属地库
            </Typography.Title>
            <Typography.Text type="secondary">
              统一管理离线/在线 GeoIP 归属地库（ip2region / DB-IP Lite / MaxMind GeoLite2），支持零重启热加载、历史回滚与 HA 备节点同步。
            </Typography.Text>
          </div>
          <Space wrap>
            {canReadIntel && (
              <Link to="/intel-center">
                <Button icon={<SafetyOutlined />}>前往情报中心</Button>
              </Link>
            )}
            {canReadGeo && (
              <Button
                icon={<SettingOutlined />}
                onClick={() => setOutboundOpen(true)}
              >
                出站代理与镜像白名单
              </Button>
            )}
          </Space>
        </Space>
      </Card>

      <GeoIpTab canManage={canManageGeo} />

      <OutboundSettingsDrawer
        open={outboundOpen}
        canManage={canManageGeo}
        onClose={() => setOutboundOpen(false)}
      />
    </Space>
  )
}
