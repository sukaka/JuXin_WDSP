import { describe, expect, it } from 'vitest'
import {
  formatNodeErrorText,
  formatUpgradeFailureCode,
  formatUpgradeFailureMessage,
  formatUpgradePrecheckName,
  resolvePrecheckFailureGuides,
  resolveUpgradeFailureGuides,
} from '../upgradeFailureGuide'

describe('upgradeFailureGuide 中文化与分步骤解决方案', () => {
  it('全部升级失败码与节点错误码均转换为中文', () => {
    expect(formatUpgradeFailureCode('PRECHECK_FAILED')).toBe('升级前检查未通过')
    expect(formatUpgradeFailureCode('BACKUP_FAILED')).toBe('升级前备份失败')
    expect(formatUpgradeFailureCode('APPLY_FAILED')).toBe('镜像切换或组件更新失败')
    expect(formatUpgradeFailureCode('MIGRATE_FAILED')).toBe('数据库结构迁移失败')
    expect(formatUpgradeFailureCode('VERIFY_FAILED')).toBe('升级后健康校验失败')
    expect(formatUpgradeFailureCode('ROLLBACK_FAILED')).toBe('自动回滚失败')
    expect(formatUpgradeFailureCode('EXECUTOR_TIMEOUT')).toBe('宿主机升级执行器超时')
    expect(formatUpgradeFailureCode('STANDBY_UPGRADE_FAILED')).toBe('备节点升级失败')
    expect(formatUpgradeFailureCode('CLUSTER_SPLIT_BRAIN')).toBe('检测到主备双主脑裂')
    expect(formatUpgradeFailureCode('EXECUTOR_FAILED')).toBe('宿主机执行器执行失败')
    expect(formatUpgradeFailureCode('IMAGE_VERIFY_FAILED')).toBe('镜像校验失败')
  })

  it('兼容清理历史落库文案中的英文预检项编码与技术字段', () => {
    const legacy = '升级前检查未通过：no_critical_alerts: 存在 1 条未处置的严重告警，须先处置'
    const formatted = formatUpgradeFailureMessage(legacy)
    expect(formatted).toBe('升级前检查未通过：严重告警检查：存在 1 条未处置的严重告警，须先处置')
    expect(formatted).not.toContain('no_critical_alerts')

    const standbyMsg = formatUpgradeFailureMessage(
      '升级前检查未通过：cluster_node_gw-b: 备节点 gw-b 升级执行器目录未就绪（upgrade_ready=false）',
    )
    expect(standbyMsg).toBe(
      '升级前检查未通过：备节点升级就绪检查（gw-b）：备节点 gw-b 升级执行器目录未就绪（升级执行器未就绪）',
    )
    expect(standbyMsg).not.toContain('cluster_node_gw-b')
    expect(standbyMsg).not.toContain('upgrade_ready=false')

    const splitBrainMsg = formatUpgradeFailureMessage(
      'cluster_split_brain: 存在未处置的主备双主脑裂告警（HA_SPLIT_BRAIN）',
    )
    expect(splitBrainMsg).toBe('集群脑裂状态检查：存在未处置的主备双主脑裂告警（主备双主脑裂）')
    expect(formatNodeErrorText('EXECUTOR_FAILED', '备节点宿主机执行器返回 FAILED')).toBe(
      '宿主机执行器执行失败：备节点宿主机执行器执行失败',
    )
    expect(formatUpgradePrecheckName('cluster_node_gw-2')).toBe('备节点升级就绪检查（gw-2）')
  })

  it('严重告警阻断升级时生成 4 步解决方案并提醒切换运维管理员账号', () => {
    const guides = resolveUpgradeFailureGuides({
      status: 'FAILED',
      failure_code: 'PRECHECK_FAILED',
      failure_message: '升级前检查未通过：no_critical_alerts: 存在 1 条未处置的严重告警，须先处置',
    })
    expect(guides).toHaveLength(1)
    expect(guides[0].key).toBe('no_critical_alerts')
    expect(guides[0].notice).toContain('运维管理员')
    expect(guides[0].steps).toHaveLength(4)
    expect(guides[0].steps[0].title).toContain('切换运维管理员账号')
    expect(guides[0].steps[1].detail).toContain('安全态势 → 系统告警')
    expect(guides[0].steps[2].detail).toContain('确认')
    expect(guides[0].steps[3].title).toContain('切回系统管理员重新升级')
  })

  it('严重告警查询异常与真实存在未处理告警分别给出对应指引', () => {
    const guides = resolvePrecheckFailureGuides([
      {
        name: 'no_critical_alerts',
        result: 'FAIL',
        message: '无法查询系统告警状态，已保守阻断升级，请检查数据库连接与后端服务日志',
      },
    ])
    expect(guides).toHaveLength(1)
    expect(guides[0].key).toBe('no_critical_alerts_query_error')
    expect(guides[0].steps.some((s) => s.detail.includes('容器运维'))).toBe(true)
  })

  it('为所有常见预检项与失败码提供结构化分步解决方案', () => {
    const precheckCases = [
      'version_match',
      'disk_space',
      'postgres_reachable',
      'valkey_reachable',
      'no_active_tasks',
      'migration_compat',
      'master_key',
      'package_file',
      'package_artifact',
      'cluster_sync_configured',
      'cluster_split_brain',
      'cluster_standby_nodes',
      'cluster_node_gw-b',
    ]
    for (const name of precheckCases) {
      const guides = resolvePrecheckFailureGuides([{ name, result: 'FAIL', message: '失败说明' }])
      expect(guides.length, `precheck ${name} 应返回解决方案`).toBeGreaterThan(0)
      expect(guides[0].steps.length).toBeGreaterThanOrEqual(3)
    }

    const codeCases = [
      'PRECHECK_FAILED',
      'BACKUP_FAILED',
      'APPLY_FAILED',
      'MIGRATE_FAILED',
      'VERIFY_FAILED',
      'ROLLBACK_FAILED',
      'EXECUTOR_TIMEOUT',
      'STANDBY_UPGRADE_FAILED',
      'CLUSTER_SPLIT_BRAIN',
    ]
    for (const failure_code of codeCases) {
      const guides = resolveUpgradeFailureGuides({
        status: failure_code === 'APPLY_FAILED' ? 'ROLLED_BACK' : 'FAILED',
        failure_code,
        failure_message: '执行异常',
      })
      expect(guides.length, `failure_code ${failure_code} 应返回解决方案`).toBeGreaterThan(0)
      expect(guides[0].steps.length).toBeGreaterThanOrEqual(3)
    }
  })
})
