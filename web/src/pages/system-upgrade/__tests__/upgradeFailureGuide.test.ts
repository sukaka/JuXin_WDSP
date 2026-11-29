import { describe, expect, it } from 'vitest'
import {
  formatNodeErrorText,
  formatUpgradeFailureCode,
  formatUpgradeFailureMessage,
  formatUpgradePrecheckName,
  resolvePrecheckFailureGuides,
  resolveUpgradeFailureGuides,
  resolveUpgradeWarningGuides,
} from '../upgradeFailureGuide'

describe('upgradeFailureGuide 中文化与分步骤解决方案', () => {
  it('全部升级失败码、全量编排失败码与告警码均转换为中文', () => {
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

    // #11 §1.5 新增 11 项全量编排失败与告警码
    expect(formatUpgradeFailureCode('EXECUTOR_CAPABILITY_MISMATCH')).toBe('宿主机执行器版本不支持全量编排升级')
    expect(formatUpgradeFailureCode('HA_FULL_UPGRADE_UNSUPPORTED')).toBe('HA 集群暂不支持 Web 全量编排升级')
    expect(formatUpgradeFailureCode('DISK_SPACE_INSUFFICIENT')).toBe('磁盘可用空间不足')
    expect(formatUpgradeFailureCode('UNPACK_FAILED')).toBe('全量升级包验签或解包失败')
    expect(formatUpgradeFailureCode('BACKUP_VERIFY_FAILED')).toBe('宿主机备份复核失败')
    expect(formatUpgradeFailureCode('VOLUME_MIGRATION_FAILED')).toBe('持久化卷与权限迁移失败')
    expect(formatUpgradeFailureCode('COMPOSE_RECREATE_FAILED')).toBe('Compose 编排重建或镜像加载失败')
    expect(formatUpgradeFailureCode('HOSTCTL_INSTALL_FAILED')).toBe('宿主控制组件更新失败')
    expect(formatUpgradeFailureCode('RELEASE_SWITCH_FAILED')).toBe('发布版本目录切换失败')
    expect(formatUpgradeFailureCode('EXECUTOR_INTERRUPTED')).toBe('宿主机升级执行异常中断')
    expect(formatUpgradeFailureCode('EXECUTOR_SELF_UPDATE_WARNING')).toBe(
      '宿主机执行器自更新未完成（业务升级已成功）',
    )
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

    // 新增 4 项预检名称
    expect(formatUpgradePrecheckName('executor_capability')).toBe('宿主机执行器能力检查')
    expect(formatUpgradePrecheckName('host_disk_space')).toBe('宿主机磁盘空间检查')
    expect(formatUpgradePrecheckName('hostctl_ready')).toBe('宿主控制与服务单元检查')
    expect(formatUpgradePrecheckName('ha_full_upgrade_unsupported')).toBe('HA 集群全量升级支持检查')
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

  it('executor_capability 与 hostctl_ready 生成完整参数的引导命令且严格净化文件名防止命令注入', () => {
    const guides = resolvePrecheckFailureGuides(
      [{ name: 'executor_capability', result: 'FAIL', message: 'protocol_version=1' }],
      'jiuzhang-wdsp-update-full-1.23.0-amd64.tar.gz',
    )
    expect(guides).toHaveLength(1)
    expect(guides[0].copyableCommand).toBe(
      'sudo bash /opt/jiuzhang-wdsp/current/ops/upgrade/update-full.sh --package /path/to/jiuzhang-wdsp-update-full-1.23.0-amd64.tar.gz --current-release "$(readlink -f /opt/jiuzhang-wdsp/current)"',
    )

    // 恶意文件名必须回退安全占位名
    const unsafeGuides = resolvePrecheckFailureGuides(
      [{ name: 'executor_capability', result: 'FAIL', message: 'old' }],
      'evil.tar.gz; rm -rf /',
    )
    expect(unsafeGuides[0].copyableCommand).not.toContain('rm -rf')
    expect(unsafeGuides[0].copyableCommand).toContain('jiuzhang-wdsp-update-full-X.Y.Z-amd64.tar.gz')

    const hostctlGuides = resolvePrecheckFailureGuides([
      { name: 'hostctl_ready', result: 'FAIL', message: 'hostctl unit inactive' },
    ])
    expect(hostctlGuides[0].copyableCommand).toContain(
      'install-hostctl.sh --install-root "$(readlink -f /opt/jiuzhang-wdsp/current)" --strict',
    )
    expect(hostctlGuides[0].copyableCommand).toContain(
      'install-executor.sh -c "$(readlink -f /opt/jiuzhang-wdsp/current)/docker-compose.yml" -e "$(readlink -f /opt/jiuzhang-wdsp/current)/.env"',
    )
  })

  it('全量升级磁盘不足指引覆盖 3 处关键目录（备份区、/var/lib/docker、/opt/jiuzhang-wdsp/releases）', () => {
    const hostDiskGuides = resolvePrecheckFailureGuides([
      { name: 'host_disk_space', result: 'FAIL', message: 'docker_disk_free_bytes 不足 8 GiB' },
    ])
    expect(hostDiskGuides).toHaveLength(1)
    const fullText = hostDiskGuides[0].steps.map((s) => `${s.title} ${s.detail}`).join(' ')
    expect(fullText).toContain('备份恢复')
    expect(fullText).toContain('/var/lib/docker')
    expect(fullText).toContain('/opt/jiuzhang-wdsp/releases')

    // 容器 disk_space 命中全量门槛时同样返回 3 目录指引
    const containerFullDisk = resolvePrecheckFailureGuides([
      { name: 'disk_space', result: 'FAIL', message: '全量升级要求可用空间不少于 8 GiB' },
    ])
    expect(containerFullDisk[0].key).toBe('host_disk_space')
  })

  it('全量编排失败码按 ROLLED_BACK 与 FAILED 分流回滚指引，且非致命执行器自更新告警提示请勿回滚', () => {
    const rolledBack = resolveUpgradeFailureGuides({
      status: 'ROLLED_BACK',
      failure_code: 'COMPOSE_RECREATE_FAILED',
      failure_message: '容器健康检查未通过，已回滚',
    })
    expect(rolledBack[0].title).toContain('已自动回滚')
    expect(rolledBack[0].copyableCommand).toBeUndefined()

    const notRolledBack = resolveUpgradeFailureGuides({
      status: 'FAILED',
      failure_code: 'COMPOSE_RECREATE_FAILED',
      failure_message: '容器重建异常',
    })
    expect(notRolledBack[0].notice).toContain('高危提示')
    expect(notRolledBack[0].copyableCommand).toContain('rollback.sh --restore-backup')

    const warnGuides = resolveUpgradeWarningGuides([
      { code: 'EXECUTOR_SELF_UPDATE_WARNING', message: '自更新未完成' },
    ])
    expect(warnGuides).toHaveLength(1)
    expect(warnGuides[0].severity).toBe('warning')
    expect(warnGuides[0].notice).toContain('请勿回滚')
    expect(warnGuides[0].copyableCommand).toBe(
      'sudo bash /opt/jiuzhang-wdsp/current/ops/upgrade/install-executor.sh -c "$(readlink -f /opt/jiuzhang-wdsp/current)/docker-compose.yml" -e "$(readlink -f /opt/jiuzhang-wdsp/current)/.env"',
    )
  })

  it('为所有预检项与失败码提供结构化分步解决方案', () => {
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
      'executor_capability',
      'host_disk_space',
      'hostctl_ready',
      'ha_full_upgrade_unsupported',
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
      'EXECUTOR_CAPABILITY_MISMATCH',
      'HA_FULL_UPGRADE_UNSUPPORTED',
      'DISK_SPACE_INSUFFICIENT',
      'UNPACK_FAILED',
      'BACKUP_VERIFY_FAILED',
      'VOLUME_MIGRATION_FAILED',
      'COMPOSE_RECREATE_FAILED',
      'HOSTCTL_INSTALL_FAILED',
      'RELEASE_SWITCH_FAILED',
      'EXECUTOR_INTERRUPTED',
      'EXECUTOR_SELF_UPDATE_WARNING',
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
