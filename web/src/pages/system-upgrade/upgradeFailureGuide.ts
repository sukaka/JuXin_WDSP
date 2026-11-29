import {
  PRECHECK_NAME_LABELS,
  UPGRADE_CLUSTER_PRECHECK_LABELS,
  UPGRADE_FAILURE_CODE_LABELS,
} from '../../utils/i18nLabels'
import type { UpgradeJobItem, UpgradeJobWarning, UpgradePrecheckItem } from '../../types'
import {
  buildCliFullUpgradeCommand,
  CLI_HOST_ROLLBACK_COMMAND,
  CLI_INSTALL_EXECUTOR_COMMAND,
} from './upgradeManifest'

export interface UpgradeResolutionStep {
  title: string
  detail: string
  command?: string
}

export interface UpgradeResolutionGuide {
  key: string
  title: string
  summary: string
  severity?: 'error' | 'warning' | 'info'
  notice?: string
  copyableCommand?: string
  copyableCommandLabel?: string
  steps: UpgradeResolutionStep[]
}

const ALL_PRECHECK_LABELS: Record<string, string> = {
  ...PRECHECK_NAME_LABELS,
  ...UPGRADE_CLUSTER_PRECHECK_LABELS,
}

const PRECHECK_KEYS = Object.keys(ALL_PRECHECK_LABELS)

/** 将预检项编码（含动态 cluster_node_<节点名>）转换为中文名称 */
export function formatUpgradePrecheckName(name: string): string {
  const trimmed = name.trim()
  if (!trimmed) return ''
  if (ALL_PRECHECK_LABELS[trimmed]) return ALL_PRECHECK_LABELS[trimmed]
  if (trimmed.startsWith('cluster_node_')) {
    return `备节点升级就绪检查（${trimmed.slice('cluster_node_'.length)}）`
  }
  return trimmed
}

/** 将升级失败码 / 节点错误码转换为中文名称（保留未知码原值兜底） */
export function formatUpgradeFailureCode(code?: string | null): string {
  const trimmed = (code ?? '').trim()
  if (!trimmed) return ''
  const upper = trimmed.toUpperCase()
  return UPGRADE_FAILURE_CODE_LABELS[upper] ?? trimmed
}

/**
 * 将升级失败原因中的英文预检项编码、英文失败码及技术字段替换为中文展示，
 * 兼容新任务与历史数据库中已落库的旧格式文案（如 `no_critical_alerts: ...`）。
 */
export function formatUpgradeFailureMessage(message?: string | null): string {
  const trimmed = (message ?? '').trim()
  if (!trimmed) return ''

  let out = trimmed

  // 1. 替换前缀/内嵌的动态集群节点预检编码：cluster_node_<node>: / cluster_node_<node>：
  out = out.replace(/cluster_node_([A-Za-z0-9._-]+)\s*[:：]\s*/g, (_m, node: string) => {
    return `备节点升级就绪检查（${node}）：`
  })

  // 2. 替换标准预检项编码：no_critical_alerts: / disk_space: 等
  for (const key of PRECHECK_KEYS) {
    const label = ALL_PRECHECK_LABELS[key]
    const re = new RegExp(`\\b${key}\\s*[:：]\\s*`, 'g')
    out = out.replace(re, `${label}：`)
  }

  // 3. 替换常见括号内英文技术状态与历史告警类型码
  out = out
    .replace(/[（(]\s*HA_SPLIT_BRAIN\s*[）)]/g, '（主备双主脑裂）')
    .replace(/[（(]\s*upgrade_ready\s*=\s*false\s*[）)]/gi, '（升级执行器未就绪）')
    .replace(/[（(]\s*caddy_reachable\s*=\s*false\s*[）)]/gi, '（防护网关不可达）')
    .replace(/[（(]\s*sync_enabled\s*\+\s*sync_agent_addr\s*[）)]/gi, '（协同同步与代理地址）')
    .replace(/返回\s*FAILED\b/g, '执行失败')

  // 4. 替换内嵌英文失败码（如（PRECHECK_FAILED）、APPLY_FAILED：）
  for (const [code, label] of Object.entries(UPGRADE_FAILURE_CODE_LABELS)) {
    const parenRe = new RegExp(`[（(]\\s*${code}\\s*[）)]`, 'g')
    out = out.replace(parenRe, `（${label}）`)
    const prefixRe = new RegExp(`\\b${code}\\s*[:：]\\s*`, 'g')
    out = out.replace(prefixRe, `${label}：`)
  }

  return out
}

/** 格式化逐节点执行明细中的错误信息（错误码中文化 + 详情清理） */
export function formatNodeErrorText(errorCode?: string | null, errorMessage?: string | null): string {
  const codeText = formatUpgradeFailureCode(errorCode)
  const msgText = formatUpgradeFailureMessage(errorMessage)
  if (!codeText && !msgText) return ''
  if (!codeText) return msgText
  if (!msgText) return codeText
  if (msgText.startsWith(codeText)) return msgText
  return `${codeText}：${msgText}`
}

/** 解析任务记录中的 precheck 字段（支持对象数组或 JSON 字符串） */
export function parseJobPrecheckItems(raw: unknown): UpgradePrecheckItem[] {
  let list: unknown = raw
  if (typeof raw === 'string') {
    const s = raw.trim()
    if (!s) return []
    try {
      list = JSON.parse(s)
    } catch {
      return []
    }
  }
  if (!Array.isArray(list)) return []
  return list.filter(
    (item): item is UpgradePrecheckItem =>
      Boolean(item) &&
      typeof item === 'object' &&
      typeof (item as { name?: unknown }).name === 'string' &&
      typeof (item as { result?: unknown }).result === 'string',
  )
}

function buildExecutorBootstrapGuide(packageFileName?: string | null): UpgradeResolutionGuide {
  const cliCmd = buildCliFullUpgradeCommand(packageFileName)
  return {
    key: 'executor_capability',
    title: '宿主机执行器版本过旧，如何完成一次性命令行引导升级',
    summary:
      '当前宿主机运行的是旧版升级执行器（protocol v1 或缺少能力清单 capabilities.json），尚不支持从 Web 直接触发全量编排升级；当前系统未作任何改动。仅需在宿主机通过命令行完成本次引导升级，此后所有全量与增量版本均可在 Web 页面一键完成。',
    notice:
      '一次性引导说明：管理 API 容器出于安全底线不挂载 Docker Socket，无法自行提权替换旧版宿主执行器；完成本次 CLI 全量升级后，新版执行器将支持后续版本的 Web 全量编排升级与自动安全自更新。',
    copyableCommandLabel: '在宿主机以 root 执行一次性命令行全量升级：',
    copyableCommand: cliCmd,
    steps: [
      {
        title: '登录宿主机并执行一次性命令行全量升级',
        detail:
          '将已验签的官方 update-full 升级包传至宿主机目录，执行上方 `update-full.sh` 命令完成本次升级（将同步安装 v2 执行器、能力定时刷新器与开机自愈单元）。',
      },
      {
        title: '确认新版执行器与定时能力单元已激活',
        detail: '升级完成后在宿主机执行以下命令，确认两个单元均为 active 状态且 capabilities.json 已生成。',
        command: 'sudo systemctl is-active jiuzhang-upgrade-executor.path jiuzhang-upgrade-capabilities.timer',
      },
      {
        title: '返回 Web 刷新确认后续全量升级就绪',
        detail:
          '刷新「系统运维 → 系统升级」页面，确认引导提示消失，后续新版本即可直接通过 Web 上传、预检并完成全量编排升级。',
      },
    ],
  }
}

function buildFullUpgradeDiskSpaceGuide(): UpgradeResolutionGuide {
  return {
    key: 'host_disk_space',
    title: '全量编排升级磁盘空间不足，如何排查并清理 3 处关键目录',
    summary:
      '全量编排升级需要同时为加密备份区、宿主机 Docker 镜像存储与发布槽位目录预留充足余量（备份/数据盘 ≥ 8 GiB 或 2×包体积+4 GiB、发布目录 ≥ 6 GiB、Docker 存储 ≥ 8 GiB），当前空间不足已提前拦截。',
    steps: [
      {
        title: '清理管理数据与备份目录（容器备份区）',
        detail:
          '进入「系统运维 → 存储容量」与「系统运维 → 备份恢复」，删除过期或不再需要的历史备份归档，确保管理备份目录可用空间满足全量备份门槛。',
      },
      {
        title: '清理宿主机 Docker 镜像存储（/var/lib/docker）',
        detail:
          '登录宿主机执行 `docker system df` 查看镜像与悬空层占用，清理不再使用的旧版本构建缓存或悬空镜像（请保留当前运行与最近一次回滚基线镜像）。',
        command: 'docker system df && docker image prune -f',
      },
      {
        title: '清理宿主机历史发布槽位目录（/opt/jiuzhang-wdsp/releases）',
        detail:
          '核对 `/opt/jiuzhang-wdsp/current` 指向的当前版本槽位并保留最近 1 个回滚槽位后，移除更早期的历史发布目录，然后返回「系统升级」重新点击「执行预检」。',
        command: 'ls -lh /opt/jiuzhang-wdsp/releases && readlink -f /opt/jiuzhang-wdsp/current',
      },
    ],
  }
}

function buildHaFullUpgradeGuide(packageFileName?: string | null): UpgradeResolutionGuide {
  const cliCmd = buildCliFullUpgradeCommand(packageFileName)
  return {
    key: 'ha_full_upgrade_unsupported',
    title: 'HA 集群暂不支持 Web 全量编排升级，如何按「先备后主」命令行升级',
    summary:
      '一期 Web 全量编排升级（update-full）仅面向单节点实例；检测到当前存在 HA 主备节点时，系统已采用 fail-closed 机制拦截 Web 全量升级，防止主备版本撕裂或脑裂（HA 集群 Web 滚动全量升级将在二期提供）。',
    copyableCommandLabel: '在各节点宿主机按「先备后主」顺序执行全量升级命令：',
    copyableCommand: cliCmd,
    steps: [
      {
        title: '先在所有备节点宿主机执行命令行全量升级',
        detail:
          '逐台登录备节点宿主机执行上方 `update-full.sh` 命令，确认备节点容器、防护网关与 `hasyncd` 协同同步全部恢复健康。',
      },
      {
        title: '再在主节点宿主机执行命令行全量升级',
        detail:
          '确认全部备节点升级成功后再登录主节点执行相同 `update-full.sh` 命令；期间如有需要可提前规划维护窗口或平滑切主。',
      },
      {
        title: '核验主备版本一致与业务流量正常',
        detail:
          '返回管理台「系统运维 → HA 主备」与「系统升级」顶部节点卡片，确认主备节点版本号一致、无脑裂告警且防护转发正常。',
      },
    ],
  }
}

function buildExecutorSelfUpdateWarningGuide(): UpgradeResolutionGuide {
  return {
    key: 'EXECUTOR_SELF_UPDATE_WARNING',
    severity: 'warning',
    title: '业务服务已成功升级，如何手动补齐宿主机执行器更新',
    summary:
      '本次全量编排升级的业务容器、编排配置、数据库迁移与发布目录切换均已成功完成，当前管理面与防护网关已运行在新版本，请勿执行回滚。仅宿主机升级执行器自更新步骤未完成，需在宿主机补执行一次安装脚本。',
    notice: '请勿回滚：业务服务已经成功升级并健康运行，只需按下方步骤补执行一次执行器安装脚本即可。',
    copyableCommandLabel: '在宿主机以 root 补执行宿主机执行器更新脚本：',
    copyableCommand: CLI_INSTALL_EXECUTOR_COMMAND,
    steps: [
      {
        title: '以 root 登录宿主机运行执行器安装脚本',
        detail: '直接执行上方 `install-executor.sh` 命令，将宿主机执行器脚本、能力定时任务与开机自愈单元更新到新版本。',
      },
      {
        title: '验证执行器与能力刷新单元状态',
        detail: '执行以下命令确认 `jiuzhang-upgrade-executor.path` 与 `jiuzhang-upgrade-capabilities.timer` 均为 active。',
        command: 'sudo systemctl is-active jiuzhang-upgrade-executor.path jiuzhang-upgrade-capabilities.timer',
      },
      {
        title: '刷新管理台页面确认告警消除',
        detail: '返回「系统运维 → 系统升级」刷新页面，确认宿主机执行器版本号与能力已更新，保障下次 Web 升级畅通。',
      },
    ],
  }
}

function isFullUpgradeDiskMessage(msg: string): boolean {
  return /全量|update-full|docker|releases|8\s*GiB|6\s*GiB|host_disk_space/i.test(msg)
}

/** 按单个失败的预检项返回分步骤中文解决方案 */
export function getPrecheckItemGuide(
  itemName: string,
  message?: string,
  packageFileName?: string | null,
): UpgradeResolutionGuide | null {
  const name = itemName.trim()
  const msg = (message ?? '').trim()

  if (name === 'executor_capability') {
    return buildExecutorBootstrapGuide(packageFileName)
  }

  if (name === 'host_disk_space') {
    return buildFullUpgradeDiskSpaceGuide()
  }

  if (name === 'hostctl_ready') {
    return {
      key: 'hostctl_ready',
      title: '如何修复宿主控制通道与 systemd 服务单元就绪异常',
      summary:
        '升级前检查发现宿主控制目录（runtime/hostctl）、密钥权限或宿主机 systemd 路径单元未就绪，已提前拦截全量编排升级，当前业务未受影响。',
      copyableCommandLabel: '在宿主机检查并按需重装宿主控制与执行器单元：',
      copyableCommand:
        'sudo bash /opt/jiuzhang-wdsp/current/ops/install/install-hostctl.sh --install-root "$(readlink -f /opt/jiuzhang-wdsp/current)" --strict && ' +
        CLI_INSTALL_EXECUTOR_COMMAND,
      steps: [
        {
          title: '检查宿主机 runtime/hostctl 目录与密钥权限',
          detail:
            '登录宿主机确认 `/opt/jiuzhang-wdsp/current/runtime/hostctl` 非符号链接、无全局写权限（0755，属主 1000:1000）且 `.hostctl-secret` 有效。',
        },
        {
          title: '检查并恢复 systemd 路径监听单元',
          detail:
            '运行 `systemctl status jiuzhang-hostctl.path jiuzhang-upgrade-executor.path` 排查失败日志；如单元缺失或未激活，执行上方命令修复。',
        },
        {
          title: '返回 Web 重新预检并升级',
          detail:
            '确认 `hostctl` 与执行器路径单元均已恢复 active 后，回到「系统升级」重新点击「执行预检」，全部通过后再发起全量升级。',
        },
      ],
    }
  }

  if (name === 'ha_full_upgrade_unsupported') {
    return buildHaFullUpgradeGuide(packageFileName)
  }

  if (name === 'no_critical_alerts') {
    if (msg.includes('无法查询系统告警状态')) {
      return {
        key: 'no_critical_alerts_query_error',
        title: '无法读取系统告警状态，如何排查并继续升级',
        summary: '升级前检查在查询系统告警表时发生异常，为防止带故障升级已保守拦截；当前系统未作任何修改。',
        steps: [
          {
            title: '检查数据库与后端运行状态',
            detail: '进入「系统运维 → 运行监控」与「系统运维 → 容器运维」，确认 PostgreSQL 与管理 API 容器均处于健康运行状态。',
          },
          {
            title: '核查后端服务日志',
            detail: '在「容器运维」中查看管理 API 日志，排查是否存在数据库连接池耗尽、只读或迁移未完成等报错。',
          },
          {
            title: '恢复后重新预检并升级',
            detail: '确认数据库与管理 API 恢复正常后，返回「系统运维 → 系统升级」，先点击「执行预检」确认全部通过，再重新发起升级。',
          },
        ],
      }
    }

    return {
      key: 'no_critical_alerts',
      title: '如何处置未处理的严重告警并继续升级（4 步搞定）',
      summary: '这不是升级包损坏，而是系统升级前的安全防线拦截——当前系统仍是完好的原版本，业务不受影响。须先处置未处理的严重告警后再升级。',
      notice:
        '注意角色分工：系统升级由「系统管理员」执行，但系统告警查看与处置归属「运维管理员（SECURITY_ADMIN）」，当前账号界面中看不到「系统告警」菜单与右上角铃铛，需要切换账号处置。',
      steps: [
        {
          title: '切换运维管理员账号',
          detail: '退出当前系统管理员账号，使用「运维管理员」账号登录管理台。',
        },
        {
          title: '筛选定位未处理的严重告警',
          detail: '进入左侧菜单「安全态势 → 系统告警」（或直接点击右上角红色告警铃铛），将筛选条件设为「等级：严重」且「状态：未处理」。',
        },
        {
          title: '核查内容并完成处置',
          detail:
            '点击该条告警的「详情」确认原因：若为真实运行故障（如网关不可用、数据库异常、授权无效、主备脑裂），请先处理故障后点击「解决」；若为历史残留告警、API 风险发现或新同步的严重漏洞提醒且确认不影响升级，直接点击「确认」「解决」或「忽略」任意一项，使其离开「未处理」状态。',
        },
        {
          title: '切回系统管理员重新升级',
          detail:
            '重新登录「系统管理员」账号，回到「系统运维 → 系统升级」，先点击「执行预检」确认全部通过，再重新发起升级。（若切到运维管理员后筛选结果为 0 条，说明预检查询告警表异常，请联系运维排查后端日志与数据库。）',
        },
      ],
    }
  }

  if (name === 'version_match') {
    return {
      key: 'version_match',
      title: '如何解决版本不匹配问题',
      summary: '当前系统版本与升级包声明的起始版本不一致，或目标版本不高于当前版本，系统已阻止升级。',
      steps: [
        {
          title: '核对当前系统版本',
          detail: '在「系统运维 → 系统升级」页顶部查看当前运行版本号，并核对升级包要求的起始版本与目标版本。',
        },
        {
          title: '获取匹配版本的升级包',
          detail: '差量升级包要求起始版本与当前版本严格一致；如存在跨版本，请按顺序逐级升级，或改用对应目标版本的完整升级包。',
        },
        {
          title: '重新上传并执行预检',
          detail: '点击「上传升级包」导入正确版本的升级包，先点击「执行预检」确认版本兼容性检查通过后再发起升级。',
        },
      ],
    }
  }

  if (name === 'disk_space') {
    if (isFullUpgradeDiskMessage(msg)) {
      return buildFullUpgradeDiskSpaceGuide()
    }
    return {
      key: 'disk_space',
      title: '如何清理磁盘空间并继续升级',
      summary: '数据目录所在磁盘可用空间低于最低安全门槛（2 GiB），无法安全创建升级前全量备份与加载新镜像。',
      steps: [
        {
          title: '查看存储占用分布',
          detail: '进入「系统运维 → 存储容量」查看各目录空间使用情况，确认磁盘余量至少释放至 4 GiB 以上（最低要求 2 GiB）。',
        },
        {
          title: '清理历史备份与过期归档',
          detail: '在「系统运维 → 备份恢复」删除已不需要的历史旧备份文件，或在宿主机清理过期日志与未使用的历史容器镜像。',
        },
        {
          title: '重新执行预检并升级',
          detail: '空间释放完成后，返回「系统升级」点击「执行预检」，确认「磁盘空间检查」通过后再重新发起升级。',
        },
      ],
    }
  }

  if (name === 'postgres_reachable' || name === 'valkey_reachable') {
    const depName = name === 'postgres_reachable' ? 'PostgreSQL 数据库' : 'Valkey 缓存服务'
    return {
      key: name,
      title: `如何恢复 ${depName} 连接并继续升级`,
      summary: `升级前检查发现 ${depName} 不可达，系统已中止升级，当前配置未被改写。`,
      steps: [
        {
          title: `检查 ${depName} 容器与运行状态`,
          detail: `进入「系统运维 → 容器运维」或「系统运维 → 运行监控」，确认 ${depName} 容器处于运行且健康状态。`,
        },
        {
          title: '排查异常日志并恢复服务',
          detail: `若容器处于停止或重启循环，查看容器日志排查磁盘满、内存不足或配置错误，必要时在「容器运维」中重启该组件。`,
        },
        {
          title: '重新预检并升级',
          detail: `确认 ${depName} 连接恢复正常后，返回「系统升级」执行预检，全部通过后再重新发起升级。`,
        },
      ],
    }
  }

  if (name === 'no_active_tasks') {
    return {
      key: 'no_active_tasks',
      title: '如何处理进行中的后台任务并继续升级',
      summary: '当前仍有配置发布、备份、恢复、报告或离线规则包任务在运行，为避免并发写冲突已暂缓升级。',
      steps: [
        {
          title: '等待当前后台任务完成',
          detail: '根据上方失败原因中的任务类型，等待正在执行的发布、备份、恢复、报告或规则包任务自然结束。',
        },
        {
          title: '排查是否卡滞',
          detail: '若对应任务长时间无进展，可前往对应管理页面检查任务日志或终止异常卡滞任务。',
        },
        {
          title: '重新执行预检并升级',
          detail: '确认无进行中任务后，返回「系统升级」点击「执行预检」，通过后重新发起升级。',
        },
      ],
    }
  }

  if (name === 'migration_compat') {
    return {
      key: 'migration_compat',
      title: '如何排查数据库迁移目录异常',
      summary: '管理 API 无法读取本地数据库迁移文件目录，已阻断升级。',
      steps: [
        {
          title: '检查管理 API 容器挂载状态',
          detail: '在「系统运维 → 容器运维」确认管理 API 容器正常运行，且容器内 `/app/migrations` 目录可读。',
        },
        {
          title: '核对升级包完整性',
          detail: '确认使用的是官方完整签名升级包，未被手动解压篡改或截断。',
        },
        {
          title: '修复后重新预检',
          detail: '恢复后返回「系统升级」重新点击「执行预检」，全部通过后再升级。',
        },
      ],
    }
  }

  if (name === 'master_key') {
    return {
      key: 'master_key',
      title: '如何配置主密钥并继续升级',
      summary: '未检测到系统加密主密钥（JIUZHANG_MASTER_KEY），无法创建升级前强制加密全量备份。',
      steps: [
        {
          title: '检查宿主机环境配置',
          detail: '登录部署宿主机，核查当前发布目录 `.env` 文件中是否已正确配置 `JIUZHANG_MASTER_KEY`。',
        },
        {
          title: '重启管理 API 使配置生效',
          detail: '补齐或恢复原主密钥后（请勿随意更换已有环境的主密钥，以免历史加密数据无法解密），重启管理 API 服务。',
        },
        {
          title: '重新执行预检并升级',
          detail: '返回「系统升级」点击「执行预检」，确认「主密钥就绪检查」通过后再重新升级。',
        },
      ],
    }
  }

  if (name === 'package_file' || name === 'package_artifact') {
    return {
      key: name,
      title: '如何修复升级包文件或签名校验失败',
      summary: '服务端升级包缺失、文件大小或 SHA-256 摘要不匹配，或数字签名与清单绑定校验未通过，系统已拒绝执行。',
      steps: [
        {
          title: '核对官方升级包与校验值',
          detail: '确认使用的是官方发布的正式升级包（`update` 文件），并核对其 SHA-256 摘要与签名文件完整无损坏。',
        },
        {
          title: '重新上传升级包',
          detail: '在「系统运维 → 系统升级」点击「上传升级包」重新上传完整包文件，上传过程中请保持网络稳定直至进度达到 100%。',
        },
        {
          title: '重新执行预检并升级',
          detail: '选择新上传的升级包，点击「执行预检」确认「升级包文件检查」与「升级包产物校验」均为通过后再发起升级。',
        },
      ],
    }
  }

  if (name === 'cluster_split_brain') {
    return buildSplitBrainGuide()
  }

  if (name === 'cluster_sync_configured' || name === 'cluster_standby_nodes') {
    return {
      key: name,
      title: '如何修复集群滚动升级协同配置',
      summary: '当前未检测到可用的已启用协同同步备节点，无法执行「先备后主」滚动升级。',
      steps: [
        {
          title: '检查高可用节点配置',
          detail: '进入「系统运维 → HA 主备」，确认备节点已启用协同同步并填写正确的协同代理地址（hasyncd）。',
        },
        {
          title: '确认备节点网络与服务连通',
          detail: '核查主备节点间管理网络连通性与防火墙放行策略，确认备节点 `hasyncd` 正常响应。',
        },
        {
          title: '或改用单节点升级模式',
          detail: '如果当前环境仅为单机部署，请在「系统升级」中将升级模式切换为「仅升级本节点」，再执行预检与升级。',
        },
      ],
    }
  }

  if (name.startsWith('cluster_node_')) {
    const nodeName = name.slice('cluster_node_'.length)
    return {
      key: 'cluster_node',
      title: `如何恢复备节点「${nodeName}」的升级就绪状态`,
      summary: `集群预检发现备节点「${nodeName}」当前不满足滚动升级前提（版本不一致、网关不可达或执行器未就绪），系统已提前拦截且未影响业务。`,
      steps: [
        {
          title: `排查备节点「${nodeName}」健康状态`,
          detail: `在「系统升级」顶部的集群节点状态卡片和「系统运维 → HA 主备」中，查看备节点「${nodeName}」的网关、协同代理与执行器状态。`,
        },
        {
          title: '核对备节点版本与执行器服务',
          detail: `登录备节点「${nodeName}」确认当前版本与升级包起始版本一致、防护网关正常监听，且宿主机升级执行器服务与工作目录就绪。`,
        },
        {
          title: '刷新节点状态后重新预检',
          detail: '修复完成后返回「系统升级」刷新节点状态，再次点击「执行预检」确认所有节点均通过后，再启动滚动升级。',
        },
      ],
    }
  }

  return null
}

function buildSplitBrainGuide(): UpgradeResolutionGuide {
  return {
    key: 'cluster_split_brain',
    title: '如何解除主备双主脑裂并继续升级（4 步搞定）',
    summary: '系统检测到未处置的主备双主脑裂告警，为避免双写损坏配置与数据，已强制阻断升级。',
    notice:
      '注意角色分工：排查高可用节点由「系统管理员」在「HA 主备」完成，确认消除脑裂告警需切换「运维管理员」在「系统告警」中处置。',
    steps: [
      {
        title: '确认主备实际 VIP 与主从角色',
        detail: '进入「系统运维 → HA 主备」并检查主备宿主机网络心跳与 keepalived 状态，确保同一时刻只有一台主节点持有 VIP。',
      },
      {
        title: '恢复主备心跳并消除双主冲突',
        detail: '修复主备间心跳链路与防火墙策略，将异常抢占 VIP 的备节点恢复为正常备机角色，等待主备状态稳定。',
      },
      {
        title: '由运维管理员关闭脑裂告警',
        detail: '切换「运维管理员」账号进入「安全态势 → 系统告警」，筛选「主备双主脑裂」告警，确认脑裂已真实消除后点击「解决」。',
      },
      {
        title: '切回系统管理员重新预检升级',
        detail: '切回「系统管理员」账号，在「系统运维 → 系统升级」重新点击「执行预检」，确认通过后再发起升级。',
      },
    ],
  }
}

/** 按升级失败码或非致命告警码返回分步骤中文解决方案 */
export function getFailureCodeGuide(
  failureCode?: string | null,
  status?: string | null,
  packageFileName?: string | null,
): UpgradeResolutionGuide | null {
  const code = (failureCode ?? '').trim().toUpperCase()
  const rolledBack = status === 'ROLLED_BACK'

  switch (code) {
    case 'EXECUTOR_CAPABILITY_MISMATCH':
      return buildExecutorBootstrapGuide(packageFileName)

    case 'HA_FULL_UPGRADE_UNSUPPORTED':
      return buildHaFullUpgradeGuide(packageFileName)

    case 'DISK_SPACE_INSUFFICIENT':
      return buildFullUpgradeDiskSpaceGuide()

    case 'EXECUTOR_SELF_UPDATE_WARNING':
      return buildExecutorSelfUpdateWarningGuide()

    case 'UNPACK_FAILED':
      return {
        key: 'UNPACK_FAILED',
        title: '全量升级包验签或解包失败，如何排查并重新上传',
        summary:
          '宿主机执行器在根信任域独立校验 Ed25519 内嵌签名、1:1 文件清单或解包至发布槽位时失败，生产容器未被改动，业务完全不受影响。',
        steps: [
          {
            title: '核对官方签名包完整性与版本号',
            detail:
              '确认上传的是官方正式发布的签名 `update-full` 升级包（含内嵌 `manifest.sig`），目标版本严格高于当前运行版本，且包内未包含非法符号链接或篡改文件。',
          },
          {
            title: '查看宿主机执行器验签日志',
            detail: '登录宿主机查看 `jiuzhang-upgrade-executor` 日志，确认具体失败点（哈希不匹配、签名校验失败、路径非法或目标版本过低）。',
            command: 'sudo journalctl -u jiuzhang-upgrade-executor -n 100 --no-pager',
          },
          {
            title: '重新上传完整官方升级包并预检',
            detail: '确认升级包与磁盘空间正常后，在「系统升级」重新上传该升级包并执行预检后再发起升级。',
          },
        ],
      }

    case 'BACKUP_VERIFY_FAILED':
      return {
        key: 'BACKUP_VERIFY_FAILED',
        title: '宿主机复核升级前加密备份失败，如何核查并重试',
        summary:
          '宿主机在切换容器前独立复核数据库 `backup_jobs` 记录与磁盘加密备份文件哈希时未通过，已安全中止升级，当前运行版本未作任何变更。',
        steps: [
          {
            title: '核查最近一条升级前全量备份记录',
            detail:
              '进入「系统运维 → 备份恢复」，确认最近自动生成的全量备份状态为「成功」且已校验通过（2 小时内有效）。',
          },
          {
            title: '排查宿主机备份挂载目录与文件完整性',
            detail:
              '登录宿主机检查 runtime 备份目录是否存在截断、磁盘满或异常符号链接，并查看执行器日志中 `apply.sh --existing-backup-id` 的具体报错。',
            command: 'sudo journalctl -u jiuzhang-upgrade-executor -n 100 --no-pager',
          },
          {
            title: '验证手工备份通过后重新发起全量升级',
            detail: '先在「备份恢复」验证一次加密全量备份成功，再回到「系统升级」重新执行预检并启动升级。',
          },
        ],
      }

    case 'VOLUME_MIGRATION_FAILED':
      return {
        key: 'VOLUME_MIGRATION_FAILED',
        title: rolledBack
          ? '持久化卷权限迁移失败，系统已自动回滚至原版本'
          : '持久化卷与权限迁移失败，如何排查并安全恢复',
        summary: rolledBack
          ? '升级在迁移 `gateway-certs`、`gateway-rules` 或 `sidecars` 持久化卷与非 root 权限时异常，宿主机已自动回滚至升级前版本与权限。'
          : '升级在持久化卷与非 root 权限迁移阶段异常，请勿重复发起升级，先登录宿主机核查卷权限与容器运行状态。',
        notice: rolledBack
          ? undefined
          : '高危提示：请优先保留现场日志与升级前全量备份，确认是否需要执行宿主机应急回滚脚本。',
        copyableCommandLabel: rolledBack ? undefined : '如需人工应急回滚，请在宿主机执行：',
        copyableCommand: rolledBack ? undefined : CLI_HOST_ROLLBACK_COMMAND,
        steps: [
          {
            title: '查看执行器与卷迁移报错日志',
            detail: '登录宿主机检查 `jiuzhang-upgrade-executor` 日志，定位具体失败的卷目录或权限项。',
            command: 'sudo journalctl -u jiuzhang-upgrade-executor -n 120 --no-pager',
          },
          {
            title: '核验关键非 root 卷目录属主与权限',
            detail:
              '检查 `gateway-certs`（1000:1000 0700）、`gateway-rules`（1000:1000 0750）、`sidecars/diag`（1000:1000 0770）与 `mirrorcap` 目录是否无只读挂载或不可变属性（chattr）。',
          },
          {
            title: '确认服务健康后再重新预检升级',
            detail: rolledBack
              ? '确认全部容器（api/web/gateway/mirrorcap/netmgrd）运行正常且根因已排除后，返回「系统升级」重新预检并重试。'
              : '若容器或卷仍处于半切换状态，先执行上方宿主机回滚脚本恢复原版本并确认服务健康，再排查重试。',
          },
        ],
      }

    case 'COMPOSE_RECREATE_FAILED':
      return {
        key: 'COMPOSE_RECREATE_FAILED',
        title: rolledBack
          ? 'Compose 编排重建失败，系统已自动回滚至原版本'
          : 'Compose 编排重建或镜像加载失败，如何排查与恢复',
        summary: rolledBack
          ? '全量升级在加载容器镜像或重建 Compose 服务编排阶段遇到异常，宿主机已自动恢复原版本容器、迁移与配置。'
          : '全量升级在镜像加载或 Compose 服务重建阶段失败，请立即核查宿主机容器真实状态与磁盘空间，避免残留 Created/未启动容器。',
        notice: rolledBack
          ? undefined
          : '高危提示：请先检查 `docker ps -a` 与执行器日志，若处于半切换状态请通过宿主机 `rollback.sh` 恢复。',
        copyableCommandLabel: rolledBack ? undefined : '如需人工应急回滚，请在宿主机执行：',
        copyableCommand: rolledBack ? undefined : CLI_HOST_ROLLBACK_COMMAND,
        steps: [
          {
            title: '核查宿主机全部容器真实状态与执行器日志',
            detail: '登录宿主机检查是否存在 `Created`/`Restarting`/`Unhealthy` 容器，并查看 `jiuzhang-upgrade-executor` 报错详情。',
            command: 'docker ps -a && sudo journalctl -u jiuzhang-upgrade-executor -n 120 --no-pager',
          },
          {
            title: '检查 Docker 存储、.env 与附加网络配置',
            detail:
              '确认 `/var/lib/docker` 磁盘空间充足、发布目录 `.env` 与 `compose-overrides.d/` 无语法或端口冲突，且外部依赖网络（如 APM ClickHouse 网络）正常。',
          },
          {
            title: '排除故障后重新预检并升级',
            detail: rolledBack
              ? '确认全部核心组件与端口访问均已正常，解决根因后返回「系统升级」重新预检并再次发起全量升级。'
              : '先按上方回滚命令将环境恢复至升级前健康基线，再排查修复故障原因后重新升级。',
          },
        ],
      }

    case 'HOSTCTL_INSTALL_FAILED':
      return {
        key: 'HOSTCTL_INSTALL_FAILED',
        title: rolledBack
          ? '宿主控制组件更新失败，系统已自动回滚'
          : '宿主控制组件更新失败，如何排查与修复',
        summary: rolledBack
          ? '全量升级在执行 `install-hostctl.sh` 更新宿主控制组件时异常，系统已自动回滚至升级前状态。'
          : '宿主控制组件（`hostctl`）更新失败，请核查宿主机 systemd 状态与防火墙通道后再决定下一步操作。',
        notice: rolledBack
          ? undefined
          : '高危提示：未完成自动回滚时请勿继续重复升级，请先在宿主机核查服务状态或执行应急回滚。',
        copyableCommandLabel: rolledBack ? undefined : '如需人工应急回滚，请在宿主机执行：',
        copyableCommand: rolledBack ? undefined : CLI_HOST_ROLLBACK_COMMAND,
        steps: [
          {
            title: '查看 hostctl 安装报错日志',
            detail: '登录宿主机查看 `jiuzhang-upgrade-executor` 与 `jiuzhang-hostctl` 日志，确认 systemd 单元或防火墙工具报错原因。',
            command: 'sudo journalctl -u jiuzhang-upgrade-executor -u jiuzhang-hostctl -n 100 --no-pager',
          },
          {
            title: '核对宿主控制目录与 systemd 环境',
            detail: '确认 `systemd` 正常运行、`/usr/local/libexec/` 可写且 `/opt/jiuzhang-wdsp/current/runtime/hostctl` 属主与权限正常。',
          },
          {
            title: '修复后验证通道并重试',
            detail: rolledBack
              ? '修复宿主环境问题后，返回「系统升级」重新执行预检，确认「宿主控制与服务单元检查」通过后重试。'
              : '若服务未完整恢复，请先执行宿主机回滚命令恢复稳定版本，再排查修复后重新升级。',
          },
        ],
      }

    case 'RELEASE_SWITCH_FAILED':
      return {
        key: 'RELEASE_SWITCH_FAILED',
        title: rolledBack
          ? '发布版本目录切换失败，系统已自动回滚'
          : '发布版本目录切换失败，如何核查并修复 current 软链',
        summary: rolledBack
          ? '升级在原子切换 `/opt/jiuzhang-wdsp/current` 发布目录软链时异常，系统已回退至原发布目录。'
          : '原子切换 `/opt/jiuzhang-wdsp/current` 发布目录软链失败，请登录宿主机核查发布目录指向与容器版本是否一致。',
        notice: rolledBack
          ? undefined
          : '高危提示：请核对 `readlink -f /opt/jiuzhang-wdsp/current` 与当前运行容器镜像版本，避免目录指向与容器失配。',
        copyableCommandLabel: rolledBack ? undefined : '如需人工应急回滚，请在宿主机执行：',
        copyableCommand: rolledBack ? undefined : CLI_HOST_ROLLBACK_COMMAND,
        steps: [
          {
            title: '检查 /opt/jiuzhang-wdsp/current 软链与槽位目录',
            detail: '登录宿主机核对 `current` 软链指向与 `releases/` 目录权限及文件系统是否只读。',
            command: 'ls -la /opt/jiuzhang-wdsp && readlink -f /opt/jiuzhang-wdsp/current',
          },
          {
            title: '查看执行器提交阶段日志',
            detail: '检查 `journalctl -u jiuzhang-upgrade-executor -n 100 --no-pager`，确认切换失败的底层文件系统错误。',
          },
          {
            title: '确认一致性后重试或回滚',
            detail: '确保 `current` 软链、`.env` 与正在运行的容器版本完全一致后再重新执行预检与升级。',
          },
        ],
      }

    case 'EXECUTOR_INTERRUPTED':
      return {
        key: 'EXECUTOR_INTERRUPTED',
        title: rolledBack
          ? '宿主机升级执行异常中断，系统已完成自动回滚'
          : '宿主机升级执行异常中断，如何核查现场与开机自愈结果',
        summary: rolledBack
          ? '宿主机在全量升级期间发生断电、重启或进程异常中止，开机自愈单元已自动将系统回滚至升级前基线。'
          : '宿主机升级进程在返回终态前异常中断（如断电、宿主机重启或进程被终止），请先核查开机自愈日志与当前容器真实状态。',
        notice: rolledBack
          ? undefined
          : '高危提示：切勿在未核查宿主机容器与 `current` 目录一致性的情况下直接再次发起升级。',
        copyableCommandLabel: rolledBack ? undefined : '若核查确认需手工恢复原版本，请在宿主机执行：',
        copyableCommand: rolledBack ? undefined : CLI_HOST_ROLLBACK_COMMAND,
        steps: [
          {
            title: '检查执行器与开机自愈服务日志',
            detail: '登录宿主机查看 `jiuzhang-upgrade-executor` 与 `jiuzhang-upgrade-recovery` 日志，确认崩溃发生阶段与自愈动作。',
            command: 'sudo journalctl -u jiuzhang-upgrade-executor -u jiuzhang-upgrade-recovery -n 120 --no-pager',
          },
          {
            title: '核对所有容器状态与 current 指向',
            detail: '运行 `docker ps -a` 与 `readlink -f /opt/jiuzhang-wdsp/current`，确认无残留 `Created`/异常重启容器且目录版本与运行容器一致。',
          },
          {
            title: '确认环境稳定后再重新升级',
            detail: rolledBack
              ? '确认业务与管理面完全正常且电源/资源稳定后，返回「系统升级」重新预检并再次发起升级。'
              : '若环境处于半切换状态，先执行上方回滚命令恢复升级前加密全量备份，确认健康后再重试。',
          },
        ],
      }

    case 'CLUSTER_SPLIT_BRAIN':
      return buildSplitBrainGuide()

    case 'PRECHECK_FAILED':
      return {
        key: 'PRECHECK_FAILED',
        title: '如何排查升级前检查未通过并重试',
        summary: '升级在正式切换镜像前已被预检拦截，当前运行的系统与数据未作任何改动。',
        steps: [
          {
            title: '查看具体失败的预检项',
            detail: '点击「返回系统升级页」，选择同一升级包后点击「执行预检」，在预检列表中定位状态为「失败」的项目。',
          },
          {
            title: '按失败项提示逐项修复',
            detail: '根据失败项的具体说明完成处置（如清理磁盘、处置严重告警、等待进行中任务结束或更换匹配版本的升级包）。',
          },
          {
            title: '确认预检全绿后再升级',
            detail: '再次点击「执行预检」，确认所有关键检查项均为「通过」后重新点击「执行升级」。',
          },
        ],
      }

    case 'BACKUP_FAILED':
      return {
        key: 'BACKUP_FAILED',
        title: '如何解决升级前备份失败并重试',
        summary: '系统在切换镜像前的强制全量加密备份阶段失败，已中止升级，当前运行版本与业务不受影响。',
        steps: [
          {
            title: '查看备份任务失败明细',
            detail: '进入「系统运维 → 备份恢复」，找到本次升级自动创建的最近一条失败备份记录，查看具体报错原因。',
          },
          {
            title: '检查磁盘余量、主密钥与数据库状态',
            detail: '确认备份目录磁盘余量充足（建议 ≥ 4 GiB）、加密主密钥正常、PostgreSQL 连接稳定且无其他备份/恢复任务冲突。',
          },
          {
            title: '先验证手工备份或直接重试升级',
            detail: '排除根因后，可先在「备份恢复」验证一次全量备份成功，再回到「系统升级」重新发起升级。',
          },
        ],
      }

    case 'APPLY_FAILED':
    case 'EXECUTOR_FAILED':
    case 'IMAGE_VERIFY_FAILED':
      return {
        key: code,
        title: rolledBack ? '系统已自动回滚，如何排查根因后再次升级' : '如何排查镜像切换或组件更新失败',
        summary: rolledBack
          ? '升级在应用新镜像或启动新组件阶段遇到异常，系统已自动恢复至升级前备份状态。'
          : '宿主机执行器在加载镜像、校验签名或重建服务容器阶段失败，请先核查现场日志后再决定重试。',
        steps: [
          {
            title: '查看宿主机升级执行器日志',
            detail: '登录部署宿主机查看 `jiuzhang-upgrade-executor` 服务日志与升级工作目录结果文件，确认具体卡在镜像加载、权限迁移还是容器启动。',
          },
          {
            title: '核查所有组件容器真实运行状态',
            detail: '进入「系统运维 → 容器运维」或在宿主机执行容器状态检查，确认管理 API、前端、防护网关及边车组件均已恢复正常运行（不得停留在已创建未启动状态）。',
          },
          {
            title: '确认升级包与环境就绪后再重试',
            detail: '排除磁盘空间、镜像损坏、端口冲突或挂载权限问题后，返回「系统升级」重新执行预检并再次发起升级。',
          },
        ],
      }

    case 'MIGRATE_FAILED':
      return {
        key: 'MIGRATE_FAILED',
        title: '如何排查数据库结构迁移失败',
        summary: rolledBack
          ? '数据库结构迁移执行异常，系统已自动回滚至升级前全量备份。'
          : '数据库结构迁移执行异常，请勿重复点击升级，先核查数据库迁移状态与日志。',
        steps: [
          {
            title: '查看管理 API 迁移报错日志',
            detail: '在「系统运维 → 容器运维」查看管理 API 启动日志，定位具体报错的 SQL 迁移版本号与错误原因。',
          },
          {
            title: '检查数据库状态与权限',
            detail: '确认 PostgreSQL 磁盘空间充足、数据库非只读状态，且不存在未释放的长事务锁阻塞结构变更。',
          },
          {
            title: '确认数据已恢复一致后再升级',
            detail: '若任务未自动回滚，请点击任务行的「回滚」恢复至升级前备份，待排查并修复根因后再重新发起升级。',
          },
        ],
      }

    case 'VERIFY_FAILED':
      return {
        key: 'VERIFY_FAILED',
        title: '如何排查升级后健康校验失败',
        summary: rolledBack
          ? '新版本启动后未通过健康自检（数据库连接、缓存连接或迁移版本一致性检查），系统已自动回滚。'
          : '新版本启动后健康自检未通过，请逐项核查核心组件状态后再操作。',
        steps: [
          {
            title: '核对核心服务健康状态',
            detail: '进入「系统运维 → 运行监控」和「系统运维 → 容器运维」，检查管理 API、防护网关、PostgreSQL、Valkey 与各边车服务是否全部健康。',
          },
          {
            title: '查看失败组件日志与网络连通性',
            detail: '检查异常容器的启动日志、环境变量（`.env`）与容器附加网络是否完整保留，确认数据库迁移版本号与目标镜像一致。',
          },
          {
            title: '修复后重新预检升级',
            detail: '确认异常原因已消除且系统状态稳定后，回到「系统升级」重新执行预检并发起升级。',
          },
        ],
      }

    case 'ROLLBACK_FAILED':
      return {
        key: 'ROLLBACK_FAILED',
        title: '自动回滚失败，如何进行人工应急恢复',
        summary: '升级失败后的自动回滚未能完整完成，需要运维人员介入核查并按升级前备份手动恢复，请勿在恢复前再次发起升级。',
        notice: '高危提示：请优先保留现场日志与升级前全量备份，避免直接覆盖数据库或清空运行目录。',
        steps: [
          {
            title: '确认升级前全量备份编号',
            detail: '在「系统运维 → 备份恢复」确认本次升级前自动创建的加密全量备份完整且校验通过。',
          },
          {
            title: '排查当前容器与数据库状态',
            detail: '登录宿主机检查各容器运行状态、镜像版本及升级执行器日志，定位自动回滚中断的具体步骤。',
          },
          {
            title: '执行受控脚本回退镜像与数据',
            detail: '按运维手册在宿主机执行 `ops/upgrade/rollback.sh --restore-backup`（或使用 `ops/restore/restore.sh` 恢复升级前全量备份），待全部核心服务恢复健康后再排查原升级问题。',
          },
        ],
      }

    case 'EXECUTOR_TIMEOUT':
      return {
        key: 'EXECUTOR_TIMEOUT',
        title: '宿主机执行器超时，如何核查现场并安全处置',
        summary: '等待宿主机升级执行器返回终态结果超时，任务已按中断终结且不会自动重跑，请先核查宿主机真实版本再决定后续动作。',
        steps: [
          {
            title: '检查宿主机执行器是否仍在运行',
            detail: '登录宿主机检查 `jiuzhang-upgrade-executor` 服务状态与日志，确认容器切换是已停滞失败还是耗时较长仍在收尾。',
          },
          {
            title: '核对当前实际运行版本与组件健康',
            detail: '在宿主机检查 api、web、gateway、netmgrd 等容器的实际镜像版本和运行状态，确认服务是否健康可用。',
          },
          {
            title: '按核查结果选择回滚或重试',
            detail: '若宿主机尚未完成切换或出现半升级状态，请点击当前失败任务的「回滚」或执行宿主机回滚脚本恢复原版本；待排除超时原因后再重新升级。',
          },
        ],
      }

    case 'STANDBY_UPGRADE_FAILED':
      return {
        key: 'STANDBY_UPGRADE_FAILED',
        title: '备节点升级失败，如何修复并补升（主节点未受影响）',
        summary: 'HA 滚动升级在备节点阶段失败，系统已立即中止且未触碰主节点，当前主节点业务完全正常。',
        steps: [
          {
            title: '定位失败备节点与具体原因',
            detail: '查看上方「逐节点执行明细」（或在任务列表点击「节点明细」），确认失败的备节点名称与具体错误说明。',
          },
          {
            title: '登录故障备节点排除问题',
            detail: '检查该备节点的磁盘空间、`hasyncd` 协同代理、升级执行器日志与容器运行状态，确保备节点环境恢复正常。',
          },
          {
            title: '点击「重试节点升级」完成补升',
            detail: '在「系统升级 → 任务列表 → 节点明细」抽屉中，对该失败备节点点击「重试节点升级」；待所有备节点补升完成后再推进主节点升级。',
          },
        ],
      }

    default:
      return null
  }
}

/** 从历史或简略 failure_message 反推匹配的预检项编码 */
function inferPrecheckKeyFromMessage(message?: string | null): string | null {
  const raw = (message ?? '').trim()
  if (!raw) return null

  const dynNode = raw.match(/cluster_node_([A-Za-z0-9._-]+)/)
  if (dynNode) return `cluster_node_${dynNode[1]}`

  const zhDynNode = raw.match(/备节点升级就绪检查（([^）]+)）/)
  if (zhDynNode) return `cluster_node_${zhDynNode[1]}`

  for (const key of PRECHECK_KEYS) {
    if (raw.includes(key)) return key
  }
  for (const [key, label] of Object.entries(ALL_PRECHECK_LABELS)) {
    if (raw.includes(`${label}：`) || raw.includes(`${label}:`)) {
      return key
    }
  }
  if (raw.includes('未处置的严重告警') || raw.includes('无法查询系统告警状态')) {
    return 'no_critical_alerts'
  }
  if (raw.includes('主备双主脑裂')) {
    return 'cluster_split_brain'
  }
  if (raw.includes('不支持全量编排升级') || raw.includes('执行器能力') || raw.includes('capabilities.json')) {
    return 'executor_capability'
  }
  if (raw.includes('HA 集群暂不支持 Web 全量') || raw.includes('HA 集群全量升级')) {
    return 'ha_full_upgrade_unsupported'
  }
  if (raw.includes('hostctl') || raw.includes('宿主控制')) {
    return 'hostctl_ready'
  }
  if (raw.includes('宿主机磁盘') || raw.includes('docker_disk') || raw.includes('release_disk')) {
    return 'host_disk_space'
  }
  if (raw.includes('磁盘剩余') || raw.includes('无法获取磁盘剩余空间')) {
    return 'disk_space'
  }
  if (raw.includes('起始版本') && raw.includes('不匹配')) {
    return 'version_match'
  }
  return null
}

/** 从预检项列表中提取全部失败项对应的解决方案（用于「执行预检」面板直接展示） */
export function resolvePrecheckFailureGuides(
  items?: UpgradePrecheckItem[] | null,
  packageFileName?: string | null,
): UpgradeResolutionGuide[] {
  if (!items || items.length === 0) return []
  const seen = new Set<string>()
  const guides: UpgradeResolutionGuide[] = []
  for (const item of items) {
    if (item.result !== 'FAIL') continue
    const guide = getPrecheckItemGuide(item.name, item.message, packageFileName)
    if (guide && !seen.has(guide.key)) {
      seen.add(guide.key)
      guides.push(guide)
    }
  }
  return guides
}

/** 解析非致命升级告警（如 EXECUTOR_SELF_UPDATE_WARNING）对应的处置指引 */
export function resolveUpgradeWarningGuides(
  warnings?: UpgradeJobWarning[] | null,
  packageFileName?: string | null,
): UpgradeResolutionGuide[] {
  if (!warnings || warnings.length === 0) return []
  const seen = new Set<string>()
  const guides: UpgradeResolutionGuide[] = []
  for (const w of warnings) {
    const guide = getFailureCodeGuide(w.code, 'SUCCESS', packageFileName)
    if (guide && !seen.has(guide.key)) {
      seen.add(guide.key)
      guides.push(guide)
    }
  }
  return guides
}

/** 根据升级任务状态、失败码、失败原因与预检明细，解析最贴合的分步骤中文解决方案 */
export function resolveUpgradeFailureGuides(
  job?: Pick<UpgradeJobItem, 'status' | 'failure_code' | 'failure_message' | 'precheck'> | null,
  packageFileName?: string | null,
): UpgradeResolutionGuide[] {
  if (!job) return []

  const failedPrechecks = parseJobPrecheckItems(job.precheck).filter((it) => it.result === 'FAIL')
  const precheckGuides = resolvePrecheckFailureGuides(failedPrechecks, packageFileName)
  if (precheckGuides.length > 0) {
    return precheckGuides
  }

  const inferredKey = inferPrecheckKeyFromMessage(job.failure_message)
  if (inferredKey) {
    const inferredGuide = getPrecheckItemGuide(inferredKey, job.failure_message, packageFileName)
    if (inferredGuide) {
      return [inferredGuide]
    }
  }

  const codeGuide = getFailureCodeGuide(job.failure_code, job.status, packageFileName)
  if (codeGuide) {
    return [codeGuide]
  }

  return []
}
