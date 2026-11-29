import { isValidIPv4 } from '../../utils/stage5'
import type {
  NetworkBridgeConfig,
  NetworkDesiredConfig,
  NetworkLinkPairConfig,
  NetworkRouteConfig,
} from '../../types'

/** 介质类型展示：TP 电口 / FIBRE 光口 / UNKNOWN 未知 */
export const MEDIA_TYPE_META: Record<
  string,
  { label: string; color?: string; tone: 'tp' | 'fibre' | 'unknown' }
> = {
  TP: { label: '电口', color: 'cyan', tone: 'tp' },
  FIBRE: { label: '光口', color: 'purple', tone: 'fibre' },
  UNKNOWN: { label: '未知', tone: 'unknown' },
}

/** 物理网口角色展示 */
export const PORT_ROLE_LABEL: Record<string, string> = {
  MANAGEMENT: '管理口',
  TRAFFIC: '业务口',
  MIRROR: '镜像口',
}

/** 执行状态展示（边车 network-status.json 的 state 取值） */
export const STATE_META: Record<string, { label: string; color?: string }> = {
  ok: { label: '成功', color: 'green' },
  error: { label: '失败', color: 'red' },
  skipped: { label: '跳过' },
}

/** 端口联动状态机展示（netmgrd link_pairs[].state 取值） */
export const LINK_PAIR_STATE_META: Record<string, { label: string; color?: string }> = {
  BOTH_UP: { label: '正常', color: 'green' },
  PROPAGATED_DOWN: { label: '已联动断开', color: 'orange' },
  SUPPRESSED: { label: '已抑制', color: 'red' },
}

/** 透明串接牵引运行状态展示（netmgrd transparent.state 取值） */
export const TRANSPARENT_STATE_META: Record<string, { label: string; color?: string }> = {
  ACTIVE: { label: '牵引生效', color: 'green' },
  INACTIVE: { label: '未启用' },
  DEGRADED: { label: '已降级', color: 'red' },
}

/** 端口联动参数缺省值（与服务端/netmgrd 一致，开启时预填） */
export const DEFAULT_LINK_PAIR: NetworkLinkPairConfig = {
  enabled: true,
  hold_down_ms: 1000,
  hold_up_ms: 5000,
  max_flaps_per_hour: 20,
}

/** 网桥名校验：与后端 netconfig.go 一致，仅允许 br0 ~ br99 */
export const BRIDGE_NAME_PATTERN = /^br\d{1,2}$/

/** 只读详情抽屉中文字段名（覆盖网桥/路由/回执/端口联动 5 张表全部字段） */
export const DETAIL_FIELD_LABELS: Record<string, string> = {
  name: '网桥名称',
  ports: '成员口',
  link_pair: '端口联动配置',
  enabled: '启用状态',
  hold_down_ms: '故障判定（ms）',
  hold_up_ms: '恢复判定（ms）',
  max_flaps_per_hour: '每小时联动上限',
  dst: '目的网段',
  via: '下一跳网关',
  state: '运行状态',
  message: '执行信息',
  bridge: '关联网桥',
  down_port: '故障口',
  propagated_port: '配对口',
  propagated_by_linkpair: '由联动机制断开',
  flap_count_hour: '近 1 小时联动次数',
  last_event_at: '最近事件时间',
}

/** 只读详情抽屉状态值中文映射 */
export const DETAIL_VALUE_LABELS: Record<string, Record<string, string>> = {
  state: {
    ok: '成功',
    error: '失败',
    skipped: '跳过',
    BOTH_UP: '正常',
    PROPAGATED_DOWN: '已联动断开',
    SUPPRESSED: '已抑制',
  },
}

/** 严格 IPv4 CIDR 校验（与后端 netconfig.go net.ParseCIDR + To4 一致，拒绝 IPv6） */
export function isIPv4CIDR(raw: string): boolean {
  const s = raw.trim()
  const parts = s.split('/')
  if (parts.length !== 2) return false
  const [addr, bits] = parts
  if (!isValidIPv4(addr)) return false
  if (!/^\d+$/.test(bits) || (bits.length > 1 && bits[0] === '0')) return false
  const n = Number(bits)
  return n >= 0 && n <= 32
}

/** 取最小未使用的 br0~br99 编号作为新建网桥的建议名 */
export function suggestBridgeName(bridges: NetworkBridgeConfig[]): string {
  const used = new Set(bridges.map((b) => b.name))
  for (let i = 0; i <= 99; i++) {
    const name = `br${i}`
    if (!used.has(name)) return name
  }
  return ''
}

/** 服务端 desired 允许缺省/null 字段，本地统一归一化为完整结构 */
export function normalizeDesired(d?: Partial<NetworkDesiredConfig> | null): NetworkDesiredConfig {
  return {
    bridges: d?.bridges ?? [],
    ip_forward: d?.ip_forward ?? false,
    routes: d?.routes ?? [],
  }
}

/** 物理口速率紧凑格式化：10000 -> 10G，1000 -> 1G，2500 -> 2.5G，100 -> 100M */
export function formatLinkSpeed(speed?: number, operstate?: string, present = true): string {
  if (!present) return '离线'
  if (operstate && operstate.toLowerCase() !== 'up') return 'DOWN'
  if (!speed || speed <= 0) return 'UP'
  if (speed >= 1000) {
    const gbps = speed / 1000
    return Number.isInteger(gbps) ? `${gbps}G` : `${gbps.toFixed(1)}G`
  }
  return `${speed}M`
}

export interface ConfigDiffChip {
  key: string
  label: string
  tone: 'add' | 'remove' | 'modify'
}

function linkPairSignature(lp?: NetworkLinkPairConfig | null): string {
  if (!lp?.enabled) return 'off'
  return `on:${lp.hold_down_ms}:${lp.hold_up_ms}:${lp.max_flaps_per_hour}`
}

function sameBridgePorts(a: string[], b: string[]): boolean {
  if (a.length !== b.length) return false
  return a.every((item, idx) => item === b[idx])
}

/**
 * 计算本地草稿与服务端期望配置的差异摘要（仅用于底部变更栏展示，不输出裸网桥/端口名以避免单测文本碰撞）
 */
export function computeConfigDiff(
  baseline: NetworkDesiredConfig,
  current: NetworkDesiredConfig,
): ConfigDiffChip[] {
  const chips: ConfigDiffChip[] = []

  const baseBridgeMap = new Map<string, NetworkBridgeConfig>()
  for (const b of baseline.bridges) baseBridgeMap.set(b.name, b)
  const currBridgeMap = new Map<string, NetworkBridgeConfig>()
  for (const b of current.bridges) currBridgeMap.set(b.name, b)

  let addedBridges = 0
  let removedBridges = 0
  let linkPairChanged = 0
  let bridgePortsChanged = 0

  for (const [name, curr] of currBridgeMap) {
    const prev = baseBridgeMap.get(name)
    if (!prev) {
      addedBridges++
    } else {
      if (!sameBridgePorts(prev.ports, curr.ports)) bridgePortsChanged++
      if (linkPairSignature(prev.link_pair) !== linkPairSignature(curr.link_pair)) {
        linkPairChanged++
      }
    }
  }
  for (const name of baseBridgeMap.keys()) {
    if (!currBridgeMap.has(name)) removedBridges++
  }

  if (addedBridges > 0) {
    chips.push({ key: 'br-add', label: `新增网桥 +${addedBridges}`, tone: 'add' })
  }
  if (removedBridges > 0) {
    chips.push({ key: 'br-del', label: `移除网桥 -${removedBridges}`, tone: 'remove' })
  }
  if (bridgePortsChanged > 0) {
    chips.push({ key: 'br-ports', label: `成员口变更 ${bridgePortsChanged}`, tone: 'modify' })
  }
  if (linkPairChanged > 0) {
    chips.push({
      key: 'br-lp',
      label: linkPairChanged > 1 ? `端口联动变更 ${linkPairChanged}` : '端口联动变更',
      tone: 'modify',
    })
  }

  if (baseline.ip_forward !== current.ip_forward) {
    chips.push({
      key: 'ip-fwd',
      label: current.ip_forward ? '三层转发 开启' : '三层转发 关闭',
      tone: 'modify',
    })
  }

  const baseRouteMap = new Map<string, NetworkRouteConfig>()
  for (const r of baseline.routes) baseRouteMap.set(r.dst, r)
  const currRouteMap = new Map<string, NetworkRouteConfig>()
  for (const r of current.routes) currRouteMap.set(r.dst, r)

  let addedRoutes = 0
  let removedRoutes = 0
  let modifiedRoutes = 0
  for (const [dst, curr] of currRouteMap) {
    const prev = baseRouteMap.get(dst)
    if (!prev) addedRoutes++
    else if (prev.via !== curr.via) modifiedRoutes++
  }
  for (const dst of baseRouteMap.keys()) {
    if (!currRouteMap.has(dst)) removedRoutes++
  }

  if (addedRoutes > 0) {
    chips.push({ key: 'rt-add', label: `新增路由 +${addedRoutes}`, tone: 'add' })
  }
  if (removedRoutes > 0) {
    chips.push({ key: 'rt-del', label: `移除路由 -${removedRoutes}`, tone: 'remove' })
  }
  if (modifiedRoutes > 0) {
    chips.push({ key: 'rt-mod', label: `修改路由 ${modifiedRoutes}`, tone: 'modify' })
  }

  if (chips.length === 0) {
    chips.push({ key: 'changed', label: '草稿已编辑', tone: 'modify' })
  }

  return chips
}
