export type CustomRulePhase = 1 | 2 | 3 | 4
export type CustomRuleDirection = 'request' | 'response'

/** 阶段 1：请求头/请求行/URI/Cookie 等变量 */
export const REQUEST_HEADER_VARIABLES = [
  'REQUEST_URI',
  'REQUEST_METHOD',
  'REQUEST_HEADERS',
  'REQUEST_HEADERS_NAMES',
  'REQUEST_COOKIES',
  'ARGS_GET',
  'QUERY_STRING',
  'REQUEST_FILENAME',
  'REQUEST_BASENAME',
  'REMOTE_ADDR',
  'HTTP_USER_AGENT',
  'CONTENT_TYPE',
  'REQUEST_PROTOCOL',
  'REQUEST_LINE',
] as const

/** 阶段 2：依赖请求体解析的检测变量（与后端 customrules.InferPhase 保持严格一致） */
export const REQUEST_BODY_VARIABLES = [
  'ARGS',
  'ARGS_POST',
  'ARGS_NAMES',
  'REQUEST_BODY',
] as const

/** 阶段 3：响应头/响应状态码/响应内容类型等变量 */
export const RESPONSE_HEADER_VARIABLES = [
  'RESPONSE_STATUS',
  'RESPONSE_HEADERS',
  'RESPONSE_HEADERS_NAMES',
  'RESPONSE_CONTENT_TYPE',
  'RESPONSE_PROTOCOL',
] as const

/** 阶段 4：响应体与响应体长度变量 */
export const RESPONSE_BODY_VARIABLES = [
  'RESPONSE_BODY',
  'RESPONSE_CONTENT_LENGTH',
] as const

const REQUEST_HEADER_SET = new Set<string>(REQUEST_HEADER_VARIABLES)
const REQUEST_BODY_SET = new Set<string>(REQUEST_BODY_VARIABLES)
const RESPONSE_HEADER_SET = new Set<string>(RESPONSE_HEADER_VARIABLES)
const RESPONSE_BODY_SET = new Set<string>(RESPONSE_BODY_VARIABLES)

/** 全部允许的检测变量基名（25 项：18 请求 + 7 响应，与后端 allowedVariables 严格一致） */
export const ALLOWED_CUSTOM_RULE_VARIABLES = new Set<string>([
  ...REQUEST_HEADER_VARIABLES,
  ...REQUEST_BODY_VARIABLES,
  ...RESPONSE_HEADER_VARIABLES,
  ...RESPONSE_BODY_VARIABLES,
])

/** 支持 :selector 子字段选择的集合变量（与后端 selectableVariables / Coraza CanBeSelected 严格一致） */
export const SELECTABLE_CUSTOM_RULE_VARIABLES = new Set<string>([
  'ARGS',
  'ARGS_GET',
  'ARGS_POST',
  'ARGS_NAMES',
  'REQUEST_HEADERS',
  'REQUEST_HEADERS_NAMES',
  'REQUEST_COOKIES',
  'REQUEST_COOKIES_NAMES',
  'RESPONSE_HEADERS',
  'RESPONSE_HEADERS_NAMES',
])

/** 检测变量形态校验（与后端 customrules.variablePattern 严格一致） */
export const CUSTOM_RULE_VARIABLE_PATTERN = /^[A-Z_]+(:[A-Za-z0-9_.-]+)?$/

/** 选择器子字段名校验 */
export const CUSTOM_RULE_SELECTOR_PATTERN = /^[A-Za-z0-9_.-]+$/

export interface CustomRuleVariableGroup {
  key: 'request_header' | 'request_body' | 'response_header' | 'response_body'
  label: string
  phase: CustomRulePhase
  direction: CustomRuleDirection
  variables: readonly string[]
}

/** 4 阶段分组选项元数据（用于表单分组下拉与填写说明速查表） */
export const CUSTOM_RULE_VARIABLE_GROUPS: readonly CustomRuleVariableGroup[] = [
  {
    key: 'request_header',
    label: '请求头变量 · 阶段 1',
    phase: 1,
    direction: 'request',
    variables: REQUEST_HEADER_VARIABLES,
  },
  {
    key: 'request_body',
    label: '请求体变量 · 阶段 2',
    phase: 2,
    direction: 'request',
    variables: REQUEST_BODY_VARIABLES,
  },
  {
    key: 'response_header',
    label: '响应头变量 · 阶段 3',
    phase: 3,
    direction: 'response',
    variables: RESPONSE_HEADER_VARIABLES,
  },
  {
    key: 'response_body',
    label: '响应体变量 · 阶段 4',
    phase: 4,
    direction: 'response',
    variables: RESPONSE_BODY_VARIABLES,
  },
]

/** 提取变量基础名（忽略 :selector 后缀） */
export function getVariableBaseName(variable: string): string {
  const idx = variable.indexOf(':')
  return idx >= 0 ? variable.slice(0, idx) : variable
}

/** 判断单个变量属于请求侧、响应侧还是未知 */
export function getVariableDirection(variable: string): CustomRuleDirection | 'unknown' {
  const base = getVariableBaseName(variable.trim())
  if (REQUEST_HEADER_SET.has(base) || REQUEST_BODY_SET.has(base)) return 'request'
  if (RESPONSE_HEADER_SET.has(base) || RESPONSE_BODY_SET.has(base)) return 'response'
  return 'unknown'
}

/** 判断目标变量列表是否同时混选了请求变量与响应变量 */
export function hasMixedRequestResponseVariables(targetVariables?: string[]): boolean {
  if (!targetVariables || targetVariables.length < 2) return false
  let hasRequest = false
  let hasResponse = false
  for (const variable of targetVariables) {
    const dir = getVariableDirection(variable)
    if (dir === 'request') hasRequest = true
    else if (dir === 'response') hasResponse = true
    if (hasRequest && hasResponse) return true
  }
  return false
}

/**
 * 校验检测变量列表（与后端 ValidateInput 保持一致）：
 * - 非空
 * - 格式符合 变量名[:子字段]
 * - 基变量属于白名单（25 项）
 * - 带 :selector 时基变量必须为集合变量
 * - 不可同时混选请求变量与响应变量
 */
export function validateTargetVariables(targetVariables?: string[]): string | null {
  if (!targetVariables || targetVariables.length === 0) {
    return '至少选择一个检测变量'
  }
  for (const raw of targetVariables) {
    const v = raw.trim()
    if (!CUSTOM_RULE_VARIABLE_PATTERN.test(v)) {
      return `检测变量格式非法「${raw}」（仅允许 变量名 或 变量名:子字段，子字段仅限字母、数字及 _ . -）`
    }
    const colonIdx = v.indexOf(':')
    const base = colonIdx >= 0 ? v.slice(0, colonIdx) : v
    if (!ALLOWED_CUSTOM_RULE_VARIABLES.has(base)) {
      return `不支持的检测变量「${raw}」`
    }
    if (colonIdx >= 0 && !SELECTABLE_CUSTOM_RULE_VARIABLES.has(base)) {
      return `检测变量「${raw}」不支持 :子字段 选择器，仅集合变量（如 REQUEST_HEADERS、RESPONSE_HEADERS、ARGS 等）支持指定子字段`
    }
  }
  if (hasMixedRequestResponseVariables(targetVariables)) {
    return '不可在同一条规则中混选请求变量与响应变量（单条规则中变量为「或」关系，请求与响应分属不同阶段，请拆分为两条规则）'
  }
  return null
}

/**
 * 根据检测变量自动推导自定义规则执行阶段（与后端 customrules.InferPhase 严格一致）：
 * - 包含响应体变量（RESPONSE_BODY / RESPONSE_CONTENT_LENGTH）→ 4（响应体）
 * - 包含响应头/状态码变量（RESPONSE_STATUS / RESPONSE_HEADERS* / RESPONSE_CONTENT_TYPE / RESPONSE_PROTOCOL）→ 3（响应头）
 * - 包含请求体变量（REQUEST_BODY / ARGS_POST / ARGS / ARGS_NAMES，支持 :selector 后缀）→ 2（请求体）
 * - 其余请求头/请求行/URI/Cookie 等变量（或为空时）→ 1（请求头）
 */
export function inferCustomRulePhase(targetVariables?: string[]): CustomRulePhase {
  if (!targetVariables || targetVariables.length === 0) return 1
  let maxPhase: CustomRulePhase = 1
  for (const variable of targetVariables) {
    const base = getVariableBaseName(variable.trim())
    let phase: CustomRulePhase = 1
    if (RESPONSE_BODY_SET.has(base)) {
      phase = 4
    } else if (RESPONSE_HEADER_SET.has(base)) {
      phase = 3
    } else if (REQUEST_BODY_SET.has(base)) {
      phase = 2
    }
    if (phase > maxPhase) {
      maxPhase = phase
    }
  }
  return maxPhase
}

const PHASE_LABELS: Record<number, string> = {
  1: '阶段 1（请求头）',
  2: '阶段 2（请求体）',
  3: '阶段 3（响应头）',
  4: '阶段 4（响应体）',
  5: '阶段 5（日志）',
}

/** 格式化执行阶段中文标签（兼容历史 1-5 阶段记录） */
export function formatCustomRulePhase(phase?: number): string {
  if (phase === undefined || phase === null) return '-'
  return PHASE_LABELS[phase] ?? `阶段 ${phase}`
}

/** 列表与卡片展示用的精简阶段徽标元数据 */
export function getCustomRulePhaseBadge(phase?: number): { label: string; color: string } {
  switch (phase) {
    case 1:
      return { label: '请求 · 阶段 1', color: 'blue' }
    case 2:
      return { label: '请求 · 阶段 2', color: 'cyan' }
    case 3:
      return { label: '响应 · 阶段 3', color: 'purple' }
    case 4:
      return { label: '响应 · 阶段 4', color: 'magenta' }
    case 5:
      return { label: '日志 · 阶段 5', color: 'default' }
    default:
      return { label: phase ? `阶段 ${phase}` : '-', color: 'default' }
  }
}

export interface AutoPhaseNotice {
  phase: CustomRulePhase
  type: 'info' | 'error'
  text: string
  description?: string
}

/** 表单内面向用户的自动生效时机提示文案 */
export function getAutoPhaseNotice(targetVariables?: string[]): AutoPhaseNotice {
  const phase = inferCustomRulePhase(targetVariables)
  if (hasMixedRequestResponseVariables(targetVariables)) {
    return {
      phase,
      type: 'error',
      text: '检测到同时选择了请求变量与响应变量，请拆分为两条规则',
      description:
        '单条规则中多个变量为「或」关系，请求与响应分属不同处理阶段，网关不支持混选请求变量与响应变量。',
    }
  }
  if (phase === 4) {
    return {
      phase: 4,
      type: 'info',
      text: '自动生效时机：响应体阶段（支持检测 HTML/JSON/XML/JS/纯文本等响应体）',
      description:
        '单次最多检查前 512KB，不阻塞 SSE 流式响应；命中「阻断」将返回 403 且不泄露源站响应体。若源站开启 gzip 压缩，需在站点配置关闭回源压缩（Accept-Encoding）。',
    }
  }
  if (phase === 3) {
    return {
      phase: 3,
      type: 'info',
      text: '自动生效时机：响应头阶段（支持检测响应状态码、响应头与内容类型）',
      description:
        '在源站返回响应头后执行；命中「阻断」将返回 403 且不泄露源站响应体。',
    }
  }
  if (phase === 2) {
    return {
      phase: 2,
      type: 'info',
      text: '自动生效时机：请求体阶段（支持检测 POST/JSON 请求体，优先于内置防护规则生效）',
    }
  }
  return {
    phase: 1,
    type: 'info',
    text: '自动生效时机：请求头阶段（优先于内置防护规则生效）',
  }
}
