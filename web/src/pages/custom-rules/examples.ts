import type { CustomRuleAction } from '../../types'
import { inferCustomRulePhase, type CustomRuleDirection, type CustomRulePhase } from './phase'

export interface CustomRuleExample {
  id: string
  direction: CustomRuleDirection
  phase: CustomRulePhase
  title: string
  summary: string
  name: string
  description: string
  attack_type: string
  severity: 'CRITICAL' | 'ERROR' | 'WARNING' | 'NOTICE'
  operator: string
  operator_value: string
  target_variables: string[]
  action: CustomRuleAction
  tags: string[]
}

function defineExample(
  input: Omit<CustomRuleExample, 'phase'>,
): CustomRuleExample {
  return {
    ...input,
    phase: inferCustomRulePhase(input.target_variables),
  }
}

/** 请求检测规范案例（5 例：覆盖阶段 1 请求头与阶段 2 请求体/参数） */
export const REQUEST_RULE_EXAMPLES: readonly CustomRuleExample[] = [
  defineExample({
    id: 'req-admin-path-probe',
    direction: 'request',
    title: '阻断敏感管理路径探测',
    summary: '拦截对后台入口、监控端点、Swagger 文档等高危管理路径的外部直接探测。',
    name: '阻断敏感管理路径探测',
    description: '拦截访问 /admin、/actuator、/druid、/swagger-ui 等常见后台或调试路径的请求',
    attack_type: 'SCANNER_DETECTION',
    severity: 'WARNING',
    operator: 'rx',
    operator_value: '(?i)^/(?:admin|actuator|druid|swagger-ui)(?:/|$)',
    target_variables: ['REQUEST_URI'],
    action: 'BLOCK',
    tags: ['admin-probe', 'request'],
  }),
  defineExample({
    id: 'req-scanner-ua',
    direction: 'request',
    title: '拦截安全扫描器 User-Agent',
    summary: '使用 REQUEST_HEADERS:User-Agent 精确匹配指定请求头，阻断常见自动化扫描工具。',
    name: '拦截安全扫描器 User-Agent',
    description: '识别并阻断携带 sqlmap、nikto、nuclei、masscan 等特征的扫描器请求',
    attack_type: 'SCANNER_DETECTION',
    severity: 'ERROR',
    operator: 'rx',
    operator_value: '(?i)(?:sqlmap|nikto|nuclei|masscan|acunetix|dirbuster)',
    target_variables: ['REQUEST_HEADERS:User-Agent'],
    action: 'BLOCK',
    tags: ['scanner-ua', 'request'],
  }),
  defineExample({
    id: 'req-sqli-union-select',
    direction: 'request',
    title: '拦截 SQL 联合查询注入',
    summary: '检测全部参数（自动覆盖 Query 查询参数、表单与 JSON 请求体）中的 UNION SELECT 注入特征。',
    name: '拦截 SQL 联合查询注入',
    description: '拦截请求参数中包含 UNION SELECT / UNION ALL SELECT 联合查询特征的 SQL 注入尝试',
    attack_type: 'SQL_INJECTION',
    severity: 'CRITICAL',
    operator: 'rx',
    operator_value: '(?i)\\bunion\\s+(?:all\\s+)?select\\b',
    target_variables: ['ARGS'],
    action: 'BLOCK',
    tags: ['sqli-union', 'request'],
  }),
  defineExample({
    id: 'req-ssrf-cloud-metadata',
    direction: 'request',
    title: '阻断云元数据 SSRF 探测',
    summary: '检测请求体与表单参数中是否携带云主机元数据内网地址 169.254.169.254，防止 SSRF 窃取凭据。',
    name: '阻断云元数据 SSRF 探测',
    description: '拦截 POST 请求体或表单参数中包含云元数据地址 169.254.169.254 的 SSRF 探测请求',
    attack_type: 'SSRF',
    severity: 'CRITICAL',
    operator: 'contains',
    operator_value: '169.254.169.254',
    target_variables: ['REQUEST_BODY', 'ARGS_POST'],
    action: 'BLOCK',
    tags: ['ssrf-metadata', 'request'],
  }),
  defineExample({
    id: 'req-builtin-detect-sqli',
    direction: 'request',
    title: '内置引擎检测请求参数 SQL 注入',
    summary: '调用内置 libinjection SQL 注入词法检测引擎，无需手写正则，建议先以「观察」模式试运行。',
    name: '内置引擎检测请求参数 SQL 注入',
    description: '使用内置 SQL 注入检测引擎观测全部请求参数中的 SQL 注入载荷（无需填写匹配内容）',
    attack_type: 'SQL_INJECTION',
    severity: 'ERROR',
    operator: 'detectSQLi',
    operator_value: '',
    target_variables: ['ARGS'],
    action: 'OBSERVE',
    tags: ['libinjection-sqli', 'request'],
  }),
]

/** 响应检测规范案例（5 例：覆盖阶段 3 响应头/状态码与阶段 4 响应体） */
export const RESPONSE_RULE_EXAMPLES: readonly CustomRuleExample[] = [
  defineExample({
    id: 'resp-5xx-status',
    direction: 'response',
    title: '监测源站 5xx 异常响应',
    summary: '在响应头阶段监测源站返回的 500~599 异常状态码，以「观察」模式记录事件，辅助发现故障与报错利用。',
    name: '监测源站 5xx 异常响应',
    description: '记录源站返回 5xx 状态码的响应事件，便于及时发现服务异常或探测引发的内部错误',
    attack_type: 'INFORMATION_DISCLOSURE',
    severity: 'WARNING',
    operator: 'rx',
    operator_value: '^5\\d{2}$',
    target_variables: ['RESPONSE_STATUS'],
    action: 'OBSERVE',
    tags: ['resp-5xx', 'response'],
  }),
  defineExample({
    id: 'resp-debug-header-leak',
    direction: 'response',
    title: '拦截内部调试响应头泄露',
    summary: '检查响应头名称集合，阻断源站误透出的 X-Debug / X-Stacktrace / X-Internal 等内部调试头。',
    name: '拦截内部调试响应头泄露',
    description: '拦截响应中包含 X-Debug、X-Stacktrace、X-Internal 前缀调试响应头的返回包',
    attack_type: 'INFORMATION_DISCLOSURE',
    severity: 'ERROR',
    operator: 'rx',
    operator_value: '(?i)^x-(?:debug|stacktrace|internal)',
    target_variables: ['RESPONSE_HEADERS_NAMES'],
    action: 'BLOCK',
    tags: ['resp-debug-header', 'response'],
  }),
  defineExample({
    id: 'resp-wildcard-cors',
    direction: 'response',
    title: '监测宽泛 CORS 响应头',
    summary: '使用 RESPONSE_HEADERS:Access-Control-Allow-Origin 精确检测跨域响应头是否为通配符 *，及时发现宽松跨域配置。',
    name: '监测宽泛 CORS 响应头',
    description: '观测源站返回 Access-Control-Allow-Origin: * 的宽泛跨域响应，辅助排查安全配置风险',
    attack_type: 'INFORMATION_DISCLOSURE',
    severity: 'WARNING',
    operator: 'streq',
    operator_value: '*',
    target_variables: ['RESPONSE_HEADERS:Access-Control-Allow-Origin'],
    action: 'OBSERVE',
    tags: ['resp-cors-wildcard', 'response'],
  }),
  defineExample({
    id: 'resp-db-error-stack-leak',
    direction: 'response',
    title: '阻断数据库报错与堆栈泄露',
    summary: '在响应体阶段拦截 HTML/JSON/纯文本中泄露的 SQL 报错与 Java 异常堆栈，阻断后返回 403 且不泄露源站正文。',
    name: '阻断数据库报错与堆栈泄露',
    description: '拦截响应体中暴露的 SQLSTATE、MySQL/Oracle/PostgreSQL 报错及 Java 空指针堆栈信息',
    attack_type: 'INFORMATION_DISCLOSURE',
    severity: 'CRITICAL',
    operator: 'rx',
    operator_value:
      '(?i)(?:SQLSTATE\\[[0-9A-Z]+\\]|You have an error in your SQL syntax|ORA-\\d{5}|pg_query\\(\\):|NullPointerException\\s+at\\s+)',
    target_variables: ['RESPONSE_BODY'],
    action: 'BLOCK',
    tags: ['resp-db-leak', 'response'],
  }),
  defineExample({
    id: 'resp-private-key-leak',
    direction: 'response',
    title: '阻断响应体明文私钥外泄',
    summary: '拦截源站误将 PEM 格式 RSA/EC/OpenSSH 私钥直接输出到响应体的严重信息泄露事件。',
    name: '阻断响应体明文私钥外泄',
    description: '阻断响应体中包含明文 PEM 私钥头（RSA/EC/OPENSSH PRIVATE KEY）的敏感内容外泄',
    attack_type: 'INFORMATION_DISCLOSURE',
    severity: 'CRITICAL',
    operator: 'rx',
    operator_value: '-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----',
    target_variables: ['RESPONSE_BODY'],
    action: 'BLOCK',
    tags: ['resp-private-key', 'response'],
  }),
]

/** 全部规范案例（5 请求 + 5 响应） */
export const CUSTOM_RULE_EXAMPLES: readonly CustomRuleExample[] = [
  ...REQUEST_RULE_EXAMPLES,
  ...RESPONSE_RULE_EXAMPLES,
]
