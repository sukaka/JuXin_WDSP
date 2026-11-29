export const RULE_ID_MIN = 7100000
export const RULE_ID_MAX = 7199999

/** 后端 customrules.allowedOperators 白名单（pmFromFile 被后端禁用，不下放） */
export const OPERATOR_OPTIONS = [
  { value: 'rx', label: '正则匹配' },
  { value: 'pm', label: '多关键词匹配' },
  { value: 'streq', label: '完全相等' },
  { value: 'contains', label: '包含' },
  { value: 'beginsWith', label: '开头匹配' },
  { value: 'endsWith', label: '结尾匹配' },
  { value: 'eq', label: '数值相等' },
  { value: 'ne', label: '数值不等' },
  { value: 'gt', label: '大于' },
  { value: 'lt', label: '小于' },
  { value: 'ge', label: '大于等于' },
  { value: 'le', label: '小于等于' },
  { value: 'ipMatch', label: 'IP 匹配' },
  { value: 'detectSQLi', label: 'SQL 注入检测' },
  { value: 'detectXSS', label: '跨站脚本检测' },
  { value: 'validateUrlEncoding', label: 'URL 编码校验' },
  { value: 'validateUtf8Encoding', label: 'UTF-8 编码校验' },
] as const

export const OPERATOR_LABEL_MAP: Record<string, string> = Object.fromEntries(
  OPERATOR_OPTIONS.map((o) => [o.value, o.label]),
)

/** 无需匹配内容的操作符 */
export const NO_VALUE_OPERATORS: readonly string[] = [
  'detectSQLi',
  'detectXSS',
  'validateUrlEncoding',
  'validateUtf8Encoding',
]
