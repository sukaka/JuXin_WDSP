// 阶段7 AI 模块通用展示元数据（状态/类型 → 中文标签 + 颜色）
import type { AiSseEvent } from '../api/ai'

export const AI_TASK_TYPE_META: Record<string, { color: string; label: string }> = {
  EVENT_ANALYSIS: { color: 'red', label: '事件分析' },
  FALSE_POSITIVE_ANALYSIS: { color: 'orange', label: '误报分析' },
  RULE_EXPLANATION: { color: 'blue', label: '规则解释' },
  ATTACK_PROFILE: { color: 'volcano', label: '攻击画像' },
  ATTACK_CHAIN: { color: 'purple', label: '攻击链' },
  ROOT_CAUSE_ANALYSIS: { color: 'geekblue', label: '根因分析' },
  LOG_QUERY: { color: 'cyan', label: '日志查询' },
  STATISTICS_QUERY: { color: 'cyan', label: '统计查询' },
  POLICY_RECOMMENDATION: { color: 'gold', label: '策略建议' },
  WHAT_IF_ANALYSIS: { color: 'gold', label: '情景模拟' },
  DRAFT_EXCEPTION: { color: 'lime', label: '例外草稿' },
  DRAFT_BLACKLIST: { color: 'lime', label: '黑名单草稿' },
  DRAFT_CC_POLICY: { color: 'lime', label: '频率策略草稿' },
  DRAFT_CUSTOM_RULE: { color: 'lime', label: '自定义规则草稿' },
  REPORT_SUMMARY: { color: 'green', label: '报告总结' },
  API_SECURITY_ANALYSIS: { color: 'purple', label: 'API 安全分析' },
  GENERAL_SECURITY_QA: { color: 'blue', label: '安全问答' },
}

export const AI_TASK_STATUS_META: Record<string, { color: string; label: string }> = {
  PENDING: { color: 'default', label: '等待中' },
  PLANNING: { color: 'processing', label: '规划中' },
  RUNNING: { color: 'processing', label: '执行中' },
  WAITING_TOOL: { color: 'processing', label: '等待工具' },
  COMPOSING: { color: 'processing', label: '生成回答' },
  SUCCESS: { color: 'success', label: '成功' },
  PARTIAL_SUCCESS: { color: 'warning', label: '部分成功' },
  FAILED: { color: 'error', label: '失败' },
  CANCELLED: { color: 'default', label: '已取消' },
}

export const AI_RISK_META: Record<string, { color: string; label: string }> = {
  LOW: { color: 'green', label: '低' },
  MEDIUM: { color: 'orange', label: '中' },
  HIGH: { color: 'red', label: '高' },
  CRITICAL: { color: 'volcano', label: '严重' },
}

export const AI_DRAFT_TYPE_META: Record<string, { color: string; label: string }> = {
  EXCEPTION: { color: 'blue', label: '例外策略' },
  BLACKLIST: { color: 'red', label: '黑名单' },
  CC_POLICY: { color: 'orange', label: '频率策略' },
  CUSTOM_RULE: { color: 'purple', label: '自定义规则' },
  POLICY_CHANGE: { color: 'gold', label: '策略变更' },
  REPORT_SUMMARY: { color: 'green', label: '报告总结' },
  NOISE_REDUCTION: { color: 'cyan', label: '智能降噪' },
}

export const AI_DRAFT_STATUS_META: Record<string, { color: string; label: string }> = {
  DRAFT: { color: 'warning', label: '草稿未生效' },
  PENDING_REVIEW: { color: 'processing', label: '待审核' },
  ACCEPTED: { color: 'success', label: '已采纳' },
  REJECTED: { color: 'default', label: '已废弃' },
  EXPIRED: { color: 'default', label: '已过期' },
}

/** 草稿类型 → 采纳后人工创建/发布的对应业务页面（采纳不落配置，仅给跳转入口） */
export const AI_DRAFT_TARGET_ROUTES: Record<string, { path: string; label: string }> = {
  EXCEPTION: { path: '/exceptions', label: '例外策略' },
  BLACKLIST: { path: '/access-rules', label: '访问控制（黑名单）' },
  CC_POLICY: { path: '/rate-limit', label: '频率限制' },
  CUSTOM_RULE: { path: '/custom-rules', label: '自定义规则' },
}

/** 草稿可被采纳/拒绝的状态（与后端 ai_recommendations 状态机一致） */
export const AI_DRAFT_ACTIONABLE_STATUSES = ['DRAFT', 'PENDING_REVIEW']

export const AI_PROMPT_TYPE_META: Record<string, { color: string; label: string }> = {
  SYSTEM: { color: 'geekblue', label: '系统' },
  ORCHESTRATOR: { color: 'purple', label: '编排器' },
  AGENT: { color: 'blue', label: '智能体' },
  TOOL: { color: 'cyan', label: '工具' },
  TASK: { color: 'gold', label: '任务' },
  SAFETY: { color: 'red', label: '安全' },
  EVALUATION: { color: 'green', label: '评估' },
}

export const AI_TOOL_RISK_META: Record<string, { color: string; label: string }> = {
  READ_ONLY: { color: 'green', label: '只读' },
  DRAFT_ONLY: { color: 'orange', label: '仅草稿' },
  REQUIRES_CONFIRMATION: { color: 'red', label: '需确认' },
  PROHIBITED: { color: 'volcano', label: '禁止' },
}

export const AI_MEMORY_SCOPE_META: Record<string, { color: string; label: string }> = {
  SESSION: { color: 'cyan', label: '会话' },
  PROJECT: { color: 'blue', label: '项目' },
  LONG_TERM: { color: 'purple', label: '长期' },
}

export const AI_MEMORY_CONFIDENCE_META: Record<string, { color: string; label: string }> = {
  USER_CONFIRMED: { color: 'green', label: '用户确认' },
  SYSTEM_CONFIRMED: { color: 'blue', label: '系统确认' },
  AI_INFERRED: { color: 'orange', label: '智能推测' },
}

export const AI_PROVIDER_TYPE_META: Record<string, { color: string; label: string }> = {
  openai_compatible: { color: 'blue', label: '开放兼容协议' },
  anthropic: { color: 'purple', label: 'Anthropic 协议' },
  ollama: { color: 'green', label: '本地推理服务' },
  local: { color: 'cyan', label: '本地模型' },
}

export const AI_AGENT_NAMES: Record<string, string> = {
  dispatcher: '总调度智能体',
  security_event: '安全事件智能体',
  log_analysis: '日志分析智能体',
  waf_policy: '防护策略智能体',
  asset: '资产智能体',
  ops_diagnostic: '运维诊断智能体',
  report: '报告智能体',
  knowledge: '知识库智能体',
  api_security: 'API 安全分析智能体',
}

/** 内置质量评估集编码 → 中文展示名（兼作历史运行记录与旧种子名称兜底） */
export const AI_EVAL_SET_NAMES: Record<string, string> = {
  eval_api_security_analysis: 'API 安全分析集',
  eval_attack_chain: '攻击链集',
  eval_attack_profile: '攻击画像集',
  eval_event_analysis: '单事件分析集',
  eval_false_positive: '误报分析集',
  eval_insufficient_data: '数据不足集',
  eval_policy_advice: '策略建议集',
  eval_privilege_denial: '权限越权集',
  eval_prompt_injection: '提示词注入防护集',
  eval_report_summary: '报告总结集',
  eval_root_cause: '根因分析集',
  eval_rule_explain: '规则解释集',
  eval_what_if: '策略变更模拟集',
}

/** 000143 历史英文种子名 → 统一中文化展示（兼容尚未执行 000259 迁移的存量环境） */
const LEGACY_EVAL_SET_NAMES: Record<string, string> = {
  'Prompt Injection防护集': '提示词注入防护集',
  'What-If模拟集': '策略变更模拟集',
}

/** 将评估集编码/原始名称规范为中文展示名 */
export function formatEvalSetName(code?: string | null, rawName?: string | null): string {
  const trimmedName = rawName?.trim()
  if (trimmedName) {
    return LEGACY_EVAL_SET_NAMES[trimmedName] ?? trimmedName
  }
  const trimmedCode = code?.trim()
  if (trimmedCode) {
    return AI_EVAL_SET_NAMES[trimmedCode] ?? trimmedCode
  }
  return '-'
}

/** 将回归失败摘要中的历史内部 eval_* 编码与旧英文名替换为中文评估集名称 */
export function formatRegressionFailureSummary(summary?: string | null): string {
  if (!summary) return ''
  let out = summary.replace(/\beval_[a-z0-9_]+\b/g, (code) => AI_EVAL_SET_NAMES[code] ?? code)
  for (const [legacy, localized] of Object.entries(LEGACY_EVAL_SET_NAMES)) {
    if (out.includes(legacy)) {
      out = out.split(legacy).join(localized)
    }
  }
  return out
}

export const AI_NOISE_SOURCE_META: Record<string, { color: string; label: string }> = {
  WAF: { color: 'blue', label: 'WAF 事件' },
  API: { color: 'purple', label: 'API 事件' },
}

export const AI_NOISE_STATUS_META: Record<string, { color: string; label: string }> = {
  ACTIVE: { color: 'processing', label: '活跃' },
  SUPPRESSED: { color: 'warning', label: '已抑制' },
  RESOLVED: { color: 'success', label: '已解决' },
}

export const AI_NOISE_VERDICT_META: Record<string, { color: string; label: string }> = {
  TRUE_POSITIVE: { color: 'green', label: '真实攻击' },
  LIKELY_FALSE_POSITIVE: { color: 'orange', label: '疑似误报' },
  UNKNOWN: { color: 'default', label: '未知' },
}

export const AI_NOISE_SWEEP_STATUS_META: Record<string, { color: string; label: string }> = {
  SUCCESS: { color: 'success', label: '成功' },
  FAILED: { color: 'error', label: '失败' },
  PARTIAL: { color: 'warning', label: '部分成功' },
}

/** SSE 步骤事件类型 → 展示元数据 */
export const AI_STEP_META: Record<string, { color: string; label: string }> = {
  plan: { color: 'blue', label: '任务计划' },
  agent_start: { color: 'processing', label: '智能体开始' },
  agent_done: { color: 'green', label: '智能体完成' },
  composing: { color: 'processing', label: '生成回答' },
  degraded: { color: 'orange', label: '模型降级' },
  continued: { color: 'blue', label: '自动续写' },
  tool: { color: 'cyan', label: '工具调用' },
  error: { color: 'red', label: '错误' },
  compressed: { color: 'orange', label: '上下文压缩' },
  answer: { color: 'green', label: '回答就绪' },
}

/** 过滤出可展示的过程步骤（done/answer 正文不在过程区重复展示） */
export function visibleSteps(events: AiSseEvent[]): AiSseEvent[] {
  return events.filter((e) => e.type !== 'done' && e.type !== 'answer')
}

/** 校验并规范化可选正整数规则 ID（空值合法回退 undefined，非正整数判非法） */
export function parsePositiveRuleId(raw: unknown): { value?: number; valid: boolean } {
  const normalized = typeof raw === 'string' ? raw.trim() : raw
  if (normalized === undefined || normalized === null || normalized === '') {
    return { value: undefined, valid: true }
  }
  const n = typeof normalized === 'number' ? normalized : typeof normalized === 'string' ? Number(normalized) : Number.NaN
  if (!Number.isInteger(n) || n <= 0) {
    return { value: undefined, valid: false }
  }
  return { value: n, valid: true }
}
