import { describe, expect, it } from 'vitest'
import {
  AI_DRAFT_TYPE_META,
  AI_EVAL_SET_NAMES,
  AI_STEP_META,
  formatEvalSetName,
  formatRegressionFailureSummary,
} from '../ai'

describe('AI_STEP_META', () => {
  it('用中文警告语义展示模型降级步骤', () => {
    expect(AI_STEP_META.degraded).toEqual({ color: 'orange', label: '模型降级' })
  })
})

describe('AI_DRAFT_TYPE_META', () => {
  it('包含智能降噪（NOISE_REDUCTION）草稿类型映射', () => {
    expect(AI_DRAFT_TYPE_META.NOISE_REDUCTION).toEqual({ color: 'cyan', label: '智能降噪' })
  })
})

describe('formatEvalSetName', () => {
  it('将历史英文种子名称规范为中文', () => {
    expect(formatEvalSetName('eval_prompt_injection', 'Prompt Injection防护集')).toBe(
      '提示词注入防护集',
    )
    expect(formatEvalSetName('eval_what_if', 'What-If模拟集')).toBe('策略变更模拟集')
  })

  it('缺少名称时按内置编码兜底为中文名称', () => {
    expect(formatEvalSetName('eval_attack_chain')).toBe('攻击链集')
    expect(formatEvalSetName('eval_prompt_injection')).toBe(AI_EVAL_SET_NAMES.eval_prompt_injection)
  })

  it('保留管理员自定义评估集名称', () => {
    expect(formatEvalSetName('eval_custom_1', '自定义登录安全集')).toBe('自定义登录安全集')
    expect(formatEvalSetName('', '')).toBe('-')
  })
})

describe('formatRegressionFailureSummary', () => {
  it('将失败摘要中的历史 eval_* 编码与旧英文名规范为中文评估集名称', () => {
    expect(
      formatRegressionFailureSummary(
        'eval_insufficient_data（得分 66.67 < 阈值 80）；eval_api_security_analysis（评估集未部署）',
      ),
    ).toBe('数据不足集（得分 66.67 < 阈值 80）；API 安全分析集（评估集未部署）')
    expect(formatRegressionFailureSummary('Prompt Injection防护集（得分 0.00 < 阈值 100）')).toBe(
      '提示词注入防护集（得分 0.00 < 阈值 100）',
    )
    expect(formatRegressionFailureSummary('')).toBe('')
  })
})
