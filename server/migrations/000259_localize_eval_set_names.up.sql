-- 000259 中文化内置 AI 质量评估集名称（000143 种子中的英文术语名称）
-- 仅更新仍为旧版种子原文的记录，避免覆盖管理员手工定制名称；幂等可重入。

BEGIN;

UPDATE ai_evaluation_sets
SET name = '提示词注入防护集'
WHERE code = 'eval_prompt_injection' AND name = 'Prompt Injection防护集';

UPDATE ai_evaluation_sets
SET name = '策略变更模拟集'
WHERE code = 'eval_what_if' AND name = 'What-If模拟集';

COMMIT;
