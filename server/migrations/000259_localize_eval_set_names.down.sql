-- 回滚 000259：恢复 000143 原始内置评估集名称。

BEGIN;

UPDATE ai_evaluation_sets
SET name = 'Prompt Injection防护集'
WHERE code = 'eval_prompt_injection' AND name = '提示词注入防护集';

UPDATE ai_evaluation_sets
SET name = 'What-If模拟集'
WHERE code = 'eval_what_if' AND name = '策略变更模拟集';

COMMIT;
