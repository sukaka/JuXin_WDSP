-- 回滚 000258 多视角安全报告与行业属性列
BEGIN;

DROP INDEX IF EXISTS idx_report_jobs_audience;

ALTER TABLE report_schedules
    DROP COLUMN IF EXISTS industry_profile,
    DROP COLUMN IF EXISTS audience;

ALTER TABLE report_jobs
    DROP COLUMN IF EXISTS industry_profile,
    DROP COLUMN IF EXISTS audience;

COMMIT;
