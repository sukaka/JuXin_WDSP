-- 000258 多视角安全报告与行业属性（客户研发整改版 / 安全运维运营版 / 领导决策专报 / 综合完整版；
-- 行业属性：通用国企政企 / 金融 / 能源电力 / 公安政务 / 军工国防）。
-- 空串为历史记录兼容值（归一化为 COMPREHENSIVE / GENERAL）。
BEGIN;

ALTER TABLE report_jobs
    ADD COLUMN IF NOT EXISTS audience VARCHAR(16) NOT NULL DEFAULT ''
        CHECK (audience IN ('', 'COMPREHENSIVE', 'DEV', 'OPS', 'EXEC')),
    ADD COLUMN IF NOT EXISTS industry_profile VARCHAR(24) NOT NULL DEFAULT ''
        CHECK (industry_profile IN ('', 'GENERAL', 'FINANCE', 'ENERGY', 'PUBLIC_SECURITY', 'DEFENSE'));

CREATE INDEX IF NOT EXISTS idx_report_jobs_audience
    ON report_jobs (audience, requested_at DESC);

COMMENT ON COLUMN report_jobs.audience IS '报告受众视角：COMPREHENSIVE(综合完整版)/DEV(客户研发整改版)/OPS(安全运维运营版)/EXEC(领导决策专报)；空串兼容旧任务';
COMMENT ON COLUMN report_jobs.industry_profile IS '行业合规与叙事属性：GENERAL(通用政企国企)/FINANCE(金融)/ENERGY(能源电力)/PUBLIC_SECURITY(公安政务)/DEFENSE(军工国防)；空串兼容旧任务';

ALTER TABLE report_schedules
    ADD COLUMN IF NOT EXISTS audience VARCHAR(16) NOT NULL DEFAULT 'COMPREHENSIVE'
        CHECK (audience IN ('', 'COMPREHENSIVE', 'DEV', 'OPS', 'EXEC')),
    ADD COLUMN IF NOT EXISTS industry_profile VARCHAR(24) NOT NULL DEFAULT 'GENERAL'
        CHECK (industry_profile IN ('', 'GENERAL', 'FINANCE', 'ENERGY', 'PUBLIC_SECURITY', 'DEFENSE'));

COMMENT ON COLUMN report_schedules.audience IS '定时报告受众视角：COMPREHENSIVE/DEV/OPS/EXEC';
COMMENT ON COLUMN report_schedules.industry_profile IS '定时报告行业属性：GENERAL/FINANCE/ENERGY/PUBLIC_SECURITY/DEFENSE';

COMMIT;
