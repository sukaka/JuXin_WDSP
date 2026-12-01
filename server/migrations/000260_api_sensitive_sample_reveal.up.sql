-- 000260 敏感数据样本非对称密封列 + 按需揭秘原文权限点 + 密钥环加密设置占位。
--
-- 背景：
--   1. api_sensitive_fields 新增 sealed_sample 列，仅保存网关使用管理面公钥加密封装后的
--      密文样本（seal_v1:<kid>:<payload>）；原始明文永不落事件、库表、列表或审计日志。
--   2. 新增细粒度权限点 api_data.raw_sample.read（查看敏感数据原文），按三权分立仅授予
--      运维管理员（SECURITY_ADMIN），不授予系统管理员（SYSTEM_ADMIN）与审计管理员（AUDIT_ADMIN）。
--   3. 预置 system_settings 敏感配置项 gateway_runtime.api_sensitive_sample_keyring（密文 JSON，
--      仅管理面解密使用，网关发布仅下发公钥，零私钥出管理面）。
BEGIN;

ALTER TABLE api_sensitive_fields
    ADD COLUMN IF NOT EXISTS sealed_sample TEXT NOT NULL DEFAULT '';

INSERT INTO permissions (code, name, module, description) VALUES
('api_data.raw_sample.read', '查看敏感数据原文', 'api', '按需单条揭秘查看敏感字段未脱敏原始样本并强制记录高危审计')
ON CONFLICT (code) DO NOTHING;

INSERT INTO role_permissions (role_id, permission_id)
SELECT r.id, p.id FROM roles r, permissions p
WHERE r.code = 'SECURITY_ADMIN' AND p.code = 'api_data.raw_sample.read'
ON CONFLICT (role_id, permission_id) DO NOTHING;

INSERT INTO system_settings (setting_group, setting_key, setting_value, value_type, is_sensitive, description) VALUES
('gateway_runtime', 'api_sensitive_sample_keyring', '""', 'string', TRUE, '敏感数据样本非对称密封密钥环（密文 JSON，仅管理面持有私钥，网关仅下发公钥）')
ON CONFLICT (setting_group, setting_key) DO NOTHING;

COMMIT;
