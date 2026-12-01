-- 000260 回滚：移除 api_sensitive_fields.sealed_sample 列、原文查看权限点与密钥环设置项。
BEGIN;

DELETE FROM system_settings
WHERE setting_group = 'gateway_runtime'
  AND setting_key = 'api_sensitive_sample_keyring';

DELETE FROM role_permissions
WHERE permission_id IN (
    SELECT id FROM permissions WHERE code = 'api_data.raw_sample.read'
);

DELETE FROM permissions
WHERE code = 'api_data.raw_sample.read';

ALTER TABLE api_sensitive_fields
    DROP COLUMN IF EXISTS sealed_sample;

COMMIT;
