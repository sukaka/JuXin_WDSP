-- 完整证书导出权限：证书、证书链与对应明文私钥；仅授予运维管理员并记录高风险审计。
BEGIN;

INSERT INTO permissions (code, name, module, description) VALUES
('certificates.export', '导出证书及私钥', 'certificates', '导出完整证书、证书链及对应明文私钥并记录高风险审计')
ON CONFLICT (code) DO NOTHING;

INSERT INTO role_permissions (role_id, permission_id)
SELECT r.id, p.id FROM roles r, permissions p
WHERE r.code = 'SECURITY_ADMIN' AND p.code = 'certificates.export'
ON CONFLICT (role_id, permission_id) DO NOTHING;

COMMIT;
