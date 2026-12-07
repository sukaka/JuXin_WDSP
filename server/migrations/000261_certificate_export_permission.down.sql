BEGIN;

DELETE FROM role_permissions
WHERE permission_id IN (
    SELECT id FROM permissions WHERE code = 'certificates.export'
);

DELETE FROM permissions
WHERE code = 'certificates.export';

COMMIT;
