package tests

import (
	"strings"
	"testing"
)

func TestCertificateExportPermissionMigration000261Static(t *testing.T) {
	up := readMigration(t, "000261_certificate_export_permission.up.sql")
	for _, want := range []string{
		"'certificates.export'",
		"'导出证书及私钥'",
		"INSERT INTO permissions",
		"INSERT INTO role_permissions",
		"r.code = 'SECURITY_ADMIN'",
		"ON CONFLICT (role_id, permission_id) DO NOTHING",
	} {
		if !strings.Contains(up, want) {
			t.Errorf("000261 up missing %q:\n%s", want, up)
		}
	}
	for _, forbidden := range []string{"'SYSTEM_ADMIN'", "'AUDIT_ADMIN'"} {
		if strings.Contains(up, forbidden) {
			t.Errorf("000261 up must not grant certificates.export to %s", forbidden)
		}
	}

	down := readMigration(t, "000261_certificate_export_permission.down.sql")
	for _, want := range []string{
		"DELETE FROM role_permissions",
		"DELETE FROM permissions",
		"'certificates.export'",
	} {
		if !strings.Contains(down, want) {
			t.Errorf("000261 down missing %q:\n%s", want, down)
		}
	}
}
