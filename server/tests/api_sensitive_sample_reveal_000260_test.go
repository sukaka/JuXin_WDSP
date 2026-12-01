package tests

import (
	"strings"
	"testing"
)

func TestAPISensitiveSampleRevealMigration000260Static(t *testing.T) {
	up := readMigration(t, "000260_api_sensitive_sample_reveal.up.sql")
	for _, want := range []string{
		"ALTER TABLE api_sensitive_fields",
		"ADD COLUMN IF NOT EXISTS sealed_sample TEXT NOT NULL DEFAULT ''",
		"'api_data.raw_sample.read'",
		"r.code = 'SECURITY_ADMIN'",
		"'gateway_runtime', 'api_sensitive_sample_keyring'",
		"'string', TRUE",
		"ON CONFLICT (setting_group, setting_key) DO NOTHING",
	} {
		if !strings.Contains(up, want) {
			t.Errorf("000260 up missing %q:\n%s", want, up)
		}
	}
	// 三权分立：不得将原文查看权限默认授予 SYSTEM_ADMIN 或 AUDIT_ADMIN
	for _, forbidden := range []string{"'SYSTEM_ADMIN'", "'AUDIT_ADMIN'"} {
		if strings.Contains(up, forbidden) {
			t.Errorf("000260 up must not grant raw_sample.read to %s", forbidden)
		}
	}

	down := readMigration(t, "000260_api_sensitive_sample_reveal.down.sql")
	for _, want := range []string{
		"DELETE FROM system_settings",
		"api_sensitive_sample_keyring",
		"DELETE FROM role_permissions",
		"DELETE FROM permissions",
		"'api_data.raw_sample.read'",
		"DROP COLUMN IF EXISTS sealed_sample",
	} {
		if !strings.Contains(down, want) {
			t.Errorf("000260 down missing %q:\n%s", want, down)
		}
	}
}
