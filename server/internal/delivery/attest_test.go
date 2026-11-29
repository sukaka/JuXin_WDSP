package delivery

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func setupFullComplianceRoot(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "THIRD_PARTY_NOTICES.md"), []byte("Apache-2.0 / MIT Notices\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "docs"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "docs", "SBOM.spdx.json"), []byte(`{"spdxVersion":"SPDX-2.3","packages":[]}`), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, doc := range requiredDocs {
		p := filepath.Join(root, doc)
		if err := os.WriteFile(p, []byte("SECRET_DOC_BODY_SHOULD_NOT_APPEAR_IN_ATTESTATION\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for _, rep := range []string{"STAGE2_TEST_REPORT.md", "STAGE8_TEST_REPORT.md"} {
		if err := os.WriteFile(filepath.Join(root, "docs", rep), []byte("SECRET_REPORT_BODY_SHOULD_NOT_APPEAR_IN_ATTESTATION\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(root, "docs", "VULN_KNOWN_HIGH.md"), []byte("# 登记表\n\n扫描日期：2026-11-29\n\n- [x] CVE-2024-0001 已修复\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"generate-sbom.sh", "license-audit.sh"} {
		p := filepath.Join(root, "scripts", s)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

func TestParseVulnRegister(t *testing.T) {
	fallback := time.Date(2025, 1, 15, 8, 30, 0, 0, time.UTC)

	t.Run("explicit Chinese scan date overrides ModTime", func(t *testing.T) {
		content := []byte("# 登记表\n\n扫描日期：2026-11-29\n\n- [ ] CVE-2026-0001\n- [x] CVE-2025-0002\n")
		gotTime, unresolved := ParseVulnRegister(content, fallback)
		wantTime := time.Date(2026, 11, 29, 0, 0, 0, 0, time.UTC)
		if !gotTime.Equal(wantTime) {
			t.Fatalf("updatedAt = %v, want %v", gotTime, wantTime)
		}
		if unresolved != 1 {
			t.Fatalf("unresolved = %d, want 1", unresolved)
		}
	})

	t.Run("explicit Last-Scanned English header", func(t *testing.T) {
		content := []byte("- Last-Scanned: 2026-11-20 (verified)\n- [x] none\n")
		gotTime, unresolved := ParseVulnRegister(content, fallback)
		wantTime := time.Date(2026, 11, 20, 0, 0, 0, 0, time.UTC)
		if !gotTime.Equal(wantTime) {
			t.Fatalf("updatedAt = %v, want %v", gotTime, wantTime)
		}
		if unresolved != 0 {
			t.Fatalf("unresolved = %d, want 0", unresolved)
		}
	})

	t.Run("falls back to ModTime when explicit date absent", func(t *testing.T) {
		content := []byte("# 登记表\n\n当前无未修复的高危漏洞发现。\n")
		gotTime, unresolved := ParseVulnRegister(content, fallback)
		if !gotTime.Equal(fallback) {
			t.Fatalf("updatedAt = %v, want %v", gotTime, fallback)
		}
		if unresolved != 0 {
			t.Fatalf("unresolved = %d, want 0", unresolved)
		}
	})
}

func TestBuildAndLoadAttestation(t *testing.T) {
	t.Run("complete root builds valid attestation with zero leaked bodies", func(t *testing.T) {
		root := setupFullComplianceRoot(t)
		now := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
		att, err := BuildAttestation(root, now)
		if err != nil {
			t.Fatalf("BuildAttestation() error = %v", err)
		}
		if att.SchemaVersion != AttestationSchemaVersion {
			t.Fatalf("SchemaVersion = %d, want %d", att.SchemaVersion, AttestationSchemaVersion)
		}
		if !att.ThirdPartyNotices.Present || att.ThirdPartyNotices.SHA256 == "" {
			t.Fatalf("ThirdPartyNotices not populated: %+v", att.ThirdPartyNotices)
		}
		if !att.SBOM.Present || !att.SBOM.ValidJSON || att.SBOM.SHA256 == "" {
			t.Fatalf("SBOM not populated: %+v", att.SBOM)
		}
		if !att.VulnScan.ScriptsOK || !att.VulnScan.RegisterPresent || att.VulnScan.UnresolvedHighCount != 0 {
			t.Fatalf("VulnScan unexpected: %+v", att.VulnScan)
		}
		if att.VulnScan.RegisterUpdatedAt != "2026-11-29T00:00:00Z" {
			t.Fatalf("RegisterUpdatedAt = %q, want 2026-11-29T00:00:00Z", att.VulnScan.RegisterUpdatedAt)
		}
		if att.Docs.RequiredCount != len(requiredDocs) || att.Docs.PresentCount != len(requiredDocs) || len(att.Docs.Missing) != 0 {
			t.Fatalf("Docs unexpected: %+v", att.Docs)
		}
		if att.TestReports.Count != 2 || len(att.TestReports.Reports) != 2 {
			t.Fatalf("TestReports unexpected: %+v", att.TestReports)
		}

		raw, err := json.Marshal(att)
		if err != nil {
			t.Fatal(err)
		}
		s := string(raw)
		if strings.Contains(s, "SECRET_DOC_BODY") || strings.Contains(s, "SECRET_REPORT_BODY") {
			t.Fatalf("attestation leaked document or report body: %s", s)
		}

		outPath := filepath.Join(t.TempDir(), "delivery-attestation.json")
		if err := os.WriteFile(outPath, raw, 0o644); err != nil {
			t.Fatal(err)
		}
		loaded, err := LoadAttestation(outPath)
		if err != nil {
			t.Fatalf("LoadAttestation() error = %v", err)
		}
		if loaded.SBOM.SHA256 != att.SBOM.SHA256 {
			t.Fatalf("loaded SHA256 = %q, want %q", loaded.SBOM.SHA256, att.SBOM.SHA256)
		}
	})

	t.Run("missing docs and non-executable script recorded honestly", func(t *testing.T) {
		root := setupFullComplianceRoot(t)
		if err := os.Remove(filepath.Join(root, "docs", "ARCHITECTURE.md")); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(filepath.Join(root, "scripts", "license-audit.sh"), 0o644); err != nil {
			t.Fatal(err)
		}
		att, err := BuildAttestation(root, time.Now().UTC())
		if err != nil {
			t.Fatal(err)
		}
		if att.VulnScan.ScriptsOK || len(att.VulnScan.BrokenScripts) != 1 {
			t.Fatalf("expected ScriptsOK=false with 1 broken script, got %+v", att.VulnScan)
		}
		if att.Docs.PresentCount != len(requiredDocs)-1 || len(att.Docs.Missing) != 1 || att.Docs.Missing[0] != "docs/ARCHITECTURE.md" {
			t.Fatalf("expected missing docs/ARCHITECTURE.md, got %+v", att.Docs)
		}
	})

	t.Run("LoadAttestation rejects invalid JSON and wrong schema_version", func(t *testing.T) {
		dir := t.TempDir()
		badJSON := filepath.Join(dir, "bad.json")
		if err := os.WriteFile(badJSON, []byte("{bad"), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadAttestation(badJSON); err == nil {
			t.Fatal("expected error for invalid JSON")
		}

		badSchema := filepath.Join(dir, "schema.json")
		if err := os.WriteFile(badSchema, []byte(`{"schema_version":99}`), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadAttestation(badSchema); err == nil {
			t.Fatal("expected error for unsupported schema_version")
		}
	})
}
