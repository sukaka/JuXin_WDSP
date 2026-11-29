package delivery

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jiuzhang-waf/server/internal/config"
)

// ---------- 整体结果判定 ----------

func item(result string, critical bool) ItemResult {
	return ItemResult{Key: "k", Name: "n", Result: result, Critical: critical}
}

func TestOverall(t *testing.T) {
	cases := []struct {
		name  string
		items []ItemResult
		want  string
	}{
		{"全PASS", []ItemResult{item(ResultPass, true), item(ResultPass, false)}, OverallPass},
		{"空结果", nil, OverallPass},
		{"关键FAIL→FAIL", []ItemResult{item(ResultPass, false), item(ResultFail, true)}, OverallFail},
		{"关键FAIL优先于WARNING", []ItemResult{item(ResultWarning, false), item(ResultFail, true)}, OverallFail},
		{"非关键FAIL→WARNING", []ItemResult{item(ResultPass, true), item(ResultFail, false)}, OverallWarning},
		{"WARNING→WARNING", []ItemResult{item(ResultPass, true), item(item2(ResultWarning)), item(ResultPass, false)}, OverallWarning},
		{"NOT_APPLICABLE不影响", []ItemResult{item(ResultPass, true), item(ResultNA, true)}, OverallPass},
		{"仅NA→PASS", []ItemResult{item(ResultNA, true)}, OverallPass},
	}
	for _, c := range cases {
		if got := Overall(c.items); got != c.want {
			t.Errorf("%s: Overall = %s, want %s", c.name, got, c.want)
		}
	}
}

func item2(result string) (string, bool) { return result, true }

func TestCounts(t *testing.T) {
	items := []ItemResult{
		item(ResultPass, true), item(ResultPass, false),
		item(ResultWarning, false), item(ResultFail, true),
		item(ResultFail, false), item(ResultNA, false),
	}
	pass, warning, fail := Counts(items)
	if pass != 2 || warning != 1 || fail != 2 {
		t.Errorf("Counts = (%d,%d,%d), want (2,1,2)", pass, warning, fail)
	}
}

// ---------- 检查项注册完整性 ----------

func TestRegistryCompleteness(t *testing.T) {
	checks := Registry()
	if len(checks) < 20 {
		t.Fatalf("检查项数 = %d, want >= 20", len(checks))
	}
	keys := map[string]bool{}
	for _, c := range checks {
		if c.Key == "" {
			t.Error("存在空 key 的检查项")
		}
		if keys[c.Key] {
			t.Errorf("检查项 key 重复: %s", c.Key)
		}
		keys[c.Key] = true
		if c.Name == "" {
			t.Errorf("检查项 %s 缺少名称", c.Key)
		}
		if c.Category == "" {
			t.Errorf("检查项 %s 缺少类别", c.Key)
		}
		if c.Run == nil {
			t.Errorf("检查项 %s 缺少执行函数", c.Key)
		}
	}
	// 必须具备关键项（关键 FAIL → 整体 FAIL 的判定才有意义）
	criticalCount := 0
	for _, c := range checks {
		if c.Critical {
			criticalCount++
		}
	}
	if criticalCount == 0 {
		t.Error("注册表中无关键检查项")
	}
	// 规范要求的关键检查必须存在
	for _, key := range []string{
		"components_up", "https_config", "three_role_accounts", "password_policy",
		"caddy_admin_socket", "postgres_bind", "valkey_bind", "config_version_exists",
		"waf_detection", "backup_available", "audit_chain", "vulnerability_scan",
	} {
		if !keys[key] {
			t.Errorf("缺少必备检查项: %s", key)
		}
	}
}

// findCheck 与 Registry 定义一致（结果构造携带正确的 key/name/category/critical）。
func TestFindCheckConsistency(t *testing.T) {
	for _, c := range Registry() {
		got := findCheck(c.Key)
		if got.Key != c.Key || got.Name != c.Name || got.Category != c.Category || got.Critical != c.Critical {
			t.Errorf("findCheck(%s) 元数据不一致", c.Key)
		}
	}
	if got := findCheck("nonexistent"); got.Key != "nonexistent" || got.Name != "" {
		t.Error("未知 key 应返回零值定义")
	}
}

// ---------- 绑定地址判定（纯函数） ----------

func TestCheckBindAddress(t *testing.T) {
	c := Check{Key: "bind_test", Name: "n", Category: CategorySecurity, Critical: true}
	cases := []struct {
		host string
		want string
	}{
		{"127.0.0.1", ResultPass},
		{"localhost", ResultPass}, // 主机名解析失败按内部主机名处理
		{"postgres", ResultPass},  // docker 内部服务名
		{"valkey", ResultPass},
		{"10.0.0.5", ResultPass}, // 私网
		{"192.168.1.10", ResultPass},
		{"172.16.0.2", ResultPass},
		{"8.8.8.8", ResultFail}, // 公网
		{"1.2.3.4", ResultFail},
		{"0.0.0.0", ResultFail}, // 绑定全网卡（非公网IP语义，按公网暴露处理？）
	}
	for _, c2 := range cases {
		got := checkBindAddress(c, "Test", c2.host)
		if got.Result != c2.want {
			t.Errorf("host=%s result=%s(%s), want %s", c2.host, got.Result, got.Message, c2.want)
		}
	}
}

// ---------- CSV 导出 ----------

func TestExportCSV(t *testing.T) {
	items := []ItemResult{
		{Key: "a", Name: "名称,含逗号", Category: CategorySecurity, Critical: true, Result: ResultPass, Message: "ok"},
		{Key: "b", Name: "n", Category: CategoryQuality, Critical: false, Result: ResultWarning, Message: `含"引号"`},
		{Key: "c", Name: "=cmd", Category: CategoryRuntime, Critical: true, Result: ResultFail, Message: "\t+1"},
		{Key: "d", Name: "na", Category: CategoryCompliance, Critical: false, Result: ResultNA, Message: "@SUM(A1)"},
		{Key: "e", Name: "fb", Category: CategoryAccount, Critical: false, Result: "CUSTOM_RES", Message: "\r-2"},
	}
	csv := exportCSV(items)
	wantHeader := "\xef\xbb\xbf检查项标识,检查项名称,分类,是否关键项,检查结果,说明\n"
	if !strings.HasPrefix(csv, wantHeader) {
		t.Fatalf("CSV 缺少 UTF-8 BOM 或中文表头: %q", csv[:min(len(csv), 100)])
	}
	if !strings.Contains(csv, `a,"名称,含逗号",安全配置,是,通过,ok`) {
		t.Errorf("第 1 行格式或映射不符: %s", csv)
	}
	if !strings.Contains(csv, `b,n,质量保障,否,警告,"含""引号"""`) {
		t.Errorf("第 2 行引号转义或映射不符: %s", csv)
	}
	if !strings.Contains(csv, "c,'=cmd,运行状态,是,失败,'\t+1") {
		t.Errorf("第 3 行公式注入转义或映射不符: %s", csv)
	}
	if !strings.Contains(csv, "d,na,合规交付,否,不适用,'@SUM(A1)") {
		t.Errorf("第 4 行不适用映射或 @ 转义不符: %s", csv)
	}
	if !strings.Contains(csv, "e,fb,账号权限,否,CUSTOM_RES,\"'\r-2\"") {
		t.Errorf("第 5 行未知值兜底或 \\r 转义不符: %s", csv)
	}
	if lines := strings.Split(strings.TrimRight(csv, "\n"), "\n"); len(lines) != 6 {
		t.Errorf("CSV 行数 = %d, want 6", len(lines))
	}
}

// 单项结果 message 截断（适配 VARCHAR(500)）。
func TestItemMessageTruncation(t *testing.T) {
	c := Check{Key: "k", Name: "n"}
	long := strings.Repeat("x", 600)
	if got := c.fail(long, nil); len(got.Message) != 500 {
		t.Errorf("message 长度 = %d, want 500", len(got.Message))
	}
}

// ---------- 漏洞扫描检查项（§十六） ----------

// setupVulnScanRepo 构造最小可用仓库结构：可执行扫描脚本 + 合法 SBOM + 高危登记表。
func setupVulnScanRepo(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	for _, s := range []string{"generate-sbom.sh", "license-audit.sh"} {
		p := filepath.Join(root, "scripts", s)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.MkdirAll(filepath.Join(root, "docs"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "docs", "SBOM.spdx.json"), []byte(`{"spdxVersion":"SPDX-2.3"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	reg := filepath.Join(root, "docs", "VULN_KNOWN_HIGH.md")
	if err := os.WriteFile(reg, []byte("# 登记表\n\n当前无未修复的高危漏洞发现。\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	return root
}

func TestCheckVulnerabilityScan(t *testing.T) {
	t.Run("PASS：能力齐备且无未修复发现", func(t *testing.T) {
		got := checkVulnerabilityScan(&RunContext{RepoRoot: setupVulnScanRepo(t)})
		if got.Result != ResultPass {
			t.Errorf("result=%s(%s), want PASS", got.Result, got.Message)
		}
		if !got.Critical {
			t.Error("漏洞扫描应为关键检查项")
		}
	})

	t.Run("PASS：已修复条目不计数", func(t *testing.T) {
		root := setupVulnScanRepo(t)
		reg := filepath.Join(root, "docs", "VULN_KNOWN_HIGH.md")
		content := "# 登记表\n\n- [x] CVE-2024-0001 某组件 已修复\n"
		if err := os.WriteFile(reg, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
		got := checkVulnerabilityScan(&RunContext{RepoRoot: root})
		if got.Result != ResultPass {
			t.Errorf("result=%s(%s), want PASS", got.Result, got.Message)
		}
	})

	t.Run("FAIL：扫描脚本缺失", func(t *testing.T) {
		root := setupVulnScanRepo(t)
		if err := os.Remove(filepath.Join(root, "scripts", "license-audit.sh")); err != nil {
			t.Fatal(err)
		}
		got := checkVulnerabilityScan(&RunContext{RepoRoot: root})
		if got.Result != ResultFail {
			t.Errorf("result=%s(%s), want FAIL", got.Result, got.Message)
		}
	})

	t.Run("FAIL：扫描脚本不可执行", func(t *testing.T) {
		root := setupVulnScanRepo(t)
		if err := os.Chmod(filepath.Join(root, "scripts", "generate-sbom.sh"), 0o644); err != nil {
			t.Fatal(err)
		}
		got := checkVulnerabilityScan(&RunContext{RepoRoot: root})
		if got.Result != ResultFail {
			t.Errorf("result=%s(%s), want FAIL", got.Result, got.Message)
		}
	})

	t.Run("FAIL：SBOM 非法", func(t *testing.T) {
		root := setupVulnScanRepo(t)
		if err := os.WriteFile(filepath.Join(root, "docs", "SBOM.spdx.json"), []byte("not-json"), 0o644); err != nil {
			t.Fatal(err)
		}
		got := checkVulnerabilityScan(&RunContext{RepoRoot: root})
		if got.Result != ResultFail {
			t.Errorf("result=%s(%s), want FAIL", got.Result, got.Message)
		}
	})

	t.Run("FAIL：存在未修复高危发现", func(t *testing.T) {
		root := setupVulnScanRepo(t)
		reg := filepath.Join(root, "docs", "VULN_KNOWN_HIGH.md")
		content := "# 登记表\n\n- [ ] CVE-2025-1111 组件A v1 未修复\n- [ ] CVE-2025-2222 组件B v2 未修复\n- [x] CVE-2024-0001 组件C 已修复\n"
		if err := os.WriteFile(reg, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
		got := checkVulnerabilityScan(&RunContext{RepoRoot: root})
		if got.Result != ResultFail {
			t.Errorf("result=%s(%s), want FAIL", got.Result, got.Message)
		}
		if n, ok := got.Details["unresolved_findings"].(int); !ok || n != 2 {
			t.Errorf("unresolved_findings=%v, want 2", got.Details["unresolved_findings"])
		}
	})

	t.Run("WARNING：登记表缺失", func(t *testing.T) {
		root := setupVulnScanRepo(t)
		if err := os.Remove(filepath.Join(root, "docs", "VULN_KNOWN_HIGH.md")); err != nil {
			t.Fatal(err)
		}
		got := checkVulnerabilityScan(&RunContext{RepoRoot: root})
		if got.Result != ResultWarning {
			t.Errorf("result=%s(%s), want WARNING", got.Result, got.Message)
		}
	})

	t.Run("WARNING：登记表过期（>90天未更新）", func(t *testing.T) {
		root := setupVulnScanRepo(t)
		reg := filepath.Join(root, "docs", "VULN_KNOWN_HIGH.md")
		stale := time.Now().Add(-120 * 24 * time.Hour)
		if err := os.Chtimes(reg, stale, stale); err != nil {
			t.Fatal(err)
		}
		got := checkVulnerabilityScan(&RunContext{RepoRoot: root})
		if got.Result != ResultWarning {
			t.Errorf("result=%s(%s), want WARNING", got.Result, got.Message)
		}
	})

	t.Run("真实仓库自检PASS", func(t *testing.T) {
		root, err := filepath.Abs(filepath.Join("..", "..", ".."))
		if err != nil {
			t.Fatal(err)
		}
		got := checkVulnerabilityScan(&RunContext{RepoRoot: root})
		if got.Result != ResultPass {
			t.Errorf("真实仓库 result=%s(%s), want PASS", got.Result, got.Message)
		}
	})
}

func TestCheckNoDefaultPasswordAllThreeAdminEnvs(t *testing.T) {
	t.Run("全未设置→PASS", func(t *testing.T) {
		got := checkNoDefaultPassword(&RunContext{EnvGet: func(string) string { return "" }})
		if got.Result != ResultPass {
			t.Fatalf("result=%s(%s), want PASS", got.Result, got.Message)
		}
	})
	for _, key := range []string{
		"INITIAL_ADMIN_PASSWORD",
		"INITIAL_OPER_ADMIN_PASSWORD",
		"INITIAL_AUDIT_ADMIN_PASSWORD",
	} {
		t.Run("残留"+key+"→WARNING", func(t *testing.T) {
			got := checkNoDefaultPassword(&RunContext{EnvGet: func(k string) string {
				if k == key {
					return "Temp@2026!Secret"
				}
				return ""
			}})
			if got.Result != ResultWarning {
				t.Fatalf("key=%s result=%s(%s), want WARNING", key, got.Result, got.Message)
			}
			if !strings.Contains(got.Message, key) {
				t.Errorf("message %q missing %s", got.Message, key)
			}
		})
	}
}

func TestCheckWAFDetection(t *testing.T) {
	t.Run("ActiveCRSDir provider takes precedence and records rule_pack_version", func(t *testing.T) {
		activeDir := t.TempDir()
		if err := os.WriteFile(filepath.Join(activeDir, "REQUEST-901-INITIALIZATION.conf"), []byte("SecAction\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(activeDir, "README.txt"), []byte("ignore\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		svc := NewService(nil, &RunContext{
			Cfg: &config.Config{WAF: config.WAFConfig{CRSDir: "/nonexistent/crs", CRSVersion: "4.28.0"}},
		})
		svc.SetActiveCRSDirProvider(func(context.Context) (string, string, string) {
			return activeDir, "4.28.1", "pack-20261129"
		})
		got := checkWAFDetection(svc.rc)
		if got.Result != ResultPass {
			t.Fatalf("result=%s(%s), want PASS", got.Result, got.Message)
		}
		if got.Details["crs_dir"] != activeDir {
			t.Errorf("crs_dir=%v, want %s", got.Details["crs_dir"], activeDir)
		}
		if got.Details["rule_files"] != 1 {
			t.Errorf("rule_files=%v, want 1", got.Details["rule_files"])
		}
		if got.Details["crs_version"] != "4.28.1" {
			t.Errorf("crs_version=%v, want 4.28.1", got.Details["crs_version"])
		}
		if got.Details["rule_pack_version"] != "pack-20261129" {
			t.Errorf("rule_pack_version=%v, want pack-20261129", got.Details["rule_pack_version"])
		}
	})

	t.Run("explicit empty dir fails", func(t *testing.T) {
		emptyDir := t.TempDir()
		got := checkWAFDetection(&RunContext{
			Cfg: &config.Config{WAF: config.WAFConfig{CRSDir: emptyDir, CRSVersion: "4.28.0"}},
		})
		if got.Result != ResultFail {
			t.Fatalf("result=%s(%s), want FAIL", got.Result, got.Message)
		}
	})

	t.Run("explicit missing dir fails", func(t *testing.T) {
		missingDir := filepath.Join(t.TempDir(), "does-not-exist")
		got := checkWAFDetection(&RunContext{
			Cfg: &config.Config{WAF: config.WAFConfig{CRSDir: missingDir, CRSVersion: "4.28.0"}},
		})
		if got.Result != ResultFail {
			t.Fatalf("result=%s(%s), want FAIL", got.Result, got.Message)
		}
	})

	t.Run("gateway default path resolves to repo gateway/rules/crs/rules", func(t *testing.T) {
		origWD, err := os.Getwd()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chdir(origWD) })
		repoRoot, err := filepath.Abs(filepath.Join("..", "..", ".."))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Chdir(repoRoot); err != nil {
			t.Fatal(err)
		}
		got := checkWAFDetection(&RunContext{
			Cfg: &config.Config{WAF: config.WAFConfig{CRSDir: "/etc/caddy/rules/crs/rules", CRSVersion: "4.28.0"}},
		})
		if got.Result != ResultPass {
			t.Fatalf("result=%s(%s), want PASS", got.Result, got.Message)
		}
	})
}

func setupRuntimeComplianceRoot(t *testing.T, now time.Time) (string, *DeliveryAttestation) {
	t.Helper()
	srcRoot := setupFullComplianceRoot(t)
	att, err := BuildAttestation(srcRoot, now)
	if err != nil {
		t.Fatal(err)
	}
	rtRoot := t.TempDir()
	compDir := filepath.Join(rtRoot, "compliance")
	if err := os.MkdirAll(compDir, 0o755); err != nil {
		t.Fatal(err)
	}
	notices, err := os.ReadFile(filepath.Join(srcRoot, "THIRD_PARTY_NOTICES.md"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(compDir, "THIRD_PARTY_NOTICES"), notices, 0o644); err != nil {
		t.Fatal(err)
	}
	sbom, err := os.ReadFile(filepath.Join(srcRoot, "docs", "SBOM.spdx.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(compDir, "SBOM.spdx.json"), sbom, 0o644); err != nil {
		t.Fatal(err)
	}
	attBytes, err := json.MarshalIndent(att, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(compDir, "delivery-attestation.json"), attBytes, 0o644); err != nil {
		t.Fatal(err)
	}
	return rtRoot, att
}

func TestRuntimeComplianceMode(t *testing.T) {
	now := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)

	t.Run("all runtime compliance checks PASS", func(t *testing.T) {
		rtRoot, _ := setupRuntimeComplianceRoot(t, now)
		rc := &RunContext{RepoRoot: rtRoot, Now: now}
		for _, fn := range []func(*RunContext) ItemResult{
			checkThirdPartyNotices,
			checkSBOMExists,
			checkDocsPresent,
			checkVulnerabilityScan,
			checkTestReports,
		} {
			got := fn(rc)
			if got.Result != ResultPass {
				t.Errorf("%s: result=%s(%s), want PASS", got.Key, got.Result, got.Message)
			}
		}
	})

	t.Run("tampered SBOM SHA256 fails sbom_exists and vulnerability_scan", func(t *testing.T) {
		rtRoot, _ := setupRuntimeComplianceRoot(t, now)
		if err := os.WriteFile(filepath.Join(rtRoot, "compliance", "SBOM.spdx.json"), []byte(`{"spdxVersion":"SPDX-2.3","tampered":true}`), 0o644); err != nil {
			t.Fatal(err)
		}
		rc := &RunContext{RepoRoot: rtRoot, Now: now}
		if got := checkSBOMExists(rc); got.Result != ResultFail {
			t.Errorf("sbom_exists=%s(%s), want FAIL", got.Result, got.Message)
		}
		if got := checkVulnerabilityScan(rc); got.Result != ResultFail {
			t.Errorf("vulnerability_scan=%s(%s), want FAIL", got.Result, got.Message)
		}
	})

	t.Run("tampered THIRD_PARTY_NOTICES SHA256 fails third_party_notices", func(t *testing.T) {
		rtRoot, _ := setupRuntimeComplianceRoot(t, now)
		if err := os.WriteFile(filepath.Join(rtRoot, "compliance", "THIRD_PARTY_NOTICES"), []byte("tampered notices\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		rc := &RunContext{RepoRoot: rtRoot, Now: now}
		if got := checkThirdPartyNotices(rc); got.Result != ResultFail {
			t.Errorf("third_party_notices=%s(%s), want FAIL", got.Result, got.Message)
		}
	})

	t.Run("missing or corrupt attestation fails vulnerability_scan", func(t *testing.T) {
		rtRoot, _ := setupRuntimeComplianceRoot(t, now)
		attPath := filepath.Join(rtRoot, "compliance", "delivery-attestation.json")
		if err := os.WriteFile(attPath, []byte("{corrupt"), 0o644); err != nil {
			t.Fatal(err)
		}
		rc := &RunContext{RepoRoot: rtRoot, Now: now}
		if got := checkVulnerabilityScan(rc); got.Result != ResultFail {
			t.Errorf("vulnerability_scan=%s(%s), want FAIL", got.Result, got.Message)
		}
		if err := os.Remove(attPath); err != nil {
			t.Fatal(err)
		}
		if got := checkVulnerabilityScan(rc); got.Result != ResultFail {
			t.Errorf("vulnerability_scan=%s(%s), want FAIL", got.Result, got.Message)
		}
	})

	t.Run("ScriptsOK false or UnresolvedHighCount > 0 fails vulnerability_scan", func(t *testing.T) {
		rtRoot, att := setupRuntimeComplianceRoot(t, now)
		att.VulnScan.ScriptsOK = false
		att.VulnScan.BrokenScripts = []string{"license-audit.sh(不可执行)"}
		b, _ := json.Marshal(att)
		if err := os.WriteFile(filepath.Join(rtRoot, "compliance", "delivery-attestation.json"), b, 0o644); err != nil {
			t.Fatal(err)
		}
		if got := checkVulnerabilityScan(&RunContext{RepoRoot: rtRoot, Now: now}); got.Result != ResultFail {
			t.Errorf("ScriptsOK=false: result=%s(%s), want FAIL", got.Result, got.Message)
		}

		att.VulnScan.ScriptsOK = true
		att.VulnScan.BrokenScripts = nil
		att.VulnScan.UnresolvedHighCount = 2
		b, _ = json.Marshal(att)
		if err := os.WriteFile(filepath.Join(rtRoot, "compliance", "delivery-attestation.json"), b, 0o644); err != nil {
			t.Fatal(err)
		}
		if got := checkVulnerabilityScan(&RunContext{RepoRoot: rtRoot, Now: now}); got.Result != ResultFail {
			t.Errorf("UnresolvedHighCount=2: result=%s(%s), want FAIL", got.Result, got.Message)
		}
	})

	t.Run("stale register > 90 days warns via rc.Now real-time clock", func(t *testing.T) {
		rtRoot, _ := setupRuntimeComplianceRoot(t, now)
		future := now.Add(100 * 24 * time.Hour)
		got := checkVulnerabilityScan(&RunContext{RepoRoot: rtRoot, Now: future})
		if got.Result != ResultWarning {
			t.Errorf("result=%s(%s), want WARNING", got.Result, got.Message)
		}
	})

	t.Run("missing docs and zero reports still WARN honestly", func(t *testing.T) {
		rtRoot, att := setupRuntimeComplianceRoot(t, now)
		att.Docs.PresentCount = len(requiredDocs) - 1
		att.Docs.Missing = []string{"docs/TEST_PLAN.md"}
		att.TestReports.Count = 0
		att.TestReports.Reports = nil
		b, _ := json.Marshal(att)
		if err := os.WriteFile(filepath.Join(rtRoot, "compliance", "delivery-attestation.json"), b, 0o644); err != nil {
			t.Fatal(err)
		}
		rc := &RunContext{RepoRoot: rtRoot, Now: now}
		if got := checkDocsPresent(rc); got.Result != ResultWarning {
			t.Errorf("docs_present=%s(%s), want WARNING", got.Result, got.Message)
		}
		if got := checkTestReports(rc); got.Result != ResultWarning {
			t.Errorf("test_reports=%s(%s), want WARNING", got.Result, got.Message)
		}
	})
}
