package upgrades

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jiuzhang-waf/server/internal/audits"
)

func boolPtr(v bool) *bool { return &v }

func defaultUpdateFullFiles() map[string][]byte {
	return map[string][]byte{
		"docker-compose.yml":             []byte("services:\n  api:\n    image: jiuzhang/api:1.23.0\n"),
		"ops/upgrade/apply.sh":           []byte("#!/usr/bin/env bash\nexit 0\n"),
		"ops/upgrade/rollback.sh":        []byte("#!/usr/bin/env bash\nexit 0\n"),
		"ops/upgrade/install-executor.sh": []byte("#!/usr/bin/env bash\nexit 0\n"),
		"ops/upgrade/upgrade-executor.sh": []byte("#!/usr/bin/env bash\nexit 0\n"),
		"ops/install/install-hostctl.sh": []byte("#!/usr/bin/env bash\nexit 0\n"),
		"images/api.tar":                 []byte("mock-image-payload"),
	}
}

func buildUpdateFullManifest(t *testing.T, mutate func(m *packageManifest), files map[string][]byte) []byte {
	t.Helper()
	paths := make([]string, 0, len(files))
	for p := range files {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	listed := make([]manifestFile, 0, len(paths))
	for _, p := range paths {
		sum := sha256.Sum256(files[p])
		listed = append(listed, manifestFile{
			Path:   p,
			SHA256: hex.EncodeToString(sum[:]),
			Size:   int64(len(files[p])),
		})
	}
	compactFiles, err := json.Marshal(listed)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(compactFiles)
	m := packageManifest{
		FormatVersion:       json.RawMessage(`"1"`),
		PackageType:         PackageTypeUpdateFull,
		Edition:             "wdsp",
		Product:             "九章WEB应用智能防护系统V2.0 (WDSP)",
		DeliveryMode:        "production",
		ImageMode:           "full",
		Signed:              boolPtr(true),
		Version:             "1.23.0",
		VersionFrom:         "*",
		VersionTo:           "1.23.0",
		TargetSchemaVersion: 258,
		MinExecutorProtocol: 2,
		MinExecutorVersion:  "1.23.0",
		Arch:                runtime.GOARCH,
		ComposeChanges:      []string{"docker-compose.yml"},
		HostComponents:      []string{"hostctl", "upgrade-executor"},
		Files:               listed,
		FilesManifestSHA256: hex.EncodeToString(digest[:]),
	}
	if mutate != nil {
		mutate(&m)
	}
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func writeUpdateFullTestArtifact(t *testing.T, path string, mutateManifest func(m *packageManifest), mutateFiles func(files map[string][]byte), includeEmbeddedSig bool) (Package, []byte, ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	files := defaultUpdateFullFiles()
	if mutateFiles != nil {
		mutateFiles(files)
	}
	manifest := buildUpdateFullManifest(t, mutateManifest, files)
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	root := "jiuzhang-wdsp-offline-1.23.0-" + runtime.GOARCH
	entries := []testArchiveEntry{
		{name: root + "/manifest.json", data: manifest},
	}
	if includeEmbeddedSig {
		sig := ed25519.Sign(priv, manifest)
		entries = append(entries, testArchiveEntry{
			name: root + "/manifest.sig",
			data: []byte(base64.StdEncoding.EncodeToString(sig) + "\n"),
		})
	}
	paths := make([]string, 0, len(files))
	for p := range files {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	for _, p := range paths {
		entries = append(entries, testArchiveEntry{name: root + "/" + p, data: files[p]})
	}
	content := writeTestArchive(t, path, entries)
	sum := sha256.Sum256(content)
	summary := ParseManifestSummary(manifest)
	vFrom := summary.VersionFrom
	if vFrom == "" {
		vFrom = "*"
	}
	vTo := summary.VersionTo
	if vTo == "" {
		vTo = summary.Version
	}
	pkg := Package{
		ID:          uuid.New(),
		FileName:    filepath.Base(path),
		VersionFrom: vFrom,
		VersionTo:   vTo,
		FileHash:    hex.EncodeToString(sum[:]),
		FileSize:    int64(len(content)),
		Manifest:    manifest,
		PackageType: summary.PackageType,
		Status:      PackageVerified,
	}
	return pkg, content, pub, priv
}

// ---------- Artifact & Manifest Tests ----------

func TestUpdateFullArtifactValid(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "jiuzhang-wdsp-update-full-1.23.0-amd64.tar.gz")
	pkg, _, pub, _ := writeUpdateFullTestArtifact(t, path, nil, nil, true)

	if err := verifyPackageArtifactWithKey(path, &pkg, pub); err != nil {
		t.Fatalf("valid update-full artifact failed verification: %v", err)
	}
	if got := ManifestPackageType(pkg.Manifest); got != PackageTypeUpdateFull {
		t.Fatalf("ManifestPackageType = %q, want %q", got, PackageTypeUpdateFull)
	}
	summary := ParseManifestSummary(pkg.Manifest)
	if summary.MinExecutorProtocol != 2 || summary.ImageMode != "full" || summary.ExpandedBytes <= 0 {
		t.Fatalf("unexpected ManifestSummary: %+v", summary)
	}
}

func TestUpdateFullArtifactRejections(t *testing.T) {
	t.Parallel()

	t.Run("missing embedded manifest.sig even with detached sidecar", func(t *testing.T) {
		dir := t.TempDir()
		path := filepath.Join(dir, "jiuzhang-wdsp-update-full-1.23.0-amd64.tar.gz")
		pkg, content, pub, priv := writeUpdateFullTestArtifact(t, path, nil, nil, false)
		detachedSig := base64.StdEncoding.EncodeToString(ed25519.Sign(priv, content))
		if err := os.WriteFile(path+".sig", []byte(detachedSig+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := verifyPackageArtifactWithKey(path, &pkg, pub); err == nil {
			t.Fatal("update-full without embedded manifest.sig must be rejected")
		}
	})

	cases := []struct {
		name        string
		mutateMan   func(*packageManifest)
		mutateFiles func(map[string][]byte)
	}{
		{
			name:      "development delivery_mode rejected",
			mutateMan: func(m *packageManifest) { m.DeliveryMode = "development" },
		},
		{
			name:      "signed=false rejected",
			mutateMan: func(m *packageManifest) { m.Signed = boolPtr(false) },
		},
		{
			name:      "signed nil rejected",
			mutateMan: func(m *packageManifest) { m.Signed = nil },
		},
		{
			name:      "wrong edition and product rejected",
			mutateMan: func(m *packageManifest) { m.Edition = "other"; m.Product = "other" },
		},
		{
			name:      "waf edition with wdsp product rejected strictly",
			mutateMan: func(m *packageManifest) { m.Edition = "waf"; m.Product = "wdsp" },
		},
		{
			name:        "path with space rejected for update-full",
			mutateFiles: func(f map[string][]byte) { f["ops/upgrade/bad file.sh"] = []byte("#!/bin/sh\n") },
		},
		{
			name:        "path with shell metacharacter rejected for update-full",
			mutateFiles: func(f map[string][]byte) { f["ops/upgrade/evil;rm.sh"] = []byte("#!/bin/sh\n") },
		},
		{
			name:        "non-ASCII path rejected for update-full",
			mutateFiles: func(f map[string][]byte) { f["ops/upgrade/中文.sh"] = []byte("#!/bin/sh\n") },
		},
		{
			name:      "min_executor_protocol below 2 rejected",
			mutateMan: func(m *packageManifest) { m.MinExecutorProtocol = 1 },
		},
		{
			name:        "missing required install-hostctl.sh rejected",
			mutateFiles: func(f map[string][]byte) { delete(f, "ops/install/install-hostctl.sh") },
		},
		{
			name:        "contains forbidden .env rejected",
			mutateFiles: func(f map[string][]byte) { f[".env"] = []byte("SECRET=1\n") },
		},
		{
			name:        "contains forbidden runtime/* rejected",
			mutateFiles: func(f map[string][]byte) { f["runtime/data.txt"] = []byte("nope") },
		},
		{
			name:      "wildcard version_from rejected for layer-delta",
			mutateMan: func(m *packageManifest) { m.ImageMode = "layer-delta"; m.VersionFrom = "*" },
		},
		{
			name:      "invalid files_manifest_sha256 rejected",
			mutateMan: func(m *packageManifest) { m.FilesManifestSHA256 = strings.Repeat("0", 64) },
		},
		{
			name:      "invalid image_mode rejected",
			mutateMan: func(m *packageManifest) { m.ImageMode = "bogus" },
		},
		{
			name:      "invalid min_executor_version rejected",
			mutateMan: func(m *packageManifest) { m.MinExecutorVersion = "not-semver" },
		},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			path := filepath.Join(t.TempDir(), "jiuzhang-wdsp-update-full-1.23.0-amd64.tar.gz")
			pkg, _, pub, _ := writeUpdateFullTestArtifact(t, path, tc.mutateMan, tc.mutateFiles, true)
			if err := verifyPackageArtifactWithKey(path, &pkg, pub); err == nil {
				t.Fatalf("%s: expected verification failure", tc.name)
			}
		})
	}
}

func TestBuildPackageWildcardVersionFrom(t *testing.T) {
	t.Parallel()
	userID := uuid.New()
	hash := strings.Repeat("a", 64)

	// Full update-full allows "*"
	fullPkg, err := buildPackage(&registerPackageRequest{
		FileName:    "jiuzhang-wdsp-update-full-1.23.0-amd64.tar.gz",
		VersionFrom: "*",
		VersionTo:   "1.23.0",
		FileHash:    hash,
		FileSize:    1024,
		Manifest:    json.RawMessage(`{"package_type":"update-full","image_mode":"full"}`),
	}, userID)
	if err != nil {
		t.Fatalf("full update-full wildcard should pass: %v", err)
	}
	if fullPkg.PackageType != PackageTypeUpdateFull {
		t.Fatalf("PackageType = %q, want update-full", fullPkg.PackageType)
	}

	// layer-delta update-full rejects "*"
	if _, err := buildPackage(&registerPackageRequest{
		FileName:    "jiuzhang-wdsp-update-full-1.23.0-amd64.tar.gz",
		VersionFrom: "*",
		VersionTo:   "1.23.0",
		FileHash:    hash,
		FileSize:    1024,
		Manifest:    json.RawMessage(`{"package_type":"update-full","image_mode":"layer-delta"}`),
	}, userID); err == nil {
		t.Fatal("layer-delta update-full with version_from=* must fail")
	}

	// regular upgrade rejects "*"
	if _, err := buildPackage(&registerPackageRequest{
		FileName:    "jiuzhang-upgrade-1.23.0.tar.gz",
		VersionFrom: "*",
		VersionTo:   "1.23.0",
		FileHash:    hash,
		FileSize:    1024,
		Manifest:    json.RawMessage(`{"package_type":"upgrade"}`),
	}, userID); err == nil {
		t.Fatal("upgrade package with version_from=* must fail")
	}
}

func TestNewFailureCodesAndPrecheckLabelsChinese(t *testing.T) {
	t.Parallel()
	wantPrechecks := map[string]string{
		"executor_capability":        "宿主机执行器能力检查",
		"host_disk_space":            "宿主机磁盘空间检查",
		"hostctl_ready":              "宿主控制与服务单元检查",
		"ha_full_upgrade_unsupported": "HA 集群全量升级支持检查",
	}
	for k, want := range wantPrechecks {
		if got := PrecheckItemLabel(k); got != want {
			t.Errorf("PrecheckItemLabel(%q) = %q, want %q", k, got, want)
		}
	}

	wantCodes := map[string]string{
		FailExecutorCapabilityMismatch: "宿主机执行器版本不支持全量编排升级",
		FailHAFullUpgradeUnsupported:   "HA 集群暂不支持 Web 全量编排升级",
		FailDiskSpaceInsufficient:      "磁盘可用空间不足",
		FailUnpackFailed:               "全量升级包验签或解包失败",
		FailBackupVerifyFailed:         "宿主机备份复核失败",
		FailVolumeMigrationFailed:      "持久化卷与权限迁移失败",
		FailComposeRecreateFailed:      "Compose 编排重建或镜像加载失败",
		FailHostctlInstallFailed:       "宿主控制组件更新失败",
		FailReleaseSwitchFailed:        "发布版本目录切换失败",
		FailExecutorInterrupted:        "宿主机升级执行异常中断",
		WarnExecutorSelfUpdate:         "宿主机执行器自更新未完成（业务升级已成功）",
	}
	for code, want := range wantCodes {
		if got := FailureCodeLabel(code); got != want {
			t.Errorf("FailureCodeLabel(%q) = %q, want %q", code, got, want)
		}
	}
}

// ---------- Capabilities Endpoint Tests ----------

func TestGetCapabilitiesFallbackAndValidV2(t *testing.T) {
	t.Parallel()
	execDir := t.TempDir()
	pkgDir := t.TempDir()
	h := NewHandler(nil, nil, audits.NewService(nil)).
		SetUploadDir(pkgDir, 2<<30).
		SetExecutorDir(execDir)

	callCaps := func() UpgradeExecutorCapabilities {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, "/api/v1/upgrades/capabilities", nil)
		rec := httptest.NewRecorder()
		h.GetCapabilities(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
		}
		var env struct {
			Data UpgradeExecutorCapabilities `json:"data"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil {
			t.Fatalf("decode: %v", err)
		}
		return env.Data
	}

	// 1. Missing capabilities.json => v1 fallback
	v1 := callCaps()
	if v1.ProtocolVersion != 1 || v1.SupportsUpdateFull || !v1.SupportsChunkedUpload || v1.MinFullUpgradeProtocol != 2 {
		t.Fatalf("unexpected v1 fallback capabilities: %+v", v1)
	}
	if v1.MaxUploadBytes != 2<<30 || v1.Reason == "" {
		t.Fatalf("unexpected max_upload_bytes or reason: %+v", v1)
	}

	// 2. Valid fresh v2 capabilities.json
	now := time.Now().UTC().Truncate(time.Second)
	caps := HostExecutorCapabilities{
		SchemaVersion:         1,
		ExecutorVersion:       "1.23.0",
		ProtocolVersion:       2,
		SupportedPackageTypes: []string{"runtime-patch", "upgrade", "update-full"},
		Capabilities:          []string{"update-full", "existing-backup-id", "progress-reporting", "self-update", "boot-recovery"},
		MaxExpandedBytes:      16 << 30,
		SystemdAvailable:      true,
		ExecutorPathActive:    true,
		HostctlPathActive:     true,
		ReleaseLayout:         "slots",
		ReleaseDiskFreeBytes:  30 << 30,
		DockerDiskFreeBytes:   40 << 30,
		UpdatedAt:             now,
	}
	if err := writeJSONAtomic(filepath.Join(execDir, "capabilities.json"), caps, 0o640); err != nil {
		t.Fatal(err)
	}
	v2 := callCaps()
	if !v2.ExecutorReady || !v2.SupportsUpdateFull || v2.ProtocolVersion != 2 || v2.ExecutorVersion != "1.23.0" {
		t.Fatalf("unexpected v2 capabilities: %+v", v2)
	}
	if v2.HostDisk == nil || v2.HostDisk.Stale || v2.HostDisk.ReleaseFreeBytes != 30<<30 || v2.HostDisk.DockerFreeBytes != 40<<30 || v2.HostDisk.ReleaseDiskFreeBytes != 30<<30 || v2.HostDisk.DockerDiskFreeBytes != 40<<30 {
		t.Fatalf("unexpected host_disk: %+v", v2.HostDisk)
	}

	// 3. Stale updated_at (>15m) marks host_disk.stale=true
	caps.UpdatedAt = now.Add(-20 * time.Minute)
	if err := writeJSONAtomic(filepath.Join(execDir, "capabilities.json"), caps, 0o640); err != nil {
		t.Fatal(err)
	}
	stale := callCaps()
	if stale.HostDisk == nil || !stale.HostDisk.Stale {
		t.Fatalf("expected stale=true, got %+v", stale.HostDisk)
	}

	// 4. Symlink capabilities.json rejected
	realFile := filepath.Join(t.TempDir(), "evil.json")
	if err := os.WriteFile(realFile, []byte(`{"protocol_version":2}`), 0o640); err != nil {
		t.Fatal(err)
	}
	_ = os.Remove(filepath.Join(execDir, "capabilities.json"))
	if err := os.Symlink(realFile, filepath.Join(execDir, "capabilities.json")); err != nil {
		t.Fatal(err)
	}
	sym := callCaps()
	if sym.SupportsUpdateFull || sym.ExecutorReady || sym.Reason == "" {
		t.Fatalf("symlink capabilities.json must be rejected: %+v", sym)
	}
}

// ---------- Precheck Tests for update-full ----------

func baseUpdateFullFacts() Facts {
	f := baseFacts()
	f.CurrentVersion = "1.22.0"
	f.PackageVersionFrom = "*"
	f.PackageVersionTo = "1.23.0"
	f.PackageType = PackageTypeUpdateFull
	f.ImageMode = "full"
	f.MinExecutorProtocol = 2
	f.MinExecutorVersion = "1.23.0"
	f.PackageFileExpectedSize = 700 << 20
	f.PackageFileActualSize = 700 << 20
	f.PackageExpandedBytes = 2 << 30
	f.DiskFreeBytes = 20 << 30
	f.ExecutorCapabilitiesExists = true
	f.ExecutorCapabilities = &HostExecutorCapabilities{
		SchemaVersion:         1,
		ExecutorVersion:       "1.23.0",
		ProtocolVersion:       2,
		SupportedPackageTypes: []string{"runtime-patch", "upgrade", "update-full"},
		SystemdAvailable:      true,
		ExecutorPathActive:    true,
		HostctlPathActive:     true,
		ReleaseDiskFreeBytes:  20 << 30,
		DockerDiskFreeBytes:   25 << 30,
		UpdatedAt:             f.Now.Add(-2 * time.Minute),
	}
	f.HostctlDirReady = true
	f.ClusterMode = ClusterModeLocal
	return f
}

func TestEvaluateUpdateFullAllPassAndConstraints(t *testing.T) {
	t.Parallel()
	f := baseUpdateFullFacts()
	items := Evaluate(f)
	if len(items) != 15 {
		t.Fatalf("update-full precheck items = %d, want 15", len(items))
	}
	for _, it := range items {
		if it.Result != CheckPass {
			t.Errorf("item %s = %s (%s), want PASS", it.Name, it.Result, it.Message)
		}
	}

	// min_version_from bound failure
	f2 := baseUpdateFullFacts()
	f2.MinVersionFrom = "1.22.5"
	if got := itemByName(Evaluate(f2), "version_match"); got.Result != CheckFail {
		t.Errorf("min_version_from violation = %s, want FAIL", got.Result)
	}

	// downgrade blocked
	f3 := baseUpdateFullFacts()
	f3.CurrentVersion = "1.23.0"
	if got := itemByName(Evaluate(f3), "version_match"); got.Result != CheckFail {
		t.Errorf("same version = %s, want FAIL", got.Result)
	}

	// Container disk_space higher floor (<8GiB FAIL for update-full, even though >4GiB passes for upgrade)
	f4 := baseUpdateFullFacts()
	f4.DiskFreeBytes = 6 << 30
	if got := itemByName(Evaluate(f4), "disk_space"); got.Result != CheckFail {
		t.Errorf("6GiB container disk for update-full = %s, want FAIL", got.Result)
	}

	// Host disk_space shortage & stale warning (>15m)
	f5 := baseUpdateFullFacts()
	f5.ExecutorCapabilities.DockerDiskFreeBytes = 4 << 30
	if got := itemByName(Evaluate(f5), "host_disk_space"); got.Result != CheckFail {
		t.Errorf("low docker disk = %s, want FAIL", got.Result)
	}
	f6 := baseUpdateFullFacts()
	f6.ExecutorCapabilities.UpdatedAt = f6.Now.Add(-20 * time.Minute)
	if got := itemByName(Evaluate(f6), "host_disk_space"); got.Result != CheckWarning {
		t.Errorf("stale host_disk_space = %s, want WARNING", got.Result)
	}

	// Executor capability missing (v1) & version mismatch
	f7 := baseUpdateFullFacts()
	f7.ExecutorCapabilitiesExists = false
	f7.ExecutorCapabilities = nil
	if got := itemByName(Evaluate(f7), "executor_capability"); got.Result != CheckFail {
		t.Errorf("missing capabilities.json = %s, want FAIL", got.Result)
	}
	f8 := baseUpdateFullFacts()
	f8.ExecutorCapabilities.ExecutorVersion = "1.22.0"
	if got := itemByName(Evaluate(f8), "executor_capability"); got.Result != CheckFail {
		t.Errorf("old executor version = %s, want FAIL", got.Result)
	}

	// hostctl_ready failures
	f9 := baseUpdateFullFacts()
	f9.ExecutorCapabilities.HostctlPathActive = false
	if got := itemByName(Evaluate(f9), "hostctl_ready"); got.Result != CheckFail {
		t.Errorf("hostctl path inactive = %s, want FAIL", got.Result)
	}

	// HA fail-closed checks
	f10 := baseUpdateFullFacts()
	f10.ClusterMode = ClusterModeHARolling
	if got := itemByName(Evaluate(f10), "ha_full_upgrade_unsupported"); got.Result != CheckFail {
		t.Errorf("HA_ROLLING = %s, want FAIL", got.Result)
	}
	f11 := baseUpdateFullFacts()
	f11.IsHADeployment = true
	f11.HADeploymentDetail = "1 个已启用主备组"
	if got := itemByName(Evaluate(f11), "ha_full_upgrade_unsupported"); got.Result != CheckFail {
		t.Errorf("LOCAL with active HA = %s, want FAIL", got.Result)
	}
	f12 := baseUpdateFullFacts()
	f12.HADetectErr = "db timeout"
	if got := itemByName(Evaluate(f12), "ha_full_upgrade_unsupported"); got.Result != CheckFail {
		t.Errorf("HA detect error must fail-closed, got %s", got.Result)
	}
}

func TestInspectHostctlDirSecurity(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	if ok, msg := inspectHostctlDir(dir); !ok {
		t.Fatalf("clean dir without secret should pass: %s", msg)
	}

	// Valid 64-hex secret passes
	secretPath := filepath.Join(dir, ".hostctl-secret")
	if err := os.WriteFile(secretPath, []byte(strings.Repeat("a", 64)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if ok, msg := inspectHostctlDir(dir); !ok {
		t.Fatalf("valid secret should pass: %s", msg)
	}

	// Invalid secret fails
	if err := os.WriteFile(secretPath, []byte("short-invalid"), 0o600); err != nil {
		t.Fatal(err)
	}
	if ok, _ := inspectHostctlDir(dir); ok {
		t.Fatal("invalid secret must fail")
	}

	// Symlink dir fails
	linkDir := filepath.Join(t.TempDir(), "hostctl-link")
	if err := os.Symlink(dir, linkDir); err != nil {
		t.Fatal(err)
	}
	if ok, _ := inspectHostctlDir(linkDir); ok {
		t.Fatal("symlink hostctl dir must fail")
	}

	// World-writable dir fails
	wwDir := filepath.Join(t.TempDir(), "ww")
	if err := os.Mkdir(wwDir, 0o777); err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(wwDir, 0o777)
	if ok, _ := inspectHostctlDir(wwDir); ok {
		t.Fatal("world-writable hostctl dir must fail")
	}
}

// ---------- Orchestration, Progress, Reconciliation & Rollback Tests ----------

type fullResultTestStore struct {
	fakeVersionResultStore
	rolledBackCalled bool
}

func (f *fullResultTestStore) MarkRolledBack(_ context.Context, id uuid.UUID, code string, err error) error {
	f.rolledBackCalled = true
	j := f.jobs[id]
	j.Status = StatusRolledBack
	j.FailureCode = code
	j.FailureMessage = failMsg(err)
	return nil
}

func TestSubmitExecutorJobUpdateFullContract(t *testing.T) {
	t.Parallel()
	pkgDir := t.TempDir()
	execDir := t.TempDir()
	pkgPath := filepath.Join(pkgDir, "jiuzhang-wdsp-update-full-1.23.0-amd64.tar.gz")
	pkg, _, pub, _ := writeUpdateFullTestArtifact(t, pkgPath, nil, nil, true)

	jobID := uuid.New()
	backupID := uuid.New()
	fs := &fullResultTestStore{
		fakeVersionResultStore: fakeVersionResultStore{
			fakeResultStore: fakeResultStore{
				jobs: map[uuid.UUID]*Job{
					jobID: {ID: jobID, PackageID: &pkg.ID, Status: StatusApplying},
				},
			},
			packages: map[uuid.UUID]*Package{pkg.ID: &pkg},
		},
	}
	pc := NewPrechecker(nil, nil, pkgDir, "").SetArtifactVerifier(func(path string, p *Package) error {
		return verifyPackageArtifactWithKey(path, p, pub)
	})
	pc.currentVersion = "1.22.0"

	svc := &Service{
		packagesDir: pkgDir,
		executorDir: execDir,
		prechecker:  pc,
		resStore:    fs,
		nowFn:       time.Now,
	}

	// 1. Missing BackupJobID rejected fail-closed
	if err := svc.submitExecutorJob(context.Background(), fs.jobs[jobID]); err == nil {
		t.Fatal("expected error when update-full job has nil BackupJobID")
	}

	// 2. Missing capabilities.json rejected fail-closed (TOCTOU guard)
	fs.jobs[jobID].BackupJobID = &backupID
	if err := svc.submitExecutorJob(context.Background(), fs.jobs[jobID]); err == nil {
		t.Fatal("expected error when capabilities.json is missing for update-full")
	}

	// 3. Valid v2 capabilities.json => writes ExecutorRequest with concrete version_from + existing_backup_id
	caps := HostExecutorCapabilities{
		SchemaVersion:         1,
		ExecutorVersion:       "1.23.0",
		ProtocolVersion:       2,
		SupportedPackageTypes: []string{"runtime-patch", "upgrade", "update-full"},
		SystemdAvailable:      true,
		ExecutorPathActive:    true,
		HostctlPathActive:     true,
		UpdatedAt:             time.Now().UTC(),
	}
	if err := writeJSONAtomic(filepath.Join(execDir, "capabilities.json"), caps, 0o640); err != nil {
		t.Fatal(err)
	}
	if err := svc.submitExecutorJob(context.Background(), fs.jobs[jobID]); err != nil {
		t.Fatalf("submitExecutorJob failed: %v", err)
	}

	raw, err := os.ReadFile(filepath.Join(execDir, "jobs", jobID.String()+".json"))
	if err != nil {
		t.Fatal(err)
	}
	var got ExecutorRequest
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	if got.PackageType != PackageTypeUpdateFull || got.ExistingBackupID != backupID.String() || got.VersionFrom != "1.22.0" || got.VersionTo != "1.23.0" {
		t.Fatalf("unexpected ExecutorRequest: %+v", got)
	}
}

func TestProcessExecutorResultUpdateFullRollbackBranches(t *testing.T) {
	t.Parallel()
	pkgID := uuid.New()
	fullPkg := &Package{
		ID:          pkgID,
		VersionFrom: "*",
		VersionTo:   "1.23.0",
		Manifest:    json.RawMessage(`{"package_type":"update-full","image_mode":"full"}`),
		PackageType: PackageTypeUpdateFull,
	}

	t.Run("FAILED + NOT_NEEDED marks FAILED without DB restore", func(t *testing.T) {
		t.Parallel()
		jobID := uuid.New()
		fs := &fullResultTestStore{
			fakeVersionResultStore: fakeVersionResultStore{
				fakeResultStore: fakeResultStore{
					jobs: map[uuid.UUID]*Job{jobID: {ID: jobID, PackageID: &pkgID, Status: StatusApplying}},
				},
				packages: map[uuid.UUID]*Package{pkgID: fullPkg},
			},
		}
		rollbacks := 0
		svc := &Service{
			resStore:   fs,
			rollbackFn: func(context.Context, uuid.UUID, *uuid.UUID) error { rollbacks++; return nil },
		}
		if err := svc.processExecutorResult(context.Background(), &ExecutorResult{
			JobID:          jobID.String(),
			Status:         "FAILED",
			Stage:          StatusApplying,
			ErrorCode:      FailUnpackFailed,
			Message:        "manifest hash mismatch",
			SwitchStarted:  boolPtr(false),
			RollbackStatus: "NOT_NEEDED",
		}); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if rollbacks != 0 {
			t.Fatalf("rollbackFn called %d times, want 0", rollbacks)
		}
		if fs.jobs[jobID].Status != StatusFailed || fs.jobs[jobID].FailureCode != FailUnpackFailed {
			t.Fatalf("job = %+v, want FAILED/%s", fs.jobs[jobID], FailUnpackFailed)
		}
	})

	t.Run("FAILED + SUCCEEDED verifies and preserves failure_code on ROLLED_BACK without DB restore", func(t *testing.T) {
		t.Parallel()
		jobID := uuid.New()
		fs := &fullResultTestStore{
			fakeVersionResultStore: fakeVersionResultStore{
				fakeResultStore: fakeResultStore{
					jobs: map[uuid.UUID]*Job{jobID: {ID: jobID, PackageID: &pkgID, Status: StatusApplying}},
				},
				packages: map[uuid.UUID]*Package{pkgID: fullPkg},
			},
		}
		rollbacks := 0
		verifyCalls := 0
		var alerts []string
		svc := &Service{
			resStore:         fs,
			verifyRetryCount: 2,
			verifyRetryDelay: 0,
			verifyFn: func(context.Context) error {
				verifyCalls++
				return nil
			},
			rollbackFn: func(context.Context, uuid.UUID, *uuid.UUID) error { rollbacks++; return nil },
			alertFn:    func(alertType, _, _, _ string) { alerts = append(alerts, alertType) },
		}
		if err := svc.processExecutorResult(context.Background(), &ExecutorResult{
			JobID:           jobID.String(),
			Status:          "FAILED",
			Stage:           StatusApplying,
			ErrorCode:       FailComposeRecreateFailed,
			Message:         "gateway health failed",
			SwitchStarted:   boolPtr(true),
			RollbackStatus:  "SUCCEEDED",
			RollbackMessage: "restored release 1.22.0",
		}); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if rollbacks != 0 || verifyCalls != 1 || !fs.rolledBackCalled {
			t.Fatalf("rollbacks=%d verifyCalls=%d rolledBackCalled=%v", rollbacks, verifyCalls, fs.rolledBackCalled)
		}
		j := fs.jobs[jobID]
		if j.Status != StatusRolledBack || j.FailureCode != FailComposeRecreateFailed || !strings.Contains(j.FailureMessage, "gateway health failed") {
			t.Fatalf("ROLLED_BACK must preserve failure_code/failure_message, got %+v", j)
		}
		if len(alerts) != 1 || alerts[0] != "UPGRADE_ROLLED_BACK" {
			t.Fatalf("alerts = %v, want [UPGRADE_ROLLED_BACK]", alerts)
		}
	})

	t.Run("FAILED + FAILED marks ROLLBACK_FAILED without redundant DB restore", func(t *testing.T) {
		t.Parallel()
		jobID := uuid.New()
		fs := &fullResultTestStore{
			fakeVersionResultStore: fakeVersionResultStore{
				fakeResultStore: fakeResultStore{
					jobs: map[uuid.UUID]*Job{jobID: {ID: jobID, PackageID: &pkgID, Status: StatusApplying}},
				},
				packages: map[uuid.UUID]*Package{pkgID: fullPkg},
			},
		}
		rollbacks := 0
		var alerts []string
		svc := &Service{
			resStore:   fs,
			rollbackFn: func(context.Context, uuid.UUID, *uuid.UUID) error { rollbacks++; return nil },
			alertFn:    func(alertType, _, _, _ string) { alerts = append(alerts, alertType) },
		}
		if err := svc.processExecutorResult(context.Background(), &ExecutorResult{
			JobID:           jobID.String(),
			Status:          "FAILED",
			Stage:           StatusApplying,
			ErrorCode:       FailComposeRecreateFailed,
			Message:         "compose down",
			RollbackStatus:  "FAILED",
			RollbackMessage: "rollback script error",
		}); err == nil {
			t.Fatal("expected error when host rollback failed")
		}
		if rollbacks != 0 {
			t.Fatalf("rollbackFn must not run, got %d", rollbacks)
		}
		if fs.jobs[jobID].Status != StatusFailed || fs.jobs[jobID].FailureCode != FailRollback {
			t.Fatalf("job = %+v, want FAILED/%s", fs.jobs[jobID], FailRollback)
		}
		if len(alerts) != 1 || alerts[0] != "UPGRADE_ROLLBACK_FAILED" {
			t.Fatalf("alerts = %v", alerts)
		}
	})

	t.Run("SUCCESS + verify failure for update-full retries then marks FailVerify without DB-only restore", func(t *testing.T) {
		t.Parallel()
		jobID := uuid.New()
		fs := &fullResultTestStore{
			fakeVersionResultStore: fakeVersionResultStore{
				fakeResultStore: fakeResultStore{
					jobs: map[uuid.UUID]*Job{jobID: {ID: jobID, PackageID: &pkgID, Status: StatusApplying}},
				},
				packages: map[uuid.UUID]*Package{pkgID: fullPkg},
			},
		}
		verifyCalls := 0
		rollbacks := 0
		svc := &Service{
			resStore:         fs,
			verifyRetryCount: 3,
			verifyRetryDelay: 0,
			verifyFn: func(context.Context) error {
				verifyCalls++
				return errors.New("valkey unreachable")
			},
			rollbackFn: func(context.Context, uuid.UUID, *uuid.UUID) error { rollbacks++; return nil },
		}
		if err := svc.processExecutorResult(context.Background(), &ExecutorResult{
			JobID:  jobID.String(),
			Status: "SUCCESS",
			Stage:  StatusVerifying,
		}); err == nil {
			t.Fatal("expected verify error")
		}
		if verifyCalls != 3 || rollbacks != 0 {
			t.Fatalf("verifyCalls=%d (want 3), rollbacks=%d (want 0)", verifyCalls, rollbacks)
		}
		if fs.jobs[jobID].Status != StatusFailed || fs.jobs[jobID].FailureCode != FailVerify {
			t.Fatalf("job = %+v, want FAILED/%s", fs.jobs[jobID], FailVerify)
		}
	})

	t.Run("SUCCESS + EXECUTOR_SELF_UPDATE_WARNING marks SUCCESS and emits warning alert", func(t *testing.T) {
		t.Parallel()
		jobID := uuid.New()
		fs := &fullResultTestStore{
			fakeVersionResultStore: fakeVersionResultStore{
				fakeResultStore: fakeResultStore{
					jobs: map[uuid.UUID]*Job{jobID: {ID: jobID, PackageID: &pkgID, Status: StatusApplying}},
				},
				packages: map[uuid.UUID]*Package{pkgID: fullPkg},
			},
		}
		var alerts []string
		svc := &Service{
			resStore:         fs,
			verifyRetryCount: 1,
			verifyFn:         func(context.Context) error { return nil },
			alertFn:          func(alertType, _, _, _ string) { alerts = append(alerts, alertType) },
		}
		if err := svc.processExecutorResult(context.Background(), &ExecutorResult{
			JobID:  jobID.String(),
			Status: "SUCCESS",
			Stage:  StatusVerifying,
			Warnings: []ExecutorWarning{{
				Code:    WarnExecutorSelfUpdate,
				Message: "please rerun install-executor.sh",
			}},
		}); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if fs.jobs[jobID].Status != StatusSuccess || fs.currentVersion != "1.23.0" {
			t.Fatalf("job=%+v version=%q", fs.jobs[jobID], fs.currentVersion)
		}
		if len(alerts) != 1 || alerts[0] != "UPGRADE_WARNING" {
			t.Fatalf("alerts = %v, want [UPGRADE_WARNING]", alerts)
		}
	})

	t.Run("FAILED + empty rollback_status on update-full fails closed without DB-only restore", func(t *testing.T) {
		t.Parallel()
		jobID := uuid.New()
		fs := &fullResultTestStore{
			fakeVersionResultStore: fakeVersionResultStore{
				fakeResultStore: fakeResultStore{
					jobs: map[uuid.UUID]*Job{jobID: {ID: jobID, PackageID: &pkgID, Status: StatusApplying}},
				},
				packages: map[uuid.UUID]*Package{pkgID: fullPkg},
			},
		}
		rollbacks := 0
		var alerts []string
		svc := &Service{
			resStore:   fs,
			rollbackFn: func(context.Context, uuid.UUID, *uuid.UUID) error { rollbacks++; return nil },
			alertFn:    func(alertType, _, _, _ string) { alerts = append(alerts, alertType) },
		}
		if err := svc.processExecutorResult(context.Background(), &ExecutorResult{
			JobID:          jobID.String(),
			Status:         "FAILED",
			Stage:          StatusApplying,
			ErrorCode:      FailComposeRecreateFailed,
			Message:        "missing rollback status",
			RollbackStatus: "",
		}); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if rollbacks != 0 {
			t.Fatalf("update-full must NEVER invoke DB-only rollbackFn even when rollback_status is empty, got %d", rollbacks)
		}
		if fs.jobs[jobID].Status != StatusFailed || fs.jobs[jobID].FailureCode != FailComposeRecreateFailed {
			t.Fatalf("job = %+v, want FAILED/%s", fs.jobs[jobID], FailComposeRecreateFailed)
		}
		if len(alerts) != 1 || alerts[0] != "UPGRADE_FAILED" {
			t.Fatalf("alerts = %v, want [UPGRADE_FAILED]", alerts)
		}
	})
}

func TestManualRollbackRejectedForUpdateFull(t *testing.T) {
	t.Parallel()
	jobID := uuid.New()
	pkgID := uuid.New()
	backupID := uuid.New()
	fs := &fullResultTestStore{
		fakeVersionResultStore: fakeVersionResultStore{
			fakeResultStore: fakeResultStore{
				jobs: map[uuid.UUID]*Job{
					jobID: {ID: jobID, PackageID: &pkgID, BackupJobID: &backupID, Status: StatusFailed},
				},
			},
			packages: map[uuid.UUID]*Package{
				pkgID: {
					ID:          pkgID,
					Manifest:    json.RawMessage(`{"package_type":"update-full"}`),
					PackageType: PackageTypeUpdateFull,
				},
			},
		},
	}
	svc := &Service{resStore: fs}
	_, err := svc.Rollback(context.Background(), jobID, uuid.New())
	if !errors.Is(err, ErrInvalidStatus) {
		t.Fatalf("Rollback err = %v, want ErrInvalidStatus", err)
	}
}

func TestProgressReadAndHandlerGetListEnrichment(t *testing.T) {
	t.Parallel()
	execDir := t.TempDir()
	jobID := uuid.New()
	pkgID := uuid.New()
	fs := &fakeJobGetStore{
		fakeVersionResultStore: fakeVersionResultStore{
			fakeResultStore: fakeResultStore{
				jobs: map[uuid.UUID]*Job{
					jobID: {ID: jobID, PackageID: &pkgID, Status: StatusApplying},
				},
			},
			packages: map[uuid.UUID]*Package{
				pkgID: {
					ID:          pkgID,
					VersionFrom: "*",
					VersionTo:   "1.23.0",
					Manifest:    json.RawMessage(`{"package_type":"update-full","image_mode":"full"}`),
					PackageType: PackageTypeUpdateFull,
				},
			},
		},
	}
	svc := &Service{
		executorDir: execDir,
		resStore:    fs,
		verifyFn:    func(context.Context) error { return nil },
	}
	h := NewHandler(nil, svc, audits.NewService(nil)).SetExecutorDir(execDir)
	h.jobReader = fs

	// Write live progress file
	prog := ExecutorProgress{
		JobID:       jobID.String(),
		PackageType: PackageTypeUpdateFull,
		Stage:       "LOAD_IMAGES",
		Step:        5,
		TotalSteps:  8,
		Percent:     55,
		Message:     "加载容器镜像",
		Detail:      "8/15 jiuzhang/gateway:1.23.0",
		UpdatedAt:   time.Now().UTC(),
	}
	if err := writeJSONAtomic(filepath.Join(execDir, "progress", jobID.String()+".json"), prog, 0o640); err != nil {
		t.Fatal(err)
	}

	req := httptest.NewRequest(http.MethodGet, "/api/v1/upgrades/"+jobID.String(), nil)
	req.SetPathValue("id", jobID.String())
	rec := httptest.NewRecorder()
	h.Get(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET status = %d, body = %s", rec.Code, rec.Body.String())
	}
	var getEnv struct {
		Data struct {
			Job              Job               `json:"job"`
			ExecutorProgress *ExecutorProgress `json:"executor_progress"`
		} `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &getEnv); err != nil {
		t.Fatal(err)
	}
	if getEnv.Data.Job.PackageType != PackageTypeUpdateFull {
		t.Fatalf("job.package_type = %q, want update-full", getEnv.Data.Job.PackageType)
	}
	if getEnv.Data.ExecutorProgress == nil || getEnv.Data.ExecutorProgress.Stage != "LOAD_IMAGES" || getEnv.Data.ExecutorProgress.Percent != 55 {
		t.Fatalf("unexpected executor_progress: %+v", getEnv.Data.ExecutorProgress)
	}

	// Now write SUCCESS result with warning -> GET reconciles and List attaches warnings + package_type
	if err := writeJSONAtomic(filepath.Join(execDir, "results", jobID.String()+".json"), ExecutorResult{
		JobID:  jobID.String(),
		Status: "SUCCESS",
		Stage:  StatusVerifying,
		Warnings: []ExecutorWarning{{
			Code:    WarnExecutorSelfUpdate,
			Message: "self-update skipped",
		}},
		FinishedAt: time.Now().UTC(),
	}, 0o640); err != nil {
		t.Fatal(err)
	}
	// Also put non-UUID file in results/ to confirm reconcileResults ignores it
	if err := os.WriteFile(filepath.Join(execDir, "results", "not-a-uuid.json"), []byte(`{"job_id":"`+jobID.String()+`","status":"FAILED"}`), 0o640); err != nil {
		t.Fatal(err)
	}
	svc.reconcileResults(context.Background())

	listReq := httptest.NewRequest(http.MethodGet, "/api/v1/upgrades", nil)
	listRec := httptest.NewRecorder()
	h.List(listRec, listReq)
	if listRec.Code != http.StatusOK {
		t.Fatalf("LIST status = %d, body = %s", listRec.Code, listRec.Body.String())
	}
	var listEnv struct {
		Data struct {
			Items []Job `json:"items"`
		} `json:"data"`
	}
	if err := json.Unmarshal(listRec.Body.Bytes(), &listEnv); err != nil {
		t.Fatal(err)
	}
	if len(listEnv.Data.Items) != 1 || listEnv.Data.Items[0].PackageType != PackageTypeUpdateFull || len(listEnv.Data.Items[0].Warnings) != 1 || listEnv.Data.Items[0].Warnings[0].Code != WarnExecutorSelfUpdate {
		t.Fatalf("unexpected list items: %+v", listEnv.Data.Items)
	}
}

func TestReconcileExpiredApplyingProgressHeartbeatGrace(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)

	// 1. Expired by 2m, progress updated 1m ago, within +15m grace -> DEFERRED
	deadline1 := now.Add(-2 * time.Minute)
	job1 := Job{ID: uuid.New(), Status: StatusApplying, ExecutorDeadline: &deadline1}
	fs1 := &fakeStrandedStore{jobs: []Job{job1}}
	s1, _, _ := newStrandedTestService(t, fs1)
	s1.nowFn = func() time.Time { return now }
	if err := writeJSONAtomic(filepath.Join(s1.executorDir, "progress", job1.ID.String()+".json"), ExecutorProgress{
		JobID:     job1.ID.String(),
		Stage:     "LOAD_IMAGES",
		UpdatedAt: now.Add(-1 * time.Minute),
	}, 0o640); err != nil {
		t.Fatal(err)
	}
	s1.reconcileExpiredApplying(context.Background())
	if fs1.markCalled {
		t.Fatal("active progress heartbeat within +15m grace must defer timeout")
	}

	// 2. Expired by 16m (past +15m grace ceiling), even with fresh progress -> CLOSED
	deadline2 := now.Add(-16 * time.Minute)
	job2 := Job{ID: uuid.New(), Status: StatusApplying, ExecutorDeadline: &deadline2}
	fs2 := &fakeStrandedStore{jobs: []Job{job2}}
	s2, _, _ := newStrandedTestService(t, fs2)
	s2.nowFn = func() time.Time { return now }
	if err := writeJSONAtomic(filepath.Join(s2.executorDir, "progress", job2.ID.String()+".json"), ExecutorProgress{
		JobID:     job2.ID.String(),
		Stage:     "LOAD_IMAGES",
		UpdatedAt: now.Add(-1 * time.Minute),
	}, 0o640); err != nil {
		t.Fatal(err)
	}
	s2.reconcileExpiredApplying(context.Background())
	if !fs2.markCalled || fs2.markedCode != FailExecutorTimeout {
		t.Fatalf("exceeded +15m grace ceiling must close job, marked=%v code=%s", fs2.markCalled, fs2.markedCode)
	}
}

type fakeOrphanStore struct {
	fakeStrandedStore
	orphans []Job
	closed  map[uuid.UUID]string
}

func (f *fakeOrphanStore) ListOrphanedPreApplyingJobs(_ context.Context, before time.Time) ([]Job, error) {
	var out []Job
	for _, j := range f.orphans {
		if !j.RequestedAt.After(before) {
			out = append(out, j)
		}
	}
	return out, nil
}

func (f *fakeOrphanStore) MarkFailedIfStatus(_ context.Context, id uuid.UUID, from, code string, _ error) error {
	if f.closed == nil {
		f.closed = map[uuid.UUID]string{}
	}
	f.closed[id] = from + ":" + code
	return nil
}

func TestReconcileOrphanedPreApplyingOnBoot(t *testing.T) {
	t.Parallel()
	boot := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	oldJob := Job{ID: uuid.New(), Status: StatusBackup, RequestedAt: boot.Add(-2 * time.Minute)}
	newJob := Job{ID: uuid.New(), Status: StatusPending, RequestedAt: boot.Add(5 * time.Second)}
	fs := &fakeOrphanStore{orphans: []Job{oldJob, newJob}}
	var alerts []string
	svc := &Service{
		stranded: fs,
		alertFn:  func(alertType, _, _, _ string) { alerts = append(alerts, alertType) },
	}
	svc.reconcileOrphanedPreApplying(context.Background(), boot)

	if got := fs.closed[oldJob.ID]; got != StatusBackup+":"+FailExecutorInterrupted {
		t.Fatalf("old orphan closed = %q, want %s:%s", got, StatusBackup, FailExecutorInterrupted)
	}
	if _, ok := fs.closed[newJob.ID]; ok {
		t.Fatal("post-boot job must not be closed by boot orphan sweep")
	}
	if len(alerts) != 1 || alerts[0] != "UPGRADE_FAILED" {
		t.Fatalf("alerts = %v", alerts)
	}
}

func TestSweepOrphanedPreApplyingOnBootOnceBeforeScheduler(t *testing.T) {
	t.Parallel()
	boot := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	preBootOrphan := Job{ID: uuid.New(), Status: StatusBackup, RequestedAt: boot.Add(-5 * time.Minute)}
	// A pre-restart SCHEDULED job that becomes PENDING only after RunScheduler promotes it
	scheduledPromotedLater := Job{ID: uuid.New(), Status: StatusPending, RequestedAt: boot.Add(-10 * time.Minute)}

	fs := &fakeOrphanStore{orphans: []Job{preBootOrphan}}
	svc := &Service{
		stranded: fs,
		bootTime: boot,
	}

	// 1. Synchronous boot sweep before RunScheduler closes only preBootOrphan
	svc.SweepOrphanedPreApplyingOnBoot(context.Background())
	if _, ok := fs.closed[preBootOrphan.ID]; !ok {
		t.Fatal("pre-boot orphan should be closed on boot sweep")
	}

	// 2. Simulate RunScheduler promoting scheduledPromotedLater to PENDING after boot sweep
	fs.orphans = append(fs.orphans, scheduledPromotedLater)

	// 3. Subsequent SweepOrphanedPreApplyingOnBoot (e.g. inside RunResultReconciler) MUST be a no-op
	svc.SweepOrphanedPreApplyingOnBoot(context.Background())
	if _, ok := fs.closed[scheduledPromotedLater.ID]; ok {
		t.Fatal("scheduled job promoted after boot sweep must not be killed as orphan")
	}
}

func TestReconcileExpiredApplyingUpdateFullReports60m(t *testing.T) {
	t.Parallel()
	pkgID := uuid.New()
	job := Job{ID: uuid.New(), PackageID: &pkgID, Status: StatusApplying}
	fs := &fakeStrandedStore{jobs: []Job{job}}
	s, _, _ := newStrandedTestService(t, fs)
	s.fullExecutorWait = defaultFullExecutorWait
	s.resStore = &fakeVersionResultStore{
		packages: map[uuid.UUID]*Package{
			pkgID: {ID: pkgID, Manifest: json.RawMessage(`{"package_type":"update-full"}`)},
		},
	}

	s.reconcileExpiredApplying(context.Background())
	if !fs.markCalled || !strings.Contains(fs.markedMsg, "1h0m0s") {
		t.Fatalf("expected 60m (1h0m0s) in timeout message for update-full, got called=%v msg=%q", fs.markCalled, fs.markedMsg)
	}
}

func TestClusterUpdateFullFailClosedGuards(t *testing.T) {
	t.Parallel()
	pkgID := uuid.New()
	fullPkg := &Package{
		ID:          pkgID,
		FileName:    "jiuzhang-wdsp-update-full-1.23.0-amd64.tar.gz",
		VersionFrom: "*",
		VersionTo:   "1.23.0",
		FileHash:    strings.Repeat("a", 64),
		FileSize:    1024,
		Manifest:    json.RawMessage(`{"package_type":"update-full","image_mode":"full"}`),
		PackageType: PackageTypeUpdateFull,
		Status:      PackageVerified,
	}
	store := newMemClusterStore()
	store.addPkg(fullPkg)
	svc := &Service{
		clusterStore: store,
		schedStore:   nil,
		nowFn:        time.Now,
		startRun:     func(uuid.UUID) {},
		precheckLocalFn: func(context.Context, *Package) []CheckItem {
			return []CheckItem{{Name: "version_match", Result: CheckPass, Message: "ok"}}
		},
	}

	// 1. RunPrecheckWithMode(HA_ROLLING) fails ha_full_upgrade_unsupported without probing standbys
	items, err := svc.RunPrecheckWithMode(context.Background(), pkgID, ClusterModeHARolling)
	if err != nil {
		t.Fatalf("RunPrecheckWithMode error: %v", err)
	}
	if got := itemByName(items, "ha_full_upgrade_unsupported"); got.Result != CheckFail {
		t.Fatalf("HA_ROLLING precheck = %+v, want FAIL", got)
	}

	// 2. ExecuteWithMode(HA_ROLLING) rejected
	if _, err := svc.ExecuteWithMode(context.Background(), pkgID, uuid.New(), "req-1", ClusterModeHARolling); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("ExecuteWithMode(HA_ROLLING) err = %v, want ErrInvalidInput", err)
	}

	// 3. ScheduleWithMode(HA_ROLLING) rejected
	if _, err := svc.ScheduleWithMode(context.Background(), pkgID, uuid.New(), "req-2", time.Now().Add(time.Hour), ClusterModeHARolling); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("ScheduleWithMode(HA_ROLLING) err = %v, want ErrInvalidInput", err)
	}

	// 4. LOCAL mode with active HA detector rejected in ExecuteWithMode and ScheduleWithMode
	svc.SetHADetector(func(context.Context) (bool, string, error) {
		return true, "1 个已启用主备组", nil
	})
	if _, err := svc.ExecuteWithMode(context.Background(), pkgID, uuid.New(), "req-3", ClusterModeLocal); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("ExecuteWithMode(LOCAL+HA) err = %v, want ErrInvalidInput", err)
	}
	if _, err := svc.ScheduleWithMode(context.Background(), pkgID, uuid.New(), "req-4", time.Now().Add(time.Hour), ClusterModeLocal); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("ScheduleWithMode(LOCAL+HA) err = %v, want ErrInvalidInput", err)
	}

	// 5. RetryNodeUpgrade rejects update-full fail-closed
	nodeID := uuid.New()
	jobID := uuid.New()
	store.jobs[jobID] = &Job{
		ID:          jobID,
		PackageID:   &pkgID,
		Status:      StatusFailed,
		ClusterMode: ClusterModeHARolling,
	}
	store.execs[jobID] = []*NodeExecution{{
		ID:       uuid.New(),
		JobID:    jobID,
		NodeID:   &nodeID,
		NodeName: "gw-b",
		Role:     NodeRoleStandby,
		Seq:      1,
		Status:   NodeStatusFailed,
	}}
	svc.SetClusterSyncClient(&fakeClusterSyncClient{})
	if _, err := svc.RetryNodeUpgrade(context.Background(), jobID, nodeID, uuid.New(), "req-5"); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("RetryNodeUpgrade(update-full) err = %v, want ErrInvalidInput", err)
	}
}

func TestExecutorWaitForPackageAndSinglePassHashParity(t *testing.T) {
	t.Parallel()
	svc := NewService(nil, nil, nil, nil, nil, "", nil)
	fullPkg := &Package{Manifest: json.RawMessage(`{"package_type":"update-full"}`)}
	incPkg := &Package{Manifest: json.RawMessage(`{"package_type":"upgrade"}`)}
	if got := svc.executorWaitForPackage(fullPkg); got != 60*time.Minute {
		t.Fatalf("update-full wait = %s, want 60m", got)
	}
	if got := svc.executorWaitForPackage(incPkg); got != 30*time.Minute {
		t.Fatalf("upgrade wait = %s, want 30m", got)
	}

	// Single-pass scanAndHashPackageFile matches hashFileStreaming byte-for-byte
	path := filepath.Join(t.TempDir(), "jiuzhang-wdsp-update-full-1.23.0-amd64.tar.gz")
	pkg, _, _, _ := writeUpdateFullTestArtifact(t, path, nil, nil, true)
	gotHash, gotSize, scan, err := scanAndHashPackageFile(path)
	if err != nil {
		t.Fatalf("scanAndHashPackageFile error: %v", err)
	}
	if gotHash != pkg.FileHash || gotSize != pkg.FileSize || scan == nil || scan.manifestSig == nil {
		t.Fatalf("single-pass hash/size mismatch: hash=%s want=%s size=%d want=%d", gotHash, pkg.FileHash, gotSize, pkg.FileSize)
	}

	// Verify firstFailMessage uses Chinese labels for all 4 new update-full precheck keys
	for _, key := range []string{"executor_capability", "host_disk_space", "hostctl_ready", "ha_full_upgrade_unsupported"} {
		msg := firstFailMessage([]CheckItem{{Name: key, Result: CheckFail, Message: "测试失败"}})
		if strings.Contains(msg, key) {
			t.Errorf("firstFailMessage leaked raw English precheck key %q in %q", key, msg)
		}
		if !strings.HasPrefix(msg, PrecheckItemLabel(key)+"：") {
			t.Errorf("firstFailMessage(%q) = %q, want prefix %q", key, msg, PrecheckItemLabel(key)+"：")
		}
	}
}
