package app

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jiuzhang-waf/server/internal/apidataflow"
	"github.com/jiuzhang-waf/server/internal/apm"
	"github.com/jiuzhang-waf/server/internal/authz"
	"github.com/jiuzhang-waf/server/internal/config"
)

func TestNewRejectsMissingMasterKeyInProduction(t *testing.T) {
	t.Setenv("JIUZHANG_MASTER_KEY", "")

	if _, err := New(&config.Config{Env: "prod"}, nil, nil); err == nil {
		t.Fatal("New() accepted production configuration without JIUZHANG_MASTER_KEY")
	}
}

func TestNewRejectsInvalidMasterKeyInProduction(t *testing.T) {
	t.Setenv("JIUZHANG_MASTER_KEY", "invalid")

	if _, err := New(&config.Config{Env: "prod"}, nil, nil); err == nil {
		t.Fatal("New() accepted an invalid production JIUZHANG_MASTER_KEY")
	}
}

func TestMS1NewNormalizesEnvAndFailsClosed(t *testing.T) {
	t.Setenv("JIUZHANG_MASTER_KEY", "")

	// "PROD" / " production " 必须归一化为 prod 并拒绝缺少 JIUZHANG_MASTER_KEY
	for _, rawEnv := range []string{"PROD", " production ", "PRODUCTION"} {
		cfg := &config.Config{Env: rawEnv}
		if _, err := New(cfg, nil, nil); err == nil {
			t.Errorf("New(Env=%q) accepted missing JIUZHANG_MASTER_KEY", rawEnv)
		}
		if cfg.Env != "prod" {
			t.Errorf("New(Env=%q) did not normalize cfg.Env, got %q", rawEnv, cfg.Env)
		}
	}

	// 未识别环境名必须 fail-closed 拒绝（即使配置了主密钥）
	t.Setenv("JIUZHANG_MASTER_KEY", "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
	if _, err := New(&config.Config{Env: "staging"}, nil, nil); err == nil {
		t.Fatal("New(Env=staging) should fail closed")
	}
	if _, err := initEncryption(&config.Config{Env: "staging"}); err == nil {
		t.Fatal("initEncryption(Env=staging) should fail closed")
	}
}

func TestNewAPIDataflowReaderWithoutDependencies(t *testing.T) {
	reader := newAPIDataflowReader(nil, nil)
	if reader == nil {
		t.Fatal("newAPIDataflowReader() returned nil")
	}
	_, err := reader.Graph(context.Background(), apidataflow.GraphFilter{
		Start: time.Unix(0, 0),
		End:   time.Unix(1, 0),
	})
	if !errors.Is(err, apidataflow.ErrObservationDataPlane) {
		t.Fatalf("Graph() error = %v, want ErrObservationDataPlane", err)
	}
}

type noopAPMSettingsReader struct{}

func (noopAPMSettingsReader) GetBoolWithSource(context.Context, string, string) (bool, bool, error) {
	return false, false, nil
}

func (noopAPMSettingsReader) GetStringWithSource(context.Context, string, string) (string, bool, error) {
	return "", false, nil
}

func TestAPIDataflowReaderWithCHManagerStates(t *testing.T) {
	chManager := apm.NewCHManager(apm.NewRuntimeConfig(noopAPMSettingsReader{}, false, ""))
	reader := newAPIDataflowReader(chManager.ResolveQuerier, nil).
		WithStateResolver(chManager.ResolveWithState, chManager.InvalidateOnError).
		WithKafkaEnabled(false)
	graph, err := reader.Graph(context.Background(), apidataflow.GraphFilter{
		Start: time.Unix(0, 0),
		End:   time.Unix(3600, 0),
	})
	if err != nil {
		t.Fatalf("Graph() with unconfigured CHManager returned error: %v", err)
	}
	if graph.Quality.StorageStatus != apidataflow.StorageStatusNotConfigured || graph.Quality.DataSource != "not_configured" {
		t.Fatalf("unexpected quality for unconfigured CHManager: %+v", graph.Quality)
	}
}

func TestRequireAnyPermBigScreenIsolation(t *testing.T) {
	okHandler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	runtimeScreenGate := requireAnyPerm("system_health.read", "big_screen.runtime.read")(okHandler)
	runtimeOverviewGate := requireAnyPerm("dashboard.runtime.read", "big_screen.runtime.read")(okHandler)

	runReq := func(h http.Handler, perms ...string) int {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/system-health", nil)
		if perms != nil {
			set := make(map[string]bool, len(perms))
			for _, perm := range perms {
				set[perm] = true
			}
			req = req.WithContext(authz.WithPrincipal(req.Context(), &authz.Principal{
				UserID:   uuid.New(),
				Username: "tester",
				PermsSet: set,
			}))
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec.Code
	}

	if code := runReq(runtimeScreenGate); code != http.StatusUnauthorized {
		t.Errorf("unauthenticated = %d, want 401", code)
	}
	if code := runReq(runtimeScreenGate, "system_health.read"); code != http.StatusOK {
		t.Errorf("system_health.read = %d, want 200", code)
	}
	if code := runReq(runtimeScreenGate, "big_screen.runtime.read"); code != http.StatusOK {
		t.Errorf("big_screen.runtime.read on system-health = %d, want 200", code)
	}
	if code := runReq(runtimeOverviewGate, "big_screen.runtime.read"); code != http.StatusOK {
		t.Errorf("big_screen.runtime.read on runtime-overview = %d, want 200", code)
	}
	if code := runReq(runtimeOverviewGate, "dashboard.runtime.read"); code != http.StatusOK {
		t.Errorf("dashboard.runtime.read on runtime-overview = %d, want 200", code)
	}
	if code := runReq(runtimeScreenGate, "audits.read"); code != http.StatusForbidden {
		t.Errorf("audits.read on system-health = %d, want 403", code)
	}
	if code := runReq(runtimeOverviewGate, "audits.read"); code != http.StatusForbidden {
		t.Errorf("audits.read on runtime-overview = %d, want 403", code)
	}
}

func TestResolveDeliveryRepoRoot(t *testing.T) {
	t.Run("DELIVERY_REPO_ROOT env takes precedence", func(t *testing.T) {
		t.Setenv("DELIVERY_REPO_ROOT", "  /custom/repo-root  ")
		if got := resolveDeliveryRepoRoot(); got != "/custom/repo-root" {
			t.Fatalf("resolveDeliveryRepoRoot() = %q, want /custom/repo-root", got)
		}
	})

	t.Run("falls back to dot when compliance or docs dir exists in cwd", func(t *testing.T) {
		t.Setenv("DELIVERY_REPO_ROOT", "")
		if _, err := os.Stat("/app/compliance"); err == nil {
			t.Skip("host has /app/compliance")
		}
		if _, err := os.Stat("/app/docs"); err == nil {
			t.Skip("host has /app/docs")
		}
		tmp := t.TempDir()
		if err := os.MkdirAll(filepath.Join(tmp, "compliance"), 0o755); err != nil {
			t.Fatal(err)
		}
		origWD, err := os.Getwd()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chdir(origWD) })
		if err := os.Chdir(tmp); err != nil {
			t.Fatal(err)
		}
		if got := resolveDeliveryRepoRoot(); got != "." {
			t.Fatalf("resolveDeliveryRepoRoot() = %q, want .", got)
		}
	})
}
