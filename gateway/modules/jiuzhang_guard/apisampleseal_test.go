package jiuzhang_guard

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/caddyserver/caddy/v2"
	"github.com/jiuzhang-waf/gateway/dynamic_security/detectors"
	"github.com/jiuzhang-waf/gateway/dynamic_security/sampleseal"
)

func TestGuardValidateProvisionSensitiveSampleSeal(t *testing.T) {
	kp, err := sampleseal.GenerateKeyPair("guard_k1")
	if err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name string
		cfg  *sampleseal.PublicKeyConfig
	}{
		{name: "empty kid", cfg: &sampleseal.PublicKeyConfig{KID: "", PublicKeyB64: kp.PublicKeyB64}},
		{name: "bad kid", cfg: &sampleseal.PublicKeyConfig{KID: "bad kid", PublicKeyB64: kp.PublicKeyB64}},
		{name: "bad base64", cfg: &sampleseal.PublicKeyConfig{KID: "k1", PublicKeyB64: "!!!"}},
		{name: "short key", cfg: &sampleseal.PublicKeyConfig{KID: "k1", PublicKeyB64: "AAAA"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g := &Guard{
				EventsLog:              filepath.Join(t.TempDir(), "events.log"),
				APIEventsLog:           filepath.Join(t.TempDir(), "api-events.log"),
				APIDynamicProtection:   true,
				APISensitiveSampleSeal: tc.cfg,
			}
			if err := g.Validate(); err == nil || !strings.Contains(err.Error(), "api_sensitive_sample_seal") {
				t.Fatalf("Validate must reject invalid api_sensitive_sample_seal: %v", err)
			}
			if err := g.Provision(caddy.Context{Context: context.Background()}); err == nil || !strings.Contains(err.Error(), "api_sensitive_sample_seal") {
				t.Fatalf("Provision must reject invalid api_sensitive_sample_seal: %v", err)
			}
			_ = g.Cleanup()
		})
	}

	// nil 配置优雅降级：合法通过且 apiSensitiveSampleSealer 为 nil
	gNil := &Guard{
		EventsLog:            filepath.Join(t.TempDir(), "events.log"),
		APIEventsLog:         filepath.Join(t.TempDir(), "api-events.log"),
		APIDynamicProtection: true,
	}
	if err := gNil.Validate(); err != nil {
		t.Fatalf("nil seal config must pass Validate: %v", err)
	}
	if err := gNil.Provision(caddy.Context{Context: context.Background()}); err != nil {
		t.Fatalf("nil seal config must pass Provision: %v", err)
	}
	if gNil.apiSensitiveSampleSealer != nil {
		t.Fatal("nil seal config must leave sealer nil")
	}
	if err := gNil.Cleanup(); err != nil {
		t.Fatal(err)
	}

	// 合法公钥配置通过并装配
	gValid := &Guard{
		EventsLog:              filepath.Join(t.TempDir(), "events.log"),
		APIEventsLog:           filepath.Join(t.TempDir(), "api-events.log"),
		APIDynamicProtection:   true,
		APISensitiveSampleSeal: &sampleseal.PublicKeyConfig{KID: kp.KID, PublicKeyB64: kp.PublicKeyB64},
	}
	if err := gValid.Validate(); err != nil {
		t.Fatalf("valid seal config must pass Validate: %v", err)
	}
	if err := gValid.Provision(caddy.Context{Context: context.Background()}); err != nil {
		t.Fatalf("valid seal config must pass Provision: %v", err)
	}
	if gValid.apiSensitiveSampleSealer == nil || gValid.apiSensitiveSampleSealer.KID() != kp.KID {
		t.Fatalf("Provision did not assemble expected sealer: %+v", gValid.apiSensitiveSampleSealer)
	}
	if err := gValid.Cleanup(); err != nil {
		t.Fatal(err)
	}
}

func TestServeNextSensitiveSampleSealEndToEnd_NoPlaintextInEventLog(t *testing.T) {
	kp, err := sampleseal.GenerateKeyPair("e2e_k1")
	if err != nil {
		t.Fatal(err)
	}
	sealer, err := sampleseal.NewSealer(kp.KID, kp.PublicKeyB64)
	if err != nil {
		t.Fatal(err)
	}

	g, logPath := newAPITestGuard(t, "OBSERVE", nil)
	g.apiSensitiveSampleSealer = sealer
	g.APISensitiveValueRules = []detectors.SensitiveValueRule{
		{DataType: "phone", Regex: `^1[3-9]\d{9}$`, Locations: []string{"json", "header", "response_body"}, Level: "SENSITIVE"},
	}

	const (
		reqPass  = "ReqPass#2026!"
		hdrTok   = "HdrToken_9988"
		respTok  = "RespToken_7766"
		respMob  = "13800138000"
	)
	next := nextFunc(func(w http.ResponseWriter, r *http.Request) error {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"access_token":"`+respTok+`","contact":"`+respMob+`","empty_secret":""}`)
		return nil
	})
	req := httptest.NewRequest(http.MethodPost, "/v1/login", strings.NewReader(`{"password":"`+reqPass+`","secret_obj":{"a":1}}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Session-Token", hdrTok)
	req.Header.Set("X-Request-Id", "req-e2e-seal")

	rec := httptest.NewRecorder()
	if err := g.serveNext(rec, req, next); err != nil {
		t.Fatalf("serveNext: %v", err)
	}

	// 读取原始 JSONL 日志字节：明文绝不得出现
	rawLog, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{reqPass, hdrTok, respTok, respMob} {
		if strings.Contains(string(rawLog), secret) {
			t.Fatalf("plaintext %q leaked into api-runtime-events.log: %s", secret, rawLog)
		}
	}

	records := readAPIRecords(t, logPath)
	if len(records) != 1 {
		t.Fatalf("want 1 API event, got %d", len(records))
	}

	type check struct {
		ruleID    string
		direction string
		location  string
		field     string
		masked    string
		plain     string
	}
	checks := []check{
		{"sensitive.field", "REQUEST", "json", "password", "******", reqPass},
		{"sensitive.field", "REQUEST", "header", "x-session-token", "******", hdrTok},
		{"sensitive.response_field", "RESPONSE", "response_body", "access_token", "******", respTok},
		{"sensitive.response_value", "RESPONSE", "response_body", "contact", "138****8000", respMob},
	}
	for _, c := range checks {
		found := false
		for _, d := range records[0].Details {
			if d.RuleID == c.ruleID && d.Evidence["location"] == c.location && d.Evidence["field"] == c.field {
				found = true
				if d.Evidence["masked_sample"] != c.masked {
					t.Fatalf("%s.%s masked_sample = %q, want %q", c.location, c.field, d.Evidence["masked_sample"], c.masked)
				}
				path := sampleseal.CanonicalStructuredPath(c.location, c.field)
				got, err := sampleseal.Open(d.Evidence["sealed_sample"], kp.PrivateKeyB64, c.direction, path)
				if err != nil {
					t.Fatalf("%s.%s Open failed: %v", c.location, c.field, err)
				}
				if got.Value != c.plain {
					t.Fatalf("%s.%s decrypted = %q, want %q", c.location, c.field, got.Value, c.plain)
				}
			}
		}
		if !found {
			t.Fatalf("missing detail %+v; all=%+v", c, records[0].Details)
		}
	}

	// 验证无值字段只写 value_shape，不写 masked_sample/sealed_sample
	var sawObj, sawEmpty bool
	for _, d := range records[0].Details {
		if d.RuleID == "sensitive.field" && d.Evidence["field"] == "secret_obj" {
			sawObj = true
			if d.Evidence["value_shape"] != detectors.SensitiveValueShapeObject ||
				d.Evidence["masked_sample"] != "" || d.Evidence["sealed_sample"] != "" {
				t.Fatalf("secret_obj evidence = %+v", d.Evidence)
			}
		}
		if d.RuleID == "sensitive.response_field" && d.Evidence["field"] == "empty_secret" {
			sawEmpty = true
			if d.Evidence["value_shape"] != detectors.SensitiveValueShapeEmpty ||
				d.Evidence["masked_sample"] != "" || d.Evidence["sealed_sample"] != "" {
				t.Fatalf("empty_secret evidence = %+v", d.Evidence)
			}
		}
	}
	if !sawObj || !sawEmpty {
		t.Fatalf("missing no-value shape matches: obj=%v empty=%v details=%+v", sawObj, sawEmpty, records[0].Details)
	}
}

func TestServeNextSSESensitiveSampleSeal(t *testing.T) {
	kp, err := sampleseal.GenerateKeyPair("sse_k1")
	if err != nil {
		t.Fatal(err)
	}
	sealer, err := sampleseal.NewSealer(kp.KID, kp.PublicKeyB64)
	if err != nil {
		t.Fatal(err)
	}
	g, logPath := responseBodySSEGuard(t)
	g.apiSensitiveSampleSealer = sealer

	next := nextFunc(func(w http.ResponseWriter, r *http.Request) error {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, "data: {\"contact\":\"13800138000\"}\n\n")
		return nil
	})
	rec := httptest.NewRecorder()
	if err := g.serveNext(rec, compressedResponseRequest("sse-seal-1"), next); err != nil {
		t.Fatalf("serveNext: %v", err)
	}
	records := readAPIRecords(t, logPath)
	assertCompressedResponseEventRedacted(t, records, "13800138000")
	for _, d := range records[0].Details {
		if d.RuleID == "sensitive.response_value" {
			path := sampleseal.CanonicalStructuredPath("response_body", d.Evidence["field"])
			got, err := sampleseal.Open(d.Evidence["sealed_sample"], kp.PrivateKeyB64, "RESPONSE", path)
			if err != nil || got.Value != "13800138000" {
				t.Fatalf("SSE sealed_sample Open = (%+v, %v)", got, err)
			}
			return
		}
	}
	t.Fatalf("SSE sensitive.response_value missing: %+v", records[0].Details)
}
