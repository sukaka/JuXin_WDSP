// caddy_custom_rule_response_integration_test.go 自定义规则响应检测（Phase 3/4）真实 Caddy 全链路集成测试：
// in-process Caddy v2.11.4 + coraza-caddy v2.6.0 + 真实 coraza.conf/OWASP CRS（../../rules）+
// jiuzhang_guard（L7 响应规则 / API 动态防护 / 全量访问日志）+ headers(deferred:true) + reverse_proxy。
package jiuzhang_guard

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jiuzhang-waf/gateway/modules/jiuzhang_guard/apievents"
	"github.com/jiuzhang-waf/gateway/modules/jiuzhang_guard/events"
	"github.com/jiuzhang-waf/gateway/modules/jiuzhang_guard/l7rules"
)

type corazaAuditRecord struct {
	Transaction struct {
		ID      string `json:"id"`
		Request struct {
			URI     string              `json:"uri"`
			Headers map[string][]string `json:"headers"`
		} `json:"request"`
		Response struct {
			Status int `json:"status"`
		} `json:"response"`
		IsInterrupted bool `json:"is_interrupted"`
	} `json:"transaction"`
	Messages []struct {
		ErrorMessage string `json:"error_message"`
	} `json:"messages"`
}

func (r corazaAuditRecord) hasRuleID(ruleID string) bool {
	needle := fmt.Sprintf(`[id "%s"]`, ruleID)
	for _, m := range r.Messages {
		if strings.Contains(m.ErrorMessage, needle) {
			return true
		}
	}
	return false
}

func (r corazaAuditRecord) requestID() string {
	for k, vv := range r.Transaction.Request.Headers {
		if strings.EqualFold(k, "x-request-id") && len(vv) > 0 {
			return vv[0]
		}
	}
	return ""
}

func buildRealCRSDirectivesWithCustomRules(t *testing.T, ruleEngine, dir, auditLogPath, customRules string) string {
	t.Helper()
	rules, err := filepath.Abs("../../rules")
	if err != nil {
		t.Fatal(err)
	}
	dataDir := filepath.Join(dir, "coraza-data")
	if err := os.MkdirAll(dataDir, 0o750); err != nil {
		t.Fatalf("mkdir coraza-data: %v", err)
	}
	return strings.Join([]string{
		"SecRuleEngine " + ruleEngine,
		"Include " + filepath.Join(rules, "coraza.conf"),
		"SecDataDir " + dataDir,
		"SecAuditEngine RelevantOnly",
		"SecAuditLogParts ABIJDEFHZ",
		"SecAuditLog " + auditLogPath,
		`SecAction "id:900001,phase:1,pass,nolog,setvar:tx.blocking_paranoia_level=1,setvar:tx.inbound_anomaly_score_threshold=5,setvar:tx.outbound_anomaly_score_threshold=4"`,
		"Include " + filepath.Join(rules, "crs/crs-setup.conf"),
		"Include " + filepath.Join(rules, "exclusions/before-crs.conf"),
		strings.TrimSpace(customRules),
		"Include " + filepath.Join(rules, "crs/rules/*.conf"),
		"Include " + filepath.Join(rules, "contrib/*/*.conf"),
		"Include " + filepath.Join(rules, "exclusions/after-crs.conf"),
		"Include " + filepath.Join(rules, "jiuzhang/jiuzhang-custom.conf"),
		"Include " + filepath.Join(rules, "jiuzhang/post-contrib-blocking.conf"),
	}, "\n") + "\n"
}

const integrationResponseCustomRules = `
SecRule RESPONSE_STATUS "@rx ^5\d{2}$" "id:7100201,phase:3,pass,log,msg:'监测源站 5xx 异常响应',severity:'WARNING',tag:'jiuzhang-custom',tag:'INFORMATION_DISCLOSURE',tag:'resp-5xx',tag:'response'"
SecRule RESPONSE_HEADERS_NAMES "@rx (?i)^x-(?:debug|stacktrace|internal)" "id:7100202,phase:3,deny,status:403,log,msg:'拦截内部调试响应头泄露',severity:'ERROR',tag:'jiuzhang-custom',tag:'INFORMATION_DISCLOSURE',tag:'resp-debug-header',tag:'response'"
SecRule RESPONSE_HEADERS:Access-Control-Allow-Origin "@streq *" "id:7100203,phase:3,pass,log,msg:'监测宽泛 CORS 响应头',severity:'WARNING',tag:'jiuzhang-custom',tag:'INFORMATION_DISCLOSURE',tag:'resp-cors-wildcard',tag:'response'"
SecRule RESPONSE_BODY "@rx (?i)(?:SQLSTATE\[[0-9A-Z]+\]|You have an error in your SQL syntax|ORA-\d{5}|pg_query\(\):|NullPointerException\s+at\s+)" "id:7100204,phase:4,deny,status:403,log,msg:'阻断数据库报错与堆栈泄露',severity:'CRITICAL',tag:'jiuzhang-custom',tag:'INFORMATION_DISCLOSURE',tag:'resp-db-leak',tag:'response'"
SecRule RESPONSE_BODY "@rx -----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----" "id:7100205,phase:4,deny,status:403,log,msg:'阻断响应体明文私钥外泄',severity:'CRITICAL',tag:'jiuzhang-custom',tag:'INFORMATION_DISCLOSURE',tag:'resp-private-key',tag:'response'"
SecRule RESPONSE_BODY "@contains jz-caddy-observe-body-canary" "id:7100208,phase:4,pass,log,msg:'观测响应体敏感关键字',severity:'WARNING',tag:'jiuzhang-custom',tag:'INFORMATION_DISCLOSURE'"
`

type responseTestOrigin struct {
	server        *httptest.Server
	releaseSSECh  chan struct{}
	resetSSEState func()
}

func newCustomRuleResponseOrigin(t *testing.T) *responseTestOrigin {
	t.Helper()
	o := &responseTestOrigin{
		releaseSSECh: make(chan struct{}),
	}
	o.resetSSEState = func() {
		o.releaseSSECh = make(chan struct{})
	}
	o.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/debug-header":
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("X-Debug-Token", "internal-secret-999")
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, `{"secret_origin_payload":"MUST_NOT_LEAK_PHASE3"}`)
		case "/api/v1/db-error":
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, `{"error":"SQLSTATE[42S02]: table secret_users missing","secret_origin_payload":"MUST_NOT_LEAK_PHASE4_DB"}`)
		case "/api/v1/private-key":
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, "-----BEGIN RSA PRIVATE KEY-----\nMIIE_SECRET_MUST_NOT_LEAK\n-----END RSA PRIVATE KEY-----\n")
		case "/api/v1/cors-observe":
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Access-Control-Allow-Origin", "*")
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, `{"ok":true,"mode":"cors_observe"}`)
		case "/api/v1/body-observe":
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, `{"ok":true,"canary":"jz-caddy-observe-body-canary"}`)
		case "/api/v1/status-502":
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadGateway)
			_, _ = io.WriteString(w, `{"error":"upstream temporary failure"}`)
		case "/api/v1/sse":
			fl, ok := w.(http.Flusher)
			if !ok {
				http.Error(w, "flusher unsupported", http.StatusInternalServerError)
				return
			}
			w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
			w.Header().Set("Cache-Control", "no-cache")
			w.WriteHeader(http.StatusOK)
			// 刻意携带会被 Phase 4 规则命中的关键字：SSE 不得进入响应体缓冲，须立即下发 chunk-1
			_, _ = io.WriteString(w, "data: chunk-1-SQLSTATE[42000]\n\n")
			fl.Flush()
			select {
			case <-o.releaseSSECh:
			case <-r.Context().Done():
				return
			}
			_, _ = io.WriteString(w, "data: chunk-2-done\n\n")
			fl.Flush()
		case "/api/v1/l7-resp-block":
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("X-L7-Secret", "forbid-me")
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, `{"l7_origin":"MUST_NOT_LEAK_L7"}`)
		case "/api/v1/clean":
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Server", "OriginApache/2.4.58")
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, `{"ok":true,"clean":1}`)
		default:
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusNotFound)
			_, _ = io.WriteString(w, `{"error":"not_found"}`)
		}
	}))
	t.Cleanup(o.server.Close)
	return o
}

func doTestGET(t *testing.T, addr, path string) (*http.Response, string) {
	t.Helper()
	client := &http.Client{
		Timeout:   5 * time.Second,
		Transport: &http.Transport{DisableCompression: true},
	}
	req, err := http.NewRequest(http.MethodGet, "http://"+addr+path, nil)
	if err != nil {
		t.Fatalf("new request %s: %v", path, err)
	}
	req.Host = "resp-e2e.local"
	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/120.0.0.0")
	req.Header.Set("Accept", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("GET %s failed: %v", path, err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body %s: %v", path, err)
	}
	return resp, string(body)
}

func assertSSENotBuffered(t *testing.T, addr string, origin *responseTestOrigin) {
	t.Helper()
	origin.resetSSEState()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	client := &http.Client{Transport: &http.Transport{DisableCompression: true}}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+addr+"/api/v1/sse", nil)
	if err != nil {
		t.Fatalf("new SSE request: %v", err)
	}
	req.Host = "resp-e2e.local"
	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/120.0.0.0")
	req.Header.Set("Accept", "text/event-stream")

	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("SSE request failed: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("SSE status = %d, want 200 (body=%q)", resp.StatusCode, string(body))
	}

	br := bufio.NewReader(resp.Body)
	line1Ch := make(chan string, 1)
	errCh := make(chan error, 1)
	go func() {
		line, rerr := br.ReadString('\n')
		if rerr != nil {
			errCh <- rerr
			return
		}
		line1Ch <- line
	}()

	// 若 Coraza 或 guard 缓冲了 text/event-stream，源站会卡在 releaseSSECh 永远不结束，此处将在 2 秒超时
	select {
	case err := <-errCh:
		t.Fatalf("read SSE chunk-1 failed: %v", err)
	case line1 := <-line1Ch:
		if !strings.Contains(line1, "chunk-1-SQLSTATE[42000]") {
			t.Fatalf("unexpected SSE chunk-1: %q", line1)
		}
	case <-time.After(2 * time.Second):
		close(origin.releaseSSECh)
		t.Fatal("SSE chunk-1 timed out: response stream was buffered!")
	}

	// 放行源站发送 chunk-2 并正常收尾
	close(origin.releaseSSECh)
	rest, err := io.ReadAll(br)
	if err != nil {
		t.Fatalf("read remaining SSE stream: %v", err)
	}
	if !strings.Contains(string(rest), "chunk-2-done") {
		t.Fatalf("SSE stream missing chunk-2: %q", string(rest))
	}
}

// TestCustomRuleResponse_CaddyFullChainWithGuard 验证生产同序完整处理链
// （requestID → jiuzhang_guard(L7响应检查+API动态防护+全量访问日志) → waf(coraza-caddy v2.6.0 + CRS + 自定义响应规则)
// → headers(deferred:true) → reverse_proxy）下 Phase 3/4 阻断、观察审计、SSE 零缓冲及 L7/API 共存无冲突。
func TestCustomRuleResponse_CaddyFullChainWithGuard(t *testing.T) {
	origin := newCustomRuleResponseOrigin(t)
	upstreamAddr := strings.TrimPrefix(origin.server.URL, "http://")

	dir := t.TempDir()
	httpAddr := freeTCPAddress(t)
	eventsLog := filepath.Join(dir, "events.log")
	apiLog := filepath.Join(dir, "api-runtime-events.log")
	accessLog := filepath.Join(dir, "access-full.jsonl")
	auditLog := filepath.Join(dir, "coraza-audit.log")

	guard := map[string]interface{}{
		"handler":                "jiuzhang_guard",
		"app_id":                 "app-resp-e2e",
		"app_code":               "respe2e",
		"counter_backend":        "memory",
		"fail_open":              true,
		"events_log":             eventsLog,
		"gateway_node":           "resp-e2e-node",
		"identity_salt":          "resp-e2e-salt",
		"api_dynamic_protection": true,
		"api_protection_mode":    "OBSERVE",
		"api_events_log":         apiLog,
		"l7_rules": l7rules.Config{
			Rules: []l7rules.RuleJSON{
				{
					ID:       "l7-resp-hdr-1",
					Name:     "拦截源站内部L7敏感头",
					Priority: 10,
					Enabled:  true,
					Conditions: []l7rules.ConditionJSON{
						{Type: "response_header", Name: "X-L7-Secret", Op: "eq", Value: "forbid-me"},
					},
					Action:       "block",
					ActionConfig: l7rules.ActionConfigJSON{Status: 403, Message: "L7响应规则阻断"},
				},
			},
		},
		"access_log": map[string]interface{}{
			"enabled":                  true,
			"capture_request_headers":  true,
			"capture_response_headers": true,
			"log_path":                 accessLog,
		},
	}

	handles := []interface{}{
		wsRequestIDHandler(),
		guard,
		map[string]interface{}{
			"handler":    "waf",
			"directives": buildRealCRSDirectivesWithCustomRules(t, "On", dir, auditLog, integrationResponseCustomRules),
		},
		wsDeferredHeaderHandler(),
		map[string]interface{}{
			"handler":   "reverse_proxy",
			"upstreams": []map[string]string{{"dial": upstreamAddr}},
		},
	}

	cfg := map[string]interface{}{
		"admin":   map[string]interface{}{"disabled": true},
		"storage": map[string]interface{}{"module": "file_system", "root": filepath.Join(dir, "storage")},
		"apps": map[string]interface{}{
			"http": map[string]interface{}{
				"servers": map[string]interface{}{
					"srv_http": map[string]interface{}{
						"listen":          []string{httpAddr},
						"automatic_https": map[string]interface{}{"disable": true},
						"errors":          wsErrorRoutes(),
						"routes":          []interface{}{map[string]interface{}{"handle": handles}},
					},
				},
			},
		},
	}
	startInProcessCaddy(t, cfg)

	t.Run("phase3_BLOCK_debug_header_returns_403_without_leaking_origin_body", func(t *testing.T) {
		resp, body := doTestGET(t, httpAddr, "/api/v1/debug-header")
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("status = %d, want 403 (body=%q)", resp.StatusCode, body)
		}
		if strings.Contains(body, "MUST_NOT_LEAK_PHASE3") {
			t.Fatalf("origin response body leaked on phase 3 block: %q", body)
		}
		if got := resp.Header.Get("X-Debug-Token"); got != "" {
			t.Fatalf("X-Debug-Token leaked to client on phase 3 block: %q", got)
		}
		rec := waitForJSONLMatch(t, auditLog, func(r corazaAuditRecord) bool {
			return r.Transaction.Request.URI == "/api/v1/debug-header" && r.hasRuleID("7100202")
		})
		if !rec.Transaction.IsInterrupted {
			t.Errorf("expected is_interrupted=true for phase 3 BLOCK audit record")
		}
	})

	t.Run("phase4_BLOCK_json_db_error_returns_403_no_leak_and_attributes_api_event", func(t *testing.T) {
		resp, body := doTestGET(t, httpAddr, "/api/v1/db-error")
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("status = %d, want 403 (body=%q)", resp.StatusCode, body)
		}
		if strings.Contains(body, "MUST_NOT_LEAK_PHASE4_DB") || strings.Contains(body, "SQLSTATE") {
			t.Fatalf("origin DB error body leaked on phase 4 block: %q", body)
		}
		rec := waitForJSONLMatch(t, auditLog, func(r corazaAuditRecord) bool {
			return r.Transaction.Request.URI == "/api/v1/db-error" && r.hasRuleID("7100204")
		})
		if !rec.Transaction.IsInterrupted {
			t.Errorf("expected is_interrupted=true for phase 4 DB error BLOCK")
		}
		apiEv := waitForJSONLMatch(t, apiLog, func(ev apievents.Record) bool {
			return ev.RawPath == "/api/v1/db-error"
		})
		if apiEv.FinalAction != "BLOCK" {
			t.Errorf("api runtime event final_action = %q, want BLOCK (Coraza downstream attribution)", apiEv.FinalAction)
		}
	})

	t.Run("phase4_BLOCK_private_key_leak_returns_403_without_leak", func(t *testing.T) {
		resp, body := doTestGET(t, httpAddr, "/api/v1/private-key")
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("status = %d, want 403 (body=%q)", resp.StatusCode, body)
		}
		if strings.Contains(body, "MIIE_SECRET_MUST_NOT_LEAK") || strings.Contains(body, "PRIVATE KEY") {
			t.Fatalf("private key body leaked on phase 4 block: %q", body)
		}
		rec := waitForJSONLMatch(t, auditLog, func(r corazaAuditRecord) bool {
			return r.Transaction.Request.URI == "/api/v1/private-key" && r.hasRuleID("7100205")
		})
		if !rec.Transaction.IsInterrupted {
			t.Errorf("expected is_interrupted=true for phase 4 private key BLOCK")
		}
	})

	t.Run("phase3_and_phase4_OBSERVE_200_and_502_pass_through_and_write_audit_log", func(t *testing.T) {
		// Phase 3 OBSERVE (200 CORS *)
		resp1, body1 := doTestGET(t, httpAddr, "/api/v1/cors-observe")
		if resp1.StatusCode != http.StatusOK || !strings.Contains(body1, "cors_observe") {
			t.Fatalf("phase 3 OBSERVE failed: status=%d body=%q", resp1.StatusCode, body1)
		}
		rec1 := waitForJSONLMatch(t, auditLog, func(r corazaAuditRecord) bool {
			return r.Transaction.Request.URI == "/api/v1/cors-observe" && r.hasRuleID("7100203")
		})
		if rec1.Transaction.IsInterrupted {
			t.Errorf("phase 3 OBSERVE must not mark is_interrupted=true")
		}

		// Phase 3 OBSERVE (502 status)
		resp2, body2 := doTestGET(t, httpAddr, "/api/v1/status-502")
		if resp2.StatusCode != http.StatusBadGateway || !strings.Contains(body2, "upstream temporary failure") {
			t.Fatalf("phase 3 5xx OBSERVE failed: status=%d body=%q", resp2.StatusCode, body2)
		}
		rec2 := waitForJSONLMatch(t, auditLog, func(r corazaAuditRecord) bool {
			return r.Transaction.Request.URI == "/api/v1/status-502" && r.hasRuleID("7100201")
		})
		if rec2.Transaction.IsInterrupted {
			t.Errorf("phase 3 5xx OBSERVE must not mark is_interrupted=true")
		}

		// Phase 4 OBSERVE (200 JSON body)
		resp3, body3 := doTestGET(t, httpAddr, "/api/v1/body-observe")
		if resp3.StatusCode != http.StatusOK || !strings.Contains(body3, "jz-caddy-observe-body-canary") {
			t.Fatalf("phase 4 OBSERVE failed: status=%d body=%q", resp3.StatusCode, body3)
		}
		rec3 := waitForJSONLMatch(t, auditLog, func(r corazaAuditRecord) bool {
			return r.Transaction.Request.URI == "/api/v1/body-observe" && r.hasRuleID("7100208")
		})
		if rec3.Transaction.IsInterrupted {
			t.Errorf("phase 4 OBSERVE must not mark is_interrupted=true")
		}
	})

	t.Run("SSE_stream_not_buffered_by_phase4", func(t *testing.T) {
		assertSSENotBuffered(t, httpAddr, origin)
	})

	t.Run("L7_response_rule_coexists_with_coraza_response_rules", func(t *testing.T) {
		resp, body := doTestGET(t, httpAddr, "/api/v1/l7-resp-block")
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("L7 response block status = %d, want 403 (body=%q)", resp.StatusCode, body)
		}
		if strings.Contains(body, "MUST_NOT_LEAK_L7") {
			t.Fatalf("L7 blocked origin body leaked: %q", body)
		}
		ev := waitForJSONLMatch(t, eventsLog, func(e events.Event) bool {
			return e.EventType == events.L7RuleBlock && e.AccessRuleID == "l7-resp-hdr-1"
		})
		if ev.ResponseStatus != http.StatusForbidden {
			t.Errorf("L7 block event status = %d, want 403", ev.ResponseStatus)
		}
	})

	t.Run("clean_json_passes_with_version_header_stripped_and_no_audit_log", func(t *testing.T) {
		resp, body := doTestGET(t, httpAddr, "/api/v1/clean")
		if resp.StatusCode != http.StatusOK || !strings.Contains(body, `"clean":1`) {
			t.Fatalf("clean request failed: status=%d body=%q", resp.StatusCode, body)
		}
		if srv := resp.Header.Get("Server"); srv != "" {
			t.Errorf("deferred header handler must strip Server header, got %q", srv)
		}
		reqID := resp.Header.Get("X-Jiuzhang-Request-ID")
		// 等待访问日志落盘后再查审计日志，确认未写入该干净请求
		_ = waitForJSONLMatch(t, accessLog, func(rec accessLogRecord) bool {
			return rec.Path == "/api/v1/clean"
		})
		if raw, err := os.ReadFile(auditLog); err == nil && reqID != "" && strings.Contains(string(raw), reqID) {
			t.Errorf("clean request %s must not appear in Coraza audit log", reqID)
		}
	})
}

// TestCustomRuleResponse_CaddyPlainGuard 验证无 API/L7 响应缓冲包装的纯 WAF 路径下，
// Phase 3/4 阻断仍绝不泄露源站响应体，且 SSE 流式直通不卡死。
func TestCustomRuleResponse_CaddyPlainGuard(t *testing.T) {
	origin := newCustomRuleResponseOrigin(t)
	upstreamAddr := strings.TrimPrefix(origin.server.URL, "http://")

	dir := t.TempDir()
	httpAddr := freeTCPAddress(t)
	eventsLog := filepath.Join(dir, "events.log")
	auditLog := filepath.Join(dir, "coraza-audit.log")

	guard := map[string]interface{}{
		"handler":         "jiuzhang_guard",
		"app_id":          "app-resp-plain",
		"app_code":        "respplain",
		"counter_backend": "memory",
		"fail_open":       true,
		"events_log":      eventsLog,
		"gateway_node":    "resp-plain-node",
		"identity_salt":   "resp-plain-salt",
	}

	handles := []interface{}{
		wsRequestIDHandler(),
		guard,
		map[string]interface{}{
			"handler":    "waf",
			"directives": buildRealCRSDirectivesWithCustomRules(t, "On", dir, auditLog, integrationResponseCustomRules),
		},
		wsDeferredHeaderHandler(),
		map[string]interface{}{
			"handler":   "reverse_proxy",
			"upstreams": []map[string]string{{"dial": upstreamAddr}},
		},
	}

	cfg := map[string]interface{}{
		"admin":   map[string]interface{}{"disabled": true},
		"storage": map[string]interface{}{"module": "file_system", "root": filepath.Join(dir, "storage")},
		"apps": map[string]interface{}{
			"http": map[string]interface{}{
				"servers": map[string]interface{}{
					"srv_http": map[string]interface{}{
						"listen":          []string{httpAddr},
						"automatic_https": map[string]interface{}{"disable": true},
						"errors":          wsErrorRoutes(),
						"routes":          []interface{}{map[string]interface{}{"handle": handles}},
					},
				},
			},
		},
	}
	startInProcessCaddy(t, cfg)

	// Phase 3 BLOCK
	resp1, body1 := doTestGET(t, httpAddr, "/api/v1/debug-header")
	if resp1.StatusCode != http.StatusForbidden || strings.Contains(body1, "MUST_NOT_LEAK_PHASE3") {
		t.Fatalf("plain guard phase 3 BLOCK: status=%d body=%q", resp1.StatusCode, body1)
	}
	_ = waitForJSONLMatch(t, auditLog, func(r corazaAuditRecord) bool {
		return r.Transaction.Request.URI == "/api/v1/debug-header" && r.hasRuleID("7100202") && r.Transaction.IsInterrupted
	})

	// Phase 4 BLOCK (JSON DB error)
	resp2, body2 := doTestGET(t, httpAddr, "/api/v1/db-error")
	if resp2.StatusCode != http.StatusForbidden || strings.Contains(body2, "MUST_NOT_LEAK_PHASE4_DB") || strings.Contains(body2, "SQLSTATE") {
		t.Fatalf("plain guard phase 4 JSON BLOCK: status=%d body=%q", resp2.StatusCode, body2)
	}
	_ = waitForJSONLMatch(t, auditLog, func(r corazaAuditRecord) bool {
		return r.Transaction.Request.URI == "/api/v1/db-error" && r.hasRuleID("7100204") && r.Transaction.IsInterrupted
	})

	// Phase 4 BLOCK (private key)
	resp3, body3 := doTestGET(t, httpAddr, "/api/v1/private-key")
	if resp3.StatusCode != http.StatusForbidden || strings.Contains(body3, "MIIE_SECRET_MUST_NOT_LEAK") {
		t.Fatalf("plain guard phase 4 private key BLOCK: status=%d body=%q", resp3.StatusCode, body3)
	}
	_ = waitForJSONLMatch(t, auditLog, func(r corazaAuditRecord) bool {
		return r.Transaction.Request.URI == "/api/v1/private-key" && r.hasRuleID("7100205") && r.Transaction.IsInterrupted
	})

	// Phase 4 OBSERVE on 200 OK
	resp4, body4 := doTestGET(t, httpAddr, "/api/v1/body-observe")
	if resp4.StatusCode != http.StatusOK || !strings.Contains(body4, "jz-caddy-observe-body-canary") {
		t.Fatalf("plain guard phase 4 OBSERVE: status=%d body=%q", resp4.StatusCode, body4)
	}
	_ = waitForJSONLMatch(t, auditLog, func(r corazaAuditRecord) bool {
		return r.Transaction.Request.URI == "/api/v1/body-observe" && r.hasRuleID("7100208") && !r.Transaction.IsInterrupted
	})

	// SSE zero buffering
	assertSSENotBuffered(t, httpAddr, origin)
}
