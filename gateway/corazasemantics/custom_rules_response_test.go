package corazasemantics

import (
	"bytes"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/corazawaf/coraza/v3"
	"github.com/corazawaf/coraza/v3/types"
	"github.com/jiuzhang-waf/gateway/internal/eventparser"
)

const testBrowserUA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120.0.0.0 Safari/537.36"

// buildCustomRuleAuditWAF 使用与生产生成器（server/internal/gatewayconfig/generator.go）
// 一致的真实指令栈（含 coraza.conf、SecAuditEngine RelevantOnly、ABIJDEFHZ、crs-setup.conf、
// 位于 CRS 之前的自定义规则、CRS 主规则、contrib 与 post-contrib-blocking），
// 将审计日志与数据目录隔离到临时目录。
func buildCustomRuleAuditWAF(t *testing.T, customRules string) (coraza.WAF, string) {
	t.Helper()
	tmpDir := t.TempDir()
	auditPath := filepath.Join(tmpDir, "coraza-audit.log")
	dataDir := filepath.Join(tmpDir, "coraza-data")
	if err := os.MkdirAll(dataDir, 0o750); err != nil {
		t.Fatalf("mkdir coraza data dir: %v", err)
	}
	directives := strings.Replace(
		crsDirectives(customRules),
		"SecAuditLog /tmp/coraza-semantics-audit.log",
		"SecDataDir "+dataDir+"\nSecAuditLog "+auditPath,
		1,
	)
	waf, err := coraza.NewWAF(coraza.NewWAFConfig().WithDirectives(directives))
	if err != nil {
		t.Fatalf("build WAF with custom rules failed: %v\ndirectives:\n%s", err, customRules)
	}
	return waf, auditPath
}

type fullTxSpec struct {
	method      string
	uri         string
	reqHeaders  map[string]string
	reqBody     string
	respStatus  int
	respHeaders map[string]string
	respBody    []byte
}

type fullTxResult struct {
	interruption    *types.Interruption
	matchedIDs      []int
	bodyProcessable bool
	bodyWritten     int
}

func runFullResponseTx(t *testing.T, waf coraza.WAF, spec fullTxSpec) fullTxResult {
	t.Helper()
	tx := waf.NewTransaction()
	defer func() {
		tx.ProcessLogging()
		if err := tx.Close(); err != nil {
			t.Errorf("tx.Close: %v", err)
		}
	}()

	method := spec.method
	if method == "" {
		method = "GET"
	}
	uri := spec.uri
	if uri == "" {
		uri = "/api/v1/data"
	}

	tx.ProcessConnection("192.0.2.88", 52345, "10.10.0.1", 443)
	tx.ProcessURI(uri, method, "HTTP/1.1")
	tx.AddRequestHeader("Host", "resp-rules.local")
	tx.AddRequestHeader("Accept", "*/*")
	if _, hasUA := spec.reqHeaders["User-Agent"]; !hasUA {
		tx.AddRequestHeader("User-Agent", testBrowserUA)
	}
	for k, v := range spec.reqHeaders {
		tx.AddRequestHeader(k, v)
	}
	if len(spec.reqBody) > 0 {
		if _, hasCL := spec.reqHeaders["Content-Length"]; !hasCL {
			tx.AddRequestHeader("Content-Length", strconv.Itoa(len(spec.reqBody)))
		}
	}
	tx.SetServerName("resp-rules.local")

	var res fullTxResult
	res.interruption = tx.ProcessRequestHeaders()
	if res.interruption == nil && len(spec.reqBody) > 0 {
		writeIt, _, err := tx.WriteRequestBody([]byte(spec.reqBody))
		if err != nil {
			t.Fatalf("WriteRequestBody: %v", err)
		}
		if writeIt != nil {
			res.interruption = writeIt
		}
	}
	if res.interruption == nil {
		bodyIt, err := tx.ProcessRequestBody()
		if err != nil {
			t.Fatalf("ProcessRequestBody: %v", err)
		}
		res.interruption = bodyIt
	}

	if res.interruption == nil && spec.respStatus > 0 {
		for k, v := range spec.respHeaders {
			tx.AddResponseHeader(k, v)
		}
		res.interruption = tx.ProcessResponseHeaders(spec.respStatus, "HTTP/1.1")
		res.bodyProcessable = tx.IsResponseBodyAccessible() && tx.IsResponseBodyProcessable()

		if res.interruption == nil && res.bodyProcessable {
			if len(spec.respBody) > 0 {
				writeIt, n, err := tx.WriteResponseBody(spec.respBody)
				if err != nil {
					t.Fatalf("WriteResponseBody: %v", err)
				}
				res.bodyWritten = n
				if writeIt != nil {
					res.interruption = writeIt
				}
			}
			if res.interruption == nil {
				bodyIt, err := tx.ProcessResponseBody()
				if err != nil {
					t.Fatalf("ProcessResponseBody: %v", err)
				}
				res.interruption = bodyIt
			}
		}
	}

	for _, mr := range tx.MatchedRules() {
		res.matchedIDs = append(res.matchedIDs, mr.Rule().ID())
	}
	return res
}

func readParsedAuditEvents(t *testing.T, auditPath string) []*eventparser.StandardEvent {
	t.Helper()
	raw, err := os.ReadFile(auditPath)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		t.Fatalf("read audit log %s: %v", auditPath, err)
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil
	}
	lines := bytes.Split(trimmed, []byte("\n"))
	out := make([]*eventparser.StandardEvent, 0, len(lines))
	for _, line := range lines {
		line = bytes.TrimSpace(line)
		if len(line) == 0 {
			continue
		}
		evt, err := eventparser.ParseLine(line, "gw-test", eventparser.ApplicationRef{Domain: "resp-rules.local"})
		if err != nil {
			t.Fatalf("eventparser.ParseLine failed: %v\nraw: %s", err, string(line))
		}
		out = append(out, evt)
	}
	return out
}

func TestCustomRulesResponsePhase3(t *testing.T) {
	t.Run("RESPONSE_STATUS_5xx_OBSERVE_writes_audit_log_without_blocking", func(t *testing.T) {
		rule := `SecRule RESPONSE_STATUS "@rx ^5\d{2}$" "id:7100201,phase:3,pass,log,msg:'监测源站5xx异常响应',severity:'WARNING',tag:'jiuzhang-custom',tag:'INFORMATION_DISCLOSURE'"` + "\n"
		waf, auditPath := buildCustomRuleAuditWAF(t, rule)

		// 正常 200 不命中自定义规则、不落审计噪音
		okRes := runFullResponseTx(t, waf, fullTxSpec{
			respStatus:  200,
			respHeaders: map[string]string{"Content-Type": "application/json"},
			respBody:    []byte(`{"ok":true}`),
		})
		if okRes.interruption != nil || containsRuleID(okRes.matchedIDs, 7100201) {
			t.Fatalf("200 response must not match 5xx rule: interruption=%+v matched=%v", okRes.interruption, okRes.matchedIDs)
		}
		if evts := readParsedAuditEvents(t, auditPath); len(evts) != 0 {
			t.Fatalf("200 normal response must not write audit log, got %d events", len(evts))
		}

		// 502 响应命中 OBSERVE：不中断但必须真实落审计日志
		res := runFullResponseTx(t, waf, fullTxSpec{
			respStatus:  502,
			respHeaders: map[string]string{"Content-Type": "text/plain"},
			respBody:    []byte("upstream bad gateway"),
		})
		if res.interruption != nil {
			t.Fatalf("OBSERVE rule must not interrupt transaction, got %+v", res.interruption)
		}
		if !containsRuleID(res.matchedIDs, 7100201) {
			t.Fatalf("expected rule 7100201 matched, got %v", res.matchedIDs)
		}
		evts := readParsedAuditEvents(t, auditPath)
		if len(evts) != 1 {
			t.Fatalf("expected 1 audit event for 5xx OBSERVE match, got %d", len(evts))
		}
		if evts[0].Security.Action != "DETECT" || !matchRuleIDSet(evts[0])["7100201"] {
			t.Fatalf("unexpected audit event: action=%q matches=%+v", evts[0].Security.Action, evts[0].Security.Matches)
		}
	})

	t.Run("RESPONSE_HEADERS_NAMES_X_Debug_Token_BLOCK_403", func(t *testing.T) {
		rule := `SecRule RESPONSE_HEADERS_NAMES "@rx (?i)^x-(?:debug|stacktrace|internal)" "id:7100202,phase:3,deny,status:403,log,msg:'拦截内部调试响应头泄露',severity:'ERROR',tag:'jiuzhang-custom',tag:'INFORMATION_DISCLOSURE'"` + "\n"
		waf, auditPath := buildCustomRuleAuditWAF(t, rule)

		res := runFullResponseTx(t, waf, fullTxSpec{
			respStatus: 200,
			respHeaders: map[string]string{
				"Content-Type":  "application/json",
				"X-Debug-Token": "internal-trace-xyz",
			},
			respBody: []byte(`{"debug":true}`),
		})
		if res.interruption == nil || res.interruption.Status != 403 || res.interruption.RuleID != 7100202 {
			t.Fatalf("expected 403 interruption by 7100202, got %+v (matched=%v)", res.interruption, res.matchedIDs)
		}
		evts := readParsedAuditEvents(t, auditPath)
		if len(evts) != 1 {
			t.Fatalf("expected 1 audit event for phase:3 BLOCK, got %d", len(evts))
		}
		if evts[0].Security.Action != "BLOCK" || evts[0].Security.StatusCode != 403 || !matchRuleIDSet(evts[0])["7100202"] {
			t.Fatalf("unexpected phase:3 BLOCK audit event: %+v", evts[0].Security)
		}
	})

	t.Run("RESPONSE_HEADERS_CORS_OBSERVE_200_writes_audit_log", func(t *testing.T) {
		rule := `SecRule RESPONSE_HEADERS:Access-Control-Allow-Origin "@streq *" "id:7100203,phase:3,pass,log,msg:'监测宽泛CORS响应头',severity:'WARNING',tag:'jiuzhang-custom',tag:'INFORMATION_DISCLOSURE'"` + "\n"
		waf, auditPath := buildCustomRuleAuditWAF(t, rule)

		res := runFullResponseTx(t, waf, fullTxSpec{
			respStatus: 200,
			respHeaders: map[string]string{
				"Content-Type":                "application/json; charset=utf-8",
				"Access-Control-Allow-Origin": "*",
			},
			respBody: []byte(`{"data":"public"}`),
		})
		if res.interruption != nil {
			t.Fatalf("OBSERVE rule must not block 200 response, got %+v", res.interruption)
		}
		if !containsRuleID(res.matchedIDs, 7100203) {
			t.Fatalf("expected rule 7100203 matched, got %v", res.matchedIDs)
		}
		evts := readParsedAuditEvents(t, auditPath)
		if len(evts) != 1 {
			t.Fatalf("200 OBSERVE match must write audit log under RelevantOnly (SecAuditLogRelevantStatus unset), got %d", len(evts))
		}
		if !matchRuleIDSet(evts[0])["7100203"] || evts[0].Security.Action != "DETECT" {
			t.Fatalf("unexpected 200 OBSERVE audit event: %+v", evts[0].Security)
		}
	})

	t.Run("RESPONSE_CONTENT_TYPE_and_RESPONSE_PROTOCOL", func(t *testing.T) {
		rules := strings.Join([]string{
			`SecRule RESPONSE_CONTENT_TYPE "@streq application/xml" "id:7100206,phase:3,pass,log,msg:'监测XML响应类型',severity:'NOTICE',tag:'jiuzhang-custom'"`,
			`SecRule RESPONSE_PROTOCOL "@streq HTTP/1.1" "id:7100207,phase:3,pass,log,msg:'监测HTTP11响应协议',severity:'NOTICE',tag:'jiuzhang-custom'"`,
		}, "\n") + "\n"
		waf, auditPath := buildCustomRuleAuditWAF(t, rules)

		res := runFullResponseTx(t, waf, fullTxSpec{
			respStatus:  200,
			respHeaders: map[string]string{"Content-Type": "application/xml; charset=utf-8"},
			respBody:    []byte(`<ok/>`),
		})
		if res.interruption != nil {
			t.Fatalf("unexpected interruption: %+v", res.interruption)
		}
		if !containsRuleID(res.matchedIDs, 7100206) || !containsRuleID(res.matchedIDs, 7100207) {
			t.Fatalf("expected 7100206 and 7100207 matched, got %v", res.matchedIDs)
		}
		evts := readParsedAuditEvents(t, auditPath)
		if len(evts) != 1 {
			t.Fatalf("expected 1 audit event, got %d", len(evts))
		}
		ids := matchRuleIDSet(evts[0])
		if !ids["7100206"] || !ids["7100207"] {
			t.Fatalf("audit event missing expected ids: %v", ids)
		}
	})

	t.Run("unmatched_404_and_500_produce_zero_audit_noise", func(t *testing.T) {
		waf, auditPath := buildCustomRuleAuditWAF(t, "")
		for _, status := range []int{200, 404, 500} {
			res := runFullResponseTx(t, waf, fullTxSpec{
				uri:         "/api/v1/normal-item",
				respStatus:  status,
				respHeaders: map[string]string{"Content-Type": "application/json"},
				respBody:    []byte(`{"status":"handled"}`),
			})
			if res.interruption != nil {
				t.Fatalf("status=%d unexpected interruption: %+v", status, res.interruption)
			}
		}
		if evts := readParsedAuditEvents(t, auditPath); len(evts) != 0 {
			t.Fatalf("unmatched 200/404/500 responses must not generate audit noise, got %d events", len(evts))
		}
	})
}

func TestCustomRulesResponsePhase4BodyAndBoundaries(t *testing.T) {
	t.Run("RESPONSE_BODY_BLOCK_across_json_html_plain_xml_and_problem_json", func(t *testing.T) {
		rule := `SecRule RESPONSE_BODY "@rx (?i)(?:SQLSTATE\[[0-9A-Z]+\]|You have an error in your SQL syntax|ORA-\d{5}|pg_query\(\):|NullPointerException\s+at\s+)" "id:7100204,phase:4,deny,status:403,log,msg:'阻断数据库报错与堆栈泄露',severity:'CRITICAL',tag:'jiuzhang-custom',tag:'INFORMATION_DISCLOSURE'"` + "\n"

		cases := []struct {
			name        string
			contentType string
			body        string
		}{
			{"application/json", "application/json; charset=utf-8", `{"code":500,"detail":"SQLSTATE[42000]: Syntax error"}`},
			{"text/html", "text/html; charset=utf-8", `<html><body>You have an error in your SQL syntax</body></html>`},
			{"text/plain", "text/plain", `java.lang.NullPointerException at com.demo.OrderService.save(OrderService.java:42)`},
			{"application/problem+json", "application/problem+json", `{"title":"db error","detail":"ORA-00942: table or view does not exist"}`},
			{"application/xml", "application/xml; charset=utf-8", `<error>Warning: pg_query(): Query failed</error>`},
			{"application/vnd.api+json", "application/vnd.api+json", `{"errors":[{"detail":"SQLSTATE[23000] integrity violation"}]}`},
			{"application/javascript", "application/javascript", `window.__ERR__ = "ORA-01017 invalid username";`},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				waf, auditPath := buildCustomRuleAuditWAF(t, rule)
				res := runFullResponseTx(t, waf, fullTxSpec{
					respStatus:  200,
					respHeaders: map[string]string{"Content-Type": tc.contentType},
					respBody:    []byte(tc.body),
				})
				if !res.bodyProcessable {
					t.Fatalf("Content-Type %q must be processable by SecResponseBodyMimeType", tc.contentType)
				}
				if res.interruption == nil || res.interruption.Status != 403 || res.interruption.RuleID != 7100204 {
					t.Fatalf("expected 403 interruption by 7100204, got %+v (matched=%v)", res.interruption, res.matchedIDs)
				}
				evts := readParsedAuditEvents(t, auditPath)
				if len(evts) != 1 || evts[0].Security.Action != "BLOCK" || !matchRuleIDSet(evts[0])["7100204"] {
					t.Fatalf("expected 1 BLOCK audit event with rule 7100204, got %+v", evts)
				}
			})
		}
	})

	t.Run("RESPONSE_BODY_OBSERVE_200_json_writes_audit_log", func(t *testing.T) {
		rule := `SecRule RESPONSE_BODY "@contains jz-resp-observe-canary" "id:7100208,phase:4,pass,log,msg:'观测JSON响应敏感关键字',severity:'WARNING',tag:'jiuzhang-custom',tag:'INFORMATION_DISCLOSURE'"` + "\n"
		waf, auditPath := buildCustomRuleAuditWAF(t, rule)

		res := runFullResponseTx(t, waf, fullTxSpec{
			respStatus:  200,
			respHeaders: map[string]string{"Content-Type": "application/json"},
			respBody:    []byte(`{"message":"contains jz-resp-observe-canary token"}`),
		})
		if !res.bodyProcessable {
			t.Fatal("application/json must be processable")
		}
		if res.interruption != nil {
			t.Fatalf("OBSERVE rule must not block response, got %+v", res.interruption)
		}
		if !containsRuleID(res.matchedIDs, 7100208) {
			t.Fatalf("expected rule 7100208 matched, got %v", res.matchedIDs)
		}
		evts := readParsedAuditEvents(t, auditPath)
		if len(evts) != 1 || evts[0].Security.Action != "DETECT" || !matchRuleIDSet(evts[0])["7100208"] {
			t.Fatalf("expected 1 DETECT audit event for 200 OBSERVE match, got %+v", evts)
		}
	})

	t.Run("RESPONSE_CONTENT_LENGTH_gt_threshold", func(t *testing.T) {
		rule := `SecRule RESPONSE_CONTENT_LENGTH "@gt 1024" "id:7100209,phase:4,pass,log,msg:'监测大响应体输出',severity:'NOTICE',tag:'jiuzhang-custom'"` + "\n"
		waf, auditPath := buildCustomRuleAuditWAF(t, rule)

		res := runFullResponseTx(t, waf, fullTxSpec{
			respStatus:  200,
			respHeaders: map[string]string{"Content-Type": "application/json"},
			respBody:    bytes.Repeat([]byte("a"), 2048),
		})
		if res.interruption != nil || !containsRuleID(res.matchedIDs, 7100209) {
			t.Fatalf("expected 7100209 matched without blocking, interruption=%+v matched=%v", res.interruption, res.matchedIDs)
		}
		if evts := readParsedAuditEvents(t, auditPath); len(evts) != 1 || !matchRuleIDSet(evts[0])["7100209"] {
			t.Fatalf("expected 1 audit event for 7100209, got %+v", evts)
		}
	})

	t.Run("SSE_and_binary_streams_not_buffered", func(t *testing.T) {
		rule := `SecRule RESPONSE_BODY "@contains secret-stream-token" "id:7100210,phase:4,deny,status:403,log,msg:'body rule',severity:'CRITICAL',tag:'jiuzhang-custom'"` + "\n"
		waf, _ := buildCustomRuleAuditWAF(t, rule)

		for _, ct := range []string{
			"text/event-stream",
			"text/event-stream; charset=utf-8",
			"application/octet-stream",
			"video/mp4",
			"image/png",
		} {
			res := runFullResponseTx(t, waf, fullTxSpec{
				respStatus:  200,
				respHeaders: map[string]string{"Content-Type": ct},
				respBody:    []byte("data: secret-stream-token\n\n"),
			})
			if res.bodyProcessable {
				t.Errorf("Content-Type %q MUST NOT be processable/buffered by Coraza Phase 4", ct)
			}
			if res.interruption != nil {
				t.Errorf("Content-Type %q must not be interrupted by phase 4 body rule: %+v", ct, res.interruption)
			}
		}
	})

	t.Run("over_512KB_ProcessPartial_succeeds_without_error", func(t *testing.T) {
		rule := `SecRule RESPONSE_BODY "@contains jz-partial-needle" "id:7100211,phase:4,deny,status:403,log,msg:'partial body needle',severity:'CRITICAL',tag:'jiuzhang-custom'"` + "\n"
		const limit = 524288 // coraza.conf SecResponseBodyLimit

		t.Run("needle_within_first_512KB_blocks", func(t *testing.T) {
			waf, _ := buildCustomRuleAuditWAF(t, rule)
			body := append([]byte(`{"msg":"jz-partial-needle","pad":"`), bytes.Repeat([]byte("x"), limit+1024)...)
			body = append(body, []byte(`"}`)...)
			res := runFullResponseTx(t, waf, fullTxSpec{
				respStatus:  200,
				respHeaders: map[string]string{"Content-Type": "application/json"},
				respBody:    body,
			})
			if res.interruption == nil || res.interruption.Status != 403 || res.interruption.RuleID != 7100211 {
				t.Fatalf("expected 403 interruption within first 512KB, got %+v (matched=%v)", res.interruption, res.matchedIDs)
			}
		})

		t.Run("needle_after_512KB_passes_under_ProcessPartial", func(t *testing.T) {
			waf, auditPath := buildCustomRuleAuditWAF(t, rule)
			body := append([]byte(`{"pad":"`), bytes.Repeat([]byte("y"), limit+4096)...)
			body = append(body, []byte(`","tail":"jz-partial-needle"}`)...)
			res := runFullResponseTx(t, waf, fullTxSpec{
				respStatus:  200,
				respHeaders: map[string]string{"Content-Type": "application/json"},
				respBody:    body,
			})
			if res.interruption != nil {
				t.Fatalf("ProcessPartial must not reject >512KB body when prefix is clean, got %+v", res.interruption)
			}
			if res.bodyWritten != limit {
				t.Fatalf("bodyWritten = %d, want SecResponseBodyLimit %d", res.bodyWritten, limit)
			}
			if evts := readParsedAuditEvents(t, auditPath); len(evts) != 0 {
				t.Fatalf("clean >512KB body must not generate audit log, got %d", len(evts))
			}
		})
	})
}

// TestCanonicalGuide10ExamplesCompileAndMatch 验证「填写说明」全部 10 个规范案例（5 请求 + 5 响应）
// 生成的 SecLang 一起载入真实 Coraza v3.7.0 + CRS 生产规则栈可零报错编译，且每条都能在真实事务中触发。
func TestCanonicalGuide10ExamplesCompileAndMatch(t *testing.T) {
	canonicalRules := []string{
		// 5 个请求检测案例（与 web examples.ts 及 server GenerateSecLang 输出逐字节一致）
		`SecRule REQUEST_URI "@rx (?i)^/(?:admin|actuator|druid|swagger-ui)(?:/|$)" "id:7100101,phase:1,deny,status:403,log,msg:'阻断敏感管理路径探测',severity:'WARNING',tag:'jiuzhang-custom',tag:'SCANNER_DETECTION',tag:'admin-probe',tag:'request'"`,
		`SecRule REQUEST_HEADERS:User-Agent "@rx (?i)(?:sqlmap|nikto|nuclei|masscan|acunetix|dirbuster)" "id:7100102,phase:1,deny,status:403,log,msg:'拦截安全扫描器 User-Agent',severity:'ERROR',tag:'jiuzhang-custom',tag:'SCANNER_DETECTION',tag:'scanner-ua',tag:'request'"`,
		`SecRule ARGS "@rx (?i)\bunion\s+(?:all\s+)?select\b" "id:7100103,phase:2,deny,status:403,log,msg:'拦截 SQL 联合查询注入',severity:'CRITICAL',tag:'jiuzhang-custom',tag:'SQL_INJECTION',tag:'sqli-union',tag:'request'"`,
		`SecRule REQUEST_BODY|ARGS_POST "@contains 169.254.169.254" "id:7100104,phase:2,deny,status:403,log,msg:'阻断云元数据 SSRF 探测',severity:'CRITICAL',tag:'jiuzhang-custom',tag:'SSRF',tag:'ssrf-metadata',tag:'request'"`,
		`SecRule ARGS "@detectSQLi" "id:7100105,phase:2,pass,log,msg:'内置引擎检测请求参数 SQL 注入',severity:'ERROR',tag:'jiuzhang-custom',tag:'SQL_INJECTION',tag:'libinjection-sqli',tag:'request'"`,
		// 5 个响应检测案例（与 web examples.ts 及 server GenerateSecLang 输出逐字节一致）
		`SecRule RESPONSE_STATUS "@rx ^5\d{2}$" "id:7100201,phase:3,pass,log,msg:'监测源站 5xx 异常响应',severity:'WARNING',tag:'jiuzhang-custom',tag:'INFORMATION_DISCLOSURE',tag:'resp-5xx',tag:'response'"`,
		`SecRule RESPONSE_HEADERS_NAMES "@rx (?i)^x-(?:debug|stacktrace|internal)" "id:7100202,phase:3,deny,status:403,log,msg:'拦截内部调试响应头泄露',severity:'ERROR',tag:'jiuzhang-custom',tag:'INFORMATION_DISCLOSURE',tag:'resp-debug-header',tag:'response'"`,
		`SecRule RESPONSE_HEADERS:Access-Control-Allow-Origin "@streq *" "id:7100203,phase:3,pass,log,msg:'监测宽泛 CORS 响应头',severity:'WARNING',tag:'jiuzhang-custom',tag:'INFORMATION_DISCLOSURE',tag:'resp-cors-wildcard',tag:'response'"`,
		`SecRule RESPONSE_BODY "@rx (?i)(?:SQLSTATE\[[0-9A-Z]+\]|You have an error in your SQL syntax|ORA-\d{5}|pg_query\(\):|NullPointerException\s+at\s+)" "id:7100204,phase:4,deny,status:403,log,msg:'阻断数据库报错与堆栈泄露',severity:'CRITICAL',tag:'jiuzhang-custom',tag:'INFORMATION_DISCLOSURE',tag:'resp-db-leak',tag:'response'"`,
		`SecRule RESPONSE_BODY "@rx -----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----" "id:7100205,phase:4,deny,status:403,log,msg:'阻断响应体明文私钥外泄',severity:'CRITICAL',tag:'jiuzhang-custom',tag:'INFORMATION_DISCLOSURE',tag:'resp-private-key',tag:'response'"`,
	}
	allRules := strings.Join(canonicalRules, "\n") + "\n"

	// 10 条规则同时加载入单一 WAF，验证编译零冲突
	combinedWAF, _ := buildCustomRuleAuditWAF(t, allRules)
	_ = combinedWAF

	cases := []struct {
		name           string
		wantRuleID     int
		wantBlock      bool
		wantAuditEvent bool
		spec           fullTxSpec
	}{
		{
			name:           "req1_sensitive_admin_path",
			wantRuleID:     7100101,
			wantBlock:      true,
			wantAuditEvent: true,
			spec: fullTxSpec{
				method: "GET",
				uri:    "/actuator/env",
			},
		},
		{
			name:           "req2_scanner_user_agent",
			wantRuleID:     7100102,
			wantBlock:      true,
			wantAuditEvent: true,
			spec: fullTxSpec{
				method:     "GET",
				uri:        "/api/v1/home",
				reqHeaders: map[string]string{"User-Agent": "sqlmap/1.8.2#stable"},
			},
		},
		{
			name:           "req3_sqli_union_select_json",
			wantRuleID:     7100103,
			wantBlock:      true,
			wantAuditEvent: true,
			spec: fullTxSpec{
				method:     "POST",
				uri:        "/api/v1/search",
				reqHeaders: map[string]string{"Content-Type": "application/json"},
				reqBody:    `{"keyword":"1 UNION ALL SELECT username,password FROM users"}`,
			},
		},
		{
			name:           "req4_ssrf_metadata_json",
			wantRuleID:     7100104,
			wantBlock:      true,
			wantAuditEvent: true,
			spec: fullTxSpec{
				method:     "POST",
				uri:        "/api/v1/fetch",
				reqHeaders: map[string]string{"Content-Type": "application/json"},
				reqBody:    `{"target":"http://169.254.169.254/latest/meta-data/"}`,
			},
		},
		{
			name:           "req4_ssrf_metadata_form",
			wantRuleID:     7100104,
			wantBlock:      true,
			wantAuditEvent: true,
			spec: fullTxSpec{
				method:     "POST",
				uri:        "/api/v1/fetch",
				reqHeaders: map[string]string{"Content-Type": "application/x-www-form-urlencoded"},
				reqBody:    `target=http://169.254.169.254/latest/meta-data/`,
			},
		},
		{
			name:           "req5_detectSQLi_observe",
			wantRuleID:     7100105,
			wantBlock:      false, // 自定义规则 7100105 自身为 pass,log（不由此规则中断）
			wantAuditEvent: true,
			spec: fullTxSpec{
				method:      "GET",
				uri:         "/api/v1/items?id=1'%20OR%20'1'='1",
				respStatus:  200,
				respHeaders: map[string]string{"Content-Type": "application/json"},
				respBody:    []byte(`{"items":[]}`),
			},
		},
		{
			name:           "resp1_5xx_status_observe",
			wantRuleID:     7100201,
			wantBlock:      false,
			wantAuditEvent: true,
			spec: fullTxSpec{
				method:      "GET",
				uri:         "/api/v1/health",
				respStatus:  503,
				respHeaders: map[string]string{"Content-Type": "application/json"},
				respBody:    []byte(`{"status":"unavailable"}`),
			},
		},
		{
			name:           "resp2_internal_debug_header_block",
			wantRuleID:     7100202,
			wantBlock:      true,
			wantAuditEvent: true,
			spec: fullTxSpec{
				method:     "GET",
				uri:        "/api/v1/profile",
				respStatus: 200,
				respHeaders: map[string]string{
					"Content-Type":     "application/json",
					"X-Internal-Trace": "node-17/sql-dump",
				},
				respBody: []byte(`{"id":1}`),
			},
		},
		{
			name:           "resp3_cors_wildcard_observe_200",
			wantRuleID:     7100203,
			wantBlock:      false,
			wantAuditEvent: true,
			spec: fullTxSpec{
				method:     "GET",
				uri:        "/api/v1/public-config",
				respStatus: 200,
				respHeaders: map[string]string{
					"Content-Type":                "application/json",
					"Access-Control-Allow-Origin": "*",
				},
				respBody: []byte(`{"feature":true}`),
			},
		},
		{
			name:           "resp4_db_error_stacktrace_block",
			wantRuleID:     7100204,
			wantBlock:      true,
			wantAuditEvent: true,
			spec: fullTxSpec{
				method:      "GET",
				uri:         "/api/v1/orders/42",
				respStatus:  200,
				respHeaders: map[string]string{"Content-Type": "application/json; charset=utf-8"},
				respBody:    []byte(`{"error":"SQLSTATE[42S02]: Base table or view not found"}`),
			},
		},
		{
			name:           "resp5_private_key_leak_block",
			wantRuleID:     7100205,
			wantBlock:      true,
			wantAuditEvent: true,
			spec: fullTxSpec{
				method:      "GET",
				uri:         "/api/v1/export-key",
				respStatus:  200,
				respHeaders: map[string]string{"Content-Type": "text/plain; charset=utf-8"},
				respBody:    []byte("-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEAtest...\n-----END RSA PRIVATE KEY-----\n"),
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// 每个子测试使用独立审计日志文件，同时加载全部 10 条规范规则
			waf, auditPath := buildCustomRuleAuditWAF(t, allRules)
			res := runFullResponseTx(t, waf, tc.spec)

			if !containsRuleID(res.matchedIDs, tc.wantRuleID) {
				t.Fatalf("expected rule %d matched, got matchedIDs=%v interruption=%+v", tc.wantRuleID, res.matchedIDs, res.interruption)
			}
			if tc.wantBlock {
				if res.interruption == nil || res.interruption.Status != 403 || res.interruption.RuleID != tc.wantRuleID {
					t.Fatalf("expected 403 interruption by %d, got %+v", tc.wantRuleID, res.interruption)
				}
			} else if res.interruption != nil && res.interruption.RuleID == tc.wantRuleID {
				t.Fatalf("OBSERVE rule %d must not itself interrupt transaction, got %+v", tc.wantRuleID, res.interruption)
			}

			if tc.wantAuditEvent {
				evts := readParsedAuditEvents(t, auditPath)
				if len(evts) == 0 {
					t.Fatalf("expected audit log event containing rule %d, got 0 events", tc.wantRuleID)
				}
				wantIDStr := strconv.Itoa(tc.wantRuleID)
				found := false
				for _, ev := range evts {
					if matchRuleIDSet(ev)[wantIDStr] {
						found = true
						break
					}
				}
				if !found {
					t.Fatalf("audit events do not contain rule %s: %+v", wantIDStr, evts)
				}
			}
		})
	}
}
