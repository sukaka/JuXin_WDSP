package securityevents

import (
	"encoding/json"
	"strings"
	"testing"
)

const sampleAudit = `{"transaction":{"timestamp":"2026/07/21 10:00:00","unix_timestamp":1784568800000000000,"id":"tx999","client_ip":"192.0.2.10","client_port":51234,"request":{"method":"GET","protocol":"HTTP/1.1","uri":"/search?q=1'%20OR%20'1'='1&password=hunter2&token=abc123","headers":{"host":["waf.test"],"user-agent":["sqlmap/1.5"],"x-request-id":["req-abc-123"],"cookie":["session=xyz"],"authorization":["Bearer secret"]}},"response":{"status":0},"producer":{"rule_engine":"On","rulesets":["OWASP_CRS/4.28.0"]},"is_interrupted":true},"messages":[{"error_message":"[client \"192.0.2.10\"] Coraza: Warning. SQL Injection [id \"942100\"] [msg \"SQL Injection Attack\"] [data \"Matched Data: s&sos found within ARGS:q: 1' OR '1'='1\"] [severity \"critical\"] [tag \"attack-sqli\"]"},{"error_message":"[id \"949110\"] [msg \"Inbound Anomaly Score Exceeded (Total Score: 8)\"]"}]}`

func TestParseAuditLineValid(t *testing.T) {
	evt, err := ParseAuditLine([]byte(sampleAudit), "node-01")
	if err != nil {
		t.Fatalf("ParseAuditLine: %v", err)
	}
	if evt.RequestID != "req-abc-123" {
		t.Errorf("request_id = %q", evt.RequestID)
	}
	if evt.ClientIP != "192.0.2.10" {
		t.Errorf("client_ip = %q", evt.ClientIP)
	}
	if evt.AttackType != "SQL_INJECTION" {
		t.Errorf("attack_type = %q", evt.AttackType)
	}
	if evt.Severity != "HIGH" {
		t.Errorf("severity = %q", evt.Severity)
	}
	if evt.AnomalyScore != 8 {
		t.Errorf("anomaly_score = %d, want 8", evt.AnomalyScore)
	}
	if evt.Action != "BLOCK" {
		t.Errorf("action = %q, want BLOCK", evt.Action)
	}
	if evt.ResponseStatus != 403 {
		t.Errorf("response_status = %d, want 403", evt.ResponseStatus)
	}
	if len(evt.Matches) != 2 {
		t.Fatalf("matches = %d, want 2", len(evt.Matches))
	}
	if evt.Matches[0].RuleID != 942100 {
		t.Errorf("match rule_id = %d", evt.Matches[0].RuleID)
	}
	if evt.Matches[0].RuleSource != "OWASP_CRS" || evt.Matches[0].RuleVersion != "4.28.0" {
		t.Errorf("match rule metadata = %q/%q", evt.Matches[0].RuleSource, evt.Matches[0].RuleVersion)
	}
}

func TestParseAuditLineMasking(t *testing.T) {
	evt, err := ParseAuditLine([]byte(sampleAudit), "node-01")
	if err != nil {
		t.Fatalf("ParseAuditLine: %v", err)
	}
	// 敏感参数必须脱敏
	if strings.Contains(evt.URI, "hunter2") || strings.Contains(evt.URI, "abc123") {
		t.Errorf("URI leaks sensitive params: %s", evt.URI)
	}
	if strings.Contains(evt.QuerySummary, "hunter2") || strings.Contains(evt.QuerySummary, "abc123") {
		t.Errorf("QuerySummary leaks sensitive params: %s", evt.QuerySummary)
	}
	// 不含 Authorization/Cookie 值
	evtJSON := toJSON(evt)
	if strings.Contains(evtJSON, "secret") || strings.Contains(evtJSON, "session=xyz") {
		t.Errorf("event leaks sensitive headers: %s", evtJSON)
	}
}

func TestParseAuditLineObserve(t *testing.T) {
	line := strings.Replace(sampleAudit, `"is_interrupted":true`, `"is_interrupted":false`, 1)
	evt, err := ParseAuditLine([]byte(line), "node-01")
	if err != nil {
		t.Fatalf("ParseAuditLine: %v", err)
	}
	if evt.Action != "OBSERVE" {
		t.Errorf("action = %q, want OBSERVE", evt.Action)
	}
}

func TestParseAuditLineInvalid(t *testing.T) {
	if _, err := ParseAuditLine([]byte("{not json"), "node"); err == nil {
		t.Error("invalid json should fail")
	}
	if _, err := ParseAuditLine([]byte(""), "node"); err == nil {
		t.Error("empty line should fail")
	}
	if _, err := ParseAuditLine([]byte(`{"transaction":{},"messages":[]}`), "node"); err == nil {
		t.Error("missing tx id should fail")
	}
}

// buildAuditLine 构造最小审计日志行，messages 为 ModSecurity 风格错误消息（JSON 转义后）。
func buildAuditLine(messages ...string) string {
	msgs := ""
	for i, m := range messages {
		if i > 0 {
			msgs += ","
		}
		msgs += `{"error_message":"` + m + `"}`
	}
	return `{"transaction":{"timestamp":"2026/07/21 10:00:00","id":"tx-atk","client_ip":"192.0.2.1","client_port":12345,` +
		`"request":{"method":"GET","protocol":"HTTP/1.1","uri":"/","headers":{"host":["waf.test"]}},` +
		`"response":{"status":0},"producer":{"rule_engine":"On"},"is_interrupted":true},"messages":[` + msgs + `]}`
}

// 攻击类型按严重度优先：notice 级扫描器规则不得抢在 critical 级攻击规则前面；
// 严重度并列时取先出现者；纯扫描器事件仍判 SCANNER_DETECTION。
func TestParseAuditLineAttackTypeSeverityPriority(t *testing.T) {
	// 自定义规则 1000712：扫描器检测，notice 级，phase 1（总先于 CRS phase-2 规则出现）
	scannerMsg := `[client \"192.0.2.1\"] Coraza: Warning. Scanner [id \"1000712\"] [msg \"Scanner Detected\"] [severity \"notice\"] [tag \"attack-scanner\"] [phase \"1\"]`
	xssMsg := `[client \"192.0.2.1\"] Coraza: Warning. XSS [id \"941100\"] [msg \"XSS Attack\"] [severity \"critical\"] [tag \"attack-xss\"]`
	sqliMsg := `[client \"192.0.2.1\"] Coraza: Warning. SQLi [id \"942100\"] [msg \"SQL Injection Attack\"] [severity \"critical\"] [tag \"attack-sqli\"]`

	cases := []struct {
		name string
		line string
		want string
	}{
		{"扫描器在前+critical XSS 在后", buildAuditLine(scannerMsg, xssMsg), "XSS"},
		{"仅扫描器", buildAuditLine(scannerMsg), "SCANNER_DETECTION"},
		{"sqli 与 xss 同为 critical 取先出现者", buildAuditLine(sqliMsg, xssMsg), "SQL_INJECTION"},
		{"同级并列 xss 在前", buildAuditLine(xssMsg, sqliMsg), "XSS"},
		{"既有样例仍判 SQL_INJECTION", sampleAudit, "SQL_INJECTION"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			evt, err := ParseAuditLine([]byte(c.line), "node-01")
			if err != nil {
				t.Fatalf("ParseAuditLine: %v", err)
			}
			if evt.AttackType != c.want {
				t.Errorf("attack_type = %q, want %q", evt.AttackType, c.want)
			}
		})
	}
}

func TestMaskURI(t *testing.T) {
	cases := []struct{ in, wantNotContain string }{
		{"/p?password=x&a=1", "password=x"},
		{"/p?token=t123&b=2", "token=t123"},
	}
	for _, c := range cases {
		got := maskURI(c.in)
		if strings.Contains(got, c.wantNotContain) {
			t.Errorf("maskURI(%q) = %q, still contains %q", c.in, got, c.wantNotContain)
		}
		if !strings.Contains(got, "masked") {
			t.Errorf("maskURI(%q) = %q, no mask applied", c.in, got)
		}
	}
}

func toJSON(v interface{}) string {
	b, _ := json.Marshal(v)
	return string(b)
}

func jsonString(v interface{}) string { return toJSON(v) }

var _ = jsonString

func TestMaskBody(t *testing.T) {
	cases := []struct{ name, in, wantNotContain string }{
		{"form", "username=admin&password=topsecret&note=hello", "topsecret"},
		{"json compact", `{"username":"admin","password":"topsecret"}`, "topsecret"},
		{"json spaced", `{ "token": "abc123", "a": 1 }`, "abc123"},
	}
	for _, c := range cases {
		got := maskBody(c.in)
		if strings.Contains(got, c.wantNotContain) {
			t.Errorf("%s: maskBody(%q) = %q, still contains %q", c.name, c.in, got, c.wantNotContain)
		}
		if !strings.Contains(got, "masked") {
			t.Errorf("%s: maskBody(%q) = %q, no mask applied", c.name, c.in, got)
		}
	}
	// 非敏感字段不受影响
	if got := maskBody("username=admin&note=hello"); got != "username=admin&note=hello" {
		t.Errorf("non-sensitive body changed: %q", got)
	}
}

func TestMaskHeaders(t *testing.T) {
	in := map[string][]string{
		"Cookie":        {"session=abc"},
		"Authorization": {"Bearer xyz"},
		"X-Custom":      {"keep"},
	}
	out := maskHeaders(in)
	if out["Cookie"][0] != "masked" || out["Authorization"][0] != "masked" {
		t.Errorf("sensitive headers not masked: %v", out)
	}
	if out["X-Custom"][0] != "keep" {
		t.Errorf("non-sensitive header changed: %v", out)
	}
}

func TestTruncateBody(t *testing.T) {
	body, truncated := truncateBody(strings.Repeat("a", maxBodyLen+1))
	if !truncated || len(body) != maxBodyLen {
		t.Errorf("expected truncation at %d, got len=%d truncated=%v", maxBodyLen, len(body), truncated)
	}
	body, truncated = truncateBody("short")
	if truncated || body != "short" {
		t.Errorf("short body should not be truncated")
	}
}

// 自定义/内置规则 ID 段标注规则来源（不被规则集元数据误标 OWASP_CRS）；
// 原始攻击类型 tag（GenerateSecLang 写入）参与主类型聚合，critical 自定义规则
// 压过 notice 级 CRS 扫描器规则。
func TestParseAuditLineCustomRuleSourceAndAttackType(t *testing.T) {
	scannerMsg := `[client \"192.0.2.1\"] Coraza: Warning. Scanner [id \"1000712\"] [msg \"Scanner Detected\"] [severity \"notice\"] [tag \"attack-scanner\"] [phase \"1\"]`
	customRCE := `[client \"192.0.2.1\"] Coraza: Warning. JNDI [id \"7100101\"] [msg \"Log4j2 JNDI 注入探测拦截\"] [severity \"critical\"] [tag \"jiuzhang-custom\"] [tag \"REMOTE_CODE_EXECUTION\"]`
	builtinMsg := `[client \"192.0.2.1\"] Coraza: Warning. Builtin [id \"7050001\"] [msg \"九章内置规则\"] [severity \"error\"] [tag \"jiuzhang-builtin\"] [tag \"WEBSHELL\"]`

	evt, err := ParseAuditLine([]byte(buildAuditLine(scannerMsg, customRCE)), "node-01")
	if err != nil {
		t.Fatalf("ParseAuditLine: %v", err)
	}
	if evt.AttackType != "REMOTE_CODE_EXECUTION" {
		t.Errorf("attack_type = %q, want REMOTE_CODE_EXECUTION（critical 自定义规则压过 notice 扫描器）", evt.AttackType)
	}
	if evt.Matches[1].RuleSource != "USER_CUSTOM" || evt.Matches[1].RuleVersion != "" {
		t.Errorf("custom rule source = %q/%q, want USER_CUSTOM/空", evt.Matches[1].RuleSource, evt.Matches[1].RuleVersion)
	}
	if evt.Matches[0].RuleSource != "" && evt.Matches[0].RuleSource != "OWASP_CRS" {
		// 无 rulesets 元数据时 CRS 规则来源为空（现状口径），不得误标 USER_CUSTOM
		t.Errorf("scanner rule source = %q", evt.Matches[0].RuleSource)
	}

	evt2, err := ParseAuditLine([]byte(buildAuditLine(builtinMsg)), "node-01")
	if err != nil {
		t.Fatalf("ParseAuditLine: %v", err)
	}
	if evt2.Matches[0].RuleSource != "JIUZHANG_BUILTIN" {
		t.Errorf("builtin rule source = %q, want JIUZHANG_BUILTIN", evt2.Matches[0].RuleSource)
	}
	if evt2.AttackType != "WEBSHELL" {
		t.Errorf("attack_type = %q, want WEBSHELL（原始类型 tag 恒等映射）", evt2.AttackType)
	}
}

func TestParseAuditLineConnectionAddr(t *testing.T) {
	// guard 注入内部头：审计 client_ip 为改写后真实 IP，connection_ip/client_port 回填 TCP 对端
	line := strings.Replace(sampleAudit,
		`"x-request-id":["req-abc-123"]`,
		`"x-request-id":["req-abc-123"],"x-jiuzhang-connection-addr":["172.19.0.1:43210"]`, 1)
	evt, err := ParseAuditLine([]byte(line), "node-01")
	if err != nil {
		t.Fatalf("ParseAuditLine: %v", err)
	}
	if evt.ClientIP != "192.0.2.10" {
		t.Errorf("client_ip = %q（真实 IP 不应被内部头影响）", evt.ClientIP)
	}
	if evt.ConnectionIP != "172.19.0.1" {
		t.Errorf("connection_ip = %q, want 172.19.0.1", evt.ConnectionIP)
	}
	if evt.ClientPort != 43210 {
		t.Errorf("client_port = %d, want 43210（内部头回填）", evt.ClientPort)
	}
	for k := range evt.RequestHeaders {
		if strings.EqualFold(k, connectionAddrHeader) {
			t.Error("内部头不得进入 request_headers 留痕")
		}
	}

	// 非法内部头忽略：ConnectionIP 留空、端口保持审计值
	bad := strings.Replace(sampleAudit,
		`"x-request-id":["req-abc-123"]`,
		`"x-request-id":["req-abc-123"],"x-jiuzhang-connection-addr":["garbage"]`, 1)
	evt2, err := ParseAuditLine([]byte(bad), "node-01")
	if err != nil {
		t.Fatalf("ParseAuditLine: %v", err)
	}
	if evt2.ConnectionIP != "" || evt2.ClientPort != 51234 {
		t.Errorf("invalid header must be ignored: conn=%q port=%d", evt2.ConnectionIP, evt2.ClientPort)
	}
}

func TestParseAuditLineChineseRuleNames(t *testing.T) {
	fixationMsg := `[client \"192.0.2.1\"] Coraza: Warning. [id \"943120\"] [msg \"Possible Session Fixation Attack: SessionID Parameter Name with No Referer\"] [severity \"critical\"] [tag \"attack-fixation\"]`
	scoreMsg := `[id \"949110\"] [msg \"Inbound Anomaly Score Exceeded (Total Score: 5)\"]`
	evt, err := ParseAuditLine([]byte(buildAuditLine(fixationMsg, scoreMsg)), "node-01")
	if err != nil {
		t.Fatalf("ParseAuditLine: %v", err)
	}
	if evt.AnomalyScore != 5 {
		t.Errorf("anomaly_score = %d, want 5", evt.AnomalyScore)
	}
	if len(evt.Matches) != 2 {
		t.Fatalf("matches = %d, want 2", len(evt.Matches))
	}
	if evt.Matches[0].RuleName != "疑似会话固定攻击：SessionID 参数无 Referer" || evt.Matches[0].Message != "疑似会话固定攻击：SessionID 参数无 Referer" {
		t.Errorf("match[0] = %q / %q", evt.Matches[0].RuleName, evt.Matches[0].Message)
	}
	if evt.Matches[1].RuleName != "入站异常评分超限" || evt.Matches[1].Message != "入站异常评分超限（总分：5）" {
		t.Errorf("match[1] = %q / %q", evt.Matches[1].RuleName, evt.Matches[1].Message)
	}
}

// 回归：CRS 4.x 与 CUSTOM_PACK 扩展标签映射、webshell/ 前缀及九章二次阻断评估中文总分提取。
func TestParseAuditLineCRS4TagsAndChineseTotalScore(t *testing.T) {
	tagCases := []struct {
		name string
		tag  string
		want string
	}{
		{"CRS 913100 扫描器", "attack-reputation-scanner", "SCANNER_DETECTION"},
		{"CRS 933 PHP 注入", "attack-injection-php", "PHP_INJECTION"},
		{"CRS 944 Java 注入", "attack-injection-java", "JAVA_INJECTION"},
		{"CRS 922 multipart", "attack-multipart-header", "PROTOCOL_VIOLATION"},
		{"CRS 922 废弃头", "attack-deprecated-header", "PROTOCOL_VIOLATION"},
		{"CRS 911 方法限制", "OWASP_CRS/METHOD-ENFORCEMENT", "PROTOCOL_VIOLATION"},
		{"CUSTOM_PACK SSRF", "attack-ssrf", "SSRF"},
		{"CUSTOM_PACK XXE", "attack-xxe", "XXE_INJECTION"},
		{"CUSTOM_PACK DoS", "attack-dos", "DOS"},
		{"CUSTOM_PACK 批量赋值", "attack-mass-assignment", "MASS_ASSIGNMENT"},
		{"CUSTOM_PACK 反序列化", "attack-deserialization", "DESERIALIZATION"},
		{"CUSTOM_PACK 模板注入", "attack-ssti", "SSTI"},
		{"CUSTOM_PACK 文件上传", "attack-upload", "FILE_UPLOAD"},
		{"CUSTOM_PACK WebShell 前缀", "webshell/chopper", "WEBSHELL"},
	}
	for _, tc := range tagCases {
		t.Run(tc.name, func(t *testing.T) {
			msg := `[client \"192.0.2.1\"] Coraza: Warning. test [id \"913100\"] [msg \"test\"] [severity \"critical\"] [tag \"` + tc.tag + `\"]`
			evt, err := ParseAuditLine([]byte(buildAuditLine(msg)), "node-01")
			if err != nil {
				t.Fatalf("ParseAuditLine: %v", err)
			}
			if evt.AttackType != tc.want {
				t.Errorf("tag %q -> attack_type = %q, want %q", tc.tag, evt.AttackType, tc.want)
			}
		})
	}

	// 九章二次阻断评估（9000102/9000104）中文「总分：N」提取，以及 /xmlrpc.php 中
	// WARNING 级 1000805 压过 NOTICE 级无攻击标签 1000718。
	env930 := `[client \"45.148.10.119\"] Coraza: Warning. Restricted File Access Attempt [id \"930130\"] [msg \"Restricted File Access Attempt\"] [severity \"critical\"] [tag \"attack-lfi\"]`
	env1000506 := `[client \"45.148.10.119\"] Coraza: Warning. Sensitive path [id \"1000506\"] [msg \"Sensitive path: environment file exposure\"] [severity \"critical\"] [tag \"attack-disclosure\"]`
	block9000102 := `[client \"45.148.10.119\"] Coraza: Access denied (phase 1). 九章二次阻断评估：阶段 1 入站异常评分超过阈值（总分：10） [id \"9000102\"] [msg \"九章二次阻断评估：阶段 1 入站异常评分超过阈值（总分：10）\"] [severity \"critical\"] [tag \"jiuzhang-custom\"] [tag \"anomaly-evaluation\"]`
	evt, err := ParseAuditLine([]byte(buildAuditLine(env930, env1000506, block9000102)), "node-01")
	if err != nil {
		t.Fatalf("ParseAuditLine: %v", err)
	}
	if evt.AttackType != "LOCAL_FILE_INCLUSION" {
		t.Errorf("attack_type = %q, want LOCAL_FILE_INCLUSION", evt.AttackType)
	}
	if evt.AnomalyScore != 10 {
		t.Errorf("anomaly_score = %d, want 10（须解析中文总分）", evt.AnomalyScore)
	}

	phpInfo := `[client \"45.148.10.119\"] Coraza: Warning. script [id \"1000718\"] [msg \"Info: direct script extension access (pass+log)\"] [severity \"notice\"] [tag \"CUSTOM_PACK\"]`
	xmlrpcWarn := `[client \"45.148.10.119\"] Coraza: Warning. xmlrpc [id \"1000805\"] [msg \"WordPress user enum or xmlrpc endpoint\"] [severity \"warning\"] [tag \"attack-disclosure\"]`
	evtXML, err := ParseAuditLine([]byte(buildAuditLine(phpInfo, xmlrpcWarn)), "node-01")
	if err != nil {
		t.Fatalf("ParseAuditLine(xmlrpc): %v", err)
	}
	if evtXML.AttackType != "INFORMATION_DISCLOSURE" || evtXML.Severity != "LOW" {
		t.Errorf("xmlrpc attack_type/severity = %q/%q, want INFORMATION_DISCLOSURE/LOW", evtXML.AttackType, evtXML.Severity)
	}
}

// TestParseAuditLineResponseBodyMasking 回归：响应体入库必须经 maskBody 脱敏，
// 防止响应检测规则命中时把 JSON/表单响应体中的密码、Token、API Key 明文落入安全事件表。
func TestParseAuditLineResponseBodyMasking(t *testing.T) {
	jsonRespAudit := `{"transaction":{"timestamp":"2026/11/29 10:00:00","id":"tx-resp-json","client_ip":"192.0.2.20","client_port":52000,` +
		`"request":{"method":"GET","protocol":"HTTP/1.1","uri":"/api/debug","headers":{"host":["waf.test"],"x-request-id":["req-resp-1"]}},` +
		`"response":{"status":200,"headers":{"content-type":["application/json"],"set-cookie":["SID=cookie-secret-999; HttpOnly"],"x-debug-token":["dbg-ok"]},"body":"{\"user\":\"alice\",\"password\":\"dbPass!123\",\"api_key\":\"sk-live-secret\",\"error\":\"SQLSTATE[42000]\"}"},` +
		`"producer":{"rule_engine":"On"},"is_interrupted":true},"messages":[` +
		`{"error_message":"[client \"192.0.2.20\"] Coraza: Access denied (phase 4). [id \"7100204\"] [msg \"阻断数据库报错与堆栈泄露\"] [severity \"critical\"] [tag \"jiuzhang-custom\"] [tag \"INFORMATION_DISCLOSURE\"]"}` +
		`]}`
	evt, err := ParseAuditLine([]byte(jsonRespAudit), "node-01")
	if err != nil {
		t.Fatalf("ParseAuditLine: %v", err)
	}
	if strings.Contains(evt.ResponseBody, "dbPass!123") || strings.Contains(evt.ResponseBody, "sk-live-secret") {
		t.Errorf("response_body leaks sensitive json fields: %s", evt.ResponseBody)
	}
	if !strings.Contains(evt.ResponseBody, `"masked"`) {
		t.Errorf("response_body expected masked placeholder, got: %s", evt.ResponseBody)
	}
	if !strings.Contains(evt.ResponseBody, "SQLSTATE[42000]") {
		t.Errorf("response_body should preserve non-sensitive forensic message: %s", evt.ResponseBody)
	}
	if evt.ResponseHeaders["set-cookie"][0] != "masked" {
		t.Errorf("response set-cookie header not masked: %v", evt.ResponseHeaders)
	}

	// 文本/表单形式响应体同样脱敏
	textRespAudit := `{"transaction":{"timestamp":"2026/11/29 10:00:00","id":"tx-resp-text","client_ip":"192.0.2.21","client_port":52001,` +
		`"request":{"method":"GET","protocol":"HTTP/1.1","uri":"/debug","headers":{"host":["waf.test"]}},` +
		`"response":{"status":500,"headers":{"content-type":["text/plain"]},"body":"trace: token=eyJsecret123&secret=topsecret999; ORA-00933"},` +
		`"producer":{"rule_engine":"DetectionOnly"},"is_interrupted":false},"messages":[` +
		`{"error_message":"[client \"192.0.2.21\"] Coraza: Warning. [id \"7100204\"] [msg \"阻断数据库报错与堆栈泄露\"] [severity \"critical\"] [tag \"jiuzhang-custom\"] [tag \"INFORMATION_DISCLOSURE\"]"}` +
		`]}`
	evtText, err := ParseAuditLine([]byte(textRespAudit), "node-01")
	if err != nil {
		t.Fatalf("ParseAuditLine(text): %v", err)
	}
	if strings.Contains(evtText.ResponseBody, "eyJsecret123") || strings.Contains(evtText.ResponseBody, "topsecret999") {
		t.Errorf("text response_body leaks sensitive kv: %s", evtText.ResponseBody)
	}
	if !strings.Contains(evtText.ResponseBody, "ORA-00933") {
		t.Errorf("text response_body should preserve non-sensitive error code: %s", evtText.ResponseBody)
	}
}

// TestParseAuditLineSensitiveHeaderMatchedDataMasking 回归：
// 命中敏感请求/响应头（RESPONSE_HEADERS:Set-Cookie、REQUEST_HEADERS:Authorization/Cookie/X-Api-Key 等）时，
// MatchInfo.MatchedData 必须整段掩码，避免无标准敏感键结构的凭据原文入库。
func TestParseAuditLineSensitiveHeaderMatchedDataMasking(t *testing.T) {
	cases := []struct {
		name     string
		data     string
		wantVar  string
		wantData string
		noLeak   string
	}{
		{
			name:     "RESPONSE_HEADERS:Set-Cookie 标准格式整段掩码",
			data:     `Matched Data: JSESSIONID=ABC999 found within RESPONSE_HEADERS:Set-Cookie: JSESSIONID=ABC999; Path=/; HttpOnly`,
			wantVar:  "RESPONSE_HEADERS:Set-Cookie",
			wantData: "masked",
			noLeak:   "ABC999",
		},
		{
			name:     "RESPONSE_HEADERS:set-cookie CRS 短格式整段掩码",
			data:     `Matched Data: SID=RAW_COOKIE_VAL found within RESPONSE_HEADERS:set-cookie`,
			wantVar:  "RESPONSE_HEADERS:set-cookie",
			wantData: "masked",
			noLeak:   "RAW_COOKIE_VAL",
		},
		{
			name:     "REQUEST_HEADERS:Authorization Bearer 整段掩码",
			data:     `Matched Data: Bearer eyJsecret found within REQUEST_HEADERS:Authorization: Bearer eyJsecret.payload.sig`,
			wantVar:  "REQUEST_HEADERS:Authorization",
			wantData: "masked",
			noLeak:   "eyJsecret",
		},
		{
			name:     "REQUEST_HEADERS:Cookie 整段掩码",
			data:     `Matched Data: sid=xyz found within REQUEST_HEADERS:Cookie: sid=xyz123; theme=dark`,
			wantVar:  "REQUEST_HEADERS:Cookie",
			wantData: "masked",
			noLeak:   "xyz123",
		},
		{
			name:     "REQUEST_HEADERS:X-Api-Key 整段掩码",
			data:     `Matched Data: ak_live_987 found within REQUEST_HEADERS:X-Api-Key: ak_live_987654`,
			wantVar:  "REQUEST_HEADERS:X-Api-Key",
			wantData: "masked",
			noLeak:   "ak_live_987",
		},
		{
			name:     "非敏感响应头保留匹配值并仍脱敏敏感键值",
			data:     `Matched Data: * found within RESPONSE_HEADERS:Access-Control-Allow-Origin: *`,
			wantVar:  "RESPONSE_HEADERS:Access-Control-Allow-Origin",
			wantData: "*",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			msg := `[client \"192.0.2.1\"] Coraza: Warning. [id \"7100203\"] [msg \"响应头检测\"] [data \"` + tc.data + `\"] [severity \"warning\"] [tag \"jiuzhang-custom\"] [tag \"INFORMATION_DISCLOSURE\"]`
			evt, err := ParseAuditLine([]byte(buildAuditLine(msg)), "node-01")
			if err != nil {
				t.Fatalf("ParseAuditLine: %v", err)
			}
			if len(evt.Matches) != 1 {
				t.Fatalf("matches = %d, want 1", len(evt.Matches))
			}
			m := evt.Matches[0]
			if m.MatchedVariable != tc.wantVar {
				t.Errorf("matched_variable = %q, want %q", m.MatchedVariable, tc.wantVar)
			}
			if m.MatchedData != tc.wantData {
				t.Errorf("matched_data = %q, want %q", m.MatchedData, tc.wantData)
			}
			if tc.noLeak != "" && strings.Contains(toJSON(evt), tc.noLeak) {
				t.Errorf("event leaked sensitive value %q: %s", tc.noLeak, toJSON(evt))
			}
		})
	}
}

// TestMaskTextKVQuotedValues 回归：SQL 报错/纯文本/HTML 响应体中带单/双引号包裹的敏感值
// （如 password='dbPass!123'、token="eyJsecret123"）必须保留引号并脱敏内部值，空引号值不强插 masked。
func TestMaskTextKVQuotedValues(t *testing.T) {
	in := `SQL error near password='dbPass!123' AND token="eyJsecret123" AND secret='a\'secret' AND pwd='' AND api_key="unclosedSecret`
	got := maskBody(in)
	for _, secret := range []string{"dbPass!123", "eyJsecret123", "a\\'secret", "unclosedSecret"} {
		if strings.Contains(got, secret) {
			t.Errorf("maskBody leaked quoted secret %q: %s", secret, got)
		}
	}
	for _, want := range []string{`password='masked'`, `token="masked"`, `secret='masked'`, `pwd=''`, `api_key="masked`} {
		if !strings.Contains(got, want) {
			t.Errorf("maskBody missing expected fragment %q: %s", want, got)
		}
	}
}

// TestMaskMatchedDataColonSpaceAndEmpty 回归：maskMatchedData 必须跳过冒号后空格
// （"token: eyJsecret123" -> "token: masked"），且空值不误插 masked。
func TestMaskMatchedDataColonSpaceAndEmpty(t *testing.T) {
	got := maskMatchedData("token: eyJsecret123; password:   topSecret1; secret: ")
	if strings.Contains(got, "eyJsecret123") || strings.Contains(got, "topSecret1") {
		t.Errorf("maskMatchedData leaked value after colon+space: %q", got)
	}
	if !strings.Contains(got, "token: masked") {
		t.Errorf("expected 'token: masked', got %q", got)
	}
	if !strings.Contains(got, "password:   masked") {
		t.Errorf("expected 'password:   masked', got %q", got)
	}
	if strings.Contains(got, "secret:masked") || strings.Contains(got, "secret: masked") {
		t.Errorf("empty value should not be replaced with masked: %q", got)
	}
}

// TestMaskBodyPEMPrivateKey 回归：规范案例 10（阻断响应体明文私钥外泄）触发后，
// Coraza 审计日志 Part E 携带的 PEM 私钥块主体必须脱敏（保留 BEGIN/END 边界，截断无 END 掩码至末尾），
// 同时覆盖纯文本响应体与 JSON 字符串字段内嵌 PEM 场景。
func TestMaskBodyPEMPrivateKey(t *testing.T) {
	// 1. 完整 PEM 私钥块（纯文本响应体 + ParseAuditLine 端到端）
	pemResp := "leak:\n-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA7SecretBodyLine1\nSecretBodyLine2==\n-----END RSA PRIVATE KEY-----\nfooter"
	auditJSON, err := json.Marshal(map[string]any{
		"transaction": map[string]any{
			"timestamp": "2026/11/29 10:00:00",
			"id":        "tx-resp-pem",
			"client_ip": "192.0.2.30",
			"request": map[string]any{
				"method":   "GET",
				"protocol": "HTTP/1.1",
				"uri":      "/api/export-key",
				"headers":  map[string][]string{"host": {"waf.test"}},
			},
			"response": map[string]any{
				"status":  403,
				"headers": map[string][]string{"content-type": {"text/plain"}},
				"body":    pemResp,
			},
			"producer":       map[string]any{"rule_engine": "On"},
			"is_interrupted": true,
		},
		"messages": []map[string]string{
			{"error_message": `[client "192.0.2.30"] Coraza: Access denied (phase 4). [id "7100205"] [msg "阻断响应体明文私钥外泄"] [severity "critical"] [tag "jiuzhang-custom"] [tag "INFORMATION_DISCLOSURE"]`},
		},
	})
	if err != nil {
		t.Fatalf("marshal pem audit: %v", err)
	}
	evt, err := ParseAuditLine(auditJSON, "node-01")
	if err != nil {
		t.Fatalf("ParseAuditLine(pem): %v", err)
	}
	if strings.Contains(evt.ResponseBody, "MIIEowIBAAKCAQEA7SecretBodyLine1") || strings.Contains(evt.ResponseBody, "SecretBodyLine2") {
		t.Errorf("response_body leaked PEM private key body: %s", evt.ResponseBody)
	}
	wantFull := "leak:\n-----BEGIN RSA PRIVATE KEY-----\n[masked]\n-----END RSA PRIVATE KEY-----\nfooter"
	if evt.ResponseBody != wantFull {
		t.Errorf("response_body = %q, want %q", evt.ResponseBody, wantFull)
	}

	// 2. 截断无 END 行：掩码至末尾
	truncatedPEM := "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAtruncatedSecret"
	gotTrunc := maskBody(truncatedPEM)
	if strings.Contains(gotTrunc, "b3BlbnNzaC1rZXktdjE") || strings.Contains(gotTrunc, "truncatedSecret") {
		t.Errorf("truncated PEM leaked key material: %q", gotTrunc)
	}
	if gotTrunc != "-----BEGIN OPENSSH PRIVATE KEY-----\n[masked]" {
		t.Errorf("truncated PEM = %q, want header + [masked]", gotTrunc)
	}

	// 3. JSON 非敏感键内嵌 PEM 私钥字符串
	jsonPEM := `{"bundle":"-----BEGIN EC PRIVATE KEY-----\nMHcCAQEEISecretECKeyMaterial\n-----END EC PRIVATE KEY-----","ok":true}`
	gotJSON := maskBody(jsonPEM)
	if strings.Contains(gotJSON, "MHcCAQEEISecretECKeyMaterial") {
		t.Errorf("JSON embedded PEM leaked key material: %s", gotJSON)
	}
	if !strings.Contains(gotJSON, "-----BEGIN EC PRIVATE KEY-----") || !strings.Contains(gotJSON, "[masked]") || !strings.Contains(gotJSON, "-----END EC PRIVATE KEY-----") {
		t.Errorf("JSON embedded PEM did not preserve PEM boundaries with [masked]: %s", gotJSON)
	}
}
