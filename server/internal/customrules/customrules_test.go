package customrules

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func validRule() *CustomRule {
	return &CustomRule{
		RuleID:          7100001,
		Name:            "测试SQLi规则",
		AttackType:      "SQL_INJECTION",
		Severity:        "CRITICAL",
		Phase:           2,
		Operator:        "rx",
		OperatorValue:   `(?i)union\s+select`,
		TargetVariables: []string{"ARGS"},
		Action:          "BLOCK",
	}
}

func TestValidateInputValid(t *testing.T) {
	gen, err := ValidateInput(validRule())
	if err != nil {
		t.Fatalf("valid rule rejected: %v", err)
	}
	if !strings.Contains(gen, "id:7100001") {
		t.Errorf("generated rule missing id: %s", gen)
	}
	if !strings.Contains(gen, "deny") {
		t.Errorf("BLOCK action should produce deny: %s", gen)
	}
	if !strings.Contains(gen, "phase:2") {
		t.Errorf("missing phase: %s", gen)
	}
}

func TestIDOutOfRange(t *testing.T) {
	r := validRule()
	r.RuleID = 942100 // CRS 段，非法
	if _, err := ValidateInput(r); err == nil {
		t.Error("CRS-range id should be rejected")
	}
	r.RuleID = 7100000
	if _, err := ValidateInput(r); err != nil {
		t.Errorf("boundary id 7100000 should pass: %v", err)
	}
	r.RuleID = 7199999
	if _, err := ValidateInput(r); err != nil {
		t.Errorf("boundary id 7199999 should pass: %v", err)
	}
}

func TestDangerousContent(t *testing.T) {
	dangerous := []string{
		"@exec(/bin/cat)",
		"`cat /etc/passwd`",
		"$(cat /etc/passwd)",
		"/etc/passwd",
		"@pmFromFile /etc/hosts",
	}
	for _, d := range dangerous {
		r := validRule()
		r.OperatorValue = d
		if _, err := ValidateInput(r); err == nil {
			t.Errorf("dangerous content %q should be rejected", d)
		}
	}
}

func TestDisallowedOperator(t *testing.T) {
	r := validRule()
	r.Operator = "pmFromFile"
	if _, err := ValidateInput(r); err == nil {
		t.Error("pmFromFile should be rejected (arbitrary file read)")
	}
	r.Operator = "shell_exec"
	if _, err := ValidateInput(r); err == nil {
		t.Error("shell operator should be rejected")
	}
}

func TestDisallowedVariable(t *testing.T) {
	r := validRule()
	r.TargetVariables = []string{"REQUEST_BODY_RAW"}
	if _, err := ValidateInput(r); err == nil {
		t.Error("unsupported variable should be rejected")
	}
	r.TargetVariables = []string{}
	if _, err := ValidateInput(r); err == nil {
		t.Error("empty variables should be rejected")
	}
}

// TestTargetVariablesSecLangInjection 回归：TargetVariables 曾只看 : 前缀白名单，
// GenerateSecLang 以 | 原样拼接，含换行的变量可注入独立 SecLang 指令行关停 WAF。
func TestTargetVariablesSecLangInjection(t *testing.T) {
	malicious := []string{
		"ARGS:x\nSecAction \"ctl:ruleEngine=Off\"", // 换行注入新指令
		"ARGS:x\r\nSecRule REQUEST_URI \"@rx .*\" \"id:1,ctl:ruleRemoveById=949110\"",
		"ARGS\" \"@rx .*\" \"pass", // 引号闭合注入
		"ARGS|REQUEST_URI",         // 管道符拼接注入（绕过白名单扩面）
		"ARGS:",                    // 空选择器
		"ARGS:x y",                 // 空白
		"ARGS:\t",                  // 制表符
		"args",                     // 小写变量名（白名单外且不合形态）
		"ARGS:x\x7f",               // DEL 控制字符
		"ARGS:x`id`",               // 反引号
		"ARGS:${x}",                // 变量引用
	}
	for _, v := range malicious {
		r := validRule()
		r.TargetVariables = []string{v}
		if _, err := ValidateInput(r); err == nil {
			t.Errorf("malicious variable %q should be rejected", v)
		}
	}
	// 合法形态不受影响
	for _, v := range []string{"ARGS", "REQUEST_HEADERS:User-Agent", "ARGS_GET:foo.bar-1_2", "QUERY_STRING"} {
		r := validRule()
		r.TargetVariables = []string{v}
		gen, err := ValidateInput(r)
		if err != nil {
			t.Errorf("variable %q should pass: %v", v, err)
			continue
		}
		if strings.ContainsAny(gen, "\n\r") {
			t.Errorf("generated rule for %q contains control character: %q", v, gen)
		}
	}
	// 生成的 SecLang 单行性兜底校验：任意通过校验的变量组合输出不得含换行
	r := validRule()
	r.TargetVariables = []string{"ARGS", "REQUEST_HEADERS:X-Token"}
	gen, err := ValidateInput(r)
	if err != nil {
		t.Fatalf("ValidateInput: %v", err)
	}
	if strings.ContainsAny(gen, "\n\r") {
		t.Errorf("generated rule must be single-line: %q", gen)
	}
}

// TestJSONRoundTrip 回归：手写 JSON 曾不转义反斜杠、按逗号裸切分，含 \ 或 , 的值损坏数据。
func TestJSONRoundTrip(t *testing.T) {
	values := []string{`ARGS:\path\to`, "a,b", `quote"inside`, "普通值", `tail\`}
	got := fromJSON([]byte(mustJSON(values)))
	if len(got) != len(values) {
		t.Fatalf("round trip length = %d, want %d (%v)", len(got), len(values), got)
	}
	for i := range values {
		if got[i] != values[i] {
			t.Errorf("round trip[%d] = %q, want %q", i, got[i], values[i])
		}
	}
	if got := fromJSON([]byte(mustJSON(nil))); got != nil {
		t.Errorf("empty slice should round trip to nil, got %v", got)
	}
	if got := fromJSON([]byte("null")); got != nil {
		t.Errorf("null should decode to nil, got %v", got)
	}
	if got := fromJSON(nil); got != nil {
		t.Errorf("empty data should decode to nil, got %v", got)
	}
}

func TestDisallowedAction(t *testing.T) {
	r := validRule()
	r.Action = "EXEC"
	if _, err := ValidateInput(r); err == nil {
		t.Error("non-whitelist action should be rejected")
	}
}

// TestVulnIDsValidation CNNVD 兼容性 P1：编号格式校验矩阵（合法/非法/大小写/重复）。
func TestVulnIDsValidation(t *testing.T) {
	r := validRule()
	r.CNNVDIDs = []string{"cnnvd-202401-2345", "CNNVD-202401-2345 ", "CNNVD-202402-0007"}
	r.CVEIDs = []string{"cve-2024-0001", "CVE-2024-0001"}
	if _, err := ValidateInput(r); err != nil {
		t.Fatalf("valid vuln ids rejected: %v", err)
	}
	// 就地规范化：大写归一 + 去重保序
	if got := strings.Join(r.CNNVDIDs, ","); got != "CNNVD-202401-2345,CNNVD-202402-0007" {
		t.Errorf("cnnvd_ids not normalized: %v", r.CNNVDIDs)
	}
	if got := strings.Join(r.CVEIDs, ","); got != "CVE-2024-0001" {
		t.Errorf("cve_ids not normalized: %v", r.CVEIDs)
	}

	badCNNVD := []string{"CNNVD-20241-2345", "CNNVD-202401-23", "CVE-2024-0001", "CNNVD_202401_2345", ""}
	for _, v := range badCNNVD {
		r := validRule()
		r.CNNVDIDs = []string{v}
		if _, err := ValidateInput(r); err == nil {
			t.Errorf("invalid cnnvd id %q should be rejected", v)
		}
	}
	badCVE := []string{"CVE-24-0001", "CVE-2024-001", "CNNVD-202401-2345", "CVE20240001"}
	for _, v := range badCVE {
		r := validRule()
		r.CVEIDs = []string{v}
		if _, err := ValidateInput(r); err == nil {
			t.Errorf("invalid cve id %q should be rejected", v)
		}
	}
	// 缺省空数组通过且不产生 null 语义
	r = validRule()
	if _, err := ValidateInput(r); err != nil {
		t.Fatalf("nil vuln ids should pass: %v", err)
	}
	if r.CNNVDIDs == nil || r.CVEIDs == nil {
		t.Error("normalized vuln ids must be empty slice, not nil")
	}
}

// TestScanRuleVulnIDsNonNull 契约：编号列读出空恒为 [] 非 nil（JSON 序列化为 []）。
func TestScanRuleVulnIDsNonNull(t *testing.T) {
	r := &CustomRule{}
	fillJSONFields(r, nil, nil, nil, nil, nil)
	if r.CNNVDIDs == nil || r.CVEIDs == nil {
		t.Error("cnnvd_ids/cve_ids must default to empty slice")
	}
	fillJSONFields(r, nil, nil, []byte(`["CNNVD-202401-2345"]`), []byte(`["CVE-2024-0001"]`), nil)
	if len(r.CNNVDIDs) != 1 || r.CNNVDIDs[0] != "CNNVD-202401-2345" {
		t.Errorf("cnnvd_ids decode wrong: %v", r.CNNVDIDs)
	}
	if len(r.CVEIDs) != 1 || r.CVEIDs[0] != "CVE-2024-0001" {
		t.Errorf("cve_ids decode wrong: %v", r.CVEIDs)
	}
}

func TestInvalidRegex(t *testing.T) {
	r := validRule()
	r.OperatorValue = "(?i)(unclosed"
	if _, err := ValidateInput(r); err == nil {
		t.Error("invalid regex should be rejected")
	}
}

func TestSecLangEscaping(t *testing.T) {
	// C-05: Name 含双引号、反斜杠或控制字符必须在 ValidateInput 阶段被拒绝
	for _, badName := range []string{
		"test\"quote",
		"test\\backslash",
		"test\nnewline",
		"test\rcr",
		"test\x00nul",
		"test\x7fdel",
	} {
		r := validRule()
		r.Name = badName
		if _, err := ValidateInput(r); err == nil {
			t.Errorf("Name %q should be rejected by ValidateInput", badName)
		}
	}
	// 单引号在合法 Name 中仍可安全转义
	r := validRule()
	r.Name = "user's sql rule"
	gen, err := ValidateInput(r)
	if err != nil {
		t.Fatalf("ValidateInput with single quote in Name: %v", err)
	}
	if !strings.Contains(gen, `msg:'user\'s sql rule'`) {
		t.Errorf("expected escaped single quote in msg: %s", gen)
	}
	// 纵深兜底：直接调用 GenerateSecLang 时也不得留下控制字符、双引号或尾部反斜杠
	direct := GenerateSecLang(7100001, "a\"b\\c\nd", []string{"ARGS"}, "contains", "foo\\", "BLOCK", "HIGH", 2, `SQLI\`, []string{",ctl:ruleEngine=Off"})
	if strings.ContainsAny(direct, "\n\r") {
		t.Errorf("direct GenerateSecLang contains control char: %q", direct)
	}
	if strings.Contains(direct, `foo\"`) {
		t.Errorf("direct GenerateSecLang allowed trailing backslash to escape closing quote: %q", direct)
	}
	if strings.Contains(direct, `tag:'SQLI\`) {
		t.Errorf("direct GenerateSecLang preserved backslash in tag: %q", direct)
	}
}

func TestC05SecLangActionInjectionAndTrailingBackslashRejected(t *testing.T) {
	// 场景1：trailing-backslash attack_type + `,ctl:ruleEngine=Off` tag 注入
	r := validRule()
	r.AttackType = `SQLI\`
	r.Tags = []string{",ctl:ruleEngine=Off"}
	if _, err := ValidateInput(r); err == nil {
		t.Fatal("trailing-backslash attack_type with ctl tag injection must be rejected")
	}

	// 单独测试 AttackType 严格白名单与危险内容
	for _, badType := range []string{
		`SQLI\`,
		`SQLI"`,
		"SQLI'",
		"SQLI,ctl:ruleEngine=Off",
		"SQLI\nSecAction",
		"/etc/passwd",
		strings.Repeat("A", 65),
	} {
		r := validRule()
		r.AttackType = badType
		if _, err := ValidateInput(r); err == nil {
			t.Errorf("malicious AttackType %q should be rejected", badType)
		}
	}

	// 单独测试 Tags 严格白名单与危险内容
	for _, badTag := range []string{
		",ctl:ruleEngine=Off",
		`tag\`,
		`tag"`,
		"tag'",
		"tag\nnewline",
		"tag\x7f",
		"/etc/shadow",
		"",
		strings.Repeat("t", 65),
	} {
		r := validRule()
		r.Tags = []string{badTag}
		if _, err := ValidateInput(r); err == nil {
			t.Errorf("malicious Tag %q should be rejected", badTag)
		}
	}

	// 合法 AttackType / Tags 通过
	rOK := validRule()
	rOK.AttackType = "OWASP_CRS/SQLI:v1.0"
	rOK.Tags = []string{"attack-sqli", "app:portal 1.0"}
	if _, err := ValidateInput(rOK); err != nil {
		t.Fatalf("valid AttackType/Tags rejected: %v", err)
	}

	// 场景2：非正则操作符尾部奇数个反斜杠会吞并闭合双引号导致 Coraza 编译失败/注入
	for _, op := range []string{"contains", "streq", "beginsWith", "endsWith", "pm"} {
		for _, badVal := range []string{`foo\`, `foo\\\`, `\`, "foo\x00bar", "foo\tbar"} {
			r := validRule()
			r.Operator = op
			r.OperatorValue = badVal
			if _, err := ValidateInput(r); err == nil {
				t.Errorf("operator %s with %q should be rejected", op, badVal)
			}
		}
		// 偶数个反斜杠结尾（不会转义闭合引号）允许通过
		rEven := validRule()
		rEven.Operator = op
		rEven.OperatorValue = `foo\\`
		if _, err := ValidateInput(rEven); err != nil {
			t.Errorf("operator %s with even trailing backslashes should pass: %v", op, err)
		}
	}
}

func TestSecLangRegexEscapingPreservesBackslashesAndRejectsInjection(t *testing.T) {
	r := validRule()
	r.OperatorValue = `^hello\s+world$`
	gen, err := ValidateInput(r)
	if err != nil {
		t.Fatalf("ValidateInput: %v", err)
	}
	if !strings.Contains(gen, `@rx ^hello\s+world$`) {
		t.Fatalf("regex backslash semantics changed: %s", gen)
	}
	if strings.Contains(gen, `\\s`) {
		t.Fatalf("regex backslash was doubled: %s", gen)
	}

	r.OperatorValue = "safe\"\nSecAction id:999"
	if _, err := ValidateInput(r); err == nil {
		t.Fatal("operator value with quote/newline must be rejected")
	}
}

func TestGenerateActions(t *testing.T) {
	actions := map[string]string{
		"BLOCK":   "deny",
		"OBSERVE": "pass",
		"LOG":     "log",
	}
	for action, expect := range actions {
		r := validRule()
		r.Action = action
		gen, err := ValidateInput(r)
		if err != nil {
			t.Fatalf("%s: %v", action, err)
		}
		if !strings.Contains(gen, expect) {
			t.Errorf("action %s should contain %q: %s", action, expect, gen)
		}
		if action == "OBSERVE" && strings.Contains(gen, "ctl:ruleEngine=DetectionOnly") {
			t.Errorf("OBSERVE must not disable the whole transaction: %s", gen)
		}
	}
}

func TestInferPhase(t *testing.T) {
	cases := []struct {
		name string
		vars []string
		want int
	}{
		{"empty defaults to phase 1", nil, 1},
		{"REQUEST_URI header only", []string{"REQUEST_URI"}, 1},
		{"ARGS_GET header only", []string{"ARGS_GET", "ARGS_GET:id"}, 1},
		{"headers and cookies only", []string{"REQUEST_HEADERS:User-Agent", "REQUEST_COOKIES:sid", "HTTP_USER_AGENT", "QUERY_STRING", "REMOTE_ADDR", "REQUEST_METHOD", "REQUEST_FILENAME", "REQUEST_BASENAME", "CONTENT_TYPE", "REQUEST_PROTOCOL", "REQUEST_LINE", "REQUEST_HEADERS_NAMES"}, 1},
		{"REQUEST_BODY", []string{"REQUEST_BODY"}, 2},
		{"ARGS_POST", []string{"ARGS_POST"}, 2},
		{"ARGS", []string{"ARGS"}, 2},
		{"ARGS_NAMES", []string{"ARGS_NAMES"}, 2},
		{"selector ARGS:id", []string{"ARGS:id"}, 2},
		{"selector ARGS_POST:comment", []string{"ARGS_POST:comment"}, 2},
		{"selector ARGS_NAMES:key", []string{"ARGS_NAMES:key"}, 2},
		{"mixed header and body", []string{"REQUEST_URI", "HTTP_USER_AGENT", "ARGS:id"}, 2},
		{"mixed header and REQUEST_BODY", []string{"REQUEST_HEADERS:Host", "REQUEST_BODY"}, 2},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := InferPhase(tc.vars); got != tc.want {
				t.Errorf("InferPhase(%v) = %d, want %d", tc.vars, got, tc.want)
			}
		})
	}
}

func TestValidateInputAutoInferPhase(t *testing.T) {
	t.Run("header-only vars derive phase 1", func(t *testing.T) {
		r := validRule()
		r.Phase = 0
		r.TargetVariables = []string{"REQUEST_URI", "REQUEST_HEADERS:User-Agent"}
		gen, err := ValidateInput(r)
		if err != nil {
			t.Fatalf("ValidateInput failed: %v", err)
		}
		if r.Phase != 1 {
			t.Errorf("r.Phase = %d, want 1", r.Phase)
		}
		if !strings.Contains(gen, "phase:1") {
			t.Errorf("generated rule should contain phase:1, got: %s", gen)
		}
	})

	t.Run("body vars derive phase 2", func(t *testing.T) {
		for _, vars := range [][]string{
			{"REQUEST_BODY"},
			{"ARGS_POST"},
			{"ARGS:id"},
			{"REQUEST_URI", "ARGS_NAMES"},
		} {
			r := validRule()
			r.Phase = 0
			r.TargetVariables = vars
			gen, err := ValidateInput(r)
			if err != nil {
				t.Fatalf("ValidateInput(%v) failed: %v", vars, err)
			}
			if r.Phase != 2 {
				t.Errorf("vars=%v: r.Phase = %d, want 2", vars, r.Phase)
			}
			if !strings.Contains(gen, "phase:2") {
				t.Errorf("vars=%v: generated rule should contain phase:2, got: %s", vars, gen)
			}
		}
	})

	t.Run("invalid target variable rejected before phase inference", func(t *testing.T) {
		r := validRule()
		r.Phase = 0
		r.TargetVariables = []string{"INVALID_VAR"}
		if _, err := ValidateInput(r); err == nil {
			t.Fatal("invalid target variable should be rejected")
		}
		if r.Phase != 0 {
			t.Errorf("phase should not be mutated on target variable validation failure, got %d", r.Phase)
		}
	})
}

func TestValidateInputExplicitPhaseCompatibility(t *testing.T) {
	for phase := 1; phase <= 5; phase++ {
		r := validRule()
		r.Phase = phase
		r.TargetVariables = []string{"REQUEST_URI"}
		gen, err := ValidateInput(r)
		if err != nil {
			t.Fatalf("explicit phase %d should be allowed: %v", phase, err)
		}
		if r.Phase != phase {
			t.Errorf("explicit phase %d was mutated to %d", phase, r.Phase)
		}
		want := "phase:" + string(rune('0'+phase))
		if !strings.Contains(gen, want) {
			t.Errorf("generated rule missing %s: %s", want, gen)
		}
	}

	for _, badPhase := range []int{-1, 6, 99} {
		r := validRule()
		r.Phase = badPhase
		if _, err := ValidateInput(r); err == nil {
			t.Errorf("phase %d should be rejected", badPhase)
		}
	}
}

func TestHandlerValidateAutoPhase(t *testing.T) {
	h := NewHandler(nil, nil)

	callValidate := func(body string) (bool, string, string) {
		t.Helper()
		req := httptest.NewRequest(http.MethodPost, "/api/v1/custom-rules/new/validate", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		h.Validate(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
		}
		var env struct {
			Data struct {
				Valid         bool   `json:"valid"`
				Error         string `json:"error"`
				GeneratedRule string `json:"generated_rule"`
			} `json:"data"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil {
			t.Fatalf("unmarshal response: %v (%s)", err, rec.Body.String())
		}
		return env.Data.Valid, env.Data.GeneratedRule, env.Data.Error
	}

	// 1. 缺省 phase + 请求头变量 -> 自动推导 phase:1
	valid, gen, errMsg := callValidate(`{"rule_id":7100001,"name":"header rule","operator":"rx","operator_value":"admin","target_variables":["REQUEST_URI"],"action":"BLOCK"}`)
	if !valid || !strings.Contains(gen, "phase:1") {
		t.Errorf("omitted phase + REQUEST_URI: valid=%v gen=%q err=%q", valid, gen, errMsg)
	}

	// 2. 缺省 phase + 请求体变量 -> 自动推导 phase:2
	valid, gen, errMsg = callValidate(`{"rule_id":7100002,"name":"body rule","operator":"rx","operator_value":"(?i)union","target_variables":["REQUEST_BODY"],"action":"BLOCK"}`)
	if !valid || !strings.Contains(gen, "phase:2") {
		t.Errorf("omitted phase + REQUEST_BODY: valid=%v gen=%q err=%q", valid, gen, errMsg)
	}

	// 3. phase=0 + ARGS:id -> 自动推导 phase:2
	valid, gen, errMsg = callValidate(`{"rule_id":7100003,"name":"args rule","phase":0,"operator":"contains","operator_value":"test","target_variables":["ARGS:id"],"action":"BLOCK"}`)
	if !valid || !strings.Contains(gen, "phase:2") {
		t.Errorf("phase=0 + ARGS:id: valid=%v gen=%q err=%q", valid, gen, errMsg)
	}

	// 4. 显式 phase=3 保持向后兼容
	valid, gen, errMsg = callValidate(`{"rule_id":7100004,"name":"explicit phase","phase":3,"operator":"contains","operator_value":"test","target_variables":["REQUEST_URI"],"action":"OBSERVE"}`)
	if !valid || !strings.Contains(gen, "phase:3") {
		t.Errorf("explicit phase=3: valid=%v gen=%q err=%q", valid, gen, errMsg)
	}

	// 5. 非法 phase=-1 / 6 拒绝
	valid, _, _ = callValidate(`{"rule_id":7100005,"name":"bad phase","phase":-1,"operator":"contains","operator_value":"test","target_variables":["REQUEST_URI"],"action":"BLOCK"}`)
	if valid {
		t.Error("phase=-1 should fail validation")
	}
	valid, _, _ = callValidate(`{"rule_id":7100006,"name":"bad phase 6","phase":6,"operator":"contains","operator_value":"test","target_variables":["REQUEST_URI"],"action":"BLOCK"}`)
	if valid {
		t.Error("phase=6 should fail validation")
	}

	// 6. 响应头变量自动推导 phase:3，响应体变量自动推导 phase:4
	valid, gen, errMsg = callValidate(`{"rule_id":7100007,"name":"resp status","operator":"rx","operator_value":"^5\\d{2}$","target_variables":["RESPONSE_STATUS"],"action":"OBSERVE"}`)
	if !valid || !strings.Contains(gen, "phase:3") {
		t.Errorf("omitted phase + RESPONSE_STATUS: valid=%v gen=%q err=%q", valid, gen, errMsg)
	}
	valid, gen, errMsg = callValidate(`{"rule_id":7100008,"name":"resp body","operator":"contains","operator_value":"SQLSTATE","target_variables":["RESPONSE_BODY"],"action":"BLOCK"}`)
	if !valid || !strings.Contains(gen, "phase:4") {
		t.Errorf("omitted phase + RESPONSE_BODY: valid=%v gen=%q err=%q", valid, gen, errMsg)
	}

	// 7. 混选请求与响应变量 / 非集合选择器 / 显式 phase 低于最小就绪阶段 -> valid=false
	valid, _, errMsg = callValidate(`{"rule_id":7100009,"name":"mixed","operator":"contains","operator_value":"x","target_variables":["REQUEST_URI","RESPONSE_BODY"],"action":"OBSERVE"}`)
	if valid || !strings.Contains(errMsg, "混选") {
		t.Errorf("mixed request/response should fail with clear msg: valid=%v err=%q", valid, errMsg)
	}
	valid, _, errMsg = callValidate(`{"rule_id":7100010,"name":"bad selector","operator":"contains","operator_value":"x","target_variables":["RESPONSE_BODY:foo"],"action":"BLOCK"}`)
	if valid || !strings.Contains(errMsg, "选择器") {
		t.Errorf("non-selectable RESPONSE_BODY:foo should fail: valid=%v err=%q", valid, errMsg)
	}
	valid, _, errMsg = callValidate(`{"rule_id":7100011,"name":"phase too low","phase":2,"operator":"contains","operator_value":"x","target_variables":["RESPONSE_BODY"],"action":"BLOCK"}`)
	if valid || !strings.Contains(errMsg, "阶段 4") {
		t.Errorf("phase=2 with RESPONSE_BODY should fail: valid=%v err=%q", valid, errMsg)
	}
}

func TestInferPhaseResponseVariables(t *testing.T) {
	cases := []struct {
		name string
		vars []string
		want int
	}{
		{"RESPONSE_STATUS", []string{"RESPONSE_STATUS"}, 3},
		{"RESPONSE_HEADERS", []string{"RESPONSE_HEADERS"}, 3},
		{"RESPONSE_HEADERS with selector", []string{"RESPONSE_HEADERS:Access-Control-Allow-Origin"}, 3},
		{"RESPONSE_HEADERS_NAMES", []string{"RESPONSE_HEADERS_NAMES"}, 3},
		{"RESPONSE_CONTENT_TYPE", []string{"RESPONSE_CONTENT_TYPE"}, 3},
		{"RESPONSE_PROTOCOL", []string{"RESPONSE_PROTOCOL"}, 3},
		{"RESPONSE_BODY", []string{"RESPONSE_BODY"}, 4},
		{"RESPONSE_CONTENT_LENGTH", []string{"RESPONSE_CONTENT_LENGTH"}, 4},
		{"mixed response header and body", []string{"RESPONSE_STATUS", "RESPONSE_BODY"}, 4},
		{"mixed response header and content length", []string{"RESPONSE_HEADERS:Content-Type", "RESPONSE_CONTENT_LENGTH"}, 4},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := InferPhase(tc.vars); got != tc.want {
				t.Errorf("InferPhase(%v) = %d, want %d", tc.vars, got, tc.want)
			}
		})
	}
}

func TestResponseVariablesWhitelistAndRejectUnsupported(t *testing.T) {
	// 7 个 Coraza v3.7.0 实测合法响应变量全部通过
	allowedResp := []struct {
		variable  string
		wantPhase int
	}{
		{"RESPONSE_STATUS", 3},
		{"RESPONSE_HEADERS", 3},
		{"RESPONSE_HEADERS:X-Debug-Token", 3},
		{"RESPONSE_HEADERS_NAMES", 3},
		{"RESPONSE_HEADERS_NAMES:X-Debug", 3},
		{"RESPONSE_CONTENT_TYPE", 3},
		{"RESPONSE_PROTOCOL", 3},
		{"RESPONSE_BODY", 4},
		{"RESPONSE_CONTENT_LENGTH", 4},
	}
	for _, tc := range allowedResp {
		r := validRule()
		r.Phase = 0
		r.TargetVariables = []string{tc.variable}
		r.Operator = "contains"
		r.OperatorValue = "canary"
		gen, err := ValidateInput(r)
		if err != nil {
			t.Errorf("allowed response variable %q rejected: %v", tc.variable, err)
			continue
		}
		if r.Phase != tc.wantPhase {
			t.Errorf("variable %q inferred phase=%d, want %d", tc.variable, r.Phase, tc.wantPhase)
		}
		if !strings.HasPrefix(gen, "SecRule "+tc.variable+" ") {
			t.Errorf("generated rule for %q unexpected prefix: %s", tc.variable, gen)
		}
	}

	// 不支持/未实现/内部变量必须拒绝
	for _, bad := range []string{"STATUS_LINE", "TX", "TX:0", "ENV", "ENV:PATH", "RULE", "GEO", "RESPONSE_XML", "RESPONSE_ARGS"} {
		r := validRule()
		r.Phase = 0
		r.TargetVariables = []string{bad}
		if _, err := ValidateInput(r); err == nil {
			t.Errorf("disallowed variable %q should be rejected", bad)
		}
	}
}

func TestSelectableVariablesValidation(t *testing.T) {
	// 集合类变量允许 :selector
	validSelectors := []string{
		"ARGS:id",
		"ARGS_GET:page",
		"ARGS_POST:comment",
		"ARGS_NAMES:user_id",
		"REQUEST_HEADERS:User-Agent",
		"REQUEST_HEADERS_NAMES:X-Custom",
		"REQUEST_COOKIES:session_id",
		"RESPONSE_HEADERS:Access-Control-Allow-Origin",
		"RESPONSE_HEADERS:Set-Cookie",
		"RESPONSE_HEADERS_NAMES:X-Debug",
	}
	for _, v := range validSelectors {
		r := validRule()
		r.Phase = 0
		r.TargetVariables = []string{v}
		r.Operator = "contains"
		r.OperatorValue = "test"
		if _, err := ValidateInput(r); err != nil {
			t.Errorf("selectable variable %q should pass: %v", v, err)
		}
	}

	// 非集合变量带 :selector 必须拒绝（Coraza rule_parser.go 会拒载）
	nonSelectable := []string{
		"RESPONSE_BODY:foo",
		"RESPONSE_STATUS:200",
		"RESPONSE_CONTENT_TYPE:json",
		"RESPONSE_CONTENT_LENGTH:100",
		"RESPONSE_PROTOCOL:1",
		"REQUEST_URI:path",
		"REQUEST_BODY:raw",
		"REQUEST_METHOD:GET",
		"QUERY_STRING:q",
		"REMOTE_ADDR:ip",
		"HTTP_USER_AGENT:ua",
		"CONTENT_TYPE:ct",
		"REQUEST_LINE:line",
	}
	for _, v := range nonSelectable {
		r := validRule()
		r.Phase = 0
		r.TargetVariables = []string{v}
		r.Operator = "contains"
		r.OperatorValue = "test"
		if _, err := ValidateInput(r); err == nil {
			t.Errorf("non-selectable variable %q must be rejected", v)
		}
	}

	// 非法选择器字符（空白、引号、管道、分号、换行等）必须拒绝
	maliciousSelectors := []string{
		"RESPONSE_HEADERS:X-Test;ctl:ruleEngine=Off",
		"RESPONSE_HEADERS:X-Test|RESPONSE_BODY",
		"RESPONSE_HEADERS:X-Test Foo",
		"RESPONSE_HEADERS:X-Test\"quote",
		"RESPONSE_HEADERS:X-Test\nSecAction",
		"RESPONSE_HEADERS:",
	}
	for _, v := range maliciousSelectors {
		r := validRule()
		r.Phase = 0
		r.TargetVariables = []string{v}
		r.Operator = "contains"
		r.OperatorValue = "test"
		if _, err := ValidateInput(r); err == nil {
			t.Errorf("malicious selector %q must be rejected", v)
		}
	}
}

func TestRejectMixedRequestAndResponseVariables(t *testing.T) {
	mixedCases := [][]string{
		{"REQUEST_URI", "RESPONSE_BODY"},
		{"ARGS", "RESPONSE_STATUS"},
		{"REQUEST_HEADERS:Host", "RESPONSE_HEADERS:X-Debug"},
		{"REQUEST_BODY", "RESPONSE_CONTENT_LENGTH"},
		{"RESPONSE_HEADERS_NAMES", "REMOTE_ADDR"},
	}
	for _, vars := range mixedCases {
		r := validRule()
		r.Phase = 0
		r.TargetVariables = vars
		r.Operator = "contains"
		r.OperatorValue = "canary"
		_, err := ValidateInput(r)
		if err == nil {
			t.Errorf("mixed request/response vars %v must be rejected", vars)
			continue
		}
		if !strings.Contains(err.Error(), "混选") {
			t.Errorf("mixed vars %v error should explain mixed direction, got: %v", vars, err)
		}
		if r.Phase != 0 {
			t.Errorf("phase must not be mutated on mixed vars error, got %d", r.Phase)
		}
	}
}

func TestExplicitPhaseLowerThanRequiredRejected(t *testing.T) {
	cases := []struct {
		name  string
		vars  []string
		phase int
		ok    bool
	}{
		{"REQUEST_BODY with phase 1 rejected", []string{"REQUEST_BODY"}, 1, false},
		{"ARGS with phase 1 rejected", []string{"ARGS"}, 1, false},
		{"REQUEST_BODY with phase 2 allowed", []string{"REQUEST_BODY"}, 2, true},
		{"RESPONSE_STATUS with phase 1 rejected", []string{"RESPONSE_STATUS"}, 1, false},
		{"RESPONSE_STATUS with phase 2 rejected", []string{"RESPONSE_STATUS"}, 2, false},
		{"RESPONSE_STATUS with phase 3 allowed", []string{"RESPONSE_STATUS"}, 3, true},
		{"RESPONSE_STATUS with phase 4 allowed", []string{"RESPONSE_STATUS"}, 4, true},
		{"RESPONSE_BODY with phase 1 rejected", []string{"RESPONSE_BODY"}, 1, false},
		{"RESPONSE_BODY with phase 2 rejected", []string{"RESPONSE_BODY"}, 2, false},
		{"RESPONSE_BODY with phase 3 rejected", []string{"RESPONSE_BODY"}, 3, false},
		{"RESPONSE_BODY with phase 4 allowed", []string{"RESPONSE_BODY"}, 4, true},
		{"RESPONSE_BODY with phase 5 allowed", []string{"RESPONSE_BODY"}, 5, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := validRule()
			r.Phase = tc.phase
			r.TargetVariables = tc.vars
			r.Operator = "contains"
			r.OperatorValue = "test"
			_, err := ValidateInput(r)
			if tc.ok && err != nil {
				t.Errorf("expected pass, got error: %v", err)
			}
			if !tc.ok && err == nil {
				t.Errorf("expected rejection for vars=%v phase=%d", tc.vars, tc.phase)
			}
		})
	}
}

func TestLegacyVariableNormalizationInSecLang(t *testing.T) {
	r1 := validRule()
	r1.Phase = 0
	r1.TargetVariables = []string{"HTTP_USER_AGENT"}
	r1.Operator = "contains"
	r1.OperatorValue = "sqlmap"
	gen1, err := ValidateInput(r1)
	if err != nil {
		t.Fatalf("HTTP_USER_AGENT should remain accepted for compatibility: %v", err)
	}
	if !strings.HasPrefix(gen1, "SecRule REQUEST_HEADERS:User-Agent ") {
		t.Errorf("HTTP_USER_AGENT must normalize to REQUEST_HEADERS:User-Agent in SecLang, got: %s", gen1)
	}
	if strings.Contains(gen1, "HTTP_USER_AGENT") {
		t.Errorf("generated SecLang must not emit raw HTTP_USER_AGENT: %s", gen1)
	}

	r2 := validRule()
	r2.Phase = 0
	r2.TargetVariables = []string{"CONTENT_TYPE", "REQUEST_URI"}
	r2.Operator = "contains"
	r2.OperatorValue = "xml"
	gen2, err := ValidateInput(r2)
	if err != nil {
		t.Fatalf("CONTENT_TYPE should remain accepted for compatibility: %v", err)
	}
	if !strings.HasPrefix(gen2, "SecRule REQUEST_HEADERS:Content-Type|REQUEST_URI ") {
		t.Errorf("CONTENT_TYPE must normalize to REQUEST_HEADERS:Content-Type in SecLang, got: %s", gen2)
	}
	if strings.Contains(gen2, "CONTENT_TYPE") {
		t.Errorf("generated SecLang must not emit raw CONTENT_TYPE: %s", gen2)
	}
}

// TestGuideCanonicalTenExamples 回归验证「填写说明」全部 10 个规范案例（5 请求 + 5 响应）：
// 与 web/src/pages/custom-rules/examples.ts 逐项对齐（含 Description 与 Tags），
// 必须 100% 通过 ValidateInput、自动推导出预期阶段，并生成单行合法 SecLang。
func TestGuideCanonicalTenExamples(t *testing.T) {
	examples := []struct {
		rule      CustomRule
		wantPhase int
		wantRule  string
	}{
		// 5 个请求检测案例
		{
			rule: CustomRule{
				RuleID: 7100101, Name: "阻断敏感管理路径探测",
				Description: "拦截访问 /admin、/actuator、/druid、/swagger-ui 等常见后台或调试路径的请求",
				AttackType:  "SCANNER_DETECTION", Severity: "WARNING",
				Operator: "rx", OperatorValue: `(?i)^/(?:admin|actuator|druid|swagger-ui)(?:/|$)`,
				TargetVariables: []string{"REQUEST_URI"}, Action: "BLOCK",
				Tags: []string{"admin-probe", "request"},
			},
			wantPhase: 1,
			wantRule:  `SecRule REQUEST_URI "@rx (?i)^/(?:admin|actuator|druid|swagger-ui)(?:/|$)" "id:7100101,phase:1,deny,status:403,log,msg:'阻断敏感管理路径探测',severity:'WARNING',tag:'jiuzhang-custom',tag:'SCANNER_DETECTION',tag:'admin-probe',tag:'request'"`,
		},
		{
			rule: CustomRule{
				RuleID: 7100102, Name: "拦截安全扫描器 User-Agent",
				Description: "识别并阻断携带 sqlmap、nikto、nuclei、masscan 等特征的扫描器请求",
				AttackType:  "SCANNER_DETECTION", Severity: "ERROR",
				Operator: "rx", OperatorValue: `(?i)(?:sqlmap|nikto|nuclei|masscan|acunetix|dirbuster)`,
				TargetVariables: []string{"REQUEST_HEADERS:User-Agent"}, Action: "BLOCK",
				Tags: []string{"scanner-ua", "request"},
			},
			wantPhase: 1,
			wantRule:  `SecRule REQUEST_HEADERS:User-Agent "@rx (?i)(?:sqlmap|nikto|nuclei|masscan|acunetix|dirbuster)" "id:7100102,phase:1,deny,status:403,log,msg:'拦截安全扫描器 User-Agent',severity:'ERROR',tag:'jiuzhang-custom',tag:'SCANNER_DETECTION',tag:'scanner-ua',tag:'request'"`,
		},
		{
			rule: CustomRule{
				RuleID: 7100103, Name: "拦截 SQL 联合查询注入",
				Description: "拦截请求参数中包含 UNION SELECT / UNION ALL SELECT 联合查询特征的 SQL 注入尝试",
				AttackType:  "SQL_INJECTION", Severity: "CRITICAL",
				Operator: "rx", OperatorValue: `(?i)\bunion\s+(?:all\s+)?select\b`,
				TargetVariables: []string{"ARGS"}, Action: "BLOCK",
				Tags: []string{"sqli-union", "request"},
			},
			wantPhase: 2,
			wantRule:  `SecRule ARGS "@rx (?i)\bunion\s+(?:all\s+)?select\b" "id:7100103,phase:2,deny,status:403,log,msg:'拦截 SQL 联合查询注入',severity:'CRITICAL',tag:'jiuzhang-custom',tag:'SQL_INJECTION',tag:'sqli-union',tag:'request'"`,
		},
		{
			rule: CustomRule{
				RuleID: 7100104, Name: "阻断云元数据 SSRF 探测",
				Description: "拦截 POST 请求体或表单参数中包含云元数据地址 169.254.169.254 的 SSRF 探测请求",
				AttackType:  "SSRF", Severity: "CRITICAL",
				Operator: "contains", OperatorValue: `169.254.169.254`,
				TargetVariables: []string{"REQUEST_BODY", "ARGS_POST"}, Action: "BLOCK",
				Tags: []string{"ssrf-metadata", "request"},
			},
			wantPhase: 2,
			wantRule:  `SecRule REQUEST_BODY|ARGS_POST "@contains 169.254.169.254" "id:7100104,phase:2,deny,status:403,log,msg:'阻断云元数据 SSRF 探测',severity:'CRITICAL',tag:'jiuzhang-custom',tag:'SSRF',tag:'ssrf-metadata',tag:'request'"`,
		},
		{
			rule: CustomRule{
				RuleID: 7100105, Name: "内置引擎检测请求参数 SQL 注入",
				Description: "使用内置 SQL 注入检测引擎观测全部请求参数中的 SQL 注入载荷（无需填写匹配内容）",
				AttackType:  "SQL_INJECTION", Severity: "ERROR",
				Operator: "detectSQLi", OperatorValue: "",
				TargetVariables: []string{"ARGS"}, Action: "OBSERVE",
				Tags: []string{"libinjection-sqli", "request"},
			},
			wantPhase: 2,
			wantRule:  `SecRule ARGS "@detectSQLi" "id:7100105,phase:2,pass,log,msg:'内置引擎检测请求参数 SQL 注入',severity:'ERROR',tag:'jiuzhang-custom',tag:'SQL_INJECTION',tag:'libinjection-sqli',tag:'request'"`,
		},
		// 5 个响应检测案例
		{
			rule: CustomRule{
				RuleID: 7100201, Name: "监测源站 5xx 异常响应",
				Description: "记录源站返回 5xx 状态码的响应事件，便于及时发现服务异常或探测引发的内部错误",
				AttackType:  "INFORMATION_DISCLOSURE", Severity: "WARNING",
				Operator: "rx", OperatorValue: `^5\d{2}$`,
				TargetVariables: []string{"RESPONSE_STATUS"}, Action: "OBSERVE",
				Tags: []string{"resp-5xx", "response"},
			},
			wantPhase: 3,
			wantRule:  `SecRule RESPONSE_STATUS "@rx ^5\d{2}$" "id:7100201,phase:3,pass,log,msg:'监测源站 5xx 异常响应',severity:'WARNING',tag:'jiuzhang-custom',tag:'INFORMATION_DISCLOSURE',tag:'resp-5xx',tag:'response'"`,
		},
		{
			rule: CustomRule{
				RuleID: 7100202, Name: "拦截内部调试响应头泄露",
				Description: "拦截响应中包含 X-Debug、X-Stacktrace、X-Internal 前缀调试响应头的返回包",
				AttackType:  "INFORMATION_DISCLOSURE", Severity: "ERROR",
				Operator: "rx", OperatorValue: `(?i)^x-(?:debug|stacktrace|internal)`,
				TargetVariables: []string{"RESPONSE_HEADERS_NAMES"}, Action: "BLOCK",
				Tags: []string{"resp-debug-header", "response"},
			},
			wantPhase: 3,
			wantRule:  `SecRule RESPONSE_HEADERS_NAMES "@rx (?i)^x-(?:debug|stacktrace|internal)" "id:7100202,phase:3,deny,status:403,log,msg:'拦截内部调试响应头泄露',severity:'ERROR',tag:'jiuzhang-custom',tag:'INFORMATION_DISCLOSURE',tag:'resp-debug-header',tag:'response'"`,
		},
		{
			rule: CustomRule{
				RuleID: 7100203, Name: "监测宽泛 CORS 响应头",
				Description: "观测源站返回 Access-Control-Allow-Origin: * 的宽泛跨域响应，辅助排查安全配置风险",
				AttackType:  "INFORMATION_DISCLOSURE", Severity: "WARNING",
				Operator: "streq", OperatorValue: `*`,
				TargetVariables: []string{"RESPONSE_HEADERS:Access-Control-Allow-Origin"}, Action: "OBSERVE",
				Tags: []string{"resp-cors-wildcard", "response"},
			},
			wantPhase: 3,
			wantRule:  `SecRule RESPONSE_HEADERS:Access-Control-Allow-Origin "@streq *" "id:7100203,phase:3,pass,log,msg:'监测宽泛 CORS 响应头',severity:'WARNING',tag:'jiuzhang-custom',tag:'INFORMATION_DISCLOSURE',tag:'resp-cors-wildcard',tag:'response'"`,
		},
		{
			rule: CustomRule{
				RuleID: 7100204, Name: "阻断数据库报错与堆栈泄露",
				Description: "拦截响应体中暴露的 SQLSTATE、MySQL/Oracle/PostgreSQL 报错及 Java 空指针堆栈信息",
				AttackType:  "INFORMATION_DISCLOSURE", Severity: "CRITICAL",
				Operator: "rx", OperatorValue: `(?i)(?:SQLSTATE\[[0-9A-Z]+\]|You have an error in your SQL syntax|ORA-\d{5}|pg_query\(\):|NullPointerException\s+at\s+)`,
				TargetVariables: []string{"RESPONSE_BODY"}, Action: "BLOCK",
				Tags: []string{"resp-db-leak", "response"},
			},
			wantPhase: 4,
			wantRule:  `SecRule RESPONSE_BODY "@rx (?i)(?:SQLSTATE\[[0-9A-Z]+\]|You have an error in your SQL syntax|ORA-\d{5}|pg_query\(\):|NullPointerException\s+at\s+)" "id:7100204,phase:4,deny,status:403,log,msg:'阻断数据库报错与堆栈泄露',severity:'CRITICAL',tag:'jiuzhang-custom',tag:'INFORMATION_DISCLOSURE',tag:'resp-db-leak',tag:'response'"`,
		},
		{
			rule: CustomRule{
				RuleID: 7100205, Name: "阻断响应体明文私钥外泄",
				Description: "阻断响应体中包含明文 PEM 私钥头（RSA/EC/OPENSSH PRIVATE KEY）的敏感内容外泄",
				AttackType:  "INFORMATION_DISCLOSURE", Severity: "CRITICAL",
				Operator: "rx", OperatorValue: `-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----`,
				TargetVariables: []string{"RESPONSE_BODY"}, Action: "BLOCK",
				Tags: []string{"resp-private-key", "response"},
			},
			wantPhase: 4,
			wantRule:  `SecRule RESPONSE_BODY "@rx -----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----" "id:7100205,phase:4,deny,status:403,log,msg:'阻断响应体明文私钥外泄',severity:'CRITICAL',tag:'jiuzhang-custom',tag:'INFORMATION_DISCLOSURE',tag:'resp-private-key',tag:'response'"`,
		},
	}

	for _, tc := range examples {
		t.Run(tc.rule.Name, func(t *testing.T) {
			r := tc.rule
			gen, err := ValidateInput(&r)
			if err != nil {
				t.Fatalf("canonical example %d (%s) failed ValidateInput: %v", r.RuleID, r.Name, err)
			}
			if r.Phase != tc.wantPhase {
				t.Errorf("phase = %d, want %d", r.Phase, tc.wantPhase)
			}
			if strings.ContainsAny(gen, "\r\n") {
				t.Errorf("generated rule must be single-line: %q", gen)
			}
			if gen != tc.wantRule {
				t.Errorf("generated rule mismatch:\ngot:  %s\nwant: %s", gen, tc.wantRule)
			}
		})
	}
}
