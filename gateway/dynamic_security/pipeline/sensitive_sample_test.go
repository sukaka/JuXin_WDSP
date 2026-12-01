package pipeline

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	dsctx "github.com/jiuzhang-waf/gateway/dynamic_security/context"
	"github.com/jiuzhang-waf/gateway/dynamic_security/decision"
	"github.com/jiuzhang-waf/gateway/dynamic_security/detectors"
	"github.com/jiuzhang-waf/gateway/dynamic_security/sampleseal"
)

func TestPipelineSensitiveSampleMaskAndSeal_FormXMLJSONQueryAndResponse(t *testing.T) {
	kp, err := sampleseal.GenerateKeyPair("pipe_k1")
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}
	sealer, err := sampleseal.NewSealer(kp.KID, kp.PublicKeyB64)
	if err != nil {
		t.Fatalf("NewSealer: %v", err)
	}

	// 1. Form 请求（即使未配置 SensitiveValueRules，RetainFormScalarValues 也已常开，可产脱敏与密文样本）
	formReq, _ := http.NewRequest(http.MethodPost, "http://h/v1/login", strings.NewReader("username=bob&password=FormSecret!2026"))
	formReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	formRes, err := Process(formReq, Config{Enabled: true, Mode: decision.ModeObserve, SensitiveSampleSealer: sealer}, nil)
	if err != nil {
		t.Fatalf("form Process: %v", err)
	}
	assertSealedMatch(t, formRes.Context.CopyMatches(), "sensitive.field", "form", "password", "REQUEST", "******", "FormSecret!2026", kp.PrivateKeyB64)

	// 2. XML 请求（RetainXMLScalarValues 常开，可产脱敏与密文样本）
	xmlReq, _ := http.NewRequest(http.MethodPost, "http://h/v1/soap", strings.NewReader(`<login><password>XmlSecret#42</password></login>`))
	xmlReq.Header.Set("Content-Type", "application/xml")
	xmlRes, err := Process(xmlReq, Config{Enabled: true, Mode: decision.ModeObserve, SensitiveSampleSealer: sealer}, nil)
	if err != nil {
		t.Fatalf("xml Process: %v", err)
	}
	assertSealedMatch(t, xmlRes.Context.CopyMatches(), "sensitive.field", "xml", "login.password", "REQUEST", "******", "XmlSecret#42", kp.PrivateKeyB64)

	// 3. Query + JSON + Custom Header 请求
	jsonReq, _ := http.NewRequest(http.MethodPost, "http://h/v1/auth?token=QueryTok_99", strings.NewReader(`{"password":"JsonPass_11","secret":null}`))
	jsonReq.Header.Set("Content-Type", "application/json")
	jsonReq.Header.Set("X-Api-Token", "HdrTok_77")
	jsonRes, err := Process(jsonReq, Config{
		Enabled:               true,
		Mode:                  decision.ModeObserve,
		SensitiveValueRules:   []detectors.SensitiveValueRule{{DataType: "phone", Regex: `^1[3-9]\d{9}$`, Locations: []string{"json", "header"}, Level: "SENSITIVE"}},
		SensitiveSampleSealer: sealer,
	}, nil)
	if err != nil {
		t.Fatalf("json Process: %v", err)
	}
	assertSealedMatch(t, jsonRes.Context.CopyMatches(), "sensitive.in_query", "query", "token", "REQUEST", "******", "QueryTok_99", kp.PrivateKeyB64)
	assertSealedMatch(t, jsonRes.Context.CopyMatches(), "sensitive.field", "json", "password", "REQUEST", "******", "JsonPass_11", kp.PrivateKeyB64)
	assertSealedMatch(t, jsonRes.Context.CopyMatches(), "sensitive.field", "header", "x-api-token", "REQUEST", "******", "HdrTok_77", kp.PrivateKeyB64)
	// null 字段只产 value_shape=null，不产 masked_sample/sealed_sample
	var sawNull bool
	for _, m := range jsonRes.Context.CopyMatches() {
		if m.RuleID == "sensitive.field" && m.Evidence["field"] == "secret" {
			sawNull = true
			if m.Evidence["value_shape"] != detectors.SensitiveValueShapeNull ||
				m.Evidence["masked_sample"] != "" || m.Evidence["sealed_sample"] != "" {
				t.Fatalf("null field evidence = %+v", m.Evidence)
			}
		}
	}
	if !sawNull {
		t.Fatalf("missing null secret match: %+v", jsonRes.Context.CopyMatches())
	}

	// 4. 响应侧 JSON 字段名命中 + 值级命中
	respCtx := dsctx.New("resp-seal-pipe", dsctx.DefaultParseLimits())
	respBody := `{"credentials":{"password":"RespPass!55","meta":{"k":"v"}},"contact":"13800138000"}`
	_, err = ProcessResponse(respCtx, ResponseInput{
		Status: 200, ContentType: "application/json", Body: []byte(respBody), BodySize: int64(len(respBody)),
	}, ResponseConfig{
		Mode:                  decision.ModeObserve,
		SensitiveValueRules:   responseBodySensitivePipelineRules(),
		SensitiveSampleSealer: sealer,
	})
	if err != nil {
		t.Fatalf("ProcessResponse: %v", err)
	}
	assertSealedMatch(t, respCtx.CopyMatches(), "sensitive.response_field", "response_body", "credentials.password", "RESPONSE", "******", "RespPass!55", kp.PrivateKeyB64)
	assertSealedMatch(t, respCtx.CopyMatches(), "sensitive.response_value", "response_body", "contact", "RESPONSE", "138****8000", "13800138000", kp.PrivateKeyB64)
}

func assertSealedMatch(t *testing.T, matches []dsctx.DetectorMatch, ruleID, location, field, direction, wantMasked, wantPlain, privKeyB64 string) {
	t.Helper()
	raw, err := json.Marshal(matches)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), wantPlain) {
		t.Fatalf("plaintext %q leaked into matches JSON: %s", wantPlain, raw)
	}
	for _, m := range matches {
		if m.RuleID == ruleID && m.Evidence["location"] == location && m.Evidence["field"] == field {
			if m.Evidence["masked_sample"] != wantMasked {
				t.Fatalf("%s.%s masked_sample = %q, want %q", location, field, m.Evidence["masked_sample"], wantMasked)
			}
			sealed := m.Evidence["sealed_sample"]
			if sealed == "" {
				t.Fatalf("%s.%s missing sealed_sample", location, field)
			}
			got, err := sampleseal.Open(sealed, privKeyB64, direction, sampleseal.CanonicalStructuredPath(location, field))
			if err != nil {
				t.Fatalf("%s.%s Open failed: %v", location, field, err)
			}
			if got.Value != wantPlain {
				t.Fatalf("%s.%s decrypted = %q, want %q", location, field, got.Value, wantPlain)
			}
			return
		}
	}
	t.Fatalf("match not found: rule=%s loc=%s field=%s; all=%+v", ruleID, location, field, matches)
}
