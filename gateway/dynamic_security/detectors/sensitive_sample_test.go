package detectors

import (
	"encoding/json"
	"strings"
	"testing"

	dsctx "github.com/jiuzhang-waf/gateway/dynamic_security/context"
	"github.com/jiuzhang-waf/gateway/dynamic_security/parser"
	"github.com/jiuzhang-waf/gateway/dynamic_security/response"
	"github.com/jiuzhang-waf/gateway/dynamic_security/sampleseal"
)

func testSampleSealPair(t *testing.T) (sampleseal.KeyPair, *sampleseal.Sealer) {
	t.Helper()
	kp, err := sampleseal.GenerateKeyPair("test_k1")
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}
	sealer, err := sampleseal.NewSealer(kp.KID, kp.PublicKeyB64)
	if err != nil {
		t.Fatalf("NewSealer: %v", err)
	}
	return kp, sealer
}

func TestCheckSensitiveDataWithSealer_RequestFieldNameAllLocations(t *testing.T) {
	kp, sealer := testSampleSealPair(t)
	ctx := dsctx.New("req-seal-all", dsctx.DefaultParseLimits())
	p := &parser.Parsed{
		Query: map[string]string{
			"pwd": "QuerySecret!1",
		},
		JSONFields: map[string]string{
			"user.password":    "string",
			"items[].token":    "null", // 首元素 null，应回退 items[1].token
			"user.phone":       "string",
			"empty_secret":     "string",
			"null_token":       "null",
			"nested_secret":    "object",
			"secret_list":      "array",
		},
		JSONValues: map[string]string{
			"user.password":    "JsonPass#99",
			"items[1].token":   "tok_arr_second_42",
			"user.phone":       "13800138000",
			"empty_secret":     "   ",
		},
		FormFields: map[string]string{
			"password": "string",
		},
		FormValues: map[string]string{
			"password": "FormPass@88",
		},
		XMLFields: map[string]string{
			"req.api_key": "string",
		},
		XMLValues: map[string]string{
			"req.api_key": "ak_xml_secret_77",
		},
		Headers: map[string]string{
			"x-access-token": "hdr_tok_66",
		},
	}

	CheckSensitiveDataWithSealer(ctx, p, defaultPatterns(t), phoneValueRules(t), sealer)

	secrets := []string{
		"QuerySecret!1", "JsonPass#99", "tok_arr_second_42",
		"13800138000", "FormPass@88", "ak_xml_secret_77", "hdr_tok_66",
	}
	rawMatches, err := json.Marshal(ctx.CopyMatches())
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range secrets {
		if strings.Contains(string(rawMatches), s) {
			t.Fatalf("plaintext %q leaked into matches JSON: %s", s, rawMatches)
		}
	}

	type wantWithValue struct {
		ruleID string
		masked string
		plain  string
	}
	wantValued := map[string]wantWithValue{
		"query.pwd":             {ruleID: "sensitive.in_query", masked: "******", plain: "QuerySecret!1"},
		"json.user.password":    {ruleID: "sensitive.field", masked: "******", plain: "JsonPass#99"},
		"json.items[].token":    {ruleID: "sensitive.field", masked: "******", plain: "tok_arr_second_42"},
		"json.user.phone":       {ruleID: "sensitive.field", masked: "138****8000", plain: "13800138000"},
		"form.password":         {ruleID: "sensitive.field", masked: "******", plain: "FormPass@88"},
		"xml.req.api_key":       {ruleID: "sensitive.field", masked: "******", plain: "ak_xml_secret_77"},
		"header.x-access-token": {ruleID: "sensitive.field", masked: "******", plain: "hdr_tok_66"},
	}
	wantShapes := map[string]string{
		"json.empty_secret":  SensitiveValueShapeEmpty,
		"json.null_token":    SensitiveValueShapeNull,
		"json.nested_secret": SensitiveValueShapeObject,
		"json.secret_list":   SensitiveValueShapeArray,
	}

	seenValued := map[string]bool{}
	seenShapes := map[string]bool{}
	for _, m := range ctx.CopyMatches() {
		path := sampleseal.CanonicalStructuredPath(m.Evidence["location"], m.Evidence["field"])
		if w, ok := wantValued[path]; ok && m.RuleID == w.ruleID {
			seenValued[path] = true
			if m.Evidence["masked_sample"] != w.masked {
				t.Fatalf("%s masked_sample = %q, want %q", path, m.Evidence["masked_sample"], w.masked)
			}
			if m.Evidence["value_shape"] != "" {
				t.Fatalf("%s must not set value_shape when scalar value present: %+v", path, m.Evidence)
			}
			sealed := m.Evidence["sealed_sample"]
			if sealed == "" {
				t.Fatalf("%s missing sealed_sample", path)
			}
			got, err := sampleseal.Open(sealed, kp.PrivateKeyB64, "REQUEST", path)
			if err != nil {
				t.Fatalf("%s Open failed: %v", path, err)
			}
			if got.Value != w.plain || got.Truncated {
				t.Fatalf("%s decrypted = %+v, want %q", path, got, w.plain)
			}
		}
		if ws, ok := wantShapes[path]; ok {
			seenShapes[path] = true
			if m.Evidence["value_shape"] != ws {
				t.Fatalf("%s value_shape = %q, want %q (ev=%+v)", path, m.Evidence["value_shape"], ws, m.Evidence)
			}
			if m.Evidence["masked_sample"] != "" || m.Evidence["sealed_sample"] != "" {
				t.Fatalf("%s without scalar value must not emit masked_sample/sealed_sample: %+v", path, m.Evidence)
			}
		}
	}
	for path := range wantValued {
		if !seenValued[path] {
			t.Fatalf("missing valued match for %s; all=%+v", path, ctx.CopyMatches())
		}
	}
	for path := range wantShapes {
		if !seenShapes[path] {
			t.Fatalf("missing shape match for %s; all=%+v", path, ctx.CopyMatches())
		}
	}
}

func TestAttachResponseFieldSampleAndResponseValueSealer(t *testing.T) {
	kp, sealer := testSampleSealPair(t)
	body := `{
		"auth": {"password": "RespPassword!1", "token": {"raw": "nested"}, "empty": "", "nil_secret": null},
		"users": [{"token": null}, {"token": "resp_tok_2"}],
		"contact": "13912345678",
		"tokens": ["a", "b"]
	}`
	fields, root, ok := response.ParseJSON([]byte(body), dsctx.DefaultParseLimits())
	if !ok {
		t.Fatal("parse response JSON failed")
	}

	// 1. 有值响应字段（直接标量 & 数组回退）
	for _, tc := range []struct {
		fieldPath string
		dataType  string
		masked    string
		plain     string
	}{
		{"auth.password", "credential", "******", "RespPassword!1"},
		{"users[].token", "credential", "******", "resp_tok_2"},
	} {
		ev := map[string]string{
			"field": tc.fieldPath, "data_type": tc.dataType,
			"location": "response_body", "direction": "RESPONSE",
		}
		AttachResponseFieldSample(ev, root, tc.fieldPath, fields[tc.fieldPath], tc.dataType, sealer)
		if ev["masked_sample"] != tc.masked {
			t.Fatalf("%s masked_sample = %q, want %q", tc.fieldPath, ev["masked_sample"], tc.masked)
		}
		got, err := sampleseal.Open(ev["sealed_sample"], kp.PrivateKeyB64, "RESPONSE", "response_body."+tc.fieldPath)
		if err != nil || got.Value != tc.plain {
			t.Fatalf("%s Open = (%+v, %v), want %q", tc.fieldPath, got, err, tc.plain)
		}
	}

	// 2. 无值响应字段（empty / null / object / array）
	for _, tc := range []struct {
		fieldPath string
		wantShape string
	}{
		{"auth.empty", SensitiveValueShapeEmpty},
		{"auth.nil_secret", SensitiveValueShapeNull},
		{"auth.token", SensitiveValueShapeObject},
		{"tokens", SensitiveValueShapeArray},
	} {
		ev := map[string]string{
			"field": tc.fieldPath, "data_type": "credential",
			"location": "response_body", "direction": "RESPONSE",
		}
		AttachResponseFieldSample(ev, root, tc.fieldPath, fields[tc.fieldPath], "credential", sealer)
		if ev["value_shape"] != tc.wantShape {
			t.Fatalf("%s value_shape = %q, want %q", tc.fieldPath, ev["value_shape"], tc.wantShape)
		}
		if ev["masked_sample"] != "" || ev["sealed_sample"] != "" {
			t.Fatalf("%s must not emit samples: %+v", tc.fieldPath, ev)
		}
	}

	// 3. 响应值级命中：带 sealer 追加 sealed_sample 且可解封；无 sealer 严格 6 键
	ctxSealed := newResponseValueContext("resp-val-sealed")
	CheckResponseSensitiveValuesWithSealer(ctxSealed, root, responsePhoneValueRules(t), dsctx.DefaultParseLimits(), sealer)
	matches := ctxSealed.CopyMatches()
	if len(matches) != 1 {
		t.Fatalf("expected 1 response value match, got %+v", matches)
	}
	ev := matches[0].Evidence
	if len(ev) != 7 || ev["masked_sample"] != "139****5678" {
		t.Fatalf("sealed response value evidence = %+v", ev)
	}
	got, err := sampleseal.Open(ev["sealed_sample"], kp.PrivateKeyB64, "RESPONSE", "response_body.contact")
	if err != nil || got.Value != "13912345678" {
		t.Fatalf("response value Open = (%+v, %v)", got, err)
	}
	assertNoResponseValuePlaintext(t, ctxSealed, "13912345678")

	ctxNil := newResponseValueContext("resp-val-nil-sealer")
	CheckResponseSensitiveValuesWithSealer(ctxNil, root, responsePhoneValueRules(t), dsctx.DefaultParseLimits(), nil)
	assertResponseValueMatch(t, ctxNil.CopyMatches()[0], "contact", "phone")
}

func TestAttachSensitiveSample_RedactedHeaderShape(t *testing.T) {
	_, sealer := testSampleSealPair(t)
	ev := map[string]string{"field": "authorization", "data_type": "credential", "location": "header"}
	attachSensitiveSample(ev, "credential", "REQUEST", "header", "authorization", "[redacted]", SensitiveValueShapeEmpty, sealer)
	if ev["value_shape"] != SensitiveValueShapeRedacted {
		t.Fatalf("expected redacted shape, got %+v", ev)
	}
	if ev["masked_sample"] != "" || ev["sealed_sample"] != "" {
		t.Fatalf("redacted header must not emit sample: %+v", ev)
	}
}
