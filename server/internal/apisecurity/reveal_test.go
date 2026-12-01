// reveal_test.go 敏感字段单条按需揭秘、非对称解封往返、权限/审计与纵深防泄漏单元测试。
package apisecurity

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jiuzhang-waf/gateway/dynamic_security/sampleseal"
	"github.com/jiuzhang-waf/server/internal/audits"
	"github.com/jiuzhang-waf/server/internal/authz"
	"github.com/jiuzhang-waf/server/internal/encryption"
	"github.com/jiuzhang-waf/server/internal/response"
)

type spyAuditRecorder struct {
	entries []audits.RecordInput
	err     error
}

func (s *spyAuditRecorder) Record(_ context.Context, in audits.RecordInput) error {
	s.entries = append(s.entries, in)
	return s.err
}

func (s *spyAuditRecorder) last(t *testing.T) audits.RecordInput {
	t.Helper()
	if len(s.entries) == 0 {
		t.Fatal("expected at least 1 audit entry, got 0")
	}
	return s.entries[len(s.entries)-1]
}

type fakeSensitiveFieldRepo struct {
	fields map[uuid.UUID]*SensitiveFieldForReveal
	list   []SensitiveField
}

func (f *fakeSensitiveFieldRepo) ListSensitiveFields(_ context.Context, _, _, _ string, _, _ int) ([]SensitiveField, int64, error) {
	return f.list, int64(len(f.list)), nil
}

func (f *fakeSensitiveFieldRepo) DeleteSensitiveFieldsByIDs(_ context.Context, _ []uuid.UUID) (int64, error) {
	return 0, nil
}

func (f *fakeSensitiveFieldRepo) GetSensitiveFieldForReveal(_ context.Context, id uuid.UUID) (*SensitiveFieldForReveal, error) {
	row, ok := f.fields[id]
	if !ok {
		return nil, ErrNotFound
	}
	cp := *row
	return &cp, nil
}

func newRevealTestMux(h *Handler, p *authz.Principal) *http.ServeMux {
	mux := http.NewServeMux()
	RegisterRoutes(mux, func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			ctx := context.WithValue(r.Context(), response.RequestIDKey, "rid-reveal-test")
			if p != nil {
				ctx = authz.WithPrincipal(ctx, p)
			}
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}, h)
	return mux
}

func makePrincipal(roles []string, perms ...string) *authz.Principal {
	set := map[string]bool{}
	for _, perm := range perms {
		set[perm] = true
	}
	return &authz.Principal{
		UserID:      uuid.New(),
		Username:    "secops_admin",
		Roles:       roles,
		Permissions: perms,
		PermsSet:    set,
	}
}

func newTestSampleKeyring(t *testing.T, kps ...sampleseal.KeyPair) (*SampleKeyring, *encryption.Service) {
	t.Helper()
	enc, err := encryption.NewWithKey([]byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatalf("encryption.NewWithKey: %v", err)
	}
	if len(kps) == 0 {
		t.Fatal("at least 1 keypair required")
	}
	data := SampleKeyringData{
		CurrentKID: kps[len(kps)-1].KID,
		Keys:       map[string]SampleKeyringEntry{},
	}
	for _, kp := range kps {
		data.Keys[kp.KID] = SampleKeyringEntry{
			PublicKeyB64:  kp.PublicKeyB64,
			PrivateKeyB64: kp.PrivateKeyB64,
			CreatedAt:     time.Now().UTC().Format(time.RFC3339),
		}
	}
	raw, err := json.Marshal(data)
	if err != nil {
		t.Fatal(err)
	}
	cipherText, err := enc.Encrypt(string(raw))
	if err != nil {
		t.Fatal(err)
	}
	stored := cipherText
	kr := NewSampleKeyring(
		func(_ context.Context, group, key, def string) string {
			if group == SampleKeyringSettingsGroup && key == SampleKeyringSettingsKey {
				return stored
			}
			return def
		},
		func(_ context.Context, _, _, val, _ string, _ uuid.UUID) (bool, error) {
			if stored != "" {
				return false, nil
			}
			stored = val
			return true, nil
		},
		enc.Encrypt,
		enc.Decrypt,
	)
	return kr, enc
}

func assertAuditNoSecretLeak(t *testing.T, entry audits.RecordInput, secrets ...string) {
	t.Helper()
	// AfterSummary 必须为合法 JSON 且经过 audits.MaskSensitiveJSON 不退化为 "(unstructured, masked)"
	masked := audits.MaskSensitiveJSON(entry.AfterSummary)
	if entry.AfterSummary == "" || masked == "(unstructured, masked)" {
		t.Fatalf("AfterSummary must be valid JSON object, got raw=%q masked=%q", entry.AfterSummary, masked)
	}
	blob := entry.ObjectName + "\n" + entry.BeforeSummary + "\n" + entry.AfterSummary + "\n" + entry.FailureReason
	for _, s := range secrets {
		if s != "" && strings.Contains(blob, s) {
			t.Fatalf("audit entry leaked secret %q in: %s", s, blob)
		}
	}
}

func TestRevealSensitiveFieldSample_RoundtripAndAudit(t *testing.T) {
	kp1, err := sampleseal.GenerateKeyPair("")
	if err != nil {
		t.Fatal(err)
	}
	kp2, err := sampleseal.GenerateKeyPair("")
	if err != nil {
		t.Fatal(err)
	}
	// 密钥环包含历史键 kp1 与当前键 kp2，验证多 kid 轮换兼容
	kr, _ := newTestSampleKeyring(t, kp1, kp2)
	sealer1, err := sampleseal.NewSealer(kp1.KID, kp1.PublicKeyB64)
	if err != nil {
		t.Fatal(err)
	}
	sealer2, err := sampleseal.NewSealer(kp2.KID, kp2.PublicKeyB64)
	if err != nil {
		t.Fatal(err)
	}

	rawPwd := "SuperSecret!Pass#9988"
	pwdPath := sampleseal.CanonicalStructuredPath("json", "password")
	sealedPwd, err := sealer1.Seal(rawPwd, "REQUEST", pwdPath)
	if err != nil {
		t.Fatal(err)
	}
	longPhoneNote := "13800138000-" + strings.Repeat("中", 200) // >512B 触发 UTF-8 安全截断
	phonePath := sampleseal.CanonicalStructuredPath("response_body", "user.phone")
	sealedPhone, err := sealer2.Seal(longPhoneNote, "RESPONSE", phonePath)
	if err != nil {
		t.Fatal(err)
	}

	pwdID := uuid.New()
	phoneID := uuid.New()
	epID := uuid.New()
	eventID := uuid.New().String()
	repo := &fakeSensitiveFieldRepo{
		fields: map[uuid.UUID]*SensitiveFieldForReveal{
			pwdID: {
				ID:              pwdID,
				EndpointID:      epID,
				EndpointKey:     "POST /api/v1/login",
				Direction:       "REQUEST",
				StructuredPath:  pwdPath,
				DataType:        "password",
				DetectionSource: "RUNTIME",
				MaskedSample:    "******",
				SealedSample:    sealedPwd,
				SourceDetail:    json.RawMessage(`{"location":"json","rule_id":"sensitive.field","event_id":"` + eventID + `"}`),
			},
			phoneID: {
				ID:              phoneID,
				EndpointID:      epID,
				EndpointKey:     "GET /api/v1/profile",
				Direction:       "RESPONSE",
				StructuredPath:  phonePath,
				DataType:        "phone",
				DetectionSource: "RUNTIME",
				MaskedSample:    "138****8000",
				SealedSample:    sealedPhone,
			},
		},
		list: []SensitiveField{
			{
				ID:              pwdID,
				EndpointID:      epID,
				EndpointKey:     "POST /api/v1/login",
				Direction:       "REQUEST",
				StructuredPath:  pwdPath,
				DataType:        "password",
				DetectionSource: "RUNTIME",
				MaskedSample:    "******",
				HasRawSample:    true,
			},
		},
	}

	spy := &spyAuditRecorder{}
	h := NewHandler(nil, nil)
	h.audits = spy
	h.SetSensitiveFieldRepository(repo)
	h.SetSensitiveSampleOpener(kr)

	admin := makePrincipal([]string{authz.RoleSecurityAdmin}, "api_runtime.read", PermSensitiveRawRead)
	mux := newRevealTestMux(h, admin)

	// 1. 列表接口绝不返回密文或明文，仅带 has_raw_sample=true
	listRR := doReq(t, mux, http.MethodGet, "/api/v1/api-security/sensitive-fields", nil)
	if listRR.Code != http.StatusOK {
		t.Fatalf("list status=%d body=%s", listRR.Code, listRR.Body.String())
	}
	listBody := listRR.Body.String()
	if strings.Contains(listBody, "sealed_sample") || strings.Contains(listBody, sealedPwd) || strings.Contains(listBody, rawPwd) {
		t.Fatalf("list response leaked sealed or raw sample: %s", listBody)
	}
	if !strings.Contains(listBody, `"has_raw_sample":true`) {
		t.Fatalf("list response missing has_raw_sample=true: %s", listBody)
	}

	// 2. 凭据字段单条揭秘成功（使用历史键 kp1）→ 200 + no-store + CRITICAL 审计无泄露
	rr := doReq(t, mux, http.MethodPost, "/api/v1/api-security/sensitive-fields/"+pwdID.String()+"/reveal", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("reveal pwd status=%d body=%s", rr.Code, rr.Body.String())
	}
	if got := rr.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("Cache-Control=%q, want no-store", got)
	}
	if got := rr.Header().Get("Pragma"); got != "no-cache" {
		t.Fatalf("Pragma=%q, want no-cache", got)
	}
	var envResp struct {
		Code string                       `json:"code"`
		Data RevealSensitiveFieldResponse `json:"data"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &envResp); err != nil {
		t.Fatalf("unmarshal reveal resp: %v", err)
	}
	if envResp.Data.RawSample != rawPwd || envResp.Data.Truncated || !envResp.Data.AuditRecorded ||
		envResp.Data.MaskedSample != "******" || envResp.Data.EndpointKey != "POST /api/v1/login" ||
		envResp.Data.RevealedAt == "" {
		t.Fatalf("unexpected reveal data: %+v", envResp.Data)
	}
	entry := spy.last(t)
	if entry.Module != "api_security" || entry.Action != "reveal_raw_sample" ||
		entry.ObjectType != "api_sensitive_field" || entry.ObjectID != pwdID.String() ||
		entry.Result != audits.ResultSuccess || entry.RiskLevel != audits.RiskCritical ||
		entry.FailureReason != "" {
		t.Fatalf("unexpected audit entry: %+v", entry)
	}
	assertAuditNoSecretLeak(t, entry, rawPwd, sealedPwd, kp1.PrivateKeyB64, kp2.PrivateKeyB64)
	var summary map[string]any
	if err := json.Unmarshal([]byte(entry.AfterSummary), &summary); err != nil {
		t.Fatalf("unmarshal AfterSummary: %v", err)
	}
	if summary["outcome"] != "REVEALED" || summary["key_id"] != kp1.KID || summary["source_event_id"] != eventID {
		t.Fatalf("unexpected audit summary: %+v", summary)
	}

	// 3. 响应侧截断样本揭秘成功 → truncated=true + HIGH 审计
	rr2 := doReq(t, mux, http.MethodPost, "/api/v1/api-security/sensitive-fields/"+phoneID.String()+"/reveal", nil)
	if rr2.Code != http.StatusOK {
		t.Fatalf("reveal phone status=%d body=%s", rr2.Code, rr2.Body.String())
	}
	var envResp2 struct {
		Data RevealSensitiveFieldResponse `json:"data"`
	}
	if err := json.Unmarshal(rr2.Body.Bytes(), &envResp2); err != nil {
		t.Fatal(err)
	}
	if !envResp2.Data.Truncated || !strings.HasPrefix(envResp2.Data.RawSample, "13800138000-") {
		t.Fatalf("expected truncated phone sample, got %+v", envResp2.Data)
	}
	entry2 := spy.last(t)
	if entry2.RiskLevel != audits.RiskHigh || entry2.Result != audits.ResultSuccess {
		t.Fatalf("phone reveal audit should be HIGH/SUCCESS: %+v", entry2)
	}
	assertAuditNoSecretLeak(t, entry2, envResp2.Data.RawSample, sealedPhone, kp2.PrivateKeyB64)
}

func TestRevealSensitiveFieldSample_ErrorAndSecurityPaths(t *testing.T) {
	kp, err := sampleseal.GenerateKeyPair("")
	if err != nil {
		t.Fatal(err)
	}
	otherKP, err := sampleseal.GenerateKeyPair("")
	if err != nil {
		t.Fatal(err)
	}
	kr, _ := newTestSampleKeyring(t, kp)
	sealer, _ := sampleseal.NewSealer(kp.KID, kp.PublicKeyB64)
	otherSealer, _ := sampleseal.NewSealer(otherKP.KID, otherKP.PublicKeyB64)

	rawVal := "secret-token-xyz-98765"
	validPath := sampleseal.CanonicalStructuredPath("json", "token")
	sealedValid, _ := sealer.Seal(rawVal, "REQUEST", validPath)
	sealedUnknownKID, _ := otherSealer.Seal(rawVal, "REQUEST", validPath)
	// 篡改密文末尾字节
	tampered := sealedValid[:len(sealedValid)-2] + "AA"
	if tampered == sealedValid {
		tampered = sealedValid[:len(sealedValid)-2] + "BB"
	}

	idValid := uuid.New()
	idNoSample := uuid.New()
	idTampered := uuid.New()
	idUnknownKID := uuid.New()
	idTransplantPath := uuid.New()
	idTransplantDir := uuid.New()
	epID := uuid.New()

	repo := &fakeSensitiveFieldRepo{
		fields: map[uuid.UUID]*SensitiveFieldForReveal{
			idValid: {
				ID: idValid, EndpointID: epID, EndpointKey: "POST /v1/pay",
				Direction: "REQUEST", StructuredPath: validPath, DataType: "token",
				MaskedSample: "******", SealedSample: sealedValid,
			},
			idNoSample: {
				ID: idNoSample, EndpointID: epID, EndpointKey: "POST /v1/pay",
				Direction: "REQUEST", StructuredPath: "json.empty_pwd", DataType: "password",
				MaskedSample: "", SealedSample: "",
			},
			idTampered: {
				ID: idTampered, EndpointID: epID, EndpointKey: "POST /v1/pay",
				Direction: "REQUEST", StructuredPath: validPath, DataType: "token",
				MaskedSample: "******", SealedSample: tampered,
			},
			idUnknownKID: {
				ID: idUnknownKID, EndpointID: epID, EndpointKey: "POST /v1/pay",
				Direction: "REQUEST", StructuredPath: validPath, DataType: "token",
				MaskedSample: "******", SealedSample: sealedUnknownKID,
			},
			// 跨字段 AAD 移植攻击：将 json.token 密文移植到 json.other_field
			idTransplantPath: {
				ID: idTransplantPath, EndpointID: epID, EndpointKey: "POST /v1/pay",
				Direction: "REQUEST", StructuredPath: "json.other_field", DataType: "token",
				MaskedSample: "******", SealedSample: sealedValid,
			},
			// 跨方向 AAD 移植攻击：将 REQUEST 密文移植到 RESPONSE
			idTransplantDir: {
				ID: idTransplantDir, EndpointID: epID, EndpointKey: "POST /v1/pay",
				Direction: "RESPONSE", StructuredPath: validPath, DataType: "token",
				MaskedSample: "******", SealedSample: sealedValid,
			},
		},
	}

	// 1. 未认证 → 401
	t.Run("unauthenticated 401", func(t *testing.T) {
		h := NewHandler(nil, nil)
		h.SetSensitiveFieldRepository(repo)
		h.SetSensitiveSampleOpener(kr)
		rr := doReq(t, newRevealTestMux(h, nil), http.MethodPost, "/api/v1/api-security/sensitive-fields/"+idValid.String()+"/reveal", nil)
		if rr.Code != http.StatusUnauthorized {
			t.Fatalf("status=%d want 401", rr.Code)
		}
	})

	// 2. 缺 api_data.raw_sample.read（即使持有 api_runtime.read + api_data.manage）→ 403 且写 DENIED 审计
	t.Run("missing raw_sample.read 403 with DENIED audit", func(t *testing.T) {
		spy := &spyAuditRecorder{}
		h := NewHandler(nil, nil)
		h.audits = spy
		h.SetSensitiveFieldRepository(repo)
		h.SetSensitiveSampleOpener(kr)
		p := makePrincipal([]string{authz.RoleAuditAdmin}, "api_runtime.read", "api_data.manage")
		rr := doReq(t, newRevealTestMux(h, p), http.MethodPost, "/api/v1/api-security/sensitive-fields/"+idValid.String()+"/reveal", nil)
		if rr.Code != http.StatusForbidden {
			t.Fatalf("status=%d want 403", rr.Code)
		}
		if strings.Contains(rr.Body.String(), rawVal) || strings.Contains(rr.Body.String(), sealedValid) {
			t.Fatalf("403 response leaked secret")
		}
		entry := spy.last(t)
		if entry.Result != audits.ResultFailure || entry.Action != "reveal_raw_sample" || !strings.Contains(entry.AfterSummary, `"outcome":"DENIED"`) {
			t.Fatalf("unexpected DENIED audit: %+v", entry)
		}
		assertAuditNoSecretLeak(t, entry, rawVal, sealedValid)
	})

	// 3. 仅有 api_data.raw_sample.read 但缺 api_runtime.read → 403 且写 DENIED 审计
	t.Run("missing api_runtime.read 403 with DENIED audit", func(t *testing.T) {
		spy := &spyAuditRecorder{}
		h := NewHandler(nil, nil)
		h.audits = spy
		h.SetSensitiveFieldRepository(repo)
		h.SetSensitiveSampleOpener(kr)
		p := makePrincipal([]string{"CUSTOM"}, PermSensitiveRawRead)
		rr := doReq(t, newRevealTestMux(h, p), http.MethodPost, "/api/v1/api-security/sensitive-fields/"+idValid.String()+"/reveal", nil)
		if rr.Code != http.StatusForbidden {
			t.Fatalf("status=%d want 403", rr.Code)
		}
		if spy.last(t).Result != audits.ResultFailure {
			t.Fatalf("expected FAILURE audit: %+v", spy.last(t))
		}
	})

	// 4. 非法 UUID (400) / 不存在 (404) / 无样本 (409) / 篡改&未知kid&跨行跨方向 AAD 移植 (422)
	admin := makePrincipal([]string{authz.RoleSecurityAdmin}, "api_runtime.read", PermSensitiveRawRead)
	cases := []struct {
		name        string
		idStr       string
		wantCode    int
		wantOutcome string
	}{
		{"invalid uuid", "not-a-uuid", http.StatusBadRequest, "INVALID_ID"},
		{"not found", uuid.NewString(), http.StatusNotFound, "NOT_FOUND"},
		{"no sample", idNoSample.String(), http.StatusConflict, "NO_SAMPLE"},
		{"tampered ciphertext", idTampered.String(), http.StatusUnprocessableEntity, "DECRYPT_FAILED"},
		{"unknown kid", idUnknownKID.String(), http.StatusUnprocessableEntity, "DECRYPT_FAILED"},
		{"cross-field AAD transplant", idTransplantPath.String(), http.StatusUnprocessableEntity, "DECRYPT_FAILED"},
		{"cross-direction AAD transplant", idTransplantDir.String(), http.StatusUnprocessableEntity, "DECRYPT_FAILED"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			spy := &spyAuditRecorder{}
			h := NewHandler(nil, nil)
			h.audits = spy
			h.SetSensitiveFieldRepository(repo)
			h.SetSensitiveSampleOpener(kr)
			rr := doReq(t, newRevealTestMux(h, admin), http.MethodPost, "/api/v1/api-security/sensitive-fields/"+tc.idStr+"/reveal", nil)
			if rr.Code != tc.wantCode {
				t.Fatalf("status=%d want %d body=%s", rr.Code, tc.wantCode, rr.Body.String())
			}
			if strings.Contains(rr.Body.String(), rawVal) || strings.Contains(rr.Body.String(), sealedValid) {
				t.Fatalf("error body leaked secret: %s", rr.Body.String())
			}
			entry := spy.last(t)
			if entry.Result != audits.ResultFailure || entry.FailureReason == "" ||
				!strings.Contains(entry.AfterSummary, `"outcome":"`+tc.wantOutcome+`"`) {
				t.Fatalf("unexpected audit entry: %+v", entry)
			}
			assertAuditNoSecretLeak(t, entry, rawVal, sealedValid, kp.PrivateKeyB64)
		})
	}

	// 5. 密钥未装配 / 密钥环未配置 → 503 + KEY_UNAVAILABLE 审计
	t.Run("missing opener 503", func(t *testing.T) {
		spy := &spyAuditRecorder{}
		h := NewHandler(nil, nil)
		h.audits = spy
		h.SetSensitiveFieldRepository(repo)
		rr := doReq(t, newRevealTestMux(h, admin), http.MethodPost, "/api/v1/api-security/sensitive-fields/"+idValid.String()+"/reveal", nil)
		if rr.Code != http.StatusServiceUnavailable {
			t.Fatalf("status=%d want 503", rr.Code)
		}
		if !strings.Contains(spy.last(t).AfterSummary, `"outcome":"KEY_UNAVAILABLE"`) {
			t.Fatalf("audit=%+v", spy.last(t))
		}
	})

	t.Run("empty keyring setting 503", func(t *testing.T) {
		spy := &spyAuditRecorder{}
		h := NewHandler(nil, nil)
		h.audits = spy
		h.SetSensitiveFieldRepository(repo)
		h.SetSensitiveSampleOpener(NewSampleKeyring(
			func(context.Context, string, string, string) string { return "" },
			nil, nil, func(s string) (string, error) { return s, nil },
		))
		rr := doReq(t, newRevealTestMux(h, admin), http.MethodPost, "/api/v1/api-security/sensitive-fields/"+idValid.String()+"/reveal", nil)
		if rr.Code != http.StatusServiceUnavailable {
			t.Fatalf("status=%d want 503", rr.Code)
		}
		if !strings.Contains(spy.last(t).AfterSummary, `"outcome":"KEY_UNAVAILABLE"`) {
			t.Fatalf("audit=%+v", spy.last(t))
		}
	})

	// 6. audit-before-return：审计写入彻底失败时拒绝返回明文（500）
	t.Run("audit persist failure blocks plaintext return 500", func(t *testing.T) {
		spy := &spyAuditRecorder{err: errors.New("audit disk and db both down")}
		h := NewHandler(nil, nil)
		h.audits = spy
		h.SetSensitiveFieldRepository(repo)
		h.SetSensitiveSampleOpener(kr)
		rr := doReq(t, newRevealTestMux(h, admin), http.MethodPost, "/api/v1/api-security/sensitive-fields/"+idValid.String()+"/reveal", nil)
		if rr.Code != http.StatusInternalServerError {
			t.Fatalf("status=%d want 500 body=%s", rr.Code, rr.Body.String())
		}
		if strings.Contains(rr.Body.String(), rawVal) || strings.Contains(rr.Body.String(), sealedValid) {
			t.Fatalf("audit failure must NEVER return plaintext or ciphertext: %s", rr.Body.String())
		}
	})
}

func TestStripSealedSampleFromDetails(t *testing.T) {
	raw := []byte(`[
		{"detector":"sensitive_data","rule_id":"sensitive.field","evidence":{"field":"password","location":"json","masked_sample":"******","sealed_sample":"seal_v1:ss_abc:PAYLOAD123"}},
		{"detector":"api_schema","rule_id":"schema.type","evidence":{"field":"age"}}
	]`)
	cleaned := stripSealedSampleFromDetails(raw)
	s := string(cleaned)
	if strings.Contains(s, "sealed_sample") || strings.Contains(s, "PAYLOAD123") {
		t.Fatalf("sealed_sample must be stripped from runtime event details: %s", s)
	}
	if !strings.Contains(s, `"masked_sample":"******"`) || !strings.Contains(s, `"field":"age"`) {
		t.Fatalf("other evidence fields must be preserved: %s", s)
	}
	// 无 sealed_sample 时原样返回
	plain := []byte(`[{"detector":"sensitive_data","evidence":{"field":"phone","masked_sample":"138****8000"}}]`)
	if got := string(stripSealedSampleFromDetails(plain)); got != string(plain) {
		t.Fatalf("clean details should stay untouched: %s", got)
	}
}

func TestRevealRoute_MethodGetNotAllowed(t *testing.T) {
	h := NewHandler(nil, nil)
	admin := makePrincipal([]string{authz.RoleSecurityAdmin}, "api_runtime.read", PermSensitiveRawRead)
	req := httptest.NewRequest(http.MethodGet, "/api/v1/api-security/sensitive-fields/"+uuid.NewString()+"/reveal", nil)
	rr := httptest.NewRecorder()
	newRevealTestMux(h, admin).ServeHTTP(rr, req)
	if rr.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET reveal must be 405, got %d", rr.Code)
	}
}
