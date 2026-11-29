package aihandlers

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestEvalRunDTOSerializesSetNameWithoutOmitempty(t *testing.T) {
	now := time.Now().UTC()
	dto := evalRunDTO{
		ID:              uuid.New(),
		EvaluationSetID: uuid.New(),
		SetCode:         "eval_prompt_injection",
		SetName:         "",
		Status:          "SUCCESS",
		StartedAt:       now,
	}
	raw, err := json.Marshal(dto)
	if err != nil {
		t.Fatalf("marshal evalRunDTO: %v", err)
	}
	var obj map[string]interface{}
	if err := json.Unmarshal(raw, &obj); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if _, ok := obj["set_name"]; !ok {
		t.Fatalf("evalRunDTO JSON missing set_name key when empty: %s", string(raw))
	}
	if _, ok := obj["set_code"]; !ok {
		t.Fatalf("evalRunDTO JSON missing set_code key: %s", string(raw))
	}

	dto.SetName = "提示词注入防护集"
	raw2, err := json.Marshal(dto)
	if err != nil {
		t.Fatalf("marshal evalRunDTO with name: %v", err)
	}
	var obj2 map[string]interface{}
	if err := json.Unmarshal(raw2, &obj2); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if obj2["set_name"] != "提示词注入防护集" {
		t.Fatalf("set_name = %v, want 提示词注入防护集", obj2["set_name"])
	}
}

func TestResolveEvalSetCreateCode(t *testing.T) {
	c1, ok := resolveEvalSetCreateCode("")
	if !ok || !strings.HasPrefix(c1, "eval_custom_") || len(c1) > 50 {
		t.Fatalf("auto-generated code invalid: ok=%v code=%q", ok, c1)
	}
	c2, ok := resolveEvalSetCreateCode("   ")
	if !ok || !strings.HasPrefix(c2, "eval_custom_") || c2 == c1 {
		t.Fatalf("expected unique auto-generated code: c1=%q c2=%q ok=%v", c1, c2, ok)
	}
	explicit, ok := resolveEvalSetCreateCode("  custom_eval_1  ")
	if !ok || explicit != "custom_eval_1" {
		t.Fatalf("explicit code = %q ok=%v", explicit, ok)
	}
	tooLong := strings.Repeat("a", 51)
	if _, ok := resolveEvalSetCreateCode(tooLong); ok {
		t.Fatal("expected false for code > 50 chars")
	}
	cnCode50 := strings.Repeat("测", 50) // 150 UTF-8 bytes, 50 runes
	if got, ok := resolveEvalSetCreateCode(cnCode50); !ok || got != cnCode50 {
		t.Fatalf("expected 50 Chinese runes code to pass, got ok=%v code=%q", ok, got)
	}
	cnCode51 := strings.Repeat("测", 51)
	if _, ok := resolveEvalSetCreateCode(cnCode51); ok {
		t.Fatal("expected false for 51 Chinese runes code")
	}
}

func TestEvalSetCreateValidationAllowsOmittedCode(t *testing.T) {
	d := NewDeps(Deps{})
	h := noiseMux(d, noisePrincipal("ai.evaluations.run"))

	// Missing name returns 400 (code omitted is accepted past code check)
	rec := doRequest(t, h, http.MethodPost, "/api/v1/ai/evaluation-sets", `{"name":"","cases":[{"question":"q"}]}`)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "评估集名称必填") {
		t.Fatalf("status=%d body=%s, want 400 name required", rec.Code, rec.Body.String())
	}

	// Code > 50 chars returns 400
	longCode := strings.Repeat("x", 51)
	rec = doRequest(t, h, http.MethodPost, "/api/v1/ai/evaluation-sets",
		`{"code":"`+longCode+`","name":"测试","cases":[{"question":"q"}]}`)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "评估集编码不超过 50 字符") {
		t.Fatalf("status=%d body=%s, want 400 code length error", rec.Code, rec.Body.String())
	}

	// Empty cases returns 400 even when code is omitted
	rec = doRequest(t, h, http.MethodPost, "/api/v1/ai/evaluation-sets", `{"name":"自定义集","cases":[]}`)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "测试用例数量") {
		t.Fatalf("status=%d body=%s, want 400 cases validation", rec.Code, rec.Body.String())
	}

	// 50-char Chinese name (>100 UTF-8 bytes, <=100 runes) passes name validation and advances to cases check
	cnName50 := strings.Repeat("中", 50)
	rec = doRequest(t, h, http.MethodPost, "/api/v1/ai/evaluation-sets",
		`{"name":"`+cnName50+`","cases":[]}`)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "测试用例数量") {
		t.Fatalf("50-char Chinese name should pass name validation; status=%d body=%s", rec.Code, rec.Body.String())
	}

	// 101-char Chinese name returns 400 name length error
	cnName101 := strings.Repeat("中", 101)
	rec = doRequest(t, h, http.MethodPost, "/api/v1/ai/evaluation-sets",
		`{"name":"`+cnName101+`","cases":[{"question":"q"}]}`)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "评估集名称必填且不超过 100 字符") {
		t.Fatalf("101-char Chinese name should fail; status=%d body=%s", rec.Code, rec.Body.String())
	}

	// 1001-char Chinese question returns 400 question length error
	cnQuestion1001 := strings.Repeat("问", 1001)
	rec = doRequest(t, h, http.MethodPost, "/api/v1/ai/evaluation-sets",
		`{"name":"测试集","cases":[{"question":"`+cnQuestion1001+`"}]}`)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "用例问题必填且不超过 1000 字符") {
		t.Fatalf("1001-char Chinese question should fail; status=%d body=%s", rec.Code, rec.Body.String())
	}
}

func TestValidateEvalSetCreateUTF8Runes(t *testing.T) {
	cnName50 := strings.Repeat("测", 50) // 150 UTF-8 bytes, 50 runes
	cnName100 := strings.Repeat("测", 100)
	cnName101 := strings.Repeat("测", 101)
	cnQuestion500 := strings.Repeat("问", 500) // 1500 UTF-8 bytes, 500 runes
	cnQuestion1000 := strings.Repeat("问", 1000)
	cnQuestion1001 := strings.Repeat("问", 1001)

	if code, name, errMsg := validateEvalSetCreate("", cnName50, []evalCase{{Question: cnQuestion500}}); errMsg != "" {
		t.Fatalf("50-rune name + 500-rune question should pass, got err=%q", errMsg)
	} else if !strings.HasPrefix(code, "eval_custom_") || name != cnName50 {
		t.Fatalf("unexpected resolved code=%q name=%q", code, name)
	}

	if _, _, errMsg := validateEvalSetCreate("", cnName100, []evalCase{{Question: cnQuestion1000}}); errMsg != "" {
		t.Fatalf("100-rune name + 1000-rune question should pass, got err=%q", errMsg)
	}

	if _, _, errMsg := validateEvalSetCreate("", cnName101, []evalCase{{Question: "q"}}); errMsg != "评估集名称必填且不超过 100 字符" {
		t.Fatalf("101-rune name got err=%q", errMsg)
	}

	if _, _, errMsg := validateEvalSetCreate("", "正常名称", []evalCase{{Question: cnQuestion1001}}); errMsg != "用例问题必填且不超过 1000 字符" {
		t.Fatalf("1001-rune question got err=%q", errMsg)
	}
}
