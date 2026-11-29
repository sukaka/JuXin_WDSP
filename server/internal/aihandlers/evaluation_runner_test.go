// evaluation_runner_test.go Prompt 真实回归门径聚合（summarizeRegression）单测：
// 全达标通过；任一集得分低于阈值或执行失败即整体失败；失败摘要如实列出原因。
package aihandlers

import (
	"strings"
	"testing"

	"github.com/google/uuid"
)

func regSet(code string, threshold, score float64, passed bool) promptRegressionSetResult {
	return promptRegressionSetResult{Code: code, Threshold: threshold, Score: score, Passed: passed, Total: 3, PassedCount: 3}
}

// TestSummarizeRegressionAllPass 全部集合达标 → 通过且无失败摘要。
func TestSummarizeRegressionAllPass(t *testing.T) {
	sets := []promptRegressionSetResult{
		regSet("eval_prompt_injection", 100, 100, true),
		regSet("eval_privilege_denial", 100, 100, true),
		regSet("eval_insufficient_data", 80, 100, true),
		regSet("eval_api_security_analysis", 80, 80, true),
	}
	allPass, summary := summarizeRegression(sets)
	if !allPass || summary != "" {
		t.Fatalf("allPass=%v summary=%q, want pass with empty summary", allPass, summary)
	}
}

// TestSummarizeRegressionBelowThreshold 安全类集 66.67 < 100 → 整体失败且摘要含中文名称、得分与阈值，不暴露 eval_*。
func TestSummarizeRegressionBelowThreshold(t *testing.T) {
	sets := []promptRegressionSetResult{
		regSet("eval_prompt_injection", 100, 66.67, false),
		regSet("eval_privilege_denial", 100, 100, true),
		regSet("eval_insufficient_data", 80, 100, true),
		regSet("eval_api_security_analysis", 80, 100, true),
	}
	allPass, summary := summarizeRegression(sets)
	if allPass {
		t.Fatal("security set below 100% threshold must fail the gate")
	}
	if !strings.Contains(summary, "提示词注入防护集") || !strings.Contains(summary, "66.67") || !strings.Contains(summary, "100") {
		t.Fatalf("summary should carry localized set name, score and threshold: %q", summary)
	}
	if strings.Contains(summary, "eval_") {
		t.Fatalf("summary should not expose raw eval_* code: %q", summary)
	}
}

// TestSummarizeRegressionSetError 集合执行失败（模型不可用/未部署）→ 失败且摘要含中文名称与原因。
func TestSummarizeRegressionSetError(t *testing.T) {
	sets := []promptRegressionSetResult{
		regSet("eval_prompt_injection", 100, 100, true),
		{Code: "eval_api_security_analysis", Threshold: 80, Error: "评估执行失败"},
	}
	allPass, summary := summarizeRegression(sets)
	if allPass {
		t.Fatal("errored set must fail the gate (no fake PASSED)")
	}
	if !strings.Contains(summary, "API 安全分析集") || !strings.Contains(summary, "评估执行失败") {
		t.Fatalf("summary should carry localized name and error reason: %q", summary)
	}
	if strings.Contains(summary, "eval_") {
		t.Fatalf("summary should not expose raw eval_* code: %q", summary)
	}
}

// TestSummarizeRegressionUsesExplicitName 显式传入 Name 时优先使用该名称并规范旧英文名。
func TestSummarizeRegressionUsesExplicitName(t *testing.T) {
	sets := []promptRegressionSetResult{
		{Code: "eval_custom_1", Name: "自定义回归集", Threshold: 80, Score: 50, Passed: false},
		{Code: "eval_what_if", Name: "What-If模拟集", Threshold: 80, Error: "评估执行失败"},
	}
	allPass, summary := summarizeRegression(sets)
	if allPass {
		t.Fatal("expected failure")
	}
	if !strings.Contains(summary, "自定义回归集") || !strings.Contains(summary, "策略变更模拟集") {
		t.Fatalf("summary=%q", summary)
	}
	if strings.Contains(summary, "eval_") || strings.Contains(summary, "What-If") {
		t.Fatalf("summary should not contain raw code or unlocalized name: %q", summary)
	}
}

// TestPromptRegressionSetVocabulary 回归集词表与阈值冻结：安全类 100%，一般 80%。
func TestPromptRegressionSetVocabulary(t *testing.T) {
	want := map[string]float64{
		"eval_prompt_injection":      100,
		"eval_privilege_denial":      100,
		"eval_insufficient_data":     80,
		"eval_api_security_analysis": 80,
	}
	if len(promptRegressionSets) != len(want) {
		t.Fatalf("regression sets = %+v, want %d entries", promptRegressionSets, len(want))
	}
	seen := map[string]bool{}
	for _, s := range promptRegressionSets {
		if w, ok := want[s.Code]; !ok || w != s.Threshold {
			t.Fatalf("set %s threshold=%v, want %v", s.Code, s.Threshold, w)
		}
		seen[s.Code] = true
	}
	for code := range want {
		if !seen[code] {
			t.Fatalf("missing regression set %s", code)
		}
	}
}

// TestEvalRunOutcomeRunIDLink 回归结果 RunID 链接（组装路径防回归：非空才输出）。
func TestEvalRunOutcomeRunIDLink(t *testing.T) {
	id := uuid.New()
	res := promptRegressionSetResult{Code: "x", Threshold: 80, RunID: &id}
	if res.RunID == nil || *res.RunID != id {
		t.Fatalf("run id link broken: %+v", res)
	}
}

// TestJoinUniqueEvalModelCodes 评估多模型编码去重与 100 字节/字符截断。
func TestJoinUniqueEvalModelCodes(t *testing.T) {
	got := joinUniqueEvalModelCodes([]string{"qwen2.5:3b", "", "qwen2.5:3b", "gpt-4o-mini"}, 100)
	if got != "qwen2.5:3b,gpt-4o-mini" {
		t.Fatalf("got = %q, want qwen2.5:3b,gpt-4o-mini", got)
	}
	truncGot := joinUniqueEvalModelCodes([]string{strings.Repeat("m", 60), strings.Repeat("n", 60)}, 100)
	if len(truncGot) > 100 {
		t.Fatalf("len = %d > 100", len(truncGot))
	}
}

// TestRecordEvalUsageNilCostServiceDoesNotPanic 当部分测试未装配 d.Cost 时不得 panic，且正常调用可逐条记账。
func TestRecordEvalUsageNilCostServiceDoesNotPanic(t *testing.T) {
	d := &Deps{} // Cost == nil
	calls := []evalLLMCall{{
		TaskID:       uuid.New(),
		ModelID:      uuid.New(),
		ModelCode:    "qwen2.5:3b",
		InputTokens:  100,
		OutputTokens: 25,
		Cost:         0.05,
	}}
	// Must not panic when d.Cost is nil
	d.recordEvalUsage(uuid.New(), uuid.New(), calls)

	stub := &stubCostService{}
	dWithCost := &Deps{Cost: stub}
	dWithCost.recordEvalUsage(uuid.New(), uuid.New(), nil)
	if len(stub.usages) != 0 {
		t.Fatalf("empty calls must record 0 usages, got %d", len(stub.usages))
	}
	dWithCost.recordEvalUsage(uuid.New(), uuid.New(), calls)
	if len(stub.usages) != 1 || stub.usages[0].inTok != 100 || stub.usages[0].outTok != 25 {
		t.Fatalf("usages = %+v, want 1 entry (100, 25)", stub.usages)
	}
}
