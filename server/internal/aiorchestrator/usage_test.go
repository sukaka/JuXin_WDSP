package aiorchestrator

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jiuzhang-waf/server/internal/aimodel"
	"github.com/jiuzhang-waf/server/internal/aitools"
)

type llmComposeAgent struct {
	code      string
	callModel bool
	retErr    error
}

func (a *llmComposeAgent) Code() string { return a.code }

func (a *llmComposeAgent) Analyze(ctx context.Context, in *AnalyzeInput) (*AnalyzeResult, error) {
	if a.callModel && in.LLMCompose != nil {
		if _, err := in.LLMCompose(ctx, "agent sys", "agent user"); err != nil && a.retErr == nil {
			return nil, err
		}
	}
	if a.retErr != nil {
		return nil, a.retErr
	}
	return &AnalyzeResult{FactsText: "fact:" + a.code}, nil
}

func newUsageTestGateway(t *testing.T, model *aimodel.Model, handler http.HandlerFunc) *aimodel.Gateway {
	t.Helper()
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)

	gw := aimodel.NewGateway(nil)
	p := &aimodel.Provider{
		ID:             uuid.New(),
		Name:           "usage-test",
		Type:           aimodel.ProviderOpenAICompatible,
		BaseURL:        srv.URL,
		AllowedTargets: []string{"127.0.0.1/32"},
	}
	gw.SetRoutes(map[aimodel.TaskComplexity][]struct {
		Model    *aimodel.Model
		Provider *aimodel.Provider
	}{
		aimodel.ComplexityStandard: {{Model: model, Provider: p}},
	})
	return gw
}

func TestOrchestratorRunUsageSkipLLMCompose(t *testing.T) {
	var hits int32
	m := &aimodel.Model{
		ID: uuid.New(), Code: "qwen2.5:3b", TimeoutSeconds: 5, Status: "ACTIVE",
		CostInputUnit: 0.5, CostOutputUnit: 1.0,
	}
	gw := newUsageTestGateway(t, m, func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"choices":[{"message":{"content":"hi"},"finish_reason":"stop"}],"usage":{"prompt_tokens":10,"completion_tokens":5}}`)
	})
	o := New(nil, gw, aitools.NewRegistry(), nil, nil, nil, DefaultLimits())

	res, err := o.Run(context.Background(), RunInput{
		SessionID: uuid.New(),
		UserID:    uuid.New(),
		Message:   "你好",
	}, nil)
	if err != nil {
		t.Fatalf("Run() error = %v", err)
	}
	if atomic.LoadInt32(&hits) != 0 {
		t.Fatalf("greeting must not hit LLM, got hits=%d", hits)
	}
	if res.ModelCalls != 0 || len(res.LLMCalls) != 0 || res.InputTokens != 0 || res.OutputTokens != 0 || res.EstimatedCost != 0 || res.ModelID != nil || res.ModelCode != "" {
		t.Fatalf("skipLLMCompose must report 0 LLM usage, got %+v", res)
	}
}

func TestOrchestratorRunUsageZeroOnDegradedAndErrors(t *testing.T) {
	t.Run("nil gateway", func(t *testing.T) {
		o := New(nil, nil, aitools.NewRegistry(), nil, nil, nil, DefaultLimits())
		o.RegisterAgent(&recordingTestAgent{code: "security_event"})
		res, err := o.Run(context.Background(), RunInput{
			SessionID: uuid.New(), UserID: uuid.New(), Message: "请分析最近的安全事件", TaskType: TaskEventAnalysis,
		}, nil)
		if err != nil {
			t.Fatalf("Run() error = %v", err)
		}
		if res.ModelCalls != 0 || len(res.LLMCalls) != 0 || res.InputTokens != 0 || res.OutputTokens != 0 || res.EstimatedCost != 0 || res.ModelID != nil || res.ModelCode != "" {
			t.Fatalf("nil gateway must report 0 usage, got %+v", res)
		}
	})

	t.Run("model HTTP 500 degraded", func(t *testing.T) {
		m := &aimodel.Model{ID: uuid.New(), Code: "down-model", TimeoutSeconds: 5, Status: "ACTIVE", CostInputUnit: 1, CostOutputUnit: 1}
		gw := newUsageTestGateway(t, m, func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusInternalServerError)
		})
		o := New(nil, gw, aitools.NewRegistry(), nil, nil, nil, DefaultLimits())
		o.RegisterAgent(&recordingTestAgent{code: "security_event"})
		res, err := o.Run(context.Background(), RunInput{
			SessionID: uuid.New(), UserID: uuid.New(), Message: "请分析最近的安全事件", TaskType: TaskEventAnalysis,
		}, nil)
		if err != nil {
			t.Fatalf("Run() error = %v", err)
		}
		if res.ModelCalls != 0 || len(res.LLMCalls) != 0 || res.InputTokens != 0 || res.OutputTokens != 0 || res.EstimatedCost != 0 || res.ModelID != nil || res.ModelCode != "" {
			t.Fatalf("degraded run must report 0 usage, got %+v", res)
		}
	})

	t.Run("input limit exceeded", func(t *testing.T) {
		var hits int32
		m := &aimodel.Model{ID: uuid.New(), Code: "limit-model", TimeoutSeconds: 5, Status: "ACTIVE"}
		gw := newUsageTestGateway(t, m, func(w http.ResponseWriter, r *http.Request) {
			atomic.AddInt32(&hits, 1)
		})
		lim := DefaultLimits()
		lim.MaxInputTokens = 10
		o := New(nil, gw, aitools.NewRegistry(), nil, nil, nil, lim)
		o.RegisterAgent(&recordingTestAgent{code: "security_event"})
		res, err := o.Run(context.Background(), RunInput{
			SessionID: uuid.New(), UserID: uuid.New(), Message: "请分析最近的安全事件", TaskType: TaskEventAnalysis,
		}, nil)
		if err != nil {
			t.Fatalf("Run() error = %v", err)
		}
		if atomic.LoadInt32(&hits) != 0 {
			t.Fatalf("input limit exceeded must not hit LLM, hits=%d", hits)
		}
		if res.ModelCalls != 0 || len(res.LLMCalls) != 0 || res.ModelID != nil {
			t.Fatalf("input limit exceeded must report 0 usage, got %+v", res)
		}
	})
}

func TestOrchestratorRunUsageSingleAndMissingUsage(t *testing.T) {
	t.Run("single call with real usage and cost", func(t *testing.T) {
		m := &aimodel.Model{
			ID: uuid.New(), Code: "paid-qwen", TimeoutSeconds: 5, Status: "ACTIVE",
			CostInputUnit: 0.2, CostOutputUnit: 0.6,
		}
		gw := newUsageTestGateway(t, m, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"choices":[{"message":{"content":"总结结论"},"finish_reason":"stop"}],"usage":{"prompt_tokens":1000,"completion_tokens":500}}`)
		})
		o := New(nil, gw, aitools.NewRegistry(), nil, nil, nil, DefaultLimits())
		o.RegisterAgent(&recordingTestAgent{code: "security_event"})

		res, err := o.Run(context.Background(), RunInput{
			SessionID: uuid.New(), UserID: uuid.New(), Message: "分析安全事件", TaskType: TaskEventAnalysis,
		}, nil)
		if err != nil {
			t.Fatalf("Run() error = %v", err)
		}
		wantCost := 1.0*0.2 + 0.5*0.6 // 0.5
		if res.ModelCalls != 1 || len(res.LLMCalls) != 1 {
			t.Fatalf("ModelCalls=%d len(LLMCalls)=%d, want 1", res.ModelCalls, len(res.LLMCalls))
		}
		if res.InputTokens != 1000 || res.OutputTokens != 500 || math.Abs(res.EstimatedCost-wantCost) > 1e-9 {
			t.Fatalf("totals = (%d, %d, %v), want (1000, 500, %v)", res.InputTokens, res.OutputTokens, res.EstimatedCost, wantCost)
		}
		if res.ModelID == nil || *res.ModelID != m.ID || res.ModelCode != m.Code {
			t.Fatalf("model = (%v, %q), want (%s, %q)", res.ModelID, res.ModelCode, m.ID, m.Code)
		}
	})

	t.Run("empty summary still records successful call", func(t *testing.T) {
		m := &aimodel.Model{ID: uuid.New(), Code: "empty-sum", TimeoutSeconds: 5, Status: "ACTIVE", CostInputUnit: 1.0}
		gw := newUsageTestGateway(t, m, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"choices":[{"message":{"content":"   "},"finish_reason":"stop"}],"usage":{"prompt_tokens":500,"completion_tokens":0}}`)
		})
		o := New(nil, gw, aitools.NewRegistry(), nil, nil, nil, DefaultLimits())
		o.RegisterAgent(&recordingTestAgent{code: "security_event"})

		res, err := o.Run(context.Background(), RunInput{
			SessionID: uuid.New(), UserID: uuid.New(), Message: "分析安全事件", TaskType: TaskEventAnalysis,
		}, nil)
		if err != nil {
			t.Fatalf("Run() error = %v", err)
		}
		if res.ModelCalls != 1 || res.InputTokens != 500 || res.OutputTokens != 0 || math.Abs(res.EstimatedCost-0.5) > 1e-9 {
			t.Fatalf("empty summary call must still record real usage, got %+v", res)
		}
	})

	t.Run("missing usage records 1 call with 0 tokens", func(t *testing.T) {
		m := &aimodel.Model{ID: uuid.New(), Code: "no-usage", TimeoutSeconds: 5, Status: "ACTIVE", CostInputUnit: 1.0, CostOutputUnit: 1.0}
		gw := newUsageTestGateway(t, m, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"choices":[{"message":{"content":"无 usage 总结"},"finish_reason":"stop"}]}`)
		})
		o := New(nil, gw, aitools.NewRegistry(), nil, nil, nil, DefaultLimits())
		o.RegisterAgent(&recordingTestAgent{code: "security_event"})

		res, err := o.Run(context.Background(), RunInput{
			SessionID: uuid.New(), UserID: uuid.New(), Message: "分析安全事件", TaskType: TaskEventAnalysis,
		}, nil)
		if err != nil {
			t.Fatalf("Run() error = %v", err)
		}
		if res.ModelCalls != 1 || len(res.LLMCalls) != 1 {
			t.Fatalf("ModelCalls=%d len(LLMCalls)=%d, want 1", res.ModelCalls, len(res.LLMCalls))
		}
		if res.InputTokens != 0 || res.OutputTokens != 0 || res.EstimatedCost != 0 {
			t.Fatalf("missing usage must record 0 tokens/cost (no EstimateTokens fallback), got %+v", res)
		}
		if res.ModelID == nil || *res.ModelID != m.ID || res.ModelCode != m.Code {
			t.Fatalf("model = (%v, %q), want (%s, %q)", res.ModelID, res.ModelCode, m.ID, m.Code)
		}
	})
}

func TestOrchestratorRunUsageAgentComposeAndFailover(t *testing.T) {
	t.Run("agent LLMCompose + composeAnswer accumulates both calls", func(t *testing.T) {
		var seq int32
		m := &aimodel.Model{
			ID: uuid.New(), Code: "multi-call", TimeoutSeconds: 5, Status: "ACTIVE",
			CostInputUnit: 0.1, CostOutputUnit: 0.2,
		}
		gw := newUsageTestGateway(t, m, func(w http.ResponseWriter, r *http.Request) {
			n := atomic.AddInt32(&seq, 1)
			w.Header().Set("Content-Type", "application/json")
			if n == 1 {
				_, _ = io.WriteString(w, `{"choices":[{"message":{"content":"agent 摘要"},"finish_reason":"stop"}],"usage":{"prompt_tokens":200,"completion_tokens":50}}`)
				return
			}
			_, _ = io.WriteString(w, `{"choices":[{"message":{"content":"final 摘要"},"finish_reason":"stop"}],"usage":{"prompt_tokens":300,"completion_tokens":100}}`)
		})
		o := New(nil, gw, aitools.NewRegistry(), nil, nil, nil, DefaultLimits())
		o.RegisterAgent(&llmComposeAgent{code: "security_event", callModel: true})

		res, err := o.Run(context.Background(), RunInput{
			SessionID: uuid.New(), UserID: uuid.New(), Message: "分析安全事件", TaskType: TaskEventAnalysis,
		}, nil)
		if err != nil {
			t.Fatalf("Run() error = %v", err)
		}
		if res.ModelCalls != 2 || len(res.LLMCalls) != 2 {
			t.Fatalf("ModelCalls=%d len(LLMCalls)=%d, want 2", res.ModelCalls, len(res.LLMCalls))
		}
		if res.InputTokens != 500 || res.OutputTokens != 150 {
			t.Fatalf("tokens = (%d, %d), want (500, 150)", res.InputTokens, res.OutputTokens)
		}
		wantCost := 0.5*0.1 + 0.15*0.2
		if math.Abs(res.EstimatedCost-wantCost) > 1e-9 {
			t.Fatalf("EstimatedCost = %v, want %v", res.EstimatedCost, wantCost)
		}
	})

	t.Run("agent succeeds LLMCompose then fails + composeAnswer fails keeps only 1 call", func(t *testing.T) {
		var seq int32
		m := &aimodel.Model{ID: uuid.New(), Code: "partial-fail", TimeoutSeconds: 5, Status: "ACTIVE"}
		gw := newUsageTestGateway(t, m, func(w http.ResponseWriter, r *http.Request) {
			n := atomic.AddInt32(&seq, 1)
			if n == 1 {
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, `{"choices":[{"message":{"content":"agent ok"},"finish_reason":"stop"}],"usage":{"prompt_tokens":120,"completion_tokens":30}}`)
				return
			}
			w.WriteHeader(http.StatusBadGateway)
		})
		o := New(nil, gw, aitools.NewRegistry(), nil, nil, nil, DefaultLimits())
		o.RegisterAgent(&llmComposeAgent{code: "security_event", callModel: true, retErr: errors.New("agent downstream fail")})

		res, err := o.Run(context.Background(), RunInput{
			SessionID: uuid.New(), UserID: uuid.New(), Message: "分析安全事件", TaskType: TaskEventAnalysis,
		}, nil)
		if err != nil {
			t.Fatalf("Run() error = %v", err)
		}
		if res.ModelCalls != 1 || res.InputTokens != 120 || res.OutputTokens != 30 {
			t.Fatalf("expected 1 successful call (120, 30), got %+v", res)
		}
	})

	t.Run("failover across calls hits distinct models", func(t *testing.T) {
		var hits1 int32
		srv1 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			n := atomic.AddInt32(&hits1, 1)
			if n == 1 {
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]interface{}{
					"choices": []map[string]interface{}{{"message": map[string]string{"content": "part1"}, "finish_reason": "length"}},
					"usage":   map[string]int{"prompt_tokens": 100, "completion_tokens": 40},
				})
				return
			}
			w.WriteHeader(http.StatusInternalServerError)
		}))
		defer srv1.Close()

		srv2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"choices": []map[string]interface{}{{"message": map[string]string{"content": "part2"}, "finish_reason": "stop"}},
				"usage":   map[string]int{"prompt_tokens": 200, "completion_tokens": 60},
			})
		}))
		defer srv2.Close()

		m1 := &aimodel.Model{ID: uuid.New(), Code: "model-a", Priority: 1, TimeoutSeconds: 5, Status: "ACTIVE", CostInputUnit: 0.5, CostOutputUnit: 1.0}
		m2 := &aimodel.Model{ID: uuid.New(), Code: "model-b", Priority: 2, TimeoutSeconds: 5, Status: "ACTIVE", CostInputUnit: 0.2, CostOutputUnit: 0.4}
		p1 := &aimodel.Provider{ID: uuid.New(), Name: "p1", Type: aimodel.ProviderOpenAICompatible, BaseURL: srv1.URL, AllowedTargets: []string{"127.0.0.1/32"}}
		p2 := &aimodel.Provider{ID: uuid.New(), Name: "p2", Type: aimodel.ProviderOpenAICompatible, BaseURL: srv2.URL, AllowedTargets: []string{"127.0.0.1/32"}}

		gw := aimodel.NewGateway(nil)
		gw.SetRoutes(map[aimodel.TaskComplexity][]struct {
			Model    *aimodel.Model
			Provider *aimodel.Provider
		}{
			aimodel.ComplexityStandard: {{Model: m1, Provider: p1}, {Model: m2, Provider: p2}},
		})

		o := New(nil, gw, aitools.NewRegistry(), nil, nil, nil, TaskLimits{MaxAgents: 4, MaxDuration: time.Minute})
		o.RegisterAgent(&recordingTestAgent{code: "security_event"})

		res, err := o.Run(context.Background(), RunInput{
			SessionID: uuid.New(), UserID: uuid.New(), Message: "分析安全事件", TaskType: TaskEventAnalysis,
		}, nil)
		if err != nil {
			t.Fatalf("Run() error = %v", err)
		}
		if res.ModelCalls != 2 || len(res.LLMCalls) != 2 {
			t.Fatalf("ModelCalls=%d len(LLMCalls)=%d, want 2", res.ModelCalls, len(res.LLMCalls))
		}
		if res.LLMCalls[0].ModelID != m1.ID || res.LLMCalls[1].ModelID != m2.ID {
			t.Fatalf("per-call models = (%s, %s), want (%s, %s)", res.LLMCalls[0].ModelID, res.LLMCalls[1].ModelID, m1.ID, m2.ID)
		}
		if res.ModelID == nil || *res.ModelID != m2.ID {
			t.Fatalf("RunResult.ModelID = %v, want %s", res.ModelID, m2.ID)
		}
		if res.ModelCode != "model-a,model-b" {
			t.Fatalf("RunResult.ModelCode = %q, want model-a,model-b", res.ModelCode)
		}
		wantCost := (0.1*0.5 + 0.04*1.0) + (0.2*0.2 + 0.06*0.4)
		if math.Abs(res.EstimatedCost-wantCost) > 1e-9 {
			t.Fatalf("EstimatedCost = %v, want %v", res.EstimatedCost, wantCost)
		}
	})
}

func TestJoinUniqueModelCodesTruncation(t *testing.T) {
	got := joinUniqueModelCodes([]string{
		strings.Repeat("a", 60),
		strings.Repeat("a", 60),
		strings.Repeat("中", 30),
	}, 100)
	if len(got) > 100 || utf8.RuneCountInString(got) > 100 || !utf8.ValidString(got) {
		t.Fatalf("invalid truncated model codes: len=%d runes=%d valid=%v val=%q", len(got), utf8.RuneCountInString(got), utf8.ValidString(got), got)
	}
}

type concurrentLLMComposeAgent struct {
	code   string
	fanout int
}

func (a *concurrentLLMComposeAgent) Code() string { return a.code }

func (a *concurrentLLMComposeAgent) Analyze(ctx context.Context, in *AnalyzeInput) (*AnalyzeResult, error) {
	var wg sync.WaitGroup
	for i := 0; i < a.fanout; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if in.LLMCompose != nil {
				_, _ = in.LLMCompose(ctx, "agent sys", "agent user")
			}
		}()
	}
	wg.Wait()
	return &AnalyzeResult{FactsText: "fact:" + a.code}, nil
}

// TestOrchestratorConcurrentLLMComposeRace 回归：并发 Orchestrator.Run 且 Agent 内部并发调用
// AnalyzeInput.LLMCompose（混合成功与上游 500 失败）在 -race 下无竞态且记账精确。
func TestOrchestratorConcurrentLLMComposeRace(t *testing.T) {
	var seq int32
	m := &aimodel.Model{
		ID: uuid.New(), Code: "race-model", TimeoutSeconds: 5, Status: "ACTIVE",
		CostInputUnit: 0.5, CostOutputUnit: 1.0,
	}
	gw := newUsageTestGateway(t, m, func(w http.ResponseWriter, r *http.Request) {
		n := atomic.AddInt32(&seq, 1)
		// 仅让约 1/3 的调用失败，确保既有成功也有失败路径但不触发连续 3 次熔断
		if n%3 == 0 {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"choices":[{"message":{"content":"ok"},"finish_reason":"stop"}],"usage":{"prompt_tokens":100,"completion_tokens":20}}`)
	})
	o := New(nil, gw, aitools.NewRegistry(), nil, nil, nil, DefaultLimits())
	o.RegisterAgent(&concurrentLLMComposeAgent{code: "security_event", fanout: 6})

	const runs = 6
	var wg sync.WaitGroup
	errs := make(chan error, runs)
	var totalCalls atomic.Int64
	for i := 0; i < runs; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			res, err := o.Run(context.Background(), RunInput{
				SessionID: uuid.New(),
				UserID:    uuid.New(),
				Message:   "请分析最近的安全事件",
				TaskType:  TaskEventAnalysis,
			}, nil)
			if err != nil {
				errs <- err
				return
			}
			if res.ModelCalls != len(res.LLMCalls) {
				errs <- errors.New("ModelCalls mismatch len(LLMCalls)")
				return
			}
			if res.InputTokens != res.ModelCalls*100 || res.OutputTokens != res.ModelCalls*20 {
				errs <- errors.New("token totals mismatch ModelCalls")
				return
			}
			wantCost := float64(res.ModelCalls) * (0.1*0.5 + 0.02*1.0)
			if math.Abs(res.EstimatedCost-wantCost) > 1e-9 {
				errs <- errors.New("EstimatedCost mismatch")
				return
			}
			totalCalls.Add(int64(res.ModelCalls))
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	if totalCalls.Load() == 0 {
		t.Fatal("expected non-zero successful LLM calls across concurrent runs")
	}
}
