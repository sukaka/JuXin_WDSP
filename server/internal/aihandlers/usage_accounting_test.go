package aihandlers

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

	"github.com/google/uuid"
	"github.com/jiuzhang-waf/server/internal/aicost"
	"github.com/jiuzhang-waf/server/internal/aimodel"
	"github.com/jiuzhang-waf/server/internal/aiorchestrator"
	"github.com/jiuzhang-waf/server/internal/aitools"
	"github.com/jiuzhang-waf/server/internal/authz"
)

type recordedMsg struct {
	sessionID    uuid.UUID
	role         string
	content      string
	modelID      *uuid.UUID
	inTok        int
	outTok       int
	finishReason string
}

type recordingSessionStore struct {
	mu       sync.Mutex
	sessions map[uuid.UUID]*aiorchestrator.Session
	msgs     []recordedMsg
}

func newRecordingSessionStore() *recordingSessionStore {
	return &recordingSessionStore{sessions: map[uuid.UUID]*aiorchestrator.Session{}}
}

func (s *recordingSessionStore) Create(_ context.Context, userID uuid.UUID, title string) (*aiorchestrator.Session, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sess := &aiorchestrator.Session{ID: uuid.New(), UserID: userID, Title: title, Status: "ACTIVE"}
	s.sessions[sess.ID] = sess
	return sess, nil
}

func (s *recordingSessionStore) Get(_ context.Context, id uuid.UUID) (*aiorchestrator.Session, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sess, ok := s.sessions[id]
	if !ok {
		return nil, aiorchestrator.ErrSessionNotFound
	}
	cp := *sess
	return &cp, nil
}

func (s *recordingSessionStore) List(_ context.Context, _ uuid.UUID, _ bool, _, _ int) ([]aiorchestrator.Session, int64, error) {
	return nil, 0, nil
}
func (s *recordingSessionStore) Rename(_ context.Context, _ uuid.UUID, _ string) error { return nil }
func (s *recordingSessionStore) Archive(_ context.Context, _ uuid.UUID) error          { return nil }

func (s *recordingSessionStore) Delete(_ context.Context, id uuid.UUID) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.sessions, id)
	return nil
}

func (s *recordingSessionStore) AppendMessage(_ context.Context, sessionID uuid.UUID, role, content string, modelID, _ *uuid.UUID, inTok, outTok int, finishReason string) (uuid.UUID, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var copiedModel *uuid.UUID
	if modelID != nil {
		id := *modelID
		copiedModel = &id
	}
	s.msgs = append(s.msgs, recordedMsg{
		sessionID:    sessionID,
		role:         role,
		content:      content,
		modelID:      copiedModel,
		inTok:        inTok,
		outTok:       outTok,
		finishReason: finishReason,
	})
	if sess, ok := s.sessions[sessionID]; ok {
		ctxTok := inTok + outTok
		if ctxTok <= 0 {
			ctxTok = aiorchestrator.EstimateTokens(content)
		}
		sess.ContextTokenCount += ctxTok
	}
	return uuid.New(), nil
}

func (s *recordingSessionStore) RecentMessages(_ context.Context, sessionID uuid.UUID, _ int) ([]aiorchestrator.Message, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []aiorchestrator.Message
	for _, m := range s.msgs {
		if m.sessionID == sessionID {
			out = append(out, aiorchestrator.Message{
				ID:        uuid.New(),
				Role:      m.role,
				Content:   m.content,
				CreatedAt: time.Now(),
			})
		}
	}
	return out, nil
}

func (s *recordingSessionStore) MaybeCompress(_ context.Context, _ uuid.UUID, _ int) (bool, error) {
	return false, nil
}

func (s *recordingSessionStore) AddFeedback(_ context.Context, _, _, _ uuid.UUID, _ int, _, _ string) error {
	return nil
}

func (s *recordingSessionStore) GetMessage(_ context.Context, _ uuid.UUID) (*aiorchestrator.Message, *uuid.UUID, error) {
	return nil, nil, aiorchestrator.ErrSessionNotFound
}

type highCostCostService struct {
	stubCostService
	highCostErr error
	highCalls   int
}

func (h *highCostCostService) IsHighCostTask(taskType string, est int) bool {
	return aicost.NewRecorder(nil, aicost.DefaultQuotas()).IsHighCostTask(taskType, est)
}

func (h *highCostCostService) CheckHighCostQuota(_ context.Context, _ uuid.UUID) error {
	h.highCalls++
	return h.highCostErr
}

type simpleFactAgent struct{ code string }

func (a *simpleFactAgent) Code() string { return a.code }
func (a *simpleFactAgent) Analyze(_ context.Context, _ *aiorchestrator.AnalyzeInput) (*aiorchestrator.AnalyzeResult, error) {
	return &aiorchestrator.AnalyzeResult{FactsText: "确定性事实 [E1]"}, nil
}

func newHandlerTestGateway(t *testing.T, model *aimodel.Model, fn http.HandlerFunc) *aimodel.Gateway {
	t.Helper()
	srv := httptest.NewServer(fn)
	t.Cleanup(srv.Close)

	gw := aimodel.NewGateway(nil)
	p := &aimodel.Provider{
		ID:             uuid.New(),
		Name:           "handler-test",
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

func testPrincipalWithRoles(perms ...string) *authz.Principal {
	p := noisePrincipal(perms...)
	p.Roles = []string{"SECURITY_ADMIN"}
	return p
}

func TestChatUsageAccountingScenarios(t *testing.T) {
	t.Run("greeting skipLLMCompose=true records 0 usage and preserves context_token_count", func(t *testing.T) {
		var hits int32
		m := &aimodel.Model{ID: uuid.New(), Code: "paid-model", TimeoutSeconds: 5, Status: "ACTIVE", CostInputUnit: 1.0, CostOutputUnit: 2.0}
		gw := newHandlerTestGateway(t, m, func(w http.ResponseWriter, r *http.Request) {
			atomic.AddInt32(&hits, 1)
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"choices":[{"message":{"content":"hi"},"finish_reason":"stop"}],"usage":{"prompt_tokens":10,"completion_tokens":5}}`)
		})
		sessStore := newRecordingSessionStore()
		costSvc := &stubCostService{}
		orch := aiorchestrator.New(nil, gw, aitools.NewRegistry(), nil, sessStore, costSvc, aiorchestrator.DefaultLimits())
		d := NewDeps(Deps{Orch: orch, Sessions: sessStore, Cost: costSvc})
		p := testPrincipalWithRoles("ai.chat.use", "ai.sessions.read_own")
		sess, _ := sessStore.Create(context.Background(), p.UserID, "greeting")
		h := noiseMux(d, p)

		rec := doRequest(t, h, http.MethodPost, "/api/v1/ai/sessions/"+sess.ID.String()+"/messages", `{"content":"你好"}`)
		if rec.Code != http.StatusOK {
			t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
		}
		if atomic.LoadInt32(&hits) != 0 {
			t.Fatalf("greeting should not invoke LLM, hits=%d", hits)
		}
		if len(costSvc.usages) != 0 {
			t.Fatalf("skipLLMCompose must record 0 usages, got %+v", costSvc.usages)
		}
		if costSvc.checkCalls != 1 || costSvc.lastEst <= 512 {
			t.Fatalf("CheckQuota must still run with EstimateTokens+512, calls=%d est=%d", costSvc.checkCalls, costSvc.lastEst)
		}
		if len(sessStore.msgs) != 2 {
			t.Fatalf("expected 2 persisted messages (user+assistant), got %d", len(sessStore.msgs))
		}
		for _, msg := range sessStore.msgs {
			if msg.modelID != nil || msg.inTok != 0 || msg.outTok != 0 {
				t.Fatalf("message %s should have nil modelID and 0 tokens, got %+v", msg.role, msg)
			}
		}
		gotSess, _ := sessStore.Get(context.Background(), sess.ID)
		if gotSess.ContextTokenCount <= 0 {
			t.Fatalf("context_token_count should still increase via fallback estimation, got %d", gotSess.ContextTokenCount)
		}
	})

	t.Run("degraded model records 0 usage and 0 message tokens", func(t *testing.T) {
		m := &aimodel.Model{ID: uuid.New(), Code: "down-model", TimeoutSeconds: 5, Status: "ACTIVE", CostInputUnit: 1.0}
		gw := newHandlerTestGateway(t, m, func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusBadGateway)
		})
		sessStore := newRecordingSessionStore()
		costSvc := &stubCostService{}
		orch := aiorchestrator.New(nil, gw, aitools.NewRegistry(), nil, sessStore, costSvc, aiorchestrator.DefaultLimits())
		orch.RegisterAgent(&simpleFactAgent{code: "security_event"})
		d := NewDeps(Deps{Orch: orch, Sessions: sessStore, Cost: costSvc})
		p := testPrincipalWithRoles("ai.chat.use")
		sess, _ := sessStore.Create(context.Background(), p.UserID, "degraded")
		h := noiseMux(d, p)

		rec := doRequest(t, h, http.MethodPost, "/api/v1/ai/sessions/"+sess.ID.String()+"/messages", `{"content":"请分析最近的安全事件"}`)
		if rec.Code != http.StatusOK {
			t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
		}
		if len(costSvc.usages) != 0 {
			t.Fatalf("degraded chat must record 0 usages, got %+v", costSvc.usages)
		}
		for _, msg := range sessStore.msgs {
			if msg.modelID != nil || msg.inTok != 0 || msg.outTok != 0 {
				t.Fatalf("degraded message %s must have 0 tokens and nil modelID, got %+v", msg.role, msg)
			}
		}
		gotSess, _ := sessStore.Get(context.Background(), sess.ID)
		if gotSess.ContextTokenCount <= 0 {
			t.Fatalf("context_token_count must still grow on degraded run, got %d", gotSess.ContextTokenCount)
		}
	})

	t.Run("multi-call auto-continue records per-call usage, model_id, cost, and assistant totals", func(t *testing.T) {
		var seq int32
		m := &aimodel.Model{
			ID: uuid.New(), Code: "qwen-paid", TimeoutSeconds: 5, Status: "ACTIVE",
			CostInputUnit: 0.4, CostOutputUnit: 0.8,
		}
		gw := newHandlerTestGateway(t, m, func(w http.ResponseWriter, r *http.Request) {
			n := atomic.AddInt32(&seq, 1)
			w.Header().Set("Content-Type", "application/json")
			if n == 1 {
				_, _ = io.WriteString(w, `{"choices":[{"message":{"content":"第一段"},"finish_reason":"length"}],"usage":{"prompt_tokens":1000,"completion_tokens":250}}`)
				return
			}
			_, _ = io.WriteString(w, `{"choices":[{"message":{"content":"第二段"},"finish_reason":"stop"}],"usage":{"prompt_tokens":1200,"completion_tokens":500}}`)
		})
		sessStore := newRecordingSessionStore()
		costSvc := &stubCostService{}
		orch := aiorchestrator.New(nil, gw, aitools.NewRegistry(), nil, sessStore, costSvc, aiorchestrator.DefaultLimits())
		orch.RegisterAgent(&simpleFactAgent{code: "security_event"})
		d := NewDeps(Deps{Orch: orch, Sessions: sessStore, Cost: costSvc})
		p := testPrincipalWithRoles("ai.chat.use")
		sess, _ := sessStore.Create(context.Background(), p.UserID, "autocontinue")
		h := noiseMux(d, p)

		rec := doRequest(t, h, http.MethodPost, "/api/v1/ai/sessions/"+sess.ID.String()+"/messages", `{"content":"请分析最近的安全事件"}`)
		if rec.Code != http.StatusOK {
			t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
		}
		if len(costSvc.usages) != 2 {
			t.Fatalf("expected 2 RecordUsage calls, got %d (%+v)", len(costSvc.usages), costSvc.usages)
		}
		u0, u1 := costSvc.usages[0], costSvc.usages[1]
		if u0.modelID == nil || *u0.modelID != m.ID || u0.inTok != 1000 || u0.outTok != 250 || math.Abs(u0.cost-0.6) > 1e-9 {
			t.Fatalf("call 0 usage mismatch: %+v", u0)
		}
		if u1.modelID == nil || *u1.modelID != m.ID || u1.inTok != 1200 || u1.outTok != 500 || math.Abs(u1.cost-0.88) > 1e-9 {
			t.Fatalf("call 1 usage mismatch: %+v", u1)
		}
		if len(sessStore.msgs) != 2 {
			t.Fatalf("expected 2 messages, got %d", len(sessStore.msgs))
		}
		userMsg, asstMsg := sessStore.msgs[0], sessStore.msgs[1]
		if userMsg.modelID != nil || userMsg.inTok != 0 || userMsg.outTok != 0 {
			t.Fatalf("user message should have 0 model tokens, got %+v", userMsg)
		}
		if asstMsg.modelID == nil || *asstMsg.modelID != m.ID || asstMsg.inTok != 2200 || asstMsg.outTok != 750 {
			t.Fatalf("assistant message mismatch: %+v", asstMsg)
		}
	})

	t.Run("missing upstream usage records 1 call with 0 tokens and hit model_id", func(t *testing.T) {
		m := &aimodel.Model{ID: uuid.New(), Code: "no-usage", TimeoutSeconds: 5, Status: "ACTIVE", CostInputUnit: 1.0, CostOutputUnit: 1.0}
		gw := newHandlerTestGateway(t, m, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"choices":[{"message":{"content":"无 usage 总结"},"finish_reason":"stop"}]}`)
		})
		sessStore := newRecordingSessionStore()
		costSvc := &stubCostService{}
		orch := aiorchestrator.New(nil, gw, aitools.NewRegistry(), nil, sessStore, costSvc, aiorchestrator.DefaultLimits())
		orch.RegisterAgent(&simpleFactAgent{code: "security_event"})
		d := NewDeps(Deps{Orch: orch, Sessions: sessStore, Cost: costSvc})
		p := testPrincipalWithRoles("ai.chat.use")
		sess, _ := sessStore.Create(context.Background(), p.UserID, "no-usage")
		h := noiseMux(d, p)

		rec := doRequest(t, h, http.MethodPost, "/api/v1/ai/sessions/"+sess.ID.String()+"/messages", `{"content":"请分析最近的安全事件"}`)
		if rec.Code != http.StatusOK {
			t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
		}
		if len(costSvc.usages) != 1 {
			t.Fatalf("expected 1 RecordUsage call, got %d", len(costSvc.usages))
		}
		u := costSvc.usages[0]
		if u.modelID == nil || *u.modelID != m.ID || u.inTok != 0 || u.outTok != 0 || u.cost != 0 {
			t.Fatalf("missing usage must record (modelID, 0, 0, 0), got %+v", u)
		}
	})

	t.Run("CheckQuota 429 and CheckHighCostQuota enforcement preserved", func(t *testing.T) {
		sessStore := newRecordingSessionStore()
		cost429 := &stubCostService{checkErr: aicost.ErrQuotaExceeded}
		orch := aiorchestrator.New(nil, nil, aitools.NewRegistry(), nil, sessStore, cost429, aiorchestrator.DefaultLimits())
		d := NewDeps(Deps{Orch: orch, Sessions: sessStore, Cost: cost429})
		p := testPrincipalWithRoles("ai.chat.use")
		sess, _ := sessStore.Create(context.Background(), p.UserID, "quota")
		h := noiseMux(d, p)

		rec := doRequest(t, h, http.MethodPost, "/api/v1/ai/sessions/"+sess.ID.String()+"/messages", `{"content":"分析安全事件"}`)
		if rec.Code != http.StatusTooManyRequests {
			t.Fatalf("CheckQuota exceeded status=%d, want 429", rec.Code)
		}
		if len(cost429.usages) != 0 {
			t.Fatalf("429 request must not record usage")
		}

		hcCost := &highCostCostService{highCostErr: aicost.ErrQuotaExceeded}
		orchHC := aiorchestrator.New(nil, nil, aitools.NewRegistry(), nil, sessStore, hcCost, aiorchestrator.DefaultLimits())
		dHC := NewDeps(Deps{Orch: orchHC, Sessions: sessStore, Cost: hcCost})
		hHC := noiseMux(dHC, p)
		recHC := doRequest(t, hHC, http.MethodPost, "/api/v1/ai/sessions/"+sess.ID.String()+"/messages", `{"content":"请做根因分析"}`)
		if recHC.Code != http.StatusOK || !strings.Contains(recHC.Body.String(), "高成本任务次数已达今日上限") {
			t.Fatalf("expected high-cost quota SSE error, code=%d body=%s", recHC.Code, recHC.Body.String())
		}
		if hcCost.highCalls != 1 || len(hcCost.usages) != 0 {
			t.Fatalf("highCalls=%d usages=%d, want 1/0", hcCost.highCalls, len(hcCost.usages))
		}
	})
}

func TestAnalyzeUsageAccountingScenarios(t *testing.T) {
	t.Run("real model records exact usage and cost", func(t *testing.T) {
		m := &aimodel.Model{
			ID: uuid.New(), Code: "analyze-model", TimeoutSeconds: 5, Status: "ACTIVE",
			CostInputUnit: 0.5, CostOutputUnit: 1.0,
		}
		gw := newHandlerTestGateway(t, m, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"choices": []map[string]interface{}{{"message": map[string]string{"content": "策略优化建议摘要"}, "finish_reason": "stop"}},
				"usage":   map[string]int{"prompt_tokens": 600, "completion_tokens": 200},
			})
		})
		sessStore := newRecordingSessionStore()
		costSvc := &stubCostService{}
		orch := aiorchestrator.New(nil, gw, aitools.NewRegistry(), nil, sessStore, costSvc, aiorchestrator.DefaultLimits())
		orch.RegisterAgent(&simpleFactAgent{code: "waf_policy"})
		d := NewDeps(Deps{Orch: orch, Sessions: sessStore, Cost: costSvc})
		h := noiseMux(d, testPrincipalWithRoles("ai.policy_recommendation.use"))

		rec := doRequest(t, h, http.MethodPost, "/api/v1/ai/analyze/policy-recommendation", `{}`)
		if rec.Code != http.StatusOK {
			t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
		}
		if len(costSvc.usages) != 1 {
			t.Fatalf("expected 1 usage, got %d", len(costSvc.usages))
		}
		u := costSvc.usages[0]
		wantCost := 0.6*0.5 + 0.2*1.0 // 0.5
		if u.modelID == nil || *u.modelID != m.ID || u.inTok != 600 || u.outTok != 200 || math.Abs(u.cost-wantCost) > 1e-9 {
			t.Fatalf("analyze usage mismatch: %+v want cost=%v", u, wantCost)
		}
	})

	t.Run("missing usage records 1 call with 0 tokens", func(t *testing.T) {
		m := &aimodel.Model{ID: uuid.New(), Code: "analyze-no-usage", TimeoutSeconds: 5, Status: "ACTIVE", CostInputUnit: 1.0}
		gw := newHandlerTestGateway(t, m, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"choices":[{"message":{"content":"ok"},"finish_reason":"stop"}]}`)
		})
		sessStore := newRecordingSessionStore()
		costSvc := &stubCostService{}
		orch := aiorchestrator.New(nil, gw, aitools.NewRegistry(), nil, sessStore, costSvc, aiorchestrator.DefaultLimits())
		orch.RegisterAgent(&simpleFactAgent{code: "waf_policy"})
		d := NewDeps(Deps{Orch: orch, Sessions: sessStore, Cost: costSvc})
		h := noiseMux(d, testPrincipalWithRoles("ai.policy_recommendation.use"))

		rec := doRequest(t, h, http.MethodPost, "/api/v1/ai/analyze/policy-recommendation", `{}`)
		if rec.Code != http.StatusOK {
			t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
		}
		if len(costSvc.usages) != 1 {
			t.Fatalf("expected 1 usage, got %d", len(costSvc.usages))
		}
		u := costSvc.usages[0]
		if u.modelID == nil || *u.modelID != m.ID || u.inTok != 0 || u.outTok != 0 || u.cost != 0 {
			t.Fatalf("missing usage mismatch: %+v", u)
		}
	})

	t.Run("CheckQuota 429 enforcement on analyze", func(t *testing.T) {
		sessStore := newRecordingSessionStore()
		costSvc := &stubCostService{checkErr: errors.New("db error wrapped: " + aicost.ErrQuotaExceeded.Error())}
		costSvc.checkErr = aicost.ErrQuotaExceeded
		orch := aiorchestrator.New(nil, nil, aitools.NewRegistry(), nil, sessStore, costSvc, aiorchestrator.DefaultLimits())
		d := NewDeps(Deps{Orch: orch, Sessions: sessStore, Cost: costSvc})
		h := noiseMux(d, testPrincipalWithRoles("ai.policy_recommendation.use"))

		rec := doRequest(t, h, http.MethodPost, "/api/v1/ai/analyze/policy-recommendation", `{}`)
		if rec.Code != http.StatusTooManyRequests {
			t.Fatalf("status=%d, want 429", rec.Code)
		}
		if len(costSvc.usages) != 0 || costSvc.lastEst <= 512 {
			t.Fatalf("CheckQuota must block before running with est>512, usages=%d lastEst=%d", len(costSvc.usages), costSvc.lastEst)
		}
	})
}
