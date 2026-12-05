package apiassets

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/jiuzhang-waf/server/internal/database"
)

// TestListHasModelFilterAndCount 验证 has_model 过滤、已激活模型优先排序与 model_version_count 返回。
func TestListHasModelFilterAndCount(t *testing.T) {
	ctx := context.Background()
	store := NewMemStore()

	epActive, err := store.UpsertDiscovery(ctx, DiscoveryInput{
		Method: "POST", PathTemplate: "/api/v1/orders", Confidence: 0.95, IsAPI: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	epCandidateOnly, err := store.UpsertDiscovery(ctx, DiscoveryInput{
		Method: "POST", PathTemplate: "/api/v1/payments", Confidence: 0.95, IsAPI: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	epNoModel, err := store.UpsertDiscovery(ctx, DiscoveryInput{
		Method: "POST", PathTemplate: "/admin-api/customer/messages/heartbeat", Confidence: 0.9, IsAPI: true,
	})
	if err != nil {
		t.Fatal(err)
	}

	// 调整时间：无模型的心跳接口最新，仅有候选的次之，已激活模型最早
	now := time.Now().UTC()
	activeVerID := uuid.New()
	store.mu.Lock()
	store.byID[epActive.ID].LastSeenAt = now.Add(-3 * time.Minute)
	store.byID[epActive.ID].CurrentModelVersionID = &activeVerID
	store.byID[epCandidateOnly.ID].LastSeenAt = now.Add(-2 * time.Minute)
	store.byID[epNoModel.ID].LastSeenAt = now.Add(-1 * time.Minute)
	store.mu.Unlock()
	store.SetModelVersionCount(epActive.ID, 2)
	store.SetModelVersionCount(epCandidateOnly.ID, 1)

	// 1. 默认列表（has_model=false）：保持 last_seen_at 倒序，并带出 model_version_count
	allList, allTotal, err := store.List(ctx, ListFilter{Page: 1, PageSize: 20})
	if err != nil {
		t.Fatalf("list all: %v", err)
	}
	if allTotal != 3 || len(allList) != 3 {
		t.Fatalf("allTotal=%d len=%d want 3", allTotal, len(allList))
	}
	if allList[0].ID != epNoModel.ID || allList[0].ModelVersionCount != 0 {
		t.Fatalf("first default item=%s count=%d, want heartbeat(0)", allList[0].EndpointKey, allList[0].ModelVersionCount)
	}
	if allList[1].ID != epCandidateOnly.ID || allList[1].ModelVersionCount != 1 {
		t.Fatalf("second default item=%s count=%d, want payments(1)", allList[1].EndpointKey, allList[1].ModelVersionCount)
	}
	if allList[2].ID != epActive.ID || allList[2].ModelVersionCount != 2 {
		t.Fatalf("third default item=%s count=%d, want orders(2)", allList[2].EndpointKey, allList[2].ModelVersionCount)
	}

	// 2. has_model=true：仅返回有模型版本的接口，且已激活模型优先
	mux := newTestMux(NewHandler(store, nil))
	rr := doJSON(t, mux, http.MethodGet, "/api/v1/api-security/endpoints?has_model=true&page=1&page_size=20", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rr.Code, rr.Body.String())
	}
	var resp struct {
		Data struct {
			Items []Endpoint `json:"items"`
			Total int64      `json:"total"`
		} `json:"data"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if resp.Data.Total != 2 || len(resp.Data.Items) != 2 {
		t.Fatalf("has_model total=%d len=%d want 2", resp.Data.Total, len(resp.Data.Items))
	}
	if resp.Data.Items[0].ID != epActive.ID || resp.Data.Items[0].ModelVersionCount != 2 {
		t.Fatalf("first modeled item=%s count=%d, want active orders(2)", resp.Data.Items[0].EndpointKey, resp.Data.Items[0].ModelVersionCount)
	}
	if resp.Data.Items[1].ID != epCandidateOnly.ID || resp.Data.Items[1].ModelVersionCount != 1 {
		t.Fatalf("second modeled item=%s count=%d, want candidate payments(1)", resp.Data.Items[1].EndpointKey, resp.Data.Items[1].ModelVersionCount)
	}
}

// TestMemStoreModelVersionCountNoiseProtectionAndMergeCleanup 验证 MemStore 的
// modelVersionCounts 噪声清理保护（即使尚未激活模型）以及 Merge/删除时的清理一致性。
func TestMemStoreModelVersionCountNoiseProtectionAndMergeCleanup(t *testing.T) {
	ctx := context.Background()
	store := NewMemStore()
	cfg := DefaultDiscoveryFilterConfig()

	// 1. 静态路径但已有候选模型版本（CurrentModelVersionID 为 nil）：必须被噪声清理保护
	protectedCandidate, err := store.UpsertDiscovery(ctx, DiscoveryInput{
		Method: "GET", PathTemplate: "/static/protected-candidate.png", Confidence: 0.6, IsAPI: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	store.SetModelVersionCount(protectedCandidate.ID, 1)

	// 2. 普通无模型静态路径：应被识别为可清理噪声并删除
	plainNoise, err := store.UpsertDiscovery(ctx, DiscoveryInput{
		Method: "GET", PathTemplate: "/static/unprotected.png", Confidence: 0.4, IsAPI: true,
	})
	if err != nil {
		t.Fatal(err)
	}

	preview, err := store.PreviewNoiseCleanup(ctx, cfg, NoiseCleanupFilter{})
	if err != nil {
		t.Fatalf("PreviewNoiseCleanup: %v", err)
	}
	if preview.Total != 1 || preview.ProtectedSkipped != 1 || len(preview.Items) != 1 || preview.Items[0].ID != plainNoise.ID {
		t.Fatalf("preview=%+v, want total=1 protected_skipped=1 item=%s", preview, plainNoise.ID)
	}

	// 显式指定受保护端点执行 IGNORE 与 DELETE 均必须跳过
	for _, act := range []string{NoiseCleanupActionIgnore, NoiseCleanupActionDelete} {
		res, err := store.ExecuteNoiseCleanup(ctx, cfg, NoiseCleanupFilter{
			IDs: []uuid.UUID{protectedCandidate.ID},
		}, act, "tester")
		if err != nil {
			t.Fatalf("ExecuteNoiseCleanup(%s): %v", act, err)
		}
		if res.Affected != 0 || res.ProtectedSkipped != 1 {
			t.Fatalf("ExecuteNoiseCleanup(%s)=%+v, want affected=0 protected_skipped=1", act, res)
		}
		ep, err := store.GetByID(ctx, protectedCandidate.ID)
		if err != nil || ep.AssetStatus != "DISCOVERED" {
			t.Fatalf("protectedCandidate after %s = %+v err=%v, want intact DISCOVERED", act, ep, err)
		}
	}

	// 全量 DELETE：仅删除 plainNoise，保留 protectedCandidate
	delRes, err := store.ExecuteNoiseCleanup(ctx, cfg, NoiseCleanupFilter{}, NoiseCleanupActionDelete, "tester")
	if err != nil {
		t.Fatalf("ExecuteNoiseCleanup(DELETE all): %v", err)
	}
	if delRes.Affected != 1 || delRes.ProtectedSkipped != 1 {
		t.Fatalf("delRes=%+v, want affected=1 protected_skipped=1", delRes)
	}
	if _, err := store.GetByID(ctx, plainNoise.ID); err != ErrNotFound {
		t.Fatalf("plainNoise should be deleted, got err=%v", err)
	}
	if _, err := store.GetByID(ctx, protectedCandidate.ID); err != nil {
		t.Fatalf("protectedCandidate should remain, got err=%v", err)
	}

	// 3. Merge 删除被合并端点时必须同步清理 modelVersionCounts
	primary, err := store.UpsertDiscovery(ctx, DiscoveryInput{
		Method: "POST", PathTemplate: "/api/v1/orders", Confidence: 0.95, IsAPI: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	other, err := store.UpsertDiscovery(ctx, DiscoveryInput{
		Method: "POST", PathTemplate: "/api/v1/orders-legacy", Confidence: 0.9, IsAPI: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	store.SetModelVersionCount(primary.ID, 3)
	store.SetModelVersionCount(other.ID, 2)

	if _, err := store.Merge(ctx, primary.ID, other.ID, "tester"); err != nil {
		t.Fatalf("Merge: %v", err)
	}
	store.mu.Lock()
	_, otherCountExists := store.modelVersionCounts[other.ID]
	primaryCount := store.modelVersionCounts[primary.ID]
	store.mu.Unlock()
	if otherCountExists {
		t.Fatalf("expected modelVersionCounts entry for merged other endpoint %s to be deleted", other.ID)
	}
	if primaryCount != 3 {
		t.Fatalf("primary modelVersionCounts=%d, want 3", primaryCount)
	}
}

// TestListHasModelPGIntegration 在真实 PostgreSQL 上验证 SQL List 的 has_model、
// 已激活模型优先排序、HasModel=false 下的 model_version_count 返回以及与 BusinessType 的组合过滤。
func TestListHasModelPGIntegration(t *testing.T) {
	dsn := os.Getenv("APIASSETS_TEST_PG_DSN")
	if dsn == "" {
		t.Skip("APIASSETS_TEST_PG_DSN not set, skipping PG integration test")
	}

	ctx := context.Background()
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatalf("pgxpool.New: %v", err)
	}
	t.Cleanup(pool.Close)

	if err := database.Migrate(ctx, pool, "../../migrations", "up"); err != nil {
		t.Fatalf("migrate up: %v", err)
	}

	appID := uuid.New()
	if _, err := pool.Exec(ctx, `INSERT INTO applications (id, code, name) VALUES ($1, $2, $3)`,
		appID, "has-model-"+appID.String()[:8], "Has Model Test App"); err != nil {
		t.Fatalf("insert application: %v", err)
	}
	t.Cleanup(func() {
		_, _ = pool.Exec(context.Background(), `UPDATE api_endpoints SET current_model_version_id = NULL WHERE application_id = $1`, appID)
		_, _ = pool.Exec(context.Background(), `DELETE FROM api_endpoints WHERE application_id = $1`, appID)
		_, _ = pool.Exec(context.Background(), `DELETE FROM applications WHERE id = $1`, appID)
	})

	store := NewStore(pool)
	epActive, err := store.UpsertDiscovery(ctx, DiscoveryInput{
		ApplicationID: &appID, Host: "has-model.test.local",
		Method: "POST", PathTemplate: "/orders", Confidence: 0.95, IsAPI: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	epCandidateOnly, err := store.UpsertDiscovery(ctx, DiscoveryInput{
		ApplicationID: &appID, Host: "has-model.test.local",
		Method: "POST", PathTemplate: "/payments", Confidence: 0.95, IsAPI: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	epNoModel, err := store.UpsertDiscovery(ctx, DiscoveryInput{
		ApplicationID: &appID, Host: "has-model.test.local",
		Method: "POST", PathTemplate: "/heartbeat", Confidence: 0.9, IsAPI: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	epOrderNoModel, err := store.UpsertDiscovery(ctx, DiscoveryInput{
		ApplicationID: &appID, Host: "has-model.test.local",
		Method: "GET", PathTemplate: "/orders/status", Confidence: 0.92, IsAPI: true,
	})
	if err != nil {
		t.Fatal(err)
	}

	if _, err := store.UpsertAsset(ctx, epActive.ID, AssetProfile{BusinessType: "ORDER"}); err != nil {
		t.Fatalf("upsert epActive asset: %v", err)
	}
	if _, err := store.UpsertAsset(ctx, epCandidateOnly.ID, AssetProfile{BusinessType: "PAYMENT"}); err != nil {
		t.Fatalf("upsert epCandidateOnly asset: %v", err)
	}
	if _, err := store.UpsertAsset(ctx, epOrderNoModel.ID, AssetProfile{BusinessType: "ORDER"}); err != nil {
		t.Fatalf("upsert epOrderNoModel asset: %v", err)
	}

	activeVerID := uuid.New()
	if _, err := pool.Exec(ctx, `
INSERT INTO api_model_versions (id, api_endpoint_id, endpoint_key, status, version_number, content_hash)
VALUES ($1, $2, $3, 'CANDIDATE', 1, 'sha256:test-hm-active-1'),
       ($4, $2, $3, 'FORMAL', 2, 'sha256:test-hm-active-2')`,
		uuid.New(), epActive.ID, epActive.EndpointKey, activeVerID); err != nil {
		t.Fatalf("insert active model versions: %v", err)
	}
	if _, err := pool.Exec(ctx, `
INSERT INTO api_model_versions (api_endpoint_id, endpoint_key, status, version_number, content_hash)
VALUES ($1, $2, 'CANDIDATE', 1, 'sha256:test-hm-cand-1')`,
		epCandidateOnly.ID, epCandidateOnly.EndpointKey); err != nil {
		t.Fatalf("insert candidate model version: %v", err)
	}

	// 时间顺序：epActive 最早，epCandidateOnly 次之，epNoModel 第三，epOrderNoModel 最新
	now := time.Now().UTC().Truncate(time.Microsecond)
	if _, err := pool.Exec(ctx, `UPDATE api_endpoints SET current_model_version_id = $1, last_seen_at = $2 WHERE id = $3`,
		activeVerID, now.Add(-4*time.Minute), epActive.ID); err != nil {
		t.Fatalf("update epActive: %v", err)
	}
	if _, err := pool.Exec(ctx, `UPDATE api_endpoints SET last_seen_at = $1 WHERE id = $2`,
		now.Add(-3*time.Minute), epCandidateOnly.ID); err != nil {
		t.Fatalf("update epCandidateOnly: %v", err)
	}
	if _, err := pool.Exec(ctx, `UPDATE api_endpoints SET last_seen_at = $1 WHERE id = $2`,
		now.Add(-2*time.Minute), epNoModel.ID); err != nil {
		t.Fatalf("update epNoModel: %v", err)
	}
	if _, err := pool.Exec(ctx, `UPDATE api_endpoints SET last_seen_at = $1 WHERE id = $2`,
		now.Add(-1*time.Minute), epOrderNoModel.ID); err != nil {
		t.Fatalf("update epOrderNoModel: %v", err)
	}

	// (a) HasModel=true：仅返回有模型版本的接口，且已激活模型优先于更新的仅候选模型接口
	modeled, modeledTotal, err := store.List(ctx, ListFilter{ApplicationID: &appID, HasModel: true, Page: 1, PageSize: 20})
	if err != nil {
		t.Fatalf("List(HasModel=true): %v", err)
	}
	if modeledTotal != 2 || len(modeled) != 2 {
		t.Fatalf("HasModel=true got total=%d len=%d want 2 (list=%+v)", modeledTotal, len(modeled), modeled)
	}
	if modeled[0].ID != epActive.ID || modeled[0].CurrentModelVersionID == nil || *modeled[0].CurrentModelVersionID != activeVerID || modeled[0].ModelVersionCount != 2 {
		t.Fatalf("modeled[0]=%+v, want active epActive(%s) activeVer=%s count=2", modeled[0], epActive.ID, activeVerID)
	}
	if modeled[1].ID != epCandidateOnly.ID || modeled[1].CurrentModelVersionID != nil || modeled[1].ModelVersionCount != 1 {
		t.Fatalf("modeled[1]=%+v, want candidate epCandidateOnly(%s) count=1", modeled[1], epCandidateOnly.ID)
	}

	// (b) HasModel=false：按 last_seen_at 倒序返回全部接口，且每个接口的 model_version_count 准确
	allList, allTotal, err := store.List(ctx, ListFilter{ApplicationID: &appID, HasModel: false, Page: 1, PageSize: 20})
	if err != nil {
		t.Fatalf("List(HasModel=false): %v", err)
	}
	if allTotal != 4 || len(allList) != 4 {
		t.Fatalf("HasModel=false got total=%d len=%d want 4", allTotal, len(allList))
	}
	wantAll := []struct {
		id    uuid.UUID
		count int64
	}{
		{epOrderNoModel.ID, 0},
		{epNoModel.ID, 0},
		{epCandidateOnly.ID, 1},
		{epActive.ID, 2},
	}
	for i, w := range wantAll {
		if allList[i].ID != w.id || allList[i].ModelVersionCount != w.count {
			t.Fatalf("allList[%d]=id:%s count:%d, want id:%s count:%d", i, allList[i].ID, allList[i].ModelVersionCount, w.id, w.count)
		}
	}

	// (c) HasModel=true 组合 BusinessType 过滤（验证 countSQL 与列表 SQL 的 LEFT JOIN api_assets + EXISTS 组合）
	orderModeled, orderTotal, err := store.List(ctx, ListFilter{
		ApplicationID: &appID,
		HasModel:      true,
		BusinessType:  "ORDER",
		Page:          1,
		PageSize:      20,
	})
	if err != nil {
		t.Fatalf("List(HasModel=true, BusinessType=ORDER): %v", err)
	}
	if orderTotal != 1 || len(orderModeled) != 1 || orderModeled[0].ID != epActive.ID || orderModeled[0].BusinessType != "ORDER" || orderModeled[0].ModelVersionCount != 2 {
		t.Fatalf("HasModel+ORDER got total=%d list=%+v, want only epActive(%s) ORDER count=2", orderTotal, orderModeled, epActive.ID)
	}

	otherModeled, otherTotal, err := store.List(ctx, ListFilter{
		ApplicationID: &appID,
		HasModel:      true,
		BusinessType:  "OTHER",
		Page:          1,
		PageSize:      20,
	})
	if err != nil {
		t.Fatalf("List(HasModel=true, BusinessType=OTHER): %v", err)
	}
	if otherTotal != 0 || len(otherModeled) != 0 {
		t.Fatalf("HasModel+OTHER got total=%d list=%+v, want empty (epNoModel has no model)", otherTotal, otherModeled)
	}
}
