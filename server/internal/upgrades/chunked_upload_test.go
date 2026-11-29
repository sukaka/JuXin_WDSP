package upgrades

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jiuzhang-waf/server/internal/audits"
	"github.com/jiuzhang-waf/server/internal/authz"
)

func withUser(r *http.Request, userID uuid.UUID) *http.Request {
	return r.WithContext(authz.WithPrincipal(r.Context(), &authz.Principal{
		UserID:   userID,
		Username: "admin-" + userID.String()[:8],
	}))
}

func decodeDataEnvelope[T any](t *testing.T, rec *httptest.ResponseRecorder) T {
	t.Helper()
	var env struct {
		Code    string          `json:"code"`
		Message string          `json:"message"`
		Data    json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil {
		t.Fatalf("decode envelope failed: %v, body=%s", err, rec.Body.String())
	}
	var out T
	if len(env.Data) > 0 {
		if err := json.Unmarshal(env.Data, &out); err != nil {
			t.Fatalf("decode data failed: %v, data=%s", err, string(env.Data))
		}
	}
	return out
}

func TestChunkedUploadFullLifecycleUpdateFull(t *testing.T) {
	t.Parallel()
	srcPath := filepath.Join(t.TempDir(), "jiuzhang-wdsp-update-full-1.23.0-amd64.tar.gz")
	_, content, pub, _ := writeUpdateFullTestArtifact(t, srcPath, nil, nil, true)
	sum := sha256.Sum256(content)
	fileSHA := hex.EncodeToString(sum[:])

	h, reg, exec, pkgDir := newUploadTestHandler(t, pub)
	h.minChunkSizeBytes = 256
	h.chunkDiskFloorByte = 1024
	h.diskFreeFn = func(string) int64 { return 10 << 30 }

	userID := uuid.New()
	chunkSize := int64(len(content)/3 + 1)
	if chunkSize < 256 {
		chunkSize = 256
	}

	// 1. Init session
	initBody, _ := json.Marshal(map[string]any{
		"file_name":   "jiuzhang-wdsp-update-full-1.23.0-amd64.tar.gz",
		"file_size":   len(content),
		"chunk_size":  chunkSize,
		"file_sha256": fileSHA,
	})
	initReq := withUser(httptest.NewRequest(http.MethodPost, "/api/v1/upgrades/packages/uploads", bytes.NewReader(initBody)), userID)
	initRec := httptest.NewRecorder()
	h.InitChunkedUpload(initRec, initReq)
	if initRec.Code != http.StatusOK {
		t.Fatalf("init status = %d, body = %s", initRec.Code, initRec.Body.String())
	}
	sess := decodeDataEnvelope[ChunkUploadSessionResponse](t, initRec)
	if sess.UploadID == "" || sess.TotalChunks < 2 || sess.Status != ChunkSessionUploading {
		t.Fatalf("unexpected init session: %+v", sess)
	}

	// Helper to PUT a chunk
	putChunk := func(idx int, data []byte, shaHeader string, uid uuid.UUID) *httptest.ResponseRecorder {
		req := withUser(httptest.NewRequest(http.MethodPut, "/api/v1/upgrades/packages/uploads/"+sess.UploadID+"/chunks/"+strconv.Itoa(idx), bytes.NewReader(data)), uid)
		req.SetPathValue("upload_id", sess.UploadID)
		req.SetPathValue("index", strconv.Itoa(idx))
		if shaHeader != "" {
			req.Header.Set("X-Chunk-SHA256", shaHeader)
		}
		rec := httptest.NewRecorder()
		h.UploadChunk(rec, req)
		return rec
	}

	// Build chunk slices
	chunks := make([][]byte, sess.TotalChunks)
	for i := 0; i < sess.TotalChunks; i++ {
		start := int64(i) * sess.ChunkSize
		end := start + sess.ChunkSize
		if end > int64(len(content)) {
			end = int64(len(content))
		}
		chunks[i] = content[start:end]
	}

	// 2. Upload chunks out-of-order: last chunk first, wrong SHA rejected, then retry succeeds
	lastIdx := sess.TotalChunks - 1
	badRec := putChunk(lastIdx, chunks[lastIdx], strings.Repeat("0", 64), userID)
	if badRec.Code != http.StatusBadRequest {
		t.Fatalf("bad X-Chunk-SHA256 status = %d, want 400", badRec.Code)
	}

	// Upload in reverse order + duplicate retry of chunk 0
	for i := sess.TotalChunks - 1; i >= 0; i-- {
		csum := sha256.Sum256(chunks[i])
		rec := putChunk(i, chunks[i], hex.EncodeToString(csum[:]), userID)
		if rec.Code != http.StatusOK {
			t.Fatalf("chunk %d status = %d, body = %s", i, rec.Code, rec.Body.String())
		}
	}
	// Idempotent retry of chunk 0
	c0sum := sha256.Sum256(chunks[0])
	if rec := putChunk(0, chunks[0], hex.EncodeToString(c0sum[:]), userID); rec.Code != http.StatusOK {
		t.Fatalf("idempotent retry chunk 0 status = %d, body = %s", rec.Code, rec.Body.String())
	}

	// 3. GET resume status checks owner + uploaded_chunks
	getReq := withUser(httptest.NewRequest(http.MethodGet, "/api/v1/upgrades/packages/uploads/"+sess.UploadID, nil), userID)
	getReq.SetPathValue("upload_id", sess.UploadID)
	getRec := httptest.NewRecorder()
	h.GetChunkedUpload(getRec, getReq)
	if getRec.Code != http.StatusOK {
		t.Fatalf("GET status = %d, body = %s", getRec.Code, getRec.Body.String())
	}
	gotSess := decodeDataEnvelope[ChunkUploadSessionResponse](t, getRec)
	if len(gotSess.UploadedChunks) != sess.TotalChunks || gotSess.UploadedBytes != int64(len(content)) {
		t.Fatalf("unexpected resume state: %+v", gotSess)
	}

	// Wrong user GET -> 403
	otherReq := withUser(httptest.NewRequest(http.MethodGet, "/api/v1/upgrades/packages/uploads/"+sess.UploadID, nil), uuid.New())
	otherReq.SetPathValue("upload_id", sess.UploadID)
	otherRec := httptest.NewRecorder()
	h.GetChunkedUpload(otherRec, otherReq)
	if otherRec.Code != http.StatusForbidden {
		t.Fatalf("other user GET status = %d, want 403", otherRec.Code)
	}

	// 4. Complete -> VERIFIED, execution MUST be nil, requires_confirmation MUST be true
	compReq := withUser(httptest.NewRequest(http.MethodPost, "/api/v1/upgrades/packages/uploads/"+sess.UploadID+"/complete", nil), userID)
	compReq.SetPathValue("upload_id", sess.UploadID)
	compRec := httptest.NewRecorder()
	h.CompleteChunkedUpload(compRec, compReq)
	if compRec.Code != http.StatusOK {
		t.Fatalf("complete status = %d, body = %s", compRec.Code, compRec.Body.String())
	}
	var compData struct {
		Package              *Package `json:"package"`
		Execution            *Job     `json:"execution"`
		RequiresConfirmation bool     `json:"requires_confirmation"`
	}
	compData = decodeDataEnvelope[struct {
		Package              *Package `json:"package"`
		Execution            *Job     `json:"execution"`
		RequiresConfirmation bool     `json:"requires_confirmation"`
	}](t, compRec)

	if compData.Package == nil || compData.Package.Status != PackageVerified || compData.Package.PackageType != PackageTypeUpdateFull {
		t.Fatalf("unexpected completed package: %+v", compData.Package)
	}
	if compData.Execution != nil || !compData.RequiresConfirmation {
		t.Fatalf("update-full must NEVER auto-execute: execution=%+v requires_confirmation=%v", compData.Execution, compData.RequiresConfirmation)
	}
	if exec.calls != 0 || exec.scheduleCalls != 0 {
		t.Fatalf("executor must not be called for update-full upload: calls=%d schedule=%d", exec.calls, exec.scheduleCalls)
	}
	if _, err := reg.FindPackageByHash(t.Context(), fileSHA); err != nil {
		t.Fatalf("expected verified package in registrar: %v", err)
	}
	if _, err := os.Stat(filepath.Join(pkgDir, "jiuzhang-wdsp-update-full-1.23.0-amd64.tar.gz")); err != nil {
		t.Fatalf("target package missing after atomic rename: %v", err)
	}
	if _, err := os.Stat(filepath.Join(pkgDir, uploadsStagingSubdir, sess.UploadID)); !os.IsNotExist(err) {
		t.Fatalf("staging session dir must be cleaned up after complete")
	}
}

func TestLegacyUploadPackageUpdateFullNeverAutoExecutes(t *testing.T) {
	t.Parallel()
	srcPath := filepath.Join(t.TempDir(), "jiuzhang-wdsp-update-full-1.23.0-amd64.tar.gz")
	_, content, pub, _ := writeUpdateFullTestArtifact(t, srcPath, nil, nil, true)
	h, _, exec, _ := newUploadTestHandler(t, pub)

	req := buildUploadRequest(t, "jiuzhang-wdsp-update-full-1.23.0-amd64.tar.gz", content, map[string]string{
		"scheduled_at": time.Now().Add(time.Hour).UTC().Format(time.RFC3339),
	})
	rec := httptest.NewRecorder()
	h.UploadPackage(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
	out := decodeDataEnvelope[struct {
		Package              *Package `json:"package"`
		Execution            *Job     `json:"execution"`
		RequiresConfirmation bool     `json:"requires_confirmation"`
	}](t, rec)
	if out.Package == nil || out.Package.Status != PackageVerified || out.Execution != nil || !out.RequiresConfirmation {
		t.Fatalf("legacy upload update-full must disable auto-execute: %+v", out)
	}
	if exec.calls != 0 || exec.scheduleCalls != 0 {
		t.Fatalf("executor called unexpectedly: calls=%d schedule=%d", exec.calls, exec.scheduleCalls)
	}
}

func TestChunkedUploadLimitsDiskReservationAndCancel(t *testing.T) {
	t.Parallel()
	h, _, _, _ := newUploadTestHandler(t, nil)
	h.minChunkSizeBytes = 1024
	h.chunkDiskFloorByte = 1 << 30 // 1 GiB
	freeBytes := int64(2 << 30)    // 2 GiB free
	h.diskFreeFn = func(string) int64 { return freeBytes }

	userID := uuid.New()
	initSession := func(name string, size int64) *httptest.ResponseRecorder {
		body, _ := json.Marshal(map[string]any{"file_name": name, "file_size": size, "chunk_size": defaultChunkSizeBytes})
		req := withUser(httptest.NewRequest(http.MethodPost, "/api/v1/upgrades/packages/uploads", bytes.NewReader(body)), userID)
		rec := httptest.NewRecorder()
		h.InitChunkedUpload(rec, req)
		return rec
	}

	// 1. Exceeds free - 1 GiB floor -> 507
	if rec := initSession("too-big.tar.gz", 1500<<20); rec.Code != http.StatusInsufficientStorage {
		t.Fatalf("disk insufficient status = %d, want 507 (%s)", rec.Code, rec.Body.String())
	}

	// 2. First session reserves 600 MiB (2GiB - 600MiB >= 1GiB -> OK)
	r1 := initSession("a.tar.gz", 600<<20)
	if r1.Code != http.StatusOK {
		t.Fatalf("session 1 status = %d, want 200 (%s)", r1.Code, r1.Body.String())
	}
	s1 := decodeDataEnvelope[ChunkUploadSessionResponse](t, r1)

	// 3. Second session wants 600 MiB (2GiB - 600MiB = 1.4GiB; need 600MiB + 1GiB = 1.6GiB -> 507)
	if rec := initSession("b.tar.gz", 600<<20); rec.Code != http.StatusInsufficientStorage {
		t.Fatalf("reserved disk exceeded status = %d, want 507 (%s)", rec.Code, rec.Body.String())
	}

	// 4. Second smaller session (200 MiB) succeeds; third session hits maxConcurrentUploads (2) -> 429
	r2 := initSession("b.tar.gz", 200<<20)
	if r2.Code != http.StatusOK {
		t.Fatalf("session 2 status = %d, want 200 (%s)", r2.Code, r2.Body.String())
	}
	if rec := initSession("c.tar.gz", 1024); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("session 3 concurrency limit status = %d, want 429", rec.Code)
	}

	// 5. Cancel session 1 frees concurrency slot and disk reservation
	delReq := withUser(httptest.NewRequest(http.MethodDelete, "/api/v1/upgrades/packages/uploads/"+s1.UploadID, nil), userID)
	delReq.SetPathValue("upload_id", s1.UploadID)
	delRec := httptest.NewRecorder()
	h.CancelChunkedUpload(delRec, delReq)
	if delRec.Code != http.StatusOK {
		t.Fatalf("cancel status = %d, want 200 (%s)", delRec.Code, delRec.Body.String())
	}

	// Now session 3 succeeds!
	if rec := initSession("c.tar.gz", 600<<20); rec.Code != http.StatusOK {
		t.Fatalf("after cancel, session 3 status = %d, want 200 (%s)", rec.Code, rec.Body.String())
	}
}

func TestChunkedUploadAsyncComplete(t *testing.T) {
	t.Parallel()
	srcPath := filepath.Join(t.TempDir(), "jiuzhang-wdsp-update-full-1.23.0-amd64.tar.gz")
	_, content, pub, _ := writeUpdateFullTestArtifact(t, srcPath, nil, nil, true)

	h, _, _, _ := newUploadTestHandler(t, pub)
	h.minChunkSizeBytes = int64(len(content))
	h.chunkDiskFloorByte = 1024
	h.diskFreeFn = func(string) int64 { return 10 << 30 }

	userID := uuid.New()
	initBody, _ := json.Marshal(map[string]any{
		"file_name":  "jiuzhang-wdsp-update-full-1.23.0-amd64.tar.gz",
		"file_size":  len(content),
		"chunk_size": len(content),
	})
	initRec := httptest.NewRecorder()
	h.InitChunkedUpload(initRec, withUser(httptest.NewRequest(http.MethodPost, "/api/v1/upgrades/packages/uploads", bytes.NewReader(initBody)), userID))
	sess := decodeDataEnvelope[ChunkUploadSessionResponse](t, initRec)

	putReq := withUser(httptest.NewRequest(http.MethodPut, "/api/v1/upgrades/packages/uploads/"+sess.UploadID+"/chunks/0", bytes.NewReader(content)), userID)
	putReq.SetPathValue("upload_id", sess.UploadID)
	putReq.SetPathValue("index", "0")
	putRec := httptest.NewRecorder()
	h.UploadChunk(putRec, putReq)
	if putRec.Code != http.StatusOK {
		t.Fatalf("put chunk status = %d", putRec.Code)
	}

	compReq := withUser(httptest.NewRequest(http.MethodPost, "/api/v1/upgrades/packages/uploads/"+sess.UploadID+"/complete?async=true", nil), userID)
	compReq.SetPathValue("upload_id", sess.UploadID)
	compRec := httptest.NewRecorder()
	h.CompleteChunkedUpload(compRec, compReq)
	if compRec.Code != http.StatusAccepted {
		t.Fatalf("async complete status = %d, want 202 (%s)", compRec.Code, compRec.Body.String())
	}

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		getReq := withUser(httptest.NewRequest(http.MethodGet, "/api/v1/upgrades/packages/uploads/"+sess.UploadID, nil), userID)
		getReq.SetPathValue("upload_id", sess.UploadID)
		getRec := httptest.NewRecorder()
		h.GetChunkedUpload(getRec, getReq)
		if getRec.Code == http.StatusOK {
			st := decodeDataEnvelope[ChunkUploadSessionResponse](t, getRec)
			if st.Status == ChunkSessionCompleted {
				if st.Package == nil || st.Package.Status != PackageVerified || !st.RequiresConfirmation || st.Execution != nil {
					t.Fatalf("unexpected async completed state: %+v", st)
				}
				return
			}
			if st.Status == ChunkSessionFailed {
				t.Fatalf("async verify failed unexpectedly: %s", st.Error)
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("timed out waiting for async chunked upload verification to complete")
}

func TestSweepUploadStaging(t *testing.T) {
	t.Parallel()
	pkgDir := t.TempDir()
	now := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)

	// 1. Root verified package file must survive
	rootFile := filepath.Join(pkgDir, "jiuzhang-wdsp-update-full-1.23.0-amd64.tar.gz")
	if err := os.WriteFile(rootFile, []byte("verified"), 0o600); err != nil {
		t.Fatal(err)
	}

	// 2. Expired .uploads/<id> (>24h) -> removed
	expID := uuid.New().String()
	expDir := filepath.Join(pkgDir, uploadsStagingSubdir, expID)
	if err := writeChunkMeta(expDir, &chunkUploadMeta{
		UploadID:  expID,
		Status:    ChunkSessionUploading,
		ExpiresAt: now.Add(-1 * time.Hour),
	}); err != nil {
		t.Fatal(err)
	}

	// 3. Active unexpired .uploads/<id> -> preserved
	actID := uuid.New().String()
	actDir := filepath.Join(pkgDir, uploadsStagingSubdir, actID)
	if err := writeChunkMeta(actDir, &chunkUploadMeta{
		UploadID:  actID,
		Status:    ChunkSessionUploading,
		ExpiresAt: now.Add(10 * time.Hour),
	}); err != nil {
		t.Fatal(err)
	}

	// 4. Orphan legacy .upload-old (>15m) -> removed; fresh .upload-new (<15m) -> preserved
	oldLegacy := filepath.Join(pkgDir, ".upload-old")
	newLegacy := filepath.Join(pkgDir, ".upload-new")
	if err := os.MkdirAll(oldLegacy, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(newLegacy, 0o700); err != nil {
		t.Fatal(err)
	}
	oldTime := now.Add(-20 * time.Minute)
	newTime := now.Add(-2 * time.Minute)
	_ = os.Chtimes(oldLegacy, oldTime, oldTime)
	_ = os.Chtimes(newLegacy, newTime, newTime)

	SweepUploadStaging(pkgDir, now)

	if _, err := os.Stat(rootFile); err != nil {
		t.Fatal("root verified package must not be removed")
	}
	if _, err := os.Stat(expDir); !os.IsNotExist(err) {
		t.Fatal("expired chunked session must be swept")
	}
	if _, err := os.Stat(actDir); err != nil {
		t.Fatal("active chunked session must be preserved")
	}
	if _, err := os.Stat(oldLegacy); !os.IsNotExist(err) {
		t.Fatal("orphan legacy .upload-* dir (>15m) must be swept")
	}
	if _, err := os.Stat(newLegacy); err != nil {
		t.Fatal("fresh legacy .upload-* dir (<15m) must be preserved")
	}
}

func TestRegisterRoutesNewUpgradeEndpointsAndRBAC(t *testing.T) {
	t.Parallel()
	pkgDir := t.TempDir()
	execDir := t.TempDir()
	h := NewHandler(nil, nil, audits.NewService(nil)).
		SetUploadDir(pkgDir, 0).
		SetExecutorDir(execDir).
		SetUploadDeps(&fakePackageRegistrar{}, &fakeUpgradeExecutor{})

	mux := http.NewServeMux()
	// Wrap with principal injector simulating authChain
	var activePrincipal *authz.Principal
	authChain := func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if activePrincipal != nil {
				r = r.WithContext(authz.WithPrincipal(r.Context(), activePrincipal))
			}
			next.ServeHTTP(w, r)
		})
	}
	h.RegisterRoutes(mux, authChain)

	// 1. upgrades.read can GET /api/v1/upgrades/capabilities (must NOT collide with /upgrades/{id})
	activePrincipal = &authz.Principal{
		UserID:      uuid.New(),
		Username:    "reader",
		Permissions: []string{"upgrades.read"},
		PermsSet:    map[string]bool{"upgrades.read": true},
	}
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/upgrades/capabilities", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/upgrades/capabilities with upgrades.read = %d, want 200 (%s)", rec.Code, rec.Body.String())
	}

	// 2. upgrades.read CANNOT POST /api/v1/upgrades/packages/uploads (requires upgrades.execute)
	rec2 := httptest.NewRecorder()
	mux.ServeHTTP(rec2, httptest.NewRequest(http.MethodPost, "/api/v1/upgrades/packages/uploads", strings.NewReader(`{"file_name":"a.tar.gz","file_size":100}`)))
	if rec2.Code != http.StatusForbidden {
		t.Fatalf("POST /uploads with upgrades.read = %d, want 403", rec2.Code)
	}

	// 3. upgrades.execute CAN init, inspect, and delete upload session through mux routing
	activePrincipal = &authz.Principal{
		UserID:      uuid.New(),
		Username:    "executor",
		Permissions: []string{"upgrades.execute"},
		PermsSet:    map[string]bool{"upgrades.execute": true},
	}
	h.minChunkSizeBytes = 1024
	h.chunkDiskFloorByte = 1024
	h.diskFreeFn = func(string) int64 { return 10 << 30 }

	recInit := httptest.NewRecorder()
	mux.ServeHTTP(recInit, httptest.NewRequest(http.MethodPost, "/api/v1/upgrades/packages/uploads", strings.NewReader(`{"file_name":"pkg.tar.gz","file_size":2048,"chunk_size":1024}`)))
	if recInit.Code != http.StatusOK {
		t.Fatalf("POST /uploads via mux = %d, want 200 (%s)", recInit.Code, recInit.Body.String())
	}
	sess := decodeDataEnvelope[ChunkUploadSessionResponse](t, recInit)

	// Missing chunk on complete -> 400
	recComp := httptest.NewRecorder()
	mux.ServeHTTP(recComp, httptest.NewRequest(http.MethodPost, "/api/v1/upgrades/packages/uploads/"+sess.UploadID+"/complete", nil))
	if recComp.Code != http.StatusBadRequest {
		t.Fatalf("POST /complete with missing chunks = %d, want 400", recComp.Code)
	}

	// Oversized chunk -> 400
	recOver := httptest.NewRecorder()
	mux.ServeHTTP(recOver, httptest.NewRequest(http.MethodPut, "/api/v1/upgrades/packages/uploads/"+sess.UploadID+"/chunks/0", bytes.NewReader(make([]byte, 1025))))
	if recOver.Code != http.StatusBadRequest {
		t.Fatalf("PUT oversized chunk = %d, want 400 (%s)", recOver.Code, recOver.Body.String())
	}

	// Disk floor breach on chunk PUT -> 507
	h.diskFreeFn = func(string) int64 { return 512 }
	recLowDisk := httptest.NewRecorder()
	mux.ServeHTTP(recLowDisk, httptest.NewRequest(http.MethodPut, "/api/v1/upgrades/packages/uploads/"+sess.UploadID+"/chunks/0", bytes.NewReader(make([]byte, 1024))))
	if recLowDisk.Code != http.StatusInsufficientStorage {
		t.Fatalf("PUT chunk below disk floor = %d, want 507", recLowDisk.Code)
	}

	// DELETE via mux -> 200
	recDel := httptest.NewRecorder()
	mux.ServeHTTP(recDel, httptest.NewRequest(http.MethodDelete, "/api/v1/upgrades/packages/uploads/"+sess.UploadID, nil))
	if recDel.Code != http.StatusOK {
		t.Fatalf("DELETE /uploads via mux = %d, want 200 (%s)", recDel.Code, recDel.Body.String())
	}
}
