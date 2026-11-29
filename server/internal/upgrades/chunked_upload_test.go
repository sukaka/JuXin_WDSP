package upgrades

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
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

func TestChunkedUploadSparseLastChunkStillReservesDisk(t *testing.T) {
	t.Parallel()
	h, _, _, pkgDir := newUploadTestHandler(t, nil)
	h.minChunkSizeBytes = 1024
	h.chunkDiskFloorByte = 1 << 30 // 1 GiB
	h.diskFreeFn = func(string) int64 { return 2 << 30 } // 2 GiB free

	userID := uuid.New()
	// Init a 608 MiB + 512 B file (38 * 16 MiB + 512 B) so last chunk is exactly 512 B
	fileSize := int64(38*defaultChunkSizeBytes) + 512
	initBody, _ := json.Marshal(map[string]any{
		"file_name":  "sparse-test.tar.gz",
		"file_size":  fileSize,
		"chunk_size": defaultChunkSizeBytes,
	})
	initRec := httptest.NewRecorder()
	h.InitChunkedUpload(initRec, withUser(httptest.NewRequest(http.MethodPost, "/api/v1/upgrades/packages/uploads", bytes.NewReader(initBody)), userID))
	if initRec.Code != http.StatusOK {
		t.Fatalf("init 1 status = %d, body = %s", initRec.Code, initRec.Body.String())
	}
	sess := decodeDataEnvelope[ChunkUploadSessionResponse](t, initRec)

	// Upload ONLY the last chunk (512 B) via WriteAt: logical payload.part fi.Size() becomes 600 MiB + 512 B!
	lastIdx := sess.TotalChunks - 1
	putReq := withUser(httptest.NewRequest(http.MethodPut, "/api/v1/upgrades/packages/uploads/"+sess.UploadID+"/chunks/"+strconv.Itoa(lastIdx), bytes.NewReader(make([]byte, 512))), userID)
	putReq.SetPathValue("upload_id", sess.UploadID)
	putReq.SetPathValue("index", strconv.Itoa(lastIdx))
	putRec := httptest.NewRecorder()
	h.UploadChunk(putRec, putReq)
	if putRec.Code != http.StatusOK {
		t.Fatalf("put last chunk status = %d, body = %s", putRec.Code, putRec.Body.String())
	}

	fi, err := os.Stat(filepath.Join(pkgDir, uploadsStagingSubdir, sess.UploadID, "payload.part"))
	if err != nil || fi.Size() != fileSize {
		t.Fatalf("expected sparse payload.part logical size %d, got err=%v size=%v", fileSize, err, fi)
	}

	// Second 600 MiB session MUST STILL fail with 507 because ~600 MiB of session 1 is still un-uploaded!
	init2Body, _ := json.Marshal(map[string]any{
		"file_name":  "second.tar.gz",
		"file_size":  600 << 20,
		"chunk_size": defaultChunkSizeBytes,
	})
	init2Rec := httptest.NewRecorder()
	h.InitChunkedUpload(init2Rec, withUser(httptest.NewRequest(http.MethodPost, "/api/v1/upgrades/packages/uploads", bytes.NewReader(init2Body)), userID))
	if init2Rec.Code != http.StatusInsufficientStorage {
		t.Fatalf("sparse last-chunk bypass detected: second init status = %d, want 507 (%s)", init2Rec.Code, init2Rec.Body.String())
	}
}

func TestChunkedUploadStaleVerifyingReapAndCancel(t *testing.T) {
	t.Parallel()
	h, _, _, pkgDir := newUploadTestHandler(t, nil)
	h.minChunkSizeBytes = 1024
	h.chunkDiskFloorByte = 1024
	h.diskFreeFn = func(string) int64 { return 10 << 30 }

	userID := uuid.New()
	now := time.Now().UTC()

	// Seed 2 stale VERIFYING sessions (simulating API restarts during async verify)
	staleID1 := uuid.New().String()
	staleID2 := uuid.New().String()
	for _, id := range []string{staleID1, staleID2} {
		sdir := filepath.Join(pkgDir, uploadsStagingSubdir, id)
		if err := writeChunkMeta(sdir, &chunkUploadMeta{
			UploadID:    id,
			UserID:      userID,
			FileName:    "stale.tar.gz",
			FileSize:    1024,
			ChunkSize:   1024,
			TotalChunks: 1,
			Status:      ChunkSessionVerifying,
			CreatedAt:   now.Add(-30 * time.Minute),
			UpdatedAt:   now.Add(-20 * time.Minute), // > staleVerifyingSessionTTL (15m)
			ExpiresAt:   now.Add(20 * time.Hour),
		}); err != nil {
			t.Fatal(err)
		}
	}

	// 1. Stale VERIFYING session CAN be cancelled via DELETE
	delReq := withUser(httptest.NewRequest(http.MethodDelete, "/api/v1/upgrades/packages/uploads/"+staleID1, nil), userID)
	delReq.SetPathValue("upload_id", staleID1)
	delRec := httptest.NewRecorder()
	h.CancelChunkedUpload(delRec, delReq)
	if delRec.Code != http.StatusOK {
		t.Fatalf("cancel stale VERIFYING status = %d, want 200 (%s)", delRec.Code, delRec.Body.String())
	}

	// 2. SweepUploadStaging reaps stale VERIFYING session 2 while preserving a fresh VERIFYING session
	freshID := uuid.New().String()
	freshDir := filepath.Join(pkgDir, uploadsStagingSubdir, freshID)
	if err := writeChunkMeta(freshDir, &chunkUploadMeta{
		UploadID:    freshID,
		UserID:      userID,
		FileName:    "fresh.tar.gz",
		FileSize:    1024,
		ChunkSize:   1024,
		TotalChunks: 1,
		Status:      ChunkSessionVerifying,
		CreatedAt:   now.Add(-2 * time.Minute),
		UpdatedAt:   now.Add(-1 * time.Minute),
		ExpiresAt:   now.Add(20 * time.Hour),
	}); err != nil {
		t.Fatal(err)
	}

	SweepUploadStaging(pkgDir, now)

	if _, err := os.Stat(filepath.Join(pkgDir, uploadsStagingSubdir, staleID2)); !os.IsNotExist(err) {
		t.Fatal("stale VERIFYING session must be reaped by SweepUploadStaging")
	}
	if _, err := os.Stat(freshDir); err != nil {
		t.Fatal("fresh VERIFYING session must not be reaped")
	}

	// 3. Fresh VERIFYING session still refuses DELETE with 409
	delFreshReq := withUser(httptest.NewRequest(http.MethodDelete, "/api/v1/upgrades/packages/uploads/"+freshID, nil), userID)
	delFreshReq.SetPathValue("upload_id", freshID)
	delFreshRec := httptest.NewRecorder()
	h.CancelChunkedUpload(delFreshRec, delFreshReq)
	if delFreshRec.Code != http.StatusConflict {
		t.Fatalf("cancel fresh VERIFYING status = %d, want 409", delFreshRec.Code)
	}

	// 4. InitChunkedUpload succeeds (slots not deadlocked by stale VERIFYING sessions)
	initBody, _ := json.Marshal(map[string]any{"file_name": "new.tar.gz", "file_size": 1024, "chunk_size": 1024})
	initRec := httptest.NewRecorder()
	h.InitChunkedUpload(initRec, withUser(httptest.NewRequest(http.MethodPost, "/api/v1/upgrades/packages/uploads", bytes.NewReader(initBody)), userID))
	if initRec.Code != http.StatusOK {
		t.Fatalf("init after stale VERIFYING reap status = %d, want 200 (%s)", initRec.Code, initRec.Body.String())
	}
}

func TestChunkedUploadAsyncInternalErrorAndSyncPayloadRestore(t *testing.T) {
	t.Parallel()
	srcPath := filepath.Join(t.TempDir(), "jiuzhang-wdsp-update-full-1.23.0-amd64.tar.gz")
	_, content, pub, _ := writeUpdateFullTestArtifact(t, srcPath, nil, nil, true)

	// Subtest A: Async internal error populates error_code and non-empty error_message
	t.Run("async internal error populates error_code and error_message", func(t *testing.T) {
		t.Parallel()
		h, reg, _, _ := newUploadTestHandler(t, pub)
		h.minChunkSizeBytes = int64(len(content))
		h.chunkDiskFloorByte = 1024
		h.diskFreeFn = func(string) int64 { return 10 << 30 }
		reg.createErr = errors.New("pg connection reset")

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
		h.UploadChunk(httptest.NewRecorder(), putReq)

		compReq := withUser(httptest.NewRequest(http.MethodPost, "/api/v1/upgrades/packages/uploads/"+sess.UploadID+"/complete?async=true", nil), userID)
		compReq.SetPathValue("upload_id", sess.UploadID)
		compRec := httptest.NewRecorder()
		h.CompleteChunkedUpload(compRec, compReq)
		if compRec.Code != http.StatusAccepted {
			t.Fatalf("async complete status = %d, want 202", compRec.Code)
		}

		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			getReq := withUser(httptest.NewRequest(http.MethodGet, "/api/v1/upgrades/packages/uploads/"+sess.UploadID, nil), userID)
			getReq.SetPathValue("upload_id", sess.UploadID)
			getRec := httptest.NewRecorder()
			h.GetChunkedUpload(getRec, getReq)
			if getRec.Code == http.StatusOK {
				st := decodeDataEnvelope[ChunkUploadSessionResponse](t, getRec)
				if st.Status == ChunkSessionFailed {
					if st.ErrorCode == "" || st.ErrorMessage == "" || st.Error == "" {
						t.Fatalf("async internal error must populate error_code/error_message/error, got %+v", st)
					}
					return
				}
			}
			time.Sleep(20 * time.Millisecond)
		}
		t.Fatal("timed out waiting for async internal error state")
	})

	// Subtest B: Sync transient DB error restores payload.part so retry of /complete succeeds
	t.Run("sync internal error restores payload.part for retry", func(t *testing.T) {
		t.Parallel()
		h, reg, _, pkgDir := newUploadTestHandler(t, pub)
		h.minChunkSizeBytes = int64(len(content))
		h.chunkDiskFloorByte = 1024
		h.diskFreeFn = func(string) int64 { return 10 << 30 }
		reg.createErr = errors.New("transient db timeout")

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
		h.UploadChunk(httptest.NewRecorder(), putReq)

		// First complete fails with 500
		comp1Req := withUser(httptest.NewRequest(http.MethodPost, "/api/v1/upgrades/packages/uploads/"+sess.UploadID+"/complete", nil), userID)
		comp1Req.SetPathValue("upload_id", sess.UploadID)
		comp1Rec := httptest.NewRecorder()
		h.CompleteChunkedUpload(comp1Rec, comp1Req)
		if comp1Rec.Code != http.StatusInternalServerError {
			t.Fatalf("first complete status = %d, want 500", comp1Rec.Code)
		}

		// payload.part must be restored intact inside sessionDir
		if _, err := os.Stat(filepath.Join(pkgDir, uploadsStagingSubdir, sess.UploadID, "payload.part")); err != nil {
			t.Fatalf("payload.part must be restored after non-cleanup error: %v", err)
		}

		// Clear transient DB error -> retry complete MUST succeed!
		reg.createErr = nil
		comp2Req := withUser(httptest.NewRequest(http.MethodPost, "/api/v1/upgrades/packages/uploads/"+sess.UploadID+"/complete", nil), userID)
		comp2Req.SetPathValue("upload_id", sess.UploadID)
		comp2Rec := httptest.NewRecorder()
		h.CompleteChunkedUpload(comp2Rec, comp2Req)
		if comp2Rec.Code != http.StatusOK {
			t.Fatalf("retry complete status = %d, want 200 (%s)", comp2Rec.Code, comp2Rec.Body.String())
		}
	})
}
