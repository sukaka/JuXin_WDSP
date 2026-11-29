// chunked_upload.go 大体积升级包（700MiB–1.5GiB+）分片断点续传与单遍流式验签。
package upgrades

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/jiuzhang-waf/server/internal/audits"
	"github.com/jiuzhang-waf/server/internal/authz"
	"github.com/jiuzhang-waf/server/internal/response"
)

const (
	defaultChunkSizeBytes       int64 = 16 << 20 // 16MiB 默认分片大小
	minChunkSizeBytes           int64 = 4 << 20  // 4MiB 最小分片大小
	maxChunkSizeBytes           int64 = 64 << 20 // 64MiB 最大分片大小
	maxChunksPerSession               = 2048
	chunkUploadSessionTTL             = 24 * time.Hour
	orphanLegacyUploadTTL             = 15 * time.Minute
	chunkDiskSafetyFloorBytes   int64 = 1 << 30 // 1GiB 磁盘安全底线
	chunkPutRequestTimeout            = 2 * time.Minute
	chunkCompleteRequestTimeout       = 10 * time.Minute
	staleVerifyingSessionTTL          = chunkCompleteRequestTimeout + 5*time.Minute
	maxChunkMetaFileBytes       int64 = 256 << 10
	uploadsStagingSubdir              = ".uploads"
)

func isVerifyingSessionStale(m *chunkUploadMeta, now time.Time) bool {
	if m == nil || m.Status != ChunkSessionVerifying {
		return false
	}
	if now.After(m.ExpiresAt) {
		return true
	}
	ref := m.UpdatedAt
	if ref.IsZero() {
		ref = m.CreatedAt
	}
	return !ref.IsZero() && now.Sub(ref) > staleVerifyingSessionTTL
}

// 分片上传会话状态
const (
	ChunkSessionUploading = "UPLOADING"
	ChunkSessionVerifying = "VERIFYING"
	ChunkSessionCompleted = "COMPLETED"
	ChunkSessionFailed    = "FAILED"
)

type chunkUploadMeta struct {
	UploadID             string            `json:"upload_id"`
	UserID               uuid.UUID         `json:"user_id"`
	FileName             string            `json:"file_name"`
	FileSize             int64             `json:"file_size"`
	FileSHA256           string            `json:"file_sha256,omitempty"`
	FileFingerprint      string            `json:"file_fingerprint,omitempty"`
	ChunkSize            int64             `json:"chunk_size"`
	TotalChunks          int               `json:"total_chunks"`
	Status               string            `json:"status"`
	ChunkHashes          map[int]string    `json:"chunk_hashes"`
	ChunkSizes           map[int]int64     `json:"chunk_sizes"`
	CreatedAt            time.Time         `json:"created_at"`
	UpdatedAt            time.Time         `json:"updated_at"`
	ExpiresAt            time.Time         `json:"expires_at"`
	Package              *Package          `json:"package,omitempty"`
	Execution            *Job              `json:"execution,omitempty"`
	RequiresConfirmation bool              `json:"requires_confirmation,omitempty"`
	Warning              string            `json:"warning,omitempty"`
	Message              string            `json:"message,omitempty"`
	Error                string            `json:"error,omitempty"`
	ErrorCode            string            `json:"error_code,omitempty"`
	ErrorMessage         string            `json:"error_message,omitempty"`
}

// ChunkUploadSessionResponse 分片上传会话状态响应。
type ChunkUploadSessionResponse struct {
	UploadID             string    `json:"upload_id"`
	FileName             string    `json:"file_name"`
	FileSize             int64     `json:"file_size"`
	ChunkSize            int64     `json:"chunk_size"`
	TotalChunks          int       `json:"total_chunks"`
	UploadedChunks       []int     `json:"uploaded_chunks"`
	UploadedBytes        int64     `json:"uploaded_bytes"`
	Status               string    `json:"status"`
	ExpiresAt            time.Time `json:"expires_at"`
	Package              *Package  `json:"package,omitempty"`
	Execution            *Job      `json:"execution,omitempty"`
	RequiresConfirmation bool      `json:"requires_confirmation,omitempty"`
	Warning              string    `json:"warning,omitempty"`
	Message              string    `json:"message,omitempty"`
	Error                string    `json:"error,omitempty"`
	ErrorCode            string    `json:"error_code,omitempty"`
	ErrorMessage         string    `json:"error_message,omitempty"`
}

type initChunkedUploadRequest struct {
	FileName        string `json:"file_name"`
	FileSize        int64  `json:"file_size"`
	TotalSize       int64  `json:"total_size"`
	ChunkSize       int64  `json:"chunk_size"`
	FileSHA256      string `json:"file_sha256"`
	FileFingerprint string `json:"file_fingerprint"`
}

type completeChunkedUploadRequest struct {
	Signature   string `json:"signature"`
	VersionFrom string `json:"version_from"`
	VersionTo   string `json:"version_to"`
	Manifest    string `json:"manifest"`
	ScheduledAt string `json:"scheduled_at"`
	ClusterMode string `json:"cluster_mode"`
	AutoExecute *bool  `json:"auto_execute"`
	Async       bool   `json:"async"`
}

func (m *chunkUploadMeta) uploadedChunksAndBytes() ([]int, int64) {
	chunks := make([]int, 0, len(m.ChunkHashes))
	var totalBytes int64
	for idx := range m.ChunkHashes {
		chunks = append(chunks, idx)
		if sz, ok := m.ChunkSizes[idx]; ok && sz > 0 {
			totalBytes += sz
		} else {
			totalBytes += m.expectedChunkSize(idx)
		}
	}
	sort.Ints(chunks)
	return chunks, totalBytes
}

func (m *chunkUploadMeta) expectedChunkSize(index int) int64 {
	if index < 0 || index >= m.TotalChunks {
		return 0
	}
	if index < m.TotalChunks-1 {
		return m.ChunkSize
	}
	return m.FileSize - int64(index)*m.ChunkSize
}

func (m *chunkUploadMeta) toResponse() ChunkUploadSessionResponse {
	chunks, uploadedBytes := m.uploadedChunksAndBytes()
	return ChunkUploadSessionResponse{
		UploadID:             m.UploadID,
		FileName:             m.FileName,
		FileSize:             m.FileSize,
		ChunkSize:            m.ChunkSize,
		TotalChunks:          m.TotalChunks,
		UploadedChunks:       chunks,
		UploadedBytes:        uploadedBytes,
		Status:               m.Status,
		ExpiresAt:            m.ExpiresAt,
		Package:              m.Package,
		Execution:            m.Execution,
		RequiresConfirmation: m.RequiresConfirmation,
		Warning:              m.Warning,
		Message:              m.Message,
		Error:                m.Error,
		ErrorCode:            m.ErrorCode,
		ErrorMessage:         m.ErrorMessage,
	}
}

func (h *Handler) chunkSessionLock(uploadID string) *sync.Mutex {
	v, _ := h.chunkSessionLocks.LoadOrStore(uploadID, &sync.Mutex{})
	return v.(*sync.Mutex)
}

func (h *Handler) minChunkSize() int64 {
	if h.minChunkSizeBytes > 0 {
		return h.minChunkSizeBytes
	}
	return minChunkSizeBytes
}

func (h *Handler) chunkDiskFloor() int64 {
	if h.chunkDiskFloorByte > 0 {
		return h.chunkDiskFloorByte
	}
	return chunkDiskSafetyFloorBytes
}

func (h *Handler) chunkUploadsRoot() string {
	return filepath.Join(filepath.Clean(h.packagesDir), uploadsStagingSubdir)
}

func (h *Handler) chunkSessionDir(uploadID uuid.UUID) string {
	return filepath.Join(h.chunkUploadsRoot(), uploadID.String())
}

func readChunkMeta(sessionDir string) (*chunkUploadMeta, error) {
	b, err := readBoundedRegularFile(filepath.Join(sessionDir, "meta.json"), maxChunkMetaFileBytes)
	if err != nil {
		return nil, err
	}
	var m chunkUploadMeta
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, fmt.Errorf("解析分片上传会话元数据失败: %w", err)
	}
	if m.ChunkHashes == nil {
		m.ChunkHashes = make(map[int]string)
	}
	if m.ChunkSizes == nil {
		m.ChunkSizes = make(map[int]int64)
	}
	return &m, nil
}

func writeChunkMeta(sessionDir string, m *chunkUploadMeta) error {
	return writeJSONAtomic(filepath.Join(sessionDir, "meta.json"), m, 0o600)
}

func extendConnDeadline(w http.ResponseWriter, d time.Duration) {
	rc := http.NewResponseController(w)
	deadline := time.Now().Add(d)
	_ = rc.SetReadDeadline(deadline)
	_ = rc.SetWriteDeadline(deadline)
}

// InitChunkedUpload POST /api/v1/upgrades/packages/uploads：初始化大包分片上传会话。
// 在 <packagesDir>/.uploads/<upload_id>/ 下落盘（绝不写入 32MiB /tmp tmpfs），
// 校验文件名、大小上限、并发会话上限（2）及可用空间预留（free - reserved >= file_size + 1GiB）。
func (h *Handler) InitChunkedUpload(w http.ResponseWriter, r *http.Request) {
	p := authz.PrincipalFrom(r.Context())
	if h.packagesDir == "" {
		response.Error(w, r, http.StatusServiceUnavailable, response.CodeServiceUnavailable, "升级包上传目录未配置")
		return
	}
	if h.registrar == nil {
		response.InternalError(w, r, errors.New("升级包登记存储未配置"))
		return
	}

	var req initChunkedUploadRequest
	if err := response.DecodeJSON(w, r, &req, 65536); err != nil {
		response.Error(w, r, http.StatusBadRequest, response.CodeInvalidArgument, "请求格式错误")
		return
	}
	fileName := strings.TrimSpace(req.FileName)
	if err := validatePackageFileName(fileName); err != nil {
		response.Error(w, r, http.StatusBadRequest, response.CodeInvalidArgument, "文件名无效："+err.Error())
		return
	}
	fileSize := req.FileSize
	if fileSize <= 0 {
		fileSize = req.TotalSize
	}
	maxUpload := h.maxUploadBytes
	if maxUpload <= 0 {
		maxUpload = DefaultMaxPackageBytes
	}
	if fileSize <= 0 || fileSize > maxUpload {
		response.Error(w, r, http.StatusBadRequest, response.CodeInvalidArgument,
			fmt.Sprintf("文件大小无效或超过上限（须在 1 ~ %d 字节之间）", maxUpload))
		return
	}
	fileSHA := strings.ToLower(strings.TrimSpace(req.FileSHA256))
	if fileSHA != "" && !ValidHash(fileSHA) {
		response.Error(w, r, http.StatusBadRequest, response.CodeInvalidArgument, "file_sha256 必须为 64 位小写十六进制 SHA-256")
		return
	}
	if fileSHA != "" {
		if existing, err := h.registrar.FindPackageByHash(r.Context(), fileSHA); err == nil {
			h.recordAudit(r, p, "upload_session_init", existing.ID.String(), fileName, audits.ResultFailure, audits.RiskMedium, "相同哈希的升级包已登记")
			response.Error(w, r, http.StatusConflict, response.CodeResourceConflict,
				fmt.Sprintf("相同哈希的升级包已登记（%s，%s → %s）", existing.FileName, existing.VersionFrom, existing.VersionTo))
			return
		} else if !errors.Is(err, ErrNotFound) {
			response.InternalError(w, r, err)
			return
		}
	}

	minCS := h.minChunkSize()
	chunkSize := req.ChunkSize
	if chunkSize <= 0 {
		chunkSize = defaultChunkSizeBytes
	}
	if chunkSize < minCS {
		chunkSize = minCS
	}
	if chunkSize > maxChunkSizeBytes {
		chunkSize = maxChunkSizeBytes
	}
	totalChunks := int((fileSize + chunkSize - 1) / chunkSize)
	if totalChunks <= 0 || totalChunks > maxChunksPerSession {
		response.Error(w, r, http.StatusBadRequest, response.CodeInvalidArgument,
			fmt.Sprintf("分片数量 %d 超出允许范围（1~%d），请增大 chunk_size", totalChunks, maxChunksPerSession))
		return
	}

	now := time.Now().UTC()
	h.chunkSessionsMu.Lock()
	defer h.chunkSessionsMu.Unlock()

	root := h.chunkUploadsRoot()
	if err := os.MkdirAll(root, 0o700); err != nil {
		response.InternalError(w, r, err)
		return
	}
	// 先清理已过期会话，避免陈旧会话占用并发额度与磁盘预留。
	SweepUploadStaging(h.packagesDir, now)

	activeCount, reservedBytes := h.inspectActiveChunkSessionsLocked(root, now)
	if activeCount >= maxConcurrentUploads {
		w.Header().Set("Retry-After", "5")
		response.Error(w, r, http.StatusTooManyRequests, response.CodeRateLimited, "当前并发分片上传会话已达上限，请等待已有上传完成或取消后重试")
		return
	}
	if free := h.diskFree(h.packagesDir); free >= 0 {
		need := fileSize + h.chunkDiskFloor()
		if free-reservedBytes < need {
			response.Error(w, r, http.StatusInsufficientStorage, response.CodeInvalidArgument,
				fmt.Sprintf("服务端磁盘空间不足（可用 %.1fGiB，预留 %.1fGiB，本次需要 %.1fGiB 含 1GiB 安全余量）",
					float64(free)/float64(1<<30), float64(reservedBytes)/float64(1<<30), float64(need)/float64(1<<30)))
			return
		}
	}

	uploadID := uuid.New()
	sessionDir := h.chunkSessionDir(uploadID)
	if err := os.MkdirAll(sessionDir, 0o700); err != nil {
		response.InternalError(w, r, err)
		return
	}
	payloadPath := filepath.Join(sessionDir, "payload.part")
	pf, err := os.OpenFile(payloadPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		_ = os.RemoveAll(sessionDir)
		response.InternalError(w, r, err)
		return
	}
	if err := pf.Close(); err != nil {
		_ = os.RemoveAll(sessionDir)
		response.InternalError(w, r, err)
		return
	}

	meta := &chunkUploadMeta{
		UploadID:        uploadID.String(),
		UserID:          p.UserID,
		FileName:        fileName,
		FileSize:        fileSize,
		FileSHA256:      fileSHA,
		FileFingerprint: strings.TrimSpace(req.FileFingerprint),
		ChunkSize:       chunkSize,
		TotalChunks:     totalChunks,
		Status:          ChunkSessionUploading,
		ChunkHashes:     make(map[int]string),
		ChunkSizes:      make(map[int]int64),
		CreatedAt:       now,
		UpdatedAt:       now,
		ExpiresAt:       now.Add(chunkUploadSessionTTL),
	}
	if err := writeChunkMeta(sessionDir, meta); err != nil {
		_ = os.RemoveAll(sessionDir)
		response.InternalError(w, r, err)
		return
	}

	h.recordAudit(r, p, "upload_session_init", meta.UploadID, fileName, audits.ResultSuccess, audits.RiskMedium, "")
	response.JSON(w, r, http.StatusOK, meta.toResponse())
}

func (h *Handler) inspectActiveChunkSessionsLocked(root string, now time.Time) (int, int64) {
	entries, err := os.ReadDir(root)
	if err != nil {
		return 0, 0
	}
	active := 0
	var reserved int64
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		if _, err := uuid.Parse(entry.Name()); err != nil {
			continue
		}
		sdir := filepath.Join(root, entry.Name())
		m, err := readChunkMeta(sdir)
		if err != nil {
			continue
		}
		if m.Status == ChunkSessionVerifying {
			if isVerifyingSessionStale(m, now) {
				continue
			}
		} else if m.Status == ChunkSessionUploading {
			if now.After(m.ExpiresAt) {
				continue
			}
		} else {
			continue
		}
		active++
		// 按实际已校验写入的分片字节数计算剩余预留，避免 WriteAt 稀疏写末分片使逻辑 fi.Size() 虚高绕过磁盘预留。
		_, uploadedBytes := m.uploadedChunksAndBytes()
		rem := m.FileSize - uploadedBytes
		if rem > 0 {
			reserved += rem
		}
	}
	return active, reserved
}

// GetChunkedUpload GET /api/v1/upgrades/packages/uploads/{upload_id}：查询断点续传进度或异步验签状态。
func (h *Handler) GetChunkedUpload(w http.ResponseWriter, r *http.Request) {
	p := authz.PrincipalFrom(r.Context())
	if h.packagesDir == "" {
		response.Error(w, r, http.StatusServiceUnavailable, response.CodeServiceUnavailable, "升级包上传目录未配置")
		return
	}
	uploadID, err := parseUploadIDParam(r.PathValue("upload_id"))
	if err != nil {
		response.Error(w, r, http.StatusBadRequest, response.CodeInvalidArgument, "无效的 upload_id")
		return
	}
	sessionDir := h.chunkSessionDir(uploadID)
	meta, err := readChunkMeta(sessionDir)
	if err != nil {
		if os.IsNotExist(err) {
			response.Error(w, r, http.StatusNotFound, response.CodeResourceNotFound, "上传会话不存在或已完成清理")
			return
		}
		response.InternalError(w, r, err)
		return
	}
	if meta.UserID != p.UserID {
		response.Error(w, r, http.StatusForbidden, response.CodePermissionDenied, "无权访问其他用户的上传会话")
		return
	}
	if time.Now().UTC().After(meta.ExpiresAt) && meta.Status == ChunkSessionUploading {
		response.Error(w, r, http.StatusGone, response.CodeInvalidArgument, "上传会话已过期，请重新初始化上传")
		return
	}
	response.JSON(w, r, http.StatusOK, meta.toResponse())
}

// UploadChunk PUT /api/v1/upgrades/packages/uploads/{upload_id}/chunks/{index}：接收原始二进制分片。
// 支持可选 X-Chunk-SHA256 校验、WriteAt 直接定址落盘（零拼接 2x 磁盘开销）及幂等重试。
func (h *Handler) UploadChunk(w http.ResponseWriter, r *http.Request) {
	p := authz.PrincipalFrom(r.Context())
	if h.packagesDir == "" {
		response.Error(w, r, http.StatusServiceUnavailable, response.CodeServiceUnavailable, "升级包上传目录未配置")
		return
	}
	uploadID, err := parseUploadIDParam(r.PathValue("upload_id"))
	if err != nil {
		response.Error(w, r, http.StatusBadRequest, response.CodeInvalidArgument, "无效的 upload_id")
		return
	}
	index, err := strconv.Atoi(strings.TrimSpace(r.PathValue("index")))
	if err != nil || index < 0 {
		response.Error(w, r, http.StatusBadRequest, response.CodeInvalidArgument, "无效的分片序号 index")
		return
	}
	wantSHA := strings.ToLower(strings.TrimSpace(r.Header.Get("X-Chunk-SHA256")))
	if wantSHA != "" && !ValidHash(wantSHA) {
		response.Error(w, r, http.StatusBadRequest, response.CodeInvalidArgument, "X-Chunk-SHA256 格式无效（须为 64 位十六进制 SHA-256）")
		return
	}

	mu := h.chunkSessionLock(uploadID.String())
	mu.Lock()
	defer mu.Unlock()

	sessionDir := h.chunkSessionDir(uploadID)
	meta, err := readChunkMeta(sessionDir)
	if err != nil {
		if os.IsNotExist(err) {
			response.Error(w, r, http.StatusNotFound, response.CodeResourceNotFound, "上传会话不存在或已取消")
			return
		}
		response.InternalError(w, r, err)
		return
	}
	if meta.UserID != p.UserID {
		response.Error(w, r, http.StatusForbidden, response.CodePermissionDenied, "无权向其他用户的上传会话写入分片")
		return
	}
	if time.Now().UTC().After(meta.ExpiresAt) {
		response.Error(w, r, http.StatusGone, response.CodeInvalidArgument, "上传会话已过期，请重新初始化上传")
		return
	}
	if meta.Status != ChunkSessionUploading {
		response.Error(w, r, http.StatusConflict, response.CodeResourceConflict, "上传会话当前状态不允许写入分片（"+meta.Status+"）")
		return
	}
	if index >= meta.TotalChunks {
		response.Error(w, r, http.StatusBadRequest, response.CodeInvalidArgument,
			fmt.Sprintf("分片序号 %d 超出范围（总分片数 %d）", index, meta.TotalChunks))
		return
	}

	if free := h.diskFree(h.packagesDir); free >= 0 && free < h.chunkDiskFloor() {
		response.Error(w, r, http.StatusInsufficientStorage, response.CodeInvalidArgument, "服务端磁盘剩余空间低于安全底线（1GiB），分片写入已中止")
		return
	}

	wantLen := meta.expectedChunkSize(index)
	offset := int64(index) * meta.ChunkSize

	extendConnDeadline(w, chunkPutRequestTimeout)
	defer restoreUploadRequestDeadlines(w)

	r.Body = http.MaxBytesReader(w, r.Body, wantLen)

	payloadPath := filepath.Join(sessionDir, "payload.part")
	fi, err := os.Lstat(payloadPath)
	if err != nil || fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
		response.InternalError(w, r, errors.New("上传暂存文件不可用或非常规文件"))
		return
	}
	pf, err := os.OpenFile(payloadPath, os.O_WRONLY, 0o600)
	if err != nil {
		response.InternalError(w, r, err)
		return
	}

	hw := sha256.New()
	buf := make([]byte, 64<<10)
	var written int64
	var ioErr error
	for {
		n, rerr := r.Body.Read(buf)
		if n > 0 {
			slice := buf[:n]
			if _, werr := pf.WriteAt(slice, offset+written); werr != nil {
				ioErr = werr
				break
			}
			hw.Write(slice)
			written += int64(n)
		}
		if errors.Is(rerr, io.EOF) {
			break
		}
		if rerr != nil {
			ioErr = rerr
			break
		}
	}
	syncErr := pf.Sync()
	closeErr := pf.Close()

	if ioErr != nil {
		var mbErr *http.MaxBytesError
		if errors.As(ioErr, &mbErr) {
			response.Error(w, r, http.StatusBadRequest, response.CodeInvalidArgument,
				fmt.Sprintf("分片 %d 大小超过预期（期望 %d 字节）", index, wantLen))
			return
		}
		response.Error(w, r, http.StatusBadRequest, response.CodeInvalidArgument, "读取分片内容失败："+ioErr.Error())
		return
	}
	if syncErr != nil || closeErr != nil {
		response.InternalError(w, r, firstErr(syncErr, closeErr))
		return
	}
	if written != wantLen {
		response.Error(w, r, http.StatusBadRequest, response.CodeInvalidArgument,
			fmt.Sprintf("分片 %d 实际字节数（%d）与预期（%d）不符", index, written, wantLen))
		return
	}
	gotSHA := hex.EncodeToString(hw.Sum(nil))
	if wantSHA != "" && gotSHA != wantSHA {
		response.Error(w, r, http.StatusBadRequest, response.CodeInvalidArgument,
			fmt.Sprintf("分片 %d SHA-256 校验不匹配，请重试该分片", index))
		return
	}

	meta.ChunkHashes[index] = gotSHA
	meta.ChunkSizes[index] = written
	meta.UpdatedAt = time.Now().UTC()
	if err := writeChunkMeta(sessionDir, meta); err != nil {
		response.InternalError(w, r, err)
		return
	}

	chunks, uploadedBytes := meta.uploadedChunksAndBytes()
	response.JSON(w, r, http.StatusOK, map[string]interface{}{
		"upload_id":       meta.UploadID,
		"index":           index,
		"size":            written,
		"sha256":          gotSHA,
		"uploaded_chunks": chunks,
		"uploaded_bytes":  uploadedBytes,
		"total_chunks":    meta.TotalChunks,
		"status":          meta.Status,
	})
}

// CompleteChunkedUpload POST /api/v1/upgrades/packages/uploads/{upload_id}/complete：
// 校验全部分片就绪，执行单遍流式 SHA-256 + Ed25519 + manifest 验签，原子移入 packagesDir 并落库；
// 对 update-full 强制返回 execution: null, requires_confirmation: true（绝不自动执行）。
func (h *Handler) CompleteChunkedUpload(w http.ResponseWriter, r *http.Request) {
	p := authz.PrincipalFrom(r.Context())
	if h.packagesDir == "" {
		response.Error(w, r, http.StatusServiceUnavailable, response.CodeServiceUnavailable, "升级包上传目录未配置")
		return
	}
	if h.registrar == nil {
		response.InternalError(w, r, errors.New("升级包登记存储未配置"))
		return
	}
	uploadID, err := parseUploadIDParam(r.PathValue("upload_id"))
	if err != nil {
		response.Error(w, r, http.StatusBadRequest, response.CodeInvalidArgument, "无效的 upload_id")
		return
	}

	// 允许空请求体或可选 JSON 元数据（scheduled_at / cluster_mode / signature 等）
	var req completeChunkedUploadRequest
	bodyBytes, err := io.ReadAll(io.LimitReader(r.Body, 65536+1))
	if err != nil {
		response.Error(w, r, http.StatusBadRequest, response.CodeInvalidArgument, "读取请求体失败")
		return
	}
	if len(bodyBytes) > 65536 {
		response.Error(w, r, http.StatusBadRequest, response.CodeInvalidArgument, "请求体超过大小限制")
		return
	}
	if len(bytes.TrimSpace(bodyBytes)) > 0 {
		if err := json.Unmarshal(bodyBytes, &req); err != nil {
			response.Error(w, r, http.StatusBadRequest, response.CodeInvalidArgument, "请求格式错误")
			return
		}
	}

	var signature []byte
	if sigText := strings.TrimSpace(req.Signature); sigText != "" {
		sig, err := base64.StdEncoding.DecodeString(sigText)
		if err != nil || len(sig) != ed25519.SignatureSize {
			response.Error(w, r, http.StatusBadRequest, response.CodeInvalidArgument, "升级包签名格式无效")
			return
		}
		signature = sig
	}
	var scheduledAt *time.Time
	if sat := strings.TrimSpace(req.ScheduledAt); sat != "" {
		t, err := ParseScheduledAt(sat, time.Now())
		if err != nil {
			response.Error(w, r, http.StatusBadRequest, response.CodeInvalidArgument, err.Error())
			return
		}
		scheduledAt = &t
	}
	clusterMode, modeErr := NormalizeClusterMode(req.ClusterMode)
	if modeErr != nil {
		response.Error(w, r, http.StatusBadRequest, response.CodeInvalidArgument, modeErr.Error())
		return
	}

	asyncMode := req.Async || strings.EqualFold(strings.TrimSpace(r.URL.Query().Get("async")), "true")

	mu := h.chunkSessionLock(uploadID.String())
	mu.Lock()
	locked := true
	unlock := func() {
		if locked {
			locked = false
			mu.Unlock()
		}
	}
	defer unlock()

	sessionDir := h.chunkSessionDir(uploadID)
	meta, err := readChunkMeta(sessionDir)
	if err != nil {
		if os.IsNotExist(err) {
			response.Error(w, r, http.StatusNotFound, response.CodeResourceNotFound, "上传会话不存在或已清理")
			return
		}
		response.InternalError(w, r, err)
		return
	}
	if meta.UserID != p.UserID {
		response.Error(w, r, http.StatusForbidden, response.CodePermissionDenied, "无权完成其他用户的上传会话")
		return
	}
	if meta.Status == ChunkSessionCompleted {
		resp := map[string]interface{}{
			"package":               meta.Package,
			"execution":             meta.Execution,
			"requires_confirmation": meta.RequiresConfirmation,
		}
		if meta.Warning != "" {
			resp["warning"] = meta.Warning
		}
		if meta.Message != "" {
			resp["message"] = meta.Message
		}
		response.JSON(w, r, http.StatusOK, resp)
		return
	}
	if meta.Status == ChunkSessionVerifying {
		response.JSON(w, r, http.StatusAccepted, meta.toResponse())
		return
	}
	if meta.Status == ChunkSessionFailed {
		response.Error(w, r, http.StatusConflict, response.CodeResourceConflict, meta.Error)
		return
	}
	if time.Now().UTC().After(meta.ExpiresAt) {
		response.Error(w, r, http.StatusGone, response.CodeInvalidArgument, "上传会话已过期，请重新上传")
		return
	}

	var missing []int
	for i := 0; i < meta.TotalChunks; i++ {
		if _, ok := meta.ChunkHashes[i]; !ok {
			missing = append(missing, i)
		}
	}
	if len(missing) > 0 {
		response.Error(w, r, http.StatusBadRequest, response.CodeInvalidArgument,
			fmt.Sprintf("仍有 %d 个分片未上传（首个缺失分片 index=%d），请先补传后再完成", len(missing), missing[0]))
		return
	}

	payloadPath := filepath.Join(sessionDir, "payload.part")
	fi, err := os.Lstat(payloadPath)
	if err != nil || fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
		response.Error(w, r, http.StatusBadRequest, response.CodeInvalidArgument, "分片暂存文件不可用")
		return
	}
	if fi.Size() != meta.FileSize {
		response.Error(w, r, http.StatusBadRequest, response.CodeInvalidArgument,
			fmt.Sprintf("合并后文件大小（%d）与初始化声明（%d）不一致", fi.Size(), meta.FileSize))
		return
	}

	opts := chunkCompleteOptions{
		signature:   signature,
		versionFrom: strings.TrimSpace(req.VersionFrom),
		versionTo:   strings.TrimSpace(req.VersionTo),
		manifest:    strings.TrimSpace(req.Manifest),
		scheduledAt: scheduledAt,
		clusterMode: clusterMode,
		autoExecute: req.AutoExecute,
	}

	if asyncMode {
		meta.Status = ChunkSessionVerifying
		meta.UpdatedAt = time.Now().UTC()
		if err := writeChunkMeta(sessionDir, meta); err != nil {
			response.InternalError(w, r, err)
			return
		}
		respPayload := meta.toResponse()
		unlock()
		// 后台执行单遍验签并回写 meta.json 供 GET /packages/uploads/{upload_id} 轮询。
		reqClone := r.Clone(context.Background())
		go func() {
			mu.Lock()
			defer mu.Unlock()
			out := h.finalizeChunkedUpload(context.Background(), reqClone, p, sessionDir, meta, opts)
			meta.UpdatedAt = time.Now().UTC()
			if out.httpStatus == http.StatusOK {
				meta.Status = ChunkSessionCompleted
				meta.Package = out.pkg
				meta.Execution = out.execution
				meta.RequiresConfirmation = out.requiresConfirmation
				meta.Warning = out.warning
				meta.Message = out.message
			} else {
				meta.Status = ChunkSessionFailed
				errCode := out.errCode
				errMsg := out.errMsg
				if out.internalErr != nil {
					slog.Error("async chunked upload verification internal error",
						"upload_id", meta.UploadID, "file_name", meta.FileName, "error", out.internalErr)
					if errCode == "" {
						errCode = response.CodeInternalError
					}
					if errMsg == "" {
						errMsg = "服务端校验升级包时发生内部错误：" + failMsg(out.internalErr)
					}
				}
				if errCode == "" {
					errCode = response.CodeInternalError
				}
				if errMsg == "" {
					errMsg = "升级包校验失败"
				}
				meta.Error = errMsg
				meta.ErrorCode = errCode
				meta.ErrorMessage = errMsg
			}
			_ = os.Remove(filepath.Join(sessionDir, "payload.part"))
			_ = os.Remove(filepath.Join(sessionDir, meta.FileName))
			_ = os.Remove(filepath.Join(sessionDir, meta.FileName+".sig"))
			_ = writeChunkMeta(sessionDir, meta)
		}()
		response.JSON(w, r, http.StatusAccepted, respPayload)
		return
	}

	extendConnDeadline(w, chunkCompleteRequestTimeout)
	defer restoreUploadRequestDeadlines(w)

	out := h.finalizeChunkedUpload(r.Context(), r, p, sessionDir, meta, opts)
	if out.cleanupSession {
		_ = os.RemoveAll(sessionDir)
		h.chunkSessionLocks.Delete(uploadID.String())
	}
	if out.httpStatus != http.StatusOK {
		if out.internalErr != nil {
			response.InternalError(w, r, out.internalErr)
			return
		}
		response.Error(w, r, out.httpStatus, out.errCode, out.errMsg)
		return
	}

	resp := map[string]interface{}{"package": out.pkg}
	if out.message != "" {
		resp["message"] = out.message
	} else {
		resp["execution"] = out.execution
		if out.requiresConfirmation {
			resp["requires_confirmation"] = true
		}
		if out.warning != "" {
			resp["warning"] = out.warning
		}
	}
	response.JSON(w, r, http.StatusOK, resp)
}

type chunkCompleteOptions struct {
	signature   []byte
	versionFrom string
	versionTo   string
	manifest    string
	scheduledAt *time.Time
	clusterMode string
	autoExecute *bool
}

type chunkCompleteOutcome struct {
	httpStatus           int
	errCode              string
	errMsg               string
	internalErr          error
	pkg                  *Package
	execution            *Job
	requiresConfirmation bool
	warning              string
	message              string
	cleanupSession       bool
}

func (h *Handler) finalizeChunkedUpload(ctx context.Context, r *http.Request, p *authz.Principal, sessionDir string, meta *chunkUploadMeta, opts chunkCompleteOptions) (out chunkCompleteOutcome) {
	payloadPath := filepath.Join(sessionDir, "payload.part")
	stagedPath := filepath.Join(sessionDir, meta.FileName)
	if err := os.Rename(payloadPath, stagedPath); err != nil {
		return chunkCompleteOutcome{httpStatus: http.StatusInternalServerError, internalErr: err}
	}
	restorePayload := func() {
		_ = os.Remove(stagedPath + ".sig")
		if _, err := os.Lstat(stagedPath); err == nil {
			_ = os.Rename(stagedPath, payloadPath)
		}
	}
	// 任意非清理错误退出路径自动恢复 payload.part，保障会话可重试而不泄漏重命名后的暂存文件。
	defer func() {
		if !out.cleanupSession && out.httpStatus != http.StatusOK {
			restorePayload()
		}
	}()

	// 单遍流式计算整包 SHA-256 + 扫描 tar.gz 并提取 manifest 信息（避免大包二次读盘与二次解压）。
	fileHash, fileSize, scan, scanErr := scanAndHashPackageFile(stagedPath)
	if fileHash == "" {
		restorePayload()
		return chunkCompleteOutcome{
			httpStatus: http.StatusBadRequest,
			errCode:    response.CodeInvalidArgument,
			errMsg:     "读取合并后的升级包失败：" + failMsg(scanErr),
		}
	}
	if fileSize != meta.FileSize {
		restorePayload()
		return chunkCompleteOutcome{
			httpStatus: http.StatusBadRequest,
			errCode:    response.CodeInvalidArgument,
			errMsg:     fmt.Sprintf("文件实际大小（%d）与声明大小（%d）不一致", fileSize, meta.FileSize),
		}
	}
	if meta.FileSHA256 != "" && !strings.EqualFold(meta.FileSHA256, fileHash) {
		restorePayload()
		return chunkCompleteOutcome{
			httpStatus: http.StatusBadRequest,
			errCode:    response.CodeInvalidArgument,
			errMsg:     "合并后升级包 SHA-256 与声明值不一致，请检查网络传输并重试",
		}
	}

	var info *packageManifestInfo
	if scan != nil {
		info, _ = extractManifestInfoFromScan(scan)
	}

	versionFrom, versionTo, versionErr := resolveUploadVersions(opts.versionFrom, opts.versionTo, info)
	if versionErr != nil {
		restorePayload()
		return chunkCompleteOutcome{
			httpStatus: http.StatusBadRequest,
			errCode:    response.CodeInvalidArgument,
			errMsg:     versionErr.Error(),
		}
	}

	embedded := info != nil && info.hasEmbeddedSig
	if info != nil && info.packageType == PackageTypeUpdateFull && !embedded {
		restorePayload()
		return chunkCompleteOutcome{
			httpStatus: http.StatusBadRequest,
			errCode:    response.CodeInvalidArgument,
			errMsg:     "全量编排升级包（update-full）必须包含内嵌 manifest.sig，不支持外部 detached 签名回退",
		}
	}
	if !embedded && len(opts.signature) == 0 {
		restorePayload()
		return chunkCompleteOutcome{
			httpStatus: http.StatusBadRequest,
			errCode:    response.CodeInvalidArgument,
			errMsg:     "缺少升级包签名：包内无 manifest.sig 时须提供 detached Ed25519 签名（base64）",
		}
	}
	if !embedded && len(opts.signature) > 0 {
		if _, err := writeSignatureSidecarTracked(stagedPath, opts.signature); err != nil {
			restorePayload()
			return chunkCompleteOutcome{httpStatus: http.StatusInternalServerError, internalErr: err}
		}
	}

	regReq := &registerPackageRequest{
		FileName:    meta.FileName,
		VersionFrom: versionFrom,
		VersionTo:   versionTo,
		FileHash:    fileHash,
		FileSize:    fileSize,
		Manifest:    mergeStoredManifest(info, opts.manifest),
	}

	target := filepath.Join(h.packagesDir, meta.FileName)
	mu := h.uploadLock(target)
	mu.Lock()
	locked := true
	unlock := func() {
		if locked {
			locked = false
			mu.Unlock()
		}
	}
	defer unlock()

	if existing, err := h.registrar.FindPackageByHash(ctx, fileHash); err == nil {
		h.recordAudit(r, p, "upload_package", existing.ID.String(), meta.FileName, audits.ResultFailure, audits.RiskMedium, "相同哈希的升级包已登记")
		return chunkCompleteOutcome{
			httpStatus:     http.StatusConflict,
			errCode:        response.CodeResourceConflict,
			errMsg:         fmt.Sprintf("相同哈希的升级包已登记（%s，%s → %s）", existing.FileName, existing.VersionFrom, existing.VersionTo),
			cleanupSession: true,
		}
	} else if !errors.Is(err, ErrNotFound) {
		return chunkCompleteOutcome{httpStatus: http.StatusInternalServerError, internalErr: err}
	}

	reusedTarget := false
	existingHash, _, statErr := hashFileStreaming(target)
	switch {
	case statErr == nil:
		if existingHash != fileHash {
			return chunkCompleteOutcome{
				httpStatus:     http.StatusConflict,
				errCode:        response.CodeResourceConflict,
				errMsg:         "同名升级包文件已存在且内容不同，请更换文件名或先清理服务端目录",
				cleanupSession: true,
			}
		}
		reusedTarget = true
	case os.IsNotExist(statErr):
	default:
		return chunkCompleteOutcome{httpStatus: http.StatusInternalServerError, internalErr: statErr}
	}

	reusedSig := false
	if !embedded && len(opts.signature) > 0 {
		existingSig, err := readExistingSignature(target + ".sig")
		if err != nil {
			return chunkCompleteOutcome{
				httpStatus:     http.StatusConflict,
				errCode:        response.CodeResourceConflict,
				errMsg:         "升级包签名旁车文件无法安全登记：" + err.Error(),
				cleanupSession: true,
			}
		}
		if existingSig != nil {
			if !bytes.Equal(existingSig, opts.signature) {
				return chunkCompleteOutcome{
					httpStatus:     http.StatusConflict,
					errCode:        response.CodeResourceConflict,
					errMsg:         "升级包签名旁车文件无法安全登记：已存在不同的签名",
					cleanupSession: true,
				}
			}
			reusedSig = true
		}
	}

	pkg, validationErr := buildPackage(regReq, p.UserID)
	if validationErr == nil {
		switch {
		case h.useDefaultVerifier && scan != nil:
			if err := verifyScannedArtifact(stagedPath, fileSize, scan, pkg); err != nil {
				validationErr = fmt.Errorf("升级包签名或归档内容验证失败: %w", err)
			} else {
				pkg.Status = PackageVerified
			}
		case h.useDefaultVerifier && scanErr != nil:
			validationErr = fmt.Errorf("升级包签名或归档内容验证失败: %w", scanErr)
		case h.artifactVerifier == nil:
			validationErr = errors.New("升级包验签器未配置")
		default:
			if err := h.artifactVerifier(stagedPath, pkg); err != nil {
				validationErr = fmt.Errorf("升级包签名或归档内容验证失败: %w", err)
			} else {
				pkg.Status = PackageVerified
			}
		}
	}

	if validationErr != nil {
		pkg.Status = PackageRejected
		if err := h.registrar.CreatePackage(ctx, pkg); err != nil {
			return chunkCompleteOutcome{httpStatus: http.StatusInternalServerError, internalErr: err}
		}
		slog.Error("chunked upgrade package validation failed",
			"package_id", pkg.ID, "file_name", pkg.FileName, "error", validationErr)
		h.recordAudit(r, p, "upload_package", pkg.ID.String(), pkg.FileName, audits.ResultFailure, audits.RiskHigh, validationErr.Error())
		return chunkCompleteOutcome{
			httpStatus:     http.StatusOK,
			pkg:            pkg,
			message:        "升级包校验未通过，已登记为 REJECTED：" + validationErr.Error(),
			cleanupSession: true,
		}
	}

	movedTarget := false
	movedSig := false
	rollbackMoved := func() {
		if movedSig {
			_ = os.Remove(target + ".sig")
		}
		if movedTarget {
			// 优先将已移入目标的包移回暂存路径，保留 payload.part 供瞬时入库失败后重试。
			if err := os.Rename(target, stagedPath); err != nil {
				_ = os.Remove(target)
			}
		}
	}
	if !reusedTarget {
		if err := os.Rename(stagedPath, target); err != nil {
			return chunkCompleteOutcome{httpStatus: http.StatusInternalServerError, internalErr: err}
		}
		movedTarget = true
	}
	if !embedded && len(opts.signature) > 0 && !reusedSig {
		if err := os.Rename(stagedPath+".sig", target+".sig"); err != nil {
			rollbackMoved()
			return chunkCompleteOutcome{httpStatus: http.StatusInternalServerError, internalErr: err}
		}
		movedSig = true
	}
	if err := h.registrar.CreatePackage(ctx, pkg); err != nil {
		rollbackMoved()
		return chunkCompleteOutcome{httpStatus: http.StatusInternalServerError, internalErr: err}
	}
	unlock()

	h.recordAudit(r, p, "upload_package", pkg.ID.String(), pkg.FileName, audits.ResultSuccess, audits.RiskMedium, "")

	// 安全门禁：update-full 强制不自动执行，必须返回 requires_confirmation: true。
	if IsUpdateFullManifest(pkg.Manifest) {
		return chunkCompleteOutcome{
			httpStatus:           http.StatusOK,
			pkg:                  pkg,
			execution:            nil,
			requiresConfirmation: true,
			cleanupSession:       true,
		}
	}
	if opts.autoExecute != nil && !*opts.autoExecute {
		return chunkCompleteOutcome{
			httpStatus:           http.StatusOK,
			pkg:                  pkg,
			execution:            nil,
			requiresConfirmation: true,
			cleanupSession:       true,
		}
	}

	action := "auto_execute"
	var job *Job
	var execErr error
	if opts.scheduledAt != nil {
		action = "schedule"
		job, execErr = h.autoSchedule(r, p, pkg, *opts.scheduledAt, opts.clusterMode)
	} else {
		job, execErr = h.autoExecute(r, p, pkg, opts.clusterMode)
	}
	if execErr != nil {
		slog.Error("auto create upgrade execution after chunked upload failed",
			"package_id", pkg.ID, "file_name", pkg.FileName, "action", action, "error", execErr)
		h.recordAudit(r, p, action, pkg.ID.String(), pkg.FileName, audits.ResultFailure, audits.RiskHigh, execErr.Error())
		return chunkCompleteOutcome{
			httpStatus:     http.StatusOK,
			pkg:            pkg,
			execution:      nil,
			warning:        "升级包已验证通过并登记为 VERIFIED，但自动创建升级执行失败：" + execErr.Error() + "；可通过 POST /api/v1/upgrades 手动执行",
			cleanupSession: true,
		}
	}
	h.recordAudit(r, p, action, job.ID.String(), pkg.FileName, audits.ResultSuccess, audits.RiskHigh, "")
	return chunkCompleteOutcome{
		httpStatus:     http.StatusOK,
		pkg:            pkg,
		execution:      job,
		cleanupSession: true,
	}
}

// CancelChunkedUpload DELETE /api/v1/upgrades/packages/uploads/{upload_id}：取消分片上传会话并释放暂存空间。
func (h *Handler) CancelChunkedUpload(w http.ResponseWriter, r *http.Request) {
	p := authz.PrincipalFrom(r.Context())
	if h.packagesDir == "" {
		response.Error(w, r, http.StatusServiceUnavailable, response.CodeServiceUnavailable, "升级包上传目录未配置")
		return
	}
	uploadID, err := parseUploadIDParam(r.PathValue("upload_id"))
	if err != nil {
		response.Error(w, r, http.StatusBadRequest, response.CodeInvalidArgument, "无效的 upload_id")
		return
	}
	mu := h.chunkSessionLock(uploadID.String())
	mu.Lock()
	defer mu.Unlock()

	h.chunkSessionsMu.Lock()
	defer h.chunkSessionsMu.Unlock()

	sessionDir := h.chunkSessionDir(uploadID)
	meta, err := readChunkMeta(sessionDir)
	if err != nil {
		if os.IsNotExist(err) {
			response.Error(w, r, http.StatusNotFound, response.CodeResourceNotFound, "上传会话不存在或已取消")
			return
		}
		response.InternalError(w, r, err)
		return
	}
	if meta.UserID != p.UserID {
		response.Error(w, r, http.StatusForbidden, response.CodePermissionDenied, "无权取消其他用户的上传会话")
		return
	}
	if meta.Status == ChunkSessionVerifying && !isVerifyingSessionStale(meta, time.Now().UTC()) {
		response.Error(w, r, http.StatusConflict, response.CodeResourceConflict, "上传会话正在执行服务端验签，暂无法取消")
		return
	}
	if err := os.RemoveAll(sessionDir); err != nil {
		response.InternalError(w, r, err)
		return
	}
	h.chunkSessionLocks.Delete(uploadID.String())
	h.recordAudit(r, p, "upload_session_cancel", meta.UploadID, meta.FileName, audits.ResultSuccess, audits.RiskMedium, "")
	response.JSON(w, r, http.StatusOK, map[string]interface{}{
		"upload_id": meta.UploadID,
		"cancelled": true,
	})
}

func parseUploadIDParam(raw string) (uuid.UUID, error) {
	s := strings.TrimSpace(raw)
	u, err := uuid.Parse(s)
	if err != nil || !strings.EqualFold(u.String(), s) {
		return uuid.Nil, errors.New("invalid upload_id")
	}
	return u, nil
}

// SweepUploadStaging 清理升级包目录中的过期分片上传会话（.uploads/<id> 超过 24h）
// 与异常中断遗留的单流临时目录（.upload-* 超过 15m），绝不触碰已验签落盘的包文件。
func SweepUploadStaging(packagesDir string, now time.Time) {
	dir := strings.TrimSpace(packagesDir)
	if dir == "" {
		return
	}
	cleanDir := filepath.Clean(dir)
	if now.IsZero() {
		now = time.Now().UTC()
	}

	// 1. 清理 <packagesDir>/.uploads/<uuid>
	uploadsRoot := filepath.Join(cleanDir, uploadsStagingSubdir)
	if entries, err := os.ReadDir(uploadsRoot); err == nil {
		for _, entry := range entries {
			if !entry.IsDir() {
				continue
			}
			sdir := filepath.Join(uploadsRoot, entry.Name())
			meta, merr := readChunkMeta(sdir)
			if merr == nil && meta != nil {
				if meta.Status == ChunkSessionVerifying {
					if !isVerifyingSessionStale(meta, now) {
						continue
					}
					if err := os.RemoveAll(sdir); err != nil {
						slog.Warn("sweep stale verifying chunked upload session failed", "dir", sdir, "error", err)
					} else {
						slog.Info("swept stale verifying chunked upload session", "upload_id", meta.UploadID)
					}
					continue
				}
				if now.After(meta.ExpiresAt) {
					if err := os.RemoveAll(sdir); err != nil {
						slog.Warn("sweep expired chunked upload session failed", "dir", sdir, "error", err)
					} else {
						slog.Info("swept expired chunked upload session", "upload_id", meta.UploadID)
					}
				}
				continue
			}
			// meta.json 缺失或损坏：超过 15m 按孤儿目录清理
			if info, ierr := entry.Info(); ierr == nil && now.Sub(info.ModTime()) > orphanLegacyUploadTTL {
				if err := os.RemoveAll(sdir); err != nil {
					slog.Warn("sweep corrupt chunked upload dir failed", "dir", sdir, "error", err)
				}
			}
		}
	}

	// 2. 清理 <packagesDir>/.upload-*（单流上传因进程重启遗留的孤儿目录，>15m）
	if entries, err := os.ReadDir(cleanDir); err == nil {
		for _, entry := range entries {
			if !entry.IsDir() || !strings.HasPrefix(entry.Name(), ".upload-") {
				continue
			}
			info, err := entry.Info()
			if err != nil {
				continue
			}
			if now.Sub(info.ModTime()) > orphanLegacyUploadTTL {
				orphanDir := filepath.Join(cleanDir, entry.Name())
				if err := os.RemoveAll(orphanDir); err != nil {
					slog.Warn("sweep orphan legacy upload dir failed", "dir", orphanDir, "error", err)
				} else {
					slog.Info("swept orphan legacy upload dir", "dir", entry.Name())
				}
			}
		}
	}
}
