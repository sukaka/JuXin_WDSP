package upgrades

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jiuzhang-waf/server/internal/audits"
	"github.com/jiuzhang-waf/server/internal/backups"
)

const (
	defaultExecutorWait         = 30 * time.Minute
	defaultFullExecutorWait     = 60 * time.Minute
	executorProgressFreshWindow = 5 * time.Minute
	executorProgressMaxGrace    = 15 * time.Minute

	maxCapabilitiesFileBytes = 64 << 10
	maxProgressFileBytes     = 64 << 10
	maxResultFileBytes       = 256 << 10

	capabilitiesStaleThreshold = 15 * time.Minute
	defaultVerifyRetryCount    = 3
	defaultVerifyRetryDelay    = 2 * time.Second
	uploadSweepInterval        = 10 * time.Minute
)

// ExecutorRequest 是 API 与宿主机升级执行器之间的文件协议（jobs/<job_id>.json）。
type ExecutorRequest struct {
	JobID            string    `json:"job_id"`
	PackageType      string    `json:"package_type,omitempty"`
	PackageFile      string    `json:"package_file"`
	PackageSHA256    string    `json:"package_sha256"`
	VersionFrom      string    `json:"version_from"`
	VersionTo        string    `json:"version_to"`
	ExistingBackupID string    `json:"existing_backup_id,omitempty"`
	RequestedAt      time.Time `json:"requested_at"`
}

// ExecutorWarning 是宿主机执行器写入的非致命告警（例如执行器自更新未完成但业务已升级成功）。
type ExecutorWarning struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

// ExecutorResult 是宿主机执行器回写的终态结果（results/<job_id>.json）。
type ExecutorResult struct {
	JobID           string            `json:"job_id"`
	Status          string            `json:"status"`
	Stage           string            `json:"stage"`
	ErrorCode       string            `json:"error_code,omitempty"`
	Message         string            `json:"message,omitempty"`
	SwitchStarted   *bool             `json:"switch_started,omitempty"`
	RollbackStatus  string            `json:"rollback_status,omitempty"`
	RollbackMessage string            `json:"rollback_message,omitempty"`
	Warnings        []ExecutorWarning `json:"warnings,omitempty"`
	FinishedAt      time.Time         `json:"finished_at"`
}

// ExecutorProgress 是宿主机执行器写入的实时阶段进度（progress/<job_id>.json）。
type ExecutorProgress struct {
	JobID       string    `json:"job_id"`
	PackageType string    `json:"package_type,omitempty"`
	Stage       string    `json:"stage"`
	Step        int       `json:"step"`
	TotalSteps  int       `json:"total_steps"`
	Percent     int       `json:"percent"`
	Message     string    `json:"message,omitempty"`
	Detail      string    `json:"detail,omitempty"`
	UpdatedAt   time.Time `json:"updated_at"`
}

// HostExecutorCapabilities 映射宿主机写入的 upgrade-executor/capabilities.json（0640 root:1000）。
type HostExecutorCapabilities struct {
	SchemaVersion         int       `json:"schema_version"`
	ExecutorVersion       string    `json:"executor_version"`
	ProtocolVersion       int       `json:"protocol_version"`
	SupportedPackageTypes []string  `json:"supported_package_types"`
	Capabilities          []string  `json:"capabilities"`
	MaxExpandedBytes      int64     `json:"max_expanded_bytes"`
	SystemdAvailable      bool      `json:"systemd_available"`
	ExecutorPathActive    bool      `json:"executor_path_active"`
	HostctlPathActive     bool      `json:"hostctl_path_active"`
	ReleaseLayout         string    `json:"release_layout"`
	ReleaseDiskFreeBytes  int64     `json:"release_disk_free_bytes"`
	DockerDiskFreeBytes   int64     `json:"docker_disk_free_bytes"`
	UpdatedAt             time.Time `json:"updated_at"`
}

// HostDiskInfo 为 GET /api/v1/upgrades/capabilities 返回的宿主与容器磁盘余量摘要。
// 同时暴露规范简称字段（release_free_bytes / docker_free_bytes）与 on-disk 兼容字段，与前端契约精确对齐。
type HostDiskInfo struct {
	ReleaseFreeBytes     int64      `json:"release_free_bytes"`
	DockerFreeBytes      int64      `json:"docker_free_bytes"`
	ReleaseDiskFreeBytes int64      `json:"release_disk_free_bytes"`
	DockerDiskFreeBytes  int64      `json:"docker_disk_free_bytes"`
	DataDiskFreeBytes    int64      `json:"data_disk_free_bytes"`
	UpdatedAt            *time.Time `json:"updated_at,omitempty"`
	Stale                bool       `json:"stale"`
}

// UpgradeExecutorCapabilities 为 GET /api/v1/upgrades/capabilities 响应载荷。
type UpgradeExecutorCapabilities struct {
	ExecutorReady          bool          `json:"executor_ready"`
	ExecutorVersion        string        `json:"executor_version,omitempty"`
	ProtocolVersion        int           `json:"protocol_version"`
	MinFullUpgradeProtocol int           `json:"min_full_upgrade_protocol"`
	SupportsUpdateFull     bool          `json:"supports_update_full"`
	SupportsChunkedUpload  bool          `json:"supports_chunked_upload"`
	MaxUploadBytes         int64         `json:"max_upload_bytes"`
	DefaultChunkSizeBytes  int64         `json:"default_chunk_size_bytes"`
	SupportedPackageTypes  []string      `json:"supported_package_types"`
	Capabilities           []string      `json:"capabilities,omitempty"`
	MaxExpandedBytes       int64         `json:"max_expanded_bytes,omitempty"`
	SystemdAvailable       bool          `json:"systemd_available"`
	ExecutorPathActive     bool          `json:"executor_path_active"`
	HostctlPathActive      bool          `json:"hostctl_path_active"`
	ReleaseLayout          string        `json:"release_layout,omitempty"`
	HostDisk               *HostDiskInfo `json:"host_disk,omitempty"`
	UpdatedAt              *time.Time    `json:"updated_at,omitempty"`
	Reason                 string        `json:"reason,omitempty"`
}

// ServerUpgradeStatus 后端自主检测升级完成与服务就绪态结果。
// Ready 仅在升级任务已终态 SUCCESS 且后端实时健康检查（数据库、缓存与迁移版本）通过时为 true。
type ServerUpgradeStatus struct {
	Ready          bool   `json:"ready"`
	CurrentVersion string `json:"current_version"`
	HealthOK       bool   `json:"health_ok"`
	HealthDetail   string `json:"health_detail,omitempty"`
}

// SetExecutorDirs 配置容器内共享的升级包目录与执行器任务目录。
func (s *Service) SetExecutorDirs(packagesDir, executorDir string) {
	s.packagesDir = filepath.Clean(packagesDir)
	s.executorDir = filepath.Clean(executorDir)
}

// readBoundedRegularFile 安全读取常规非符号链接文件，并限制最大读取字节数。
func readBoundedRegularFile(path string, maxBytes int64) ([]byte, error) {
	clean := filepath.Clean(path)
	fi, err := os.Lstat(clean)
	if err != nil {
		return nil, err
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
		return nil, errors.New("目标不是常规文件或包含符号链接")
	}
	if fi.Size() > maxBytes {
		return nil, fmt.Errorf("文件大小超过安全上限（%d 字节）", maxBytes)
	}
	f, err := os.Open(clean)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	b, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > maxBytes {
		return nil, fmt.Errorf("文件内容超过安全上限（%d 字节）", maxBytes)
	}
	return b, nil
}

// readHostExecutorCapabilities 读取 <executorDir>/capabilities.json。
// 返回 (caps, exists, err)：文件不存在时返回 (nil, false, nil)（按 v1 执行器处理）。
func readHostExecutorCapabilities(executorDir string) (*HostExecutorCapabilities, bool, error) {
	if strings.TrimSpace(executorDir) == "" {
		return nil, false, errors.New("宿主机升级执行器目录未配置")
	}
	path := filepath.Join(filepath.Clean(executorDir), "capabilities.json")
	b, err := readBoundedRegularFile(path, maxCapabilitiesFileBytes)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, false, nil
		}
		return nil, true, err
	}
	var caps HostExecutorCapabilities
	if err := json.Unmarshal(b, &caps); err != nil {
		return nil, true, fmt.Errorf("解析 capabilities.json 失败: %w", err)
	}
	return &caps, true, nil
}

func supportsPackageType(caps *HostExecutorCapabilities, pkgType string) bool {
	if caps == nil {
		return false
	}
	want := strings.ToLower(strings.TrimSpace(pkgType))
	for _, t := range caps.SupportedPackageTypes {
		if strings.ToLower(strings.TrimSpace(t)) == want {
			return true
		}
	}
	return false
}

func validateExecutorCapabilitiesForFull(caps *HostExecutorCapabilities, exists bool, readErr error, minProtocol int, minVersion string) error {
	if readErr != nil {
		return fmt.Errorf("无法读取宿主机执行器能力文件（capabilities.json）：%w", readErr)
	}
	if !exists || caps == nil {
		return errors.New("宿主机执行器尚未升级至支持全量编排升级的 v2 版本（未发现 capabilities.json，当前按 protocol v1 处理），请先在宿主机通过命令行完成一次性引导升级")
	}
	reqProto := minFullUpgradeProtocol
	if minProtocol > reqProto {
		reqProto = minProtocol
	}
	if caps.ProtocolVersion < reqProto {
		return fmt.Errorf("宿主机执行器协议版本 %d 低于升级包要求的最低协议版本 %d，请先在宿主机通过命令行完成引导升级", caps.ProtocolVersion, reqProto)
	}
	if !supportsPackageType(caps, PackageTypeUpdateFull) {
		return errors.New("宿主机执行器未声明支持 update-full 全量编排升级类型，请先在宿主机更新升级执行器")
	}
	if v := strings.TrimSpace(minVersion); v != "" {
		reqVer, err := ParseVersion(v)
		if err != nil {
			return fmt.Errorf("升级包声明的 min_executor_version 无效：%s", v)
		}
		curVer, err := ParseVersion(caps.ExecutorVersion)
		if err != nil {
			return fmt.Errorf("宿主机执行器版本号无效（%q），无法满足最低版本要求 %s", caps.ExecutorVersion, reqVer)
		}
		if curVer.Compare(reqVer) < 0 {
			return fmt.Errorf("宿主机执行器版本 %s 低于升级包要求的最低版本 %s，请先在宿主机升级执行器", curVer, reqVer)
		}
	}
	return nil
}

// BuildCapabilitiesResponse 构造 GET /api/v1/upgrades/capabilities 响应载荷。
func BuildCapabilitiesResponse(executorDir, packagesDir string, maxUploadBytes int64, now time.Time) UpgradeExecutorCapabilities {
	if maxUploadBytes <= 0 {
		maxUploadBytes = DefaultMaxPackageBytes
	}
	dataFree := int64(-1)
	if strings.TrimSpace(packagesDir) != "" {
		dataFree = DiskFreeBytes(packagesDir)
	}
	resp := UpgradeExecutorCapabilities{
		MinFullUpgradeProtocol: minFullUpgradeProtocol,
		SupportsChunkedUpload:  true,
		MaxUploadBytes:         maxUploadBytes,
		DefaultChunkSizeBytes:  defaultChunkSizeBytes,
		SupportedPackageTypes:  []string{PackageTypeRuntimePatch, PackageTypeUpgrade},
		HostDisk: &HostDiskInfo{
			ReleaseFreeBytes:     -1,
			DockerFreeBytes:      -1,
			ReleaseDiskFreeBytes: -1,
			DockerDiskFreeBytes:  -1,
			DataDiskFreeBytes:    dataFree,
			Stale:                true,
		},
	}
	if strings.TrimSpace(executorDir) == "" {
		resp.Reason = "宿主机升级执行器目录未配置"
		return resp
	}
	caps, exists, err := readHostExecutorCapabilities(executorDir)
	if err != nil {
		resp.Reason = "读取宿主机执行器能力文件失败：" + err.Error()
		return resp
	}
	if !exists || caps == nil {
		if fi, statErr := os.Stat(filepath.Clean(executorDir)); statErr == nil && fi.IsDir() {
			resp.ExecutorReady = true
		}
		resp.ProtocolVersion = 1
		resp.SupportsUpdateFull = false
		resp.Reason = "当前宿主机执行器为旧版本（protocol v1，未上报 capabilities.json），不支持 Web 全量编排升级；请先通过命令行执行一次 update-full 完成引导"
		return resp
	}

	resp.ExecutorVersion = strings.TrimSpace(caps.ExecutorVersion)
	resp.ProtocolVersion = caps.ProtocolVersion
	if len(caps.SupportedPackageTypes) > 0 {
		resp.SupportedPackageTypes = append([]string(nil), caps.SupportedPackageTypes...)
	}
	if len(caps.Capabilities) > 0 {
		resp.Capabilities = append([]string(nil), caps.Capabilities...)
	}
	resp.MaxExpandedBytes = caps.MaxExpandedBytes
	resp.SystemdAvailable = caps.SystemdAvailable
	resp.ExecutorPathActive = caps.ExecutorPathActive
	resp.HostctlPathActive = caps.HostctlPathActive
	resp.ReleaseLayout = strings.TrimSpace(caps.ReleaseLayout)
	resp.ExecutorReady = caps.SystemdAvailable && caps.ExecutorPathActive
	resp.SupportsUpdateFull = caps.ProtocolVersion >= minFullUpgradeProtocol && supportsPackageType(caps, PackageTypeUpdateFull)

	var updatedAt *time.Time
	stale := true
	if !caps.UpdatedAt.IsZero() {
		t := caps.UpdatedAt.UTC()
		updatedAt = &t
		stale = now.UTC().Sub(t) > capabilitiesStaleThreshold
	}
	resp.UpdatedAt = updatedAt
	resp.HostDisk = &HostDiskInfo{
		ReleaseFreeBytes:     caps.ReleaseDiskFreeBytes,
		DockerFreeBytes:      caps.DockerDiskFreeBytes,
		ReleaseDiskFreeBytes: caps.ReleaseDiskFreeBytes,
		DockerDiskFreeBytes:  caps.DockerDiskFreeBytes,
		DataDiskFreeBytes:    dataFree,
		UpdatedAt:            updatedAt,
		Stale:                stale,
	}

	switch {
	case !resp.SupportsUpdateFull:
		resp.Reason = fmt.Sprintf("宿主机执行器版本（protocol=%d）不支持全量编排升级，需 protocol >= %d", caps.ProtocolVersion, minFullUpgradeProtocol)
	case !caps.SystemdAvailable:
		resp.Reason = "宿主机 systemd 不可用，无法执行全量编排升级"
	case !caps.ExecutorPathActive:
		resp.Reason = "宿主机 jiuzhang-upgrade-executor.path 未处于 active 状态"
	case !caps.HostctlPathActive:
		resp.Reason = "宿主机 jiuzhang-hostctl.path 未处于 active 状态"
	}
	return resp
}

// ReadJobProgress 只读读取 <executorDir>/progress/<job_id>.json。
// 文件不存在时返回 (nil, nil)；符号链接、超大文件或 job_id 不匹配返回错误。
func (s *Service) ReadJobProgress(id uuid.UUID) (*ExecutorProgress, error) {
	if s == nil || strings.TrimSpace(s.executorDir) == "" {
		return nil, nil
	}
	return readExecutorProgress(s.executorDir, id)
}

func readExecutorProgress(executorDir string, id uuid.UUID) (*ExecutorProgress, error) {
	path := filepath.Join(filepath.Clean(executorDir), "progress", id.String()+".json")
	b, err := readBoundedRegularFile(path, maxProgressFileBytes)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var prog ExecutorProgress
	if err := json.Unmarshal(b, &prog); err != nil {
		return nil, fmt.Errorf("解析执行进度文件失败: %w", err)
	}
	if prog.JobID != id.String() {
		return nil, errors.New("执行进度文件中的任务 ID 不匹配")
	}
	if strings.TrimSpace(prog.Stage) == "" {
		return nil, errors.New("执行进度文件缺少 stage 字段")
	}
	return &prog, nil
}

// ReadJobWarnings 只读提取 <executorDir>/results/<job_id>.json 中的非致命警告列表（零 DB 迁移）。
func (s *Service) ReadJobWarnings(id uuid.UUID) []ExecutorWarning {
	if s == nil || strings.TrimSpace(s.executorDir) == "" {
		return nil
	}
	return readExecutorResultWarnings(s.executorDir, id)
}

func readExecutorResultWarnings(executorDir string, id uuid.UUID) []ExecutorWarning {
	if strings.TrimSpace(executorDir) == "" {
		return nil
	}
	path := filepath.Join(filepath.Clean(executorDir), "results", id.String()+".json")
	res, err := readExecutorResult(path)
	if err != nil || res == nil || res.JobID != id.String() || len(res.Warnings) == 0 {
		return nil
	}
	out := make([]ExecutorWarning, len(res.Warnings))
	copy(out, res.Warnings)
	return out
}

func (s *Service) submitExecutorJob(ctx context.Context, job *Job) error {
	if s.executorDir == "" || s.packagesDir == "" || job.PackageID == nil {
		return errors.New("宿主机升级执行器目录未配置")
	}
	pkg, err := s.getPackage(ctx, *job.PackageID)
	if err != nil {
		return err
	}
	if err := validatePackageFileName(pkg.FileName); err != nil {
		return fmt.Errorf("升级包文件名无效: %w", err)
	}
	name := pkg.FileName
	if len(pkg.FileHash) != 64 {
		return errors.New("升级包 SHA-256 无效")
	}
	packagePath := filepath.Join(s.packagesDir, name)
	if _, err := os.Stat(packagePath); err != nil {
		return fmt.Errorf("升级包文件不可用: %w", err)
	}
	// 执行器任务落盘前再次复核固定信任根、包内 manifest 与文件清单。
	// 预检通过不等于执行时仍然安全：共享目录中的包可能在两次检查之间被替换。
	if s.prechecker != nil {
		if err := s.prechecker.VerifyArtifact(packagePath, pkg); err != nil {
			return fmt.Errorf("升级包固定信任根验证失败: %w", err)
		}
	} else if err := verifyPackageArtifact(packagePath, pkg); err != nil {
		return fmt.Errorf("升级包固定信任根验证失败: %w", err)
	}

	summary := ParseManifestSummary(pkg.Manifest)
	pkgType := summary.PackageType

	var existingBackupID string
	if job.BackupJobID != nil && *job.BackupJobID != uuid.Nil {
		existingBackupID = job.BackupJobID.String()
	}

	if pkgType == PackageTypeUpdateFull {
		if existingBackupID == "" {
			return errors.New("全量编排升级缺少已验证的升级前备份 ID（existing_backup_id）")
		}
		caps, exists, capErr := readHostExecutorCapabilities(s.executorDir)
		if err := validateExecutorCapabilitiesForFull(caps, exists, capErr, summary.MinExecutorProtocol, summary.MinExecutorVersion); err != nil {
			return err
		}
	}

	// ExecutorRequest.version_from 始终传递当前实例的具体语义化版本（绝不传 "*"）。
	versionFrom := strings.TrimSpace(pkg.VersionFrom)
	if versionFrom == "" || versionFrom == "*" {
		versionFrom = strings.TrimSpace(s.currentSystemVersion(ctx))
	}
	if _, err := ParseVersion(versionFrom); err != nil {
		return fmt.Errorf("无法解析有效的当前起始版本号（%q）: %w", versionFrom, err)
	}

	req := ExecutorRequest{
		JobID:            job.ID.String(),
		PackageType:      pkgType,
		PackageFile:      name,
		PackageSHA256:    strings.ToLower(pkg.FileHash),
		VersionFrom:      versionFrom,
		VersionTo:        pkg.VersionTo,
		ExistingBackupID: existingBackupID,
		RequestedAt:      s.now().UTC(),
	}
	return writeJSONAtomic(filepath.Join(s.executorDir, "jobs", req.JobID+".json"), req, 0o640)
}

func writeJSONAtomic(path string, value any, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return err
	}
	b, err := json.Marshal(value)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }()
	if err := tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(b); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpName, path)
}

func readExecutorResult(path string) (*ExecutorResult, error) {
	b, err := readBoundedRegularFile(path, maxResultFileBytes)
	if err != nil {
		return nil, err
	}
	var result ExecutorResult
	if err := json.Unmarshal(b, &result); err != nil {
		return nil, err
	}
	if _, err := uuid.Parse(result.JobID); err != nil {
		return nil, errors.New("执行器结果中的任务 ID 无效")
	}
	if result.Status != "SUCCESS" && result.Status != "FAILED" {
		return nil, errors.New("执行器结果状态无效")
	}
	switch strings.ToUpper(strings.TrimSpace(result.RollbackStatus)) {
	case "", "NOT_NEEDED", "SUCCEEDED", "FAILED":
	default:
		return nil, fmt.Errorf("执行器结果回滚状态无效: %q", result.RollbackStatus)
	}
	return &result, nil
}

func (s *Service) waitExecutorResult(ctx context.Context, id uuid.UUID, wait time.Duration) (*ExecutorResult, error) {
	if wait <= 0 {
		wait = s.executorWait
	}
	if wait <= 0 {
		wait = defaultExecutorWait
	}
	poll := s.poll
	if poll <= 0 {
		poll = defaultPoll
	}
	deadline := time.NewTimer(wait)
	defer deadline.Stop()
	ticker := time.NewTicker(poll)
	defer ticker.Stop()
	path := filepath.Join(s.executorDir, "results", id.String()+".json")
	for {
		result, err := readExecutorResult(path)
		if err == nil {
			if result.JobID != id.String() {
				return nil, errors.New("宿主机执行器返回了错误的任务 ID")
			}
			return result, nil
		}
		if !os.IsNotExist(err) {
			return nil, fmt.Errorf("读取宿主机执行结果: %w", err)
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-deadline.C:
			return nil, errors.New("等待宿主机升级执行器超时")
		case <-ticker.C:
		}
	}
}

type versionPersister interface {
	GetPackage(ctx context.Context, id uuid.UUID) (*Package, error)
	SetCurrentVersion(ctx context.Context, version string) error
}

type packageGetter interface {
	GetPackage(ctx context.Context, id uuid.UUID) (*Package, error)
}

type rolledBackMarker interface {
	MarkRolledBack(ctx context.Context, id uuid.UUID, code string, err error) error
}

type orphanPreApplyingStore interface {
	ListOrphanedPreApplyingJobs(ctx context.Context, before time.Time) ([]Job, error)
	MarkFailedIfStatus(ctx context.Context, id uuid.UUID, from, code string, err error) error
}

func (s *Service) jobPackage(ctx context.Context, repo resultStore, job *Job) *Package {
	if job == nil || job.PackageID == nil {
		return nil
	}
	if pg, ok := repo.(packageGetter); ok {
		if pkg, err := pg.GetPackage(ctx, *job.PackageID); err == nil {
			return pkg
		}
	}
	if s.store != nil {
		if pkg, err := s.store.GetPackage(ctx, *job.PackageID); err == nil {
			return pkg
		}
	}
	return nil
}

func (s *Service) runVerifyWithRetry(ctx context.Context, attempts int, delay time.Duration) error {
	if attempts <= 0 {
		attempts = 1
	}
	var lastErr error
	for i := 0; i < attempts; i++ {
		if err := s.runVerify(ctx); err == nil {
			return nil
		} else {
			lastErr = err
		}
		if i < attempts-1 && delay > 0 {
			timer := time.NewTimer(delay)
			select {
			case <-ctx.Done():
				timer.Stop()
				return ctx.Err()
			case <-timer.C:
			}
		}
	}
	return lastErr
}

func (s *Service) verifyRetryParams() (int, time.Duration) {
	attempts := s.verifyRetryCount
	if attempts <= 0 {
		attempts = defaultVerifyRetryCount
	}
	delay := s.verifyRetryDelay
	if delay < 0 {
		delay = 0
	}
	return attempts, delay
}

func (s *Service) markJobRolledBack(ctx context.Context, repo resultStore, id uuid.UUID, code string, err error) error {
	if rm, ok := repo.(rolledBackMarker); ok {
		return rm.MarkRolledBack(ctx, id, code, err)
	}
	return repo.MarkFinished(ctx, id, StatusRolledBack)
}

func (s *Service) processExecutorResult(ctx context.Context, result *ExecutorResult) error {
	s.resultMu.Lock()
	defer s.resultMu.Unlock()
	repo := s.resultRepo()
	if repo == nil {
		return errors.New("升级任务存储未配置")
	}
	id, err := uuid.Parse(result.JobID)
	if err != nil {
		return err
	}
	job, err := repo.GetJob(ctx, id)
	if err != nil {
		return err
	}
	if TerminalStatus(job.Status) || job.Status == StatusRollingBack {
		return nil
	}
	pkg := s.jobPackage(ctx, repo, job)
	isUpdateFull := pkg != nil && IsUpdateFullManifest(pkg.Manifest)

	if result.Status == "FAILED" {
		code := strings.TrimSpace(result.ErrorCode)
		if code == "" {
			code = FailApply
		}
		stepErr := fmt.Errorf("宿主机升级失败（%s）：%s", FailureCodeLabel(code), result.Message)
		rbStatus := strings.ToUpper(strings.TrimSpace(result.RollbackStatus))
		switch rbStatus {
		case "NOT_NEEDED":
			// 宿主机在切换生产容器前已中止，无需且禁止触发破坏性数据库还原。
			s.markPrimaryNodeTerminal(context.Background(), id, NodeStatusFailed, code, stepErr.Error())
			if dbErr := repo.MarkFailed(context.Background(), id, code, stepErr); dbErr != nil {
				slog.Error("mark upgrade failed status error", "id", id, "error", dbErr)
				return dbErr
			}
			backups.NotifyAlert(s.alertFn, "UPGRADE_FAILED", "UPGRADE", "升级任务失败",
				"升级任务 "+id.String()+" 在切换前失败（"+FailureCodeLabel(code)+"），未触碰运行中的生产服务："+failMsg(stepErr))
			return nil

		case "SUCCEEDED":
			// 宿主机 rollback.sh 已完成容器、迁移、卷与 hostctl 回滚；绝不重复执行 DB-only restores.Service。
			s.markPrimaryNodeTerminal(context.Background(), id, NodeStatusFailed, code, stepErr.Error())
			if s.verifyFn != nil || (s.db != nil && s.prechecker != nil) {
				attempts, delay := s.verifyRetryParams()
				if vErr := s.runVerifyWithRetry(ctx, attempts, delay); vErr != nil {
					combined := fmt.Errorf("%v；宿主机已回滚但回滚后健康复核失败：%w", stepErr, vErr)
					if dbErr := repo.MarkFailed(context.Background(), id, FailRollback, combined); dbErr != nil {
						slog.Error("mark upgrade rollback-verify-failed status error", "id", id, "error", dbErr)
					}
					backups.NotifyAlert(s.alertFn, "UPGRADE_ROLLBACK_FAILED", "UPGRADE", "升级回滚后健康校验失败",
						"升级任务 "+id.String()+" 宿主机自动回滚完成但服务健康校验未通过："+failMsg(combined))
					return combined
				}
			}
			rolledErr := stepErr
			if rbMsg := strings.TrimSpace(result.RollbackMessage); rbMsg != "" {
				rolledErr = fmt.Errorf("%v（宿主机自动回滚已完成：%s）", stepErr, rbMsg)
			}
			if dbErr := s.markJobRolledBack(context.Background(), repo, id, code, rolledErr); dbErr != nil {
				slog.Error("mark upgrade rolled-back status error", "id", id, "error", dbErr)
				return dbErr
			}
			backups.NotifyAlert(s.alertFn, "UPGRADE_ROLLED_BACK", "UPGRADE", "升级失败已自动回滚",
				"升级任务 "+id.String()+" 执行失败，宿主机已完成自动回滚："+failMsg(rolledErr))
			return nil

		case "FAILED":
			// 宿主机自动回滚失败；保留 backup_job_id，标记 ROLLBACK_FAILED 并告警。
			rbDetail := strings.TrimSpace(result.RollbackMessage)
			if rbDetail == "" {
				rbDetail = "宿主机自动回滚未成功，请登录宿主机查看执行器日志并核查备份"
			}
			combined := fmt.Errorf("%v；宿主机自动回滚失败：%s", stepErr, rbDetail)
			s.markPrimaryNodeTerminal(context.Background(), id, NodeStatusFailed, FailRollback, combined.Error())
			if dbErr := repo.MarkFailed(context.Background(), id, FailRollback, combined); dbErr != nil {
				slog.Error("mark upgrade rollback-failed status error", "id", id, "error", dbErr)
			}
			backups.NotifyAlert(s.alertFn, "UPGRADE_ROLLBACK_FAILED", "UPGRADE", "升级失败且自动回滚失败",
				"升级任务 "+id.String()+" 宿主机执行失败且自动回滚失败："+failMsg(combined))
			return combined

		default:
			if isUpdateFull {
				// 安全底线：update-full 即使缺少 rollback_status 也绝不执行纯 DB 还原，防止与宿主机镜像/卷版本撕裂。
				s.markPrimaryNodeTerminal(context.Background(), id, NodeStatusFailed, code, stepErr.Error())
				if dbErr := repo.MarkFailed(context.Background(), id, code, stepErr); dbErr != nil {
					slog.Error("mark full upgrade failed status error", "id", id, "error", dbErr)
					return dbErr
				}
				backups.NotifyAlert(s.alertFn, "UPGRADE_FAILED", "UPGRADE", "全量升级失败",
					"升级任务 "+id.String()+" 宿主机执行失败（"+FailureCodeLabel(code)+"，未上报回滚状态），已阻断纯数据库回滚，请人工核查宿主机状态："+failMsg(stepErr))
				return nil
			}
			// rollback_status == ""（v1 旧执行器 + 非 update-full）：沿用既有自动回滚链路。
			return s.rollbackExecutorFailure(ctx, repo, id, job.RequestedBy, code, stepErr, "宿主机执行失败")
		}
	}

	if job.Status == StatusApplying {
		if err := repo.Transition(ctx, id, StatusApplying, StatusMigrating); err != nil {
			return err
		}
		job.Status = StatusMigrating
	}
	if job.Status == StatusMigrating {
		if err := repo.Transition(ctx, id, StatusMigrating, StatusVerifying); err != nil {
			return err
		}
		job.Status = StatusVerifying
	}

	var verifyErr error
	if isUpdateFull {
		attempts, delay := s.verifyRetryParams()
		verifyErr = s.runVerifyWithRetry(ctx, attempts, delay)
	} else {
		verifyErr = s.runVerify(ctx)
	}
	if verifyErr != nil {
		stepErr := fmt.Errorf("升级后验证失败：%w", verifyErr)
		if isUpdateFull {
			// update-full 新镜像已启动：禁止做纯 DB 恢复以免代码与数据库结构版本撕裂。
			s.markPrimaryNodeTerminal(context.Background(), id, NodeStatusFailed, FailVerify, stepErr.Error())
			if dbErr := repo.MarkFailed(context.Background(), id, FailVerify, stepErr); dbErr != nil {
				slog.Error("mark full upgrade verify-failed status error", "id", id, "error", dbErr)
			}
			backups.NotifyAlert(s.alertFn, "UPGRADE_FAILED", "UPGRADE", "全量升级后健康校验失败",
				"升级任务 "+id.String()+" 宿主机切换完成后健康核验未通过，已阻断纯数据库回滚，请人工核查服务与日志："+failMsg(stepErr))
			return stepErr
		}
		return s.rollbackExecutorFailure(ctx, repo, id, job.RequestedBy, FailVerify, stepErr, "升级后验证失败")
	}

	if job.PackageID != nil {
		if vp, ok := repo.(versionPersister); ok {
			p := pkg
			if p == nil {
				var err error
				p, err = vp.GetPackage(ctx, *job.PackageID)
				if err != nil {
					return fmt.Errorf("升级后读取目标版本失败: %w", err)
				}
			}
			if p != nil && strings.TrimSpace(p.VersionTo) != "" {
				if err := vp.SetCurrentVersion(ctx, strings.TrimSpace(p.VersionTo)); err != nil {
					return fmt.Errorf("持久化当前系统版本失败: %w", err)
				}
			}
		}
	}
	if err := repo.MarkFinished(ctx, id, StatusSuccess); err != nil {
		return err
	}
	s.markPrimaryNodeTerminal(ctx, id, NodeStatusSuccess, "", "")
	if len(result.Warnings) > 0 {
		for _, w := range result.Warnings {
			slog.Warn("upgrade completed with non-fatal executor warning",
				"id", id, "code", w.Code, "message", w.Message)
		}
		first := result.Warnings[0]
		backups.NotifyAlert(s.alertFn, "UPGRADE_WARNING", "UPGRADE",
			FailureCodeLabel(first.Code),
			"升级任务 "+id.String()+" 业务服务已成功升级，但存在非致命告警（"+FailureCodeLabel(first.Code)+"）："+first.Message)
	}
	return nil
}

func (s *Service) rollbackExecutorFailure(ctx context.Context, repo resultStore, id uuid.UUID, requestedBy *uuid.UUID, code string, stepErr error, stageDesc string) error {
	if code == "" {
		code = FailApply
	}
	s.markPrimaryNodeTerminal(context.Background(), id, NodeStatusFailed, code, stepErr.Error())
	if rbErr := s.runRollback(ctx, id, requestedBy); rbErr != nil {
		combined := fmt.Errorf("%v；自动回滚失败：%w", stepErr, rbErr)
		if dbErr := repo.MarkFailed(context.Background(), id, FailRollback, combined); dbErr != nil {
			slog.Error("mark upgrade rollback-failed status error", "id", id, "error", dbErr)
		}
		backups.NotifyAlert(s.alertFn, "UPGRADE_ROLLBACK_FAILED", "UPGRADE", "升级失败且自动回滚失败",
			"升级任务 "+id.String()+" 的"+stageDesc+"，自动恢复数据库失败："+failMsg(rbErr))
		return combined
	}
	if err := s.markJobRolledBack(context.Background(), repo, id, code, stepErr); err != nil {
		slog.Error("mark upgrade rolled-back status error", "id", id, "error", err)
		return err
	}
	backups.NotifyAlert(s.alertFn, "UPGRADE_ROLLED_BACK", "UPGRADE", "升级失败已自动回滚",
		"升级任务 "+id.String()+" 的"+stageDesc+"，容器镜像和数据库均已尝试恢复："+failMsg(stepErr))
	return nil
}

// SweepOrphanedPreApplyingOnBoot 在启动定时调度器与对账协程前同步执行一次开机孤儿任务清扫，
// 避免到点 SCHEDULED 任务先被 RunScheduler promote 为 PENDING 后再被并发开机清扫误杀。
func (s *Service) SweepOrphanedPreApplyingOnBoot(ctx context.Context) {
	if s == nil {
		return
	}
	s.orphanSweepOnce.Do(func() {
		boot := s.bootTime
		if boot.IsZero() {
			boot = s.now().UTC()
		}
		s.reconcileOrphanedPreApplying(ctx, boot)
	})
}

// RunResultReconciler 在 API 因升级重启后补偿处理宿主机已写入的结果，
// 若启动期尚未执行孤儿任务清扫则先补齐一次（由 orphanSweepOnce 保证幂等）。
func (s *Service) RunResultReconciler(ctx context.Context) {
	if s.executorDir == "" {
		return
	}
	s.SweepOrphanedPreApplyingOnBoot(ctx)

	ticker := time.NewTicker(3 * time.Second)
	defer ticker.Stop()
	for {
		s.reconcileResults(ctx)
		s.reconcileExpiredApplying(ctx)
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// RunUploadStagingSweeper 启动时及周期性（10m）清理过期的分片上传会话（>24h）与遗留单流临时目录（>15m）。
func (s *Service) RunUploadStagingSweeper(ctx context.Context) {
	if s == nil || strings.TrimSpace(s.packagesDir) == "" {
		return
	}
	RunUploadStagingSweeper(ctx, s.packagesDir)
}

// RunUploadStagingSweeper 启动时立即执行一次并在后续每 10 分钟清理升级包目录中的过期分片与孤儿暂存目录。
func RunUploadStagingSweeper(ctx context.Context, packagesDir string) {
	if strings.TrimSpace(packagesDir) == "" {
		return
	}
	SweepUploadStaging(packagesDir, time.Now().UTC())
	ticker := time.NewTicker(uploadSweepInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			SweepUploadStaging(packagesDir, time.Now().UTC())
		}
	}
}

// reconcileOrphanedPreApplying 在 API 启动时清理进程崩溃前卡在 PENDING/PRECHECK/BACKUP 的孤儿任务，
// 避免锁死升级任务槽位（不会误伤本次启动后新创建的任务）。
func (s *Service) reconcileOrphanedPreApplying(ctx context.Context, bootTime time.Time) {
	var orphanStore orphanPreApplyingStore
	if osStore, ok := s.stranded.(orphanPreApplyingStore); ok && osStore != nil {
		orphanStore = osStore
	} else if s.store != nil {
		orphanStore = s.store
	}
	if orphanStore == nil {
		return
	}
	jobs, err := orphanStore.ListOrphanedPreApplyingJobs(ctx, bootTime)
	if err != nil {
		slog.Error("list orphaned pre-applying upgrade jobs failed", "error", err)
		return
	}
	for i := range jobs {
		job := &jobs[i]
		closeErr := fmt.Errorf("升级任务在进入宿主机执行前因 API 服务重启中断（原状态 %s），已自动清理释放任务槽位，可重新发起升级", job.Status)
		if err := orphanStore.MarkFailedIfStatus(ctx, job.ID, job.Status, FailExecutorInterrupted, closeErr); err != nil {
			if !errors.Is(err, ErrInvalidStatus) {
				slog.Error("close orphaned pre-applying upgrade job failed", "id", job.ID, "status", job.Status, "error", err)
			}
			continue
		}
		slog.Warn("orphaned pre-applying upgrade job closed on boot", "id", job.ID, "prev_status", job.Status)
		if s.auditFn != nil {
			_ = s.auditFn(ctx, audits.RecordInput{
				UserID:       job.RequestedBy,
				Module:       "upgrades",
				Action:       "orphan_pre_applying_close",
				ObjectType:   "upgrade",
				ObjectID:     job.ID.String(),
				AfterSummary: closeErr.Error(),
				Result:       audits.ResultSuccess,
				RiskLevel:    audits.RiskHigh,
				RequestID:    job.RequestID,
			})
		}
		backups.NotifyAlert(s.alertFn, "UPGRADE_FAILED", "UPGRADE", "升级任务因服务重启中断",
			"升级任务 "+job.ID.String()+" 在提交宿主机执行器前因 API 重启中断，已标记失败（"+FailureCodeLabel(FailExecutorInterrupted)+"）并释放升级锁")
	}
}

// ReconcileJobResult 按需检查单个升级任务的宿主机执行器结果文件并立即执行后端核验与收敛。
// 供 GET /api/v1/upgrades/{id} 在 API 重启恢复后立即反映最终状态，无需等待后台轮询周期。
func (s *Service) ReconcileJobResult(ctx context.Context, id uuid.UUID) error {
	if s == nil || s.executorDir == "" {
		return nil
	}
	path := filepath.Join(s.executorDir, "results", id.String()+".json")
	result, err := readExecutorResult(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return fmt.Errorf("读取宿主机执行结果失败: %w", err)
	}
	if result.JobID != id.String() {
		return errors.New("宿主机执行器结果任务 ID 不匹配")
	}
	return s.processExecutorResult(ctx, result)
}

// EvaluateJobReadiness 由后端实时核验升级任务是否已真正成功且核心依赖健康就绪。
// 仅当 job.Status == SUCCESS 且数据库/缓存/迁移版本核验全部通过时 Ready 才为 true。
func (s *Service) EvaluateJobReadiness(ctx context.Context, job *Job) ServerUpgradeStatus {
	curVer := s.currentSystemVersion(ctx)
	var healthErr error
	switch {
	case s.verifyFn != nil:
		healthErr = s.verifyFn(ctx)
	case s.db != nil && s.prechecker != nil:
		healthErr = s.verify(ctx)
	}
	status := ServerUpgradeStatus{
		CurrentVersion: curVer,
		HealthOK:       healthErr == nil,
	}
	if healthErr != nil {
		status.HealthDetail = failMsg(healthErr)
	}
	status.Ready = job != nil && job.Status == StatusSuccess && status.HealthOK
	return status
}

func (s *Service) reconcileResults(ctx context.Context) {
	entries, err := os.ReadDir(filepath.Join(s.executorDir, "results"))
	if err != nil {
		return
	}
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || filepath.Ext(name) != ".json" {
			continue
		}
		base := strings.TrimSuffix(name, ".json")
		u, err := uuid.Parse(base)
		if err != nil || !strings.EqualFold(u.String()+".json", name) {
			continue
		}
		result, err := readExecutorResult(filepath.Join(s.executorDir, "results", name))
		if err != nil || !strings.EqualFold(result.JobID, u.String()) {
			continue
		}
		_ = s.processExecutorResult(ctx, result)
	}
}

// reconcileExpiredApplying 兜底终结滞留 APPLYING 任务（NG-REL-02 批次 C 实证 F7）：
// 执行器被中断（无结果文件）且 API 重启后，进程内等待定时器已丢失；以持久化
// executor_deadline 为准，超期任务标记 FAILED/EXECUTOR_TIMEOUT 并留审计与告警。
// 若 progress/<job_id>.json 在最近 5 分钟内有心跳刷新，在 executor_deadline + 15 分钟
// 宽限上限内顺延，避免大镜像加载或宿主机回滚期间误判超时。
func (s *Service) reconcileExpiredApplying(ctx context.Context) {
	if s.stranded == nil {
		return
	}
	now := s.now().UTC()
	jobs, err := s.stranded.ListExpiredApplyingJobs(ctx, now, s.executorWait)
	if err != nil {
		slog.Error("list expired applying upgrade jobs failed", "error", err)
		return
	}
	for i := range jobs {
		job := &jobs[i]
		// 结果文件已落盘的任务交给 reconcileResults 正常处理，不按超时终结。
		if _, err := os.Stat(filepath.Join(s.executorDir, "results", job.ID.String()+".json")); err == nil {
			continue
		}
		// 进度心跳在 5 分钟内活跃且未超过 +15 分钟硬宽限上限时顺延，避免误杀大镜像加载或自动回滚。
		if prog, perr := s.ReadJobProgress(job.ID); perr == nil && prog != nil && !prog.UpdatedAt.IsZero() {
			if now.Sub(prog.UpdatedAt) <= executorProgressFreshWindow {
				var graceCeiling time.Time
				switch {
				case job.ExecutorDeadline != nil:
					graceCeiling = job.ExecutorDeadline.UTC().Add(executorProgressMaxGrace)
				case job.StartedAt != nil:
					graceCeiling = job.StartedAt.UTC().Add(s.executorWait + executorProgressMaxGrace)
				}
				if graceCeiling.IsZero() || now.Before(graceCeiling) {
					slog.Debug("deferring expired applying upgrade job due to active progress heartbeat",
						"id", job.ID, "stage", prog.Stage, "updated_at", prog.UpdatedAt)
					continue
				}
			}
		}
		waitLabel := s.executorWait
		if job.PackageID != nil {
			if pkg, perr := s.getPackage(ctx, *job.PackageID); perr == nil && pkg != nil {
				waitLabel = s.executorWaitForPackage(pkg)
			}
		}
		closeErr := fmt.Errorf("宿主机升级执行器超期（%s）未返回终态结果，任务按中断终结；不自动重跑，请人工核查执行器与镜像/数据状态后处置", waitLabel)
		if err := s.stranded.MarkFailedIfStatus(ctx, job.ID, StatusApplying, FailExecutorTimeout, closeErr); err != nil {
			if !errors.Is(err, ErrInvalidStatus) {
				slog.Error("close stranded applying upgrade job failed", "id", job.ID, "error", err)
			}
			continue
		}
		slog.Warn("stranded applying upgrade job closed", "id", job.ID, "code", FailExecutorTimeout)
		s.markPrimaryNodeTerminal(ctx, job.ID, NodeStatusFailed, FailExecutorTimeout, closeErr.Error())
		s.recordStrandedAudit(ctx, job)
		backups.NotifyAlert(s.alertFn, "UPGRADE_FAILED", "UPGRADE", "升级执行器超时，滞留任务已终结",
			"升级任务 "+job.ID.String()+" 等待宿主机执行器结果超期（含 API 重启前等待），已按中断标记失败（"+FailureCodeLabel(FailExecutorTimeout)+"）；不自动重跑，请人工核查后处置")
	}
}

// recordStrandedAudit 滞留任务终结审计（系统动作，操作人取任务创建人；高危）。
func (s *Service) recordStrandedAudit(ctx context.Context, job *Job) {
	if s.auditFn == nil {
		return
	}
	in := audits.RecordInput{
		UserID:       job.RequestedBy,
		Module:       "upgrades",
		Action:       "executor_timeout_close",
		ObjectType:   "upgrade",
		ObjectID:     job.ID.String(),
		AfterSummary: "宿主机升级执行器超期未返回终态结果，滞留 APPLYING 任务已按中断终结（不自动重跑，可手动核查处置）",
		Result:       audits.ResultSuccess,
		RiskLevel:    audits.RiskHigh,
		RequestID:    job.RequestID,
	}
	if err := s.auditFn(ctx, in); err != nil {
		slog.Error("record stranded upgrade audit failed", "job_id", job.ID, "error", err)
	}
}
