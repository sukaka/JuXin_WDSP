// store.go upgrade_packages / upgrade_jobs 仓储。
package upgrades

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Package 升级包登记记录。
type Package struct {
	ID          uuid.UUID       `json:"id"`
	FileName    string          `json:"file_name"`
	VersionFrom string          `json:"version_from"`
	VersionTo   string          `json:"version_to"`
	FileHash    string          `json:"file_hash"`
	FileSize    int64           `json:"file_size"`
	Manifest    json.RawMessage `json:"manifest"`
	PackageType string          `json:"package_type,omitempty"`
	Status      string          `json:"status"`
	UploadedBy  *uuid.UUID      `json:"uploaded_by"`
	UploadedAt  time.Time       `json:"uploaded_at"`
}

// Job 升级任务。
type Job struct {
	ID               uuid.UUID         `json:"id"`
	PackageID        *uuid.UUID        `json:"package_id"`
	PackageType      string            `json:"package_type,omitempty"`
	Status           string            `json:"status"`
	ClusterMode      string            `json:"cluster_mode"`
	Precheck         json.RawMessage   `json:"precheck"`
	BackupJobID      *uuid.UUID        `json:"backup_job_id"`
	RequestedBy      *uuid.UUID        `json:"requested_by"`
	RequestedAt      time.Time         `json:"requested_at"`
	ScheduledAt      *time.Time        `json:"scheduled_at"`
	StartedAt        *time.Time        `json:"started_at"`
	FinishedAt       *time.Time        `json:"finished_at"`
	ExecutorDeadline *time.Time        `json:"-"`
	FailureCode      string            `json:"failure_code"`
	FailureMessage   string            `json:"failure_message"`
	RequestID        string            `json:"request_id"`
	NodeExecutions   []NodeExecution   `json:"node_executions,omitempty"`
	Warnings         []ExecutorWarning `json:"warnings,omitempty"`
}

// NodeExecution 记录 HA 集群滚动升级下逐节点的执行明细（对应迁移 000237 upgrade_node_executions）。
type NodeExecution struct {
	ID           uuid.UUID  `json:"id"`
	JobID        uuid.UUID  `json:"job_id"`
	NodeID       *uuid.UUID `json:"node_id,omitempty"`
	NodeName     string     `json:"node_name"`
	Role         string     `json:"role"`
	Seq          int        `json:"seq"`
	Status       string     `json:"status"`
	FromVersion  string     `json:"from_version"`
	ToVersion    string     `json:"to_version"`
	ErrorCode    string     `json:"error_code"`
	ErrorMessage string     `json:"error_message"`
	StartedAt    *time.Time `json:"started_at"`
	FinishedAt   *time.Time `json:"finished_at"`
	CreatedAt    time.Time  `json:"created_at"`
	UpdatedAt    time.Time  `json:"updated_at"`
}

// Store 升级仓储。
type Store struct {
	db *pgxpool.Pool
}

// NewStore 创建仓储。
func NewStore(db *pgxpool.Pool) *Store {
	return &Store{db: db}
}

// DB 返回连接池（同阶段模块复用）。
func (s *Store) DB() *pgxpool.Pool {
	return s.db
}

// ---------- 升级包 ----------

const packageColumns = `id, file_name, version_from, version_to, file_hash, file_size,
manifest, status, uploaded_by, uploaded_at`

func scanPackage(row pgx.Row) (*Package, error) {
	var p Package
	err := row.Scan(&p.ID, &p.FileName, &p.VersionFrom, &p.VersionTo, &p.FileHash,
		&p.FileSize, &p.Manifest, &p.Status, &p.UploadedBy, &p.UploadedAt)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	p.PackageType = ManifestPackageType(p.Manifest)
	return &p, nil
}

// CreatePackage 登记升级包。
func (s *Store) CreatePackage(ctx context.Context, p *Package) error {
	manifest := p.Manifest
	if len(manifest) == 0 {
		manifest = json.RawMessage(`{}`)
	}
	row := s.db.QueryRow(ctx, `
INSERT INTO upgrade_packages (file_name, version_from, version_to, file_hash, file_size, manifest, status, uploaded_by)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8)
RETURNING `+packageColumns,
		p.FileName, p.VersionFrom, p.VersionTo, p.FileHash, p.FileSize, manifest, p.Status, p.UploadedBy)
	created, err := scanPackage(row)
	if err != nil {
		return err
	}
	*p = *created
	return nil
}

// GetPackage 查询升级包。
func (s *Store) GetPackage(ctx context.Context, id uuid.UUID) (*Package, error) {
	row := s.db.QueryRow(ctx, `SELECT `+packageColumns+` FROM upgrade_packages WHERE id = $1`, id)
	return scanPackage(row)
}

// FindPackageByHash 按文件哈希查询最近已通过验证（VERIFIED）的升级包；不存在返回 ErrNotFound。
func (s *Store) FindPackageByHash(ctx context.Context, hash string) (*Package, error) {
	row := s.db.QueryRow(ctx, `SELECT `+packageColumns+` FROM upgrade_packages
WHERE file_hash = $1 AND status = $2 ORDER BY uploaded_at DESC LIMIT 1`, hash, PackageVerified)
	return scanPackage(row)
}

// ListPackages 分页查询升级包。
func (s *Store) ListPackages(ctx context.Context, status string, page, pageSize int) ([]Package, int64, error) {
	if page <= 0 {
		page = 1
	}
	if pageSize <= 0 || pageSize > 100 {
		pageSize = 20
	}
	where := "1=1"
	args := []interface{}{}
	if status != "" {
		where += " AND status = $1"
		args = append(args, status)
	}
	var total int64
	if err := s.db.QueryRow(ctx, `SELECT count(*) FROM upgrade_packages WHERE `+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	query := `SELECT ` + packageColumns + ` FROM upgrade_packages WHERE ` + where +
		fmt.Sprintf(" ORDER BY uploaded_at DESC LIMIT $%d OFFSET $%d", len(args)+1, len(args)+2)
	rows, err := s.db.Query(ctx, query, append(args, pageSize, (page-1)*pageSize)...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	var out []Package
	for rows.Next() {
		var p Package
		if err := rows.Scan(&p.ID, &p.FileName, &p.VersionFrom, &p.VersionTo, &p.FileHash,
			&p.FileSize, &p.Manifest, &p.Status, &p.UploadedBy, &p.UploadedAt); err != nil {
			return nil, 0, err
		}
		p.PackageType = ManifestPackageType(p.Manifest)
		out = append(out, p)
	}
	return out, total, rows.Err()
}

// GetPackagesByIDs 批量查询升级包（供任务列表高效装配 package_type）。
func (s *Store) GetPackagesByIDs(ctx context.Context, ids []uuid.UUID) (map[uuid.UUID]Package, error) {
	out := make(map[uuid.UUID]Package)
	if len(ids) == 0 {
		return out, nil
	}
	rows, err := s.db.Query(ctx, `SELECT `+packageColumns+` FROM upgrade_packages WHERE id = ANY($1)`, ids)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		p, err := scanPackage(rows)
		if err != nil {
			return nil, err
		}
		out[p.ID] = *p
	}
	return out, rows.Err()
}

// ---------- 升级任务 ----------

const jobColumns = `id, package_id, status, cluster_mode, precheck, backup_job_id, requested_by, requested_at,
scheduled_at, started_at, finished_at, executor_deadline, failure_code, failure_message, request_id`

// upgradeJobLockKey 串行化活动升级任务的检查与创建，避免两个请求同时通过预检。
const upgradeJobLockKey int64 = 0x4a5a574146555047

func scanJob(row pgx.Row) (*Job, error) {
	var j Job
	err := row.Scan(&j.ID, &j.PackageID, &j.Status, &j.ClusterMode, &j.Precheck, &j.BackupJobID,
		&j.RequestedBy, &j.RequestedAt, &j.ScheduledAt, &j.StartedAt, &j.FinishedAt, &j.ExecutorDeadline,
		&j.FailureCode, &j.FailureMessage, &j.RequestID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	if j.ClusterMode == "" {
		j.ClusterMode = ClusterModeLocal
	}
	return &j, nil
}

// CreateJobIfNoActive 在同一事务中检查并创建升级任务（默认 LOCAL 模式）。
func (s *Store) CreateJobIfNoActive(ctx context.Context, packageID uuid.UUID, requestedBy *uuid.UUID, requestID string) (*Job, error) {
	return s.createJobIfNoActive(ctx, packageID, requestedBy, requestID, StatusPending, nil, ClusterModeLocal)
}

// CreateJobWithModeIfNoActive 在同一事务中检查并创建指定集群模式的升级任务。
func (s *Store) CreateJobWithModeIfNoActive(ctx context.Context, packageID uuid.UUID, requestedBy *uuid.UUID, requestID, clusterMode string) (*Job, error) {
	mode, err := NormalizeClusterMode(clusterMode)
	if err != nil {
		return nil, err
	}
	return s.createJobIfNoActive(ctx, packageID, requestedBy, requestID, StatusPending, nil, mode)
}

// CreateScheduledJobIfNoActive 在同一事务中检查并创建定时升级任务（SCHEDULED），
// 到点由调度器 promote 为 PENDING 后进入正常执行流程。
// SCHEDULED 视为活动任务（占用执行槽位，阻止其他任务创建）；CANCELLED 为终态。
func (s *Store) CreateScheduledJobIfNoActive(ctx context.Context, packageID uuid.UUID, requestedBy *uuid.UUID, requestID string, scheduledAt time.Time) (*Job, error) {
	return s.createJobIfNoActive(ctx, packageID, requestedBy, requestID, StatusScheduled, &scheduledAt, ClusterModeLocal)
}

// CreateScheduledJobWithModeIfNoActive 在同一事务中检查并创建指定集群模式的定时升级任务。
func (s *Store) CreateScheduledJobWithModeIfNoActive(ctx context.Context, packageID uuid.UUID, requestedBy *uuid.UUID, requestID string, scheduledAt time.Time, clusterMode string) (*Job, error) {
	mode, err := NormalizeClusterMode(clusterMode)
	if err != nil {
		return nil, err
	}
	return s.createJobIfNoActive(ctx, packageID, requestedBy, requestID, StatusScheduled, &scheduledAt, mode)
}

func (s *Store) createJobIfNoActive(ctx context.Context, packageID uuid.UUID, requestedBy *uuid.UUID, requestID, status string, scheduledAt *time.Time, clusterMode string) (*Job, error) {
	tx, err := s.db.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, upgradeJobLockKey); err != nil {
		return nil, err
	}
	var active bool
	if err := tx.QueryRow(ctx, `
SELECT EXISTS(SELECT 1 FROM upgrade_jobs
WHERE status NOT IN ($1, $2, $3, $4))`, StatusSuccess, StatusFailed, StatusRolledBack, StatusCancelled).Scan(&active); err != nil {
		return nil, err
	}
	if active {
		return nil, ErrActiveUpgrade
	}

	job, err := scanJob(tx.QueryRow(ctx, `
INSERT INTO upgrade_jobs (package_id, status, cluster_mode, scheduled_at, requested_by, request_id)
VALUES ($1, $2, $3, $4, $5, $6)
RETURNING `+jobColumns, packageID, status, clusterMode, scheduledAt, requestedBy, requestID))
	if err != nil {
		return nil, err
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	return job, nil
}

// CreateJob 创建 PENDING 升级任务（默认 LOCAL 模式）。
func (s *Store) CreateJob(ctx context.Context, packageID uuid.UUID, requestedBy *uuid.UUID, requestID string) (*Job, error) {
	row := s.db.QueryRow(ctx, `
INSERT INTO upgrade_jobs (package_id, status, cluster_mode, requested_by, request_id)
VALUES ($1, $2, $3, $4, $5)
RETURNING `+jobColumns, packageID, StatusPending, ClusterModeLocal, requestedBy, requestID)
	return scanJob(row)
}

// GetJob 查询任务。
func (s *Store) GetJob(ctx context.Context, id uuid.UUID) (*Job, error) {
	row := s.db.QueryRow(ctx, `SELECT `+jobColumns+` FROM upgrade_jobs WHERE id = $1`, id)
	return scanJob(row)
}

// ListJobs 分页查询任务。
func (s *Store) ListJobs(ctx context.Context, status string, page, pageSize int) ([]Job, int64, error) {
	if page <= 0 {
		page = 1
	}
	if pageSize <= 0 || pageSize > 100 {
		pageSize = 20
	}
	where := "1=1"
	args := []interface{}{}
	if status != "" {
		where += " AND status = $1"
		args = append(args, status)
	}
	var total int64
	if err := s.db.QueryRow(ctx, `SELECT count(*) FROM upgrade_jobs WHERE `+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	query := `SELECT ` + jobColumns + ` FROM upgrade_jobs WHERE ` + where +
		fmt.Sprintf(" ORDER BY requested_at DESC LIMIT $%d OFFSET $%d", len(args)+1, len(args)+2)
	rows, err := s.db.Query(ctx, query, append(args, pageSize, (page-1)*pageSize)...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	var out []Job
	for rows.Next() {
		j, err := scanJob(rows)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, *j)
	}
	return out, total, rows.Err()
}

// HasActiveJob 是否存在未终结的升级任务。
func (s *Store) HasActiveJob(ctx context.Context) (bool, error) {
	var exists bool
	err := s.db.QueryRow(ctx, `
SELECT EXISTS(SELECT 1 FROM upgrade_jobs
WHERE status NOT IN ($1, $2, $3, $4))`, StatusSuccess, StatusFailed, StatusRolledBack, StatusCancelled).Scan(&exists)
	return exists, err
}

// ListDueScheduledJobs 查询到点（scheduled_at <= now）的定时任务，按计划时间升序。
func (s *Store) ListDueScheduledJobs(ctx context.Context, now time.Time) ([]Job, error) {
	rows, err := s.db.Query(ctx, `SELECT `+jobColumns+` FROM upgrade_jobs
WHERE status = $1 AND scheduled_at IS NOT NULL AND scheduled_at <= $2
ORDER BY scheduled_at`, StatusScheduled, now)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Job
	for rows.Next() {
		j, err := scanJob(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *j)
	}
	return out, rows.Err()
}

// PromoteScheduledToPending 到点 promote：SCHEDULED → PENDING。
// 乐观守卫（状态与到点条件双重复核），与取消竞争时恰好一方成功。
func (s *Store) PromoteScheduledToPending(ctx context.Context, id uuid.UUID, now time.Time) error {
	tag, err := s.db.Exec(ctx, `
UPDATE upgrade_jobs SET status = $2
WHERE id = $1 AND status = $3 AND scheduled_at IS NOT NULL AND scheduled_at <= $4`,
		id, StatusPending, StatusScheduled, now)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return fmt.Errorf("%w: 定时任务不存在、已取消或未到执行时间", ErrInvalidStatus)
	}
	return nil
}

// CancelScheduled 取消定时任务：SCHEDULED → CANCELLED（乐观守卫）。
func (s *Store) CancelScheduled(ctx context.Context, id uuid.UUID) error {
	tag, err := s.db.Exec(ctx, `
UPDATE upgrade_jobs SET status = $2, finished_at = now()
WHERE id = $1 AND status = $3`, id, StatusCancelled, StatusScheduled)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return fmt.Errorf("%w: 任务已开始，无法取消", ErrInvalidStatus)
	}
	return nil
}

// Transition 状态机迁移（乐观校验：仅当当前状态匹配时才更新，防并发乱序）。
func (s *Store) Transition(ctx context.Context, id uuid.UUID, from, to string) error {
	if !CanTransition(from, to) {
		return fmt.Errorf("%w: %s -> %s", ErrInvalidStatus, from, to)
	}
	tag, err := s.db.Exec(ctx, `
UPDATE upgrade_jobs SET status = $3,
  started_at = COALESCE(started_at, CASE WHEN $3::varchar <> 'PENDING' THEN now() END)
WHERE id = $1 AND status = $2`, id, from, to)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return fmt.Errorf("%w: job not in status %s", ErrInvalidStatus, from)
	}
	return nil
}

// SetPrecheck 写入预检结果（JSON 数组）。
func (s *Store) SetPrecheck(ctx context.Context, id uuid.UUID, items []CheckItem) error {
	b, err := json.Marshal(items)
	if err != nil {
		return err
	}
	_, err = s.db.Exec(ctx, `UPDATE upgrade_jobs SET precheck = $2 WHERE id = $1`, id, b)
	return err
}

// SetBackupJob 关联升级前备份任务。
func (s *Store) SetBackupJob(ctx context.Context, id, backupJobID uuid.UUID) error {
	_, err := s.db.Exec(ctx, `UPDATE upgrade_jobs SET backup_job_id = $2 WHERE id = $1`, id, backupJobID)
	return err
}

// MarkFailed 标记失败（原因可查询）。
func (s *Store) MarkFailed(ctx context.Context, id uuid.UUID, code string, err error) error {
	_, dbErr := s.db.Exec(ctx, `
UPDATE upgrade_jobs SET status = $2, failure_code = $3, failure_message = $4, finished_at = now()
WHERE id = $1`, id, StatusFailed, code, failMsg(err))
	return dbErr
}

// MarkRolledBack 标记已回滚终态，并保留导致回滚的失败码与失败说明（供前端展示排障指引）。
func (s *Store) MarkRolledBack(ctx context.Context, id uuid.UUID, code string, err error) error {
	_, dbErr := s.db.Exec(ctx, `
UPDATE upgrade_jobs SET status = $2, failure_code = $3, failure_message = $4, finished_at = now()
WHERE id = $1`, id, StatusRolledBack, code, failMsg(err))
	return dbErr
}

// MarkFinished 标记终态成功/已回滚。
// 仅 SUCCESS 清空失败字段；ROLLED_BACK 保留已有 failure_code/failure_message 便于追溯回滚原因。
func (s *Store) MarkFinished(ctx context.Context, id uuid.UUID, status string) error {
	if status != StatusSuccess && status != StatusRolledBack {
		return fmt.Errorf("%w: %s", ErrInvalidStatus, status)
	}
	if status == StatusSuccess {
		_, err := s.db.Exec(ctx, `
UPDATE upgrade_jobs SET status = $2, finished_at = now(), failure_code = '', failure_message = ''
WHERE id = $1`, id, status)
		return err
	}
	_, err := s.db.Exec(ctx, `
UPDATE upgrade_jobs SET status = $2, finished_at = now()
WHERE id = $1`, id, status)
	return err
}

// SetCurrentVersion 持久化当前系统生效版本到 system_settings（system:current_version）。
// 非 API 组件的精确 from → to 差量升级不会替换 api 二进制，必须落库以保证下一次预检版本连续。
func (s *Store) SetCurrentVersion(ctx context.Context, version string) error {
	if _, err := ParseVersion(version); err != nil {
		return fmt.Errorf("无效的系统版本号: %w", err)
	}
	encoded, err := json.Marshal(version)
	if err != nil {
		return err
	}
	_, err = s.db.Exec(ctx, `
INSERT INTO system_settings (setting_group, setting_key, setting_value, value_type, description)
VALUES ('system', 'current_version', $1::jsonb, 'string', '当前已生效的系统版本号')
ON CONFLICT (setting_group, setting_key)
DO UPDATE SET setting_value = EXCLUDED.setting_value, updated_at = now(), version = system_settings.version + 1`,
		encoded)
	return err
}

// ---------- 执行器等待截止（APPLYING 持久化 deadline，F7 兜底清扫） ----------

// SetExecutorDeadline 持久化执行器等待截止时刻（进入 APPLYING 时写入）。
func (s *Store) SetExecutorDeadline(ctx context.Context, id uuid.UUID, deadline time.Time) error {
	_, err := s.db.Exec(ctx, `UPDATE upgrade_jobs SET executor_deadline = $2 WHERE id = $1`, id, deadline)
	return err
}

// ListExpiredApplyingJobs 查询已超执行器等待截止的 APPLYING 任务：
// executor_deadline 列优先；旧行缺省时退化为 started_at + wait（同等待上限口径）。
func (s *Store) ListExpiredApplyingJobs(ctx context.Context, cutoff time.Time, wait time.Duration) ([]Job, error) {
	rows, err := s.db.Query(ctx, `SELECT `+jobColumns+` FROM upgrade_jobs
WHERE status = $1 AND COALESCE(executor_deadline, started_at + make_interval(secs => $2)) <= $3
ORDER BY requested_at`, StatusApplying, wait.Seconds(), cutoff)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Job
	for rows.Next() {
		j, err := scanJob(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *j)
	}
	return out, rows.Err()
}

// ListOrphanedPreApplyingJobs 查询 API 重启前滞留在 PENDING/PRECHECK/BACKUP 阶段的孤儿任务。
func (s *Store) ListOrphanedPreApplyingJobs(ctx context.Context, before time.Time) ([]Job, error) {
	rows, err := s.db.Query(ctx, `SELECT `+jobColumns+` FROM upgrade_jobs
WHERE status IN ($1, $2, $3) AND requested_at <= $4
ORDER BY requested_at`, StatusPending, StatusPrecheck, StatusBackup, before)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Job
	for rows.Next() {
		j, err := scanJob(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *j)
	}
	return out, rows.Err()
}

// MarkFailedIfStatus 仅当任务仍处于 from 状态时标记失败（乐观守卫，
// 兜底清扫与执行器结果处理并发时恰好一方生效）。
func (s *Store) MarkFailedIfStatus(ctx context.Context, id uuid.UUID, from, code string, err error) error {
	tag, dbErr := s.db.Exec(ctx, `
UPDATE upgrade_jobs SET status = $2, failure_code = $3, failure_message = $4, finished_at = now()
WHERE id = $1 AND status = $5`, id, StatusFailed, code, failMsg(err), from)
	if dbErr != nil {
		return dbErr
	}
	if tag.RowsAffected() == 0 {
		return fmt.Errorf("%w: job not in status %s", ErrInvalidStatus, from)
	}
	return nil
}

// ---------- 逐节点滚动升级执行明细（upgrade_node_executions，迁移 000237） ----------

const nodeExecutionColumns = `id, job_id, node_id, node_name, role, seq, status,
from_version, to_version, error_code, error_message, started_at, finished_at, created_at, updated_at`

func scanNodeExecution(row pgx.Row) (*NodeExecution, error) {
	var e NodeExecution
	err := row.Scan(&e.ID, &e.JobID, &e.NodeID, &e.NodeName, &e.Role, &e.Seq, &e.Status,
		&e.FromVersion, &e.ToVersion, &e.ErrorCode, &e.ErrorMessage, &e.StartedAt,
		&e.FinishedAt, &e.CreatedAt, &e.UpdatedAt)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	return &e, nil
}

// CreateNodeExecutions 在事务内批量写入逐节点执行计划（seq 升序），返回已落库记录（含生成 ID）。
func (s *Store) CreateNodeExecutions(ctx context.Context, execs []NodeExecution) ([]NodeExecution, error) {
	if len(execs) == 0 {
		return []NodeExecution{}, nil
	}
	tx, err := s.db.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	out := make([]NodeExecution, 0, len(execs))
	for _, e := range execs {
		status := e.Status
		if status == "" {
			status = NodeStatusPending
		}
		created, err := scanNodeExecution(tx.QueryRow(ctx, `
INSERT INTO upgrade_node_executions (job_id, node_id, node_name, role, seq, status, from_version, to_version, error_code, error_message)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
RETURNING `+nodeExecutionColumns,
			e.JobID, e.NodeID, e.NodeName, e.Role, e.Seq, status, e.FromVersion, e.ToVersion, e.ErrorCode, e.ErrorMessage))
		if err != nil {
			return nil, err
		}
		out = append(out, *created)
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	return out, nil
}

// ListNodeExecutions 按 seq 升序查询指定升级任务的全部节点执行明细。
func (s *Store) ListNodeExecutions(ctx context.Context, jobID uuid.UUID) ([]NodeExecution, error) {
	rows, err := s.db.Query(ctx, `SELECT `+nodeExecutionColumns+`
FROM upgrade_node_executions WHERE job_id = $1 ORDER BY seq ASC, created_at ASC`, jobID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]NodeExecution, 0)
	for rows.Next() {
		item, err := scanNodeExecution(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *item)
	}
	return out, rows.Err()
}

// ListNodeExecutionsByJobIDs 批量查询多任务的节点执行明细（供任务列表高效装配）。
func (s *Store) ListNodeExecutionsByJobIDs(ctx context.Context, jobIDs []uuid.UUID) (map[uuid.UUID][]NodeExecution, error) {
	out := make(map[uuid.UUID][]NodeExecution)
	if len(jobIDs) == 0 {
		return out, nil
	}
	rows, err := s.db.Query(ctx, `SELECT `+nodeExecutionColumns+`
FROM upgrade_node_executions WHERE job_id = ANY($1) ORDER BY job_id, seq ASC, created_at ASC`, jobIDs)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		item, err := scanNodeExecution(rows)
		if err != nil {
			return nil, err
		}
		out[item.JobID] = append(out[item.JobID], *item)
	}
	return out, rows.Err()
}

// GetNodeExecution 按任务 ID 与节点 ID 查询单节点执行明细。
func (s *Store) GetNodeExecution(ctx context.Context, jobID, nodeID uuid.UUID) (*NodeExecution, error) {
	row := s.db.QueryRow(ctx, `SELECT `+nodeExecutionColumns+`
FROM upgrade_node_executions WHERE job_id = $1 AND node_id = $2 ORDER BY seq ASC LIMIT 1`, jobID, nodeID)
	return scanNodeExecution(row)
}

// UpdateNodeExecutionStatus 更新单节点执行状态与错误信息。
func (s *Store) UpdateNodeExecutionStatus(ctx context.Context, id uuid.UUID, status, errorCode, errorMessage string, setStarted, setFinished bool) error {
	tag, err := s.db.Exec(ctx, `
UPDATE upgrade_node_executions
SET status = $2,
    error_code = $3,
    error_message = $4,
    started_at = CASE WHEN $5 THEN COALESCE(started_at, now()) ELSE started_at END,
    finished_at = CASE WHEN $6 THEN now() ELSE finished_at END,
    updated_at = now()
WHERE id = $1`, id, status, errorCode, truncate(errorMessage, 500), setStarted, setFinished)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// ResetNodeExecutionForRetry 将指定失败/跳过节点重置为新的执行起点（清除旧错误与结束时间）。
func (s *Store) ResetNodeExecutionForRetry(ctx context.Context, id uuid.UUID, initialStatus string) error {
	if initialStatus == "" {
		initialStatus = NodeStatusTransferring
	}
	tag, err := s.db.Exec(ctx, `
UPDATE upgrade_node_executions
SET status = $2,
    error_code = '',
    error_message = '',
    started_at = now(),
    finished_at = NULL,
    updated_at = now()
WHERE id = $1 AND role = $3 AND status IN ($4, $5)`,
		id, initialStatus, NodeRoleStandby, NodeStatusFailed, NodeStatusSkipped)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return fmt.Errorf("%w: 仅 FAILED 或 SKIPPED 状态的备节点支持重试", ErrInvalidStatus)
	}
	return nil
}

// MarkPrimaryNodeExecution 将任务关联的 PRIMARY 节点记录同步为终态（供宿主机结果处理与重启后对账使用）。
func (s *Store) MarkPrimaryNodeExecution(ctx context.Context, jobID uuid.UUID, status, errorCode, errorMessage string) error {
	_, err := s.db.Exec(ctx, `
UPDATE upgrade_node_executions
SET status = $2,
    error_code = $3,
    error_message = $4,
    started_at = COALESCE(started_at, now()),
    finished_at = CASE WHEN $2 IN ($5, $6, $7) THEN now() ELSE finished_at END,
    updated_at = now()
WHERE job_id = $1 AND role = $8`,
		jobID, status, errorCode, truncate(errorMessage, 500),
		NodeStatusSuccess, NodeStatusFailed, NodeStatusSkipped, NodeRolePrimary)
	return err
}
