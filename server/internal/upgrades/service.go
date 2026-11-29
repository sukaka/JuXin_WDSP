// service.go 升级执行编排：PRECHECK → BACKUP → APPLYING → MIGRATING → VERIFYING，
// 失败自动 ROLLING_BACK（恢复升级前备份）→ ROLLED_BACK。
package upgrades

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"regexp"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/jiuzhang-waf/server/internal/audits"
	"github.com/jiuzhang-waf/server/internal/backups"
	"github.com/jiuzhang-waf/server/internal/restores"
)

// 默认等待参数
const (
	defaultBackupWait  = 30 * time.Minute
	defaultRestoreWait = 60 * time.Minute
	defaultPoll        = 5 * time.Second
	// defaultScheduleTick 定时任务到点检查周期（与 RunResultReconciler 同周期）
	defaultScheduleTick = 3 * time.Second
)

// scheduleStore 定时升级所需的持久化能力（*Store 实现；测试可注入内存实现，
// 同 Handler 的 packageRegistrar/upgradeExecutor 测试替换模式）。
type scheduleStore interface {
	GetPackage(ctx context.Context, id uuid.UUID) (*Package, error)
	GetJob(ctx context.Context, id uuid.UUID) (*Job, error)
	CreateScheduledJobIfNoActive(ctx context.Context, packageID uuid.UUID, requestedBy *uuid.UUID, requestID string, scheduledAt time.Time) (*Job, error)
	ListDueScheduledJobs(ctx context.Context, now time.Time) ([]Job, error)
	PromoteScheduledToPending(ctx context.Context, id uuid.UUID, now time.Time) error
	CancelScheduled(ctx context.Context, id uuid.UUID) error
}

// strandedStore 滞留 APPLYING 任务兜底清扫所需的持久化能力
// （*Store 实现；测试可注入内存实现，同 scheduleStore 模式）。
type strandedStore interface {
	ListExpiredApplyingJobs(ctx context.Context, cutoff time.Time, wait time.Duration) ([]Job, error)
	MarkFailedIfStatus(ctx context.Context, id uuid.UUID, from, code string, err error) error
}

// resultStore 执行器结果处理所需的持久化能力（*Store 实现；测试可注入内存实现）。
type resultStore interface {
	GetJob(ctx context.Context, id uuid.UUID) (*Job, error)
	Transition(ctx context.Context, id uuid.UUID, from, to string) error
	MarkFailed(ctx context.Context, id uuid.UUID, code string, err error) error
	MarkFinished(ctx context.Context, id uuid.UUID, status string) error
}

// Service 升级服务。
type Service struct {
	db            *pgxpool.Pool
	store         *Store
	backupStore   *backups.Store
	restores      *restores.Service
	prechecker    *Prechecker
	migrationsDir string
	alertFn       backups.AlertFunc
	packagesDir   string
	executorDir   string
	resultMu      sync.Mutex

	backupWait  time.Duration
	restoreWait time.Duration
	poll        time.Duration
	// executorWait 等待宿主机执行器终态结果的上限（进程内定时器随 API 退出丢失；
	// 进入 APPLYING 时持久化 executor_deadline = 当前时刻 + executorWait 供重启后兜底清扫）。
	executorWait     time.Duration
	fullExecutorWait time.Duration
	verifyRetryCount int
	verifyRetryDelay time.Duration
	bootTime         time.Time
	orphanSweepOnce  sync.Once
	haDetector       HADetector

	// 定时升级（测试可替换的协作点，生产由 NewService 绑定默认实现）
	schedStore   scheduleStore
	stranded     strandedStore
	resStore     resultStore
	clusterStore clusterRepo
	verifyFn     func(ctx context.Context) error
	rollbackFn   func(ctx context.Context, id uuid.UUID, requestedBy *uuid.UUID) error
	nowFn        func() time.Time
	startRun     func(id uuid.UUID)
	auditFn      func(ctx context.Context, in audits.RecordInput) error
	scheduleTick time.Duration

	// HA 集群滚动升级（Phase 4：先备后主）
	clusterClient     ClusterSyncClient
	localNodeName     string
	standbyVerifyWait time.Duration
	precheckLocalFn   func(ctx context.Context, pkg *Package) []CheckItem
	runBackupFn       func(ctx context.Context, job *Job) error
	runPrimaryFn      func(ctx context.Context, job *Job) error
	startRetryNode    func(fn func())
}

// NewService 创建升级服务。
func NewService(db *pgxpool.Pool, store *Store, backupStore *backups.Store, restoreSvc *restores.Service,
	prechecker *Prechecker, migrationsDir string, alertFn backups.AlertFunc) *Service {
	s := &Service{
		db: db, store: store, backupStore: backupStore, restores: restoreSvc,
		prechecker: prechecker, migrationsDir: migrationsDir, alertFn: alertFn,
		backupWait: defaultBackupWait, restoreWait: defaultRestoreWait, poll: defaultPoll,
		executorWait: defaultExecutorWait, fullExecutorWait: defaultFullExecutorWait,
		verifyRetryCount: defaultVerifyRetryCount, verifyRetryDelay: defaultVerifyRetryDelay,
		bootTime: time.Now().UTC(), standbyVerifyWait: defaultStandbyVerifyWait,
		schedStore: store, stranded: store, resStore: store, clusterStore: store,
		nowFn: time.Now, scheduleTick: defaultScheduleTick,
	}
	s.startRun = func(id uuid.UUID) { go s.run(id) }
	return s
}

func (s *Service) now() time.Time {
	if s != nil && s.nowFn != nil {
		return s.nowFn()
	}
	return time.Now()
}

func (s *Service) executorWaitForPackage(pkg *Package) time.Duration {
	if pkg != nil && IsUpdateFullManifest(pkg.Manifest) {
		if s.fullExecutorWait > 0 {
			return s.fullExecutorWait
		}
		return defaultFullExecutorWait
	}
	if s.executorWait > 0 {
		return s.executorWait
	}
	return defaultExecutorWait
}

func (s *Service) getPackage(ctx context.Context, id uuid.UUID) (*Package, error) {
	if s.store != nil {
		return s.store.GetPackage(ctx, id)
	}
	if s.clusterStore != nil {
		return s.clusterStore.GetPackage(ctx, id)
	}
	if pg, ok := s.resStore.(packageGetter); ok && pg != nil {
		return pg.GetPackage(ctx, id)
	}
	if s.schedStore != nil {
		return s.schedStore.GetPackage(ctx, id)
	}
	return nil, errors.New("升级包存储未配置")
}

// SetFullExecutorWait 覆盖全量编排升级执行器等待上限（测试用）。
func (s *Service) SetFullExecutorWait(d time.Duration) *Service {
	if d > 0 {
		s.fullExecutorWait = d
	}
	return s
}

// SetVerifyRetry 覆盖升级/回滚后健康复核的重试次数与间隔（测试用）。
func (s *Service) SetVerifyRetry(attempts int, delay time.Duration) *Service {
	if attempts > 0 {
		s.verifyRetryCount = attempts
	}
	if delay >= 0 {
		s.verifyRetryDelay = delay
	}
	return s
}

// SetHADetector 注入 HA 集群拓扑探测函数，用于 Phase 1 update-full fail-closed 拦截。
func (s *Service) SetHADetector(fn HADetector) *Service {
	s.haDetector = fn
	return s
}

// checkHAGuardForUpdateFull 在 Phase 1 对 HA 环境下的 update-full 执行/定时创建强制 fail-closed。
func (s *Service) checkHAGuardForUpdateFull(ctx context.Context, pkg *Package, mode string) error {
	if pkg == nil || !IsUpdateFullManifest(pkg.Manifest) {
		return nil
	}
	if mode == ClusterModeHARolling {
		return fmt.Errorf("%w: 一期 Web 全量编排升级暂不支持 HA 集群滚动模式（HA_ROLLING），请在宿主机按先备后主顺序通过命令行执行 update-full", ErrInvalidInput)
	}
	if s.haDetector != nil {
		isHA, detail, err := s.haDetector(ctx)
		if err != nil {
			return fmt.Errorf("%w: 无法确认当前 HA 集群状态，保守阻断全量编排升级：%v", ErrInvalidInput, err)
		}
		if isHA {
			if detail != "" {
				detail = "（" + detail + "）"
			}
			return fmt.Errorf("%w: 检测到活跃 HA 集群部署%s，一期禁止通过单机 Web 执行全量编排升级以防主备版本撕裂，请在宿主机按先备后主顺序通过命令行执行 update-full", ErrInvalidInput, detail)
		}
		return nil
	}
	if s.clusterClient != nil {
		nodes, err := s.clusterClient.ListClusterNodes(ctx)
		if err != nil {
			return fmt.Errorf("%w: 无法查询集群同步节点状态，保守阻断全量编排升级：%v", ErrInvalidInput, err)
		}
		standbys := s.filterEligibleStandbys(nodes)
		if len(standbys) > 0 {
			return fmt.Errorf("%w: 检测到 %d 台活跃 HA 同步备节点，一期禁止通过单机 Web 执行全量编排升级以防主备版本撕裂，请在宿主机按先备后主顺序通过命令行执行 update-full", ErrInvalidInput, len(standbys))
		}
	}
	return nil
}

func (s *Service) resultRepo() resultStore {
	if s.resStore != nil {
		return s.resStore
	}
	if s.store != nil {
		return s.store
	}
	return nil
}

func (s *Service) runVerify(ctx context.Context) error {
	if s.verifyFn != nil {
		return s.verifyFn(ctx)
	}
	return s.verify(ctx)
}

func (s *Service) runRollback(ctx context.Context, id uuid.UUID, requestedBy *uuid.UUID) error {
	if s.rollbackFn != nil {
		return s.rollbackFn(ctx, id, requestedBy)
	}
	return s.rollback(ctx, id, requestedBy)
}

// SetTimeouts 覆盖等待参数（测试用）。
func (s *Service) SetTimeouts(backupWait, restoreWait, poll time.Duration) {
	if backupWait > 0 {
		s.backupWait = backupWait
	}
	if restoreWait > 0 {
		s.restoreWait = restoreWait
	}
	if poll > 0 {
		s.poll = poll
	}
}

// SetScheduleStore 为隔离测试注入内存版定时任务存储；生产装配使用 store。
func (s *Service) SetScheduleStore(ss scheduleStore) *Service {
	s.schedStore = ss
	return s
}

// SetStrandedStore 为隔离测试注入内存版滞留任务存储；生产装配使用 store。
func (s *Service) SetStrandedStore(ss strandedStore) *Service {
	s.stranded = ss
	return s
}

// SetNowFunc 为隔离测试注入时钟；生产默认 time.Now。
func (s *Service) SetNowFunc(fn func() time.Time) *Service {
	s.nowFn = fn
	return s
}

// SetStartRunFunc 为隔离测试替换 promote 后的执行启动入口（默认异步进入正常执行流程）。
func (s *Service) SetStartRunFunc(fn func(id uuid.UUID)) *Service {
	s.startRun = fn
	return s
}

// SetAuditFunc 注入定时执行 promote 的审计记录入口（装配层绑定 audits.Service.Record）。
func (s *Service) SetAuditFunc(fn func(ctx context.Context, in audits.RecordInput) error) *Service {
	s.auditFn = fn
	return s
}

// SetScheduleTick 覆盖定时任务到点检查周期（测试用）。
func (s *Service) SetScheduleTick(d time.Duration) *Service {
	if d > 0 {
		s.scheduleTick = d
	}
	return s
}

// RunPrecheck 对升级包执行升级前检查（默认 LOCAL 模式；HA 滚动升级请调用 RunPrecheckWithMode）。
func (s *Service) RunPrecheck(ctx context.Context, packageID uuid.UUID) ([]CheckItem, error) {
	return s.RunPrecheckWithMode(ctx, packageID, ClusterModeLocal)
}

// Execute 创建升级任务并异步执行（默认 LOCAL 模式；HA 滚动升级请调用 ExecuteWithMode）。
func (s *Service) Execute(ctx context.Context, packageID, requestedBy uuid.UUID, requestID string) (*Job, error) {
	return s.ExecuteWithMode(ctx, packageID, requestedBy, requestID, ClusterModeLocal)
}

// Schedule 创建定时升级任务（SCHEDULED），不立即启动；
// 到点由 RunScheduler promote 为 PENDING 后进入与 Execute 相同的执行流程。
// VERIFIED 校验与活动任务互斥语义同 Execute；scheduledAt 的合法性由上传入口
// ParseScheduledAt 保证，此处仅落库（统一 UTC）。
func (s *Service) Schedule(ctx context.Context, packageID, requestedBy uuid.UUID, requestID string, scheduledAt time.Time) (*Job, error) {
	pkg, err := s.schedStore.GetPackage(ctx, packageID)
	if err != nil {
		return nil, err
	}
	if pkg.Status != PackageVerified {
		return nil, ErrPackageNotVerified
	}
	if err := s.checkHAGuardForUpdateFull(ctx, pkg, ClusterModeLocal); err != nil {
		return nil, err
	}
	return s.schedStore.CreateScheduledJobIfNoActive(ctx, packageID, &requestedBy, requestID, scheduledAt.UTC())
}

// Cancel 取消定时升级任务：仅 SCHEDULED 状态可取消（转为终态 CANCELLED）；
// 已进入 PENDING 及以后的任务返回 ErrInvalidStatus（任务已开始，无法取消）。
func (s *Service) Cancel(ctx context.Context, jobID, requestedBy uuid.UUID) (*Job, error) {
	job, err := s.schedStore.GetJob(ctx, jobID)
	if err != nil {
		return nil, err
	}
	if job.Status != StatusScheduled {
		return nil, fmt.Errorf("%w: 任务已开始，无法取消（当前状态 %s）", ErrInvalidStatus, job.Status)
	}
	if err := s.schedStore.CancelScheduled(ctx, jobID); err != nil {
		return nil, err
	}
	return s.schedStore.GetJob(ctx, jobID)
}

// RunScheduler 周期检查到点的定时升级任务并 promote 进入正常执行流程。
func (s *Service) RunScheduler(ctx context.Context) {
	ticker := time.NewTicker(s.scheduleTick)
	defer ticker.Stop()
	for {
		s.promoteDueScheduled(ctx)
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// promoteDueScheduled 将到点（SCHEDULED && scheduled_at <= now）的任务 promote 为
// PENDING 并启动执行。promote 与取消互为乐观竞争，失败方如实记审计，不静默。
func (s *Service) promoteDueScheduled(ctx context.Context) {
	now := s.nowFn()
	jobs, err := s.schedStore.ListDueScheduledJobs(ctx, now)
	if err != nil {
		slog.Error("list due scheduled upgrade jobs failed", "error", err)
		return
	}
	for i := range jobs {
		job := &jobs[i]
		if err := s.schedStore.PromoteScheduledToPending(ctx, job.ID, now); err != nil {
			slog.Error("promote scheduled upgrade job failed", "id", job.ID, "error", err)
			s.recordScheduleAudit(ctx, job, audits.ResultFailure, err.Error())
			continue
		}
		slog.Info("scheduled upgrade job promoted", "id", job.ID, "scheduled_at", job.ScheduledAt)
		s.recordScheduleAudit(ctx, job, audits.ResultSuccess, "")
		s.startRun(job.ID)
	}
}

// recordScheduleAudit 定时执行 promote 审计（系统动作，操作人取任务创建人；高危）。
func (s *Service) recordScheduleAudit(ctx context.Context, job *Job, result, failReason string) {
	if s.auditFn == nil {
		return
	}
	in := audits.RecordInput{
		UserID:        job.RequestedBy,
		Module:        "upgrades",
		Action:        "scheduled_execute",
		ObjectType:    "upgrade",
		ObjectID:      job.ID.String(),
		AfterSummary:  "到点自动开始定时升级（scheduled_at=" + scheduledAtText(job.ScheduledAt) + "）",
		Result:        result,
		FailureReason: failReason,
		RiskLevel:     audits.RiskHigh,
		RequestID:     job.RequestID,
	}
	if err := s.auditFn(ctx, in); err != nil {
		slog.Error("record scheduled upgrade audit failed", "job_id", job.ID, "error", err)
	}
}

func scheduledAtText(t *time.Time) string {
	if t == nil {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

// run 升级主流程（异步）。任何失败落库并告警，绝不静默。
func (s *Service) run(id uuid.UUID) {
	maxExecWait := s.executorWait
	if s.fullExecutorWait > maxExecWait {
		maxExecWait = s.fullExecutorWait
	}
	if maxExecWait <= 0 {
		maxExecWait = defaultFullExecutorWait
	}
	ctx, cancel := context.WithTimeout(context.Background(), s.backupWait+s.restoreWait+maxExecWait+15*time.Minute)
	defer cancel()
	repo := s.clusterStoreRepo()
	if repo == nil {
		slog.Error("upgrade job store not configured", "id", id)
		return
	}
	fail := func(code string, err error) {
		slog.Error("upgrade job failed", "id", id, "code", code, "error", err)
		if dbErr := repo.MarkFailed(context.Background(), id, code, err); dbErr != nil {
			slog.Error("mark upgrade failed status error", "id", id, "error", dbErr)
		}
		backups.NotifyAlert(s.alertFn, "UPGRADE_FAILED", "UPGRADE", "升级任务失败",
			"升级任务 "+id.String()+" 失败（"+FailureCodeLabel(code)+"）："+failMsg(err))
	}

	job, err := repo.GetJob(ctx, id)
	if err != nil {
		slog.Error("load upgrade job failed", "id", id, "error", err)
		return
	}
	mode := job.ClusterMode
	if mode == "" {
		mode = ClusterModeLocal
	}
	var pkg *Package
	if job.PackageID != nil {
		pkg, _ = repo.GetPackage(ctx, *job.PackageID)
	}
	isUpdateFull := pkg != nil && IsUpdateFullManifest(pkg.Manifest)
	execWait := s.executorWaitForPackage(pkg)

	// ---- PRECHECK ----
	if err := repo.Transition(ctx, id, StatusPending, StatusPrecheck); err != nil {
		fail(FailPrecheck, err)
		return
	}
	items, err := s.RunPrecheckWithMode(ctx, *job.PackageID, mode)
	if err != nil {
		fail(FailPrecheck, err)
		return
	}
	if err := repo.SetPrecheck(ctx, id, items); err != nil {
		fail(FailPrecheck, err)
		return
	}
	if HasFail(items) {
		code := FailPrecheck
		switch {
		case mode == ClusterModeHARolling && hasSplitBrainFailure(items):
			code = FailClusterSplitBrain
		case hasCheckFailure(items, "ha_full_upgrade_unsupported"):
			code = FailHAFullUpgradeUnsupported
		case hasCheckFailure(items, "executor_capability"):
			code = FailExecutorCapabilityMismatch
		case isUpdateFull && (hasCheckFailure(items, "disk_space") || hasCheckFailure(items, "host_disk_space")):
			code = FailDiskSpaceInsufficient
		}
		fail(code, fmt.Errorf("升级前检查未通过：%s", firstFailMessage(items)))
		return
	}

	// ---- BACKUP（升级前必须备份，集群模式仅需在主库执行一次） ----
	if err := repo.Transition(ctx, id, StatusPrecheck, StatusBackup); err != nil {
		fail(FailBackup, err)
		return
	}
	if s.runBackupFn != nil {
		if err := s.runBackupFn(ctx, job); err != nil {
			fail(FailBackup, err)
			return
		}
	} else {
		backupJob, err := s.backupStore.Create(ctx, backups.TypeFull, job.RequestedBy, "upgrade-"+id.String())
		if err != nil {
			fail(FailBackup, err)
			return
		}
		if err := repo.SetBackupJob(ctx, id, backupJob.ID); err != nil {
			fail(FailBackup, err)
			return
		}
		// 同步更新内存中的 BackupJobID，保证后续 submitExecutorJob 能携带 existing_backup_id。
		bid := backupJob.ID
		job.BackupJobID = &bid
		if err := s.waitBackup(ctx, backupJob.ID); err != nil {
			fail(FailBackup, err)
			return
		}
	}

	// 备份成功之后、触碰主节点期间的失败均需自动回滚
	rollbackOnFail := func(stage, code string, stepErr error) {
		slog.Error("upgrade stage failed, rolling back", "id", id, "stage", stage, "error", stepErr)
		if mode == ClusterModeHARolling {
			s.markPrimaryNodeTerminal(context.Background(), id, NodeStatusFailed, code, stepErr.Error())
		}
		if rbErr := s.runRollback(context.Background(), id, job.RequestedBy); rbErr != nil {
			combined := fmt.Errorf("%v；自动回滚失败：%w", stepErr, rbErr)
			slog.Error("upgrade auto rollback failed", "id", id, "error", rbErr)
			if dbErr := repo.MarkFailed(context.Background(), id, FailRollback, combined); dbErr != nil {
				slog.Error("mark upgrade rollback-failed status error", "id", id, "error", dbErr)
			}
			backups.NotifyAlert(s.alertFn, "UPGRADE_ROLLBACK_FAILED", "UPGRADE", "升级失败且自动回滚失败",
				"升级任务 "+id.String()+" 阶段 "+stage+" 失败，自动回滚失败："+failMsg(rbErr))
			return
		}
		if rm, ok := repo.(rolledBackMarker); ok {
			if dbErr := rm.MarkRolledBack(context.Background(), id, code, stepErr); dbErr != nil {
				slog.Error("mark upgrade rolled-back status error", "id", id, "error", dbErr)
			}
		} else if dbErr := repo.MarkFinished(context.Background(), id, StatusRolledBack); dbErr != nil {
			slog.Error("mark upgrade rolled-back status error", "id", id, "error", dbErr)
		}
		backups.NotifyAlert(s.alertFn, "UPGRADE_ROLLED_BACK", "UPGRADE", "升级失败已自动回滚",
			"升级任务 "+id.String()+" 阶段 "+stage+" 失败（"+FailureCodeLabel(code)+"），已恢复升级前备份："+failMsg(stepErr))
	}

	// ---- APPLYING ----
	if err := repo.Transition(ctx, id, StatusBackup, StatusApplying); err != nil {
		if isUpdateFull {
			fail(FailApply, err)
		} else {
			rollbackOnFail(StatusApplying, FailApply, err)
		}
		return
	}
	// 持久化执行器等待截止：进程内等待定时器随 API 重启丢失，
	// 重启后的兜底清扫以此 deadline 终结滞留任务（F7）；update-full 默认 60m。
	if err := repo.SetExecutorDeadline(ctx, id, s.now().UTC().Add(execWait)); err != nil {
		if isUpdateFull {
			fail(FailApply, err)
		} else {
			rollbackOnFail(StatusApplying, FailApply, err)
		}
		return
	}

	// ---- HA_ROLLING 备节点阶段（先备后主；任一备节点失败立即止损，绝不触碰主节点） ----
	if mode == ClusterModeHARolling {
		if _, err := s.runClusterStandbys(ctx, job); err != nil {
			code := FailStandbyUpgrade
			var sfe *standbyFailureError
			if errors.As(err, &sfe) && sfe.code != "" {
				code = sfe.code
			}
			fail(code, err)
			return
		}
		// 备节点全部成功后刷新主节点执行器截止时间，避免备机耗时挤压主机超时窗。
		_ = repo.SetExecutorDeadline(ctx, id, s.now().UTC().Add(execWait))
	}

	// ---- 主节点阶段（LOCAL 单机直接进入；HA_ROLLING 仅在全部备节点 SUCCESS 后进入） ----
	if s.runPrimaryFn != nil {
		if err := s.runPrimaryFn(ctx, job); err != nil {
			rollbackOnFail(StatusApplying, FailApply, err)
			return
		}
		if mode == ClusterModeHARolling {
			s.markPrimaryNodeTerminal(context.Background(), id, NodeStatusSuccess, "", "")
		}
		if err := repo.MarkFinished(context.Background(), id, StatusSuccess); err != nil {
			slog.Error("mark upgrade success status error", "id", id, "error", err)
		}
		return
	}

	if err := s.applyDryRun(*job.PackageID); err != nil {
		if isUpdateFull {
			fail(FailApply, err)
		} else {
			rollbackOnFail(StatusApplying, FailApply, err)
		}
		return
	}
	if err := s.submitExecutorJob(ctx, job); err != nil {
		if isUpdateFull {
			// 尚未写入执行器作业，宿主机未发生任何变更：直接标记失败，严禁触发破坏性 DB 恢复。
			fail(FailApply, err)
		} else {
			rollbackOnFail(StatusApplying, FailApply, err)
		}
		return
	}
	result, err := s.waitExecutorResult(ctx, id, execWait)
	if err != nil {
		if isUpdateFull {
			// update-full 超时或被中断时禁止执行纯 DB 还原，避免与宿主机容器状态撕裂。
			fail(FailExecutorTimeout, err)
		} else {
			rollbackOnFail(StatusApplying, FailApply, err)
		}
		return
	}
	if err := s.processExecutorResult(context.Background(), result); err != nil {
		slog.Error("process upgrade executor result failed", "id", id, "status", result.Status, "error", err)
		// 仅在任务尚未进入终态或回滚态时兜底处置，避免与 processExecutorResult 内已执行的回滚重复。
		if cur, getErr := s.resultRepo().GetJob(context.Background(), id); getErr == nil && !TerminalStatus(cur.Status) && cur.Status != StatusRollingBack {
			if isUpdateFull {
				code := result.ErrorCode
				if code == "" {
					code = FailApply
				}
				fail(code, err)
			} else {
				rollbackOnFail(result.Stage, result.ErrorCode, err)
			}
		}
	}
}

// applyDryRun 迁移 dry-run 校验：迁移文件成对（up/down）且版本序列可读；
// 记录组件目标版本（镜像切换由宿主机升级执行器完成）。
func (s *Service) applyDryRun(packageID uuid.UUID) error {
	pkg, err := s.store.GetPackage(context.Background(), packageID)
	if err != nil {
		return err
	}
	if err := checkMigrationFiles(s.migrationsDir); err != nil {
		return err
	}
	slog.Info("upgrade apply dry-run ok",
		"package", pkg.FileName, "version_to", pkg.VersionTo,
		"note", "即将提交宿主机升级执行器")
	return nil
}

// checkMigrationFiles 校验迁移目录：每个 NNNNNN_name.up.sql 必须有对应 .down.sql。
func checkMigrationFiles(dir string) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return fmt.Errorf("读取数据库迁移目录失败：%w", err)
	}
	ups := map[string]string{}
	downs := map[string]bool{}
	for _, e := range entries {
		m := migrationFileRe.FindStringSubmatch(e.Name())
		if m != nil {
			ups[m[1]] = e.Name()
			continue
		}
		if downRe.MatchString(e.Name()) {
			downs[e.Name()] = true
		}
	}
	if len(ups) == 0 {
		return fmt.Errorf("迁移目录 %s 中未找到迁移文件", dir)
	}
	for v, up := range ups {
		down := up[:len(up)-len(".up.sql")] + ".down.sql"
		if !downs[down] {
			return fmt.Errorf("迁移文件 %s（版本 %s）缺少回滚文件 %s（迁移必须具备回滚能力）", up, v, down)
		}
	}
	return nil
}

// downRe 迁移回滚文件名。
var downRe = regexp.MustCompile(`^\d{6}_[a-z0-9_]+\.down\.sql$`)

// verify 升级后验证：db ping、迁移版本核对（当前版本应为本地最大版本）。
func (s *Service) verify(ctx context.Context) error {
	if err := s.db.Ping(ctx); err != nil {
		return fmt.Errorf("数据库连接检测失败：%w", err)
	}
	if s.prechecker.pingValkey != nil {
		if err := s.prechecker.pingValkey(ctx); err != nil {
			return fmt.Errorf("缓存服务连接检测失败：%w", err)
		}
	}
	cur, err := backups.SchemaVersion(ctx, s.db)
	if err != nil {
		return fmt.Errorf("读取数据库迁移版本失败：%w", err)
	}
	maxLocal := MaxMigrationVersion(s.migrationsDir)
	if cur != maxLocal {
		return fmt.Errorf("迁移版本核对失败：当前 %d，本地文件最大 %d", cur, maxLocal)
	}
	return nil
}

// waitBackup 等待备份任务到达终态（SUCCESS 为准；FAILED/CANCELLED/超时均为失败）。
func (s *Service) waitBackup(ctx context.Context, id uuid.UUID) error {
	deadline := time.Now().Add(s.backupWait)
	for {
		job, err := s.backupStore.GetByID(ctx, id)
		if err != nil {
			return err
		}
		switch job.Status {
		case backups.StatusSuccess:
			if !job.Verified {
				return fmt.Errorf("备份任务 %s 成功但未通过验证", id)
			}
			return nil
		case backups.StatusFailed, backups.StatusCancelled:
			return fmt.Errorf("备份任务 %s 未成功（%s）：%s", id, job.Status, job.FailureMessage)
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("等待备份任务 %s 完成超时", id)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(s.poll):
		}
	}
}

// rollback 使用升级前备份执行恢复（validate → create → 等待 AWAITING_CONFIRM → confirm）。
// 状态先迁移到 ROLLING_BACK，由调用方在成功后 MarkFinished(ROLLED_BACK)。
func (s *Service) rollback(ctx context.Context, id uuid.UUID, requestedBy *uuid.UUID) error {
	job, err := s.store.GetJob(ctx, id)
	if err != nil {
		return err
	}
	if job.BackupJobID == nil {
		return ErrNoBackup
	}
	if err := s.store.Transition(ctx, id, job.Status, StatusRollingBack); err != nil {
		return err
	}
	return s.restoreFromBackup(ctx, *job.BackupJobID, requestedBy)
}

// restoreFromBackup 驱动 restores.Service 完成正式恢复。
func (s *Service) restoreFromBackup(ctx context.Context, backupID uuid.UUID, requestedBy *uuid.UUID) error {
	if s.restores == nil {
		return fmt.Errorf("恢复服务未配置")
	}
	if _, err := s.restores.ValidateBackup(ctx, backupID); err != nil {
		return fmt.Errorf("备份校验失败：%w", err)
	}
	rj, err := s.restores.Create(ctx, backupID, restores.ScopeFull, requestedBy, "upgrade-rollback")
	if err != nil {
		return fmt.Errorf("创建恢复任务失败：%w", err)
	}
	confirmedBy := uuid.Nil
	if requestedBy != nil {
		confirmedBy = *requestedBy
	}
	deadline := time.Now().Add(s.restoreWait)
	for {
		cur, err := s.restoresStoreGet(ctx, rj.ID)
		if err != nil {
			return err
		}
		switch cur {
		case restores.StatusAwaitingConfirm:
			if _, _, err := s.restores.Confirm(ctx, rj.ID, confirmedBy); err != nil {
				return fmt.Errorf("正式恢复失败：%w", err)
			}
			return nil
		case restores.StatusFailed, restores.StatusCancelled:
			return fmt.Errorf("恢复任务 %s 未就绪（%s）", rj.ID, cur)
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("等待恢复任务 %s 就绪超时", rj.ID)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(s.poll):
		}
	}
}

// restoresStoreGet 查询恢复任务状态（通过 restores.Store 所在库）。
func (s *Service) restoresStoreGet(ctx context.Context, id uuid.UUID) (string, error) {
	var status string
	err := s.db.QueryRow(ctx, `SELECT status FROM restore_jobs WHERE id = $1`, id).Scan(&status)
	return status, err
}

// Rollback 显式回滚已完成/失败的升级任务（异步执行恢复）。
// 一期禁止对全量编排升级（update-full）执行纯数据库回滚，防止镜像代码与数据库版本撕裂。
func (s *Service) Rollback(ctx context.Context, jobID, requestedBy uuid.UUID) (*Job, error) {
	repo := s.resultRepo()
	if repo == nil {
		return nil, errors.New("升级任务存储未配置")
	}
	job, err := repo.GetJob(ctx, jobID)
	if err != nil {
		return nil, err
	}
	if job.PackageID != nil {
		if pkg, perr := s.getPackage(ctx, *job.PackageID); perr == nil && pkg != nil && IsUpdateFullManifest(pkg.Manifest) {
			return nil, fmt.Errorf("%w: 全量编排升级（update-full）不支持 Web 端纯数据库回滚，请在宿主机执行 /opt/jiuzhang-wdsp/current/ops/upgrade/rollback.sh --restore-backup", ErrInvalidStatus)
		}
	}
	if job.Status != StatusSuccess && job.Status != StatusFailed {
		return nil, fmt.Errorf("%w: 仅 SUCCESS/FAILED 状态可显式回滚（当前 %s）", ErrInvalidStatus, job.Status)
	}
	if job.BackupJobID == nil {
		return nil, ErrNoBackup
	}
	if s.store == nil {
		return nil, errors.New("升级任务存储未配置")
	}
	if err := s.store.Transition(ctx, jobID, job.Status, StatusRollingBack); err != nil {
		return nil, err
	}
	go func() {
		rctx, cancel := context.WithTimeout(context.Background(), s.restoreWait+10*time.Minute)
		defer cancel()
		if err := s.restoreFromBackup(rctx, *job.BackupJobID, &requestedBy); err != nil {
			slog.Error("upgrade manual rollback failed", "id", jobID, "error", err)
			if dbErr := s.store.MarkFailed(context.Background(), jobID, FailRollback, err); dbErr != nil {
				slog.Error("mark rollback failed status error", "id", jobID, "error", dbErr)
			}
			backups.NotifyAlert(s.alertFn, "UPGRADE_ROLLBACK_FAILED", "UPGRADE", "升级回滚失败",
				"升级任务 "+jobID.String()+" 回滚失败："+failMsg(err))
			return
		}
		if err := s.store.MarkFinished(context.Background(), jobID, StatusRolledBack); err != nil {
			slog.Error("mark rolled-back status error", "id", jobID, "error", err)
		}
		slog.Info("upgrade manual rollback success", "id", jobID)
	}()
	return s.store.GetJob(ctx, jobID)
}

func hasCheckFailure(items []CheckItem, name string) bool {
	for _, it := range items {
		if it.Name == name && it.Result == CheckFail {
			return true
		}
	}
	return false
}

// firstFailMessage 取首个 FAIL 预检项中文描述。
func firstFailMessage(items []CheckItem) string {
	for _, it := range items {
		if it.Result == CheckFail {
			return PrecheckItemLabel(it.Name) + "：" + it.Message
		}
	}
	return ""
}
