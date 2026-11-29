// precheck.go 升级前检查：事实采集 + 纯函数评估。
package upgrades

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/jiuzhang-waf/server/internal/encryption"
)

// 检查结果
const (
	CheckPass    = "PASS"
	CheckWarning = "WARNING"
	CheckFail    = "FAIL"
)

// 磁盘余量阈值
const (
	diskMinBytes  = 2 << 30 // 2GiB：低于此值 FAIL
	diskWarnBytes = 4 << 30 // 4GiB：低于此值 WARNING

	// update-full 更高磁盘门槛（容器数据目录保留备份与包余量；宿主机保留发布目录与 Docker 镜像余量）。
	fullDataDiskBaseMinBytes  = 8 << 30  // 8GiB
	fullDataDiskBaseWarnBytes = 12 << 30 // 12GiB
	fullDataDiskMinPadBytes   = 4 << 30  // 4GiB
	fullDataDiskWarnPadBytes  = 6 << 30  // 6GiB

	hostReleaseDiskBaseMinBytes = 6 << 30 // 6GiB
	hostReleaseDiskPadBytes     = 2 << 30 // 2GiB
	hostDockerDiskBaseMinBytes  = 8 << 30 // 8GiB
	hostDockerDiskPadBytes      = 4 << 30 // 4GiB
)

// recentBackupWindow 最近全量备份有效窗口（24h）。
const recentBackupWindow = 24 * time.Hour

// CheckItem 单项预检结果（落 upgrade_jobs.precheck JSON 数组）。
type CheckItem struct {
	Name    string `json:"name"`
	Result  string `json:"result"` // PASS / WARNING / FAIL
	Message string `json:"message"`
}

// Facts 预检事实（由采集器填充，评估为纯函数）。
type Facts struct {
	CurrentVersion     string     // 当前系统版本
	PackageVersionFrom string     // 升级包要求的起始版本
	PackageVersionTo   string     // 升级包目标版本
	DiskFreeBytes      int64      // 数据目录所在磁盘剩余字节
	PostgresReachable  bool       // PostgreSQL 可达
	ValkeyReachable    bool       // Valkey 可达
	ActiveTasks        []string   // 进行中的发布/备份/恢复/报告任务描述
	MaxMigration       int        // 本地迁移文件最大版本号；<0 表示读取失败
	TargetSchema       int        // manifest 声明的目标迁移号；0 表示未声明
	MasterKey          bool       // 主密钥已配置
	LastFullBackupAt   *time.Time // 最近一次已验证 FULL 备份完成时间
	CriticalOpenAlerts int        // CRITICAL 且 OPEN 的告警数
	Now                time.Time  // 评估时刻

	// 升级包文件完整性（登记期望 vs 采集实际）
	PackageFileExpectedName string // 登记的文件名
	PackageFileExpectedHash string // 登记的 SHA-256
	PackageFileExpectedSize int64  // 登记的字节数
	PackageFileExists       bool   // 服务端目录中文件存在且可读
	PackageFileActualHash   string // 实际 SHA-256（不存在时为空）
	PackageFileActualSize   int64  // 实际字节数
	PackageArtifactVerified bool   // 固定信任根、签名与归档 manifest 均通过
	PackageArtifactMessage  string // 验证失败原因（供预检审计与诊断使用）

	// 全量编排升级（update-full）专用事实（非 update-full 时保持零值，不影响原有 11 项预检）
	PackageType                string                    // manifest.package_type
	ImageMode                  string                    // manifest.image_mode（full / layer-delta）
	MinVersionFrom             string                    // manifest.min_version_from（可选下界）
	MinExecutorProtocol        int                       // manifest.min_executor_protocol
	MinExecutorVersion         string                    // manifest.min_executor_version
	PackageExpandedBytes       int64                     // manifest.files 解压总大小估算
	ExecutorCapabilities       *HostExecutorCapabilities // 宿主机 capabilities.json 内容
	ExecutorCapabilitiesExists bool                      // capabilities.json 是否存在
	ExecutorCapabilitiesErr    string                    // 读取 capabilities.json 时的错误
	HostctlDirReady            bool                      // 容器侧 hostctl 目录与 .hostctl-secret 检查是否通过
	HostctlDirMessage          string                    // 容器侧 hostctl 目录失败原因
	ClusterMode                string                    // LOCAL / HA_ROLLING
	IsHADeployment             bool                      // 是否检测到活跃 HA 集群配置或同步节点
	HADeploymentDetail         string                    // 检测到的 HA 详情描述
	HADetectErr                string                    // HA 拓扑探测异常（fail-closed）
}

// Evaluate 预检评估（纯函数，单测直接覆盖）。
func Evaluate(f Facts) []CheckItem {
	items := []CheckItem{
		checkVersionMatch(f),
		checkDiskSpace(f),
		checkPostgres(f),
		checkValkey(f),
		checkActiveTasks(f),
		checkMigrationCompat(f),
		checkMasterKey(f),
		checkRecentBackup(f),
		checkCriticalAlerts(f),
		checkPackageFile(f),
		checkPackageArtifact(f),
	}
	if f.PackageType == PackageTypeUpdateFull {
		items = append(items,
			checkExecutorCapability(f),
			checkHostDiskSpace(f),
			checkHostctlReady(f),
			checkHAFullUpgradeUnsupported(f),
		)
	}
	return items
}

// HasFail 是否存在 FAIL 项。
func HasFail(items []CheckItem) bool {
	for _, it := range items {
		if it.Result == CheckFail {
			return true
		}
	}
	return false
}

// checkVersionMatch 当前版本必须与升级包 version_from 一致，且 version_to 更高；
// 全量编排升级（update-full 且非 layer-delta）支持 version_from == "*"（校验 to > cur 及可选 min_version_from）。
func checkVersionMatch(f Facts) CheckItem {
	it := CheckItem{Name: "version_match"}
	to, err := ParseVersion(f.PackageVersionTo)
	if err != nil {
		it.Result, it.Message = CheckFail, "升级包目标版本号无效："+err.Error()
		return it
	}
	cur, err := ParseVersion(f.CurrentVersion)
	if err != nil {
		it.Result, it.Message = CheckFail, "当前系统版本号无效："+err.Error()
		return it
	}
	if f.PackageType == PackageTypeUpdateFull && f.ImageMode != "layer-delta" && strings.TrimSpace(f.PackageVersionFrom) == "*" {
		if to.Compare(cur) <= 0 {
			it.Result = CheckFail
			it.Message = fmt.Sprintf("目标版本 %s 不高于当前版本 %s", to, cur)
			return it
		}
		if minStr := strings.TrimSpace(f.MinVersionFrom); minStr != "" {
			minFrom, merr := ParseVersion(minStr)
			if merr != nil {
				it.Result, it.Message = CheckFail, "升级包最低起始版本号无效："+merr.Error()
				return it
			}
			if cur.Compare(minFrom) < 0 {
				it.Result = CheckFail
				it.Message = fmt.Sprintf("当前版本 %s 低于全量升级包要求的最低起始版本 %s", cur, minFrom)
				return it
			}
		}
		it.Result = CheckPass
		it.Message = fmt.Sprintf("全量升级版本路径 %s -> %s（支持从旧版本直接升级）", cur, to)
		return it
	}
	from, err := ParseVersion(f.PackageVersionFrom)
	if err != nil {
		it.Result, it.Message = CheckFail, "升级包起始版本号无效："+err.Error()
		return it
	}
	if cur.Compare(from) != 0 {
		it.Result = CheckFail
		it.Message = fmt.Sprintf("当前版本 %s 与升级包要求起始版本 %s 不匹配", cur, from)
		return it
	}
	if to.Compare(cur) <= 0 {
		it.Result = CheckFail
		it.Message = fmt.Sprintf("目标版本 %s 不高于当前版本 %s", to, cur)
		return it
	}
	it.Result = CheckPass
	it.Message = fmt.Sprintf("版本路径 %s -> %s", cur, to)
	return it
}

// checkDiskSpace 磁盘剩余检查：常规包 ≥2GiB（2~4GiB 为 WARNING）；
// update-full 全量包按包大小提升门槛：FAIL < max(8GiB, 2*pkgSize+4GiB)，WARN < max(12GiB, 3*pkgSize+6GiB)。
func checkDiskSpace(f Facts) CheckItem {
	it := CheckItem{Name: "disk_space"}
	minNeed := int64(diskMinBytes)
	warnNeed := int64(diskWarnBytes)
	if f.PackageType == PackageTypeUpdateFull {
		pkgSize := f.PackageFileExpectedSize
		if pkgSize < 0 {
			pkgSize = 0
		}
		minNeed = maxInt64(fullDataDiskBaseMinBytes, 2*pkgSize+fullDataDiskMinPadBytes)
		warnNeed = maxInt64(fullDataDiskBaseWarnBytes, 3*pkgSize+fullDataDiskWarnPadBytes)
	}
	switch {
	case f.DiskFreeBytes < 0:
		it.Result, it.Message = CheckFail, "无法获取磁盘剩余空间"
	case f.DiskFreeBytes < minNeed:
		it.Result = CheckFail
		it.Message = fmt.Sprintf("磁盘剩余 %.1fGiB，低于最低要求 %.1fGiB",
			float64(f.DiskFreeBytes)/float64(1<<30), float64(minNeed)/float64(1<<30))
	case f.DiskFreeBytes < warnNeed:
		it.Result = CheckWarning
		it.Message = fmt.Sprintf("磁盘剩余 %.1fGiB，建议保留 %.1fGiB 以上",
			float64(f.DiskFreeBytes)/float64(1<<30), float64(warnNeed)/float64(1<<30))
	default:
		it.Result = CheckPass
		it.Message = fmt.Sprintf("磁盘剩余 %.1fGiB", float64(f.DiskFreeBytes)/float64(1<<30))
	}
	return it
}

func maxInt64(a, b int64) int64 {
	if a > b {
		return a
	}
	return b
}

func checkExecutorCapability(f Facts) CheckItem {
	it := CheckItem{Name: "executor_capability"}
	var readErr error
	if f.ExecutorCapabilitiesErr != "" {
		readErr = errors.New(f.ExecutorCapabilitiesErr)
	}
	if err := validateExecutorCapabilitiesForFull(
		f.ExecutorCapabilities,
		f.ExecutorCapabilitiesExists,
		readErr,
		f.MinExecutorProtocol,
		f.MinExecutorVersion,
	); err != nil {
		it.Result = CheckFail
		it.Message = err.Error()
		return it
	}
	it.Result = CheckPass
	it.Message = fmt.Sprintf("宿主机执行器就绪（版本 %s，协议 v%d，支持 update-full）",
		f.ExecutorCapabilities.ExecutorVersion, f.ExecutorCapabilities.ProtocolVersion)
	return it
}

func checkHostDiskSpace(f Facts) CheckItem {
	it := CheckItem{Name: "host_disk_space"}
	if f.ExecutorCapabilitiesErr != "" {
		it.Result = CheckFail
		it.Message = "无法读取宿主机磁盘空间指标：" + f.ExecutorCapabilitiesErr
		return it
	}
	if !f.ExecutorCapabilitiesExists || f.ExecutorCapabilities == nil {
		it.Result = CheckFail
		it.Message = "宿主机未上报 capabilities.json，无法确认发布目录与 Docker 镜像区磁盘剩余空间"
		return it
	}
	caps := f.ExecutorCapabilities
	if caps.ReleaseDiskFreeBytes < 0 || caps.DockerDiskFreeBytes < 0 {
		it.Result = CheckFail
		it.Message = "宿主机未上报有效的发布目录或 Docker 镜像区磁盘剩余空间"
		return it
	}
	expanded := f.PackageExpandedBytes
	if expanded <= 0 && f.PackageFileExpectedSize > 0 {
		expanded = f.PackageFileExpectedSize
	}
	needRelease := maxInt64(hostReleaseDiskBaseMinBytes, expanded+hostReleaseDiskPadBytes)
	needDocker := maxInt64(hostDockerDiskBaseMinBytes, expanded+hostDockerDiskPadBytes)

	var shortages []string
	if caps.ReleaseDiskFreeBytes < needRelease {
		shortages = append(shortages, fmt.Sprintf("发布目录剩余 %.1fGiB，低于最低要求 %.1fGiB",
			float64(caps.ReleaseDiskFreeBytes)/float64(1<<30), float64(needRelease)/float64(1<<30)))
	}
	if caps.DockerDiskFreeBytes < needDocker {
		shortages = append(shortages, fmt.Sprintf("Docker 镜像区剩余 %.1fGiB，低于最低要求 %.1fGiB",
			float64(caps.DockerDiskFreeBytes)/float64(1<<30), float64(needDocker)/float64(1<<30)))
	}
	if len(shortages) > 0 {
		it.Result = CheckFail
		it.Message = "宿主机磁盘空间不足：" + strings.Join(shortages, "；")
		return it
	}

	now := f.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}
	if caps.UpdatedAt.IsZero() || now.Sub(caps.UpdatedAt) > capabilitiesStaleThreshold {
		it.Result = CheckWarning
		it.Message = fmt.Sprintf("宿主机发布目录剩余 %.1fGiB、Docker 镜像区剩余 %.1fGiB，但能力快照已超过 15 分钟未刷新（执行前宿主机将重新实时核验）",
			float64(caps.ReleaseDiskFreeBytes)/float64(1<<30), float64(caps.DockerDiskFreeBytes)/float64(1<<30))
		return it
	}
	it.Result = CheckPass
	it.Message = fmt.Sprintf("宿主机发布目录剩余 %.1fGiB，Docker 镜像区剩余 %.1fGiB",
		float64(caps.ReleaseDiskFreeBytes)/float64(1<<30), float64(caps.DockerDiskFreeBytes)/float64(1<<30))
	return it
}

func checkHostctlReady(f Facts) CheckItem {
	it := CheckItem{Name: "hostctl_ready"}
	if !f.HostctlDirReady {
		it.Result = CheckFail
		msg := strings.TrimSpace(f.HostctlDirMessage)
		if msg == "" {
			msg = "容器内 hostctl 共享目录未就绪或权限不符合安全要求"
		}
		it.Message = msg
		return it
	}
	if f.ExecutorCapabilitiesErr != "" {
		it.Result = CheckFail
		it.Message = "无法读取宿主机服务单元状态：" + f.ExecutorCapabilitiesErr
		return it
	}
	if !f.ExecutorCapabilitiesExists || f.ExecutorCapabilities == nil {
		it.Result = CheckFail
		it.Message = "宿主机未上报 capabilities.json，无法确认 systemd、upgrade-executor 与 hostctl 单元处于 active 状态"
		return it
	}
	caps := f.ExecutorCapabilities
	var problems []string
	if !caps.SystemdAvailable {
		problems = append(problems, "systemd 不可用")
	}
	if !caps.ExecutorPathActive {
		problems = append(problems, "jiuzhang-upgrade-executor.path 未处于 active")
	}
	if !caps.HostctlPathActive {
		problems = append(problems, "jiuzhang-hostctl.path 未处于 active")
	}
	if len(problems) > 0 {
		it.Result = CheckFail
		it.Message = "宿主机控制与服务单元未就绪：" + strings.Join(problems, "；")
		return it
	}
	it.Result = CheckPass
	it.Message = "容器 hostctl 共享通道与宿主机 systemd / upgrade-executor / hostctl 服务单元均已就绪"
	return it
}

func checkHAFullUpgradeUnsupported(f Facts) CheckItem {
	it := CheckItem{Name: "ha_full_upgrade_unsupported"}
	if strings.EqualFold(strings.TrimSpace(f.ClusterMode), ClusterModeHARolling) {
		it.Result = CheckFail
		it.Message = "一期 Web 全量编排升级暂不支持 HA 集群滚动模式（HA_ROLLING），请在宿主机按先备后主顺序通过命令行执行 update-full"
		return it
	}
	if strings.TrimSpace(f.HADetectErr) != "" {
		it.Result = CheckFail
		it.Message = "无法确认当前实例的 HA 集群部署状态（保守阻断全量升级）：" + truncate(f.HADetectErr, 240)
		return it
	}
	if f.IsHADeployment {
		detail := strings.TrimSpace(f.HADeploymentDetail)
		if detail != "" {
			detail = "（" + detail + "）"
		}
		it.Result = CheckFail
		it.Message = "检测到当前实例处于 HA 集群部署" + detail + "，一期禁止在单机 Web 端执行全量编排升级以免造成主备版本撕裂，请在宿主机按先备后主顺序通过命令行执行 update-full"
		return it
	}
	it.Result = CheckPass
	it.Message = "当前为单节点部署，支持通过 Web 执行全量编排升级"
	return it
}

func checkPostgres(f Facts) CheckItem {
	it := CheckItem{Name: "postgres_reachable"}
	if f.PostgresReachable {
		it.Result, it.Message = CheckPass, "PostgreSQL 连接正常"
	} else {
		it.Result, it.Message = CheckFail, "PostgreSQL 不可达"
	}
	return it
}

func checkValkey(f Facts) CheckItem {
	it := CheckItem{Name: "valkey_reachable"}
	if f.ValkeyReachable {
		it.Result, it.Message = CheckPass, "Valkey 连接正常"
	} else {
		it.Result, it.Message = CheckFail, "Valkey 不可达"
	}
	return it
}

// checkActiveTasks 无进行中的发布/备份/恢复/报告任务。
func checkActiveTasks(f Facts) CheckItem {
	it := CheckItem{Name: "no_active_tasks"}
	if len(f.ActiveTasks) == 0 {
		it.Result, it.Message = CheckPass, "无进行中的发布/备份/恢复/报告任务"
		return it
	}
	it.Result = CheckFail
	msg := "存在进行中的任务：" + strings.Join(f.ActiveTasks, "；")
	it.Message = truncate(msg, 400)
	return it
}

// checkMigrationCompat 仅确认当前镜像中的迁移目录可读。升级包的目标迁移文件随
// 已签名目标 API 镜像交付，不能用当前镜像的最大迁移号限制其目标版本。
func checkMigrationCompat(f Facts) CheckItem {
	it := CheckItem{Name: "migration_compat"}
	if f.MaxMigration < 0 {
		it.Result, it.Message = CheckFail, "无法读取本地迁移文件目录"
		return it
	}
	it.Result = CheckPass
	if f.TargetSchema > 0 {
		it.Message = fmt.Sprintf("目标迁移号 %d；当前镜像迁移最大号 %d，目标镜像启动时执行并校验", f.TargetSchema, f.MaxMigration)
	} else {
		it.Message = fmt.Sprintf("本地迁移文件最大号 %d（升级包未声明目标迁移号）", f.MaxMigration)
	}
	return it
}

func checkMasterKey(f Facts) CheckItem {
	it := CheckItem{Name: "master_key"}
	if f.MasterKey {
		it.Result, it.Message = CheckPass, "主密钥已配置，加密/备份可用"
	} else {
		it.Result, it.Message = CheckFail, "主密钥未配置（JIUZHANG_MASTER_KEY），无法创建加密备份"
	}
	return it
}

// checkRecentBackup 最近 24h 内存在已验证 FULL 备份。
// 缺失/过期为 WARNING（BACKUP 步骤会在升级前创建新备份）。
func checkRecentBackup(f Facts) CheckItem {
	it := CheckItem{Name: "recent_backup"}
	if f.LastFullBackupAt == nil {
		it.Result, it.Message = CheckWarning, "无已验证的全量备份，升级流程将自动创建"
		return it
	}
	age := f.Now.Sub(*f.LastFullBackupAt)
	if age > recentBackupWindow {
		it.Result = CheckWarning
		it.Message = fmt.Sprintf("最近全量备份已过期 %.1f 小时，升级流程将自动创建新备份", age.Hours())
		return it
	}
	it.Result = CheckPass
	it.Message = fmt.Sprintf("最近全量备份 %.1f 小时前完成", age.Hours())
	return it
}

// PrecheckItemLabel 返回预检项的中文名称（供失败原因与诊断摘要使用；CheckItem.Name 仍保持机器码）。
func PrecheckItemLabel(name string) string {
	switch name {
	case "version_match":
		return "版本兼容性检查"
	case "disk_space":
		return "磁盘空间检查"
	case "postgres_reachable":
		return "数据库连接检查"
	case "valkey_reachable":
		return "缓存服务连接检查"
	case "no_active_tasks":
		return "进行中任务检查"
	case "migration_compat":
		return "数据库迁移兼容性检查"
	case "master_key":
		return "主密钥就绪检查"
	case "recent_backup":
		return "近期备份检查"
	case "no_critical_alerts":
		return "严重告警检查"
	case "package_file":
		return "升级包文件检查"
	case "package_artifact":
		return "升级包产物校验"
	case "cluster_sync_configured":
		return "集群同步通道配置检查"
	case "cluster_split_brain":
		return "集群脑裂状态检查"
	case "cluster_standby_nodes":
		return "备节点健康与数量检查"
	case "executor_capability":
		return "宿主机执行器能力检查"
	case "host_disk_space":
		return "宿主机磁盘空间检查"
	case "hostctl_ready":
		return "宿主控制与服务单元检查"
	case "ha_full_upgrade_unsupported":
		return "HA 集群全量升级支持检查"
	default:
		if strings.HasPrefix(name, "cluster_node_") {
			return "备节点升级就绪检查（" + strings.TrimPrefix(name, "cluster_node_") + "）"
		}
		return name
	}
}

func checkCriticalAlerts(f Facts) CheckItem {
	it := CheckItem{Name: "no_critical_alerts"}
	switch {
	case f.CriticalOpenAlerts < 0:
		it.Result = CheckFail
		it.Message = "无法查询系统告警状态，已保守阻断升级，请检查数据库连接与后端服务日志"
	case f.CriticalOpenAlerts == 0:
		it.Result, it.Message = CheckPass, "无未处置的严重告警"
	default:
		it.Result = CheckFail
		it.Message = fmt.Sprintf("存在 %d 条未处置的严重告警，须先由运维管理员处置", f.CriticalOpenAlerts)
	}
	return it
}

// checkPackageFile 升级包文件完整性：服务端目录中文件必须存在，且大小/SHA-256 与登记一致。
func checkPackageFile(f Facts) CheckItem {
	it := CheckItem{Name: "package_file"}
	if !f.PackageFileExists {
		it.Result = CheckFail
		it.Message = fmt.Sprintf("升级包文件 %s 不存在于服务端升级包目录或不可读", f.PackageFileExpectedName)
		return it
	}
	if f.PackageFileActualSize != f.PackageFileExpectedSize {
		it.Result = CheckFail
		it.Message = fmt.Sprintf("升级包文件大小与登记不一致（实际 %d 字节，登记 %d 字节）",
			f.PackageFileActualSize, f.PackageFileExpectedSize)
		return it
	}
	if !strings.EqualFold(f.PackageFileActualHash, f.PackageFileExpectedHash) {
		it.Result = CheckFail
		it.Message = "升级包文件 SHA-256 与登记不一致，文件可能被篡改或损坏"
		return it
	}
	it.Result = CheckPass
	it.Message = fmt.Sprintf("升级包文件完整性校验通过（%s，%.1fMiB）",
		f.PackageFileExpectedName, float64(f.PackageFileExpectedSize)/float64(1<<20))
	return it
}

// checkPackageArtifact 要求升级包不仅摘要匹配，还必须通过固定信任根、
// detached signature 与归档 manifest 的联合验证。
func checkPackageArtifact(f Facts) CheckItem {
	it := CheckItem{Name: "package_artifact"}
	if !f.PackageFileExists {
		it.Result = CheckFail
		it.Message = "升级包文件不存在，无法验证签名与归档内容"
		return it
	}
	if !f.PackageArtifactVerified {
		it.Result = CheckFail
		it.Message = "升级包签名或归档内容验证失败"
		if f.PackageArtifactMessage != "" {
			it.Message += "：" + truncate(f.PackageArtifactMessage, 400)
		}
		return it
	}
	it.Result = CheckPass
	it.Message = "升级包固定信任根、签名与 manifest 内容绑定验证通过"
	return it
}

// ---------- 事实采集 ----------

// migrationFileRe 迁移文件名（取 6 位版本号）。
var migrationFileRe = regexp.MustCompile(`^(\d{6})_[a-z0-9_]+\.up\.sql$`)

// MaxMigrationVersion 读取迁移目录最大版本号；失败返回 -1。
func MaxMigrationVersion(dir string) int {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return -1
	}
	max := 0
	for _, e := range entries {
		m := migrationFileRe.FindStringSubmatch(e.Name())
		if m == nil {
			continue
		}
		if v, err := strconv.Atoi(m[1]); err == nil && v > max {
			max = v
		}
	}
	return max
}

// ManifestTargetSchema 从升级包 manifest 提取目标迁移号（target_schema_version，可缺省）。
func ManifestTargetSchema(manifest json.RawMessage) int {
	if len(manifest) == 0 {
		return 0
	}
	var m struct {
		TargetSchemaVersion int `json:"target_schema_version"`
	}
	if err := json.Unmarshal(manifest, &m); err != nil {
		return 0
	}
	return m.TargetSchemaVersion
}

// DiskFreeBytes 返回路径所在文件系统剩余字节数；失败返回 -1。
func DiskFreeBytes(path string) int64 {
	var st syscall.Statfs_t
	if err := syscall.Statfs(filepath.Clean(path), &st); err != nil {
		return -1
	}
	return int64(st.Bavail) * int64(st.Bsize)
}

// HADetector 探测当前部署是否存在活跃 HA 集群配置或同步对等节点。
// 返回 (isHA, detail, err)；探测失败时调用方按 fail-closed 阻断 update-full。
type HADetector func(ctx context.Context) (bool, string, error)

// inspectHostctlDir 检查容器侧 hostctl 共享目录与可选 .hostctl-secret 的安全边界。
func inspectHostctlDir(dir string) (bool, string) {
	dir = strings.TrimSpace(dir)
	if dir == "" {
		return false, "容器内 hostctl 共享目录未配置（HOSTCTL_DIR）"
	}
	clean := filepath.Clean(dir)
	fi, err := os.Lstat(clean)
	if err != nil {
		return false, fmt.Sprintf("容器内 hostctl 共享目录不可访问：%v", err)
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
		return false, "容器内 hostctl 共享目录必须为非符号链接的真实目录"
	}
	if fi.Mode().Perm()&0o002 != 0 {
		return false, "容器内 hostctl 共享目录不允许全局可写（world-writable）"
	}
	secretPath := filepath.Join(clean, ".hostctl-secret")
	sfi, err := os.Lstat(secretPath)
	if err != nil {
		if os.IsNotExist(err) {
			return true, ""
		}
		return false, fmt.Sprintf("检查 .hostctl-secret 失败：%v", err)
	}
	if sfi.Mode()&os.ModeSymlink != 0 || !sfi.Mode().IsRegular() {
		return false, ".hostctl-secret 必须为常规非符号链接文件"
	}
	b, err := readBoundedRegularFile(secretPath, 4096)
	if err != nil {
		return false, fmt.Sprintf("读取 .hostctl-secret 失败：%v", err)
	}
	token := strings.ToLower(strings.TrimSpace(string(b)))
	if !ValidHash(token) {
		return false, ".hostctl-secret 格式无效（须为 64 位十六进制密钥）"
	}
	return true, ""
}

// Prechecker 预检事实采集器。
type Prechecker struct {
	db            *pgxpool.Pool
	pingValkey    func(ctx context.Context) error
	dataDir       string
	migrationsDir string
	// packagesDir 升级包存储目录；为空时 package_file 检查项按文件缺失处理。
	packagesDir string
	// executorDir 宿主机升级执行器共享目录（读取 capabilities.json）。
	executorDir string
	// hostctlDir 容器侧 hostctl 共享目录（检查目录与 .hostctl-secret 安全性）。
	hostctlDir string
	// haDetector 探测当前实例是否启用了 HA 集群组或同步对等节点。
	haDetector HADetector
	// currentVersion 为空时使用 CurrentVersion 常量；
	// 优先读 system_settings 的 system:current_version。
	currentVersion     string
	artifactVerifier   PackageArtifactVerifier
	useDefaultVerifier bool
}

// NewPrechecker 创建预检器。pingValkey 可为 nil（视为不可达）。
func NewPrechecker(db *pgxpool.Pool, pingValkey func(ctx context.Context) error, dataDir, migrationsDir string) *Prechecker {
	return &Prechecker{
		db:                 db,
		pingValkey:         pingValkey,
		dataDir:            dataDir,
		migrationsDir:      migrationsDir,
		artifactVerifier:   verifyPackageArtifact,
		useDefaultVerifier: true,
	}
}

// SetPackagesDir 注入升级包存储目录（package_file 完整性检查项的数据源）。
func (p *Prechecker) SetPackagesDir(dir string) *Prechecker { p.packagesDir = dir; return p }

// SetExecutorDir 注入宿主机升级执行器共享目录（capabilities.json 数据源）。
func (p *Prechecker) SetExecutorDir(dir string) *Prechecker {
	p.executorDir = filepath.Clean(dir)
	if strings.TrimSpace(dir) == "" {
		p.executorDir = ""
	}
	return p
}

// SetHostctlDir 注入容器侧 hostctl 共享目录（hostctl_ready 检查项的数据源）。
func (p *Prechecker) SetHostctlDir(dir string) *Prechecker {
	p.hostctlDir = filepath.Clean(dir)
	if strings.TrimSpace(dir) == "" {
		p.hostctlDir = ""
	}
	return p
}

// SetHADetector 注入 HA 集群拓扑探测函数（供 Phase 1 update-full fail-closed 检查）。
func (p *Prechecker) SetHADetector(fn HADetector) *Prechecker {
	p.haDetector = fn
	return p
}

// SetArtifactVerifier 为隔离测试注入临时信任根；生产装配保持固定验签器。
func (p *Prechecker) SetArtifactVerifier(verifier PackageArtifactVerifier) *Prechecker {
	p.artifactVerifier = verifier
	p.useDefaultVerifier = false
	return p
}

// VerifyArtifact 在预检或执行提交前复核升级包，防止登记后文件被替换。
func (p *Prechecker) VerifyArtifact(path string, pkg *Package) error {
	if p == nil || p.artifactVerifier == nil {
		return errors.New("升级包验签器未配置")
	}
	return p.artifactVerifier(path, pkg)
}

// Gather 采集预检事实（默认 LOCAL 模式）。单项采集失败不中断，以不利值呈现（由 Evaluate 判 FAIL）。
func (p *Prechecker) Gather(ctx context.Context, pkg *Package) Facts {
	return p.GatherWithMode(ctx, pkg, ClusterModeLocal)
}

// GatherWithMode 按指定集群模式采集预检事实。
func (p *Prechecker) GatherWithMode(ctx context.Context, pkg *Package, clusterMode string) Facts {
	summary := ParseManifestSummary(pkg.Manifest)
	mode := clusterMode
	if strings.TrimSpace(mode) == "" {
		mode = ClusterModeLocal
	}
	f := Facts{
		PackageVersionFrom:      pkg.VersionFrom,
		PackageVersionTo:        pkg.VersionTo,
		Now:                     time.Now().UTC(),
		MaxMigration:            MaxMigrationVersion(p.migrationsDir),
		TargetSchema:            ManifestTargetSchema(pkg.Manifest),
		MasterKey:               encryption.IsConfigured(),
		DiskFreeBytes:           DiskFreeBytes(p.dataDir),
		PackageFileExpectedName: pkg.FileName,
		PackageFileExpectedHash: pkg.FileHash,
		PackageFileExpectedSize: pkg.FileSize,
		PackageType:             summary.PackageType,
		ImageMode:               summary.ImageMode,
		MinVersionFrom:          summary.MinVersionFrom,
		MinExecutorProtocol:     summary.MinExecutorProtocol,
		MinExecutorVersion:      summary.MinExecutorVersion,
		PackageExpandedBytes:    summary.ExpandedBytes,
		ClusterMode:             mode,
	}

	f.CurrentVersion = p.currentSystemVersion(ctx)

	if p.db != nil {
		f.PostgresReachable = p.db.Ping(ctx) == nil
	}
	if p.pingValkey != nil {
		f.ValkeyReachable = p.pingValkey(ctx) == nil
	}

	if p.packagesDir != "" {
		path := filepath.Join(p.packagesDir, filepath.Base(pkg.FileName))
		if p.useDefaultVerifier {
			// 单遍流式扫描并计算文件 SHA-256，避免 700MiB+ update-full 大包重复读盘与解压。
			actualHash, actualSize, scan, err := scanAndHashPackageFile(path)
			if err == nil {
				f.PackageFileExists = true
				f.PackageFileActualHash = actualHash
				f.PackageFileActualSize = actualSize
				if scan != nil && scan.expandedBytes > f.PackageExpandedBytes {
					f.PackageExpandedBytes = scan.expandedBytes
				}
				if strings.EqualFold(actualHash, pkg.FileHash) && actualSize == pkg.FileSize {
					if verr := verifyScannedArtifact(path, actualSize, scan, pkg); verr == nil {
						f.PackageArtifactVerified = true
					} else {
						f.PackageArtifactMessage = verr.Error()
					}
				} else {
					f.PackageArtifactMessage = "升级包摘要或大小与登记不一致"
				}
			} else {
				if actualHash != "" && actualSize >= 0 {
					f.PackageFileExists = true
					f.PackageFileActualHash = actualHash
					f.PackageFileActualSize = actualSize
				} else if hash, size, herr := hashFileStreaming(path); herr == nil {
					f.PackageFileExists = true
					f.PackageFileActualHash = hash
					f.PackageFileActualSize = size
				}
				f.PackageArtifactMessage = err.Error()
			}
		} else {
			if hash, size, err := hashFileStreaming(path); err == nil {
				f.PackageFileExists = true
				f.PackageFileActualHash = hash
				f.PackageFileActualSize = size
				if hash == pkg.FileHash && size == pkg.FileSize {
					if err := p.VerifyArtifact(path, pkg); err == nil {
						f.PackageArtifactVerified = true
					} else {
						f.PackageArtifactMessage = err.Error()
					}
				} else {
					f.PackageArtifactMessage = "升级包摘要或大小与登记不一致"
				}
			} else {
				f.PackageArtifactMessage = err.Error()
			}
		}
	}

	if f.PackageType == PackageTypeUpdateFull {
		caps, exists, capErr := readHostExecutorCapabilities(p.executorDir)
		f.ExecutorCapabilities = caps
		f.ExecutorCapabilitiesExists = exists
		if capErr != nil {
			f.ExecutorCapabilitiesErr = capErr.Error()
		}
		f.HostctlDirReady, f.HostctlDirMessage = inspectHostctlDir(p.hostctlDir)
		if p.haDetector != nil {
			isHA, detail, haErr := p.haDetector(ctx)
			f.IsHADeployment = isHA
			f.HADeploymentDetail = detail
			if haErr != nil {
				f.HADetectErr = haErr.Error()
			}
		}
	}

	if p.db != nil {
		f.ActiveTasks = p.activeTasks(ctx)
		f.LastFullBackupAt = p.lastFullBackup(ctx)
		f.CriticalOpenAlerts = p.criticalOpenAlerts(ctx)
	}
	return f
}

// currentSystemVersion 读 system_settings 的 system:current_version，缺省回退常量；
// 若已通过宿主机完整包升级到更新的 API 二进制，取两者中更高的语义化版本避免陈旧库值阻断后续升级。
func (p *Prechecker) currentSystemVersion(ctx context.Context) string {
	if p.currentVersion != "" {
		return p.currentVersion
	}
	if p.db == nil {
		return CurrentVersion
	}
	var raw []byte
	err := p.db.QueryRow(ctx, `
SELECT setting_value FROM system_settings
WHERE setting_group = 'system' AND setting_key = 'current_version'`).Scan(&raw)
	if err == nil {
		var v string
		if json.Unmarshal(raw, &v) == nil && v != "" {
			return resolveEffectiveSystemVersion(v, CurrentVersion)
		}
	}
	return CurrentVersion
}

func resolveEffectiveSystemVersion(dbVersion, binaryVersion string) string {
	dv, derr := ParseVersion(dbVersion)
	bv, berr := ParseVersion(binaryVersion)
	if derr == nil && berr == nil && bv.Compare(dv) > 0 {
		return binaryVersion
	}
	return dbVersion
}

// activeTasks 汇总进行中的发布/备份/恢复/报告任务。
func (p *Prechecker) activeTasks(ctx context.Context) []string {
	queries := []struct {
		desc  string
		query string
	}{
		{"配置发布任务", `SELECT count(*) FROM gateway_publish_tasks WHERE status NOT IN ('SUCCESS','FAILED','CANCELLED')`},
		{"备份任务", `SELECT count(*) FROM backup_jobs WHERE status IN ('PENDING','RUNNING','VERIFYING')`},
		{"恢复任务", `SELECT count(*) FROM restore_jobs WHERE status NOT IN ('SUCCESS','FAILED','CANCELLED')`},
		{"报告任务", `SELECT count(*) FROM report_jobs WHERE status IN ('PENDING','COLLECTING','AGGREGATING','RENDERING')`},
		{"离线规则包更新任务", `SELECT count(*) FROM waf_rule_pack_jobs WHERE status NOT IN ('SUCCESS','ROLLED_BACK','FAILED')`},
	}
	var out []string
	for _, q := range queries {
		var n int64
		if err := p.db.QueryRow(ctx, q.query).Scan(&n); err != nil {
			out = append(out, q.desc+"状态查询失败")
			continue
		}
		if n > 0 {
			out = append(out, fmt.Sprintf("%d 个%s进行中", n, q.desc))
		}
	}
	return out
}

// lastFullBackup 最近一次已验证 FULL 备份完成时间。
func (p *Prechecker) lastFullBackup(ctx context.Context) *time.Time {
	var t *time.Time
	err := p.db.QueryRow(ctx, `
SELECT max(finished_at) FROM backup_jobs
WHERE backup_type = 'FULL' AND status = 'SUCCESS' AND verified`).Scan(&t)
	if err != nil {
		return nil
	}
	return t
}

// criticalOpenAlerts 未处置 CRITICAL 告警数；查询失败返回 -1（保守阻断升级并与真实告警数区分）。
func (p *Prechecker) criticalOpenAlerts(ctx context.Context) int {
	var n int
	err := p.db.QueryRow(ctx, `
SELECT count(*) FROM system_alerts WHERE severity = 'CRITICAL' AND status = 'OPEN'`).Scan(&n)
	if err != nil {
		// 查询失败返回 -1，保守阻断升级并明确区分数据库查询异常与真实告警数量
		return -1
	}
	return n
}
