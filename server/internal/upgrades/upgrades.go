// Package upgrades 提供系统升级能力：升级包登记/校验、升级前检查、升级执行与回滚。
//
// 安全约束（AGENTS.md）：
//   - 升级前必须备份（BACKUP 步骤创建 FULL 加密备份并等待验证成功）；
//   - 数据库迁移必须具备回滚能力（任一 APPLYING/MIGRATING/VERIFYING 失败自动回滚）；
//   - 失败必须可查询原因（failure_code/failure_message）并产生系统告警；
//   - 不静默吞错。
package upgrades

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// 升级包类型（manifest.json package_type）
const (
	PackageTypeRuntimePatch = "runtime-patch"
	PackageTypeUpgrade      = "upgrade"
	PackageTypeUpdateFull   = "update-full"
)

// 升级任务状态机
const (
	StatusScheduled   = "SCHEDULED"
	StatusPending     = "PENDING"
	StatusPrecheck    = "PRECHECK"
	StatusBackup      = "BACKUP"
	StatusApplying    = "APPLYING"
	StatusMigrating   = "MIGRATING"
	StatusVerifying   = "VERIFYING"
	StatusSuccess     = "SUCCESS"
	StatusFailed      = "FAILED"
	StatusRollingBack = "ROLLING_BACK"
	StatusRolledBack  = "ROLLED_BACK"
	StatusCancelled   = "CANCELLED"
)

// 升级包状态
const (
	PackageRegistered = "REGISTERED"
	PackageVerified   = "VERIFIED"
	PackageRejected   = "REJECTED"
)

// 失败码
const (
	FailPrecheck = "PRECHECK_FAILED"
	FailBackup   = "BACKUP_FAILED"
	FailApply    = "APPLY_FAILED"
	FailMigrate  = "MIGRATE_FAILED"
	FailVerify   = "VERIFY_FAILED"
	FailRollback = "ROLLBACK_FAILED"
	// FailExecutorTimeout 宿主机执行器超期未返回终态结果（含 API 重启前等待时长），
	// 滞留 APPLYING 任务由兜底清扫按中断终结（不自动重跑、不假装成功）。
	FailExecutorTimeout = "EXECUTOR_TIMEOUT"
	// FailStandbyUpgrade HA 集群滚动升级中备节点升级失败，已立即中止且未触碰主节点。
	FailStandbyUpgrade = "STANDBY_UPGRADE_FAILED"
	// FailClusterSplitBrain 检测到未处置的主备脑裂告警（HA_SPLIT_BRAIN），拒绝启动滚动升级。
	FailClusterSplitBrain = "CLUSTER_SPLIT_BRAIN"

	// 全量编排升级（update-full）新增规范失败与告警码（前后端及宿主机执行器逐字对齐）。
	FailExecutorCapabilityMismatch = "EXECUTOR_CAPABILITY_MISMATCH"
	FailHAFullUpgradeUnsupported   = "HA_FULL_UPGRADE_UNSUPPORTED"
	FailDiskSpaceInsufficient      = "DISK_SPACE_INSUFFICIENT"
	FailUnpackFailed               = "UNPACK_FAILED"
	FailBackupVerifyFailed         = "BACKUP_VERIFY_FAILED"
	FailVolumeMigrationFailed      = "VOLUME_MIGRATION_FAILED"
	FailComposeRecreateFailed      = "COMPOSE_RECREATE_FAILED"
	FailHostctlInstallFailed       = "HOSTCTL_INSTALL_FAILED"
	FailReleaseSwitchFailed        = "RELEASE_SWITCH_FAILED"
	FailExecutorInterrupted        = "EXECUTOR_INTERRUPTED"
	WarnExecutorSelfUpdate         = "EXECUTOR_SELF_UPDATE_WARNING"
)

// FailureCodeLabel 返回升级失败码的中文说明（供告警文案与诊断展示使用；API 枚举仍保持规范失败码）。
func FailureCodeLabel(code string) string {
	switch strings.ToUpper(strings.TrimSpace(code)) {
	case FailPrecheck:
		return "升级前检查未通过"
	case FailBackup:
		return "升级前备份失败"
	case FailApply:
		return "镜像切换或组件更新失败"
	case FailMigrate:
		return "数据库结构迁移失败"
	case FailVerify:
		return "升级后健康校验失败"
	case FailRollback:
		return "自动回滚失败"
	case FailExecutorTimeout:
		return "宿主机升级执行器超时"
	case FailStandbyUpgrade:
		return "备节点升级失败"
	case FailClusterSplitBrain:
		return "检测到主备双主脑裂"
	case FailExecutorCapabilityMismatch:
		return "宿主机执行器版本不支持全量编排升级"
	case FailHAFullUpgradeUnsupported:
		return "HA 集群暂不支持 Web 全量编排升级"
	case FailDiskSpaceInsufficient:
		return "磁盘可用空间不足"
	case FailUnpackFailed:
		return "全量升级包验签或解包失败"
	case FailBackupVerifyFailed:
		return "宿主机备份复核失败"
	case FailVolumeMigrationFailed:
		return "持久化卷与权限迁移失败"
	case FailComposeRecreateFailed:
		return "Compose 编排重建或镜像加载失败"
	case FailHostctlInstallFailed:
		return "宿主控制组件更新失败"
	case FailReleaseSwitchFailed:
		return "发布版本目录切换失败"
	case FailExecutorInterrupted:
		return "宿主机升级执行异常中断"
	case WarnExecutorSelfUpdate:
		return "宿主机执行器自更新未完成（业务升级已成功）"
	case "EXECUTOR_FAILED":
		return "宿主机执行器执行失败"
	case "IMAGE_VERIFY_FAILED":
		return "镜像校验失败"
	default:
		if strings.TrimSpace(code) == "" {
			return "未知失败"
		}
		return code
	}
}

// ManifestSummary 从升级包 manifest JSONB 提取的跨层共享元数据摘要（零 DB 迁移）。
type ManifestSummary struct {
	PackageType         string   `json:"package_type,omitempty"`
	Edition             string   `json:"edition,omitempty"`
	DeliveryMode        string   `json:"delivery_mode,omitempty"`
	ImageMode           string   `json:"image_mode,omitempty"`
	Version             string   `json:"version,omitempty"`
	VersionFrom         string   `json:"version_from,omitempty"`
	VersionTo           string   `json:"version_to,omitempty"`
	MinVersionFrom      string   `json:"min_version_from,omitempty"`
	TargetSchemaVersion int      `json:"target_schema_version,omitempty"`
	MinExecutorProtocol int      `json:"min_executor_protocol,omitempty"`
	MinExecutorVersion  string   `json:"min_executor_version,omitempty"`
	ComposeChanges      []string `json:"compose_changes,omitempty"`
	HostComponents      []string `json:"host_components,omitempty"`
	ExpandedBytes       int64    `json:"expanded_bytes,omitempty"`
}

// ManifestPackageType 返回 manifest 声明的规范化 package_type（小写去空白；缺失/非法 JSON 返回空串）。
func ManifestPackageType(raw json.RawMessage) string {
	return ParseManifestSummary(raw).PackageType
}

// IsUpdateFullManifest 判断升级包 manifest 是否为全量编排升级包（package_type == "update-full"）。
func IsUpdateFullManifest(raw json.RawMessage) bool {
	return ManifestPackageType(raw) == PackageTypeUpdateFull
}

// ParseManifestSummary 从已持久化或原始 manifest JSON 中提取类型、版本约束、执行器门槛及解压总大小。
func ParseManifestSummary(raw json.RawMessage) ManifestSummary {
	if len(raw) == 0 {
		return ManifestSummary{}
	}
	var m struct {
		PackageType         string         `json:"package_type"`
		Edition             string         `json:"edition"`
		DeliveryMode        string         `json:"delivery_mode"`
		ImageMode           string         `json:"image_mode"`
		Version             string         `json:"version"`
		VersionFrom         string         `json:"version_from"`
		VersionTo           string         `json:"version_to"`
		MinVersionFrom      string         `json:"min_version_from"`
		TargetSchemaVersion int            `json:"target_schema_version"`
		MinExecutorProtocol int            `json:"min_executor_protocol"`
		MinExecutorVersion  string         `json:"min_executor_version"`
		ComposeChanges      []string       `json:"compose_changes"`
		HostComponents      []string       `json:"host_components"`
		Files               []manifestFile `json:"files"`
	}
	if err := json.Unmarshal(raw, &m); err != nil {
		return ManifestSummary{}
	}
	var expanded int64
	for _, f := range m.Files {
		if f.Size > 0 {
			expanded += f.Size
		}
	}
	return ManifestSummary{
		PackageType:         strings.ToLower(strings.TrimSpace(m.PackageType)),
		Edition:             strings.ToLower(strings.TrimSpace(m.Edition)),
		DeliveryMode:        strings.ToLower(strings.TrimSpace(m.DeliveryMode)),
		ImageMode:           strings.ToLower(strings.TrimSpace(m.ImageMode)),
		Version:             strings.TrimSpace(m.Version),
		VersionFrom:         strings.TrimSpace(m.VersionFrom),
		VersionTo:           strings.TrimSpace(m.VersionTo),
		MinVersionFrom:      strings.TrimSpace(m.MinVersionFrom),
		TargetSchemaVersion: m.TargetSchemaVersion,
		MinExecutorProtocol: m.MinExecutorProtocol,
		MinExecutorVersion:  strings.TrimSpace(m.MinExecutorVersion),
		ComposeChanges:      m.ComposeChanges,
		HostComponents:      m.HostComponents,
		ExpandedBytes:       expanded,
	}
}

// 集群升级模式（与迁移 000237 upgrade_jobs.cluster_mode 列一致）。
const (
	ClusterModeLocal     = "LOCAL"
	ClusterModeHARolling = "HA_ROLLING"
)

// 逐节点执行角色与状态（与迁移 000237 upgrade_node_executions 列一致）。
const (
	NodeRoleStandby = "STANDBY"
	NodeRolePrimary = "PRIMARY"

	NodeStatusPending      = "PENDING"
	NodeStatusTransferring = "TRANSFERRING"
	NodeStatusApplying     = "APPLYING"
	NodeStatusVerifying    = "VERIFYING"
	NodeStatusSuccess      = "SUCCESS"
	NodeStatusFailed       = "FAILED"
	NodeStatusSkipped      = "SKIPPED"
)

// CurrentVersion 当前系统版本（未在 system_settings 配置 system:current_version 时的兜底值）。
const CurrentVersion = "1.24.0"

// 错误
var (
	ErrNotFound                 = errors.New("upgrade resource not found")
	ErrInvalidInput             = errors.New("invalid upgrade input")
	ErrInvalidStatus            = errors.New("invalid upgrade status for this operation")
	ErrActiveUpgrade            = errors.New("another upgrade job is active")
	ErrPackageNotVerified       = errors.New("upgrade package is not verified")
	ErrNoBackup                 = errors.New("upgrade job has no backup to roll back to")
	ErrClusterSplitBrain        = errors.New("cluster split-brain detected")
	ErrClusterSyncNotConfigured = errors.New("cluster sync client is not configured")
)

// NormalizeClusterMode 规范化集群升级模式；空串默认 LOCAL，非法值返回 ErrInvalidInput。
func NormalizeClusterMode(mode string) (string, error) {
	m := strings.ToUpper(strings.TrimSpace(mode))
	if m == "" {
		return ClusterModeLocal, nil
	}
	if m == ClusterModeLocal || m == ClusterModeHARolling {
		return m, nil
	}
	return "", fmt.Errorf("%w: 无效的集群升级模式 %q（仅支持 LOCAL 或 HA_ROLLING）", ErrInvalidInput, mode)
}

// transitions 合法状态迁移（状态机白名单）。
var transitions = map[string][]string{
	StatusScheduled:   {StatusPending, StatusCancelled},
	StatusPending:     {StatusPrecheck},
	StatusPrecheck:    {StatusBackup, StatusFailed},
	StatusBackup:      {StatusApplying, StatusFailed},
	StatusApplying:    {StatusMigrating, StatusRollingBack},
	StatusMigrating:   {StatusVerifying, StatusRollingBack},
	StatusVerifying:   {StatusSuccess, StatusRollingBack},
	StatusRollingBack: {StatusRolledBack, StatusFailed},
	StatusSuccess:     {StatusRollingBack},
	StatusFailed:      {StatusRollingBack},
}

// ValidStatus 校验任务状态合法。
func ValidStatus(s string) bool {
	_, ok := transitions[s]
	return ok || s == StatusRolledBack || s == StatusCancelled
}

// CanTransition 判断 from → to 是否为合法状态迁移。
func CanTransition(from, to string) bool {
	for _, t := range transitions[from] {
		if t == to {
			return true
		}
	}
	return false
}

// TerminalStatus 判断是否为终态（不再流转）。
func TerminalStatus(s string) bool {
	return s == StatusSuccess || s == StatusFailed || s == StatusRolledBack || s == StatusCancelled
}

// 定时执行时间窗边界：太近无法保证调度及时性，太远不利于变更管控。
const (
	MinScheduleLead    = 2 * time.Minute
	MaxScheduleHorizon = 90 * 24 * time.Hour
)

// ParseScheduledAt 解析并校验定时执行时间：RFC3339 且必须带时区偏移；
// 早于 now+MinScheduleLead（太近）或晚于 now+MaxScheduleHorizon（太远）一律拒绝。
// 边界值（恰好 now+2 分钟 / 恰好 now+90 天）视为合法。
func ParseScheduledAt(text string, now time.Time) (time.Time, error) {
	t, err := time.Parse(time.RFC3339, strings.TrimSpace(text))
	if err != nil {
		return time.Time{}, fmt.Errorf("%w: 定时时间格式无效（须为 RFC3339 且带时区，如 2026-09-14T20:00:00+08:00）", ErrInvalidInput)
	}
	if t.Before(now.Add(MinScheduleLead)) {
		return time.Time{}, fmt.Errorf("%w: 定时时间距离现在不足 2 分钟，请设置更晚的时间", ErrInvalidInput)
	}
	if t.After(now.Add(MaxScheduleHorizon)) {
		return time.Time{}, fmt.Errorf("%w: 定时时间超过 90 天上限，请设置更近的时间", ErrInvalidInput)
	}
	return t.UTC(), nil
}

// versionRe 简版语义化版本号：v?MAJOR.MINOR.PATCH（可带 -prerelease 后缀，比较时忽略）。
var versionRe = regexp.MustCompile(`^v?(\d+)\.(\d+)\.(\d+)(-[0-9A-Za-z.-]+)?$`)

// Version 简版语义化版本号。
type Version struct {
	Major int
	Minor int
	Patch int
}

// ParseVersion 解析版本号（接受 "2.0.0" 或 "v2.0.0"）。
func ParseVersion(s string) (Version, error) {
	m := versionRe.FindStringSubmatch(strings.TrimSpace(s))
	if m == nil {
		return Version{}, fmt.Errorf("%w: 无效版本号 %q（须为 MAJOR.MINOR.PATCH）", ErrInvalidInput, s)
	}
	major, _ := strconv.Atoi(m[1])
	minor, _ := strconv.Atoi(m[2])
	patch, _ := strconv.Atoi(m[3])
	return Version{Major: major, Minor: minor, Patch: patch}, nil
}

// Compare 比较版本：-1 小于 / 0 等于 / 1 大于。
func (v Version) Compare(o Version) int {
	switch {
	case v.Major != o.Major:
		return cmpInt(v.Major, o.Major)
	case v.Minor != o.Minor:
		return cmpInt(v.Minor, o.Minor)
	default:
		return cmpInt(v.Patch, o.Patch)
	}
}

// String 返回规范化版本字符串。
func (v Version) String() string {
	return fmt.Sprintf("%d.%d.%d", v.Major, v.Minor, v.Patch)
}

func cmpInt(a, b int) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	default:
		return 0
	}
}

// hashRe 升级包哈希：64 位小写十六进制（sha256）。
var hashRe = regexp.MustCompile(`^[0-9a-f]{64}$`)

// ValidHash 校验 sha256 哈希格式。
func ValidHash(h string) bool {
	return hashRe.MatchString(h)
}

// ValidPackageStatus 校验升级包状态。
func ValidPackageStatus(s string) bool {
	return s == PackageRegistered || s == PackageVerified || s == PackageRejected
}

// truncate 截断错误信息，适配 failure_message VARCHAR(500)。
func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

// failMsg 规范化失败信息。
func failMsg(err error) string {
	return truncate(fmt.Sprintf("%v", err), 500)
}
