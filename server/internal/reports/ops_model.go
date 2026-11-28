package reports

import (
	"fmt"
	"strings"
	"time"
)

// 面向安全运维与 SOC 团队的数据模型与行动清单（OPS 视角）。

// AccessControlExt 扩展访问控制事件汇总（同表 GROUP BY event_type 一次采集，覆盖 WDSP 全栈防护）。
type AccessControlExt struct {
	URLAllowHits      int64 `json:"url_allow_hits"`
	L7RuleHits        int64 `json:"l7_rule_hits"`
	BotOffered        int64 `json:"bot_offered"`
	BotVerified       int64 `json:"bot_verified"`
	BotBlocked        int64 `json:"bot_blocked"`
	RiskBlocked       int64 `json:"risk_blocked"`
	RiskRateLimited   int64 `json:"risk_rate_limited"`
	RiskChallenged    int64 `json:"risk_challenged"`
	IdentityBlocked   int64 `json:"identity_blocked"`
	JWTBlocked        int64 `json:"jwt_blocked"`
}

// OpsAlertItem 未闭环或高危系统告警摘要条目。
type OpsAlertItem struct {
	AlertType       string    `json:"alert_type"`
	Severity        string    `json:"severity"`
	Component       string    `json:"component"`
	Title           string    `json:"title"`
	Status          string    `json:"status"`
	OccurrenceCount int       `json:"occurrence_count"`
	LastSeenAt      time.Time `json:"last_seen_at"`
}

// OpsAlertSummary 系统告警运行统计（system_alerts）。
type OpsAlertSummary struct {
	NewInRange      int64          `json:"new_in_range"`
	ResolvedInRange int64          `json:"resolved_in_range"`
	OpenTotal       int64          `json:"open_total"`
	OpenCritical    int64          `json:"open_critical"`
	OpenHigh        int64          `json:"open_high"`
	OpenMedium      int64          `json:"open_medium"`
	OpenList        []OpsAlertItem `json:"open_list"`
}

// OpsBackupSummary 系统灾备运行状态（backup_jobs）。
type OpsBackupSummary struct {
	Checked         bool       `json:"checked"`
	LatestSuccessAt *time.Time `json:"latest_success_at"`
	LatestType      string     `json:"latest_type"`
	LatestVerified  bool       `json:"latest_verified"`
	FailedInRange   int64      `json:"failed_in_range"`
}

// OpsRulePackInfo 当前生效离线规则包状态（waf_rule_packs）。
type OpsRulePackInfo struct {
	Version    string     `json:"version"`
	CRSVersion string     `json:"crs_version"`
	AppliedAt  *time.Time `json:"applied_at"`
}

// OpsRuleTuning 高频命中规则 + 运维调优与误报排查建议。
type OpsRuleTuning struct {
	RuleID       int    `json:"rule_id"`
	RuleName     string `json:"rule_name"`
	Hits         int64  `json:"hits"`
	Summary      string `json:"summary"`
	TuningAdvice string `json:"tuning_advice"`
}

// OpsActionPlan 分级运维行动清单（紧急处置 / 策略调优 / 例行巡检）。
type OpsActionPlan struct {
	Urgent  []string `json:"urgent"`
	Tuning  []string `json:"tuning"`
	Routine []string `json:"routine"`
}

// OpsReportExt 运维运营版扩展数据（OPS 与 EXEC 共用底座，按需填充）。
type OpsReportExt struct {
	Alerts          OpsAlertSummary `json:"alerts"`
	Backup          OpsBackupSummary `json:"backup"`
	RulePack        OpsRulePackInfo `json:"rule_pack"`
	ObserveModeApps []AppInfo       `json:"observe_mode_apps"`
	RuleTunings     []OpsRuleTuning `json:"rule_tunings"`
	Actions         OpsActionPlan   `json:"actions"`
}

// BuildOpsActionPlan 确定性生成安全运维三档行动清单。
func BuildOpsActionPlan(d *ReportData) OpsActionPlan {
	var plan OpsActionPlan
	spec := GetIndustrySpec(d.IndustryProfile)

	// 1. 紧急处置（影响业务可用性或直接穿透风险）
	for _, u := range d.Upstreams {
		if u.Status == "DOWN" || u.Status == "DEGRADED" {
			plan.Urgent = append(plan.Urgent, fmt.Sprintf("源站 %s（%s）当前状态为「%s」，请立即排查源站存活、网络连通与健康检查配置。",
				u.Name, u.Address, UpstreamStatusName(u.Status)))
		}
	}
	for _, c := range d.Certificates {
		if c.NotAfter != nil && c.DaysRemaining <= 30 {
			if c.DaysRemaining < 0 {
				plan.Urgent = append(plan.Urgent, fmt.Sprintf("证书 %s（%s）已过期 %d 天，请立即替换并重新发布网关配置。",
					c.Name, c.CommonName, -c.DaysRemaining))
			} else {
				plan.Urgent = append(plan.Urgent, fmt.Sprintf("证书 %s（%s）将在 %d 天后到期，请尽快完成续签更新与多节点核验。",
					c.Name, c.CommonName, c.DaysRemaining))
			}
		}
	}
	for _, comp := range d.Components {
		if comp.Status == "DOWN" || comp.Status == "DEGRADED" {
			plan.Urgent = append(plan.Urgent, fmt.Sprintf("系统组件 %s 状态异常（%s），请查看运行监控日志并尽快恢复。",
				comp.Component, ComponentStatusName(comp.Status)))
		}
	}
	if d.Publish.Failed > 0 {
		plan.Urgent = append(plan.Urgent, fmt.Sprintf("报告期内策略发布失败 %d 次，请检查网关节点连通性、配置校验结果并重新发布。", d.Publish.Failed))
	}
	if d.Ops != nil && (d.Ops.Alerts.OpenCritical+d.Ops.Alerts.OpenHigh) > 0 {
		plan.Urgent = append(plan.Urgent, fmt.Sprintf("当前存在 %d 条未关闭严重/高危系统告警，请优先按告警清单定位根因并闭环。",
			d.Ops.Alerts.OpenCritical+d.Ops.Alerts.OpenHigh))
	}
	if len(plan.Urgent) == 0 {
		plan.Urgent = append(plan.Urgent, "当前网关组件、源站健康、证书及发布通道均正常，无紧急抢修项。")
	}

	// 2. 策略调优与攻防处置
	if d.Ops != nil && len(d.Ops.ObserveModeApps) > 0 {
		var names []string
		for _, a := range d.Ops.ObserveModeApps {
			if len(names) < 5 {
				names = append(names, a.Name)
			}
		}
		plan.Tuning = append(plan.Tuning, fmt.Sprintf("共有 %d 个应用处于「观察模式」（%s等），建议复核近期命中规则确认无误报后分批切换为「阻断模式」。",
			len(d.Ops.ObserveModeApps), strings.Join(names, "、")))
	}
	if d.EventsTotal > 0 && pct(d.EventsBlocked, d.EventsTotal) < 50 {
		plan.Tuning = append(plan.Tuning, fmt.Sprintf("当前整体攻击阻断率仅 %.1f%%，建议排查观察模式策略与异常评分阈值配置。", pct(d.EventsBlocked, d.EventsTotal)))
	}
	if d.FalsePositives > 0 {
		plan.Tuning = append(plan.Tuning, fmt.Sprintf("报告期内确认误报 %d 起（新增例外策略 %d 条），建议按高频规则调优表精简例外条件（限定路径+参数+单条规则ID），防止放宽防护面。",
			d.FalsePositives, d.ExceptionsCreated))
	}
	if d.CCExceeded > 0 && d.CCRejected == 0 {
		plan.Tuning = append(plan.Tuning, "CC 频率限制多次触发阈值但未执行拦截，请确认 CC 策略动作是否误配为仅观察。")
	}
	if len(d.TopSourceIPs) > 0 && d.TopSourceIPs[0].Value >= 50 {
		plan.Tuning = append(plan.Tuning, fmt.Sprintf("攻击源 IP %s 在报告期内高频触发 %d 起攻击事件，建议评估纳入 IP 黑名单或启用自动临时封禁。",
			d.TopSourceIPs[0].Key, d.TopSourceIPs[0].Value))
	}
	if d.API != nil && d.API.Asset != nil && (d.API.Asset.ShadowOpen > 0 || d.API.Asset.Zombie > 0) {
		plan.Tuning = append(plan.Tuning, fmt.Sprintf("存在 %d 条未关闭 Shadow 发现与 %d 个僵尸端点，建议在业务方下线前先通过网关访问控制或 API 准入策略实施临时拦截。",
			d.API.Asset.ShadowOpen, d.API.Asset.Zombie))
	}
	if len(plan.Tuning) == 0 {
		plan.Tuning = append(plan.Tuning, "当前防护策略与拦截效果稳定，可结合规则命中 TOP10 定期评估偏执级别与限速阈值。")
	}

	// 3. 例行巡检与行业保障
	if d.EventsTotal > 0 && pct(d.Unprocessed, d.EventsTotal) > 30 {
		plan.Routine = append(plan.Routine, fmt.Sprintf("尚有 %d 起安全事件未处置（占比 %.1f%%），请值守人员按高危优先原则完成分析处置。",
			d.Unprocessed, pct(d.Unprocessed, d.EventsTotal)))
	}
	if d.Ops != nil && d.Ops.Backup.Checked {
		if d.Ops.Backup.LatestSuccessAt == nil {
			plan.Routine = append(plan.Routine, "系统尚未存在成功的备份任务记录，建议立即执行全量备份并开启恢复校验。")
		} else if !d.Ops.Backup.LatestVerified {
			plan.Routine = append(plan.Routine, "最近一次系统备份尚未通过完整性验证，建议执行备份验证确保灾备可用。")
		}
		if d.Ops.Backup.FailedInRange > 0 {
			plan.Routine = append(plan.Routine, fmt.Sprintf("报告期内发生 %d 次备份失败，请检查磁盘空间与备份归档目录权限。", d.Ops.Backup.FailedInRange))
		}
	}
	if d.API != nil && d.API.Weakness != nil && d.API.Weakness.OverdueOpen > 0 {
		plan.Routine = append(plan.Routine, fmt.Sprintf("共有 %d 项 API 弱点超期未修，请导出《客户研发整改版》同步业务研发部门并跟进复测。", d.API.Weakness.OverdueOpen))
	}
	plan.Routine = append(plan.Routine, spec.OpsIndustryFocus...)
	return plan
}
