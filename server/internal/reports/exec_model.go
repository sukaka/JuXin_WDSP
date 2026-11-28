package reports

import (
	"fmt"
	"sort"
	"strings"
)

// 面向国企/政企领导层的确定性决策模型（EXEC 视角）：
//   - 0–100 分透明可解释健康评分（四维分项得分 + 红/黄/绿灯状态）
//   - 三大底线红绿灯（业务连续性 / 防线阻断效能 / 数据与接口合规）
//   - 各业务系统安全态势与责任落实表（红黑榜，含业务负责人与防护模式）
//   - 行业定制合规与考核底线对标核查表（支持 通用国企/金融/能源/公安/军工）
//   - 需领导关注与协调督办事项清单（红黄牌 ≤ 5 条，指明牵头部门）
//   - 三档分级管理建议（立即督办 / 短期推进 / 长效机制）

const (
	LightGreen  = "GREEN"
	LightYellow = "YELLOW"
	LightRed    = "RED"
)

// LightLabel 红黄绿灯中文标签。
func LightLabel(light string) string {
	switch light {
	case LightRed:
		return "红灯（预警）"
	case LightYellow:
		return "黄灯（关注）"
	default:
		return "绿灯（良好）"
	}
}

// LightShort 红黄绿灯简短标签（表格用）。
func LightShort(light string) string {
	switch light {
	case LightRed:
		return "红灯预警"
	case LightYellow:
		return "黄灯关注"
	default:
		return "绿灯良好"
	}
}

// ComplianceStatusLabel 合规核查状态中文标签。
func ComplianceStatusLabel(status string) string {
	switch status {
	case "FAIL":
		return "重点预警"
	case "WARN":
		return "待整改完善"
	default:
		return "基本达标"
	}
}

// ExecScoreDim 健康评分单个维度明细（可追溯解释扣分依据）。
type ExecScoreDim struct {
	Name   string `json:"name"`
	Score  int    `json:"score"`
	Max    int    `json:"max"`
	Status string `json:"status"` // GREEN / YELLOW / RED
	Reason string `json:"reason"`
}

// ExecHealthScore 总体安全健康评分。
type ExecHealthScore struct {
	Total        int            `json:"total"`        // 0-100
	Light        string         `json:"light"`        // GREEN / YELLOW / RED
	GradeLabel   string         `json:"grade_label"`  // 良好 / 关注 / 预警
	SummaryText  string         `json:"summary_text"` // 一句话定性研判
	Dimensions   []ExecScoreDim `json:"dimensions"`
}

// ExecBottomLine 三大核心底线状态灯。
type ExecBottomLine struct {
	Title   string `json:"title"`
	Light   string `json:"light"` // GREEN / YELLOW / RED
	Summary string `json:"summary"`
}

// ExecAppScorecard 各业务系统安全态势与责任落实条目（红黑榜）。
type ExecAppScorecard struct {
	AppCode        string `json:"app_code"`
	AppName        string `json:"app_name"`
	BusinessOwner  string `json:"business_owner"`
	TechnicalOwner string `json:"technical_owner"`
	ProtectionMode string `json:"protection_mode"` // BLOCK / OBSERVE / ...
	EventsTotal    int64  `json:"events_total"`
	EventsBlocked  int64  `json:"events_blocked"`
	HighSeverity   int64  `json:"high_severity"`
	HighUnblocked  int64  `json:"high_unblocked"`
	OpenWeaknesses int64  `json:"open_weaknesses"`
	OverdueWeak    int64  `json:"overdue_weak"`
	ShadowAPIs     int64  `json:"shadow_apis"`
	Light          string `json:"light"`       // GREEN / YELLOW / RED
	MainIssue      string `json:"main_issue"`  // 一句话风险焦点
	riskRankScore  int64  // 内部排序权重（高风险靠前）
}

// ExecSupervisionItem 需领导关注与协调督办事项（红黄牌 ≤ 5 条）。
type ExecSupervisionItem struct {
	Level     string `json:"level"`      // RED / YELLOW
	Urgency   string `json:"urgency"`    // 立即督办 / 限期推进
	LeadDept  string `json:"lead_dept"`  // 建议牵头部门（如 研发承建部门 / 安全运维中心 / 业务归口单位）
	Title     string `json:"title"`      // 事项标题
	Detail    string `json:"detail"`     // 简明业务影响与数据依据
	Action    string `json:"action"`     // 建议领导批示/推动动作
}

// ExecComplianceRow 合规与考核底线对标核查行。
type ExecComplianceRow struct {
	DomainName string `json:"domain_name"`
	Standard   string `json:"standard"`
	Evidence   string `json:"evidence"` // 本期实测指标摘要
	Status     string `json:"status"`   // PASS / WARN / FAIL
}

// ExecThreatSummary 面向领导层的去技术化威胁分类摘要。
type ExecThreatSummary struct {
	BizName   string  `json:"biz_name"`
	BizImpact string  `json:"biz_impact"`
	Count     int64   `json:"count"`
	SharePct  float64 `json:"share_pct"`
}

// ExecGovernancePlan 分阶段管理决策与工作建议。
type ExecGovernancePlan struct {
	Immediate []string `json:"immediate"` // 立即督办（1-7天）
	ShortTerm []string `json:"short_term"` // 短期推进（30天内）
	LongTerm  []string `json:"long_term"`  // 长效机制（季度/常态化）
}

// ExecReportExt 领导决策专报全量计算结果。
type ExecReportExt struct {
	Industry         IndustrySpec          `json:"industry"`
	Score            ExecHealthScore       `json:"score"`
	BottomLines      []ExecBottomLine      `json:"bottom_lines"`
	Highlights       []string              `json:"highlights"`
	SupervisionItems []ExecSupervisionItem `json:"supervision_items"`
	ThreatSummaries  []ExecThreatSummary   `json:"threat_summaries"`
	AppScorecards    []ExecAppScorecard    `json:"app_scorecards"`
	ComplianceRows   []ExecComplianceRow   `json:"compliance_rows"`
	Governance       ExecGovernancePlan    `json:"governance"`
}

// BuildExecReport 由 ReportData（含已采集的 Ops/AppScorecards）确定性生成领导决策专报数据。
func BuildExecReport(d *ReportData, appCards []ExecAppScorecard) *ExecReportExt {
	spec := GetIndustrySpec(d.IndustryProfile)
	ext := &ExecReportExt{
		Industry: spec,
	}

	// 1. 业务系统红黑榜评分与排序
	ext.AppScorecards = evaluateAppScorecards(appCards, spec)

	// 2. 统计跨维度关键事实
	stats := computeExecFacts(d, ext.AppScorecards)

	// 3. 四维确定性评分与三大底线红绿灯
	ext.BottomLines = buildExecBottomLines(d, stats, spec)
	ext.Score = buildExecScore(d, stats, ext.BottomLines, spec)

	// 4. 工作成效亮点（面向向上级汇报/考核的量化成绩单）
	ext.Highlights = buildExecHighlights(d, stats, spec)

	// 5. 威胁分类业务化转译（TOP 6）
	ext.ThreatSummaries = buildExecThreatSummaries(d)

	// 6. 需领导关注与协调督办事项（红黄牌 ≤ 5 条）
	ext.SupervisionItems = buildExecSupervisionItems(d, stats, ext.AppScorecards, spec)

	// 7. 行业定制合规与考核底线对标核查
	ext.ComplianceRows = buildExecComplianceRows(d, stats, spec)

	// 8. 三档分级决策建议
	ext.Governance = buildExecGovernancePlan(d, stats, spec)

	return ext
}

// execFacts 供评分、底线灯、合规表与督办清单复用的确定性汇总事实。
type execFacts struct {
	IncludeWeb       bool
	IncludeAPI       bool
	TotalApps        int
	BlockModeApps    int
	ObserveModeApps  int
	HighUnblocked    int64
	BlockRate        float64
	DownUpstreams    int
	DegradedUpstream int
	ExpiredCerts     int
	ExpiringCerts    int
	DownComponents   int
	OpenHighAlerts   int64
	OpenTotalAlerts  int64
	HasValidBackup   bool
	BackupChecked    bool
	APIOpenWeak      int64
	APIHighWeak      int64
	APIOverdueWeak   int64
	APIShadowOpen    int64
	APIZombie        int64
	APIUnauthSens    int64
	APISensitiveCnt  int64
	BotAndCCBlocked  int64
	UnprocessedRate  float64
}

func computeExecFacts(d *ReportData, cards []ExecAppScorecard) execFacts {
	f := execFacts{
		IncludeWeb: ContentScopeIncludesWeb(d.ContentScope),
		IncludeAPI: d.API != nil && ContentScopeIncludesAPI(d.ContentScope),
		TotalApps:  len(d.Applications),
	}
	for _, a := range d.Applications {
		if strings.EqualFold(a.ProtectionMode, "BLOCK") {
			f.BlockModeApps++
		} else if strings.EqualFold(a.ProtectionMode, "OBSERVE") {
			f.ObserveModeApps++
		}
	}
	for _, c := range cards {
		f.HighUnblocked += c.HighUnblocked
	}
	// 如果没有按应用统计到高危未阻断（例如单测直接构造 ReportData 未传 appCards），用全局指标兜底
	if f.HighUnblocked == 0 && d.HighSeverity > 0 && d.EventsBlocked == 0 {
		f.HighUnblocked = d.HighSeverity
	}
	f.BlockRate = pct(d.EventsBlocked, d.EventsTotal)
	f.UnprocessedRate = pct(d.Unprocessed, d.EventsTotal)
	f.BotAndCCBlocked = d.CCRejected + d.IPDenyHits + d.AccessExt.BotBlocked + d.AccessExt.RiskBlocked + d.AccessExt.IdentityBlocked + d.AccessExt.JWTBlocked

	for _, u := range d.Upstreams {
		switch u.Status {
		case "DOWN":
			f.DownUpstreams++
		case "DEGRADED":
			f.DegradedUpstream++
		}
	}
	for _, c := range d.Certificates {
		if c.NotAfter == nil {
			continue
		}
		if c.DaysRemaining < 0 || c.Status == "EXPIRED" {
			f.ExpiredCerts++
		} else if c.DaysRemaining <= 30 {
			f.ExpiringCerts++
		}
	}
	for _, comp := range d.Components {
		if comp.Status == "DOWN" || comp.Status == "DEGRADED" {
			f.DownComponents++
		}
	}
	if d.Ops != nil {
		f.OpenHighAlerts = d.Ops.Alerts.OpenCritical + d.Ops.Alerts.OpenHigh
		f.OpenTotalAlerts = d.Ops.Alerts.OpenTotal
		f.BackupChecked = d.Ops.Backup.Checked
		f.HasValidBackup = d.Ops.Backup.LatestSuccessAt != nil
	}
	if d.API != nil {
		if d.API.Asset != nil {
			f.APIShadowOpen = d.API.Asset.ShadowOpen
			f.APIZombie = d.API.Asset.Zombie
		}
		if d.API.Weakness != nil {
			f.APIOverdueWeak = d.API.Weakness.OverdueOpen
			for _, kv := range d.API.Weakness.SeverityDist {
				f.APIOpenWeak += kv.Value
				if kv.Key == "HIGH" || kv.Key == "CRITICAL" {
					f.APIHighWeak += kv.Value
				}
			}
		}
		if d.API.Sensitive != nil {
			f.APISensitiveCnt = d.API.Sensitive.TotalFields
		}
		f.APIUnauthSens = d.API.UnauthSensitiveCount
	}
	return f
}

func evaluateAppScorecards(cards []ExecAppScorecard, spec IndustrySpec) []ExecAppScorecard {
	out := make([]ExecAppScorecard, len(cards))
	for i, c := range cards {
		var issues []string
		c.Light = LightGreen
		var rank int64

		if c.HighUnblocked > 0 {
			c.Light = LightRed
			rank += 1000 + c.HighUnblocked*20
			issues = append(issues, fmt.Sprintf("高危攻击未阻断 %d 起", c.HighUnblocked))
		}
		if c.OverdueWeak > 0 {
			c.Light = LightRed
			rank += 800 + c.OverdueWeak*30
			issues = append(issues, fmt.Sprintf("超期未修接口弱点 %d 项", c.OverdueWeak))
		}
		if strings.EqualFold(c.ProtectionMode, "OBSERVE") {
			if spec.ObserveModeStrict && c.EventsTotal > 0 {
				if c.Light != LightRed {
					c.Light = LightRed
				}
				rank += 500
			} else if c.Light == LightGreen {
				c.Light = LightYellow
				rank += 200
			}
			issues = append(issues, "处于观察模式未正式阻断")
		}
		if c.OpenWeaknesses > c.OverdueWeak {
			if c.Light == LightGreen {
				c.Light = LightYellow
			}
			rank += 100 + c.OpenWeaknesses*10
			issues = append(issues, fmt.Sprintf("待整改接口弱点 %d 项", c.OpenWeaknesses))
		}
		if c.ShadowAPIs > 0 {
			if c.Light == LightGreen {
				c.Light = LightYellow
			}
			rank += 80 + c.ShadowAPIs*10
			issues = append(issues, fmt.Sprintf("未登记影子接口 %d 个", c.ShadowAPIs))
		}
		if c.HighSeverity > 0 && c.HighUnblocked == 0 {
			rank += c.HighSeverity
			if len(issues) == 0 {
				issues = append(issues, fmt.Sprintf("高危攻击 %d 起（已全部阻断）", c.HighSeverity))
			}
		}
		if len(issues) == 0 {
			if c.EventsTotal > 0 {
				c.MainIssue = fmt.Sprintf("防护良好（已拦截 %d 起攻击）", c.EventsBlocked)
			} else {
				c.MainIssue = "运行平稳，无高危风险"
			}
		} else {
			c.MainIssue = strings.Join(issues, "；")
		}
		c.riskRankScore = rank
		out[i] = c
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].riskRankScore != out[j].riskRankScore {
			return out[i].riskRankScore > out[j].riskRankScore
		}
		if out[i].EventsTotal != out[j].EventsTotal {
			return out[i].EventsTotal > out[j].EventsTotal
		}
		return out[i].AppName < out[j].AppName
	})
	return out
}

func buildExecBottomLines(d *ReportData, f execFacts, spec IndustrySpec) []ExecBottomLine {
	// 底线1：业务连续性底线
	contLight := LightGreen
	contText := "核心业务源站、证书及防护网关均运行平稳，无业务中断风险。"
	if f.DownUpstreams > 0 || f.ExpiredCerts > 0 || f.DownComponents > 0 {
		contLight = LightRed
		var parts []string
		if f.DownUpstreams > 0 {
			parts = append(parts, fmt.Sprintf("%d 个源站故障", f.DownUpstreams))
		}
		if f.ExpiredCerts > 0 {
			parts = append(parts, fmt.Sprintf("%d 张证书已过期", f.ExpiredCerts))
		}
		if f.DownComponents > 0 {
			parts = append(parts, fmt.Sprintf("%d 个平台组件异常", f.DownComponents))
		}
		contText = "触发连续性预警：" + strings.Join(parts, "、") + "，需立即抢修。"
	} else if f.DegradedUpstream > 0 || f.ExpiringCerts > 0 || f.OpenHighAlerts > 0 {
		contLight = LightYellow
		var parts []string
		if f.DegradedUpstream > 0 {
			parts = append(parts, fmt.Sprintf("%d 个源站降级", f.DegradedUpstream))
		}
		if f.ExpiringCerts > 0 {
			parts = append(parts, fmt.Sprintf("%d 张证书 30 天内到期", f.ExpiringCerts))
		}
		if f.OpenHighAlerts > 0 {
			parts = append(parts, fmt.Sprintf("%d 条高危系统告警未消除", f.OpenHighAlerts))
		}
		contText = "存在运行隐患：" + strings.Join(parts, "、") + "，需限期消除。"
	}

	// 底线2：边界防线阻断效能底线
	defLight := LightGreen
	defText := "外部恶意攻击已在边界有效拦截，防护模式与阻断效能正常。"
	if !f.IncludeWeb {
		defText = "本期仅统计 API 动态防护范围（未含 Web 边界防护）。"
	} else if f.HighUnblocked > 0 || (d.EventsTotal > 0 && f.BlockRate < 50) {
		defLight = LightRed
		if f.HighUnblocked > 0 {
			defText = fmt.Sprintf("存在 %d 起高危攻击处于观察放行状态（未阻断），存在真实渗透穿透风险。", f.HighUnblocked)
		} else {
			defText = fmt.Sprintf("整体攻击阻断率仅 %.1f%%，大量恶意探测未被边界拦截。", f.BlockRate)
		}
	} else if f.ObserveModeApps > 0 || (d.EventsTotal > 0 && f.BlockRate < 85) {
		defLight = LightYellow
		if spec.ObserveModeStrict && f.ObserveModeApps > 0 && d.EventsTotal > 0 {
			defLight = LightRed
			defText = fmt.Sprintf("按%s严控要求，仍有 %d 个系统处于观察模式且已遭外部攻击，须尽快切换阻断。", spec.Name, f.ObserveModeApps)
		} else if f.ObserveModeApps > 0 {
			defText = fmt.Sprintf("尚有 %d 个业务系统处于「只监测不拦截」观察模式，建议统筹评估切换正式阻断。", f.ObserveModeApps)
		} else {
			defText = fmt.Sprintf("整体攻击阻断率为 %.1f%%，建议复核局部观察策略。", f.BlockRate)
		}
	} else if d.EventsTotal > 0 {
		defText = fmt.Sprintf("共拦截外部攻击 %d 起（阻断率 %.1f%%），高危威胁实现边界清零拦截。", d.EventsBlocked, f.BlockRate)
	}

	// 底线3：数据与接口合规底线
	dataLight := LightGreen
	dataText := "接口资产与敏感数据态势总体可控，无超期未修重大缺陷。"
	if !f.IncludeAPI {
		if d.HighSeverity > 0 && f.UnprocessedRate > 30 {
			dataLight = LightYellow
			dataText = fmt.Sprintf("Web 告警未处置积压占比 %.1f%%，需加快安全处置闭环（本期未含 API 范围）。", f.UnprocessedRate)
		} else {
			dataText = "本期聚焦 Web 防护域，未检出未闭环数据安全重大异常。"
		}
	} else if f.APIUnauthSens > 0 || f.APIOverdueWeak > 0 {
		dataLight = LightRed
		var parts []string
		if f.APIUnauthSens > 0 {
			parts = append(parts, fmt.Sprintf("%d 个敏感接口未认证裸奔", f.APIUnauthSens))
		}
		if f.APIOverdueWeak > 0 {
			parts = append(parts, fmt.Sprintf("%d 项接口弱点超期未闭环", f.APIOverdueWeak))
		}
		dataText = "触发数据与合规预警：" + strings.Join(parts, "、") + "，须挂牌督办整改。"
	} else if f.APIHighWeak > 0 || f.APIShadowOpen > 0 || f.APIZombie > 0 {
		dataLight = LightYellow
		var parts []string
		if f.APIHighWeak > 0 {
			parts = append(parts, fmt.Sprintf("%d 项高危弱点待整改", f.APIHighWeak))
		}
		if f.APIShadowOpen > 0 {
			parts = append(parts, fmt.Sprintf("%d 个影子接口未纳管", f.APIShadowOpen))
		}
		if f.APIZombie > 0 {
			parts = append(parts, fmt.Sprintf("%d 个僵尸接口待下线", f.APIZombie))
		}
		dataText = "存在局部接口治理缺口：" + strings.Join(parts, "、") + "。"
	}

	return []ExecBottomLine{
		{Title: "业务连续性底线", Light: contLight, Summary: contText},
		{Title: "防线阻断效能底线", Light: defLight, Summary: defText},
		{Title: "数据与接口合规底线", Light: dataLight, Summary: dataText},
	}
}

func buildExecScore(d *ReportData, f execFacts, lines []ExecBottomLine, spec IndustrySpec) ExecHealthScore {
	// 维度配权：WAF+API = 35/25/25/15；仅 WAF = 45/35/0/20；仅 API = 0/25/55/20
	maxDef, maxCont, maxData, maxGov := 35, 25, 25, 15
	if f.IncludeWeb && !f.IncludeAPI {
		maxDef, maxCont, maxData, maxGov = 45, 35, 0, 20
	} else if !f.IncludeWeb && f.IncludeAPI {
		maxDef, maxCont, maxData, maxGov = 0, 25, 55, 20
	}

	var dims []ExecScoreDim
	total := 0

	// 1) 边界防护效能
	if maxDef > 0 {
		deduct := 0
		var reasons []string
		if f.HighUnblocked > 0 {
			pen := minInt(20, 12+int(f.HighUnblocked/5)*2)
			deduct += pen
			reasons = append(reasons, fmt.Sprintf("高危未阻断 %d 起(-%d)", f.HighUnblocked, pen))
		}
		if d.EventsTotal > 0 && f.BlockRate < 85 {
			pen := 6
			if f.BlockRate < 50 {
				pen = 14
			}
			deduct += pen
			reasons = append(reasons, fmt.Sprintf("整体阻断率 %.1f%%(-%d)", f.BlockRate, pen))
		}
		if f.ObserveModeApps > 0 {
			pen := minInt(10, f.ObserveModeApps*3)
			if spec.ObserveModeStrict {
				pen = minInt(15, f.ObserveModeApps*5)
			}
			deduct += pen
			reasons = append(reasons, fmt.Sprintf("%d 个系统处观察模式(-%d)", f.ObserveModeApps, pen))
		}
		sc := clampScore(maxDef - deduct)
		total += sc
		dims = append(dims, ExecScoreDim{
			Name:   "边界防护效能",
			Score:  sc,
			Max:    maxDef,
			Status: dimLight(sc, maxDef),
			Reason: joinOrDefault(reasons, "边界防护运行正常，未发现穿透扣分项"),
		})
	}

	// 2) 业务连续与运行保障
	if maxCont > 0 {
		deduct := 0
		var reasons []string
		availMul := 1
		if spec.AvailabilityStrict {
			availMul = 2
		}
		if f.DownUpstreams > 0 {
			pen := minInt(16, f.DownUpstreams*8*availMul)
			deduct += pen
			reasons = append(reasons, fmt.Sprintf("源站故障 %d 个(-%d)", f.DownUpstreams, pen))
		}
		if f.DegradedUpstream > 0 {
			pen := minInt(8, f.DegradedUpstream*4)
			deduct += pen
			reasons = append(reasons, fmt.Sprintf("源站降级 %d 个(-%d)", f.DegradedUpstream, pen))
		}
		if f.ExpiredCerts > 0 {
			pen := minInt(12, f.ExpiredCerts*8)
			deduct += pen
			reasons = append(reasons, fmt.Sprintf("证书已过期 %d 张(-%d)", f.ExpiredCerts, pen))
		} else if f.ExpiringCerts > 0 {
			pen := minInt(6, f.ExpiringCerts*3)
			deduct += pen
			reasons = append(reasons, fmt.Sprintf("临期证书 %d 张(-%d)", f.ExpiringCerts, pen))
		}
		if f.DownComponents > 0 {
			pen := minInt(12, f.DownComponents*6)
			deduct += pen
			reasons = append(reasons, fmt.Sprintf("核心组件异常 %d 个(-%d)", f.DownComponents, pen))
		}
		if f.OpenHighAlerts > 0 {
			pen := minInt(8, int(f.OpenHighAlerts)*2)
			deduct += pen
			reasons = append(reasons, fmt.Sprintf("未处理高危告警 %d 条(-%d)", f.OpenHighAlerts, pen))
		}
		sc := clampScore(maxCont - deduct)
		total += sc
		dims = append(dims, ExecScoreDim{
			Name:   "业务连续与运行保障",
			Score:  sc,
			Max:    maxCont,
			Status: dimLight(sc, maxCont),
			Reason: joinOrDefault(reasons, "源站、证书与平台核心组件全部健康"),
		})
	}

	// 3) 数据与接口安全
	if maxData > 0 {
		deduct := 0
		var reasons []string
		sensBoost := 0
		if spec.SensitiveStrict {
			sensBoost = 3
		}
		if f.APIUnauthSens > 0 {
			pen := minInt(16, int(f.APIUnauthSens)*6+sensBoost)
			deduct += pen
			reasons = append(reasons, fmt.Sprintf("未认证敏感接口 %d 个(-%d)", f.APIUnauthSens, pen))
		}
		if f.APIOverdueWeak > 0 {
			pen := minInt(14, int(f.APIOverdueWeak)*4+sensBoost)
			deduct += pen
			reasons = append(reasons, fmt.Sprintf("超期未修弱点 %d 项(-%d)", f.APIOverdueWeak, pen))
		}
		if f.APIHighWeak > 0 {
			pen := minInt(10, int(f.APIHighWeak)*2)
			deduct += pen
			reasons = append(reasons, fmt.Sprintf("未闭环高危弱点 %d 项(-%d)", f.APIHighWeak, pen))
		}
		if f.APIShadowOpen > 0 || f.APIZombie > 0 {
			pen := minInt(8, int(f.APIShadowOpen+f.APIZombie)*2)
			deduct += pen
			reasons = append(reasons, fmt.Sprintf("影子/僵尸接口 %d 个(-%d)", f.APIShadowOpen+f.APIZombie, pen))
		}
		sc := clampScore(maxData - deduct)
		total += sc
		dims = append(dims, ExecScoreDim{
			Name:   "数据与接口安全",
			Score:  sc,
			Max:    maxData,
			Status: dimLight(sc, maxData),
			Reason: joinOrDefault(reasons, "接口资产清晰，无高危裸奔或超期缺陷"),
		})
	}

	// 4) 隐患闭环与规范治理
	if maxGov > 0 {
		deduct := 0
		var reasons []string
		if d.EventsTotal > 0 && f.UnprocessedRate > 30 {
			pen := 6
			deduct += pen
			reasons = append(reasons, fmt.Sprintf("安全事件未处置占比 %.1f%%(-%d)", f.UnprocessedRate, pen))
		}
		if d.Publish.Failed > 0 {
			pen := minInt(6, int(d.Publish.Failed)*3)
			deduct += pen
			reasons = append(reasons, fmt.Sprintf("策略发布失败 %d 次(-%d)", d.Publish.Failed, pen))
		}
		if f.BackupChecked && !f.HasValidBackup {
			pen := 4
			deduct += pen
			reasons = append(reasons, "尚无有效系统备份记录(-4)")
		}
		if d.API != nil && d.API.Weakness != nil && d.API.Weakness.RetestFail > 0 {
			pen := minInt(5, int(d.API.Weakness.RetestFail)*2)
			deduct += pen
			reasons = append(reasons, fmt.Sprintf("整改复测未通过 %d 次(-%d)", d.API.Weakness.RetestFail, pen))
		}
		sc := clampScore(maxGov - deduct)
		total += sc
		dims = append(dims, ExecScoreDim{
			Name:   "闭环处置与运营规范",
			Score:  sc,
			Max:    maxGov,
			Status: dimLight(sc, maxGov),
			Reason: joinOrDefault(reasons, "处置闭环、配置发布与备份机制正常"),
		})
	}

	hasRedLine := false
	hasYellowLine := false
	for _, l := range lines {
		if l.Light == LightRed {
			hasRedLine = true
		} else if l.Light == LightYellow {
			hasYellowLine = true
		}
	}

	light := LightGreen
	grade := "良好（安全可控）"
	summary := fmt.Sprintf("报告期内总体安全态势平稳可控（综合评分 %d 分），%s，各项核心底线均处于绿灯受控状态。", total, spec.ExecMissionFrame)
	if total < 65 || hasRedLine {
		light = LightRed
		grade = "预警（存在重大风险需立即处置）"
		summary = fmt.Sprintf("报告期内综合安全评分 %d 分，已触发核心底线预警，需立即组织研发与运维部门挂牌督办、限期清零高危隐患。", total)
	} else if total < 85 || hasYellowLine {
		light = LightYellow
		grade = "关注（存在局部隐患需督办）"
		summary = fmt.Sprintf("报告期内总体态势基本可控（综合评分 %d 分），防线主干运行平稳，但存在局部薄弱环节需限期督办整改。", total)
	}

	return ExecHealthScore{
		Total:       total,
		Light:       light,
		GradeLabel:  grade,
		SummaryText: summary,
		Dimensions:  dims,
	}
}

func buildExecHighlights(d *ReportData, f execFacts, spec IndustrySpec) []string {
	var out []string
	if f.IncludeWeb {
		out = append(out, fmt.Sprintf("业务护航成效：覆盖 %d 个业务系统，平稳承载 %d 次业务访问，成功拦截外部 Web 攻击 %d 次（阻断率 %.1f%%），%s。",
			f.TotalApps, d.TotalRequests, d.EventsBlocked, f.BlockRate, spec.ExecMissionFrame))
		if f.BotAndCCBlocked > 0 {
			out = append(out, fmt.Sprintf("抗冲击与反自动化成效：拦截高频刷量（CC）、黑名单、异常 Bot 及高风险身份请求累计 %d 次，有效保障核心门户与业务接口可用性。", f.BotAndCCBlocked))
		}
		if d.Comparison.Available() {
			highDelta := deltaText(d.HighSeverity, d.Comparison.PrevHighSeverity)
			rateDiff := deltaPpText(f.BlockRate, pct(d.Comparison.PrevEventsBlocked, d.Comparison.PrevEventsTotal))
			out = append(out, fmt.Sprintf("环比变化趋势：较上一等长周期，安全事件总量变化 %s，高危及以上威胁变化 %s，边界拦截率变化 %s。",
				deltaText(d.EventsTotal, d.Comparison.PrevEventsTotal), highDelta, rateDiff))
		}
	}
	if f.IncludeAPI && d.API != nil {
		var parts []string
		if d.API.Asset != nil {
			parts = append(parts, fmt.Sprintf("纳管 API 接口资产 %d 个（已确认率 %.1f%%）",
				d.API.Asset.TotalEndpoints, confirmedRate(d.API.Asset.Confirmed, d.API.Asset.TotalEndpoints)))
		}
		if d.API.Weakness != nil {
			parts = append(parts, fmt.Sprintf("本期完成接口弱点整改 %d 项、复测通过 %d 次",
				d.API.Weakness.FixedInRange, d.API.Weakness.RetestPass))
		}
		if d.API.Sensitive != nil && d.API.Sensitive.TotalFields > 0 {
			parts = append(parts, fmt.Sprintf("识别跟踪涉敏数据字段 %d 个", d.API.Sensitive.TotalFields))
		}
		if len(parts) > 0 {
			out = append(out, "接口与数据治理进展："+strings.Join(parts, "，")+"。")
		}
	}
	return out
}

func buildExecThreatSummaries(d *ReportData) []ExecThreatSummary {
	if len(d.AttackTypes) == 0 {
		return nil
	}
	limit := len(d.AttackTypes)
	if limit > 6 {
		limit = 6
	}
	out := make([]ExecThreatSummary, 0, limit)
	for _, kv := range d.AttackTypes[:limit] {
		g := LookupWebRemediation(kv.Key)
		out = append(out, ExecThreatSummary{
			BizName:   g.ExecBizName,
			BizImpact: g.ExecBizImpact,
			Count:     kv.Value,
			SharePct:  pct(kv.Value, d.EventsTotal),
		})
	}
	return out
}

func buildExecSupervisionItems(d *ReportData, f execFacts, cards []ExecAppScorecard, spec IndustrySpec) []ExecSupervisionItem {
	var items []ExecSupervisionItem
	add := func(it ExecSupervisionItem) {
		if len(items) < 5 {
			items = append(items, it)
		}
	}

	// 1. 高危攻击未阻断（最优先红牌）
	if f.HighUnblocked > 0 {
		var appNames []string
		for _, c := range cards {
			if c.HighUnblocked > 0 && len(appNames) < 3 {
				appNames = append(appNames, c.AppName)
			}
		}
		scopeHint := "受影响业务系统"
		if len(appNames) > 0 {
			scopeHint = strings.Join(appNames, "、")
		}
		add(ExecSupervisionItem{
			Level:    LightRed,
			Urgency:  "立即督办",
			LeadDept: "安全运维中心 + 研发承建部门",
			Title:    fmt.Sprintf("消除 %d 起高危攻击未阻断穿透风险", f.HighUnblocked),
			Detail:   fmt.Sprintf("%s 在报告期内存在高危攻击仅记录未拦截的情况，面临直接渗透隐患。", scopeHint),
			Action:   "建议批准立即将对应站点由观察模式切换为正式阻断模式，并同步下发《研发整改版》报告限期修复源码漏洞。",
		})
	}

	// 2. 未认证敏感接口 / 超期未闭环弱点（研发督办红牌）
	if f.APIUnauthSens > 0 || f.APIOverdueWeak > 0 {
		var desc []string
		if f.APIUnauthSens > 0 {
			desc = append(desc, fmt.Sprintf("%d 个核心敏感接口未做身份认证即对外暴露", f.APIUnauthSens))
		}
		if f.APIOverdueWeak > 0 {
			desc = append(desc, fmt.Sprintf("%d 项 API 安全弱点已超过整改期限仍未闭环", f.APIOverdueWeak))
		}
		add(ExecSupervisionItem{
			Level:    LightRed,
			Urgency:  "立即督办",
			LeadDept: "业务归口单位 + 研发承建部门",
			Title:    "挂牌督办超期接口弱点与涉敏接口裸奔清零",
			Detail:   strings.Join(desc, "；") + "，直接触碰" + spec.Name + "数据安全合规底线。",
			Action:   "建议在例会上对超期项目责任人进行通报督办，责成研发单位 7 日内提交整改并由安全团队复测销号。",
		})
	}

	// 3. 源站故障或证书过期/临期（连续性红/黄牌）
	if f.DownUpstreams > 0 || f.ExpiredCerts > 0 || f.ExpiringCerts > 0 {
		lvl := LightYellow
		urg := "限期推进"
		if f.DownUpstreams > 0 || f.ExpiredCerts > 0 {
			lvl = LightRed
			urg = "立即督办"
		}
		var parts []string
		if f.DownUpstreams > 0 {
			parts = append(parts, fmt.Sprintf("%d 个后端业务源站不可用", f.DownUpstreams))
		}
		if f.ExpiredCerts > 0 {
			parts = append(parts, fmt.Sprintf("%d 张 HTTPS 证书已过期", f.ExpiredCerts))
		}
		if f.ExpiringCerts > 0 {
			parts = append(parts, fmt.Sprintf("%d 张 HTTPS 证书将于 30 天内到期", f.ExpiringCerts))
		}
		add(ExecSupervisionItem{
			Level:    lvl,
			Urgency:  urg,
			LeadDept: "信息中心 / 基础设施运维组",
			Title:    "消除业务连续性与证书到期中断隐患",
			Detail:   "当前检测到 " + strings.Join(parts, "、") + "，如不及时处理将直接导致业务无法访问。",
			Action:   "责成运维团队立即核查故障源站恢复高可用，并提前完成临期证书续签与全节点替换验证。",
		})
	}

	// 4. 观察模式应用审批切换阻断
	if f.ObserveModeApps > 0 {
		var obsNames []string
		for _, a := range d.Applications {
			if strings.EqualFold(a.ProtectionMode, "OBSERVE") && len(obsNames) < 3 {
				obsNames = append(obsNames, a.Name)
			}
		}
		lvl := LightYellow
		if spec.ObserveModeStrict && d.EventsTotal > 0 {
			lvl = LightRed
		}
		add(ExecSupervisionItem{
			Level:    lvl,
			Urgency:  "限期推进",
			LeadDept: "业务归口单位 + 安全运维中心",
			Title:    fmt.Sprintf("统筹推进 %d 个「观察模式」业务系统切换正式阻断", f.ObserveModeApps),
			Detail:   fmt.Sprintf("涉及 %s 等系统，目前仅做流量监测不执行拦截，无法在真实攻击时兜底止损。", strings.Join(obsNames, "、")),
			Action:   "建议组织业务方与运维团队确认误报基线，于本周期内分批批准切换至正式阻断模式。",
		})
	}

	// 5. 影子/僵尸接口清理或未处理高危告警积压
	if f.APIShadowOpen > 0 || f.APIZombie > 0 {
		add(ExecSupervisionItem{
			Level:    LightYellow,
			Urgency:  "限期推进",
			LeadDept: "研发承建部门 + 资产管理员",
			Title:    fmt.Sprintf("清理 %d 个脱离纳管的影子/僵尸接口", f.APIShadowOpen+f.APIZombie),
			Detail:   fmt.Sprintf("发现未登记影子接口 %d 个、已下线仍有流量的僵尸接口 %d 个，形成资产安全盲区。", f.APIShadowOpen, f.APIZombie),
			Action:   "推动各业务系统按台账认领核销，非法或废弃接口由网关侧统一封堵下线。",
		})
	} else if f.OpenHighAlerts > 0 || (d.EventsTotal > 0 && f.UnprocessedRate > 30) {
		add(ExecSupervisionItem{
			Level:    LightYellow,
			Urgency:  "限期推进",
			LeadDept: "安全运维中心",
			Title:    "加快高危告警与安全事件处置清零",
			Detail:   fmt.Sprintf("当前存在未处理高危系统告警 %d 条，安全事件未处置率 %.1f%%，闭环效率有待提升。", f.OpenHighAlerts, f.UnprocessedRate),
			Action:   "要求安全值班组落实告警日清日结，及时补充例外或封禁策略并完成处置闭环。",
		})
	}

	return items
}

func buildExecComplianceRows(d *ReportData, f execFacts, spec IndustrySpec) []ExecComplianceRow {
	rows := make([]ExecComplianceRow, 0, 4)

	// 1. 边界防护与入侵防范
	st1 := "PASS"
	ev1 := fmt.Sprintf("正式阻断系统 %d/%d 个；攻击拦截率 %.1f%%", f.BlockModeApps, f.TotalApps, f.BlockRate)
	if d.Ops != nil && d.Ops.RulePack.Version != "" {
		ev1 += fmt.Sprintf("；规则包 %s", d.Ops.RulePack.Version)
	}
	if !f.IncludeWeb {
		ev1 = "本期仅统计 API 动态防护范围"
	} else if f.HighUnblocked > 0 || (d.EventsTotal > 0 && f.BlockRate < 50) {
		st1 = "FAIL"
		ev1 += fmt.Sprintf("；高危未阻断 %d 起", f.HighUnblocked)
	} else if f.ObserveModeApps > 0 {
		st1 = "WARN"
		if spec.ObserveModeStrict && d.EventsTotal > 0 {
			st1 = "FAIL"
		}
		ev1 += fmt.Sprintf("；%d 个系统处观察模式", f.ObserveModeApps)
	}
	rows = append(rows, ExecComplianceRow{
		DomainName: spec.ComplianceDomains[0].DomainName,
		Standard:   spec.ComplianceDomains[0].Standard,
		Evidence:   ev1,
		Status:     st1,
	})

	// 2. 业务连续性与运行保障
	st2 := "PASS"
	upHealthy := 0
	for _, u := range d.Upstreams {
		if u.Status == "UP" {
			upHealthy++
		}
	}
	ev2 := fmt.Sprintf("源站正常 %d/%d；发布成功 %d/%d；CC/反自动化拦截 %d 次",
		upHealthy, len(d.Upstreams), d.Publish.Success, d.Publish.Total, f.BotAndCCBlocked)
	if f.BackupChecked {
		if f.HasValidBackup {
			ev2 += "；灾备有效"
		} else {
			ev2 += "；暂无成功备份"
		}
	}
	if f.DownUpstreams > 0 || f.ExpiredCerts > 0 || f.DownComponents > 0 {
		st2 = "FAIL"
	} else if f.DegradedUpstream > 0 || f.ExpiringCerts > 0 || d.Publish.Failed > 0 || (f.BackupChecked && !f.HasValidBackup) {
		st2 = "WARN"
	}
	rows = append(rows, ExecComplianceRow{
		DomainName: spec.ComplianceDomains[1].DomainName,
		Standard:   spec.ComplianceDomains[1].Standard,
		Evidence:   ev2,
		Status:     st2,
	})

	// 3. 数据防泄露与接口治理
	st3 := "PASS"
	ev3 := "本期未启用 API 防护统计（仅评估 Web 边界防泄露）"
	if f.IncludeAPI && d.API != nil {
		ev3 = fmt.Sprintf("识别敏感字段 %d 个；未认证敏感接口 %d 个；影子/僵尸接口 %d 个",
			f.APISensitiveCnt, f.APIUnauthSens, f.APIShadowOpen+f.APIZombie)
		if f.APIUnauthSens > 0 {
			st3 = "FAIL"
		} else if f.APIShadowOpen > 0 || f.APIZombie > 0 || f.APIHighWeak > 0 {
			st3 = "WARN"
		}
	}
	rows = append(rows, ExecComplianceRow{
		DomainName: spec.ComplianceDomains[2].DomainName,
		Standard:   spec.ComplianceDomains[2].Standard,
		Evidence:   ev3,
		Status:     st3,
	})

	// 4. 隐患排查与动态清零闭环
	st4 := "PASS"
	ev4 := fmt.Sprintf("安全事件已处置率 %.1f%%；未闭环高危系统告警 %d 条", 100.0-f.UnprocessedRate, f.OpenHighAlerts)
	if d.EventsTotal == 0 {
		ev4 = fmt.Sprintf("本期零 Web 攻击告警；未闭环高危系统告警 %d 条", f.OpenHighAlerts)
	}
	if f.IncludeAPI && d.API != nil && d.API.Weakness != nil {
		ev4 += fmt.Sprintf("；API 弱点超期 %d 项，复测通过 %d 次", f.APIOverdueWeak, d.API.Weakness.RetestPass)
	}
	if f.APIOverdueWeak > 0 || f.OpenHighAlerts > 0 {
		st4 = "FAIL"
	} else if (d.EventsTotal > 0 && f.UnprocessedRate > 30) || (d.API != nil && d.API.Weakness != nil && d.API.Weakness.RetestFail > 0) {
		st4 = "WARN"
	}
	rows = append(rows, ExecComplianceRow{
		DomainName: spec.ComplianceDomains[3].DomainName,
		Standard:   spec.ComplianceDomains[3].Standard,
		Evidence:   ev4,
		Status:     st4,
	})

	return rows
}

func buildExecGovernancePlan(d *ReportData, f execFacts, spec IndustrySpec) ExecGovernancePlan {
	var plan ExecGovernancePlan

	// 立即督办（1-7天）
	if f.HighUnblocked > 0 {
		plan.Immediate = append(plan.Immediate, fmt.Sprintf("召开专项核查，督促对存在 %d 起高危未阻断事件的系统完成应急防护策略切换与源码止血。", f.HighUnblocked))
	}
	if f.APIUnauthSens > 0 || f.APIOverdueWeak > 0 {
		plan.Immediate = append(plan.Immediate, fmt.Sprintf("向相关研发承建部门签发《客户研发整改版》专项整改单，限期 7 日内清零 %d 个未认证敏感接口及 %d 项超期弱点。", f.APIUnauthSens, f.APIOverdueWeak))
	}
	if f.DownUpstreams > 0 || f.ExpiredCerts > 0 || f.DownComponents > 0 {
		plan.Immediate = append(plan.Immediate, "责成信息中心运维团队立即排查故障源站/组件及过期证书，确保核心业务系统零中断运行。")
	}
	if len(plan.Immediate) == 0 {
		plan.Immediate = append(plan.Immediate, "本期未触发红灯紧急督办项，保持常态化安全值守与高危告警日清日结即可。")
	}

	// 短期推进（30天内）
	if f.ObserveModeApps > 0 {
		plan.ShortTerm = append(plan.ShortTerm, fmt.Sprintf("统筹业务方与安全运维团队完成 %d 个观察模式系统的基线验收，分批批准切换正式阻断模式。", f.ObserveModeApps))
	}
	if f.APIShadowOpen > 0 || f.APIZombie > 0 {
		plan.ShortTerm = append(plan.ShortTerm, fmt.Sprintf("开展接口资产专项清查，30 日内完成 %d 个影子接口补录认领与 %d 个僵尸接口下线封堵。", f.APIShadowOpen, f.APIZombie))
	}
	if f.ExpiringCerts > 0 {
		plan.ShortTerm = append(plan.ShortTerm, fmt.Sprintf("完成 %d 张临期 HTTPS 证书的续签采购与灰度替换，防止业务访问报错。", f.ExpiringCerts))
	}
	if len(plan.ShortTerm) == 0 {
		plan.ShortTerm = append(plan.ShortTerm, fmt.Sprintf("围绕%s合规重点，开展季度安全策略复盘与高危规则误报收敛优化。", spec.Name))
	}

	// 长效机制（季度/常态化）
	plan.LongTerm = append(plan.LongTerm,
		fmt.Sprintf("压实「谁主管谁负责、谁运行谁负责」责任制，将各业务系统安全评分、弱点按期整改率纳入季度网信考核与承建商运维考评。"),
		fmt.Sprintf("建立安全研发联动闭环：新上线业务与重大变更前须完成接口登记与安全准入校验，严格对标%s要求。", spec.RegulatoryBasis),
		"坚持每周/每月定期向管理层、运维组与研发团队分众推送对应视角安全报告，持续巩固安全运营透明度与治理效能。",
	)
	return plan
}

func dimLight(score, max int) string {
	if max <= 0 {
		return LightGreen
	}
	ratio := float64(score) / float64(max)
	if ratio < 0.6 {
		return LightRed
	}
	if ratio < 0.85 {
		return LightYellow
	}
	return LightGreen
}

func clampScore(v int) int {
	if v < 0 {
		return 0
	}
	if v > 100 {
		return 100
	}
	return v
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func joinOrDefault(parts []string, def string) string {
	if len(parts) == 0 {
		return def
	}
	return strings.Join(parts, "；")
}
