package reports

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jiuzhang-waf/server/internal/wafrules"
)

// 客户研发整改版（DEV）数据结构定义与三视角增量采集逻辑：
//   - DEV：按应用+接口+攻击类型聚合风险（含触发参数、规则 ID、CVE/CNNVD、代码级修复方案）、
//          脱敏排障线索（含 request_id）、技术栈 CVE 预警、全量未闭环 API 弱点与精确涉敏字段路径；
//   - OPS：系统告警汇总与未闭环明细、灾备与离线规则包状态、观察模式应用、命中规则运维调优建议、三档运维行动清单；
//   - EXEC：复用 OPS 运维底座 + 按应用聚合红黑榜 + 确定性评分/三大底线/行业合规对标/督办清单。

// DevWebRiskItem 按「应用 + 方法 + 路径 + 攻击类型」聚合的研发级 Web 风险条目。
type DevWebRiskItem struct {
	AppName        string           `json:"app_name"`
	TechnicalOwner string           `json:"technical_owner"`
	Method         string           `json:"method"`
	Path           string           `json:"path"`
	AttackType     string           `json:"attack_type"`
	MaxSeverity    string           `json:"max_severity"`
	Priority       string           `json:"priority"` // P0 / P1 / P2
	TotalHits      int64            `json:"total_hits"`
	BlockedHits    int64            `json:"blocked_hits"`
	UnblockedHits  int64            `json:"unblocked_hits"` // 观察模式放行次数（>0 标红）
	MatchedVars    []string         `json:"matched_vars"`   // 消毒后的触发参数位置（TOP 3）
	RuleIDs        []int            `json:"rule_ids"`       // 命中规则 ID（TOP 3）
	VulnIDs        []string         `json:"vuln_ids"`       // 关联 CVE / CNNVD 编号
	Guide          RemediationGuide `json:"guide"`          // 确定性风险说明、修复方案与验证要点
}

// DevTraceSample 面向研发日志排查的脱敏高危事件线索（含 request_id，无原始载荷）。
type DevTraceSample struct {
	OccurredAt      time.Time `json:"occurred_at"`
	RequestID       string    `json:"request_id"`
	AppName         string    `json:"app_name"`
	Method          string    `json:"method"`
	Path            string    `json:"path"`
	AttackType      string    `json:"attack_type"`
	Severity        string    `json:"severity"`
	Action          string    `json:"action"`
	RuleID          int       `json:"rule_id"`
	MatchedVariable string    `json:"matched_variable"`
}

// DevTechVuln 匹配所选应用技术栈的高危漏洞情报（vuln_advisories JOIN application_technologies）。
type DevTechVuln struct {
	AppName   string   `json:"app_name"`
	TechName  string   `json:"tech_name"`
	CVEID     string   `json:"cve_id"`
	Severity  string   `json:"severity"`
	CVSSScore *float64 `json:"cvss_score,omitempty"`
	Title     string   `json:"title"`
}

// DevAPIWeakness 面向研发的未闭环 API 弱点明细（含归属应用、方法路径与修复指引）。
type DevAPIWeakness struct {
	AppName      string           `json:"app_name"`
	Method       string           `json:"method"`
	Path         string           `json:"path"`
	WeaknessCode string           `json:"weakness_code"`
	WeaknessName string           `json:"weakness_name"`
	Category     string           `json:"category"`
	Severity     string           `json:"severity"`
	Priority     string           `json:"priority"`
	Status       string           `json:"status"`
	Owner        string           `json:"owner"`
	DueDate      *time.Time       `json:"due_date,omitempty"`
	Overdue      bool             `json:"overdue"`
	TriggerCount int              `json:"trigger_count"`
	Guide        RemediationGuide `json:"guide"`
}

// DevAPIRiskGroup 按「应用 + 端点 + 发现类型」聚合的 API 运行时高危风险。
type DevAPIRiskGroup struct {
	AppName     string           `json:"app_name"`
	Method      string           `json:"method"`
	Path        string           `json:"path"`
	FindingType string           `json:"finding_type"`
	MaxSeverity string           `json:"max_severity"`
	Priority    string           `json:"priority"`
	OpenCount   int64            `json:"open_count"`
	RangeCount  int64            `json:"range_count"`
	Guide       RemediationGuide `json:"guide"`
}

// DevSensitiveField 涉敏接口的精确字段定位（不含真实敏感值）。
type DevSensitiveField struct {
	AppName        string `json:"app_name"`
	Method         string `json:"method"`
	Path           string `json:"path"`
	Direction      string `json:"direction"` // REQUEST / RESPONSE
	StructuredPath string `json:"structured_path"`
	DataType       string `json:"data_type"`
}

// DevPriorityCounts 研发整改优先级计数汇总。
type DevPriorityCounts struct {
	P0 int `json:"p0"`
	P1 int `json:"p1"`
	P2 int `json:"p2"`
}

// DevReportExt 客户研发整改版扩展数据。
type DevReportExt struct {
	Industry           IndustrySpec        `json:"industry"`
	Counts             DevPriorityCounts   `json:"counts"`
	UnblockedHighCount int64               `json:"unblocked_high_count"`
	WebRisks           []DevWebRiskItem    `json:"web_risks"`
	TraceSamples       []DevTraceSample    `json:"trace_samples"`
	TechVulns          []DevTechVuln       `json:"tech_vulns"`
	APIWeaknesses      []DevAPIWeakness    `json:"api_weaknesses"`
	APIRiskGroups      []DevAPIRiskGroup   `json:"api_risk_groups"`
	SensitiveFields    []DevSensitiveField `json:"sensitive_fields"`
}

// collectAudienceExt 按报告受众视角执行差异化增量采集。
// COMPREHENSIVE 视角直接返回 nil，保持旧报告零额外开销。
func (c *Collector) collectAudienceExt(ctx context.Context, d *ReportData, appIDs []uuid.UUID) error {
	switch NormalizeAudience(d.Audience) {
	case AudienceDev:
		return c.collectDevExt(ctx, d, appIDs)
	case AudienceOps:
		if err := c.collectOpsExt(ctx, d, true); err != nil {
			return err
		}
		d.Ops.Actions = BuildOpsActionPlan(d)
		return nil
	case AudienceExec:
		if err := c.collectOpsExt(ctx, d, false); err != nil {
			return err
		}
		cards, err := c.collectExecAppScorecards(ctx, d, appIDs)
		if err != nil {
			return err
		}
		d.Exec = BuildExecReport(d, cards)
		return nil
	default:
		return nil
	}
}

// ---------- DEV 采集 ----------

func (c *Collector) collectDevExt(ctx context.Context, d *ReportData, appIDs []uuid.UUID) error {
	dev := &DevReportExt{
		Industry: GetIndustrySpec(d.IndustryProfile),
	}
	d.Dev = dev

	if ContentScopeIncludesWeb(d.ContentScope) {
		if err := c.collectDevWebRisks(ctx, d, dev, appIDs); err != nil {
			return fmt.Errorf("collect dev web risks: %w", err)
		}
		if err := c.collectDevTraceSamples(ctx, d, dev, appIDs); err != nil {
			return fmt.Errorf("collect dev trace samples: %w", err)
		}
	}
	if err := c.collectDevTechVulns(ctx, d, dev, appIDs); err != nil {
		return fmt.Errorf("collect dev tech vulns: %w", err)
	}
	if d.API != nil && ContentScopeIncludesAPI(d.ContentScope) {
		if err := c.collectDevAPIExt(ctx, d, dev, appIDs); err != nil {
			return fmt.Errorf("collect dev api ext: %w", err)
		}
	}

	// 汇总 P0/P1/P2 整改任务数
	for _, r := range dev.WebRisks {
		addPriorityCount(&dev.Counts, r.Priority)
		if (r.MaxSeverity == "CRITICAL" || r.MaxSeverity == "HIGH") && r.UnblockedHits > 0 {
			dev.UnblockedHighCount += r.UnblockedHits
		}
	}
	for _, w := range dev.APIWeaknesses {
		addPriorityCount(&dev.Counts, w.Priority)
	}
	for _, g := range dev.APIRiskGroups {
		addPriorityCount(&dev.Counts, g.Priority)
	}
	return nil
}

func addPriorityCount(c *DevPriorityCounts, p string) {
	switch p {
	case "P0":
		c.P0++
	case "P1":
		c.P1++
	default:
		c.P2++
	}
}

type devRiskKey struct {
	app        string
	method     string
	path       string
	attackType string
}

// collectDevWebRisks 聚合 Web 风险接口（先聚合事件，再关联规则匹配与 CVE/CNNVD，避免规则多命中放大计数）。
func (c *Collector) collectDevWebRisks(ctx context.Context, d *ReportData, dev *DevReportExt, appIDs []uuid.UUID) error {
	where, args := eventScope(d, appIDs)
	ownerByName := make(map[string]string, len(d.Applications))
	for _, a := range d.Applications {
		ownerByName[a.Name] = a.TechnicalOwner
	}

	rows, err := c.db.Query(ctx, fmt.Sprintf(`
SELECT COALESCE(NULLIF(application_name_snapshot,''),'未知应用') AS app_name,
       request_method, request_path, attack_type,
       CASE
         WHEN bool_or(severity = 'CRITICAL') THEN 'CRITICAL'
         WHEN bool_or(severity = 'HIGH')     THEN 'HIGH'
         WHEN bool_or(severity = 'MEDIUM')   THEN 'MEDIUM'
         WHEN bool_or(severity = 'LOW')      THEN 'LOW'
         ELSE 'INFO'
       END AS max_sev,
       count(*) AS total_hits,
       count(*) FILTER (WHERE action = 'BLOCK') AS blocked_hits,
       count(*) FILTER (WHERE action <> 'BLOCK') AS unblocked_hits
FROM security_events
WHERE %s AND request_path <> ''
GROUP BY 1, 2, 3, 4
ORDER BY
  CASE WHEN bool_or(severity IN ('CRITICAL','HIGH')) AND count(*) FILTER (WHERE action <> 'BLOCK') > 0 THEN 0
       WHEN bool_or(severity = 'CRITICAL') THEN 1
       WHEN bool_or(severity = 'HIGH') THEN 2
       WHEN bool_or(severity = 'MEDIUM') THEN 3
       ELSE 4 END,
  total_hits DESC
LIMIT 30`, where), args...)
	if err != nil {
		return err
	}
	defer rows.Close()

	keyIndex := make(map[devRiskKey]int, 30)
	for rows.Next() {
		var item DevWebRiskItem
		var rawPath string
		if err := rows.Scan(&item.AppName, &item.Method, &rawPath, &item.AttackType,
			&item.MaxSeverity, &item.TotalHits, &item.BlockedHits, &item.UnblockedHits); err != nil {
			return err
		}
		item.TechnicalOwner = ownerByName[item.AppName]
		item.Guide = LookupWebRemediation(item.AttackType)
		item.Priority = ComputeDevPriority(item.MaxSeverity, item.UnblockedHits, false, item.Guide.DefaultPriority)
		item.Path = truncateRunes(rawPath, 100)
		idx := len(dev.WebRisks)
		dev.WebRisks = append(dev.WebRisks, item)
		keyIndex[devRiskKey{item.AppName, item.Method, rawPath, item.AttackType}] = idx
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if len(dev.WebRisks) == 0 {
		return nil
	}

	// 二次查询规则 ID 与触发参数位置（带 event_occurred_at 分区键裁剪）
	mWhere := `e.occurred_at >= $1 AND e.occurred_at < $2 AND m.event_occurred_at >= $1 AND m.event_occurred_at < $2`
	mArgs := []interface{}{d.RangeStart, d.RangeEnd}
	if len(appIDs) > 0 {
		mWhere += ` AND e.application_id = ANY($3)`
		mArgs = append(mArgs, appIDs)
	}
	mRows, err := c.db.Query(ctx, fmt.Sprintf(`
SELECT COALESCE(NULLIF(e.application_name_snapshot,''),'未知应用'),
       e.request_method, e.request_path, e.attack_type,
       m.rule_id, m.matched_variable, count(*) AS cnt
FROM security_event_matches m
JOIN security_events e ON e.id = m.event_id AND e.occurred_at = m.event_occurred_at
WHERE %s AND e.request_path <> '' AND m.rule_id > 0
GROUP BY 1, 2, 3, 4, 5, 6
ORDER BY cnt DESC
LIMIT 400`, mWhere), mArgs...)
	if err != nil {
		return err
	}
	defer mRows.Close()

	allRuleIDs := make(map[int]struct{})
	for mRows.Next() {
		var appName, method, rawPath, atk, mvar string
		var ruleID int
		var cnt int64
		if err := mRows.Scan(&appName, &method, &rawPath, &atk, &ruleID, &mvar, &cnt); err != nil {
			return err
		}
		idx, ok := keyIndex[devRiskKey{appName, method, rawPath, atk}]
		if !ok {
			continue
		}
		allRuleIDs[ruleID] = struct{}{}
		it := &dev.WebRisks[idx]
		if len(it.RuleIDs) < 3 && !containsInt(it.RuleIDs, ruleID) {
			it.RuleIDs = append(it.RuleIDs, ruleID)
		}
		if cleanVar := sanitizeMatchedVariable(mvar); cleanVar != "" && len(it.MatchedVars) < 3 && !containsStr(it.MatchedVars, cleanVar) {
			it.MatchedVars = append(it.MatchedVars, cleanVar)
		}
	}
	if err := mRows.Err(); err != nil {
		return err
	}

	// 反查命中规则关联的 CVE / CNNVD 编号（waf_rules + custom_rules）
	if len(allRuleIDs) > 0 {
		ids := make([]int, 0, len(allRuleIDs))
		for id := range allRuleIDs {
			ids = append(ids, id)
		}
		vulnMap, err := c.lookupRuleVulnIDs(ctx, ids)
		if err != nil {
			return err
		}
		for i := range dev.WebRisks {
			seen := make(map[string]struct{})
			for _, rid := range dev.WebRisks[i].RuleIDs {
				for _, vid := range vulnMap[rid] {
					if _, dup := seen[vid]; !dup && len(dev.WebRisks[i].VulnIDs) < 6 {
						seen[vid] = struct{}{}
						dev.WebRisks[i].VulnIDs = append(dev.WebRisks[i].VulnIDs, vid)
					}
				}
			}
		}
	}
	return nil
}

// lookupRuleVulnIDs 查询规则关联的 CVE/CNNVD 编号（waf_rules 与 custom_rules 合并去重）。
func (c *Collector) lookupRuleVulnIDs(ctx context.Context, ruleIDs []int) (map[int][]string, error) {
	rows, err := c.db.Query(ctx, `
SELECT rule_id, cve_ids, cnnvd_ids FROM waf_rules
WHERE rule_id = ANY($1) AND (jsonb_array_length(cve_ids) > 0 OR jsonb_array_length(cnnvd_ids) > 0)
UNION ALL
SELECT rule_id, cve_ids, cnnvd_ids FROM custom_rules
WHERE rule_id = ANY($1) AND (jsonb_array_length(cve_ids) > 0 OR jsonb_array_length(cnnvd_ids) > 0)`, ruleIDs)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make(map[int][]string)
	for rows.Next() {
		var rid int
		var cveRaw, cnnvdRaw []byte
		if err := rows.Scan(&rid, &cveRaw, &cnnvdRaw); err != nil {
			return nil, err
		}
		var cves, cnnvds []string
		_ = json.Unmarshal(cveRaw, &cves)
		_ = json.Unmarshal(cnnvdRaw, &cnnvds)
		for _, v := range append(cves, cnnvds...) {
			v = strings.TrimSpace(v)
			if v != "" && !containsStr(out[rid], v) {
				out[rid] = append(out[rid], v)
			}
		}
	}
	return out, rows.Err()
}

// collectDevTraceSamples 研发排障线索 TOP20（带 request_id 与触发参数，不含载荷）。
func (c *Collector) collectDevTraceSamples(ctx context.Context, d *ReportData, dev *DevReportExt, appIDs []uuid.UUID) error {
	where := `e.occurred_at >= $1 AND e.occurred_at < $2`
	args := []interface{}{d.RangeStart, d.RangeEnd}
	if len(appIDs) > 0 {
		where += ` AND e.application_id = ANY($3)`
		args = append(args, appIDs)
	}
	rows, err := c.db.Query(ctx, fmt.Sprintf(`
SELECT e.occurred_at, e.request_id,
       COALESCE(NULLIF(e.application_name_snapshot,''),'未知应用'),
       e.request_method, e.request_path, e.attack_type, e.severity, e.action,
       COALESCE(m.rule_id, 0), COALESCE(m.matched_variable, '')
FROM security_events e
LEFT JOIN LATERAL (
  SELECT rule_id, matched_variable FROM security_event_matches
  WHERE event_id = e.id AND event_occurred_at = e.occurred_at
  ORDER BY anomaly_score DESC, rule_id ASC LIMIT 1
) m ON TRUE
WHERE %s
ORDER BY CASE WHEN e.severity IN ('CRITICAL','HIGH') AND e.action <> 'BLOCK' THEN 0
              WHEN e.severity IN ('CRITICAL','HIGH') THEN 1
              ELSE 2 END,
         e.occurred_at DESC
LIMIT 20`, where), args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var s DevTraceSample
		var mvar string
		if err := rows.Scan(&s.OccurredAt, &s.RequestID, &s.AppName, &s.Method, &s.Path,
			&s.AttackType, &s.Severity, &s.Action, &s.RuleID, &mvar); err != nil {
			return err
		}
		s.Path = truncateRunes(s.Path, 80)
		s.MatchedVariable = sanitizeMatchedVariable(mvar)
		dev.TraceSamples = append(dev.TraceSamples, s)
	}
	return rows.Err()
}

// collectDevTechVulns 匹配所选应用技术栈的高危漏洞情报（TOP 15）。
func (c *Collector) collectDevTechVulns(ctx context.Context, d *ReportData, dev *DevReportExt, appIDs []uuid.UUID) error {
	where := `a.deleted_at IS NULL AND v.severity IN ('CRITICAL', 'HIGH')`
	args := []interface{}{}
	if len(appIDs) > 0 {
		where += ` AND t.application_id = ANY($1)`
		args = append(args, appIDs)
	}
	rows, err := c.db.Query(ctx, fmt.Sprintf(`
SELECT a.name, t.tech_name, v.cve_id, v.severity, v.cvss_score, v.title
FROM application_technologies t
JOIN applications a ON a.id = t.application_id
JOIN vuln_advisories v ON v.tech_tags ? t.tech_name
WHERE %s
ORDER BY CASE WHEN v.severity = 'CRITICAL' THEN 0 ELSE 1 END,
         v.cvss_score DESC NULLS LAST,
         v.published_at DESC NULLS LAST
LIMIT 15`, where), args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var item DevTechVuln
		if err := rows.Scan(&item.AppName, &item.TechName, &item.CVEID, &item.Severity, &item.CVSSScore, &item.Title); err != nil {
			return err
		}
		item.Title = truncateRunes(item.Title, 140)
		dev.TechVulns = append(dev.TechVulns, item)
	}
	return rows.Err()
}

// collectDevAPIExt 面向研发的 API 弱点、高危发现聚合与涉敏精确字段路径。
func (c *Collector) collectDevAPIExt(ctx context.Context, d *ReportData, dev *DevReportExt, appIDs []uuid.UUID) error {
	// 1. 全量未闭环 API 弱点（TOP 30，超期与严重/高危优先）
	condE, condArgs := appCond(appIDs, "e.application_id", 3)
	wArgs := append([]interface{}{weaknessOpenStatuses, d.RangeEnd}, condArgs...)
	wRows, err := c.db.Query(ctx, `
SELECT COALESCE(a.name, '未知应用'), COALESCE(e.http_method, '-'), COALESCE(e.normalized_path, '-'),
       w.weakness_code, COALESCE(NULLIF(w.weakness_name,''), w.weakness_code),
       w.category, w.severity, w.status, w.owner, w.due_date, w.trigger_count,
       (w.due_date IS NOT NULL AND w.due_date < $2) AS overdue
FROM api_weaknesses w
LEFT JOIN api_endpoints e ON e.id = w.endpoint_id
LEFT JOIN applications a ON a.id = e.application_id
WHERE w.status = ANY($1)`+condE+`
ORDER BY overdue DESC,
         CASE w.severity WHEN 'CRITICAL' THEN 0 WHEN 'HIGH' THEN 1 WHEN 'MEDIUM' THEN 2 ELSE 3 END,
         w.due_date ASC NULLS LAST, w.trigger_count DESC
LIMIT 30`, wArgs...)
	if err != nil {
		return err
	}
	defer wRows.Close()
	for wRows.Next() {
		var it DevAPIWeakness
		if err := wRows.Scan(&it.AppName, &it.Method, &it.Path, &it.WeaknessCode, &it.WeaknessName,
			&it.Category, &it.Severity, &it.Status, &it.Owner, &it.DueDate, &it.TriggerCount, &it.Overdue); err != nil {
			return err
		}
		it.Path = truncateRunes(it.Path, 100)
		it.Guide = LookupAPIRemediation(it.WeaknessCode)
		it.Priority = ComputeDevPriority(it.Severity, 0, it.Overdue, it.Guide.DefaultPriority)
		dev.APIWeaknesses = append(dev.APIWeaknesses, it)
	}
	if err := wRows.Err(); err != nil {
		return err
	}

	// 2. API 运行时风险发现按端点+发现类型聚合（TOP 20，高危与未关闭优先）
	condF, condFArgs := appCond(appIDs, "e.application_id", 4)
	fArgs := append([]interface{}{d.RangeStart, d.RangeEnd, findingOpenStatuses}, condFArgs...)
	fRows, err := c.db.Query(ctx, `
SELECT COALESCE(a.name, '未知应用'), e.http_method, e.normalized_path, f.finding_type,
       CASE
         WHEN bool_or(f.severity = 'CRITICAL') THEN 'CRITICAL'
         WHEN bool_or(f.severity = 'HIGH')     THEN 'HIGH'
         WHEN bool_or(f.severity = 'MEDIUM')   THEN 'MEDIUM'
         WHEN bool_or(f.severity = 'LOW')      THEN 'LOW'
         ELSE 'INFO'
       END AS max_sev,
       count(*) FILTER (WHERE f.status = ANY($3)) AS open_cnt,
       count(*) AS range_cnt
FROM api_runtime_findings f
JOIN api_endpoints e ON e.id = f.endpoint_id
LEFT JOIN applications a ON a.id = e.application_id
WHERE f.created_at >= $1 AND f.created_at < $2`+condF+`
GROUP BY 1, 2, 3, 4
ORDER BY CASE WHEN bool_or(f.severity = 'CRITICAL') THEN 0 WHEN bool_or(f.severity = 'HIGH') THEN 1 WHEN bool_or(f.severity = 'MEDIUM') THEN 2 ELSE 3 END,
         open_cnt DESC, range_cnt DESC
LIMIT 20`, fArgs...)
	if err != nil {
		return err
	}
	defer fRows.Close()
	for fRows.Next() {
		var g DevAPIRiskGroup
		if err := fRows.Scan(&g.AppName, &g.Method, &g.Path, &g.FindingType, &g.MaxSeverity, &g.OpenCount, &g.RangeCount); err != nil {
			return err
		}
		g.Path = truncateRunes(g.Path, 100)
		g.Guide = LookupAPIRemediation(g.FindingType)
		g.Priority = ComputeDevPriority(g.MaxSeverity, g.OpenCount, false, g.Guide.DefaultPriority)
		dev.APIRiskGroups = append(dev.APIRiskGroups, g)
	}
	if err := fRows.Err(); err != nil {
		return err
	}

	// 3. 涉敏接口精确字段定位（TOP 25）
	condS, condSArgs := appCond(appIDs, "e.application_id", 1)
	sRows, err := c.db.Query(ctx, `
SELECT COALESCE(a.name, '未知应用'), e.http_method, e.normalized_path,
       f.direction, f.structured_path, f.data_type
FROM api_sensitive_fields f
JOIN api_endpoints e ON e.id = f.endpoint_id
LEFT JOIN applications a ON a.id = e.application_id
WHERE TRUE`+condS+`
ORDER BY CASE WHEN f.data_type IN ('password','credential','token','jwt','id_card','bank_card') THEN 0 ELSE 1 END,
         e.hit_count DESC, f.structured_path ASC
LIMIT 25`, condSArgs...)
	if err != nil {
		return err
	}
	defer sRows.Close()
	for sRows.Next() {
		var sf DevSensitiveField
		if err := sRows.Scan(&sf.AppName, &sf.Method, &sf.Path, &sf.Direction, &sf.StructuredPath, &sf.DataType); err != nil {
			return err
		}
		sf.Path = truncateRunes(sf.Path, 90)
		sf.StructuredPath = truncateRunes(sf.StructuredPath, 90)
		dev.SensitiveFields = append(dev.SensitiveFields, sf)
	}
	return sRows.Err()
}

// ---------- OPS 采集（EXEC 亦复用告警/备份/规则包底座） ----------

func (c *Collector) collectOpsExt(ctx context.Context, d *ReportData, includeTunings bool) error {
	ops := &OpsReportExt{}
	d.Ops = ops

	for _, a := range d.Applications {
		if strings.EqualFold(a.ProtectionMode, "OBSERVE") {
			ops.ObserveModeApps = append(ops.ObserveModeApps, a)
		}
	}

	if err := c.collectOpsAlerts(ctx, d, ops); err != nil {
		return fmt.Errorf("collect ops alerts: %w", err)
	}
	if err := c.collectOpsBackup(ctx, d, ops); err != nil {
		return fmt.Errorf("collect ops backup: %w", err)
	}
	if err := c.collectOpsRulePack(ctx, ops); err != nil {
		return fmt.Errorf("collect ops rule pack: %w", err)
	}

	if includeTunings && len(d.TopRules) > 0 {
		ops.RuleTunings = make([]OpsRuleTuning, 0, len(d.TopRules))
		for _, r := range d.TopRules {
			detail := wafrules.DescribeRule(wafrules.RuleDescribeInput{
				RuleID: r.RuleID,
				Name:   r.RuleName,
			})
			ops.RuleTunings = append(ops.RuleTunings, OpsRuleTuning{
				RuleID:       r.RuleID,
				RuleName:     RuleDisplayName(r.RuleID, r.RuleName),
				Hits:         r.Hits,
				Summary:      truncateRunes(detail.Summary, 160),
				TuningAdvice: truncateRunes(detail.TuningAdvice, 200),
			})
		}
	}
	return nil
}

func (c *Collector) collectOpsAlerts(ctx context.Context, d *ReportData, ops *OpsReportExt) error {
	if err := c.db.QueryRow(ctx, `
SELECT count(*) FILTER (WHERE first_seen_at >= $1 AND first_seen_at < $2),
       count(*) FILTER (WHERE status = 'RESOLVED' AND resolved_at >= $1 AND resolved_at < $2),
       count(*) FILTER (WHERE status IN ('OPEN','ACKNOWLEDGED')),
       count(*) FILTER (WHERE status IN ('OPEN','ACKNOWLEDGED') AND severity = 'CRITICAL'),
       count(*) FILTER (WHERE status IN ('OPEN','ACKNOWLEDGED') AND severity = 'HIGH'),
       count(*) FILTER (WHERE status IN ('OPEN','ACKNOWLEDGED') AND severity = 'MEDIUM')
FROM system_alerts`, d.RangeStart, d.RangeEnd).
		Scan(&ops.Alerts.NewInRange, &ops.Alerts.ResolvedInRange,
			&ops.Alerts.OpenTotal, &ops.Alerts.OpenCritical, &ops.Alerts.OpenHigh, &ops.Alerts.OpenMedium); err != nil {
		return err
	}

	rows, err := c.db.Query(ctx, `
SELECT alert_type, severity, component, title, status, occurrence_count, last_seen_at
FROM system_alerts
WHERE status IN ('OPEN','ACKNOWLEDGED')
ORDER BY CASE severity WHEN 'CRITICAL' THEN 0 WHEN 'HIGH' THEN 1 WHEN 'MEDIUM' THEN 2 WHEN 'LOW' THEN 3 ELSE 4 END,
         last_seen_at DESC
LIMIT 15`)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var it OpsAlertItem
		if err := rows.Scan(&it.AlertType, &it.Severity, &it.Component, &it.Title,
			&it.Status, &it.OccurrenceCount, &it.LastSeenAt); err != nil {
			return err
		}
		it.Title = truncateRunes(it.Title, 120)
		ops.Alerts.OpenList = append(ops.Alerts.OpenList, it)
	}
	return rows.Err()
}

func (c *Collector) collectOpsBackup(ctx context.Context, d *ReportData, ops *OpsReportExt) error {
	ops.Backup.Checked = true
	if err := c.db.QueryRow(ctx, `
SELECT count(*) FILTER (WHERE status = 'FAILED' AND requested_at >= $1 AND requested_at < $2)
FROM backup_jobs`, d.RangeStart, d.RangeEnd).Scan(&ops.Backup.FailedInRange); err != nil {
		return err
	}
	var finishedAt *time.Time
	var bType string
	var verified bool
	err := c.db.QueryRow(ctx, `
SELECT COALESCE(finished_at, requested_at), backup_type, verified
FROM backup_jobs
WHERE status = 'SUCCESS'
ORDER BY COALESCE(finished_at, requested_at) DESC
LIMIT 1`).Scan(&finishedAt, &bType, &verified)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	if err == nil {
		ops.Backup.LatestSuccessAt = finishedAt
		ops.Backup.LatestType = bType
		ops.Backup.LatestVerified = verified
	}
	return nil
}

func (c *Collector) collectOpsRulePack(ctx context.Context, ops *OpsReportExt) error {
	var ver, crs string
	var appliedAt *time.Time
	err := c.db.QueryRow(ctx, `
SELECT rulepack_version, crs_version, applied_at
FROM waf_rule_packs
WHERE status = 'APPLIED'
LIMIT 1`).Scan(&ver, &crs, &appliedAt)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	if err == nil {
		ops.RulePack = OpsRulePackInfo{Version: ver, CRSVersion: crs, AppliedAt: appliedAt}
	}
	return nil
}

// ---------- EXEC 按业务系统责任红黑榜聚合 ----------

func (c *Collector) collectExecAppScorecards(ctx context.Context, d *ReportData, appIDs []uuid.UUID) ([]ExecAppScorecard, error) {
	if len(d.Applications) == 0 {
		return nil, nil
	}
	byID := make(map[uuid.UUID]int, len(d.Applications))
	cards := make([]ExecAppScorecard, 0, len(d.Applications))
	ids := make([]uuid.UUID, 0, len(d.Applications))
	for _, a := range d.Applications {
		byID[a.ID] = len(cards)
		ids = append(ids, a.ID)
		cards = append(cards, ExecAppScorecard{
			AppCode:        a.Code,
			AppName:        a.Name,
			BusinessOwner:  a.BusinessOwner,
			TechnicalOwner: a.TechnicalOwner,
			ProtectionMode: a.ProtectionMode,
		})
	}

	if ContentScopeIncludesWeb(d.ContentScope) {
		rows, err := c.db.Query(ctx, `
SELECT application_id,
       count(*),
       count(*) FILTER (WHERE action = 'BLOCK'),
       count(*) FILTER (WHERE severity IN ('HIGH','CRITICAL')),
       count(*) FILTER (WHERE severity IN ('HIGH','CRITICAL') AND action <> 'BLOCK')
FROM security_events
WHERE occurred_at >= $1 AND occurred_at < $2 AND application_id = ANY($3)
GROUP BY 1`, d.RangeStart, d.RangeEnd, ids)
		if err != nil {
			return nil, fmt.Errorf("collect exec app events: %w", err)
		}
		defer rows.Close()
		for rows.Next() {
			var aid uuid.UUID
			var total, blocked, high, highUnb int64
			if err := rows.Scan(&aid, &total, &blocked, &high, &highUnb); err != nil {
				return nil, err
			}
			if idx, ok := byID[aid]; ok {
				cards[idx].EventsTotal = total
				cards[idx].EventsBlocked = blocked
				cards[idx].HighSeverity = high
				cards[idx].HighUnblocked = highUnb
			}
		}
		if err := rows.Err(); err != nil {
			return nil, err
		}
	}

	if d.API != nil && ContentScopeIncludesAPI(d.ContentScope) {
		// 按应用聚合未闭环与超期弱点数
		wRows, err := c.db.Query(ctx, `
SELECT e.application_id,
       count(*),
       count(*) FILTER (WHERE w.due_date IS NOT NULL AND w.due_date < $1)
FROM api_weaknesses w
JOIN api_endpoints e ON e.id = w.endpoint_id
WHERE w.status = ANY($2) AND e.application_id = ANY($3)
GROUP BY 1`, d.RangeEnd, weaknessOpenStatuses, ids)
		if err != nil {
			return nil, fmt.Errorf("collect exec app weaknesses: %w", err)
		}
		defer wRows.Close()
		for wRows.Next() {
			var aid uuid.UUID
			var openCnt, overdueCnt int64
			if err := wRows.Scan(&aid, &openCnt, &overdueCnt); err != nil {
				return nil, err
			}
			if idx, ok := byID[aid]; ok {
				cards[idx].OpenWeaknesses = openCnt
				cards[idx].OverdueWeak = overdueCnt
			}
		}
		if err := wRows.Err(); err != nil {
			return nil, err
		}

		// 按应用聚合未关闭影子接口数
		sRows, err := c.db.Query(ctx, `
SELECT e.application_id, count(DISTINCT e.id)
FROM api_runtime_findings f
JOIN api_endpoints e ON e.id = f.endpoint_id
WHERE f.finding_type = 'SHADOW' AND f.status = ANY($1) AND e.application_id = ANY($2)
GROUP BY 1`, findingOpenStatuses, ids)
		if err != nil {
			return nil, fmt.Errorf("collect exec app shadow: %w", err)
		}
		defer sRows.Close()
		for sRows.Next() {
			var aid uuid.UUID
			var cnt int64
			if err := sRows.Scan(&aid, &cnt); err != nil {
				return nil, err
			}
			if idx, ok := byID[aid]; ok {
				cards[idx].ShadowAPIs = cnt
			}
		}
		if err := sRows.Err(); err != nil {
			return nil, err
		}
	}

	// 稳定排序留给 evaluateAppScorecards，此处先按应用名保序
	sort.SliceStable(cards, func(i, j int) bool { return cards[i].AppName < cards[j].AppName })
	return cards, nil
}

func containsInt(s []int, v int) bool {
	for _, x := range s {
		if x == v {
			return true
		}
	}
	return false
}

func containsStr(s []string, v string) bool {
	for _, x := range s {
		if x == v {
			return true
		}
	}
	return false
}
