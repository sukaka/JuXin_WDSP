package reports

import (
	"fmt"
	"strings"
)

// 专属受众视角 Word（.docx）报告渲染（EXEC 领导决策专报 / DEV 客户研发整改版 / OPS 安全运维运营版）。
// 复用 docxDoc 的标题、标红表格、PNG 图表嵌入与竖/横向 A4 页面切换，原生可编辑，适配国企公文简报二次编撰场景。

const (
	docxNavyHex  = "1B365D"
	docxGreenHex = "15803D"
	docxAmberHex = "B45309"
	docxRedHex   = "C62828"
)

func lightHex(light string) string {
	switch light {
	case LightRed, "FAIL", "P0":
		return docxRedHex
	case LightYellow, "WARN", "P1":
		return docxAmberHex
	case LightGreen, "PASS":
		return docxGreenHex
	default:
		return docxNavyHex
	}
}

func (d *docxDoc) subHeading(text string) {
	_, err := d.doc.AddHeading(text, 2)
	d.setErr(err)
}

func (d *docxDoc) colorLine(hex string, bold bool, text string) {
	p := d.doc.AddParagraph("")
	run := p.AddText(text).Color(hex)
	if bold {
		run.Bold(true)
	}
}

func (d *docxDoc) bullet(prefix, body string) {
	p := d.doc.AddParagraph("")
	p.AddText("• " + prefix).Bold(true)
	if body != "" {
		p.AddText(body)
	}
}

func (d *docxDoc) coverAudience(tpl *Template, data *ReportData, reportNo, aud string) {
	if !tpl.Show(SectionCover) {
		return
	}
	spec := GetIndustrySpec(data.IndustryProfile)
	footerNotice := strings.TrimSpace(tpl.FooterText)
	if footerNotice == "" && aud == AudienceExec {
		footerNotice = spec.ExecClassificationNote
	}
	if footerNotice != "" && aud == AudienceExec {
		d.colorLine(docxRedHex, true, footerNotice)
	}
	_, err := d.doc.AddHeading(tpl.ProductName+" · "+AudienceCoverTitle(aud), 0)
	d.setErr(err)
	d.colorLine(docxNavyHex, true, strings.TrimSpace(tpl.LogoText+"    "+tpl.CompanyName))
	d.line(AudienceSubtitle(aud))
	d.line(fmt.Sprintf("适用行业：%s    内容范围：%s", spec.BadgeLabel, ContentScopeName(data.ContentScope)))
	d.line(fmt.Sprintf("报告周期：%s 至 %s（%s）",
		data.RangeStart.Format("2006-01-02"), data.RangeEnd.Format("2006-01-02"), ReportTypeName(data.ReportType)))
	d.colorLine(docxNavyHex, true, "报告编号："+reportNo)
	d.line(fmt.Sprintf("编制：%s    审核：%s    出具时间：%s UTC",
		orDash(tpl.PreparedBy), orDash(tpl.ReviewedBy), data.GeneratedAt.Format("2006-01-02 15:04")))
	d.doc.AddPageBreak()
}

func (d *docxDoc) bodyAudience(tpl *Template, data *ReportData, reportNo string, charts *MainCharts, aud string) {
	if tpl.HeaderText != "" {
		d.line(tpl.HeaderText + "  " + reportNo + "  [" + AudienceName(aud) + "]")
	}
	execExt, devExt, opsExt := ensureAudienceExt(data, aud)
	switch aud {
	case AudienceExec:
		d.renderExecBodyDOCX(data, charts, execExt)
	case AudienceDev:
		d.renderDevBodyDOCX(data, charts, devExt)
	default:
		d.renderOpsBodyDOCX(data, charts, opsExt)
	}
	footer := strings.TrimSpace(tpl.FooterText)
	if footer == "" && aud == AudienceExec {
		footer = GetIndustrySpec(data.IndustryProfile).ExecClassificationNote
	}
	if footer != "" {
		d.line(footer)
	}
	d.line(fmt.Sprintf("本报告由 %s 自动生成（%s · %s）。报告编号：%s",
		tpl.ProductName, AudienceName(aud), IndustryProfileName(data.IndustryProfile), reportNo))
}

// ---------- EXEC DOCX ----------

func (d *docxDoc) renderExecBodyDOCX(data *ReportData, charts *MainCharts, exec *ExecReportExt) {
	includeWeb := ContentScopeIncludesWeb(data.ContentScope)
	includeAPI := data.API != nil && ContentScopeIncludesAPI(data.ContentScope)

	// 一、呈阅摘要
	d.secHeading("呈阅摘要（一页纸总览）")
	d.colorLine(lightHex(exec.Score.Light), true, fmt.Sprintf("综合安全健康评分：%d / 100 分  |  总体研判：%s",
		exec.Score.Total, LightLabel(exec.Score.Light)))
	d.line(exec.Score.SummaryText)

	dimRows := make([][]string, 0, len(exec.Score.Dimensions))
	dimMarks := make([]bool, 0, len(exec.Score.Dimensions))
	for _, dim := range exec.Score.Dimensions {
		dimRows = append(dimRows, []string{dim.Name, fmt.Sprintf("%d / %d", dim.Score, dim.Max), LightShort(dim.Status), dim.Reason})
		dimMarks = append(dimMarks, dim.Status == LightRed)
	}
	d.tableMarked([]string{"评分维度", "得分", "状态灯", "评分依据"}, dimRows, dimMarks)

	d.subHeading("三大核心底线核查")
	blRows := make([][]string, 0, len(exec.BottomLines))
	blMarks := make([]bool, 0, len(exec.BottomLines))
	for _, bl := range exec.BottomLines {
		blRows = append(blRows, []string{bl.Title, LightShort(bl.Light), bl.Summary})
		blMarks = append(blMarks, bl.Light == LightRed)
	}
	d.tableMarked([]string{"核心底线", "状态灯", "实测研判"}, blRows, blMarks)

	if len(exec.Highlights) > 0 {
		d.subHeading("本期工作成效亮点")
		for _, h := range exec.Highlights {
			d.bullet("", h)
		}
	}

	// 二、需领导关注与协调督办事项
	d.secHeading("需领导关注与协调督办事项")
	if len(exec.SupervisionItems) == 0 {
		d.colorLine(docxGreenHex, true, "本期未触发红黄牌督办事项，各业务系统及边界防线总体平稳受控。")
	} else {
		for i, it := range exec.SupervisionItems {
			d.colorLine(lightHex(it.Level), true, fmt.Sprintf("%d. [%s] %s", i+1, it.Urgency, it.Title))
			d.bullet("建议牵头部门：", it.LeadDept)
			d.bullet("情况说明：", it.Detail)
			d.bullet("建议督办动作：", it.Action)
		}
	}

	// 三、总体安全态势与威胁研判
	d.secHeading("总体安全态势与威胁研判")
	if compRows := BuildComparisonRows(data); len(compRows) > 0 {
		rows := make([][]string, 0, len(compRows))
		for _, cr := range compRows {
			rows = append(rows, []string{cr.Name, cr.Current, cr.Previous, cr.Delta})
		}
		d.tableMarked([]string{"管理指标", "本期", "上一等长周期", "环比变化"}, rows, comparisonMarks(compRows))
	}
	if includeWeb {
		d.chart(charts.AttackTrend)
		d.chart(charts.AttackTypes)
		if len(exec.ThreatSummaries) > 0 {
			d.subHeading("主要外部威胁业务影响研判")
			rows := make([][]string, 0, len(exec.ThreatSummaries))
			for i, ts := range exec.ThreatSummaries {
				rows = append(rows, []string{fmt.Sprint(i + 1), ts.BizName, ts.BizImpact, fmt.Sprint(ts.Count), fmt.Sprintf("%.1f%%", ts.SharePct)})
			}
			d.table([]string{"#", "威胁分类（业务语言）", "潜在业务后果", "事件数", "占比"}, rows)
		} else {
			d.line("报告期内未监测到外部 Web 攻击威胁，业务访问环境平稳。")
		}
	}
	if includeAPI && charts.API != nil {
		d.chart(charts.API.WeakStatus)
	}

	// 四、各业务系统安全态势与责任落实
	d.secHeading("各业务系统安全态势与责任落实")
	d.line(fmt.Sprintf("按风险从高到低排序（覆盖 %d 个业务系统），便于压实「谁主管谁负责、谁运行谁负责」责任制：", len(exec.AppScorecards)))
	if len(exec.AppScorecards) > 0 {
		d.chart(charts.AttackedApps)
		rows := make([][]string, 0, len(exec.AppScorecards))
		marks := make([]bool, 0, len(exec.AppScorecards))
		for _, c := range exec.AppScorecards {
			rate := "-"
			if c.EventsTotal > 0 {
				rate = fmt.Sprintf("%.1f%%", pct(c.EventsBlocked, c.EventsTotal))
			}
			rows = append(rows, []string{
				c.AppName, orDash(c.BusinessOwner), ProtectionModeName(c.ProtectionMode),
				fmt.Sprint(c.EventsTotal), rate, LightShort(c.Light), c.MainIssue,
			})
			marks = append(marks, c.Light == LightRed)
		}
		d.tableMarked([]string{"业务系统", "业务负责人", "防护状态", "攻击事件", "拦截率", "风险灯", "主要关注点"}, rows, marks)
	} else {
		d.line("当前报告范围暂无受保护业务系统记录。")
	}

	// 五、行业合规与考核底线对标核查
	d.secHeading("行业合规与考核底线对标核查")
	d.line(fmt.Sprintf("适用行业：%s  |  对标依据：%s（基于平台实测运行数据生成，供内部管理与迎检自查参考）",
		exec.Industry.BadgeLabel, exec.Industry.RegulatoryBasis))
	cRows := make([][]string, 0, len(exec.ComplianceRows))
	cMarks := make([]bool, 0, len(exec.ComplianceRows))
	for _, cr := range exec.ComplianceRows {
		cRows = append(cRows, []string{cr.DomainName, cr.Standard, cr.Evidence, ComplianceStatusLabel(cr.Status)})
		cMarks = append(cMarks, cr.Status == "FAIL")
	}
	d.tableMarked([]string{"合规核查领域", "对标标准与要求", "本期实测核查依据", "核查结论"}, cRows, cMarks)

	// 六、管理决策与下阶段工作建议
	d.secHeading("管理决策与下阶段工作建议")
	d.subHeading("（一）立即督办事项（1–7 日内闭环）")
	for _, s := range exec.Governance.Immediate {
		d.bullet("", s)
	}
	d.subHeading("（二）短期推进事项（30 日内落实）")
	for _, s := range exec.Governance.ShortTerm {
		d.bullet("", s)
	}
	d.subHeading("（三）长效治理机制（常态化制度建设）")
	for _, s := range exec.Governance.LongTerm {
		d.bullet("", s)
	}
}

// ---------- DEV DOCX ----------

func (d *docxDoc) renderDevBodyDOCX(data *ReportData, charts *MainCharts, dev *DevReportExt) {
	includeWeb := ContentScopeIncludesWeb(data.ContentScope)
	includeAPI := data.API != nil && ContentScopeIncludesAPI(data.ContentScope)

	d.colorLine(docxAmberHex, true, "【致研发团队重要说明】网关安全拦截（虚拟补丁）仅为边界应急缓解手段，不能替代业务代码根治修复。标为 P0 紧急或存在未阻断放行的风险项须优先修复；本报告仅包含脱敏定位元数据，不含原始攻击载荷。")

	d.secHeading("整改任务总览与覆盖应用")
	d.tableMarked([]string{"优先级 / 指标", "数量", "整改时限建议"}, [][]string{
		{"P0 紧急整改项", fmt.Sprint(dev.Counts.P0), "24–72 小时内紧急修复上线"},
		{"P1 高优整改项", fmt.Sprint(dev.Counts.P1), "7 天内完成修复与测试"},
		{"P2 常规治理项", fmt.Sprint(dev.Counts.P2), "30 天内纳入版本迭代治理"},
		{"高危未阻断放行次数", fmt.Sprint(dev.UnblockedHighCount), "存在直接利用隐患，请优先处理"},
	}, []bool{dev.Counts.P0 > 0, false, false, dev.UnblockedHighCount > 0})

	if len(data.Applications) > 0 {
		rows := make([][]string, 0, len(data.Applications))
		marks := make([]bool, 0, len(data.Applications))
		for _, a := range data.Applications {
			rows = append(rows, []string{a.Code, a.Name, orDash(a.TechnicalOwner), ProtectionModeName(a.ProtectionMode)})
			marks = append(marks, strings.EqualFold(a.ProtectionMode, "OBSERVE"))
		}
		d.tableMarked([]string{"应用编码", "应用名称", "技术负责人", "当前防护模式"}, rows, marks)
	}
	d.subHeading(dev.Industry.Name + "研发安全编码红线提示")
	for _, r := range dev.Industry.DevIndustryRedlines {
		d.bullet("", r)
	}

	if includeWeb {
		d.secHeading("Web 应用风险接口与代码级修复指南")
		d.chart(charts.AttackTypes)
		d.chart(charts.TargetPaths)
		if len(dev.WebRisks) == 0 {
			d.colorLine(docxGreenHex, true, "报告期内未检出 Web 接口攻击风险项。")
		} else {
			for i, item := range dev.WebRisks {
				vars := "-"
				if len(item.MatchedVars) > 0 {
					vars = strings.Join(item.MatchedVars, "、")
				}
				rids := "-"
				if len(item.RuleIDs) > 0 {
					ps := make([]string, len(item.RuleIDs))
					for k, id := range item.RuleIDs {
						ps[k] = fmt.Sprint(id)
					}
					rids = strings.Join(ps, "、")
				}
				d.colorLine(lightHex(item.Priority), true, fmt.Sprintf("#%d [%s] [%s] %s %s — %s（最高严重度：%s）",
					i+1, PriorityShort(item.Priority), item.AppName, item.Method, item.Path,
					AttackTypeName(item.AttackType), SeverityName(item.MaxSeverity)))
				meta := fmt.Sprintf("技术负责人：%s | 总命中 %d 次（阻断 %d / 未阻断 %d） | 疑似触发参数：%s | 规则 ID：%s",
					orDash(item.TechnicalOwner), item.TotalHits, item.BlockedHits, item.UnblockedHits, vars, rids)
				if len(item.VulnIDs) > 0 {
					meta += " | 关联 CVE/CNNVD：" + strings.Join(item.VulnIDs, "、")
				}
				d.line(meta)
				d.bullet("风险说明：", item.Guide.RiskPrinciple)
				d.bullet("代码修复方案：", item.Guide.FixGuide)
				d.bullet("自测验证要点：", item.Guide.VerifyGuide)
			}
		}

		d.secHeading("研发排障事件线索（脱敏 TOP20）")
		if len(dev.TraceSamples) > 0 {
			rows := make([][]string, 0, len(dev.TraceSamples))
			marks := make([]bool, 0, len(dev.TraceSamples))
			for _, s := range dev.TraceSamples {
				rid := "-"
				if s.RuleID > 0 {
					rid = fmt.Sprint(s.RuleID)
				}
				rows = append(rows, []string{
					s.OccurredAt.Format("01-02 15:04"), s.RequestID, s.AppName,
					s.Method + " " + s.Path, AttackTypeName(s.AttackType),
					orDash(s.MatchedVariable), rid, SeverityName(s.Severity), ActionName(s.Action),
				})
				marks = append(marks, severityAttention(s.Severity) && s.Action != "BLOCK")
			}
			d.tableMarked([]string{"时间(UTC)", "Request ID", "应用", "方法与路径", "风险类型", "触发参数", "规则ID", "严重度", "动作"}, rows, marks)
		} else {
			d.line("报告期内无安全事件排障样本。")
		}
	}

	if len(dev.TechVulns) > 0 {
		d.secHeading("应用技术栈组件高危漏洞预警")
		rows := make([][]string, 0, len(dev.TechVulns))
		marks := make([]bool, 0, len(dev.TechVulns))
		for _, v := range dev.TechVulns {
			cvss := "-"
			if v.CVSSScore != nil {
				cvss = fmt.Sprintf("%.1f", *v.CVSSScore)
			}
			rows = append(rows, []string{v.AppName, v.TechName, v.CVEID, SeverityName(v.Severity), cvss, v.Title})
			marks = append(marks, v.Severity == "CRITICAL")
		}
		d.tableMarked([]string{"应用", "技术组件", "CVE 编号", "严重度", "CVSS", "漏洞摘要"}, rows, marks)
	}

	if includeAPI {
		d.secHeading("API 弱点整改台账与代码修复方案")
		if charts.API != nil {
			d.chart(charts.API.WeakStatus)
		}
		if len(dev.APIWeaknesses) == 0 {
			d.colorLine(docxGreenHex, true, "当前无未闭环 API 弱点。")
		} else {
			for i, w := range dev.APIWeaknesses {
				due := "-"
				if w.DueDate != nil {
					due = w.DueDate.UTC().Format("2006-01-02")
				}
				od := ""
				if w.Overdue {
					od = " [已超期]"
				}
				d.colorLine(lightHex(w.Priority), true, fmt.Sprintf("#%d [%s]%s [%s] %s %s — %s",
					i+1, PriorityShort(w.Priority), od, w.AppName, w.Method, w.Path, w.WeaknessName))
				d.line(fmt.Sprintf("分类：%s | 严重度：%s | 状态：%s | 负责人：%s | 整改期限：%s | 触发：%d 次",
					WeaknessCategoryName(w.Category), SeverityName(w.Severity), WeaknessStatusName(w.Status),
					orDash(w.Owner), due, w.TriggerCount))
				d.bullet("风险说明：", w.Guide.RiskPrinciple)
				d.bullet("代码修复方案：", w.Guide.FixGuide)
				d.bullet("自测验证要点：", w.Guide.VerifyGuide)
			}
		}

		if len(dev.APIRiskGroups) > 0 {
			d.secHeading("API 运行时风险发现聚合与处置指引")
			rows := make([][]string, 0, len(dev.APIRiskGroups))
			marks := make([]bool, 0, len(dev.APIRiskGroups))
			for _, g := range dev.APIRiskGroups {
				rows = append(rows, []string{
					PriorityShort(g.Priority), g.AppName, g.Method + " " + g.Path,
					FindingTypeName(g.FindingType), SeverityName(g.MaxSeverity),
					fmt.Sprintf("%d / %d", g.OpenCount, g.RangeCount), g.Guide.FixGuide,
				})
				marks = append(marks, g.Priority == "P0")
			}
			d.tableMarked([]string{"优先级", "应用", "接口", "发现类型", "严重度", "未闭环/本期", "核心修复建议"}, rows, marks)
		}

		d.secHeading("涉敏 API 精确字段定位与最小化治理")
		if len(dev.SensitiveFields) > 0 {
			rows := make([][]string, 0, len(dev.SensitiveFields))
			for i, sf := range dev.SensitiveFields {
				rows = append(rows, []string{
					fmt.Sprint(i + 1), sf.AppName, sf.Method + " " + sf.Path,
					DirectionName(sf.Direction), sf.StructuredPath, SensitiveDataTypeName(sf.DataType),
				})
			}
			d.table([]string{"#", "应用", "接口", "方向", "字段路径（structured_path）", "敏感数据类型"}, rows)
		} else {
			d.line("当前范围未识别到 API 敏感数据字段。")
		}
	}

	d.secHeading("整改排期与复测闭环指引")
	d.bullet("P0 紧急项（24–72 小时）：", "优先修复高危未阻断 Web 注入/命令执行、未认证敏感 API、越权（BOLA/BFLA）及超期未修弱点。")
	d.bullet("P1 高优项（7 天内）：", "完成高危已由网关虚拟补丁临时拦截接口的源码根治、涉敏响应脱敏及 URL 敏感参数迁移。")
	d.bullet("P2 常规项（30 天内）：", "清理影子/僵尸遗留路由、同步 OpenAPI 规范消除 Schema 漂移与生产异常脱敏。")
	d.bullet("复测销号流程：", "代码上线后在九章平台标记已整改并通知安全运维团队复测，复测通过后正式关闭。")
}

// ---------- OPS DOCX ----------

func (d *docxDoc) renderOpsBodyDOCX(data *ReportData, charts *MainCharts, ops *OpsReportExt) {
	att := NewAttention(data)
	apiAtt := NewAPIAttention(data.API)
	includeWeb := ContentScopeIncludesWeb(data.ContentScope)
	includeAPI := data.API != nil && ContentScopeIncludesAPI(data.ContentScope)

	d.secHeading("安全运维总览与环比对照")
	d.line(fmt.Sprintf("统计周期：%s 至 %s（UTC） | 覆盖应用：%d 个 | 行业属性：%s",
		data.RangeStart.Format("2006-01-02 15:04"), data.RangeEnd.Format("2006-01-02 15:04"),
		len(data.Applications), GetIndustrySpec(data.IndustryProfile).BadgeLabel))
	if includeWeb {
		d.tableMarked([]string{"运维关键指标", "本期数值"}, [][]string{
			{"总请求数", fmt.Sprint(data.TotalRequests)},
			{"安全事件总数 / 阻断率", fmt.Sprintf("%d（%.1f%%）", data.EventsTotal, pct(data.EventsBlocked, data.EventsTotal))},
			{"高危及以上事件", fmt.Sprint(data.HighSeverity)},
			{"当前未关闭系统告警", fmt.Sprintf("%d（严重 %d / 高危 %d）", ops.Alerts.OpenTotal, ops.Alerts.OpenCritical, ops.Alerts.OpenHigh)},
			{"策略发布失败次数", fmt.Sprint(data.Publish.Failed)},
			{"综合风险等级", RiskLevelName(data.RiskLevel)},
		}, []bool{false, att.BlockRateLow, att.HighSeverity, ops.Alerts.OpenCritical+ops.Alerts.OpenHigh > 0, att.PublishFailed, att.RiskHigh})

		if compRows := BuildComparisonRows(data); len(compRows) > 0 {
			rows := make([][]string, 0, len(compRows))
			for _, cr := range compRows {
				rows = append(rows, []string{cr.Name, cr.Current, cr.Previous, cr.Delta})
			}
			d.tableMarked([]string{"指标", "本期", "上期", "环比变化"}, rows, comparisonMarks(compRows))
		}
	}

	d.secHeading("平台运行与基础保障监控")
	d.subHeading("系统组件健康状态")
	if len(data.Components) > 0 {
		rows := make([][]string, 0, len(data.Components))
		marks := make([]bool, 0, len(data.Components))
		for _, c := range data.Components {
			rows = append(rows, []string{c.Component, ComponentStatusName(c.Status), c.Message, c.TakenAt.UTC().Format("2006-01-02 15:04")})
			marks = append(marks, componentAttention(c.Status))
		}
		d.tableMarked([]string{"组件", "状态", "说明", "快照时间"}, rows, marks)
	} else {
		d.line("无系统组件快照数据。")
	}

	if includeWeb {
		d.subHeading("源站健康与响应耗时")
		if len(data.Upstreams) > 0 {
			rows := make([][]string, 0, len(data.Upstreams))
			marks := make([]bool, 0, len(data.Upstreams))
			for _, u := range data.Upstreams {
				rt := "-"
				if u.ResponseTimeMs != nil {
					rt = fmt.Sprintf("%d ms", *u.ResponseTimeMs)
				}
				chk := "-"
				if u.CheckedAt != nil {
					chk = u.CheckedAt.UTC().Format("2006-01-02 15:04")
				}
				rows = append(rows, []string{u.Name, u.Address, UpstreamStatusName(u.Status), rt, chk})
				marks = append(marks, upstreamAttention(u.Status))
			}
			d.tableMarked([]string{"源站", "地址", "状态", "响应耗时", "最近检查时间"}, rows, marks)
		} else {
			d.line("无源站健康数据。")
		}

		d.subHeading("HTTPS 证书生命周期预警")
		if len(data.Certificates) > 0 {
			rows := make([][]string, 0, len(data.Certificates))
			marks := make([]bool, 0, len(data.Certificates))
			for _, c := range data.Certificates {
				exp, rem := "-", "-"
				mark := false
				if c.NotAfter != nil {
					exp = c.NotAfter.UTC().Format("2006-01-02")
					rem = fmt.Sprint(c.DaysRemaining)
					mark = certAttention(c.DaysRemaining)
				}
				rows = append(rows, []string{c.Name, c.CommonName, CertStatusName(c.Status), exp, rem})
				marks = append(marks, mark)
			}
			d.tableMarked([]string{"证书", "通用名", "状态", "到期时间", "剩余天数"}, rows, marks)
		} else {
			d.line("无证书数据。")
		}
	}

	d.subHeading("系统告警汇总与未关闭告警清单")
	d.tableMarked([]string{"本期新增", "本期已解决", "当前未闭环", "未闭环严重", "未闭环高危"}, [][]string{
		{fmt.Sprint(ops.Alerts.NewInRange), fmt.Sprint(ops.Alerts.ResolvedInRange),
			fmt.Sprint(ops.Alerts.OpenTotal), fmt.Sprint(ops.Alerts.OpenCritical), fmt.Sprint(ops.Alerts.OpenHigh)},
	}, []bool{ops.Alerts.OpenCritical+ops.Alerts.OpenHigh > 0})
	if len(ops.Alerts.OpenList) > 0 {
		rows := make([][]string, 0, len(ops.Alerts.OpenList))
		marks := make([]bool, 0, len(ops.Alerts.OpenList))
		for _, a := range ops.Alerts.OpenList {
			rows = append(rows, []string{SeverityName(a.Severity), a.Component, a.Title, AlertStatusName(a.Status), fmt.Sprint(a.OccurrenceCount)})
			marks = append(marks, severityAttention(a.Severity))
		}
		d.tableMarked([]string{"严重度", "组件", "告警标题", "状态", "累计次数"}, rows, marks)
	}

	d.subHeading("灾备与离线规则特征库状态")
	bakText := "暂无成功备份记录"
	if ops.Backup.LatestSuccessAt != nil {
		ver := "未验证"
		if ops.Backup.LatestVerified {
			ver = "已验证"
		}
		bakText = fmt.Sprintf("最近成功：%s（%s，%s）；本期失败 %d 次",
			ops.Backup.LatestSuccessAt.UTC().Format("2006-01-02 15:04"), BackupTypeName(ops.Backup.LatestType), ver, ops.Backup.FailedInRange)
	}
	rpText := "内置默认规则集（未导入外部规则包）"
	if ops.RulePack.Version != "" {
		rpText = fmt.Sprintf("规则包 %s（CRS %s）", ops.RulePack.Version, ops.RulePack.CRSVersion)
	}
	d.tableMarked([]string{"巡检项", "状态与说明"}, [][]string{
		{"系统备份", bakText},
		{"当前生效 WAF 规则包", rpText},
	}, []bool{ops.Backup.LatestSuccessAt == nil || ops.Backup.FailedInRange > 0, false})

	if includeWeb {
		d.secHeading("策略调优、防护模式核查与全栈访问控制")
		if len(ops.ObserveModeApps) > 0 {
			d.subHeading("处于「观察模式」的应用清单")
			rows := make([][]string, 0, len(ops.ObserveModeApps))
			marks := make([]bool, 0, len(ops.ObserveModeApps))
			for _, a := range ops.ObserveModeApps {
				rows = append(rows, []string{a.Code, a.Name, orDash(a.BusinessOwner), orDash(a.TechnicalOwner), ProtectionModeName(a.ProtectionMode)})
				marks = append(marks, true)
			}
			d.tableMarked([]string{"应用编码", "应用名称", "业务负责人", "技术负责人", "当前模式"}, rows, marks)
		}

		if len(ops.RuleTunings) > 0 {
			d.subHeading("高频命中规则 TOP10 与运维调优建议")
			rows := make([][]string, 0, len(ops.RuleTunings))
			for _, rt := range ops.RuleTunings {
				rows = append(rows, []string{fmt.Sprint(rt.RuleID), rt.RuleName, fmt.Sprint(rt.Hits), orDash(rt.TuningAdvice)})
			}
			d.table([]string{"规则ID", "规则名称", "命中次数", "调优与误报排查建议"}, rows)
		}

		d.subHeading("全栈访问控制运营（CC / 黑白名单 / Bot / 风险 / JWT / L7）")
		d.tableMarked([]string{"防护能力", "本期触发与处置统计"}, [][]string{
			{"CC 频率限制", fmt.Sprintf("阈值触发 %d / 拦截 %d / 临时封禁 %d", data.CCExceeded, data.CCRejected, data.CCTempBlocks)},
			{"IP 与 URL 名单", fmt.Sprintf("IP 白名单 %d / URL 白名单 %d / IP 黑名单拦截 %d", data.IPAllowHits, data.AccessExt.URLAllowHits, data.IPDenyHits)},
			{"L7 访问控制", fmt.Sprintf("规则命中 %d 次", data.AccessExt.L7RuleHits)},
			{"Bot 挑战防护", fmt.Sprintf("签发 %d / 通过 %d / 拒绝超时 %d", data.AccessExt.BotOffered, data.AccessExt.BotVerified, data.AccessExt.BotBlocked)},
			{"身份风险与 JWT", fmt.Sprintf("风险阻断 %d / 限速 %d / 挑战 %d / 身份封禁 %d / JWT 拒绝 %d",
				data.AccessExt.RiskBlocked, data.AccessExt.RiskRateLimited, data.AccessExt.RiskChallenged,
				data.AccessExt.IdentityBlocked, data.AccessExt.JWTBlocked)},
			{"误报与事件处置", fmt.Sprintf("确认误报 %d / 新增例外 %d / 未处置积压 %d（%.1f%%）",
				data.FalsePositives, data.ExceptionsCreated, data.Unprocessed, pct(data.Unprocessed, data.EventsTotal))},
		}, []bool{att.CCNoBlock, false, false, false, false, pct(data.Unprocessed, data.EventsTotal) > 30})

		d.secHeading("攻击态势监控与溯源")
		d.chart(charts.Traffic)
		d.chart(charts.AttackTrend)
		d.chart(charts.AttackHours)
		if t := peakHourText(data.AttackHours); t != "" {
			d.line(t)
		}
		d.chart(charts.AttackTypes)
		d.chart(charts.SourceIPs)
		if data.GeoEnabled {
			d.chart(charts.SourceGeo)
		}
		if len(data.TopSourceIPs) > 0 {
			rows := make([][]string, 0, len(data.TopSourceIPs))
			for i, s := range data.TopSourceIPs {
				rows = append(rows, []string{fmt.Sprint(i + 1), s.Key, fmt.Sprint(s.Value)})
			}
			d.table([]string{"#", "攻击源 IP", "事件数"}, rows)
		}
	}

	if includeAPI && data.API != nil && data.API.Asset != nil {
		d.secHeading("API 防护网关运维视图")
		var openFind, overdue int64
		if data.API.Risk != nil {
			openFind = data.API.Risk.OpenFindings
		}
		if data.API.Weakness != nil {
			overdue = data.API.Weakness.OverdueOpen
		}
		d.tableMarked([]string{"API 指标", "数值"}, [][]string{
			{"端点总数 / 确认率", fmt.Sprintf("%d（%.1f%%）", data.API.Asset.TotalEndpoints, confirmedRate(data.API.Asset.Confirmed, data.API.Asset.TotalEndpoints))},
			{"未关闭 Shadow 发现", fmt.Sprint(data.API.Asset.ShadowOpen)},
			{"僵尸端点", fmt.Sprint(data.API.Asset.Zombie)},
			{"未闭环运行时发现", fmt.Sprint(openFind)},
			{"超期未修弱点", fmt.Sprint(overdue)},
		}, []bool{false, apiAtt.ShadowOpen, apiAtt.Zombie, apiAtt.OpenFindings, apiAtt.Overdue})
	}

	d.secHeading("运维行动清单（分级作业指引）")
	d.subHeading("一、紧急处置")
	for _, s := range ops.Actions.Urgent {
		d.bullet("", s)
	}
	d.subHeading("二、策略调优与封禁收敛")
	for _, s := range ops.Actions.Tuning {
		d.bullet("", s)
	}
	d.subHeading("三、例行巡检与行业保障")
	for _, s := range ops.Actions.Routine {
		d.bullet("", s)
	}
}
