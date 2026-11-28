package reports

import (
	"fmt"
	"strings"
)

// 专属受众视角 PDF 渲染（EXEC 领导决策专报 / DEV 客户研发整改版 / OPS 安全运维运营版）。
// 复用 pdfDoc 的 CJK 字体、ASCII 降级、竖/横向 A4 版宽自适应、手动控页与图表嵌入机制。

func lightRGB(light string) (int, int, int) {
	switch light {
	case LightRed, "FAIL", "P0":
		return 198, 40, 40
	case LightYellow, "WARN", "P1":
		return 180, 83, 9
	case LightGreen, "PASS":
		return 21, 128, 61
	default:
		return 27, 54, 93
	}
}

func (d *pdfDoc) subTitle(s string) {
	d.ensureSpace(18)
	d.pdf.SetFontSize(11)
	d.setTextRGB(colorDeepNavy)
	d.boldCellFormat(0, 8, d.tr(s), "", 1, "L", false)
	d.pdf.SetFontSize(pdfBodyFontPt)
	d.setTextRGB(colorBodyText)
}

// wrapCJKLines 按实际排版宽度（毫米）逐字切行，避免 gofpdf MultiCell 在无空格中文行尾丢字。
func (d *pdfDoc) wrapCJKLines(text string, maxW float64) []string {
	text = d.tr(strings.ReplaceAll(text, "\r", ""))
	if maxW < 4 {
		maxW = 4
	}
	var out []string
	for _, para := range strings.Split(text, "\n") {
		runes := []rune(para)
		if len(runes) == 0 {
			out = append(out, "")
			continue
		}
		start := 0
		for start < len(runes) {
			end := start + 1
			for end <= len(runes) && d.pdf.GetStringWidth(string(runes[start:end])) <= maxW {
				end++
			}
			// 回退 1 字符，至少前进 1 字符防死循环
			if end-1 > start {
				end--
			}
			out = append(out, string(runes[start:end]))
			start = end
		}
	}
	return out
}

func (d *pdfDoc) wrappedPara(s string) {
	d.pdf.SetFontSize(9.5)
	avail := d.contentWidth() - 2*d.cellMargin()
	for _, ln := range d.wrapCJKLines(s, avail) {
		d.ensureSpace(6)
		d.pdf.CellFormat(0, 5.5, ln, "", 1, "L", false, 0, "")
	}
	d.pdf.SetFontSize(pdfBodyFontPt)
}

func (d *pdfDoc) colorPara(r, g, b int, s string) {
	d.pdf.SetTextColor(r, g, b)
	d.pdf.SetFontSize(9.5)
	avail := d.contentWidth() - 2*d.cellMargin()
	for _, ln := range d.wrapCJKLines(s, avail) {
		d.ensureSpace(6)
		d.pdf.CellFormat(0, 5.5, ln, "", 1, "L", false, 0, "")
	}
	d.pdf.SetFontSize(pdfBodyFontPt)
	d.setTextRGB(colorBodyText)
}

// cardBlock 绘制带彩色左饰条的标题+多行详情卡片（基于 wrapCJKLines 逐字切行，零丢字、自动分页安全）。
func (d *pdfDoc) cardBlock(header string, r, g, b int, lines []string) {
	d.ensureSpace(18)
	d.pdf.SetFillColor(244, 247, 251)
	d.pdf.SetDrawColor(r, g, b)
	d.pdf.SetLineWidth(0.7)
	d.pdf.SetTextColor(r, g, b)
	d.pdf.SetFontSize(10)
	hLines := d.wrapCJKLines(header, d.contentWidth()-2*d.cellMargin()-2)
	for _, hl := range hLines {
		d.ensureSpace(7)
		d.pdf.CellFormat(0, 6.4, " "+hl, "L", 1, "L", true, 0, "")
	}
	d.setDrawRGB(colorBorder)
	d.pdf.SetLineWidth(0.2)
	d.setTextRGB(colorBodyText)
	d.pdf.SetFontSize(9)
	bodyAvail := d.contentWidth() - 2*d.cellMargin() - 0.5
	for _, raw := range lines {
		if strings.TrimSpace(raw) == "" {
			continue
		}
		for _, ln := range d.wrapCJKLines(raw, bodyAvail) {
			d.ensureSpace(6)
			d.pdf.CellFormat(0, 5.2, ln, "", 1, "L", false, 0, "")
		}
	}
	d.pdf.SetFontSize(pdfBodyFontPt)
	d.setTextRGB(colorBodyText)
	if d.pdf.GetY()+2.5 <= d.effectiveBottomTrigger() {
		d.pdf.Ln(2.5)
	}
}

// wrappedTableW 自适应多行表格：单元格内中文按列宽自动换行，行高按该行最多行数统一对齐，
// 续页自动重复表头，避免合规依据、业务后果与修复建议被截断省略。
func (d *pdfDoc) wrappedTableW(header []string, rows [][]string, marks []bool, widths []float64) {
	if len(header) == 0 {
		return
	}
	n := len(header)
	widths = d.normalizeColWidths(widths, n)
	cm := d.cellMargin()
	cellTextAvail := func(colW float64) float64 {
		avail := colW - 2*cm - 0.4
		if avail < 4 {
			avail = colW - 1
		}
		return avail
	}
	const lineH = 5.0
	const padV = 1.6
	const headerH = pdfTableHeaderH

	drawHeader := func() {
		d.pdf.SetFontSize(pdfTableFontPt)
		d.setDrawRGB(colorBorder)
		d.pdf.SetLineWidth(0.2)
		d.setFillRGB(colorHeaderFill)
		d.setTextRGB(colorDeepNavy)
		for i, h := range header {
			d.boldCellFormat(widths[i], headerH, d.cellTextW(h, 40, cellTextAvail(widths[i])), "1", 0, "L", true)
		}
		d.setTextRGB(colorBodyText)
		d.pdf.Ln(-1)
	}

	d.pdf.SetFontSize(8.8)
	allCellLines := make([][][]string, len(rows))
	rowHeights := make([]float64, len(rows))
	for ri, row := range rows {
		cellLines := make([][]string, n)
		maxLines := 1
		for i := 0; i < n; i++ {
			v := ""
			if i < len(row) {
				v = strings.ReplaceAll(row[i], "\n", " ")
			}
			lns := d.wrapCJKLines(v, cellTextAvail(widths[i]))
			if len(lns) == 0 {
				lns = []string{""}
			}
			cellLines[i] = lns
			if len(lns) > maxLines {
				maxLines = len(lns)
			}
		}
		allCellLines[ri] = cellLines
		rowHeights[ri] = float64(maxLines)*lineH + padV*2
	}

	trigger := d.effectiveBottomTrigger()
	usableH := trigger - pdfMarginTop
	if len(rows) > 0 && headerH+rowHeights[0] <= usableH {
		d.ensureSpace(headerH + rowHeights[0])
	} else {
		d.ensureSpace(headerH + lineH + padV*2)
	}
	drawHeader()

	d.pdf.SetFontSize(8.8)
	for ri := range rows {
		rowH := rowHeights[ri]
		if d.pdf.GetY() > pdfMarginTop+headerH+1.0 && d.pdf.GetY()+rowH > trigger {
			d.pdf.AddPage()
			drawHeader()
			d.pdf.SetFontSize(8.8)
		}
		red := ri < len(marks) && marks[ri]
		rectStyle := "D"
		switch {
		case red:
			d.setFillRGB(colorAttentionFill)
			d.setTextRGB(colorAttentionText)
			rectStyle = "FD"
		case ri%2 == 1:
			d.setFillRGB(colorZebraFill)
			d.setTextRGB(colorBodyText)
			rectStyle = "FD"
		default:
			d.setTextRGB(colorBodyText)
		}
		d.setDrawRGB(colorBorder)
		d.pdf.SetLineWidth(0.2)
		startX := d.pdf.GetX()
		startY := d.pdf.GetY()
		curX := startX
		for i := 0; i < n; i++ {
			// 先画统一高度单元格边框与底色
			d.pdf.Rect(curX, startY, widths[i], rowH, rectStyle)
			for li, ln := range allCellLines[ri][i] {
				d.pdf.SetXY(curX, startY+padV+float64(li)*lineH)
				d.pdf.CellFormat(widths[i], lineH, ln, "", 0, "L", false, 0, "")
			}
			curX += widths[i]
		}
		d.setTextRGB(colorBodyText)
		d.pdf.SetXY(startX, startY+rowH)
	}
	d.pdf.SetFontSize(pdfBodyFontPt)
	d.setTextRGB(colorBodyText)
	if d.pdf.GetY()+3 <= trigger {
		d.pdf.Ln(3)
	}
}

func (d *pdfDoc) coverPageAudience(tpl *Template, data *ReportData, reportNo, aud string) {
	if !tpl.Show(SectionCover) {
		return
	}
	spec := GetIndustrySpec(data.IndustryProfile)
	d.coverPageNo = d.pdf.PageNo() + 1
	d.pdf.AddPage()
	if !d.cjk {
		d.pdf.SetFontSize(10)
		d.line("NOTE: CJK font unavailable. This PDF is an ASCII-only summary; please use the HTML export for the full report.")
		d.pdf.Ln(6)
	}
	footerNotice := strings.TrimSpace(tpl.FooterText)
	if footerNotice == "" && aud == AudienceExec {
		footerNotice = spec.ExecClassificationNote
	}
	if footerNotice != "" && aud == AudienceExec {
		d.pdf.SetFontSize(10)
		d.pdf.SetTextColor(155, 28, 28)
		d.boldCellFormat(0, 8, d.tr(footerNotice), "", 1, "C", false)
		d.pdf.Ln(6)
	}
	d.pdf.SetFontSize(20)
	d.setTextRGB(colorDeepNavy)
	org := tpl.CompanyName
	if strings.TrimSpace(org) == "" {
		org = tpl.LogoText
	}
	d.boldCellFormat(0, 14, d.tr(org), "", 1, "C", false)
	d.pdf.SetFontSize(18)
	d.boldCellFormat(0, 13, d.tr(tpl.ProductName+" · "+AudienceCoverTitle(aud)), "", 1, "C", false)
	d.pdf.SetFontSize(11)
	d.setTextRGB(colorMutedText)
	d.boldCellFormat(0, 8, d.tr(AudienceSubtitle(aud)), "", 1, "C", false)
	d.pdf.Ln(4)
	d.setTextRGB(colorDeepNavy)
	d.boldCellFormat(0, 8, d.tr(fmt.Sprintf("适用行业：%s  |  内容范围：%s", spec.BadgeLabel, ContentScopeName(data.ContentScope))), "", 1, "C", false)
	d.setTextRGB(colorBodyText)
	d.boldCellFormat(0, 8, d.tr(fmt.Sprintf("报告周期：%s 至 %s（%s）",
		data.RangeStart.Format("2006-01-02"), data.RangeEnd.Format("2006-01-02"), ReportTypeName(data.ReportType))), "", 1, "C", false)
	d.pdf.Ln(10)
	d.setTextRGB(colorDeepNavy)
	d.boldCellFormat(0, 8, d.tr("报告编号："+reportNo), "", 1, "C", false)
	d.pdf.Ln(14)
	d.setTextRGB(colorBodyText)
	d.boldCellFormat(0, 7, d.tr(fmt.Sprintf("编制：%s    审核：%s    出具时间：%s UTC",
		orDash(tpl.PreparedBy), orDash(tpl.ReviewedBy), data.GeneratedAt.Format("2006-01-02 15:04"))), "", 1, "C", false)
	d.pdf.SetFontSize(pdfBodyFontPt)
	d.setTextRGB(colorBodyText)
}

func (d *pdfDoc) bodyPagesAudience(tpl *Template, data *ReportData, reportNo string, charts *MainCharts, aud string) {
	if d.headerText != "" {
		if d.cjk {
			d.headerText = d.headerText + "  [" + AudienceName(aud) + "]"
		} else {
			d.headerText = d.headerText + " [" + aud + "]"
		}
	}
	if d.footerText == "" && aud == AudienceExec {
		d.footerText = strings.TrimSpace(GetIndustrySpec(data.IndustryProfile).ExecClassificationNote)
	}
	d.pdf.AddPage()
	execExt, devExt, opsExt := ensureAudienceExt(data, aud)
	switch aud {
	case AudienceExec:
		d.renderExecBodyPDF(tpl, data, charts, execExt)
	case AudienceDev:
		d.renderDevBodyPDF(tpl, data, charts, devExt)
	default:
		d.renderOpsBodyPDF(tpl, data, charts, opsExt)
	}
	if d.pdf.GetY()+4 <= d.effectiveBottomTrigger() {
		d.pdf.Ln(4)
	}
	d.setTextRGB(colorMutedText)
	if d.cjk {
		d.wrappedPara(fmt.Sprintf("本报告由 %s 自动生成（%s · %s）。报告编号：%s",
			tpl.ProductName, AudienceName(aud), IndustryProfileName(data.IndustryProfile), reportNo))
	} else {
		d.wrappedPara(fmt.Sprintf("Generated automatically (%s / %s). Report No: %s",
			aud, NormalizeIndustryProfile(data.IndustryProfile), d.tr(reportNo)))
	}
	d.pdf.SetFontSize(pdfBodyFontPt)
	d.setTextRGB(colorBodyText)
}

// ---------- EXEC PDF ----------

func (d *pdfDoc) renderExecBodyPDF(tpl *Template, data *ReportData, charts *MainCharts, exec *ExecReportExt) {
	includeWeb := ContentScopeIncludesWeb(data.ContentScope)
	includeAPI := data.API != nil && ContentScopeIncludesAPI(data.ContentScope)

	// 一、呈阅摘要
	d.secTitle("呈阅摘要（一页纸总览）")
	r, g, b := lightRGB(exec.Score.Light)
	dimLines := []string{exec.Score.SummaryText}
	for _, dim := range exec.Score.Dimensions {
		dimLines = append(dimLines, fmt.Sprintf("• %s：%d / %d 分（%s）— %s",
			dim.Name, dim.Score, dim.Max, LightShort(dim.Status), dim.Reason))
	}
	d.cardBlock(fmt.Sprintf("综合安全健康评分：%d 分（满分 100）  |  总体定性：%s",
		exec.Score.Total, LightLabel(exec.Score.Light)), r, g, b, dimLines)

	d.subTitle("三大核心底线核查")
	blRows := make([][]string, 0, len(exec.BottomLines))
	blMarks := make([]bool, 0, len(exec.BottomLines))
	for _, bl := range exec.BottomLines {
		blRows = append(blRows, []string{bl.Title, LightShort(bl.Light), bl.Summary})
		blMarks = append(blMarks, bl.Light == LightRed)
	}
	d.wrappedTableW([]string{"核心底线", "状态灯", "实测研判"}, blRows, blMarks, []float64{38, 24, 128})

	if len(exec.Highlights) > 0 {
		d.subTitle("本期工作成效亮点")
		for _, h := range exec.Highlights {
			d.wrappedPara("• " + h)
		}
		d.pdf.Ln(2)
	}

	// 二、需领导关注与协调督办事项
	d.secTitle("需领导关注与协调督办事项")
	if len(exec.SupervisionItems) == 0 {
		d.colorPara(21, 128, 61, "本期未触发红黄牌督办事项，各业务系统及边界防线总体平稳受控。")
	} else {
		for i, it := range exec.SupervisionItems {
			sr, sg, sb := lightRGB(it.Level)
			d.cardBlock(fmt.Sprintf("%d. [%s] %s", i+1, it.Urgency, it.Title), sr, sg, sb, []string{
				"建议牵头部门：" + it.LeadDept,
				"情况说明：" + it.Detail,
				"建议督办动作：" + it.Action,
			})
		}
	}

	// 三、总体安全态势与威胁研判
	d.secTitle("总体安全态势与威胁研判")
	if compRows := BuildComparisonRows(data); len(compRows) > 0 {
		rows := make([][]string, 0, len(compRows))
		for _, cr := range compRows {
			rows = append(rows, []string{cr.Name, cr.Current, cr.Previous, cr.Delta})
		}
		d.tableMarkedW([]string{"管理指标", "本期", "上一等长周期", "环比变化"}, rows, comparisonMarks(compRows), []float64{55, 45, 45, 45})
	}
	if includeWeb {
		d.chart(charts.AttackTrend)
		d.chart(charts.AttackTypes)
		if len(exec.ThreatSummaries) > 0 {
			d.subTitle("主要外部威胁业务影响研判")
			rows := make([][]string, 0, len(exec.ThreatSummaries))
			for i, ts := range exec.ThreatSummaries {
				rows = append(rows, []string{
					fmt.Sprint(i + 1), ts.BizName, ts.BizImpact,
					fmt.Sprint(ts.Count), fmt.Sprintf("%.1f%%", ts.SharePct),
				})
			}
			d.wrappedTableW([]string{"#", "威胁分类（业务语言）", "潜在业务后果", "事件数", "占比"}, rows, nil, []float64{10, 50, 88, 22, 20})
		} else {
			d.wrappedPara("报告期内未监测到外部 Web 攻击威胁，业务访问环境平稳。")
		}
	}
	if includeAPI && charts.API != nil {
		d.chart(charts.API.WeakStatus)
	}

	// 四、各业务系统安全态势与责任落实
	d.secTitle("各业务系统安全态势与责任落实")
	d.wrappedPara(fmt.Sprintf("按风险从高到低排序（覆盖 %d 个业务系统），压实「谁主管谁负责、谁运行谁负责」责任制：", len(exec.AppScorecards)))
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
		d.wrappedTableW([]string{"业务系统", "业务负责人", "防护状态", "攻击数", "拦截率", "风险灯", "主要关注点"},
			rows, marks, []float64{28, 20, 26, 15, 17, 20, 64})
	} else {
		d.wrappedPara("当前报告范围暂无受保护业务系统记录。")
	}

	// 五、行业合规与考核底线对标核查
	d.secTitle("行业合规与考核底线对标核查")
	d.wrappedPara(fmt.Sprintf("适用行业：%s  |  对标依据：%s（基于平台实测数据生成，供内部管理与迎检自查参考）",
		exec.Industry.BadgeLabel, exec.Industry.RegulatoryBasis))
	cRows := make([][]string, 0, len(exec.ComplianceRows))
	cMarks := make([]bool, 0, len(exec.ComplianceRows))
	for _, cr := range exec.ComplianceRows {
		cRows = append(cRows, []string{cr.DomainName, cr.Standard, cr.Evidence, ComplianceStatusLabel(cr.Status)})
		cMarks = append(cMarks, cr.Status == "FAIL")
	}
	d.wrappedTableW([]string{"合规领域", "对标标准与要求", "本期实测核查依据", "结论"}, cRows, cMarks, []float64{36, 48, 84, 22})

	// 六、管理决策与下阶段工作建议
	d.secTitle("管理决策与下阶段工作建议")
	d.subTitle("（一）立即督办事项（1–7 日内闭环）")
	for _, s := range exec.Governance.Immediate {
		d.wrappedPara("• " + s)
	}
	d.subTitle("（二）短期推进事项（30 日内落实）")
	for _, s := range exec.Governance.ShortTerm {
		d.wrappedPara("• " + s)
	}
	d.subTitle("（三）长效治理机制（常态化制度建设）")
	for _, s := range exec.Governance.LongTerm {
		d.wrappedPara("• " + s)
	}
}

// ---------- DEV PDF ----------

func (d *pdfDoc) renderDevBodyPDF(tpl *Template, data *ReportData, charts *MainCharts, dev *DevReportExt) {
	includeWeb := ContentScopeIncludesWeb(data.ContentScope)
	includeAPI := data.API != nil && ContentScopeIncludesAPI(data.ContentScope)

	d.cardBlock("致研发团队重要说明", 180, 83, 9, []string{
		"网关安全拦截（虚拟补丁）仅为边界应急缓解手段，不能替代业务代码根治修复。标为「P0 紧急」或存在「未阻断放行」的风险项须优先排期修复。",
		"本报告仅包含脱敏定位元数据（接口路径、触发参数位置、规则 ID、CVE/CNNVD 与 Request ID），不含原始攻击载荷。",
	})

	d.secTitle("整改任务总览与覆盖应用")
	d.tableMarked([]string{"优先级 / 指标", "数量", "整改时限建议"}, [][]string{
		{"P0 紧急整改项", fmt.Sprint(dev.Counts.P0), "建议 24–72 小时内紧急修复上线"},
		{"P1 高优整改项", fmt.Sprint(dev.Counts.P1), "建议 7 天内完成修复与测试"},
		{"P2 常规治理项", fmt.Sprint(dev.Counts.P2), "建议 30 天内纳入版本迭代治理"},
		{"高危未阻断放行次数", fmt.Sprint(dev.UnblockedHighCount), "存在直接利用风险，请优先处理"},
	}, []bool{dev.Counts.P0 > 0, false, false, dev.UnblockedHighCount > 0})

	if len(data.Applications) > 0 {
		rows := make([][]string, 0, len(data.Applications))
		marks := make([]bool, 0, len(data.Applications))
		for _, a := range data.Applications {
			rows = append(rows, []string{a.Code, a.Name, orDash(a.TechnicalOwner), ProtectionModeName(a.ProtectionMode)})
			marks = append(marks, strings.EqualFold(a.ProtectionMode, "OBSERVE"))
		}
		d.tableMarkedW([]string{"应用编码", "应用名称", "技术负责人", "当前防护模式"}, rows, marks, []float64{38, 56, 46, 50})
	}
	d.subTitle(dev.Industry.Name + "研发安全编码红线提示")
	for _, r := range dev.Industry.DevIndustryRedlines {
		d.wrappedPara("• " + r)
	}

	if includeWeb {
		d.secTitle("Web 应用风险接口与代码级修复指南")
		d.chart(charts.AttackTypes)
		d.chart(charts.TargetPaths)
		if len(dev.WebRisks) == 0 {
			d.colorPara(21, 128, 61, "报告期内未检出 Web 接口攻击风险项。")
		} else {
			for i, item := range dev.WebRisks {
				pr, pg, pb := lightRGB(item.Priority)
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
				meta := fmt.Sprintf("技术负责人：%s | 最高严重度：%s | 命中 %d 次（阻断 %d / 未阻断 %d） | 触发参数：%s | 规则 ID：%s",
					orDash(item.TechnicalOwner), SeverityName(item.MaxSeverity), item.TotalHits, item.BlockedHits, item.UnblockedHits, vars, rids)
				if len(item.VulnIDs) > 0 {
					meta += " | 关联漏洞：" + strings.Join(item.VulnIDs, "、")
				}
				d.cardBlock(fmt.Sprintf("#%d [%s] [%s] %s %s — %s",
					i+1, PriorityShort(item.Priority), item.AppName, item.Method, item.Path, AttackTypeName(item.AttackType)),
					pr, pg, pb, []string{
						meta,
						"【风险说明】" + item.Guide.RiskPrinciple,
						"【代码修复方案】" + item.Guide.FixGuide,
						"【自测验证要点】" + item.Guide.VerifyGuide,
					})
			}
		}

		d.secTitle("研发排障事件线索（脱敏 TOP20）")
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
			d.tableMarkedW([]string{"时间", "RequestID", "应用", "方法与路径", "风险类型", "触发参数", "规则", "严重度", "动作"},
				rows, marks, []float64{18, 22, 20, 42, 22, 24, 14, 14, 14})
		} else {
			d.wrappedPara("报告期内无安全事件排障样本。")
		}
	}

	if len(dev.TechVulns) > 0 {
		d.secTitle("应用技术栈组件高危漏洞预警")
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
		d.tableMarkedW([]string{"应用", "技术组件", "CVE 编号", "严重度", "CVSS", "漏洞摘要"}, rows, marks, []float64{26, 22, 30, 16, 14, 82})
	}

	if includeAPI {
		d.secTitle("API 弱点整改台账与代码修复方案")
		if charts.API != nil {
			d.chart(charts.API.WeakStatus)
		}
		if len(dev.APIWeaknesses) == 0 {
			d.colorPara(21, 128, 61, "当前无未闭环 API 弱点。")
		} else {
			for i, w := range dev.APIWeaknesses {
				pr, pg, pb := lightRGB(w.Priority)
				due := "-"
				if w.DueDate != nil {
					due = w.DueDate.UTC().Format("2006-01-02")
				}
				od := ""
				if w.Overdue {
					od = " [已超期]"
				}
				d.cardBlock(fmt.Sprintf("#%d [%s]%s [%s] %s %s — %s",
					i+1, PriorityShort(w.Priority), od, w.AppName, w.Method, w.Path, w.WeaknessName),
					pr, pg, pb, []string{
						fmt.Sprintf("分类：%s | 严重度：%s | 状态：%s | 负责人：%s | 整改期限：%s | 触发：%d 次",
							WeaknessCategoryName(w.Category), SeverityName(w.Severity), WeaknessStatusName(w.Status),
							orDash(w.Owner), due, w.TriggerCount),
						"【风险说明】" + w.Guide.RiskPrinciple,
						"【代码修复方案】" + w.Guide.FixGuide,
						"【自测验证要点】" + w.Guide.VerifyGuide,
					})
			}
		}

		if len(dev.APIRiskGroups) > 0 {
			d.secTitle("API 运行时风险发现聚合")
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
			d.wrappedTableW([]string{"优先级", "应用", "接口", "发现类型", "严重度", "未闭环/本期", "核心修复建议"},
				rows, marks, []float64{16, 22, 36, 22, 14, 18, 62})
		}

		d.secTitle("涉敏 API 精确字段定位与最小化治理")
		if len(dev.SensitiveFields) > 0 {
			rows := make([][]string, 0, len(dev.SensitiveFields))
			for i, sf := range dev.SensitiveFields {
				rows = append(rows, []string{
					fmt.Sprint(i + 1), sf.AppName, sf.Method + " " + sf.Path,
					DirectionName(sf.Direction), sf.StructuredPath, SensitiveDataTypeName(sf.DataType),
				})
			}
			d.tableMarkedW([]string{"#", "应用", "接口", "方向", "字段路径", "敏感类型"}, rows, nil, []float64{10, 26, 48, 20, 62, 24})
		} else {
			d.wrappedPara("当前范围未识别到 API 敏感数据字段。")
		}
	}

	d.secTitle("整改排期与复测闭环指引")
	d.wrappedPara("• P0 紧急项（24–72h）：优先修复高危未阻断 Web 注入/RCE、未认证敏感 API、越权（BOLA/BFLA）与超期弱点。")
	d.wrappedPara("• P1 高优项（7天内）：完成虚拟补丁覆盖接口的源码根治、涉敏出参脱敏及 URL 敏感参数迁移。")
	d.wrappedPara("• P2 常规项（30天内）：下线僵尸/影子接口、同步 OpenAPI 规范消除 Schema 漂移与版本号隐藏。")
	d.wrappedPara("• 复测销号：上线后在九章平台标记已整改并通知安全运维团队复测通过后正式关闭。")
}

// ---------- OPS PDF ----------

func (d *pdfDoc) renderOpsBodyPDF(tpl *Template, data *ReportData, charts *MainCharts, ops *OpsReportExt) {
	att := NewAttention(data)
	apiAtt := NewAPIAttention(data.API)
	includeWeb := ContentScopeIncludesWeb(data.ContentScope)
	includeAPI := data.API != nil && ContentScopeIncludesAPI(data.ContentScope)

	d.secTitle("安全运维总览与环比对照")
	d.wrappedPara(fmt.Sprintf("统计周期：%s 至 %s（UTC） | 覆盖应用：%d 个 | 行业属性：%s",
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
			d.tableMarkedW([]string{"指标", "本期", "上期", "环比变化"}, rows, comparisonMarks(compRows), []float64{55, 45, 45, 45})
		}
	}

	d.secTitle("平台运行与基础保障监控")
	d.subTitle("系统组件健康状态")
	if len(data.Components) > 0 {
		rows := make([][]string, 0, len(data.Components))
		marks := make([]bool, 0, len(data.Components))
		for _, c := range data.Components {
			rows = append(rows, []string{c.Component, ComponentStatusName(c.Status), c.Message, c.TakenAt.UTC().Format("2006-01-02 15:04")})
			marks = append(marks, componentAttention(c.Status))
		}
		d.tableMarkedW([]string{"组件", "状态", "说明", "快照时间"}, rows, marks, []float64{36, 20, 96, 38})
	} else {
		d.wrappedPara("无系统组件快照数据。")
	}

	if includeWeb {
		d.subTitle("源站健康与响应耗时")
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
			d.tableMarkedW([]string{"源站", "地址", "状态", "耗时", "最近检查"}, rows, marks, []float64{36, 62, 22, 26, 44})
		} else {
			d.wrappedPara("无源站健康数据。")
		}

		d.subTitle("HTTPS 证书生命周期预警")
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
			d.tableMarkedW([]string{"证书", "通用名", "状态", "到期日期", "剩余天数"}, rows, marks, []float64{40, 56, 26, 36, 32})
		} else {
			d.wrappedPara("无证书数据。")
		}

		d.subTitle("策略发布统计")
		d.tableMarked([]string{"发布总数", "成功", "失败", "进行中"}, [][]string{
			{fmt.Sprint(data.Publish.Total), fmt.Sprint(data.Publish.Success), fmt.Sprint(data.Publish.Failed), fmt.Sprint(data.Publish.Running)},
		}, []bool{att.PublishFailed})
	}

	d.subTitle("系统告警统计与未关闭清单")
	d.tableMarked([]string{"本期新增", "本期已解决", "当前未关闭", "未关闭严重", "未关闭高危"}, [][]string{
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
		d.tableMarkedW([]string{"严重度", "组件", "告警标题", "状态", "次数"}, rows, marks, []float64{20, 32, 96, 24, 18})
	}

	d.subTitle("灾备与离线规则特征库状态")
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
	d.tableMarkedW([]string{"巡检项", "状态与说明"}, [][]string{
		{"系统备份", bakText},
		{"WAF 规则特征库", rpText},
	}, []bool{ops.Backup.LatestSuccessAt == nil || ops.Backup.FailedInRange > 0, false}, []float64{45, 145})

	if includeWeb {
		d.secTitle("策略调优、防护模式与全栈访问控制")
		if len(ops.ObserveModeApps) > 0 {
			d.subTitle("观察模式应用核查清单（建议评估切阻断）")
			rows := make([][]string, 0, len(ops.ObserveModeApps))
			marks := make([]bool, 0, len(ops.ObserveModeApps))
			for _, a := range ops.ObserveModeApps {
				rows = append(rows, []string{a.Code, a.Name, orDash(a.BusinessOwner), ProtectionModeName(a.ProtectionMode)})
				marks = append(marks, true)
			}
			d.tableMarkedW([]string{"应用编码", "应用名称", "业务负责人", "当前模式"}, rows, marks, []float64{38, 60, 44, 48})
		}

		if len(ops.RuleTunings) > 0 {
			d.subTitle("高频命中规则 TOP10 与调优建议")
			for _, rt := range ops.RuleTunings {
				d.cardBlock(fmt.Sprintf("规则 %d：%s（命中 %d 次）", rt.RuleID, rt.RuleName, rt.Hits), 27, 54, 93, []string{
					"调优建议：" + orDash(rt.TuningAdvice),
				})
			}
		}

		d.subTitle("全栈访问控制运营（CC / 黑白名单 / Bot / 风险 / JWT / L7）")
		d.tableMarkedW([]string{"防护能力", "本期触发与处置统计"}, [][]string{
			{"CC 频率限制", fmt.Sprintf("阈值触发 %d / 拦截 %d / 临时封禁 %d", data.CCExceeded, data.CCRejected, data.CCTempBlocks)},
			{"IP 与 URL 名单", fmt.Sprintf("IP 白名单 %d / URL 白名单 %d / IP 黑名单拦截 %d", data.IPAllowHits, data.AccessExt.URLAllowHits, data.IPDenyHits)},
			{"L7 访问控制", fmt.Sprintf("规则命中 %d 次", data.AccessExt.L7RuleHits)},
			{"Bot 挑战防护", fmt.Sprintf("签发 %d / 通过 %d / 拒绝超时 %d", data.AccessExt.BotOffered, data.AccessExt.BotVerified, data.AccessExt.BotBlocked)},
			{"身份风险与 JWT", fmt.Sprintf("风险阻断 %d / 限速 %d / 挑战 %d / 身份封禁 %d / JWT 拒绝 %d",
				data.AccessExt.RiskBlocked, data.AccessExt.RiskRateLimited, data.AccessExt.RiskChallenged,
				data.AccessExt.IdentityBlocked, data.AccessExt.JWTBlocked)},
			{"误报与处置", fmt.Sprintf("确认误报 %d / 新增例外 %d / 未处置积压 %d（%.1f%%）",
				data.FalsePositives, data.ExceptionsCreated, data.Unprocessed, pct(data.Unprocessed, data.EventsTotal))},
		}, []bool{att.CCNoBlock, false, false, false, false, pct(data.Unprocessed, data.EventsTotal) > 30}, []float64{45, 145})

		d.secTitle("攻击态势监控与溯源")
		d.chart(charts.Traffic)
		d.chart(charts.AttackTrend)
		d.chart(charts.AttackHours)
		if t := peakHourText(data.AttackHours); t != "" {
			d.wrappedPara(t)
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
			d.tableMarkedW([]string{"#", "攻击源 IP", "事件数"}, rows, nil, []float64{20, 110, 60})
		}
	}

	if includeAPI && data.API != nil && data.API.Asset != nil {
		d.secTitle("API 防护网关运维视图")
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

	d.secTitle("运维行动清单（分级作业指引）")
	d.subTitle("一、紧急处置")
	for _, s := range ops.Actions.Urgent {
		d.wrappedPara("• " + s)
	}
	d.subTitle("二、策略调优与封禁收敛")
	for _, s := range ops.Actions.Tuning {
		d.wrappedPara("• " + s)
	}
	d.subTitle("三、例行巡检与行业保障")
	for _, s := range ops.Actions.Routine {
		d.wrappedPara("• " + s)
	}
}
