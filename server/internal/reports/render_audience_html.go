package reports

import (
	"bytes"
	"fmt"
	"html/template"
	"strings"
	"time"
)

// 专属受众视角 HTML 报告渲染（EXEC 领导决策专报 / DEV 客户研发整改版 / OPS 安全运维运营版）。
// 全部采用固定内置 Go html/template 自动转义，CSS 全内联，图表内联消毒 SVG，零脚本零外部请求。

var audienceHTMLFuncs = template.FuncMap{
	"attackName":       AttackTypeName,
	"pct":              pct,
	"chartSVG":         chartSVGHTML,
	"warn":             warnHTML,
	"sevAlert":         severityAttention,
	"certAlert":        certAttention,
	"upAlert":          upstreamAttention,
	"compAlert":        componentAttention,
	"reportType":       ReportTypeName,
	"severityName":     SeverityName,
	"riskName":         RiskLevelName,
	"dispName":         DispositionName,
	"upStatusName":     UpstreamStatusName,
	"certStatusName":   CertStatusName,
	"pubType":          PublishTaskTypeName,
	"pubStatus":        PublishStatusName,
	"ruleDisplay":      RuleDisplayName,
	"actionName":       ActionName,
	"peakHourText":     peakHourText,
	"confirmedRate":    confirmedRate,
	"assetStatus":      AssetStatusName,
	"weakStatus":       WeaknessStatusName,
	"weakCat":          WeaknessCategoryName,
	"sensitiveType":    SensitiveDataTypeName,
	"findingType":      FindingTypeName,
	"scopeName":        ContentScopeName,
	"audienceName":     AudienceName,
	"audienceTitle":    AudienceCoverTitle,
	"audienceSubtitle": AudienceSubtitle,
	"industryName":     IndustryProfileName,
	"protectMode":      ProtectionModeName,
	"alertStatus":      AlertStatusName,
	"backupType":       BackupTypeName,
	"directionName":    DirectionName,
	"lightLabel":       LightLabel,
	"lightShort":       LightShort,
	"compStatusLabel":  ComplianceStatusLabel,
	"priorityLabel":    PriorityLabel,
	"priorityShort":    PriorityShort,
	"toneClass":        func(tone string) string { return map[string]string{"bad": "warn", "good": "good"}[tone] },
	"lightClass": func(light string) string {
		switch light {
		case LightRed:
			return "light-red"
		case LightYellow:
			return "light-yellow"
		default:
			return "light-green"
		}
	},
	"compClass": func(st string) string {
		switch st {
		case "FAIL":
			return "light-red"
		case "WARN":
			return "light-yellow"
		default:
			return "light-green"
		}
	},
	"priorityClass": func(p string) string {
		switch p {
		case "P0":
			return "prio-p0"
		case "P1":
			return "prio-p1"
		default:
			return "prio-p2"
		}
	},
	"joinStr": func(s []string, sep string) string {
		if len(s) == 0 {
			return "-"
		}
		return strings.Join(s, sep)
	},
	"joinInts": func(ids []int) string {
		if len(ids) == 0 {
			return "-"
		}
		parts := make([]string, len(ids))
		for i, id := range ids {
			parts[i] = fmt.Sprint(id)
		}
		return strings.Join(parts, "、")
	},
	"fmtDate": func(t time.Time) string { return t.UTC().Format("2006-01-02") },
	"fmtTime": func(t time.Time) string { return t.UTC().Format("2006-01-02 15:04") },
	"fmtTimePtr": func(t *time.Time) string {
		if t == nil {
			return "-"
		}
		return t.UTC().Format("2006-01-02 15:04")
	},
	"fmtMs": func(ms *int) string {
		if ms == nil {
			return "-"
		}
		return fmt.Sprintf("%d ms", *ms)
	},
	"fmtCVSS": func(v *float64) string {
		if v == nil {
			return "-"
		}
		return fmt.Sprintf("%.1f", *v)
	},
	"inc": func(i int) int { return i + 1 },
	"orDash": func(s string) string {
		if strings.TrimSpace(s) == "" {
			return "-"
		}
		return s
	},
}

var (
	execHTMLTemplate = template.Must(template.New("report_exec").Funcs(audienceHTMLFuncs).Parse(execReportHTMLTpl))
	devHTMLTemplate  = template.Must(template.New("report_dev").Funcs(audienceHTMLFuncs).Parse(devReportHTMLTpl))
	opsHTMLTemplate  = template.Must(template.New("report_ops").Funcs(audienceHTMLFuncs).Parse(opsReportHTMLTpl))
)

// audienceRenderCtx 三视角公共渲染上下文。
type audienceRenderCtx struct {
	Tpl          *Template
	Data         *ReportData
	ReportNo     string
	Charts       *MainCharts
	Att          *Attention
	APIAtt       *APIAttention
	CompRows     []ComparisonRow
	Industry     IndustrySpec
	FooterNotice string
	IncludeWeb   bool
	IncludeAPI   bool
	Exec         *ExecReportExt
	Dev          *DevReportExt
	Ops          *OpsReportExt
	secNo        int
}

// SecNo 中文动态章节编号（一、二、三……）。
func (c *audienceRenderCtx) SecNo() string {
	c.secNo++
	return cnNumeral(c.secNo)
}

// ensureAudienceExt 确保即使调用方（如单测）直接传入未走 Collector 的 ReportData，也不会空指针崩溃。
func ensureAudienceExt(data *ReportData, aud string) (*ExecReportExt, *DevReportExt, *OpsReportExt) {
	spec := GetIndustrySpec(data.IndustryProfile)
	ops := data.Ops
	if ops == nil && (aud == AudienceOps || aud == AudienceExec) {
		ops = &OpsReportExt{}
		for _, a := range data.Applications {
			if strings.EqualFold(a.ProtectionMode, "OBSERVE") {
				ops.ObserveModeApps = append(ops.ObserveModeApps, a)
			}
		}
		ops.Actions = BuildOpsActionPlan(data)
	}
	var execExt *ExecReportExt
	if aud == AudienceExec {
		if data.Exec != nil {
			execExt = data.Exec
		} else {
			cards := make([]ExecAppScorecard, 0, len(data.Applications))
			for _, a := range data.Applications {
				cards = append(cards, ExecAppScorecard{
					AppCode:        a.Code,
					AppName:        a.Name,
					BusinessOwner:  a.BusinessOwner,
					TechnicalOwner: a.TechnicalOwner,
					ProtectionMode: a.ProtectionMode,
				})
			}
			execExt = BuildExecReport(data, cards)
		}
	}
	var devExt *DevReportExt
	if aud == AudienceDev {
		if data.Dev != nil {
			devExt = data.Dev
		} else {
			devExt = &DevReportExt{Industry: spec}
		}
	}
	return execExt, devExt, ops
}

func renderAudienceHTML(tpl *Template, data *ReportData, reportNo string, charts *MainCharts, aud string) ([]byte, error) {
	spec := GetIndustrySpec(data.IndustryProfile)
	execExt, devExt, opsExt := ensureAudienceExt(data, aud)
	footerNotice := tpl.FooterText
	if strings.TrimSpace(footerNotice) == "" && aud == AudienceExec {
		footerNotice = spec.ExecClassificationNote
	}
	ctx := &audienceRenderCtx{
		Tpl:          tpl,
		Data:         data,
		ReportNo:     reportNo,
		Charts:       charts,
		Att:          NewAttention(data),
		APIAtt:       NewAPIAttention(data.API),
		CompRows:     BuildComparisonRows(data),
		Industry:     spec,
		FooterNotice: footerNotice,
		IncludeWeb:   ContentScopeIncludesWeb(data.ContentScope),
		IncludeAPI:   data.API != nil && ContentScopeIncludesAPI(data.ContentScope),
		Exec:         execExt,
		Dev:          devExt,
		Ops:          opsExt,
	}

	var t *template.Template
	switch aud {
	case AudienceExec:
		t = execHTMLTemplate
	case AudienceDev:
		t = devHTMLTemplate
	default:
		t = opsHTMLTemplate
	}
	var buf bytes.Buffer
	if err := t.Execute(&buf, ctx); err != nil {
		return nil, fmt.Errorf("render %s html: %w", aud, err)
	}
	if buf.Len() > MaxReportFileSize {
		return nil, fmt.Errorf("report html exceeds %d bytes limit", MaxReportFileSize)
	}
	return buf.Bytes(), nil
}

// ============================================================================
// 1. 领导决策专报（EXEC — 面向国企/政企管理层）
// ============================================================================

const execReportHTMLTpl = `<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<title>{{.Tpl.ProductName}}{{audienceTitle .Data.Audience}} {{.ReportNo}}</title>
<style>
body{font-family:"Noto Sans CJK SC","PingFang SC","Microsoft YaHei",sans-serif;color:#1f2329;margin:0;background:#eef2f6}
.page{max-width:900px;margin:0 auto;background:#fff;padding:44px 52px;box-shadow:0 2px 12px rgba(27,54,93,.06)}
.hdr{display:flex;justify-content:space-between;align-items:center;border-bottom:2px solid #1b365d;padding-bottom:10px;margin-bottom:28px;font-size:12px;color:#4a5568}
.hdr .logo{font-size:16px;font-weight:700;color:#1b365d}
.cover{text-align:center;padding:72px 24px 56px;border-bottom:3px double #1b365d;margin-bottom:36px}
.cover .classify{display:inline-block;padding:3px 14px;border:1px solid #9b1c1c;color:#9b1c1c;font-size:12px;font-weight:700;letter-spacing:1px;margin-bottom:22px}
.cover .org{font-size:20px;font-weight:700;color:#1b365d;margin-bottom:8px}
.cover h1{font-size:30px;color:#0f2744;margin:14px 0 10px;letter-spacing:1px}
.cover .sub{color:#4a5568;font-size:14px;margin:6px 0}
.cover .tag{display:inline-block;margin:12px 4px;padding:4px 12px;background:#eaf0f8;color:#1b365d;border-radius:4px;font-size:12px;font-weight:600}
.cover .no{margin-top:24px;color:#1b365d;font-size:14px;font-weight:600}
.cover .sign{margin-top:48px;font-size:13px;color:#333;display:flex;justify-content:space-around;flex-wrap:wrap;gap:12px;border-top:1px solid #dce3ec;padding-top:18px}
h2{font-size:18px;color:#1b365d;border-left:4px solid #1b365d;padding:2px 0 2px 12px;margin:32px 0 14px;background:linear-gradient(90deg,#f2f6fb,transparent)}
h3{font-size:14px;color:#1b365d;margin:18px 0 8px}
.score-banner{display:flex;gap:20px;align-items:stretch;background:#f6f9fc;border:1px solid #d7e2ef;border-radius:6px;padding:18px 20px;margin:14px 0}
.score-left{min-width:170px;text-align:center;border-right:1px solid #d7e2ef;padding-right:18px;display:flex;flex-direction:column;justify-content:center}
.score-num{font-size:44px;font-weight:800;line-height:1.1;color:#1b365d}
.score-unit{font-size:13px;color:#646a73;margin-top:2px}
.score-right{flex:1;display:flex;flex-direction:column;justify-content:center}
.score-summary{font-size:14px;line-height:1.75;color:#1f2329;margin-bottom:10px;font-weight:500}
.dim-grid{display:grid;grid-template-columns:repeat(2,1fr);gap:8px;font-size:12px}
.dim-item{background:#fff;border:1px solid #e2e8f0;border-radius:4px;padding:6px 10px}
.dim-head{display:flex;justify-content:space-between;font-weight:700;margin-bottom:2px}
.dim-reason{color:#555;font-size:11px;line-height:1.5}
.bl-grid{display:grid;grid-template-columns:repeat(3,1fr);gap:12px;margin:14px 0}
.bl-card{border:1px solid #dce3ec;border-radius:6px;padding:12px 14px;background:#fff}
.bl-card.light-green{border-top:4px solid #15803d}
.bl-card.light-yellow{border-top:4px solid #d97706}
.bl-card.light-red{border-top:4px solid #c62828}
.bl-title{font-size:13px;font-weight:700;color:#1f2329;margin-bottom:6px;display:flex;justify-content:space-between;align-items:center}
.bl-text{font-size:12px;line-height:1.65;color:#4a5568}
.badge{display:inline-block;padding:2px 9px;border-radius:10px;color:#fff;font-size:11px;font-weight:700;white-space:nowrap}
.badge.light-green{background:#15803d}.badge.light-yellow{background:#d97706}.badge.light-red{background:#c62828}
.sup-card{border:1px solid #e2e8f0;border-left:4px solid #d97706;border-radius:4px;padding:12px 14px;margin:10px 0;background:#fffdf9}
.sup-card.light-red{border-left-color:#c62828;background:#fff8f8}
.sup-head{display:flex;justify-content:space-between;align-items:center;gap:8px;margin-bottom:6px;font-size:14px;font-weight:700;color:#1f2329}
.sup-meta{font-size:12px;color:#4a5568;margin-bottom:4px}
.sup-act{font-size:12px;color:#1b365d;font-weight:600;line-height:1.65}
table{border-collapse:collapse;width:100%;margin:12px 0;font-size:12.5px}
th,td{border:1px solid #d8e0ea;padding:7px 10px;text-align:left;vertical-align:top}
th{background:#edf2f7;color:#1b365d;font-weight:700}
.kv{color:#333;font-size:13px;line-height:1.85;margin:6px 0}
.chart{margin:16px 0;text-align:center}.chart svg{max-width:100%;height:auto}
.warn{color:#c62828;font-weight:700}.good{color:#15803d;font-weight:700}
ul{line-height:1.85;font-size:13px;padding-left:20px;margin:6px 0}
.gov-grid{display:grid;grid-template-columns:1fr;gap:10px;margin-top:10px}
.gov-box{border:1px solid #d8e0ea;border-radius:5px;padding:12px 16px;background:#fafcff}
.gov-box h3{margin:0 0 6px;font-size:14px}
.ftr{margin-top:40px;border-top:1px solid #d8e0ea;padding-top:12px;color:#646a73;font-size:12px;text-align:center}
@media print{body{background:#fff}.page{box-shadow:none;padding:24px}}
</style>
</head>
<body>
<div class="page">
{{if .Tpl.HeaderText}}<div class="hdr"><div class="logo">{{.Tpl.HeaderText}}</div><div>{{.ReportNo}} · {{audienceName .Data.Audience}}</div></div>{{end}}

{{if .Tpl.Show "cover"}}
<div class="cover">
  {{if .FooterNotice}}<div class="classify">{{.FooterNotice}}</div>{{end}}
  <div class="org">{{if .Tpl.CompanyName}}{{.Tpl.CompanyName}}{{else}}{{.Tpl.LogoText}}{{end}}</div>
  <h1>{{.Tpl.ProductName}} · {{audienceTitle .Data.Audience}}</h1>
  <div class="sub">{{audienceSubtitle .Data.Audience}}</div>
  <div>
    <span class="tag">{{.Industry.BadgeLabel}}</span>
    <span class="tag">{{reportType .Data.ReportType}}（{{fmtDate .Data.RangeStart}} 至 {{fmtDate .Data.RangeEnd}}）</span>
    <span class="tag">{{scopeName .Data.ContentScope}}</span>
  </div>
  <div class="no">报告编号：{{.ReportNo}}</div>
  <div class="sign">
    <span>编制单位/人：{{orDash .Tpl.PreparedBy}}</span>
    <span>审核签发：{{orDash .Tpl.ReviewedBy}}</span>
    <span>出具时间：{{fmtTime .Data.GeneratedAt}} UTC</span>
  </div>
</div>
{{end}}

<h2>{{.SecNo}}、呈阅摘要（一页纸总览）</h2>
<div class="score-banner">
  <div class="score-left">
    <div class="score-num">{{.Exec.Score.Total}}</div>
    <div class="score-unit">综合安全健康评分（满分 100）</div>
    <div style="margin-top:8px"><span class="badge {{lightClass .Exec.Score.Light}}">{{lightLabel .Exec.Score.Light}}</span></div>
  </div>
  <div class="score-right">
    <div class="score-summary">{{.Exec.Score.SummaryText}}</div>
    <div class="dim-grid">
      {{range .Exec.Score.Dimensions}}
      <div class="dim-item">
        <div class="dim-head"><span>{{.Name}}</span><span>{{.Score}} / {{.Max}} 分</span></div>
        <div class="dim-reason">{{.Reason}}</div>
      </div>
      {{end}}
    </div>
  </div>
</div>

<h3>三大核心底线核查</h3>
<div class="bl-grid">
  {{range .Exec.BottomLines}}
  <div class="bl-card {{lightClass .Light}}">
    <div class="bl-title"><span>{{.Title}}</span><span class="badge {{lightClass .Light}}">{{lightShort .Light}}</span></div>
    <div class="bl-text">{{.Summary}}</div>
  </div>
  {{end}}
</div>

{{if .Exec.Highlights}}
<h3>本期工作成效亮点</h3>
<ul>{{range .Exec.Highlights}}<li>{{.}}</li>{{end}}</ul>
{{end}}

<h2>{{.SecNo}}、需领导关注与协调督办事项</h2>
{{if .Exec.SupervisionItems}}
{{range $i, $it := .Exec.SupervisionItems}}
<div class="sup-card {{lightClass $it.Level}}">
  <div class="sup-head">
    <span>{{inc $i}}. {{$it.Title}}</span>
    <span class="badge {{lightClass $it.Level}}">{{$it.Urgency}}</span>
  </div>
  <div class="sup-meta"><b>建议牵头部门：</b>{{$it.LeadDept}}　|　<b>情况说明：</b>{{$it.Detail}}</div>
  <div class="sup-act">建议督办动作：{{$it.Action}}</div>
</div>
{{end}}
{{else}}
<div class="kv"><span class="good">本期未触发红黄牌督办事项，各业务系统及边界防线总体平稳受控。</span></div>
{{end}}

<h2>{{.SecNo}}、总体安全态势与威胁研判</h2>
{{if .CompRows}}
<h3>核心防护指标环比对照</h3>
<table>
<tr><th>管理指标</th><th>本期</th><th>上一等长周期</th><th>环比变化</th></tr>
{{range .CompRows}}<tr><td>{{.Name}}</td><td>{{.Current}}</td><td>{{.Previous}}</td><td class="{{toneClass .Tone}}">{{.Delta}}</td></tr>{{end}}
</table>
{{end}}
{{if .IncludeWeb}}
{{chartSVG .Charts.AttackTrend}}
{{chartSVG .Charts.AttackTypes}}
{{if .Exec.ThreatSummaries}}
<h3>主要外部威胁业务影响研判</h3>
<table>
<tr><th>#</th><th>威胁分类（业务语言）</th><th>潜在业务后果</th><th>拦截/事件数</th><th>占比</th></tr>
{{range $i, $t := .Exec.ThreatSummaries}}
<tr><td>{{inc $i}}</td><td><b>{{$t.BizName}}</b></td><td>{{$t.BizImpact}}</td><td>{{$t.Count}}</td><td>{{printf "%.1f%%" $t.SharePct}}</td></tr>
{{end}}
</table>
{{else}}<div class="kv">报告期内未监测到外部 Web 攻击威胁，业务访问环境平稳。</div>{{end}}
{{end}}
{{if .IncludeAPI}}
{{chartSVG .Charts.API.WeakStatus}}
{{end}}

<h2>{{.SecNo}}、各业务系统安全态势与责任落实</h2>
<div class="kv">按风险从高到低排序（覆盖 {{len .Exec.AppScorecards}} 个受保护业务系统），便于压实「谁主管谁负责、谁运行谁负责」责任制：</div>
{{if .Exec.AppScorecards}}
{{chartSVG .Charts.AttackedApps}}
<table>
<tr><th>业务系统</th><th>业务负责人</th><th>防护状态</th><th>攻击事件</th><th>拦截率</th>{{if .IncludeAPI}}<th>未修/超期弱点</th>{{end}}<th>风险灯</th><th>主要关注点</th></tr>
{{range .Exec.AppScorecards}}
<tr>
  <td><b>{{.AppName}}</b></td>
  <td>{{orDash .BusinessOwner}}</td>
  <td>{{warn (eq .ProtectionMode "OBSERVE") (protectMode .ProtectionMode)}}</td>
  <td>{{.EventsTotal}}</td>
  <td>{{if gt .EventsTotal 0}}{{printf "%.1f%%" (pct .EventsBlocked .EventsTotal)}}{{else}}-{{end}}</td>
  {{if $.IncludeAPI}}<td>{{.OpenWeaknesses}} / {{warn (gt .OverdueWeak 0) (printf "%d" .OverdueWeak)}}</td>{{end}}
  <td><span class="badge {{lightClass .Light}}">{{lightShort .Light}}</span></td>
  <td>{{.MainIssue}}</td>
</tr>
{{end}}
</table>
{{else}}<div class="kv">当前报告范围暂无受保护业务系统记录。</div>{{end}}

<h2>{{.SecNo}}、行业合规与考核底线对标核查</h2>
<div class="kv"><b>适用行业属性：</b>{{.Industry.BadgeLabel}}　|　<b>对标依据：</b>{{.Industry.RegulatoryBasis}}（以下为基于平台实测运行数据的技术核查结果，供内部管理与迎检自查参考）</div>
<table>
<tr><th>合规核查领域</th><th>对标标准与要求</th><th>本期实测核查依据</th><th>核查结论</th></tr>
{{range .Exec.ComplianceRows}}
<tr>
  <td><b>{{.DomainName}}</b></td>
  <td>{{.Standard}}</td>
  <td>{{.Evidence}}</td>
  <td><span class="badge {{compClass .Status}}">{{compStatusLabel .Status}}</span></td>
</tr>
{{end}}
</table>

<h2>{{.SecNo}}、管理决策与下阶段工作建议</h2>
<div class="gov-grid">
  <div class="gov-box">
    <h3>（一）立即督办事项（1–7 日内闭环）</h3>
    <ul>{{range .Exec.Governance.Immediate}}<li>{{.}}</li>{{end}}</ul>
  </div>
  <div class="gov-box">
    <h3>（二）短期推进事项（30 日内落实）</h3>
    <ul>{{range .Exec.Governance.ShortTerm}}<li>{{.}}</li>{{end}}</ul>
  </div>
  <div class="gov-box">
    <h3>（三）长效治理机制（常态化制度建设）</h3>
    <ul>{{range .Exec.Governance.LongTerm}}<li>{{.}}</li>{{end}}</ul>
  </div>
</div>

{{if .FooterNotice}}<div class="ftr">{{.FooterNotice}}</div>{{end}}
<div class="ftr">本报告由 {{.Tpl.ProductName}} 自动生成（{{audienceName .Data.Audience}} · {{.Industry.Name}}）。报告编号：{{.ReportNo}}</div>
</div>
</body>
</html>
`

// ============================================================================
// 2. 客户研发整改版（DEV — 面向客户应用研发/承建商团队）
// ============================================================================

const devReportHTMLTpl = `<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<title>{{.Tpl.ProductName}}{{audienceTitle .Data.Audience}} {{.ReportNo}}</title>
<style>
body{font-family:"Noto Sans CJK SC","PingFang SC","Microsoft YaHei",sans-serif;color:#1f2329;margin:0;background:#f3f5f8}
.page{max-width:940px;margin:0 auto;background:#fff;padding:42px 48px}
.hdr{display:flex;justify-content:space-between;align-items:center;border-bottom:2px solid #154360;padding-bottom:10px;margin-bottom:24px;font-size:12px;color:#4a5568}
.hdr .logo{font-size:16px;font-weight:700;color:#154360}
.cover{text-align:center;padding:64px 20px 48px;border-bottom:2px solid #154360;margin-bottom:32px}
.cover .logo{font-size:22px;font-weight:700;color:#154360}
.cover h1{font-size:28px;color:#0f293d;margin:12px 0 8px}
.cover .sub{color:#4a5568;font-size:14px;margin:5px 0}
.cover .tag{display:inline-block;margin:10px 4px;padding:3px 11px;background:#e6f0f6;color:#154360;border-radius:4px;font-size:12px;font-weight:600}
.cover .sign{margin-top:40px;font-size:13px;color:#333;display:flex;justify-content:space-around;flex-wrap:wrap;gap:12px;border-top:1px solid #dce3ec;padding-top:16px}
h2{font-size:17px;color:#154360;border-left:4px solid #154360;padding-left:10px;margin:30px 0 12px}
h3{font-size:14px;color:#154360;margin:16px 0 8px}
.notice{background:#fff7ed;border:1px solid #fed7aa;border-left:4px solid #d97706;padding:12px 16px;border-radius:4px;font-size:13px;line-height:1.75;margin:14px 0}
.prio-grid{display:grid;grid-template-columns:repeat(4,1fr);gap:12px;margin:14px 0}
.prio-card{border:1px solid #dce3ec;border-radius:6px;padding:12px 14px;text-align:center;background:#fafcfe}
.prio-card .num{font-size:28px;font-weight:800;line-height:1.2}
.prio-card .lbl{font-size:12px;color:#4a5568;margin-top:4px}
.prio-p0{background:#c62828;color:#fff}.prio-p1{background:#d97706;color:#fff}.prio-p2{background:#2563eb;color:#fff}
.badge{display:inline-block;padding:2px 8px;border-radius:4px;font-size:11px;font-weight:700;white-space:nowrap}
.risk-card{border:1px solid #d8e1ea;border-radius:6px;margin:14px 0;overflow:hidden;page-break-inside:avoid}
.risk-card-hd{background:#f0f5f9;padding:10px 14px;display:flex;justify-content:space-between;align-items:center;gap:10px;border-bottom:1px solid #d8e1ea;flex-wrap:wrap}
.risk-card-title{font-size:13.5px;font-weight:700;color:#0f293d}
.risk-card-meta{padding:8px 14px;background:#fafcfe;border-bottom:1px solid #e6edf4;font-size:12px;color:#334155;line-height:1.75}
.risk-card-body{padding:10px 14px;font-size:12.5px;line-height:1.75}
.risk-card-body p{margin:4px 0}
.code-tag{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;background:#edf2f7;padding:1px 6px;border-radius:3px;font-size:11.5px;color:#1e293b}
table{border-collapse:collapse;width:100%;margin:10px 0;font-size:12px}
th,td{border:1px solid #d8e1ea;padding:6px 8px;text-align:left;vertical-align:top;word-break:break-word}
th{background:#edf3f8;color:#154360;font-weight:700}
.kv{color:#333;font-size:13px;line-height:1.8;margin:6px 0}
.chart{margin:14px 0;text-align:center}.chart svg{max-width:100%;height:auto}
.warn{color:#c62828;font-weight:700}.good{color:#15803d;font-weight:700}
ul{line-height:1.8;font-size:13px;padding-left:20px;margin:6px 0}
.ftr{margin-top:40px;border-top:1px solid #d8e1ea;padding-top:12px;color:#646a73;font-size:12px;text-align:center}
@media print{body{background:#fff}.page{padding:20px}}
</style>
</head>
<body>
<div class="page">
{{if .Tpl.HeaderText}}<div class="hdr"><div class="logo">{{.Tpl.HeaderText}}</div><div>{{.ReportNo}} · {{audienceName .Data.Audience}}</div></div>{{end}}

{{if .Tpl.Show "cover"}}
<div class="cover">
  <div class="logo">{{.Tpl.LogoText}}</div>
  <h1>{{.Tpl.ProductName}} · {{audienceTitle .Data.Audience}}</h1>
  <div class="sub">{{.Tpl.CompanyName}}</div>
  <div class="sub">{{audienceSubtitle .Data.Audience}}</div>
  <div>
    <span class="tag">{{.Industry.BadgeLabel}}</span>
    <span class="tag">{{reportType .Data.ReportType}}（{{fmtDate .Data.RangeStart}} 至 {{fmtDate .Data.RangeEnd}}）</span>
    <span class="tag">{{scopeName .Data.ContentScope}}</span>
  </div>
  <div class="sub" style="margin-top:14px;color:#154360;font-weight:600">报告编号：{{.ReportNo}}</div>
  <div class="sign">
    <span>编制：{{orDash .Tpl.PreparedBy}}</span>
    <span>审核：{{orDash .Tpl.ReviewedBy}}</span>
    <span>生成时间：{{fmtTime .Data.GeneratedAt}} UTC</span>
  </div>
</div>
{{end}}

<div class="notice">
  <b>致研发团队重要说明：</b>网关安全拦截（虚拟补丁）仅为边界应急缓解手段，<b>不能替代业务代码根治修复</b>。报告中标注为「未阻断/观察放行」或「P0 紧急」的风险项存在直接利用隐患，请优先排期修复；为保障数据安全，本报告仅提供脱敏定位元数据（接口路径、触发参数位置、规则 ID、CVE/CNNVD 与 <span class="code-tag">request_id</span>），不含原始攻击载荷。
</div>

<h2>{{.SecNo}}、整改任务总览与覆盖应用</h2>
<div class="prio-grid">
  <div class="prio-card"><div class="num" style="color:#c62828">{{.Dev.Counts.P0}}</div><div class="lbl">P0 紧急整改（24-72h）</div></div>
  <div class="prio-card"><div class="num" style="color:#d97706">{{.Dev.Counts.P1}}</div><div class="lbl">P1 高优整改（7天内）</div></div>
  <div class="prio-card"><div class="num" style="color:#2563eb">{{.Dev.Counts.P2}}</div><div class="lbl">P2 常规治理（30天内）</div></div>
  <div class="prio-card"><div class="num" style="color:{{if gt .Dev.UnblockedHighCount 0}}#c62828{{else}}#15803d{{end}}">{{.Dev.UnblockedHighCount}}</div><div class="lbl">高危未阻断放行次数</div></div>
</div>

{{if .Data.Applications}}
<h3>涉及业务应用与研发接口人</h3>
<table>
<tr><th>#</th><th>应用编码</th><th>应用名称</th><th>技术负责人</th><th>当前防护模式</th>{{if .IncludeAPI}}<th>API 端点数</th>{{end}}</tr>
{{range $i, $a := .Data.Applications}}
<tr><td>{{inc $i}}</td><td>{{$a.Code}}</td><td><b>{{$a.Name}}</b></td><td>{{orDash $a.TechnicalOwner}}</td><td>{{warn (eq $a.ProtectionMode "OBSERVE") (protectMode $a.ProtectionMode)}}</td>{{if $.IncludeAPI}}<td>{{$a.APIEndpoints}}</td>{{end}}</tr>
{{end}}
</table>
{{end}}

<h3>{{.Industry.Name}}研发安全编码红线提示</h3>
<ul>{{range .Industry.DevIndustryRedlines}}<li>{{.}}</li>{{end}}</ul>

{{if .IncludeWeb}}
<h2>{{.SecNo}}、Web 应用风险接口与代码级修复指南</h2>
{{chartSVG .Charts.AttackTypes}}
{{chartSVG .Charts.TargetPaths}}
{{if .Dev.WebRisks}}
<div class="kv">按「应用 + 接口路径 + 攻击类型」聚合输出 TOP {{len .Dev.WebRisks}} 风险项（高危且未阻断项排最前）：</div>
{{range $i, $r := .Dev.WebRisks}}
<div class="risk-card">
  <div class="risk-card-hd">
    <div class="risk-card-title">#{{inc $i}}　[{{$r.AppName}}] <span class="code-tag">{{$r.Method}} {{$r.Path}}</span> — {{attackName $r.AttackType}}</div>
    <div>
      <span class="badge {{priorityClass $r.Priority}}">{{priorityShort $r.Priority}}</span>
      <span style="font-size:12px;margin-left:6px">最高严重度：{{warn (sevAlert $r.MaxSeverity) (severityName $r.MaxSeverity)}}</span>
    </div>
  </div>
  <div class="risk-card-meta">
    <b>技术负责人：</b>{{orDash $r.TechnicalOwner}}　|　
    <b>命中统计：</b>共 {{$r.TotalHits}} 次（阻断 {{$r.BlockedHits}} / 未阻断 {{warn (gt $r.UnblockedHits 0) (printf "%d" $r.UnblockedHits)}}）　|　
    <b>疑似触发参数/位置：</b><span class="code-tag">{{joinStr $r.MatchedVars "、"}}</span>　|　
    <b>命中规则 ID：</b>{{joinInts $r.RuleIDs}}{{if $r.VulnIDs}}　|　<b>关联漏洞编号：</b><span class="warn">{{joinStr $r.VulnIDs "、"}}</span>{{end}}
  </div>
  <div class="risk-card-body">
    <p><b>【风险说明】</b>{{$r.Guide.RiskPrinciple}}</p>
    <p><b>【代码修复方案】</b>{{$r.Guide.FixGuide}}</p>
    <p><b>【自测验证要点】</b>{{$r.Guide.VerifyGuide}}</p>
  </div>
</div>
{{end}}
{{else}}<div class="kv"><span class="good">报告期内未检出 Web 接口攻击风险项。</span></div>{{end}}

<h2>{{.SecNo}}、研发排障事件线索（脱敏 TOP20）</h2>
<div class="kv">研发团队可依据下表 <span class="code-tag">Request ID</span> 关联应用服务端日志定位调用栈与入参逻辑（不含未脱敏载荷）：</div>
{{if .Dev.TraceSamples}}
<table>
<tr><th>时间(UTC)</th><th>Request ID</th><th>应用</th><th>方法与路径</th><th>风险类型</th><th>触发参数</th><th>规则ID</th><th>严重度</th><th>网关动作</th></tr>
{{range .Dev.TraceSamples}}
<tr>
  <td>{{.OccurredAt.Format "01-02 15:04"}}</td>
  <td><span class="code-tag">{{.RequestID}}</span></td>
  <td>{{.AppName}}</td>
  <td><span class="code-tag">{{.Method}} {{.Path}}</span></td>
  <td>{{attackName .AttackType}}</td>
  <td><span class="code-tag">{{orDash .MatchedVariable}}</span></td>
  <td>{{if gt .RuleID 0}}{{.RuleID}}{{else}}-{{end}}</td>
  <td>{{warn (sevAlert .Severity) (severityName .Severity)}}</td>
  <td>{{warn (ne .Action "BLOCK") (actionName .Action)}}</td>
</tr>
{{end}}
</table>
{{else}}<div class="kv">报告期内无安全事件排障样本。</div>{{end}}
{{end}}

{{if .Dev.TechVulns}}
<h2>{{.SecNo}}、应用技术栈组件高危漏洞预警</h2>
<div class="kv">根据应用已登记技术栈匹配本地漏洞情报库的高危/严重 CVE，建议研发核查依赖版本树并安排升级：</div>
<table>
<tr><th>应用</th><th>技术组件</th><th>CVE 编号</th><th>严重度</th><th>CVSS</th><th>漏洞摘要</th></tr>
{{range .Dev.TechVulns}}
<tr><td>{{.AppName}}</td><td><span class="code-tag">{{.TechName}}</span></td><td><b>{{.CVEID}}</b></td><td>{{warn (sevAlert .Severity) (severityName .Severity)}}</td><td>{{fmtCVSS .CVSSScore}}</td><td>{{.Title}}</td></tr>
{{end}}
</table>
{{end}}

{{if .IncludeAPI}}
<h2>{{.SecNo}}、API 弱点整改台账与代码修复方案</h2>
{{chartSVG .Charts.API.WeakStatus}}
{{if .Dev.APIWeaknesses}}
<div class="kv">展示当前未闭环 API 弱点（TOP {{len .Dev.APIWeaknesses}}，超期与高危项优先）：</div>
{{range $i, $w := .Dev.APIWeaknesses}}
<div class="risk-card">
  <div class="risk-card-hd">
    <div class="risk-card-title">#{{inc $i}}　[{{$w.AppName}}] <span class="code-tag">{{$w.Method}} {{$w.Path}}</span> — {{$w.WeaknessName}}</div>
    <div>
      <span class="badge {{priorityClass $w.Priority}}">{{priorityShort $w.Priority}}</span>
      {{if $w.Overdue}}<span class="badge prio-p0" style="margin-left:4px">已超期</span>{{end}}
    </div>
  </div>
  <div class="risk-card-meta">
    <b>分类：</b>{{weakCat $w.Category}}　|　
    <b>严重度：</b>{{warn (sevAlert $w.Severity) (severityName $w.Severity)}}　|　
    <b>状态：</b>{{weakStatus $w.Status}}　|　
    <b>负责人：</b>{{orDash $w.Owner}}　|　
    <b>整改期限：</b>{{warn $w.Overdue (fmtTimePtr $w.DueDate)}}　|　
    <b>累计触发：</b>{{$w.TriggerCount}} 次
  </div>
  <div class="risk-card-body">
    <p><b>【风险说明】</b>{{$w.Guide.RiskPrinciple}}</p>
    <p><b>【代码修复方案】</b>{{$w.Guide.FixGuide}}</p>
    <p><b>【自测验证要点】</b>{{$w.Guide.VerifyGuide}}</p>
  </div>
</div>
{{end}}
{{else}}<div class="kv"><span class="good">当前无未闭环 API 弱点。</span></div>{{end}}

{{if .Dev.APIRiskGroups}}
<h2>{{.SecNo}}、API 运行时风险发现聚合与处置指引</h2>
{{chartSVG .Charts.API.RiskType}}
<table>
<tr><th>优先级</th><th>应用</th><th>接口</th><th>发现类型</th><th>严重度</th><th>未闭环/本期</th><th>核心修复建议</th></tr>
{{range .Dev.APIRiskGroups}}
<tr>
  <td><span class="badge {{priorityClass .Priority}}">{{priorityShort .Priority}}</span></td>
  <td>{{.AppName}}</td>
  <td><span class="code-tag">{{.Method}} {{.Path}}</span></td>
  <td>{{findingType .FindingType}}</td>
  <td>{{warn (sevAlert .MaxSeverity) (severityName .MaxSeverity)}}</td>
  <td>{{.OpenCount}} / {{.RangeCount}}</td>
  <td>{{.Guide.FixGuide}}</td>
</tr>
{{end}}
</table>
{{end}}

<h2>{{.SecNo}}、涉敏 API 精确字段定位与最小化治理</h2>
{{chartSVG .Charts.API.SensType}}
{{if .Dev.SensitiveFields}}
<div class="kv">以下列出涉敏字段所在接口、传输方向与 JSON/参数结构路径（不含明文值），请研发核查是否满足数据最小化与服务端脱敏规范：</div>
<table>
<tr><th>#</th><th>应用</th><th>接口</th><th>方向</th><th>字段路径（structured_path）</th><th>敏感数据类型</th></tr>
{{range $i, $sf := .Dev.SensitiveFields}}
<tr><td>{{inc $i}}</td><td>{{$sf.AppName}}</td><td><span class="code-tag">{{$sf.Method}} {{$sf.Path}}</span></td><td>{{directionName $sf.Direction}}</td><td><span class="code-tag">{{$sf.StructuredPath}}</span></td><td><b>{{sensitiveType $sf.DataType}}</b></td></tr>
{{end}}
</table>
{{else}}<div class="kv">当前范围未识别到 API 敏感数据字段。</div>{{end}}

{{if .Data.API.Asset}}{{if .Data.API.Asset.ShadowList}}
<h3>影子 API 清单（需研发补录 OpenAPI 规范或下线测试路由）</h3>
<table>
<tr><th>#</th><th>方法</th><th>路径</th><th>资产状态</th><th>命中次数</th><th>最近活跃</th></tr>
{{range $i, $e := .Data.API.Asset.ShadowList}}<tr><td>{{inc $i}}</td><td>{{$e.Method}}</td><td><span class="code-tag">{{$e.Path}}</span></td><td>{{assetStatus $e.Status}}</td><td>{{$e.Hits}}</td><td>{{fmtTime $e.LastSeen}}</td></tr>{{end}}
</table>
{{end}}{{end}}
{{end}}

<h2>{{.SecNo}}、整改排期与复测闭环指引</h2>
<ul>
  <li><b>P0 紧急项（24–72 小时）：</b>优先修复严重/高危未阻断 Web 注入与命令执行漏洞、未认证敏感 API、对象/功能越权（BOLA/BFLA）及超期未修弱点；修复合入前务必补充单元测试防止回归。</li>
  <li><b>P1 高优项（7 天内）：</b>完成高危已由网关虚拟补丁临时拦截的源码漏洞修复、涉敏响应出参脱敏及 URL 敏感参数迁移至 HTTPS POST Body。</li>
  <li><b>P2 常规项（30 天内）：</b>清理影子/僵尸遗留路由、同步 OpenAPI 规范消除 Schema 漂移、统一生产异常脱敏与版本号隐藏。</li>
  <li><b>复测销号流程：</b>代码发布上线后，在九章平台「API 弱点中心」标记为已整改并通知安全运维团队安排复测，复测通过后方可正式归档销号。</li>
</ul>

{{if .Tpl.FooterText}}<div class="ftr">{{.Tpl.FooterText}}</div>{{end}}
<div class="ftr">本报告由 {{.Tpl.ProductName}} 自动生成（{{audienceName .Data.Audience}} · {{.Industry.Name}}）。报告编号：{{.ReportNo}}</div>
</div>
</body>
</html>
`

// ============================================================================
// 3. 安全运维运营版（OPS — 面向客户安全运维/SOC团队）
// ============================================================================

const opsReportHTMLTpl = `<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<title>{{.Tpl.ProductName}}{{audienceTitle .Data.Audience}} {{.ReportNo}}</title>
<style>
body{font-family:"Noto Sans CJK SC","PingFang SC","Microsoft YaHei",sans-serif;color:#1f2329;margin:0;background:#f5f6f7}
.page{max-width:920px;margin:0 auto;background:#fff;padding:44px 50px}
.hdr{display:flex;justify-content:space-between;align-items:center;border-bottom:2px solid #1f4e79;padding-bottom:10px;margin-bottom:26px;font-size:12px;color:#646a73}
.hdr .logo{font-size:16px;font-weight:700;color:#1f4e79}
.cover{text-align:center;padding:64px 20px 48px;border-bottom:2px solid #1f4e79;margin-bottom:32px}
.cover .logo{font-size:24px;font-weight:700;color:#1f4e79}
.cover h1{font-size:28px;margin:12px 0 8px}
.cover .sub{color:#646a73;font-size:14px;margin:5px 0}
.cover .tag{display:inline-block;margin:10px 4px;padding:3px 11px;background:#eaf2f8;color:#1f4e79;border-radius:4px;font-size:12px;font-weight:600}
.cover .sign{margin-top:42px;font-size:13px;color:#333;display:flex;justify-content:space-around;flex-wrap:wrap;gap:12px;border-top:1px solid #dee0e3;padding-top:16px}
h2{font-size:17px;color:#1f4e79;border-left:4px solid #1f4e79;padding-left:10px;margin:30px 0 12px}
h3{font-size:14px;color:#1f4e79;margin:16px 0 8px}
table{border-collapse:collapse;width:100%;margin:10px 0;font-size:12.5px}
th,td{border:1px solid #dee0e3;padding:6px 9px;text-align:left;vertical-align:top}
th{background:#f0f4f8;color:#1f4e79}
.kpi-grid{display:grid;grid-template-columns:repeat(4,1fr);gap:10px;margin:12px 0}
.kpi-card{border:1px solid #dee0e3;border-radius:6px;padding:12px;text-align:center;background:#fafcff}
.kpi-card .v{font-size:22px;font-weight:700;color:#1f4e79}
.kpi-card .l{font-size:12px;color:#646a73;margin-top:4px}
.kv{color:#333;font-size:13px;line-height:1.85;margin:6px 0}
.chart{margin:14px 0;text-align:center}.chart svg{max-width:100%;height:auto}
.warn{color:#d83931;font-weight:700}.good{color:#2ea44f;font-weight:700}
.badge{display:inline-block;padding:2px 9px;border-radius:10px;color:#fff;font-size:11px;font-weight:700}
.risk-LOW{background:#2ea44f}.risk-MEDIUM{background:#d4a106}.risk-HIGH{background:#d83931}.risk-CRITICAL{background:#8b0000}
.act-box{border:1px solid #dee0e3;border-radius:5px;padding:10px 14px;margin:10px 0;background:#fafcff}
ul{line-height:1.85;font-size:13px;padding-left:20px;margin:6px 0}
.ftr{margin-top:42px;border-top:1px solid #dee0e3;padding-top:12px;color:#8f959e;font-size:12px;text-align:center}
@media print{body{background:#fff}.page{padding:20px}}
</style>
</head>
<body>
<div class="page">
{{if .Tpl.HeaderText}}<div class="hdr"><div class="logo">{{.Tpl.HeaderText}}</div><div>{{.ReportNo}} · {{audienceName .Data.Audience}}</div></div>{{end}}

{{if .Tpl.Show "cover"}}
<div class="cover">
  <div class="logo">{{.Tpl.LogoText}}</div>
  <h1>{{.Tpl.ProductName}} · {{audienceTitle .Data.Audience}}</h1>
  <div class="sub">{{.Tpl.CompanyName}}</div>
  <div class="sub">{{audienceSubtitle .Data.Audience}}</div>
  <div>
    <span class="tag">{{.Industry.BadgeLabel}}</span>
    <span class="tag">{{reportType .Data.ReportType}}（{{fmtDate .Data.RangeStart}} 至 {{fmtDate .Data.RangeEnd}}）</span>
    <span class="tag">{{scopeName .Data.ContentScope}}</span>
  </div>
  <div class="sub" style="margin-top:14px;color:#1f4e79;font-weight:600">报告编号：{{.ReportNo}}</div>
  <div class="sign">
    <span>编制：{{orDash .Tpl.PreparedBy}}</span>
    <span>审核：{{orDash .Tpl.ReviewedBy}}</span>
    <span>生成时间：{{fmtTime .Data.GeneratedAt}} UTC</span>
  </div>
</div>
{{end}}

<h2>{{.SecNo}}、安全运维总览与环比对照</h2>
<div class="kv">统计周期：{{fmtTime .Data.RangeStart}} 至 {{fmtTime .Data.RangeEnd}}（UTC）；覆盖应用：{{len .Data.Applications}} 个；行业属性：{{.Industry.BadgeLabel}}</div>
{{if .IncludeWeb}}
<div class="kpi-grid">
  <div class="kpi-card"><div class="v">{{.Data.TotalRequests}}</div><div class="l">总请求数</div></div>
  <div class="kpi-card"><div class="v">{{.Data.EventsTotal}}</div><div class="l">安全事件（阻断率 {{printf "%.1f%%" (pct .Data.EventsBlocked .Data.EventsTotal)}}）</div></div>
  <div class="kpi-card"><div class="v">{{warn .Att.HighSeverity (printf "%d" .Data.HighSeverity)}}</div><div class="l">高危及以上事件</div></div>
  <div class="kpi-card"><div class="v">{{warn (gt .Ops.Alerts.OpenTotal 0) (printf "%d" .Ops.Alerts.OpenTotal)}}</div><div class="l">当前未关闭系统告警</div></div>
</div>
{{if .CompRows}}
<table><tr><th>指标</th><th>本期</th><th>上期</th><th>变化</th></tr>
{{range .CompRows}}<tr><td>{{.Name}}</td><td>{{.Current}}</td><td>{{.Previous}}</td><td class="{{toneClass .Tone}}">{{.Delta}}</td></tr>{{end}}
</table>
{{end}}
{{end}}

<h2>{{.SecNo}}、平台运行与基础保障监控</h2>
<h3>系统组件运行快照</h3>
{{if .Data.Components}}
<table><tr><th>组件</th><th>状态</th><th>说明</th><th>快照时间</th></tr>
{{range .Data.Components}}<tr><td>{{warn (compAlert .Status) .Component}}</td><td>{{warn (compAlert .Status) (upStatusName .Status)}}</td><td>{{.Message}}</td><td>{{fmtTime .TakenAt}}</td></tr>{{end}}
</table>
{{else}}<div class="kv">无系统组件快照数据。</div>{{end}}

{{if .IncludeWeb}}
<h3>源站健康与响应时延</h3>
{{if .Data.Upstreams}}
<table><tr><th>源站</th><th>地址</th><th>状态</th><th>响应耗时</th><th>最近检查时间</th></tr>
{{range .Data.Upstreams}}<tr><td>{{warn (upAlert .Status) .Name}}</td><td>{{.Address}}</td><td>{{warn (upAlert .Status) (upStatusName .Status)}}</td><td>{{fmtMs .ResponseTimeMs}}</td><td>{{fmtTimePtr .CheckedAt}}</td></tr>{{end}}
</table>
{{else}}<div class="kv">无源站健康数据。</div>{{end}}

<h3>HTTPS 证书生命周期预警</h3>
{{if .Data.Certificates}}
<table><tr><th>证书</th><th>通用名</th><th>状态</th><th>到期时间</th><th>剩余天数</th></tr>
{{range .Data.Certificates}}<tr><td>{{warn (certAlert .DaysRemaining) .Name}}</td><td>{{.CommonName}}</td><td>{{certStatusName .Status}}</td><td>{{fmtTimePtr .NotAfter}}</td><td>{{if .NotAfter}}{{warn (certAlert .DaysRemaining) (printf "%d" .DaysRemaining)}}{{else}}-{{end}}</td></tr>{{end}}
</table>
{{else}}<div class="kv">无证书记录。</div>{{end}}

<h3>策略发布通道状态</h3>
<table>
<tr><th>发布总数</th><th>成功</th><th>失败</th><th>进行中</th></tr>
<tr><td>{{.Data.Publish.Total}}</td><td>{{.Data.Publish.Success}}</td><td>{{warn .Att.PublishFailed (printf "%d" .Data.Publish.Failed)}}</td><td>{{.Data.Publish.Running}}</td></tr>
</table>
{{if .Data.Publish.Recent}}
<table><tr><th>时间</th><th>类型</th><th>状态</th><th>摘要</th></tr>
{{range .Data.Publish.Recent}}<tr><td>{{fmtTime .RequestedAt}}</td><td>{{pubType .TaskType}}</td><td>{{warn (eq .Status "FAILED") (pubStatus .Status)}}</td><td>{{.Summary}}</td></tr>{{end}}
</table>
{{end}}
{{end}}

<h3>系统告警汇总与未关闭告警清单</h3>
<table>
<tr><th>本期新增告警</th><th>本期已解决</th><th>当前未闭环总数</th><th>未闭环严重</th><th>未闭环高危</th><th>未闭环中危</th></tr>
<tr>
  <td>{{.Ops.Alerts.NewInRange}}</td><td>{{.Ops.Alerts.ResolvedInRange}}</td>
  <td>{{warn (gt .Ops.Alerts.OpenTotal 0) (printf "%d" .Ops.Alerts.OpenTotal)}}</td>
  <td>{{warn (gt .Ops.Alerts.OpenCritical 0) (printf "%d" .Ops.Alerts.OpenCritical)}}</td>
  <td>{{warn (gt .Ops.Alerts.OpenHigh 0) (printf "%d" .Ops.Alerts.OpenHigh)}}</td>
  <td>{{.Ops.Alerts.OpenMedium}}</td>
</tr>
</table>
{{if .Ops.Alerts.OpenList}}
<table><tr><th>严重度</th><th>组件</th><th>告警标题</th><th>状态</th><th>累计次数</th><th>最近触发</th></tr>
{{range .Ops.Alerts.OpenList}}
<tr><td>{{warn (sevAlert .Severity) (severityName .Severity)}}</td><td>{{.Component}}</td><td>{{.Title}}</td><td>{{alertStatus .Status}}</td><td>{{.OccurrenceCount}}</td><td>{{fmtTime .LastSeenAt}}</td></tr>
{{end}}
</table>
{{else}}<div class="kv"><span class="good">当前无未关闭系统告警。</span></div>{{end}}

<h3>灾备与离线规则特征库状态</h3>
<table>
<tr><th>巡检项</th><th>当前状态</th><th>说明</th></tr>
<tr>
  <td>系统备份状态</td>
  <td>{{if .Ops.Backup.LatestSuccessAt}}<span class="good">存在有效备份</span>{{else}}<span class="warn">暂无成功备份</span>{{end}}</td>
  <td>最近成功：{{fmtTimePtr .Ops.Backup.LatestSuccessAt}}{{if .Ops.Backup.LatestType}}（{{backupType .Ops.Backup.LatestType}}，{{if .Ops.Backup.LatestVerified}}已验证{{else}}未验证{{end}}）{{end}}；本期失败：{{warn (gt .Ops.Backup.FailedInRange 0) (printf "%d" .Ops.Backup.FailedInRange)}} 次</td>
</tr>
<tr>
  <td>当前生效 WAF 规则包</td>
  <td>{{if .Ops.RulePack.Version}}{{.Ops.RulePack.Version}}{{else}}内置默认规则集{{end}}</td>
  <td>{{if .Ops.RulePack.CRSVersion}}CRS 版本：{{.Ops.RulePack.CRSVersion}}；生效时间：{{fmtTimePtr .Ops.RulePack.AppliedAt}}{{else}}未导入外部离线规则包{{end}}</td>
</tr>
</table>

{{if .IncludeWeb}}
<h2>{{.SecNo}}、策略调优、防护模式核查与误报运营</h2>
<h3>处于「观察模式」应用核查清单</h3>
{{if .Ops.ObserveModeApps}}
<table><tr><th>应用编码</th><th>应用名称</th><th>业务负责人</th><th>技术负责人</th><th>当前模式</th></tr>
{{range .Ops.ObserveModeApps}}<tr><td>{{.Code}}</td><td><b>{{.Name}}</b></td><td>{{orDash .BusinessOwner}}</td><td>{{orDash .TechnicalOwner}}</td><td><span class="warn">{{protectMode .ProtectionMode}}</span></td></tr>{{end}}
</table>
{{else}}<div class="kv"><span class="good">报告范围内无处于观察模式的应用。</span></div>{{end}}

<h3>高频命中规则 TOP10 与运维调优建议</h3>
{{if .Ops.RuleTunings}}
<table><tr><th>规则ID</th><th>规则名称</th><th>命中次数</th><th>调优与误报排查建议</th></tr>
{{range .Ops.RuleTunings}}<tr><td>{{.RuleID}}</td><td>{{.RuleName}}</td><td>{{.Hits}}</td><td>{{orDash .TuningAdvice}}</td></tr>{{end}}
</table>
{{else if .Data.TopRules}}
<table><tr><th>#</th><th>规则ID</th><th>规则名称</th><th>命中次数</th></tr>
{{range $i, $r := .Data.TopRules}}<tr><td>{{inc $i}}</td><td>{{$r.RuleID}}</td><td>{{ruleDisplay $r.RuleID $r.RuleName}}</td><td>{{$r.Hits}}</td></tr>{{end}}
</table>
{{else}}<div class="kv">报告期内无规则命中记录。</div>{{end}}

<h3>事件处置进度与误报例外</h3>
<table>
<tr><th>指标</th><th>数值</th><th>指标</th><th>数值</th></tr>
<tr><td>确认误报事件</td><td>{{.Data.FalsePositives}}</td><td>本期新增例外策略</td><td>{{.Data.ExceptionsCreated}}</td></tr>
<tr><td>未处置事件积压</td><td>{{warn (gt (pct .Data.Unprocessed .Data.EventsTotal) 30.0) (printf "%d（%.1f%%）" .Data.Unprocessed (pct .Data.Unprocessed .Data.EventsTotal))}}</td><td>综合风险等级</td><td><span class="badge risk-{{.Data.RiskLevel}}">{{riskName .Data.RiskLevel}}</span></td></tr>
</table>

<h2>{{.SecNo}}、全栈访问控制运营（CC / Bot / 身份 / L7）</h2>
<table>
<tr><th>防护能力</th><th>关键指标与触发统计</th></tr>
<tr><td>CC 频率限制</td><td>触发阈值 {{.Data.CCExceeded}} 次；拦截请求 {{warn .Att.CCNoBlock (printf "%d" .Data.CCRejected)}} 次；自动临时封禁 {{.Data.CCTempBlocks}} 次</td></tr>
<tr><td>IP / URL 黑白名单</td><td>IP 白名单放行 {{.Data.IPAllowHits}} 次；URL 白名单放行 {{.Data.AccessExt.URLAllowHits}} 次；IP 黑名单拦截 {{.Data.IPDenyHits}} 次</td></tr>
<tr><td>L7 访问控制规则</td><td>规则命中累计 {{.Data.AccessExt.L7RuleHits}} 次</td></tr>
<tr><td>Bot 挑战防护</td><td>签发挑战 {{.Data.AccessExt.BotOffered}} 次；验证通过 {{.Data.AccessExt.BotVerified}} 次；拒绝/超时 {{.Data.AccessExt.BotBlocked}} 次</td></tr>
<tr><td>身份风险与 JWT 防护</td><td>风险策略拦截 {{.Data.AccessExt.RiskBlocked}} 次 / 限速 {{.Data.AccessExt.RiskRateLimited}} 次 / 挑战 {{.Data.AccessExt.RiskChallenged}} 次；手工身份封禁 {{.Data.AccessExt.IdentityBlocked}} 次；JWT 强制拒绝 {{.Data.AccessExt.JWTBlocked}} 次</td></tr>
</table>

<h2>{{.SecNo}}、攻击监控与值守溯源</h2>
{{chartSVG .Charts.Traffic}}
{{chartSVG .Charts.AttackTrend}}
{{chartSVG .Charts.AttackHours}}
{{if peakHourText .Data.AttackHours}}<div class="kv">{{peakHourText .Data.AttackHours}}</div>{{end}}
{{chartSVG .Charts.AttackTypes}}
{{chartSVG .Charts.SourceIPs}}
{{if .Data.TopSourceIPs}}
<table><tr><th>#</th><th>攻击源 IP</th><th>事件数</th></tr>
{{range $i, $s := .Data.TopSourceIPs}}<tr><td>{{inc $i}}</td><td>{{$s.Key}}</td><td>{{$s.Value}}</td></tr>{{end}}
</table>
{{end}}
{{if .Data.GeoEnabled}}{{chartSVG .Charts.SourceGeo}}{{end}}
{{if .Data.EventSamples}}
<h3>高危事件明细 TOP20</h3>
<table><tr><th>时间</th><th>源IP</th><th>应用</th><th>方法</th><th>路径</th><th>类型</th><th>严重度</th><th>动作</th></tr>
{{range .Data.EventSamples}}<tr><td>{{.OccurredAt.Format "01-02 15:04"}}</td><td>{{.ClientIP}}</td><td>{{.AppName}}</td><td>{{.Method}}</td><td>{{.Path}}</td><td>{{attackName .AttackType}}</td><td>{{warn (sevAlert .Severity) (severityName .Severity)}}</td><td>{{actionName .Action}}</td></tr>{{end}}
</table>
{{end}}
{{end}}

{{if .IncludeAPI}}
<h2>{{.SecNo}}、API 防护网关运维视图</h2>
{{if .Data.API.Asset}}
<table>
<tr><th>API 端点总数</th><th>本期新增</th><th>端点确认率</th><th>未关闭 Shadow</th><th>僵尸端点</th><th>未闭环发现</th><th>超期弱点</th></tr>
<tr>
  <td>{{.Data.API.Asset.TotalEndpoints}}</td><td>{{.Data.API.Asset.NewEndpoints}}</td>
  <td>{{printf "%.1f%%" (confirmedRate .Data.API.Asset.Confirmed .Data.API.Asset.TotalEndpoints)}}</td>
  <td>{{warn .APIAtt.ShadowOpen (printf "%d" .Data.API.Asset.ShadowOpen)}}</td>
  <td>{{warn .APIAtt.Zombie (printf "%d" .Data.API.Asset.Zombie)}}</td>
  <td>{{if .Data.API.Risk}}{{warn .APIAtt.OpenFindings (printf "%d" .Data.API.Risk.OpenFindings)}}{{else}}0{{end}}</td>
  <td>{{if .Data.API.Weakness}}{{warn .APIAtt.Overdue (printf "%d" .Data.API.Weakness.OverdueOpen)}}{{else}}0{{end}}</td>
</tr>
</table>
{{end}}
{{if .Data.API.Risk}}{{if .Data.API.Risk.TopSubjects}}
<h3>高频异常风险主体 TOP10（身份封禁评估参考）</h3>
<table><tr><th>#</th><th>主体类型</th><th>主体指纹</th><th>新增发现数</th></tr>
{{range $i, $s := .Data.API.Risk.TopSubjects}}<tr><td>{{inc $i}}</td><td>{{$s.SubjectType}}</td><td>{{$s.SubjectID}}</td><td>{{$s.Findings}}</td></tr>{{end}}
</table>
{{end}}{{end}}
{{end}}

<h2>{{.SecNo}}、运维行动清单（分级作业指引）</h2>
<div class="act-box">
  <h3>一、紧急处置（高可用与中断风险优先）</h3>
  <ul>{{range .Ops.Actions.Urgent}}<li>{{.}}</li>{{end}}</ul>
</div>
<div class="act-box">
  <h3>二、策略调优与封禁收敛</h3>
  <ul>{{range .Ops.Actions.Tuning}}<li>{{.}}</li>{{end}}</ul>
</div>
<div class="act-box">
  <h3>三、例行巡检与{{.Industry.Name}}保障要点</h3>
  <ul>{{range .Ops.Actions.Routine}}<li>{{.}}</li>{{end}}</ul>
</div>

{{if .Tpl.FooterText}}<div class="ftr">{{.Tpl.FooterText}}</div>{{end}}
<div class="ftr">本报告由 {{.Tpl.ProductName}} 自动生成（{{audienceName .Data.Audience}} · {{.Industry.Name}}）。报告编号：{{.ReportNo}}</div>
</div>
</body>
</html>
`
