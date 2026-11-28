package reports

import (
	"archive/zip"
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jiuzhang-waf/server/internal/apiweakness"
	"github.com/jiuzhang-waf/server/internal/authz"
	"github.com/jung-kurt/gofpdf/v2"
)

func newTestPDFWithFont(t *testing.T, fontBytes []byte) *gofpdf.Fpdf {
	t.Helper()
	pdf := gofpdf.New("P", "mm", "A4", "")
	pdf.AddUTF8FontFromBytes(pdfFontFamily, "", fontBytes)
	pdf.SetFont(pdfFontFamily, "", 9.5)
	pdf.AddPage()
	return pdf
}

func TestAudienceAndIndustryValidation(t *testing.T) {
	for _, a := range []string{"", AudienceComprehensive, AudienceDev, AudienceOps, AudienceExec} {
		if !validAudience(a) {
			t.Fatalf("validAudience(%q) = false, want true", a)
		}
	}
	if validAudience("BOSS") {
		t.Fatalf("validAudience(BOSS) = true, want false")
	}
	if got := NormalizeAudience(""); got != AudienceComprehensive {
		t.Fatalf("NormalizeAudience('') = %q, want COMPREHENSIVE", got)
	}
	if got := NormalizeAudience("exec"); got != AudienceExec {
		t.Fatalf("NormalizeAudience('exec') = %q, want EXEC", got)
	}

	for _, ind := range []string{"", IndustryGeneral, IndustryFinance, IndustryEnergy, IndustryPublicSecurity, IndustryDefense} {
		if !validIndustryProfile(ind) {
			t.Fatalf("validIndustryProfile(%q) = false, want true", ind)
		}
		spec := GetIndustrySpec(ind)
		if spec.Name == "" || spec.RegulatoryBasis == "" || len(spec.DevIndustryRedlines) == 0 || len(spec.OpsIndustryFocus) == 0 {
			t.Fatalf("incomplete industry spec for %q: %+v", ind, spec)
		}
	}
	if validIndustryProfile("CRYPTO") {
		t.Fatalf("validIndustryProfile(CRYPTO) = true, want false")
	}
	if got := NormalizeIndustryProfile(""); got != IndustryGeneral {
		t.Fatalf("NormalizeIndustryProfile('') = %q, want GENERAL", got)
	}
}

func TestRemediationKBCoverageAndSanitize(t *testing.T) {
	// 所有内置 Web 攻击类型均有确定性非空修复指南与领导业务译名
	for atk := range attackTypeNames {
		g := LookupWebRemediation(atk)
		if g.ExecBizName == "" || g.ExecBizImpact == "" || g.RiskPrinciple == "" || g.FixGuide == "" || g.VerifyGuide == "" {
			t.Fatalf("web remediation incomplete for %s: %+v", atk, g)
		}
	}
	// 所有 13 类 API 弱点码均有专属修复指南
	weakCodes := []string{
		apiweakness.CodeUnauthenticatedSensitiveAPI,
		apiweakness.CodeDeprecatedStillCalled,
		apiweakness.CodeSensitiveInQuery,
		apiweakness.CodeCredentialInURL,
		apiweakness.CodeSensitiveCookie,
		apiweakness.CodeServerInfoDisclosure,
		apiweakness.CodeObjectEnumerationRisk,
		apiweakness.CodeFlowSequenceDeviation,
		apiweakness.CodeFlowReplayOrBurst,
		apiweakness.CodeFileContentTypeMismatch,
		apiweakness.CodeSensitiveFileContent,
		apiweakness.CodeSensitiveResponseUnmasked,
		apiweakness.CodeSchemaDriftPersistent,
	}
	for _, code := range weakCodes {
		g := LookupAPIRemediation(code)
		if g.ExecBizName == "" || g.RiskPrinciple == "" || g.FixGuide == "" || g.VerifyGuide == "" {
			t.Fatalf("api weakness remediation incomplete for %s: %+v", code, g)
		}
	}

	// 触发参数消毒器严禁泄露 '=' 后的载荷或控制字符
	cases := map[string]string{
		"ARGS:order_id":                  "ARGS:order_id",
		"ARGS:id=' OR 1=1--":             "ARGS:id",
		"REQUEST_HEADERS:User-Agent\r\n": "REQUEST_HEADERS:User-Agent",
		"  ARGS_POST:body <script> ":     "ARGS_POST:body",
		"":                               "",
	}
	for in, want := range cases {
		if got := sanitizeMatchedVariable(in); got != want {
			t.Fatalf("sanitizeMatchedVariable(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestExecHealthScoreAndIndustrySensitivity(t *testing.T) {
	base := sampleAudienceReportData(AudienceExec, IndustryGeneral)
	// 1. 干净场景应为满分绿灯
	clean := &ReportData{
		ReportType:      TypeMonthly,
		Audience:        AudienceExec,
		IndustryProfile: IndustryGeneral,
		ContentScope:    ScopeWAF,
		RangeStart:      base.RangeStart,
		RangeEnd:        base.RangeEnd,
		GeneratedAt:     base.GeneratedAt,
		Applications: []AppInfo{
			{Code: "portal", Name: "集团门户", BusinessOwner: "信息中心", ProtectionMode: "BLOCK"},
		},
		TotalRequests: 50000,
		EventsTotal:   100,
		EventsBlocked: 100,
		Upstreams:     []UpstreamHealth{{Name: "up-1", Address: "http://10.0.0.1:8080", Status: "UP"}},
		Components:    []ComponentHealth{{Component: "GATEWAY", Status: "UP", TakenAt: base.GeneratedAt}},
		Ops:           &OpsReportExt{Backup: OpsBackupSummary{Checked: true, LatestSuccessAt: &base.GeneratedAt, LatestVerified: true}},
	}
	execClean := BuildExecReport(clean, []ExecAppScorecard{
		{AppCode: "portal", AppName: "集团门户", BusinessOwner: "信息中心", ProtectionMode: "BLOCK", EventsTotal: 100, EventsBlocked: 100},
	})
	if execClean.Score.Total != 100 || execClean.Score.Light != LightGreen {
		t.Fatalf("clean exec score = %d (%s), want 100 (GREEN)", execClean.Score.Total, execClean.Score.Light)
	}
	if len(execClean.SupervisionItems) != 0 {
		t.Fatalf("clean supervision items = %d, want 0", len(execClean.SupervisionItems))
	}

	// 2. 高危未阻断 + 超期弱点 + 源站故障 → 必触发红灯与红牌督办项
	execRisky := BuildExecReport(base, base.Exec.AppScorecards)
	if execRisky.Score.Light != LightRed {
		t.Fatalf("risky exec light = %s, want RED (score=%d)", execRisky.Score.Light, execRisky.Score.Total)
	}
	if len(execRisky.SupervisionItems) == 0 || len(execRisky.SupervisionItems) > 5 {
		t.Fatalf("risky supervision items = %d, want 1..5", len(execRisky.SupervisionItems))
	}
	if len(execRisky.ComplianceRows) != 4 {
		t.Fatalf("compliance rows = %d, want 4", len(execRisky.ComplianceRows))
	}

	// 3. 金融/军工行业对观察模式与敏数扣分更严，且合规标准文案切换为对应行业标准
	fin := sampleAudienceReportData(AudienceExec, IndustryFinance)
	execFin := BuildExecReport(fin, fin.Exec.AppScorecards)
	if !strings.Contains(execFin.ComplianceRows[0].Standard, "JR/T 0071") {
		t.Fatalf("finance compliance standard = %q, want JR/T 0071", execFin.ComplianceRows[0].Standard)
	}
	def := sampleAudienceReportData(AudienceExec, IndustryDefense)
	execDef := BuildExecReport(def, def.Exec.AppScorecards)
	if !strings.Contains(execDef.Industry.ExecClassificationNote, "保密") {
		t.Fatalf("defense classification note = %q, want 保密 wording", execDef.Industry.ExecClassificationNote)
	}
}

func TestAudienceRenderHTMLPDFDOCX(t *testing.T) {
	tpl := BuiltinTemplate()
	tpl.CompanyName = "中国示例能源集团有限公司"
	tpl.PreparedBy = "网络安全运营中心"
	tpl.ReviewedBy = "信息中心主任"

	audiences := []struct {
		aud      string
		industry string
		wantHTML []string
		wantDOCX []string
	}{
		{
			aud:      AudienceExec,
			industry: IndustryEnergy,
			wantHTML: []string{"网络安全态势决策专报", "呈阅摘要", "三大核心底线核查", "需领导关注与协调督办事项", "各业务系统安全态势与责任落实", "行业合规与考核底线对标核查", "电力/能源行业", "财务报销系统"},
			wantDOCX: []string{"呈阅摘要", "需领导关注与协调督办事项", "各业务系统安全态势与责任落实", "电力/能源行业"},
		},
		{
			aud:      AudienceDev,
			industry: IndustryFinance,
			wantHTML: []string{"应用与接口安全整改报告", "致研发团队重要说明", "Web 应用风险接口与代码级修复指南", "ARGS:order_id", "CVE-2024-1234", "代码修复方案", "自测验证要点", "req-trace-001", "$.data.customer.id_card", "JR/T 0197"},
			wantDOCX: []string{"Web 应用风险接口与代码级修复指南", "ARGS:order_id", "$.data.customer.id_card"},
		},
		{
			aud:      AudienceOps,
			industry: IndustryPublicSecurity,
			wantHTML: []string{"安全运维运营报告", "平台运行与基础保障监控", "42 ms", "系统告警汇总与未关闭告警清单", "灾备与离线规则特征库状态", "观察模式", "全栈访问控制运营", "运维行动清单"},
			wantDOCX: []string{"平台运行与基础保障监控", "42 ms", "全栈访问控制运营", "运维行动清单"},
		},
	}

	for _, tc := range audiences {
		t.Run(tc.aud+"_"+tc.industry, func(t *testing.T) {
			data := sampleAudienceReportData(tc.aud, tc.industry)
			reportNo := "JZ-202611-0088"

			// 1. 构建真实图表（中文字体可用时同步验证 SVG/PNG 渲染与 CJK PDF 排版）
			fontPath := DefaultFontPath()
			charts, err := BuildMainCharts(data, fontPath)
			if err != nil {
				t.Fatalf("BuildMainCharts(%s): %v", tc.aud, err)
			}

			// 2. HTML
			htmlBytes, err := RenderHTML(tpl, data, reportNo, charts)
			if err != nil {
				t.Fatalf("RenderHTML(%s): %v", tc.aud, err)
			}
			htmlStr := string(htmlBytes)
			for _, want := range tc.wantHTML {
				if !strings.Contains(htmlStr, want) {
					t.Errorf("%s HTML missing %q", tc.aud, want)
				}
			}
			// 严禁包含未转义脚本或原始攻击载荷标记
			if strings.Contains(htmlStr, "<script>") {
				t.Errorf("%s HTML contains raw <script> tag", tc.aud)
			}

			// 3. PDF（竖向 + 横向，含中文字体真实排版与图表嵌入）
			for _, orient := range []string{OrientationPortrait, OrientationLandscape} {
				data.PageOrientation = orient
				pdfBytes, err := RenderPDF(tpl, data, reportNo, fontPath, charts)
				if err != nil {
					t.Fatalf("RenderPDF(%s, %s): %v", tc.aud, orient, err)
				}
				if !bytes.HasPrefix(pdfBytes, []byte("%PDF-")) {
					t.Fatalf("RenderPDF(%s, %s) invalid PDF header", tc.aud, orient)
				}
			}
			data.PageOrientation = OrientationPortrait

			// 4. DOCX（验证合法 ZIP/OOXML、图表嵌入且正文包含中文核心内容）
			docxBytes, err := RenderDOCX(tpl, data, reportNo, charts)
			if err != nil {
				t.Fatalf("RenderDOCX(%s): %v", tc.aud, err)
			}
			docXML := readDocxDocumentXML(t, docxBytes)
			for _, want := range tc.wantDOCX {
				if !strings.Contains(docXML, want) {
					t.Errorf("%s DOCX missing %q", tc.aud, want)
				}
			}
			// 可选：通过环境变量 REPORT_SAMPLE_OUT_DIR 导出样例文件用于人工视觉核验
			if outDir := os.Getenv("REPORT_SAMPLE_OUT_DIR"); outDir != "" {
				_ = os.MkdirAll(outDir, 0o755)
				prefix := filepath.Join(outDir, strings.ToLower(tc.aud)+"_"+strings.ToLower(tc.industry))
				_ = os.WriteFile(prefix+".html", htmlBytes, 0o644)
				if pdfFull, err := RenderPDF(tpl, data, reportNo, fontPath, charts); err == nil {
					_ = os.WriteFile(prefix+".pdf", pdfFull, 0o644)
				}
				_ = os.WriteFile(prefix+".docx", docxBytes, 0o644)
			}
		})
	}
}

func TestHandlerAndScheduleAudienceValidation(t *testing.T) {
	// 1. Schedule Validate 校验非法视角/行业与 API 专项冲突
	sch := &ReportSchedule{
		Name:            "领导周报",
		ReportType:      TypeWeekly,
		Audience:        AudienceExec,
		IndustryProfile: IndustryFinance,
		ContentScope:    ScopeWAFAPI,
		FileFormat:      FormatPDF,
		PageOrientation: OrientationPortrait,
		TimeOfDay:       "01:00",
		DayOfWeek:       1,
		Enabled:         true,
	}
	if err := sch.Validate(); err != nil {
		t.Fatalf("valid EXEC schedule failed: %v", err)
	}

	badAud := *sch
	badAud.Audience = "INVALID"
	if err := badAud.Validate(); err == nil {
		t.Fatalf("expected invalid audience error")
	}

	badInd := *sch
	badInd.IndustryProfile = "MARS"
	if err := badInd.Validate(); err == nil {
		t.Fatalf("expected invalid industry_profile error")
	}

	conflict := *sch
	conflict.ContentScope = ScopeAPI
	conflict.APIReportType = TypeAPIAsset
	conflict.Audience = AudienceDev
	if err := conflict.Validate(); err == nil {
		t.Fatalf("expected error for APIReportType with non-COMPREHENSIVE audience")
	}

	// 2. HTTP Handler 校验非法 audience / industry_profile / API 专项冲突返回 400
	h := NewHandler(nil, nil, nil, nil, "")
	mux := http.NewServeMux()
	h.RegisterRoutes(mux, func(next http.Handler) http.Handler { return next })
	principal := &authz.Principal{UserID: uuid.New(), PermsSet: map[string]bool{"reports.create": true, "reports.read": true}}

	badBodies := []string{
		`{"report_type":"DAILY","audience":"UNKNOWN","format":"html"}`,
		`{"report_type":"DAILY","audience":"EXEC","industry_profile":"UNKNOWN","format":"pdf"}`,
		`{"report_type":"API_ASSET","audience":"DEV","content_scope":"API","format":"html"}`,
	}
	for _, body := range badBodies {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/reports", strings.NewReader(body))
		req = req.WithContext(authz.WithPrincipal(req.Context(), principal))
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("POST /api/v1/reports body=%s got %d want 400 (%s)", body, rec.Code, rec.Body.String())
		}
	}

	// GET /api/v1/reports?audience=BAD → 400
	req := httptest.NewRequest(http.MethodGet, "/api/v1/reports?audience=BAD", nil)
	req = req.WithContext(authz.WithPrincipal(req.Context(), principal))
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("GET /api/v1/reports?audience=BAD got %d want 400", rec.Code)
	}
}

func TestWrapCJKLinesNoCharLoss(t *testing.T) {
	// 验证逐字切行不丢弃任何中文字符，拼接后与原文完全一致
	data := sampleAudienceReportData(AudienceExec, IndustryEnergy)
	pdfBytes, err := RenderPDF(BuiltinTemplate(), data, "JZ-202611-0099", DefaultFontPath(), &MainCharts{})
	if err != nil || !bytes.HasPrefix(pdfBytes, []byte("%PDF-")) {
		t.Fatalf("RenderPDF failed: %v", err)
	}
	d := &pdfDoc{}
	d.cjk = true
	// 使用 helvetica 测试纯 ASCII 宽切行零丢字
	raw := "1) 全面改用预编译参数化查询（PreparedStatement / ORM 绑定参数），杜绝字符串拼接 SQL；2) 严格校验权限与数据最小化。"
	// 借助真实 RenderPDF 的 pdf 实例进行真实字体宽度切行测试
	fontPath := DefaultFontPath()
	if fontBytes, rerr := os.ReadFile(fontPath); rerr == nil {
		pdf := newTestPDFWithFont(t, fontBytes)
		d.pdf = pdf
		lines := d.wrapCJKLines(raw, 40)
		if len(lines) < 3 {
			t.Fatalf("expected >=3 wrapped lines, got %d: %v", len(lines), lines)
		}
		if got := strings.Join(lines, ""); got != raw {
			t.Fatalf("wrapCJKLines lost chars:\n got: %q\nwant: %q", got, raw)
		}
	}
}

func readDocxDocumentXML(t *testing.T, raw []byte) string {
	t.Helper()
	zr, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
	if err != nil {
		t.Fatalf("open docx zip: %v", err)
	}
	for _, f := range zr.File {
		if f.Name == "word/document.xml" {
			rc, err := f.Open()
			if err != nil {
				t.Fatalf("open word/document.xml: %v", err)
			}
			defer rc.Close()
			b, err := io.ReadAll(rc)
			if err != nil {
				t.Fatalf("read word/document.xml: %v", err)
			}
			return string(b)
		}
	}
	t.Fatalf("word/document.xml not found in docx")
	return ""
}

func sampleAudienceReportData(aud, industry string) *ReportData {
	now := time.Date(2026, 11, 28, 8, 0, 0, 0, time.UTC)
	start := now.Add(-7 * 24 * time.Hour)
	duePast := now.Add(-48 * time.Hour)
	expSoon := now.Add(15 * 24 * time.Hour)
	rtMs := 42
	cvss := 9.8

	d := &ReportData{
		ReportType:      TypeWeekly,
		Audience:        aud,
		IndustryProfile: industry,
		ContentScope:    ScopeWAFAPI,
		PageOrientation: OrientationPortrait,
		RangeStart:      start,
		RangeEnd:        now,
		GeneratedAt:     now,
		ScopeAll:        true,
		Applications: []AppInfo{
			{ID: uuid.New(), Code: "fin-erp", Name: "财务报销系统", BusinessOwner: "财务部", TechnicalOwner: "研发一部-张工", ProtectionMode: "OBSERVE", APIEndpoints: 48},
			{ID: uuid.New(), Code: "portal", Name: "集团门户网站", BusinessOwner: "办公厅", TechnicalOwner: "门户团队-李工", ProtectionMode: "BLOCK", APIEndpoints: 19},
		},
		RequestsTrend: []Point{
			{Time: start, Value: 310000}, {Time: start.Add(24 * time.Hour), Value: 355000},
			{Time: start.Add(48 * time.Hour), Value: 390000}, {Time: start.Add(72 * time.Hour), Value: 340000},
		},
		AttackTrend: []Point{
			{Time: start, Value: 210}, {Time: start.Add(24 * time.Hour), Value: 340},
			{Time: start.Add(48 * time.Hour), Value: 410}, {Time: start.Add(72 * time.Hour), Value: 300},
		},
		AttackHours: []KV{
			{Key: "00", Value: 20}, {Key: "08", Value: 140}, {Key: "14", Value: 280}, {Key: "20", Value: 190},
		},
		TotalRequests: 2450000,
		Comparison: ComparisonData{
			PrevRangeStart:    start.Add(-7 * 24 * time.Hour).Unix(),
			PrevRangeEnd:      start.Unix(),
			PrevTotalRequests: 2100000,
			PrevEventsTotal:   1800,
			PrevEventsBlocked: 1500,
			PrevHighSeverity:  320,
		},
		EventsTotal:    1260,
		EventsBlocked:  1120,
		EventsObserved: 140,
		HighSeverity:   185,
		RiskLevel:      "HIGH",
		SeverityDist:   []KV{{Key: "CRITICAL", Value: 25}, {Key: "HIGH", Value: 160}, {Key: "MEDIUM", Value: 475}, {Key: "LOW", Value: 600}},
		AttackTypes:    []KV{{Key: "SQL_INJECTION", Value: 520}, {Key: "XSS", Value: 340}, {Key: "PATH_TRAVERSAL", Value: 210}, {Key: "RCE", Value: 190}},
		TopSourceIPs:   []KV{{Key: "203.0.113.10", Value: 410}, {Key: "198.51.100.22", Value: 195}},
		AttackedApps:   []KV{{Key: "财务报销系统", Value: 820}, {Key: "集团门户网站", Value: 440}},
		TargetPaths:    []KV{{Key: "/api/v1/reimburse/detail", Value: 520}, {Key: "/portal/search", Value: 340}},
		TopRules:       []RuleHit{{RuleID: 942100, RuleName: "SQL Injection Attack Detected via libinjection", Hits: 420}},
		EventSamples: []EventSample{
			{OccurredAt: now.Add(-2 * time.Hour), ClientIP: "203.0.113.10", AppName: "财务报销系统", Method: "GET", Path: "/api/v1/reimburse/detail", AttackType: "SQL_INJECTION", Severity: "CRITICAL", Action: "OBSERVE"},
		},
		CCExceeded:        320,
		CCRejected:        310,
		CCTempBlocks:      14,
		IPAllowHits:       88,
		IPDenyHits:        640,
		AccessExt:         AccessControlExt{URLAllowHits: 55, L7RuleHits: 120, BotOffered: 430, BotVerified: 210, BotBlocked: 220, RiskBlocked: 35, IdentityBlocked: 6, JWTBlocked: 42},
		Unprocessed:       480,
		FalsePositives:    12,
		ExceptionsCreated: 3,
		Upstreams: []UpstreamHealth{
			{Name: "erp-backend-1", Address: "http://10.10.1.20:8080", Status: "UP", CheckedAt: &now, ResponseTimeMs: &rtMs},
			{Name: "erp-backend-2", Address: "http://10.10.1.21:8080", Status: "DOWN", CheckedAt: &now},
		},
		Certificates: []CertStatus{
			{Name: "erp-tls", CommonName: "erp.example.com", Status: "EXPIRING", NotAfter: &expSoon, DaysRemaining: 15},
		},
		Publish: PublishSummary{Total: 6, Success: 5, Failed: 1},
		Components: []ComponentHealth{
			{Component: "GATEWAY", Status: "UP", Message: "运行正常", TakenAt: now},
		},
		API: &APIReportData{
			ReportType:           "COMBINED",
			UnauthSensitiveCount: 2,
			Asset: &APIAssetReport{
				TotalEndpoints: 67, NewEndpoints: 5, Confirmed: 50, Zombie: 2, ShadowOpen: 3,
				ShadowList: []APIEndpointDigest{{Method: "POST", Path: "/api/internal/debug-export", Status: "DISCOVERED", Hits: 92, LastSeen: now}},
			},
			Risk: &APIRiskReport{
				NewFindings: 46, ClosedFindings: 20, OpenFindings: 26,
				TypeDist:    []KV{{Key: "BOLA", Value: 18}, {Key: "SHADOW", Value: 12}},
				TopSubjects: []APIRiskSubject{{SubjectType: "USER", SubjectID: "fp_9a8b7c6d…", Findings: 15}},
			},
			Weakness: &APIWeaknessReport{
				NewInRange: 8, FixedInRange: 3, OverdueOpen: 2, RetestPass: 3, RetestFail: 1,
				StatusDist:   []KV{{Key: "TO_FIX", Value: 5}, {Key: "ARCHIVED", Value: 3}},
				SeverityDist: []KV{{Key: "HIGH", Value: 3}, {Key: "MEDIUM", Value: 2}},
			},
			Sensitive: &APISensitiveReport{
				TotalFields: 18, NewInRange: 4,
				TypeDist: []KV{{Key: "id_card", Value: 8}, {Key: "phone", Value: 6}, {Key: "bank_card", Value: 4}},
			},
		},
		Ops: &OpsReportExt{
			Alerts: OpsAlertSummary{
				NewInRange: 5, ResolvedInRange: 2, OpenTotal: 3, OpenCritical: 1, OpenHigh: 1, OpenMedium: 1,
				OpenList: []OpsAlertItem{
					{AlertType: "SOURCE_UNHEALTHY", Severity: "CRITICAL", Component: "UPSTREAM", Title: "源站 erp-backend-2 连续健康检查失败", Status: "OPEN", OccurrenceCount: 12, LastSeenAt: now},
				},
			},
			Backup:          OpsBackupSummary{Checked: true, LatestSuccessAt: &now, LatestType: "FULL", LatestVerified: true, FailedInRange: 0},
			RulePack:        OpsRulePackInfo{Version: "rp-2026.11.01", CRSVersion: "4.26.0", AppliedAt: &start},
			ObserveModeApps: []AppInfo{{Code: "fin-erp", Name: "财务报销系统", BusinessOwner: "财务部", TechnicalOwner: "研发一部-张工", ProtectionMode: "OBSERVE"}},
			RuleTunings: []OpsRuleTuning{
				{RuleID: 942100, RuleName: "【SQL注入】libinjection SQL 注入检测", Hits: 420, TuningAdvice: "若正常富文本参数触发误报，请按路径+参数名配置局部例外。"},
			},
		},
		Dev: &DevReportExt{
			Industry:           GetIndustrySpec(industry),
			Counts:             DevPriorityCounts{P0: 2, P1: 1, P2: 0},
			UnblockedHighCount: 38,
			WebRisks: []DevWebRiskItem{
				{
					AppName: "财务报销系统", TechnicalOwner: "研发一部-张工",
					Method: "GET", Path: "/api/v1/reimburse/detail", AttackType: "SQL_INJECTION",
					MaxSeverity: "CRITICAL", Priority: "P0", TotalHits: 520, BlockedHits: 482, UnblockedHits: 38,
					MatchedVars: []string{"ARGS:order_id"}, RuleIDs: []int{942100}, VulnIDs: []string{"CVE-2024-1234", "CNNVD-202405-001"},
					Guide: LookupWebRemediation("SQL_INJECTION"),
				},
			},
			TraceSamples: []DevTraceSample{
				{OccurredAt: now.Add(-time.Hour), RequestID: "req-trace-001", AppName: "财务报销系统", Method: "GET", Path: "/api/v1/reimburse/detail", AttackType: "SQL_INJECTION", Severity: "CRITICAL", Action: "OBSERVE", RuleID: 942100, MatchedVariable: "ARGS:order_id"},
			},
			TechVulns: []DevTechVuln{
				{AppName: "财务报销系统", TechName: "spring-boot", CVEID: "CVE-2024-9999", Severity: "CRITICAL", CVSSScore: &cvss, Title: "Spring Framework 远程代码执行漏洞"},
			},
			APIWeaknesses: []DevAPIWeakness{
				{
					AppName: "财务报销系统", Method: "GET", Path: "/api/v1/reimburse/{id}",
					WeaknessCode: apiweakness.CodeUnauthenticatedSensitiveAPI, WeaknessName: "未认证敏感接口被调用",
					Category: apiweakness.CategoryAuthn, Severity: "HIGH", Priority: "P0",
					Status: "TO_FIX", Owner: "张工", DueDate: &duePast, Overdue: true, TriggerCount: 24,
					Guide: LookupAPIRemediation(apiweakness.CodeUnauthenticatedSensitiveAPI),
				},
			},
			APIRiskGroups: []DevAPIRiskGroup{
				{AppName: "财务报销系统", Method: "GET", Path: "/api/v1/reimburse/{id}", FindingType: "BOLA", MaxSeverity: "HIGH", Priority: "P0", OpenCount: 12, RangeCount: 18, Guide: LookupAPIRemediation("BOLA")},
			},
			SensitiveFields: []DevSensitiveField{
				{AppName: "财务报销系统", Method: "GET", Path: "/api/v1/reimburse/{id}", Direction: "RESPONSE", StructuredPath: "$.data.customer.id_card", DataType: "id_card"},
			},
		},
	}
	d.Ops.Actions = BuildOpsActionPlan(d)
	d.Exec = BuildExecReport(d, []ExecAppScorecard{
		{AppCode: "fin-erp", AppName: "财务报销系统", BusinessOwner: "财务部", TechnicalOwner: "研发一部-张工", ProtectionMode: "OBSERVE", EventsTotal: 820, EventsBlocked: 680, HighSeverity: 140, HighUnblocked: 38, OpenWeaknesses: 4, OverdueWeak: 2, ShadowAPIs: 3},
		{AppCode: "portal", AppName: "集团门户网站", BusinessOwner: "办公厅", TechnicalOwner: "门户团队-李工", ProtectionMode: "BLOCK", EventsTotal: 440, EventsBlocked: 440, HighSeverity: 45, HighUnblocked: 0},
	})
	return d
}
