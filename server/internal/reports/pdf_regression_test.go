package reports

import (
	"bytes"
	"compress/zlib"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

var reStreamLength = regexp.MustCompile(`/Length\s+(\d+)`)

// extractDecompressedPDFStreams 解压 PDF 中全部页面内容流（严格按字典 /Length 切片，跳过图片与字体流）。
func extractDecompressedPDFStreams(t *testing.T, pdfBytes []byte) [][]byte {
	t.Helper()
	var streams [][]byte
	pos := 0
	for {
		idx := bytes.Index(pdfBytes[pos:], []byte("stream"))
		if idx < 0 {
			break
		}
		abs := pos + idx
		// 跳过 "endstream" 误命中
		if abs >= 3 && string(pdfBytes[abs-3:abs]) == "end" {
			pos = abs + len("stream")
			continue
		}
		// 仅匹配当前对象的 << ... >> 字典头
		dictStart := bytes.LastIndex(pdfBytes[:abs], []byte("<<"))
		if dictStart < 0 {
			dictStart = 0
		}
		dictHeader := pdfBytes[dictStart:abs]
		dataStart := abs + len("stream")
		if dataStart < len(pdfBytes) && pdfBytes[dataStart] == '\r' {
			dataStart++
		}
		if dataStart < len(pdfBytes) && pdfBytes[dataStart] == '\n' {
			dataStart++
		}

		var raw []byte
		if m := reStreamLength.FindSubmatch(dictHeader); len(m) == 2 {
			n, _ := strconv.Atoi(string(m[1]))
			if dataStart+n <= len(pdfBytes) {
				raw = pdfBytes[dataStart : dataStart+n]
				pos = dataStart + n
			}
		}
		if raw == nil {
			endIdx := bytes.Index(pdfBytes[dataStart:], []byte("endstream"))
			if endIdx < 0 {
				break
			}
			raw = pdfBytes[dataStart : dataStart+endIdx]
			// 仅剥离 PDF 规范中 endstream 前的一个 EOL（\r\n 或 \n），避免误伤二进制尾字节
			if bytes.HasSuffix(raw, []byte("\r\n")) {
				raw = raw[:len(raw)-2]
			} else if bytes.HasSuffix(raw, []byte("\n")) {
				raw = raw[:len(raw)-1]
			}
			pos = dataStart + endIdx + len("endstream")
		}

		// 跳过图片、字体二进制、ToUnicode CMap 流，仅检查页面内容流
		if bytes.Contains(dictHeader, []byte("/Subtype /Image")) ||
			bytes.Contains(dictHeader, []byte("/Length1 ")) {
			continue
		}
		if bytes.Contains(dictHeader, []byte("/FlateDecode")) {
			zr, err := zlib.NewReader(bytes.NewReader(raw))
			if err != nil {
				t.Fatalf("zlib reader failed on stream at %d: %v", abs, err)
			}
			decoded, err := io.ReadAll(zr)
			_ = zr.Close()
			if err != nil {
				t.Fatalf("zlib decompress failed on stream at %d: %v", abs, err)
			}
			if bytes.Contains(decoded, []byte("beginbfchar")) || bytes.Contains(decoded, []byte("begincmap")) {
				continue
			}
			streams = append(streams, decoded)
		} else {
			if bytes.Contains(raw, []byte("beginbfchar")) || bytes.Contains(raw, []byte("begincmap")) {
				continue
			}
			streams = append(streams, raw)
		}
	}
	if len(streams) == 0 {
		t.Fatal("expected at least one PDF content stream")
	}
	return streams
}

// extractPDFTextLiterals 从解压后的 PDF 内容流提取 BT ... ET 内所有字符串字面量原始字节。
func extractPDFTextLiterals(stream []byte) [][]byte {
	var out [][]byte
	s := stream
	i := 0
	inBT := false
	for i < len(s) {
		if !inBT {
			if i+2 <= len(s) && s[i] == 'B' && s[i+1] == 'T' &&
				(i == 0 || s[i-1] == ' ' || s[i-1] == '\n' || s[i-1] == '\r') &&
				(i+2 == len(s) || s[i+2] == ' ' || s[i+2] == '\n' || s[i+2] == '\r') {
				inBT = true
				i += 2
				continue
			}
			i++
			continue
		}
		if i+2 <= len(s) && s[i] == 'E' && s[i+1] == 'T' &&
			(s[i-1] == ' ' || s[i-1] == '\n' || s[i-1] == '\r' || s[i-1] == 'j' || s[i-1] == 'J') &&
			(i+2 == len(s) || s[i+2] == ' ' || s[i+2] == '\n' || s[i+2] == '\r') {
			inBT = false
			i += 2
			continue
		}
		if s[i] == '(' {
			i++
			depth := 1
			var lit []byte
			for i < len(s) && depth > 0 {
				ch := s[i]
				if ch == '\\' && i+1 < len(s) {
					i++
					next := s[i]
					switch next {
					case 'n':
						lit = append(lit, '\n')
					case 'r':
						lit = append(lit, '\r')
					case 't':
						lit = append(lit, '\t')
					case 'b':
						lit = append(lit, '\b')
					case 'f':
						lit = append(lit, '\f')
					case '(', ')', '\\':
						lit = append(lit, next)
					default:
						if next >= '0' && next <= '7' {
							oct := []byte{next}
							for k := 0; k < 2 && i+1 < len(s) && s[i+1] >= '0' && s[i+1] <= '7'; k++ {
								i++
								oct = append(oct, s[i])
							}
							v, _ := strconv.ParseUint(string(oct), 8, 8)
							lit = append(lit, byte(v))
						} else {
							lit = append(lit, next)
						}
					}
					i++
					continue
				}
				if ch == '(' {
					depth++
					lit = append(lit, ch)
				} else if ch == ')' {
					depth--
					if depth > 0 {
						lit = append(lit, ch)
					}
				} else {
					lit = append(lit, ch)
				}
				i++
			}
			out = append(out, lit)
			continue
		}
		i++
	}
	return out
}

// richCombinedTestData 构造覆盖全章节（含超长文本、超长趋势点、标红行、全量 API 资产与中文模板字段）的真实感报告数据。
func richCombinedTestData() (*Template, *ReportData) {
	tpl := BuiltinTemplate()
	tpl.CompanyName = "聚信得仁科技有限公司 · 安全运营中心"
	tpl.HeaderText = "九章WDSP安全运行月报 · 机密文档"
	tpl.FooterText = "Copyright © 聚信得仁 · 内部安全审计资料 请勿外传"
	tpl.PreparedBy = "张安全"
	tpl.ReviewedBy = "李总监"

	now := time.Date(2026, 8, 26, 10, 30, 0, 0, time.UTC)
	d := sampleCombinedData()
	d.GeneratedAt = now
	d.RangeStart = now.Add(-30 * 24 * time.Hour)
	d.RangeEnd = now
	d.ReportType = TypeMonthly
	d.ContentScope = ScopeWAFAPI
	d.ScopeAll = false
	d.Applications = []AppInfo{
		{Code: "mall-web", Name: "电商主站门户（核心交易系统）", APIEndpoints: 128},
		{Code: "pay-gw", Name: "统一支付网关与账务中心", APIEndpoints: 64},
	}

	// 制造超过 62 个趋势点以触发 trendRows 省略号行
	d.RequestsTrend = make([]Point, 0, 40)
	d.AttackTrend = make([]Point, 0, 70)
	for i := 0; i < 40; i++ {
		d.RequestsTrend = append(d.RequestsTrend, Point{Time: d.RangeStart.Add(time.Duration(i) * 12 * time.Hour), Value: int64(5000 + i*120)})
	}
	for i := 0; i < 70; i++ {
		d.AttackTrend = append(d.AttackTrend, Point{Time: d.RangeStart.Add(time.Duration(i) * 6 * time.Hour), Value: int64(10 + i%17)})
	}

	// 超长规则名与超长路径以触发 cellTextW 截断
	d.TopRules = []RuleHit{
		{RuleID: 941160, RuleName: "【XSS跨站脚本】NoScript XSS InjectionChecker: HTML Injection with extremely long description that must truncate cleanly in both portrait and landscape", Hits: 342},
		{RuleID: 942100, RuleName: "【SQL注入】SQL Injection Attack Detected via libinjection — union select payload detection", Hits: 289},
	}
	d.TargetPaths = []KV{
		{Key: "/api/v2/orders/checkout/payment/callback/very/long/endpoint/segment/for/truncation/verification?ref=中文参数", Value: 156},
		{Key: "/admin/system/config/export/database/snapshot", Value: 98},
	}
	d.EventSamples = []EventSample{
		{OccurredAt: now.Add(-2 * time.Hour), ClientIP: "203.0.113.45", AppName: "电商主站门户", Method: "POST", Path: "/api/v2/orders/checkout/submit/very/long/path/test", AttackType: "SQL_INJECTION", Severity: "CRITICAL", Action: "BLOCK"},
		{OccurredAt: now.Add(-3 * time.Hour), ClientIP: "198.51.100.88", AppName: "统一支付网关", Method: "GET", Path: "/api/v2/pay/query?id=1%20OR%201=1", AttackType: "XSS", Severity: "HIGH", Action: "BLOCK"},
		{OccurredAt: now.Add(-5 * time.Hour), ClientIP: "192.0.2.77", AppName: "电商主站门户", Method: "DELETE", Path: "/api/v1/session/clear", AttackType: "SCANNER", Severity: "MEDIUM", Action: "OBSERVE"},
	}

	expSoon := now.Add(12 * 24 * time.Hour)
	expOK := now.Add(180 * 24 * time.Hour)
	d.Certificates = []CertStatus{
		{Name: "主站泛域名证书", CommonName: "*.shop.example.com", Status: "EXPIRING", NotAfter: &expSoon, DaysRemaining: 12},
		{Name: "支付网关证书", CommonName: "pay.example.com", Status: "VALID", NotAfter: &expOK, DaysRemaining: 180},
	}
	d.Upstreams = []UpstreamHealth{
		{Name: "mall-upstream-01", Address: "10.10.1.21:8080", Status: "UP", CheckedAt: &now},
		{Name: "pay-upstream-02", Address: "10.10.2.35:8443", Status: "DEGRADED", CheckedAt: &now},
	}
	d.Components = []ComponentHealth{
		{Component: "gateway-caddy", Status: "UP", Message: "运行正常，响应延迟 <2ms", TakenAt: now},
		{Component: "coraza-waf", Status: "UP", Message: "OWASP CRS 4.26 已加载", TakenAt: now},
	}
	d.API.AssetList = []APIAssetListItem{
		{Method: "GET", Path: "/api/v2/orders/{order_id}/items/detail/full/summary/check", Purpose: "交易订单查询接口（核心）", Status: "CONFIRMED", Hits: 12450},
		{Method: "POST", Path: "/internal/debug/pprof/heap/dump/export", Purpose: "未登记运维调试端点", Status: "DISCOVERED", IsShadow: true, Hits: 42},
		{Method: "DELETE", Path: "/legacy/v1/accounts/{uid}/purge", Purpose: "历史废弃账户接口", Status: "ZOMBIE", IsZombie: true, Hits: 3},
	}
	d.API.AssetListTotal = 192
	d.Conclusions = BuildConclusions(d)
	d.Suggestions = BuildSuggestions(d)
	return tpl, d
}

// TestRenderPDFASCIIFallbackZeroMojibake 回归测试：ASCII 降级模式下，所有页面、
// 封面、页眉、页脚、篇章分隔页、趋势截断行、表格超长截断单元格、结论与建议中
// 绝对不允许任何非 ASCII 字节（>=0x80）落入 Helvetica 内容流（彻底杜绝 ä¸‹ / â€¦ 乱码）。
func TestRenderPDFASCIIFallbackZeroMojibake(t *testing.T) {
	for _, orient := range []string{OrientationPortrait, OrientationLandscape} {
		for _, scope := range []string{ScopeWAFAPI, ScopeAPI, ScopeWAF} {
			t.Run(fmt.Sprintf("%s_%s", orient, scope), func(t *testing.T) {
				tpl, data := richCombinedTestData()
				data.PageOrientation = orient
				data.ContentScope = scope

				pdfBytes, err := RenderPDF(tpl, data, "JZ-202608-9001", "/nonexistent/font.ttf", nil)
				if err != nil {
					t.Fatalf("RenderPDF ASCII fallback failed: %v", err)
				}
				assertASCIIStreamsClean(t, pdfBytes)
			})
		}
	}
}

// TestRenderAPIPDFASCIIFallbackZeroMojibake 验证 RenderAPIPDF 全部 4 种报告类型在 P/L 下
// ASCII 降级模式均零非 ASCII 字节，且页码替换完整。
func TestRenderAPIPDFASCIIFallbackZeroMojibake(t *testing.T) {
	tpl, _ := richCombinedTestData()
	samples := []*APIReportData{apiSampleAsset(), apiSampleRisk(), apiSampleWeakness(), apiSampleSensitive()}
	now := time.Date(2026, 8, 26, 0, 0, 0, 0, time.UTC)

	for _, orient := range []string{OrientationPortrait, OrientationLandscape} {
		for _, base := range samples {
			t.Run(fmt.Sprintf("%s_%s", orient, base.ReportType), func(t *testing.T) {
				d := *base
				d.PageOrientation = orient
				d.RangeStart = now.Add(-7 * 24 * time.Hour)
				d.RangeEnd = now
				d.GeneratedAt = now
				d.Conclusions = BuildAPIConclusions(&d)
				d.Suggestions = BuildAPISuggestions(&d)
				if d.Asset != nil {
					d.Asset.NewList = []APIEndpointDigest{{
						Method: "POST", Path: "/api/v2/extremely/long/endpoint/path/with/chinese/中文参数/that/must/truncate",
						Status: "DISCOVERED", Hits: 99, FirstSeen: now, LastSeen: now,
					}}
				}

				pdfBytes, err := RenderAPIPDF(tpl, &d, "JZ-202608-9002", "/nonexistent/font.ttf", nil)
				if err != nil {
					t.Fatalf("RenderAPIPDF ASCII fallback failed: %v", err)
				}
				assertASCIIStreamsClean(t, pdfBytes)
			})
		}
	}
}

func assertASCIIStreamsClean(t *testing.T, pdfBytes []byte) {
	t.Helper()
	if !bytes.HasPrefix(pdfBytes, []byte("%PDF-")) {
		t.Fatal("invalid PDF header")
	}
	streams := extractDecompressedPDFStreams(t, pdfBytes)
	foundPageFooter := false
	for si, st := range streams {
		if bytes.Contains(st, []byte("{nb}")) {
			t.Fatalf("stream %d still contains unreplaced {nb} alias", si)
		}
		lits := extractPDFTextLiterals(st)
		for _, lit := range lits {
			if bytes.Contains(lit, []byte("Page ")) && bytes.Contains(lit, []byte(" / ")) {
				foundPageFooter = true
			}
			for bi, b := range lit {
				if b >= 0x80 {
					t.Fatalf("stream %d text literal contains non-ASCII byte 0x%02x at offset %d (mojibake): %q", si, b, bi, string(lit))
				}
			}
		}
	}
	if !foundPageFooter {
		t.Fatal("expected ASCII running footer 'Page X / Y' in decompressed PDF streams")
	}
}

// TestCellTextWASCIIEllipsis 验证 ASCII 降级模式下超长截断使用 "..." 而非 Unicode "…"。
func TestCellTextWASCIIEllipsis(t *testing.T) {
	d, err := newPDFDoc(OrientationPortrait, "/nonexistent/font.ttf", BuiltinTemplate(), "JZ-001")
	if err != nil {
		t.Fatalf("newPDFDoc: %v", err)
	}
	if d.cjk {
		t.Fatal("expected cjk=false")
	}
	long := "【XSS跨站脚本】NoScript XSS InjectionChecker: HTML Injection very long string for truncation"
	got := d.cellTextW(long, 120, 30)
	if !strings.HasSuffix(got, "...") {
		t.Fatalf("ASCII fallback truncation must end with '...', got %q", got)
	}
	if strings.Contains(got, "…") {
		t.Fatalf("ASCII fallback truncation must not contain Unicode ellipsis: %q", got)
	}
	for i := 0; i < len(got); i++ {
		if got[i] >= 0x80 {
			t.Fatalf("non-ASCII byte 0x%02x in %q", got[i], got)
		}
	}
	if w := d.pdf.GetStringWidth(got); w > 30.01 {
		t.Fatalf("truncated width %.2f exceeds 30mm: %q", w, got)
	}
}

// TestPaginationBoundaryNoTornRowOrOrphans 精确边界分页回归测试（覆盖 P 与 L）：
//  1. 确认 gofpdf 自动分页触发线与手动 bottomTrigger 之间留有 >=6mm 安全缓冲；
//  2. 扫描历史撕裂窗口（pageH-20.0025mm 附近）及整段底部区间，验证绝不发生双跳页或孤行单元格；
//  3. 验证表头绝不孤立出现在页底（header + 至少首行同页）；
//  4. 验证章节标题绝不孤立出现在页底（title + 表头 + 首行同页）。
func TestPaginationBoundaryNoTornRowOrOrphans(t *testing.T) {
	fontPath := testFontPath(t)

	for _, orient := range []string{OrientationPortrait, OrientationLandscape} {
		t.Run(orient, func(t *testing.T) {
			// 1. 验证安全缓冲 >= 6mm
			d, err := newPDFDoc(orient, fontPath, BuiltinTemplate(), "JZ-BOUNDARY")
			if err != nil {
				t.Fatalf("newPDFDoc: %v", err)
			}
			_, _, _, bMargin := d.pdf.GetMargins()
			autoBreakTrigger := d.pageH - bMargin
			buffer := autoBreakTrigger - d.bottomTrigger
			if buffer < 6.0 {
				t.Fatalf("orientation %s: auto-break buffer %.4fmm < 6.0mm (autoTrigger=%.4f, manualTrigger=%.4f)",
					orient, buffer, autoBreakTrigger, d.bottomTrigger)
			}

			// 2. 扫描历史精确撕裂窗口：row 结束点落在 (pageH-20.0025, pageH-20.0] 以及表头孤立窗口
			offsetsFromBottom := []float64{
				// 精确命中旧 bug 窗口：表头+首行刚好压在 bottomTrigger 附近
				pdfTableHeaderH + pdfTableRowH + 0.005,
				pdfTableHeaderH + pdfTableRowH + 0.002,
				pdfTableHeaderH + pdfTableRowH + 0.001,
				pdfTableHeaderH + pdfTableRowH,
				pdfTableHeaderH + pdfTableRowH - 0.001,
				pdfTableHeaderH + pdfTableRowH - 0.002,
				pdfTableHeaderH + pdfTableRowH - 0.5,
				// 旧 bug 孤立表头窗口：放得下表头但放不下首行
				pdfTableHeaderH + 2.0,
				pdfTableHeaderH + 0.1,
				pdfTableHeaderH,
				pdfTableHeaderH - 1.0,
				// 表头+2行正好压在 bottomTrigger 附近（测续页不双跳）
				pdfTableHeaderH + 2*pdfTableRowH + 0.002,
				pdfTableHeaderH + 2*pdfTableRowH,
				pdfTableHeaderH + 2*pdfTableRowH - 0.002,
			}

			rows := [][]string{
				{"941100", "XSS Attack Detected via libinjection", "120"},
				{"942100", "SQL Injection Attack Detected", "95"},
				{"930110", "Path Traversal Attack (/../)", "64"},
				{"932100", "Remote Command Execution: Unix Command", "41"},
			}
			for _, rem := range offsetsFromBottom {
				doc, err := newPDFDoc(orient, fontPath, BuiltinTemplate(), "JZ-SWEEP")
				if err != nil {
					t.Fatalf("newPDFDoc: %v", err)
				}
				doc.pdf.AddPage()
				startY := doc.bottomTrigger - rem
				doc.pdf.SetY(startY)

				startPage := doc.pdf.PageNo()
				doc.tableMarkedW([]string{"规则ID", "规则名称", "命中次数"}, rows, []bool{true, false, false, false}, []float64{25, 130, 35})
				endPage := doc.pdf.PageNo()

				// 4 行小表最多跨越 1 次分页（绝不可因双描自动分页跳 2 页）
				if endPage-startPage > 1 {
					t.Fatalf("orient=%s rem=%.4f: table jumped %d pages (double-page-break / torn row!)", orient, rem, endPage-startPage)
				}
				if doc.pdf.GetY() > doc.bottomTrigger {
					t.Fatalf("orient=%s rem=%.4f: final Y %.2f > bottomTrigger %.2f", orient, rem, doc.pdf.GetY(), doc.bottomTrigger)
				}

				// 校验生成 PDF 内容流：绝不允许只有表头没有数据行的页，也不允许孤立单单元格撕裂页
				var buf bytes.Buffer
				if err := doc.pdf.OutputAndClose(writerNoClose{&buf}); err != nil {
					t.Fatalf("output pdf: %v", err)
				}
				assertNoTornOrOrphanTablePages(t, buf.Bytes(), doc.pageH, doc.bottomTrigger, 3)
			}

			// 3. 章节标题孤立回归：扫描页底 0..34mm 任意位置调用 title() + table()
			for rem := 1.0; rem <= 34.0; rem += 1.5 {
				doc, err := newPDFDoc(orient, fontPath, BuiltinTemplate(), "JZ-TITLE")
				if err != nil {
					t.Fatalf("newPDFDoc: %v", err)
				}
				doc.pdf.AddPage()
				doc.pdf.SetY(doc.bottomTrigger - rem)

				doc.title("一、命中规则 TOP10")
				titlePage := doc.pdf.PageNo()
				doc.tableMarkedW([]string{"规则ID", "规则名称", "命中次数"}, rows[:2], nil, []float64{25, 130, 35})
				// 2 行短表紧跟标题，至少表头+首行必须在 titlePage 同页，不能标题单独留在上一页
				var buf bytes.Buffer
				if err := doc.pdf.OutputAndClose(writerNoClose{&buf}); err != nil {
					t.Fatalf("output pdf: %v", err)
				}
				streams := extractDecompressedPDFStreams(t, buf.Bytes())
				if titlePage > len(streams) {
					t.Fatalf("titlePage %d > stream count %d", titlePage, len(streams))
				}
				// 检查标题所在页确实包含表头与数据行的水平线/单元格绘制（不止标题自身）
				yRows := distinctTableRowYs(streams[titlePage-1], doc.pageH, doc.bottomTrigger)
				if len(yRows) < 2 {
					t.Fatalf("orient=%s rem=%.1f: orphaned section title on page %d (only %d table rows on title page, expected header+row >=2)",
						orient, rem, titlePage, len(yRows))
				}
			}
			// 4. 封面页单页约束：含 FooterText 时封面绝不触发自动分页溢到空白第二页
			tplFull, dataFull := richCombinedTestData()
			dataFull.PageOrientation = orient
			coverDoc, err := newPDFDoc(orient, fontPath, tplFull, "JZ-COVER")
			if err != nil {
				t.Fatalf("newPDFDoc cover: %v", err)
			}
			coverDoc.coverPage(tplFull, dataFull, "JZ-COVER")
			if coverDoc.pdf.PageNo() != 1 {
				t.Fatalf("orient=%s: cover page spilled onto page %d (expected strictly 1 page)", orient, coverDoc.pdf.PageNo())
			}
		})
	}
}

var (
	reRectCell = regexp.MustCompile(`([0-9.]+)\s+([0-9.]+)\s+([0-9.]+)\s+(-[0-9.]+)\s+re\s+[BSf]`)
	reTextTd   = regexp.MustCompile(`BT\s+([0-9.]+)\s+([0-9.]+)\s+Td`)
)

// distinctTableRowYs 统计单页内容流中表格单元格矩形对应的去重 Y 行位置（仅限正文区）。
func distinctTableRowYs(stream []byte, pageH, bottomTrigger float64) map[int]int {
	const ptPerMM = 72.0 / 25.4
	matches := reRectCell.FindAllSubmatch(stream, -1)
	rowCounts := make(map[int]int)
	for _, m := range matches {
		yPt, _ := strconv.ParseFloat(string(m[2]), 64)
		hPt, _ := strconv.ParseFloat(string(m[4]), 64)
		hMM := math.Abs(hPt) / ptPerMM
		// 仅统计表格单元格高度（约 7.5~8.0mm），排除标题竖条/卡片装饰块
		if hMM < 6.5 || hMM > 9.0 {
			continue
		}
		yMM := pageH - yPt/ptPerMM
		if yMM > bottomTrigger+0.5 {
			continue
		}
		bucket := int(math.Round(yMM * 2)) // 0.5mm 精度归桶
		rowCounts[bucket]++
	}
	return rowCounts
}

// assertNoTornOrOrphanTablePages 校验每个含表格单元格的页面：
// - 每行单元格数量必须等于 cols（绝无单格孤行撕裂）；
// - 含表格的页面至少有 2 行（表头 + 至少 1 行数据，绝无页底孤立表头）；
// - 全部表格单元格底边不超过 bottomTrigger+0.2mm。
func assertNoTornOrOrphanTablePages(t *testing.T, pdfBytes []byte, pageH, bottomTrigger float64, cols int) {
	t.Helper()
	const ptPerMM = 72.0 / 25.4
	streams := extractDecompressedPDFStreams(t, pdfBytes)
	for pi, st := range streams {
		matches := reRectCell.FindAllSubmatch(st, -1)
		rowCounts := make(map[int]int)
		for _, m := range matches {
			yPt, _ := strconv.ParseFloat(string(m[2]), 64)
			hPt, _ := strconv.ParseFloat(string(m[4]), 64)
			hMM := math.Abs(hPt) / ptPerMM
			if hMM < 6.5 || hMM > 9.0 {
				continue
			}
			yMM := pageH - yPt/ptPerMM
			if yMM+hMM > bottomTrigger+0.2 {
				t.Fatalf("page %d: table cell extends below bottomTrigger (y=%.2f+h=%.2f=%.2f > %.2f)",
					pi+1, yMM, hMM, yMM+hMM, bottomTrigger)
			}
			bucket := int(math.Round(yMM * 2))
			rowCounts[bucket]++
		}
		if len(rowCounts) == 0 {
			continue
		}
		if len(rowCounts) < 2 {
			t.Fatalf("page %d: orphaned table header or lone torn row (only %d row(s): %v)", pi+1, len(rowCounts), rowCounts)
		}
		for bucket, cnt := range rowCounts {
			if cnt != cols {
				t.Fatalf("page %d row@%.1fmm: expected %d cells, got %d (torn row!)", pi+1, float64(bucket)/2.0, cols, cnt)
			}
		}
	}
}

// TestRenderPDFFullCJKWithChartsPortraitAndLandscape 完整 CJK + 图表端到端测试（竖向 P 与横向 L）。
func TestRenderPDFFullCJKWithChartsPortraitAndLandscape(t *testing.T) {
	fontPath := testFontPath(t)
	for _, orient := range []string{OrientationPortrait, OrientationLandscape} {
		t.Run("Main_"+orient, func(t *testing.T) {
			tpl, data := richCombinedTestData()
			data.PageOrientation = orient
			charts, err := BuildMainCharts(data, fontPath)
			if err != nil {
				t.Fatalf("BuildMainCharts: %v", err)
			}
			pdfBytes, err := RenderPDF(tpl, data, "JZ-202608-8001", fontPath, charts)
			if err != nil {
				t.Fatalf("RenderPDF(%s): %v", orient, err)
			}
			if !bytes.HasPrefix(pdfBytes, []byte("%PDF-")) {
				t.Fatal("invalid PDF header")
			}
			if !bytes.Contains(pdfBytes, []byte("/Subtype /Image")) {
				t.Fatal("expected embedded chart PNG images in PDF")
			}
			// 确认页码占位符 {nb} 已完全替换（ASCII 及 UTF-16BE 均不得残留）
			streams := extractDecompressedPDFStreams(t, pdfBytes)
			utf16NB := []byte{0, '{', 0, 'n', 0, 'b', 0, '}'}
			for i, st := range streams {
				if bytes.Contains(st, []byte("{nb}")) || bytes.Contains(st, utf16NB) {
					t.Fatalf("page stream %d contains unreplaced {nb} alias", i+1)
				}
			}
			// 验证每页文本坐标均未落入正文与页脚之间的违规重叠区
			pageH := 297.0
			if orient == OrientationLandscape {
				pageH = 210.0
			}
			assertBodyAboveFooterZone(t, streams, pageH)
			if previewDir := os.Getenv("WDSP_PDF_PREVIEW_DIR"); previewDir != "" {
				_ = os.MkdirAll(previewDir, 0o755)
				if err := os.WriteFile(filepath.Join(previewDir, fmt.Sprintf("sample_main_%s.pdf", orient)), pdfBytes, 0o644); err != nil {
					t.Fatalf("write preview pdf: %v", err)
				}
			}
		})
	}

	// API 域 4 类报告在 P/L 下全 CJK + 图表渲染
	tpl, _ := richCombinedTestData()
	now := time.Date(2026, 8, 26, 0, 0, 0, 0, time.UTC)
	for _, orient := range []string{OrientationPortrait, OrientationLandscape} {
		for _, base := range []*APIReportData{apiSampleAsset(), apiSampleRisk(), apiSampleWeakness(), apiSampleSensitive()} {
			t.Run("API_"+base.ReportType+"_"+orient, func(t *testing.T) {
				d := *base
				d.PageOrientation = orient
				d.RangeStart = now.Add(-7 * 24 * time.Hour)
				d.RangeEnd = now
				d.GeneratedAt = now
				d.Conclusions = BuildAPIConclusions(&d)
				d.Suggestions = BuildAPISuggestions(&d)
				charts, err := BuildAPICharts(&d, fontPath)
				if err != nil {
					t.Fatalf("BuildAPICharts: %v", err)
				}
				pdfBytes, err := RenderAPIPDF(tpl, &d, "JZ-202608-8002", fontPath, charts)
				if err != nil {
					t.Fatalf("RenderAPIPDF(%s,%s): %v", d.ReportType, orient, err)
				}
				if !bytes.HasPrefix(pdfBytes, []byte("%PDF-")) {
					t.Fatal("invalid PDF header")
				}
				if !bytes.Contains(pdfBytes, []byte("/Subtype /Image")) {
					t.Fatal("expected embedded API chart PNG images in PDF")
				}
			})
		}
	}
}

// assertBodyAboveFooterZone 校验正文区和页脚线（pageH-12.0mm）之间不存在文字越界重叠。
func assertBodyAboveFooterZone(t *testing.T, streams [][]byte, pageH float64) {
	t.Helper()
	const ptPerMM = 72.0 / 25.4
	// 禁止区：(pageH - 13.0mm, pageH - 11.2mm) 为正文自动换行底线与页脚横线之间的隔离带
	zoneTop := pageH - 13.0
	zoneBot := pageH - 11.2
	for pi, st := range streams {
		for _, m := range reTextTd.FindAllSubmatch(st, -1) {
			yPt, _ := strconv.ParseFloat(string(m[2]), 64)
			yMM := pageH - yPt/ptPerMM
			if yMM > zoneTop && yMM < zoneBot {
				t.Fatalf("page %d: text baseline at y=%.2fmm falls into body/footer buffer zone (%.1f..%.1f)",
					pi+1, yMM, zoneTop, zoneBot)
			}
		}
	}
}
