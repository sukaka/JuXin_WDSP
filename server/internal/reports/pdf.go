package reports

import (
	"bytes"
	"fmt"
	"os"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jung-kurt/gofpdf/v2"
)

// pdfFontFamily 内嵌中文字体族名。
const pdfFontFamily = "notocjk"

// PDF 版面几何常量（单位：mm）。
// 关键约束：gofpdf 默认 bMargin=20.0025mm 会早于手动触发线 pageH-20mm 0.0025mm 触发自动分页，
// 导致双描单元格行撕裂或双跳页。显式设置 autoBreakMargin=13.5mm，为手动控页保留 6.5mm 安全缓冲，
// 同时让长文本 MultiCell 自动换行仍干净停在页脚线（pageH-12.0mm）之上。
const (
	pdfMarginLeft      = 10.0
	pdfMarginRight     = 10.0
	pdfMarginTop       = 16.5
	pdfBottomMargin    = 20.0
	pdfAutoBreakMargin = 13.5
	pdfCellMargin      = 1.8

	pdfTableHeaderH = 8.0
	pdfTableRowH    = 7.5
	pdfTableFontPt  = 9.0
	pdfBodyFontPt   = 10.0
	pdfTitleFontPt  = 13.0
	pdfTitleH       = 8.5
	pdfTitlePreGap  = 3.5
	pdfTitlePostGap = 2.0
	pdfLineH        = 6.0
	pdfMaxChartH    = 108.0 // 横向 A4 限高，避免单图占满整页并允许标题+图表+摘要表同页排布
)

// PDF 视觉配色（与 render.go HTML 样式保持一致）。
type pdfRGB struct{ r, g, b int }

var (
	colorNavy          = pdfRGB{31, 78, 121}   // #1F4E79 主品牌色：标题/左竖条/封面主色
	colorDeepNavy      = pdfRGB{26, 62, 102}   // #1A3E66 表头文字/主标题
	colorHeaderFill    = pdfRGB{235, 241, 248} // #EBF1F8 表头浅蓝灰底色
	colorZebraFill     = pdfRGB{250, 251, 253} // #FAFBFD 斑马纹交替行底色
	colorCardFill      = pdfRGB{248, 250, 252} // #F8FAFC 封面元数据卡片底色
	colorBorder        = pdfRGB{216, 222, 230} // #D8DEE6 柔和冷灰表格线/分隔线
	colorBorderLight   = pdfRGB{230, 235, 241} // #E6EBF1 卡片内部细分隔线
	colorAccentSubtle  = pdfRGB{186, 204, 224} // #BACCE0 装饰细线
	colorBodyText      = pdfRGB{31, 35, 41}    // #1F2329 正文深灰
	colorMutedText     = pdfRGB{100, 106, 115} // #646A73 页眉/副标题/元数据键
	colorFooterText    = pdfRGB{130, 138, 148} // #828A94 页脚/页码
	colorAttentionText = pdfRGB{216, 57, 49}   // #D83931 关注项红字
	colorAttentionFill = pdfRGB{254, 242, 242} // #FEF2F2 关注项浅红底色
)

// pdfDoc PDF 绘制上下文。
type pdfDoc struct {
	pdf           *gofpdf.Fpdf
	cjk           bool // 中文字体是否可用
	imgSeq        int  // 图表图片序号（注册名去重）
	secNo         int  // 章节序号（正文动态编号，仅展示章节递增）
	pageW         float64
	pageH         float64
	bottomTrigger float64
	coverPageNo   int // 封面页码（0 表示无封面；该页跳过页眉与页脚）
	dividerPageNo int // 下篇分隔页码（该页跳过页眉，保留页脚页码）
	headerText    string
	footerText    string
	reportNo      string
}

// newPDFDoc 初始化统一配置的 PDF 绘制上下文（主报告与 API 域报告共用）。
func newPDFDoc(orientation, fontPath string, tpl *Template, reportNo string) (*pdfDoc, error) {
	pdf := gofpdf.New(NormalizePageOrientation(orientation), "mm", "A4", "")
	pdf.SetMargins(pdfMarginLeft, pdfMarginTop, pdfMarginRight)
	pdf.SetAutoPageBreak(true, pdfAutoBreakMargin)
	pdf.SetCellMargin(pdfCellMargin)
	pdf.SetDrawColor(colorBorder.r, colorBorder.g, colorBorder.b)
	pdf.SetLineWidth(0.2)

	pageW, pageH := pdf.GetPageSize()
	d := &pdfDoc{
		pdf:           pdf,
		pageW:         pageW,
		pageH:         pageH,
		bottomTrigger: pageH - pdfBottomMargin,
		headerText:    strings.TrimSpace(tpl.HeaderText),
		footerText:    strings.TrimSpace(tpl.FooterText),
		reportNo:      reportNo,
	}

	// 注意顺序：必须先注册 UTF-8 字体再调用 AliasNbPages("")。
	// gofpdf v2.17.3 在 AddUTF8FontFromBytes 中仅当 aliasNbPagesStr=="" 时预置 ASCII 数字子集（0..9），
	// 若先调 AliasNbPages 会导致页码总页数字形在极端情况下缺失。
	if fontPath != "" {
		fontBytes, err := os.ReadFile(fontPath)
		switch {
		case err != nil:
			// 字体文件缺失/不可读 → 降级 ASCII 摘要（不崩溃）
			d.cjk = false
		default:
			pdf.AddUTF8FontFromBytes(pdfFontFamily, "", fontBytes)
			pdf.SetFont(pdfFontFamily, "", pdfBodyFontPt)
			if err := pdf.Error(); err != nil {
				return nil, fmt.Errorf("%w: %v", errPDFFont, err)
			}
			d.cjk = true
		}
	}
	if !d.cjk {
		pdf.SetFont("helvetica", "", pdfBodyFontPt)
	}

	pdf.AliasNbPages("")
	d.installRunningChrome()
	d.setTextRGB(colorBodyText)
	return d, nil
}

// installRunningChrome 注册全文档正文页眉与页脚回调（封面页自动跳过）。
func (d *pdfDoc) installRunningChrome() {
	d.pdf.SetHeaderFunc(func() {
		pageNo := d.pdf.PageNo()
		if pageNo == d.coverPageNo || pageNo == d.dividerPageNo {
			return
		}
		if d.headerText != "" {
			contentW := d.contentWidth()
			d.pdf.SetFontSize(8.5)
			d.setTextRGB(colorMutedText)

			noText := d.tr(d.reportNo)
			noW := 0.0
			if noText != "" {
				noW = d.pdf.GetStringWidth(noText) + 2*d.cellMargin() + 4
				if noW > contentW*0.4 {
					noW = contentW * 0.4
				}
			}
			leftW := contentW - noW
			hdrText := d.cellTextW(d.headerText, 120, leftW-2*d.cellMargin()-0.5)

			d.pdf.SetXY(pdfMarginLeft, 6.5)
			d.pdf.CellFormat(leftW, 5, hdrText, "", 0, "L", false, 0, "")
			if noW > 0 {
				d.pdf.CellFormat(noW, 5, d.cellTextW(d.reportNo, 60, noW-2*d.cellMargin()-0.5), "", 0, "R", false, 0, "")
			}

			d.setDrawRGB(colorBorder)
			d.pdf.SetLineWidth(0.2)
			d.pdf.Line(pdfMarginLeft, 12.2, d.effectivePageW()-pdfMarginRight, 12.2)
		}
		d.pdf.SetXY(pdfMarginLeft, pdfMarginTop)
	})

	d.pdf.SetFooterFunc(func() {
		if d.pdf.PageNo() == d.coverPageNo {
			return
		}
		pageW := d.effectivePageW()
		pageH := d.effectivePageH()
		contentW := d.contentWidth()

		// 页脚位于 bottomTrigger（pageH-20）与 autoBreakTrigger（pageH-13.5）下方，
		// 永不与正文/表格/MultiCell 重叠，且 inFooter=true 永不触发自动分页。
		ruleY := pageH - 12.0
		textY := pageH - 10.5

		d.setDrawRGB(colorBorder)
		d.pdf.SetLineWidth(0.2)
		d.pdf.Line(pdfMarginLeft, ruleY, pageW-pdfMarginRight, ruleY)

		d.pdf.SetFontSize(8.5)
		d.setTextRGB(colorFooterText)

		var pageStr string
		if d.cjk {
			pageStr = fmt.Sprintf("第 %d / {nb} 页", d.pdf.PageNo())
		} else {
			pageStr = fmt.Sprintf("Page %d / {nb}", d.pdf.PageNo())
		}
		pageBoxW := 42.0
		leftW := contentW - pageBoxW
		if leftW < 20 {
			leftW = 20
		}

		d.pdf.SetXY(pdfMarginLeft, textY)
		leftText := ""
		if d.footerText != "" {
			leftText = d.cellTextW(d.footerText, 160, leftW-2*d.cellMargin()-0.5)
		}
		d.pdf.CellFormat(leftW, 5, leftText, "", 0, "L", false, 0, "")
		d.pdf.CellFormat(pageBoxW, 5, d.tr(pageStr), "", 0, "R", false, 0, "")
	})
}

func (d *pdfDoc) setTextRGB(c pdfRGB) { d.pdf.SetTextColor(c.r, c.g, c.b) }
func (d *pdfDoc) setFillRGB(c pdfRGB) { d.pdf.SetFillColor(c.r, c.g, c.b) }
func (d *pdfDoc) setDrawRGB(c pdfRGB) { d.pdf.SetDrawColor(c.r, c.g, c.b) }

func (d *pdfDoc) effectivePageW() float64 {
	if d.pageW > 0 {
		return d.pageW
	}
	w, _ := d.pdf.GetPageSize()
	return w
}

func (d *pdfDoc) effectivePageH() float64 {
	if d.pageH > 0 {
		return d.pageH
	}
	_, h := d.pdf.GetPageSize()
	return h
}

func (d *pdfDoc) effectiveBottomTrigger() float64 {
	if d.bottomTrigger > 0 {
		return d.bottomTrigger
	}
	return d.effectivePageH() - pdfBottomMargin
}

func (d *pdfDoc) contentWidth() float64 {
	w := d.effectivePageW() - pdfMarginLeft - pdfMarginRight
	if w < 150 {
		return 190.0
	}
	return w
}

func (d *pdfDoc) cellMargin() float64 {
	m := d.pdf.GetCellMargin()
	if m <= 0 {
		return pdfCellMargin
	}
	return m
}

// RenderPDF 渲染 PDF 报告。
//   - fontPath 指向内嵌中文字体（NotoSansCJKsc-VF.ttf）；文件缺失时降级为
//     ASCII 摘要 PDF 并在页面注明；字体文件存在但解析失败时返回明确错误。
//   - charts 为各章节图表（PNG 嵌入）；nil 或字段为空时不插图（字体降级场景）。
//   - data.PageOrientation 决定纸张方向（P 竖向 A4 / L 横向 A4），版宽与列宽随方向缩放。
func RenderPDF(tpl *Template, data *ReportData, reportNo, fontPath string, charts *MainCharts) ([]byte, error) {
	if tpl == nil {
		tpl = BuiltinTemplate()
	}
	if data == nil {
		return nil, fmt.Errorf("report data is nil")
	}
	tpl = tplForScope(tpl, data.ContentScope)
	if charts == nil {
		charts = &MainCharts{}
	}
	d, err := newPDFDoc(data.PageOrientation, fontPath, tpl, reportNo)
	if err != nil {
		return nil, err
	}

	if aud := NormalizeAudience(data.Audience); aud != AudienceComprehensive {
		d.coverPageAudience(tpl, data, reportNo, aud)
		d.bodyPagesAudience(tpl, data, reportNo, charts, aud)
	} else {
		if tpl.Show(SectionCover) {
			d.coverPage(tpl, data, reportNo)
		}
		if err := d.bodyPages(tpl, data, reportNo, charts); err != nil {
			return nil, err
		}
	}

	var buf bytes.Buffer
	if err := d.pdf.OutputAndClose(writerNoClose{&buf}); err != nil {
		return nil, fmt.Errorf("output pdf: %w", err)
	}
	if buf.Len() > MaxReportFileSize {
		return nil, fmt.Errorf("report pdf exceeds %d bytes limit", MaxReportFileSize)
	}
	return buf.Bytes(), nil
}

// writerNoClose 适配 bytes.Buffer 到 io.WriteCloser。
type writerNoClose struct{ *bytes.Buffer }

func (writerNoClose) Close() error { return nil }

// tr 输出文本（CJK 不可用时剔除非 ASCII 字符，确保绝无 UTF-8 字节漏入 Latin-1 字体）。
func (d *pdfDoc) tr(s string) string {
	if d.cjk {
		return s
	}
	return strings.Map(func(r rune) rune {
		if r < utf8.RuneSelf {
			return r
		}
		return -1
	}, s)
}

// ellipsis 返回当前字体模式下的省略号（CJK 用“…”；ASCII 降级用“...”防 mojibake）。
func (d *pdfDoc) ellipsis() string {
	if d.cjk {
		return "…"
	}
	return "..."
}

// cellText 截断过长文本（先换行清洗与转码，再按字符数粗截并补当前模式省略号）。
func (d *pdfDoc) cellText(s string, max int) string {
	s = strings.ReplaceAll(s, "\r\n", " ")
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	s = d.tr(s)
	if max <= 0 {
		return ""
	}
	ell := d.ellipsis()
	ellLen := utf8.RuneCountInString(ell)
	if utf8.RuneCountInString(s) > max {
		r := []rune(s)
		if max <= ellLen {
			return string(r[:max])
		}
		s = string(r[:max-ellLen]) + ell
	}
	return s
}

// cellTextW 按列宽（毫米）截断文本：超出时逐字缩短至放下并补省略号。
// PDF 自绘表格的 CellFormat 不换行不截断，按字符数估算在中文场景必然溢列，
// 必须按实际排版宽度截断；ASCII 降级模式下始终使用 ASCII "..." 避免乱码。
func (d *pdfDoc) cellTextW(s string, max int, maxWidth float64) string {
	s = d.cellText(s, max)
	if maxWidth <= 0 {
		return ""
	}
	if d.pdf.GetStringWidth(s) <= maxWidth {
		return s
	}
	ell := d.ellipsis()
	r := []rune(s)
	for len(r) > 1 {
		r = r[:len(r)-1]
		cand := string(r) + ell
		if d.pdf.GetStringWidth(cand) <= maxWidth {
			return cand
		}
	}
	if d.pdf.GetStringWidth(ell) <= maxWidth {
		return ell
	}
	if !d.cjk && d.pdf.GetStringWidth(".") <= maxWidth {
		return "."
	}
	return ""
}

// title 绘制章节标题（带左侧品牌海军蓝竖条，对齐 HTML h2 风格），并预留后续至少一行或表头+首行空间，防止孤立标题落在页底。
func (d *pdfDoc) title(s string) {
	d.titleWithFollowSpace(s, pdfTableHeaderH+pdfTableRowH)
}

// titleForChart 为紧随图表的章节绘制标题，尽量让标题与图表同页展示（避免标题孤悬页底、图表跳下一页）。
func (d *pdfDoc) titleForChart(s string, img *ChartImage) {
	follow := pdfTableHeaderH + pdfTableRowH
	if img != nil && len(img.PNG) > 0 {
		_, chartH := d.chartImageSizeMM()
		usableH := d.effectiveBottomTrigger() - pdfMarginTop
		if pdfTitleH+pdfTitlePostGap+chartH <= usableH {
			follow = chartH
		}
	}
	d.titleWithFollowSpace(s, follow)
}

func (d *pdfDoc) titleWithFollowSpace(s string, followSpace float64) {
	if followSpace < pdfTableHeaderH+pdfTableRowH {
		followSpace = pdfTableHeaderH + pdfTableRowH
	}
	_, tMargin, _, _ := d.pdf.GetMargins()
	needPreGap := d.pdf.GetY() > tMargin+1.0
	preGap := 0.0
	if needPreGap {
		preGap = pdfTitlePreGap
	}
	// 预留：上间距 + 标题高 + 下间距 + 后续内容（至少 26mm 以上），杜绝页底孤立标题
	totalReserve := preGap + pdfTitleH + pdfTitlePostGap + followSpace
	if totalReserve < 26.0 {
		totalReserve = 26.0
	}
	prevPage := d.pdf.PageNo()
	d.ensureSpace(totalReserve)
	if d.pdf.PageNo() == prevPage && needPreGap {
		d.pdf.SetY(d.pdf.GetY() + preGap)
	}

	lMargin, _, _, _ := d.pdf.GetMargins()
	y := d.pdf.GetY()

	// 左侧海军蓝竖条装饰（对齐 HTML border-left: 4px solid #1f4e79）
	d.setFillRGB(colorNavy)
	d.pdf.Rect(lMargin, y+1.2, 1.3, pdfTitleH-2.4, "F")

	d.pdf.SetXY(lMargin+3.2, y)
	d.pdf.SetFontSize(pdfTitleFontPt)
	d.setTextRGB(colorNavy)
	d.boldCellFormat(0, pdfTitleH, d.tr(s), "", 1, "L", false)

	d.pdf.SetFontSize(pdfBodyFontPt)
	d.setTextRGB(colorBodyText)
	if d.pdf.GetY()+pdfTitlePostGap <= d.effectiveBottomTrigger() {
		d.pdf.SetY(d.pdf.GetY() + pdfTitlePostGap)
	}
}

// secTitle 章节标题（自动中文编号：一、二、三……，仅计入实际展示的章节）。
func (d *pdfDoc) secTitle(s string) {
	d.secNo++
	d.title(d.sectionHeadingText(s))
}

// secTitleForChart 紧随图表的章节标题（自动编号并预留标题+图表同页空间）。
func (d *pdfDoc) secTitleForChart(s string, img *ChartImage) {
	d.secNo++
	d.titleForChart(d.sectionHeadingText(s), img)
}

// secTitleForLineAndChart 紧随单行摘要+图表的章节标题（避免标题与单行摘要孤悬页底、图表跳下页）。
func (d *pdfDoc) secTitleForLineAndChart(s string, img *ChartImage) {
	d.secNo++
	follow := pdfTableHeaderH + pdfTableRowH
	if img != nil && len(img.PNG) > 0 {
		_, chartH := d.chartImageSizeMM()
		usableH := d.effectiveBottomTrigger() - pdfMarginTop
		if pdfTitleH+pdfTitlePostGap+pdfLineH+chartH <= usableH {
			follow = pdfLineH + chartH
		}
	}
	d.titleWithFollowSpace(d.sectionHeadingText(s), follow)
}

func (d *pdfDoc) sectionHeadingText(s string) string {
	if d.cjk {
		return cnNumeral(d.secNo) + "、" + s
	}
	return fmt.Sprintf("%d. %s", d.secNo, d.tr(s))
}

// subHeading 小节子标题（如结论/建议分组头）。
func (d *pdfDoc) subHeading(cnTitle, asciiTitle string) {
	label := "【" + cnTitle + "】"
	if !d.cjk {
		label = "[" + asciiTitle + "]"
	}
	_, tMargin, _, _ := d.pdf.GetMargins()
	preGap := 0.0
	if d.pdf.GetY() > tMargin+pdfTitleH+pdfTitlePostGap+2.0 {
		preGap = 2.5
	}
	prevPage := d.pdf.PageNo()
	d.ensureSpace(preGap + pdfLineH*2)
	if d.pdf.PageNo() == prevPage && preGap > 0 {
		d.pdf.SetY(d.pdf.GetY() + preGap)
	}
	d.pdf.SetFontSize(pdfBodyFontPt)
	d.setTextRGB(colorDeepNavy)
	d.boldCellFormat(0, 6.5, label, "", 1, "L", false)
	d.setTextRGB(colorBodyText)
}

// bulletLine 列表项行（CJK 用“· ”，ASCII 降级用“- ”）。
func (d *pdfDoc) bulletLine(s string) {
	if d.cjk {
		d.line("· " + s)
		return
	}
	d.line("- " + s)
}

// ensureSpace 版面不足 h 高度时先换页。
// 必须手动控页：gofpdf 自动分页会在行中间触发，双描文本（伪加粗）两笔会
// 被撕到两页/画回旧坐标，造成单元格孤行与空白大洞。
// 触发线为页高-20mm（竖向 A4=277mm，横向 A4=190mm），与 gofpdf 自动触发线之间保留 6.5mm 缓冲。
func (d *pdfDoc) ensureSpace(h float64) {
	trigger := d.effectiveBottomTrigger()
	if d.pdf.GetY()+h > trigger {
		d.pdf.AddPage()
	}
}

// fauxBoldOffset 伪加粗双描水平偏移（毫米，随字号缩放并封顶防大字号重影）。
// NotoSansCJKsc 可变字体经 gofpdf 嵌入后只能取默认字重（细体观感偏淡），
// 以极小偏移双描模拟加粗，提升屏幕与打印可读性。
func fauxBoldOffset(fontSize float64) float64 {
	off := fontSize * 0.008
	if off < 0.08 {
		off = 0.08
	}
	if off > 0.14 {
		off = 0.14
	}
	return off
}

// boldCellFormat 双描绘制单元格文本（伪加粗）。参数语义同 gofpdf CellFormat。
// 单元格底色与边框仅单次绘制在精确坐标上，再仅对文本做微小偏移双描，
// 避免二次绘制覆盖底色/叠粗边框，并在结束后精确还原光标坐标消除列偏移。
func (d *pdfDoc) boldCellFormat(w, h float64, s, borderStr string, ln int, align string, fill bool) {
	s = d.tr(s)
	ptSize, _ := d.pdf.GetFontSize()
	off := fauxBoldOffset(ptSize)
	x, y := d.pdf.GetX(), d.pdf.GetY()
	lMargin, _, rMargin, _ := d.pdf.GetMargins()
	effW := w
	if effW <= 0 {
		effW = d.effectivePageW() - rMargin - x
		if effW < 0 {
			effW = 0
		}
	}

	// 1. 单次绘制底色与边框（空文本单元格也执行一次以确保 f.lasth == h）
	if fill || borderStr != "" || s == "" {
		d.pdf.SetXY(x, y)
		d.pdf.CellFormat(effW, h, "", borderStr, 0, align, fill, 0, "")
	}

	// 2. 双描文本（透明无边框，避免抹除第一笔或重复画框）
	if s != "" {
		switch align {
		case "C":
			d.pdf.SetXY(x-off/2, y)
			d.pdf.CellFormat(effW, h, s, "", 0, align, false, 0, "")
			d.pdf.SetXY(x+off/2, y)
			d.pdf.CellFormat(effW, h, s, "", 0, align, false, 0, "")
		case "R":
			d.pdf.SetXY(x-off, y)
			d.pdf.CellFormat(effW, h, s, "", 0, align, false, 0, "")
			d.pdf.SetXY(x, y)
			d.pdf.CellFormat(effW, h, s, "", 0, align, false, 0, "")
		default:
			d.pdf.SetXY(x, y)
			d.pdf.CellFormat(effW, h, s, "", 0, align, false, 0, "")
			d.pdf.SetXY(x+off, y)
			d.pdf.CellFormat(effW, h, s, "", 0, align, false, 0, "")
		}
	}

	// 3. 精确还原光标位置
	switch ln {
	case 1:
		d.pdf.SetXY(lMargin, y+h)
	case 2:
		d.pdf.SetXY(x, y+h)
	default:
		d.pdf.SetXY(x+effW, y)
	}
}

func (d *pdfDoc) line(s string) {
	text := d.tr(s)
	d.ensureSpace(pdfLineH)
	lMargin, _, _, _ := d.pdf.GetMargins()
	availW := d.contentWidth()
	// 仅单行可放下的文本做双描（换行文本二次绘制换行点可能错开，保持单描）
	if d.pdf.GetStringWidth(text) <= availW-2*d.cellMargin()-1.0 {
		ptSize, _ := d.pdf.GetFontSize()
		off := fauxBoldOffset(ptSize)
		x, y := d.pdf.GetX(), d.pdf.GetY()
		d.pdf.MultiCell(availW, pdfLineH, text, "", "L", false)
		y2 := d.pdf.GetY()
		d.pdf.SetXY(x+off, y)
		d.pdf.MultiCell(availW, pdfLineH, text, "", "L", false)
		d.pdf.SetXY(lMargin, y2)
		return
	}
	d.pdf.MultiCell(availW, pdfLineH, text, "", "L", false)
}

// table 自绘简单表格（等宽列）。
func (d *pdfDoc) table(header []string, rows [][]string) {
	d.tableMarked(header, rows, nil)
}

// tableMarked 自绘表格；marks 命中的数据行整行红色加粗（关注项高亮）。
func (d *pdfDoc) tableMarked(header []string, rows [][]string, marks []bool) {
	d.tableMarkedW(header, rows, marks, nil)
}

// tableMarkedW tableMarked 的自定义列宽版本（widths 元素和应等于 190；nil 或长度不符时等宽）。
func (d *pdfDoc) tableMarkedW(header []string, rows [][]string, marks []bool, widths []float64) {
	if len(header) == 0 {
		return
	}
	n := len(header)
	widths = d.normalizeColWidths(widths, n)
	cm := d.cellMargin()
	cellTextAvail := func(colW float64) float64 {
		avail := colW - 2*cm - 0.4
		if avail < 2 {
			avail = colW - 1
		}
		return avail
	}

	d.pdf.SetFontSize(pdfTableFontPt)
	d.setDrawRGB(colorBorder)
	d.pdf.SetLineWidth(0.2)

	// 手动控页：行高不足先换页并在续页重复表头（防自动分页撕裂双描行）
	drawHeader := func() {
		d.setDrawRGB(colorBorder)
		d.pdf.SetLineWidth(0.2)
		d.setFillRGB(colorHeaderFill)
		d.setTextRGB(colorDeepNavy)
		for i, h := range header {
			d.boldCellFormat(widths[i], pdfTableHeaderH, d.cellTextW(h, 60, cellTextAvail(widths[i])), "1", 0, "L", true)
		}
		d.pdf.Ln(-1)
		d.setTextRGB(colorBodyText)
	}

	// 有数据行时要求表头 + 至少首行同页，杜绝页底孤立表头
	if len(rows) > 0 {
		d.ensureSpace(pdfTableHeaderH + pdfTableRowH)
	} else {
		d.ensureSpace(pdfTableHeaderH)
	}
	drawHeader()

	trigger := d.effectiveBottomTrigger()
	for ri, row := range rows {
		if d.pdf.GetY()+pdfTableRowH > trigger {
			d.pdf.AddPage()
			drawHeader() // 续页重复表头
		}
		red := ri < len(marks) && marks[ri]
		fill := false
		switch {
		case red:
			d.setFillRGB(colorAttentionFill)
			d.setTextRGB(colorAttentionText)
			fill = true
		case ri%2 == 1:
			d.setFillRGB(colorZebraFill)
			d.setTextRGB(colorBodyText)
			fill = true
		default:
			d.setTextRGB(colorBodyText)
		}
		for i := 0; i < n; i++ {
			v := ""
			if i < len(row) {
				v = row[i]
			}
			d.boldCellFormat(widths[i], pdfTableRowH, d.cellTextW(v, 140, cellTextAvail(widths[i])), "1", 0, "L", fill)
		}
		d.pdf.Ln(-1)
	}

	d.pdf.SetFontSize(pdfBodyFontPt)
	d.setTextRGB(colorBodyText)
	if d.pdf.GetY()+4 <= trigger {
		d.pdf.Ln(4)
	}
}

// normalizeColWidths 列宽归一化到实际版宽（预设按 190mm 竖向版宽给出，
// 横向时按比例放大；非法输入回退版宽等分）。
func (d *pdfDoc) normalizeColWidths(widths []float64, n int) []float64 {
	total := d.pageW - 20
	if total < 150 {
		total = 190.0
	}
	if len(widths) == n {
		sum := 0.0
		for _, w := range widths {
			sum += w
		}
		if sum > 150 {
			scale := total / 190.0
			out := make([]float64, n)
			for i, w := range widths {
				out[i] = w * scale
			}
			return out
		}
	}
	w := total / float64(n)
	out := make([]float64, n)
	for i := range out {
		out[i] = w
	}
	return out
}

// warnLine 关注项文本行（cond 为真时红色加粗——红色 + 双描）。
func (d *pdfDoc) warnLine(cond bool, s string) {
	if cond {
		d.setTextRGB(colorAttentionText)
	}
	d.line(s)
	if cond {
		d.setTextRGB(colorBodyText)
	}
}

// renderCover 统一封面页渲染（主报告与 API 域报告共用，兼顾竖向 P 与横向 L 视觉平衡）。
func (d *pdfDoc) renderCover(tpl *Template, mainTitleCN, mainTitleASCII, scopeLabelCN, scopeLabelASCII, reportTypeCN, reportTypeASCII string, rangeStart, rangeEnd, generatedAt time.Time, reportNo string) {
	d.coverPageNo = d.pdf.PageNo() + 1
	d.pdf.AddPage()

	pageW := d.effectivePageW()
	pageH := d.effectivePageH()
	contentW := d.contentWidth()
	landscape := pageW > pageH

	// 顶部品牌色强调条 + 装饰细线
	topBarY := 16.0
	if landscape {
		topBarY = 12.0
	}
	d.setFillRGB(colorNavy)
	d.pdf.Rect(pdfMarginLeft, topBarY, contentW, 2.4, "F")
	d.setDrawRGB(colorAccentSubtle)
	d.pdf.SetLineWidth(0.3)
	d.pdf.Line(pdfMarginLeft, topBarY+4.0, pageW-pdfMarginRight, topBarY+4.0)

	// ASCII 降级提示框
	cursorY := topBarY + 12.0
	if !d.cjk {
		d.setFillRGB(colorCardFill)
		d.setDrawRGB(colorBorder)
		d.pdf.SetLineWidth(0.25)
		boxH := 13.0
		if landscape {
			boxH = 10.0
		}
		d.pdf.Rect(pdfMarginLeft, cursorY, contentW, boxH, "FD")
		d.pdf.SetXY(pdfMarginLeft+3, cursorY+2.0)
		d.pdf.SetFontSize(9.5)
		d.setTextRGB(colorMutedText)
		d.pdf.MultiCell(contentW-6, 4.5,
			"NOTE: CJK font unavailable. This PDF is an ASCII-only summary; please use the HTML export for the full report.",
			"", "L", false)
		cursorY += boxH + 8.0
	}

	// 标题主视觉区（按竖向/横向自适应垂直居中位置）
	titleStartY := 72.0
	if landscape {
		titleStartY = 38.0
	}
	if cursorY > titleStartY {
		titleStartY = cursorY
	}
	d.pdf.SetXY(pdfMarginLeft, titleStartY)

	// Logo 品牌文字
	logoText := tpl.LogoText
	if !d.cjk {
		if isPureASCII(tpl.LogoText) && strings.TrimSpace(tpl.LogoText) != "" {
			logoText = strings.TrimSpace(tpl.LogoText)
		} else {
			logoText = "JIUZHANG WDSP"
		}
	}
	d.pdf.SetFontSize(24)
	d.setTextRGB(colorNavy)
	d.boldCellFormat(contentW, 13, logoText, "", 1, "C", false)

	// 品牌短装饰横线
	ruleY := d.pdf.GetY() + 2.0
	d.setFillRGB(colorNavy)
	d.pdf.Rect((pageW-34)/2, ruleY, 34, 0.9, "F")
	d.pdf.SetXY(pdfMarginLeft, ruleY+6.0)

	// 主标题
	titleText := mainTitleCN
	if !d.cjk {
		if isPureASCII(mainTitleCN) && strings.TrimSpace(mainTitleCN) != "" {
			titleText = strings.TrimSpace(mainTitleCN)
		} else {
			titleText = mainTitleASCII
		}
	}
	d.pdf.SetFontSize(20)
	d.setTextRGB(colorDeepNavy)
	d.boldCellFormat(contentW, 12, titleText, "", 1, "C", false)

	// 副标题（公司名 / 内容范围）
	d.pdf.SetFontSize(11)
	d.setTextRGB(colorMutedText)
	if comp := strings.TrimSpace(d.tr(tpl.CompanyName)); comp != "" {
		d.pdf.SetY(d.pdf.GetY() + 2.0)
		d.boldCellFormat(contentW, 7, comp, "", 1, "C", false)
	}
	subScope := scopeLabelCN
	if !d.cjk {
		subScope = scopeLabelASCII
	}
	if subScope != "" {
		d.pdf.SetY(d.pdf.GetY() + 1.5)
		d.boldCellFormat(contentW, 7, subScope, "", 1, "C", false)
	}

	// 元数据信息卡片
	type metaRow struct {
		label string
		value string
		navy  bool
	}
	var rows []metaRow
	if d.cjk {
		periodVal := fmt.Sprintf("%s 至 %s（%s）",
			rangeStart.Format("2006-01-02"), rangeEnd.Format("2006-01-02"), reportTypeCN)
		rows = []metaRow{
			{label: "报告编号", value: reportNo, navy: true},
			{label: "报告周期", value: periodVal},
			{label: "编　　制", value: orDash(tpl.PreparedBy)},
			{label: "审　　核", value: orDash(tpl.ReviewedBy)},
			{label: "生成时间", value: generatedAt.Format("2006-01-02 15:04")},
		}
	} else {
		periodVal := fmt.Sprintf("%s to %s (%s)",
			rangeStart.Format("2006-01-02"), rangeEnd.Format("2006-01-02"), reportTypeASCII)
		rows = []metaRow{
			{label: "Report No", value: d.tr(reportNo), navy: true},
			{label: "Period", value: periodVal},
			{label: "Prepared By", value: orDash(strings.TrimSpace(d.tr(tpl.PreparedBy)))},
			{label: "Reviewed By", value: orDash(strings.TrimSpace(d.tr(tpl.ReviewedBy)))},
			{label: "Generated At", value: generatedAt.Format("2006-01-02 15:04")},
		}
	}

	cardW := 152.0
	rowH := 10.0
	cardPadV := 4.0
	if landscape {
		cardW = 192.0
		rowH = 8.5
		cardPadV = 3.0
	}
	cardH := float64(len(rows))*rowH + 2*cardPadV
	cardX := (pageW - cardW) / 2
	cardY := pageH - cardH - 48.0
	if landscape {
		cardY = pageH - cardH - 26.0
	}
	if minY := d.pdf.GetY() + 10.0; cardY < minY {
		cardY = minY
	}

	// 卡片底色、边框与左侧海军蓝强调边
	d.setFillRGB(colorCardFill)
	d.setDrawRGB(colorBorder)
	d.pdf.SetLineWidth(0.25)
	d.pdf.Rect(cardX, cardY, cardW, cardH, "FD")
	d.setFillRGB(colorNavy)
	d.pdf.Rect(cardX, cardY, 1.6, cardH, "F")

	labelW := 34.0
	valW := cardW - labelW - 8.0
	d.pdf.SetFontSize(10)
	for i, r := range rows {
		ry := cardY + cardPadV + float64(i)*rowH
		if i > 0 {
			d.setDrawRGB(colorBorderLight)
			d.pdf.SetLineWidth(0.2)
			d.pdf.Line(cardX+5, ry, cardX+cardW-5, ry)
		}
		d.pdf.SetXY(cardX+5, ry)
		d.setTextRGB(colorMutedText)
		d.boldCellFormat(labelW, rowH, r.label, "", 0, "L", false)
		if r.navy {
			d.setTextRGB(colorNavy)
		} else {
			d.setTextRGB(colorBodyText)
		}
		d.boldCellFormat(valW, rowH, d.cellTextW(r.value, 120, valW-2*d.cellMargin()), "", 0, "L", false)
	}

	// 封面底部淡灰收尾线（与正文页脚横线 pageH-12.0mm 严格对齐；临时关闭自动分页防溢出第二页）
	bottomRuleY := pageH - 12.0
	if bottomRuleY > cardY+cardH+4 {
		d.setDrawRGB(colorBorder)
		d.pdf.SetLineWidth(0.2)
		d.pdf.Line(pdfMarginLeft, bottomRuleY, pageW-pdfMarginRight, bottomRuleY)
		if d.footerText != "" {
			d.pdf.SetAutoPageBreak(false, pdfAutoBreakMargin)
			d.pdf.SetXY(pdfMarginLeft, pageH-10.5)
			d.pdf.SetFontSize(8.5)
			d.setTextRGB(colorFooterText)
			d.pdf.CellFormat(contentW, 5, d.cellTextW(d.footerText, 160, contentW-4), "", 0, "C", false, 0, "")
			d.pdf.SetAutoPageBreak(true, pdfAutoBreakMargin)
		}
	}

	d.pdf.SetFontSize(pdfBodyFontPt)
	d.setTextRGB(colorBodyText)
}

// coverPage 主报告封面页。
func (d *pdfDoc) coverPage(tpl *Template, data *ReportData, reportNo string) {
	scopeCN := "内容范围：" + ContentScopeName(data.ContentScope)
	scopeASCII := "Scope: " + contentScopeASCII(data.ContentScope)
	d.renderCover(
		tpl,
		tpl.ProductName+" 安全报告",
		"WDSP Security Report",
		scopeCN,
		scopeASCII,
		ReportTypeName(data.ReportType),
		data.ReportType,
		data.RangeStart,
		data.RangeEnd,
		data.GeneratedAt,
		reportNo,
	)
}

func contentScopeASCII(scope string) string {
	switch NormalizeContentScope(scope) {
	case ScopeWAF:
		return "Web Application Protection (WAF)"
	case ScopeAPI:
		return "API Dynamic Protection"
	default:
		return "Web & API Unified Protection"
	}
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

func isPureASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= utf8.RuneSelf {
			return false
		}
	}
	return true
}

// partDividerPage 下篇独立篇章分隔页（垂直居中 + 上下装饰细线，防 UTF-8 漏入 ASCII 模式）。
func (d *pdfDoc) partDividerPage(scope string) {
	d.dividerPageNo = d.pdf.PageNo() + 1
	d.pdf.AddPage()

	pageW := d.effectivePageW()
	pageH := d.effectivePageH()
	contentW := d.contentWidth()
	centerY := pageH / 2.0

	eyebrow := "PART II  |  API DYNAMIC PROTECTION"
	mainTitle := apiPartDivider(scope)
	if NormalizeContentScope(scope) == ScopeAPI {
		eyebrow = "API DYNAMIC PROTECTION"
	}
	if !d.cjk {
		if NormalizeContentScope(scope) == ScopeAPI {
			mainTitle = "API Dynamic Protection"
		} else {
			mainTitle = "Part II: API Dynamic Protection"
		}
	}

	// 上方品牌强调线
	d.setFillRGB(colorNavy)
	d.pdf.Rect((pageW-48)/2, centerY-20, 48, 0.9, "F")

	// 小号英文引导标签
	d.pdf.SetXY(pdfMarginLeft, centerY-14)
	d.pdf.SetFontSize(9.5)
	d.setTextRGB(colorMutedText)
	d.pdf.CellFormat(contentW, 6, d.tr(eyebrow), "", 1, "C", false, 0, "")

	// 篇章主标题（显式经过 d.tr，杜绝 mojibake）
	d.pdf.SetXY(pdfMarginLeft, centerY-5)
	d.pdf.SetFontSize(22)
	d.setTextRGB(colorNavy)
	d.boldCellFormat(contentW, 14, d.tr(mainTitle), "", 1, "C", false)

	// 下方柔和细线
	d.setDrawRGB(colorBorder)
	d.pdf.SetLineWidth(0.3)
	d.pdf.Line((pageW-72)/2, centerY+14, (pageW+72)/2, centerY+14)

	d.pdf.SetFontSize(pdfBodyFontPt)
	d.setTextRGB(colorBodyText)

	// 后续 API 正文章节从下一页顶部整洁开始
	d.pdf.AddPage()
}

// pdfTrendRows PDF 专用趋势行构造（CJK 复用 trendRows，ASCII 降级输出纯 ASCII 省略行）。
func (d *pdfDoc) pdfTrendRows(points []Point, limit int) [][]string {
	if d.cjk {
		return trendRows(points, limit)
	}
	if len(points) == 0 {
		return nil
	}
	const format = "2006-01-02 15:04"
	rows := make([][]string, 0, len(points))
	for i, p := range points {
		if i >= limit {
			rows = append(rows, []string{fmt.Sprintf("... (%d points total)", len(points)), ""})
			break
		}
		rows = append(rows, []string{p.Time.Format(format), fmt.Sprint(p.Value)})
	}
	return rows
}

// bodyPages 正文章节（按固定顺序、遵循模板章节开关）。
func (d *pdfDoc) bodyPages(tpl *Template, data *ReportData, reportNo string, charts *MainCharts) error {
	d.pdf.AddPage()
	att := NewAttention(data)

	if tpl.Show(SectionPeriod) {
		d.secTitle("报告周期")
		if d.cjk {
			d.line(fmt.Sprintf("统计范围：%s 至 %s（UTC，左闭右开）；内容范围：%s",
				data.RangeStart.Format("2006-01-02 15:04"), data.RangeEnd.Format("2006-01-02 15:04"), ContentScopeName(data.ContentScope)))
		} else {
			d.line(fmt.Sprintf("Window: %s to %s (UTC, [start, end)); Scope: %s",
				data.RangeStart.Format("2006-01-02 15:04"), data.RangeEnd.Format("2006-01-02 15:04"), contentScopeASCII(data.ContentScope)))
		}
	}

	if tpl.Show(SectionScope) {
		d.secTitle("报告范围")
		if data.ScopeAll {
			d.line("本报告覆盖全部受保护应用。")
		} else {
			d.line(fmt.Sprintf("本报告覆盖 %d 个应用。", len(data.Applications)))
		}
		if len(data.Applications) > 0 {
			if data.API != nil {
				rows := make([][]string, 0, len(data.Applications)+1)
				for _, a := range data.Applications {
					rows = append(rows, []string{a.Code, a.Name, fmt.Sprint(a.APIEndpoints)})
				}
				if len(data.Applications) > 1 {
					rows = append(rows, []string{"合计", "", fmt.Sprint(totalAPIEndpoints(data.Applications))})
				}
				d.table([]string{"应用编码", "应用名称", "API 端点数"}, rows)
			} else {
				rows := make([][]string, 0, len(data.Applications))
				for _, a := range data.Applications {
					rows = append(rows, []string{a.Code, a.Name})
				}
				d.table([]string{"应用编码", "应用名称"}, rows)
			}
		}
	}

	if tpl.Show(SectionSummary) {
		d.secTitle("管理摘要")
		d.tableMarked([]string{"指标", "数值"}, [][]string{
			{"总请求数", fmt.Sprint(data.TotalRequests)},
			{"安全事件总数", fmt.Sprint(data.EventsTotal)},
			{"阻断事件", fmt.Sprint(data.EventsBlocked)},
			{"高危及以上事件", fmt.Sprint(data.HighSeverity)},
			{"CC拦截", fmt.Sprint(data.CCRejected)},
			{"风险等级", RiskLevelName(data.RiskLevel)},
		}, []bool{false, false, false, att.HighSeverity, att.CCNoBlock, att.RiskHigh})
	}

	if tpl.Show(SectionComparison) {
		d.secTitle("环比对比")
		rows := BuildComparisonRows(data)
		if len(rows) == 0 {
			d.line("无上一周期对照数据。")
		} else {
			tableRows := make([][]string, 0, len(rows))
			for _, r := range rows {
				tableRows = append(tableRows, []string{r.Name, r.Current, r.Previous, r.Delta})
			}
			d.tableMarked([]string{"指标", "本期", "上期", "变化"}, tableRows, comparisonMarks(rows))
		}
	}

	if tpl.Show(SectionTraffic) {
		d.secTitleForLineAndChart("请求流量", charts.Traffic)
		d.line(fmt.Sprintf("报告期内总请求数：%d", data.TotalRequests))
		if err := d.chart(charts.Traffic); err != nil {
			return err
		}
		rows := d.pdfTrendRows(data.RequestsTrend, 31)
		if len(rows) > 0 {
			d.table([]string{"时间", "请求数"}, rows)
		}
	}

	if tpl.Show(SectionEventsOverview) {
		d.secTitle("安全事件总览")
		d.tableMarked([]string{"指标", "数值"}, [][]string{
			{"事件总数", fmt.Sprint(data.EventsTotal)},
			{"阻断（BLOCK）", fmt.Sprint(data.EventsBlocked)},
			{"观察（OBSERVE）", fmt.Sprint(data.EventsObserved)},
			{"阻断率", fmt.Sprintf("%.1f%%", pct(data.EventsBlocked, data.EventsTotal))},
		}, []bool{false, false, false, att.BlockRateLow})
	}

	if tpl.Show(SectionRiskLevel) {
		d.secTitleForLineAndChart("风险等级", charts.Severity)
		d.warnLine(att.RiskHigh, "本期综合风险等级："+RiskLevelName(data.RiskLevel))
		if err := d.chart(charts.Severity); err != nil {
			return err
		}
		d.tableMarked([]string{"严重度", "事件数", "占比"}, kvRows(severityDisplayKVs(data.SeverityDist), data.EventsTotal), severityMarks(data.SeverityDist))
	}

	if tpl.Show(SectionAttackTypes) {
		d.secTitleForChart("攻击类型分布", charts.AttackTypes)
		if err := d.chart(charts.AttackTypes); err != nil {
			return err
		}
		var rows [][]string
		for _, kv := range data.AttackTypes {
			rows = append(rows, []string{AttackTypeName(kv.Key), fmt.Sprint(kv.Value),
				fmt.Sprintf("%.1f%%", pct(kv.Value, data.EventsTotal))})
		}
		d.tableOrEmpty("报告期内无攻击事件。", []string{"攻击类型", "事件数", "占比"}, rows)
	}

	if tpl.Show(SectionAttackTrend) {
		d.secTitleForChart("攻击趋势", charts.AttackTrend)
		if err := d.chart(charts.AttackTrend); err != nil {
			return err
		}
		d.tableOrEmpty("报告期内无攻击事件。", []string{"时间", "事件数"}, d.pdfTrendRows(data.AttackTrend, 62))
	}

	if tpl.Show(SectionAttackHours) {
		d.secTitleForChart("攻击时段分布", charts.AttackHours)
		if err := d.chart(charts.AttackHours); err != nil {
			return err
		}
		if name, n := peakHour(data.AttackHours); n > 0 {
			d.line(fmt.Sprintf("攻击高峰时段：%s:00-%s:59（%d 起）。", name, name, n))
		} else {
			d.line("报告期内无攻击事件。")
		}
	}

	if tpl.Show(SectionSourceIPs) {
		d.secTitleForChart("攻击源IP TOP10", charts.SourceIPs)
		if err := d.chart(charts.SourceIPs); err != nil {
			return err
		}
		var rows [][]string
		for _, kv := range data.TopSourceIPs {
			rows = append(rows, []string{kv.Key, fmt.Sprint(kv.Value)})
		}
		d.tableOrEmpty("报告期内无攻击源记录。", []string{"源IP", "事件数"}, rows)
	}

	if tpl.Show(SectionSourceGeo) {
		var geoChart *ChartImage
		if data.GeoEnabled && len(data.SourceGeo) > 0 {
			geoChart = charts.SourceGeo
		}
		d.secTitleForChart("攻击源地区 TOP10", geoChart)
		switch {
		case !data.GeoEnabled:
			d.line("GeoIP 数据未启用，无法统计地区分布（部署 geoip/country.mmdb 后可用）。")
		case len(data.SourceGeo) == 0:
			d.line("报告期内无攻击源记录。")
		default:
			if err := d.chart(charts.SourceGeo); err != nil {
				return err
			}
			d.table([]string{"地区", "事件数", "占比"}, kvRows(data.SourceGeo, data.EventsTotal))
		}
	}

	if tpl.Show(SectionApplications) {
		d.secTitleForChart("被攻击应用 TOP10", charts.AttackedApps)
		if err := d.chart(charts.AttackedApps); err != nil {
			return err
		}
		var rows [][]string
		for _, kv := range data.AttackedApps {
			rows = append(rows, []string{kv.Key, fmt.Sprint(kv.Value)})
		}
		d.tableOrEmpty("报告期内无被攻击应用记录。", []string{"应用", "事件数"}, rows)
	}

	if tpl.Show(SectionTargetPaths) {
		d.secTitleForChart("被攻击路径 TOP10", charts.TargetPaths)
		if err := d.chart(charts.TargetPaths); err != nil {
			return err
		}
		var rows [][]string
		for _, kv := range data.TargetPaths {
			rows = append(rows, []string{kv.Key, fmt.Sprint(kv.Value)})
		}
		d.tableOrEmptyW("报告期内无被攻击路径记录。", []string{"路径", "事件数"}, rows, []float64{155, 35})
	}

	if tpl.Show(SectionRuleHits) {
		d.secTitle("命中规则 TOP10")
		var rows [][]string
		for _, r := range data.TopRules {
			rows = append(rows, []string{fmt.Sprint(r.RuleID), RuleDisplayName(r.RuleID, r.RuleName), fmt.Sprint(r.Hits)})
		}
		d.tableOrEmptyW("报告期内无规则命中记录。", []string{"规则ID", "规则名称", "命中次数"}, rows, []float64{25, 130, 35})
	}

	if tpl.Show(SectionEventSamples) {
		d.secTitle("高危事件明细 TOP20")
		var rows [][]string
		var marks []bool
		for _, s := range data.EventSamples {
			rows = append(rows, []string{
				s.OccurredAt.Format("01-02 15:04"), s.ClientIP, s.AppName, s.Method, s.Path,
				AttackTypeName(s.AttackType), SeverityName(s.Severity), ActionName(s.Action),
			})
			marks = append(marks, severityAttention(s.Severity))
		}
		d.tableMarkedOrEmptyW("报告期内无安全事件。", []string{"时间", "源IP", "应用", "方法", "路径", "类型", "严重度", "动作"},
			rows, marks, []float64{24, 24, 22, 16, 53, 19, 16, 16})
	}

	if tpl.Show(SectionCCProtection) {
		d.secTitle("CC防护")
		d.tableMarked([]string{"指标", "数值"}, [][]string{
			{"阈值触发次数", fmt.Sprint(data.CCExceeded)},
			{"拦截请求数", fmt.Sprint(data.CCRejected)},
			{"临时封禁创建数", fmt.Sprint(data.CCTempBlocks)},
		}, []bool{false, att.CCNoBlock, false})
	}

	if tpl.Show(SectionIPLists) {
		d.secTitle("黑白名单")
		d.table([]string{"指标", "数值"}, [][]string{
			{"白名单命中（放行）", fmt.Sprint(data.IPAllowHits)},
			{"黑名单命中（阻断）", fmt.Sprint(data.IPDenyHits)},
		})
	}

	if tpl.Show(SectionDisposition) {
		d.secTitle("事件处置")
		var rows [][]string
		for _, kv := range data.Dispositions {
			rows = append(rows, []string{DispositionName(kv.Key), fmt.Sprint(kv.Value)})
		}
		d.tableOrEmpty("报告期内无事件处置记录。", []string{"处置状态", "事件数"}, rows)
	}

	if tpl.Show(SectionFalsePositive) {
		d.secTitle("误报和例外")
		d.table([]string{"指标", "数值"}, [][]string{
			{"确认误报事件", fmt.Sprint(data.FalsePositives)},
			{"新增例外策略", fmt.Sprint(data.ExceptionsCreated)},
		})
	}

	if tpl.Show(SectionUpstreamHealth) {
		d.secTitle("源站健康")
		var rows [][]string
		var marks []bool
		for _, u := range data.Upstreams {
			checked := "-"
			if u.CheckedAt != nil {
				checked = u.CheckedAt.Format("2006-01-02 15:04")
			}
			rows = append(rows, []string{u.Name, u.Address, UpstreamStatusName(u.Status), checked})
			marks = append(marks, upstreamAttention(u.Status))
		}
		d.tableMarkedOrEmpty("无源站健康数据。", []string{"源站", "地址", "状态", "最近检查"}, rows, marks)
	}

	if tpl.Show(SectionCertificates) {
		d.secTitle("证书状态")
		var rows [][]string
		var marks []bool
		for _, c := range data.Certificates {
			exp, days := "-", "-"
			if c.NotAfter != nil {
				exp = c.NotAfter.Format("2006-01-02")
				days = fmt.Sprint(c.DaysRemaining)
			}
			rows = append(rows, []string{c.Name, c.CommonName, CertStatusName(c.Status), exp, days})
			marks = append(marks, c.NotAfter != nil && certAttention(c.DaysRemaining))
		}
		d.tableMarkedOrEmpty("无证书数据。", []string{"证书", "通用名", "状态", "到期时间", "剩余天数"}, rows, marks)
	}

	if tpl.Show(SectionPublishTasks) {
		d.secTitle("策略发布")
		d.tableMarked([]string{"指标", "数值"}, [][]string{
			{"发布任务总数", fmt.Sprint(data.Publish.Total)},
			{"成功", fmt.Sprint(data.Publish.Success)},
			{"失败", fmt.Sprint(data.Publish.Failed)},
			{"进行中", fmt.Sprint(data.Publish.Running)},
		}, []bool{false, false, att.PublishFailed, false})
		var rows [][]string
		for _, p := range data.Publish.Recent {
			rows = append(rows, []string{p.RequestedAt.Format("2006-01-02 15:04"), PublishTaskTypeName(p.TaskType), PublishStatusName(p.Status), p.Summary})
		}
		if len(rows) > 0 {
			d.table([]string{"时间", "类型", "状态", "摘要"}, rows)
		}
	}

	if tpl.Show(SectionSystemHealth) {
		d.secTitle("系统运行")
		var rows [][]string
		var marks []bool
		for _, cp := range data.Components {
			rows = append(rows, []string{cp.Component, ComponentStatusName(cp.Status), cp.Message, cp.TakenAt.Format("2006-01-02 15:04")})
			marks = append(marks, componentAttention(cp.Status))
		}
		d.tableMarkedOrEmpty("无系统运行数据。", []string{"组件", "状态", "说明", "快照时间"}, rows, marks)
	}

	// 下篇：API 安全部分（WDSP 且 API 动态防护开启时输出，约占报告内容 40%）
	if showAPIPart(tpl, data) {
		if err := d.apiPartPages(tpl, data, charts); err != nil {
			return err
		}
	}

	if tpl.Show(SectionConclusions) {
		d.secTitle("结论和建议")
		if len(data.Conclusions) > 0 {
			d.subHeading("结论", "Conclusions")
			for _, s := range data.Conclusions {
				d.bulletLine(s)
			}
		}
		if showAPIPart(tpl, data) && len(data.API.Conclusions) > 0 {
			d.subHeading("API 安全结论", "API Security Conclusions")
			for _, s := range data.API.Conclusions {
				d.bulletLine(s)
			}
		}
		if len(data.Suggestions) > 0 {
			d.subHeading("建议", "Recommendations")
			for _, s := range data.Suggestions {
				d.bulletLine(s)
			}
		}
		if showAPIPart(tpl, data) && len(data.API.Suggestions) > 0 {
			d.subHeading("API 安全建议", "API Security Recommendations")
			for _, s := range data.API.Suggestions {
				d.bulletLine(s)
			}
		}
	}

	return nil
}

// apiPartPages 主报告 API 安全部分（资产/Shadow/风险/弱点/敏感，12 节）。
func (d *pdfDoc) apiPartPages(tpl *Template, data *ReportData, charts *MainCharts) error {
	api := data.API
	att := NewAPIAttention(api)
	ac := charts.API
	if ac == nil {
		ac = &CombinedAPICharts{}
	}

	// 独立篇章分隔页（垂直居中 + 上下装饰细线）
	d.partDividerPage(data.ContentScope)

	if tpl.Show(SectionAPIOverview) {
		d.secTitle("API 资产总览")
		if a := api.Asset; a != nil {
			d.tableMarked([]string{"指标", "数值"}, [][]string{
				{"端点总数", fmt.Sprint(a.TotalEndpoints)},
				{"报告期内新增", fmt.Sprint(a.NewEndpoints)},
				{"已确认端点", fmt.Sprint(a.Confirmed)},
				{"端点确认率", fmt.Sprintf("%.1f%%", confirmedRate(a.Confirmed, a.TotalEndpoints))},
				{"Shadow发现（未关闭）", fmt.Sprint(a.ShadowOpen)},
				{"僵尸端点", fmt.Sprint(a.Zombie)},
				{"已下线端点", fmt.Sprint(a.Deprecated)},
			}, []bool{false, false, false, false, att.ShadowOpen, att.Zombie, false})
			if err := d.chart(ac.AssetStatus); err != nil {
				return err
			}
			var dist [][]string
			for _, kv := range a.StatusDist {
				dist = append(dist, []string{AssetStatusName(kv.Key), fmt.Sprint(kv.Value),
					fmt.Sprintf("%.1f%%", pct(kv.Value, a.TotalEndpoints))})
			}
			d.tableOrEmpty("暂无API端点资产。", []string{"资产状态", "端点数", "占比"}, dist)
		} else {
			d.line("暂无API端点资产。")
		}
	}

	if tpl.Show(SectionAPIAssetList) && api.AssetList != nil {
		d.secTitle("API 资产清单（全量）")
		note := fmt.Sprintf("共 %d 条 API 资产", api.AssetListTotal)
		if api.AssetListTotal > int64(len(api.AssetList)) {
			note += fmt.Sprintf("（显示前 %d 条，按命中次数排序）", len(api.AssetList))
		}
		d.line(note + "。")
		var rows [][]string
		var marks []bool
		for _, it := range api.AssetList {
			purpose := it.Purpose
			if purpose == "" {
				purpose = "未分类"
			}
			rows = append(rows, []string{it.Method, it.Path, purpose, AssetStatusName(it.Status), it.FlagLabel(), fmt.Sprint(it.Hits)})
			marks = append(marks, it.IsShadow || it.IsZombie)
		}
		d.tableMarkedOrEmptyW("暂无API端点资产。", []string{"方法", "路径", "用途", "状态", "标记", "命中次数"},
			rows, marks, []float64{16, 78, 30, 22, 22, 22})
	}

	if tpl.Show(SectionAPINewEndpoints) {
		d.secTitle("新增 API 端点 TOP20")
		var rows [][]string
		if a := api.Asset; a != nil {
			for _, e := range a.NewList {
				rows = append(rows, []string{e.Method, e.Path, AssetStatusName(e.Status), fmt.Sprint(e.Hits), e.FirstSeen.Format("01-02 15:04")})
			}
		}
		d.tableOrEmptyW("报告期内无新增端点。", []string{"方法", "路径", "状态", "命中次数", "首次发现"}, rows, []float64{18, 82, 25, 25, 40})
	}

	if tpl.Show(SectionAPIShadow) {
		d.secTitle("Shadow API 清单")
		var rows [][]string
		if a := api.Asset; a != nil {
			for _, e := range a.ShadowList {
				rows = append(rows, []string{e.Method, e.Path, AssetStatusName(e.Status), fmt.Sprint(e.Hits), e.LastSeen.Format("01-02 15:04")})
			}
		}
		d.tableOrEmptyW("当前无未关闭的Shadow发现。", []string{"方法", "路径", "状态", "命中次数", "最近出现"}, rows, []float64{18, 82, 25, 25, 40})
	}

	if tpl.Show(SectionAPIRisk) {
		d.secTitle("API 风险发现")
		if r := api.Risk; r != nil {
			d.tableMarked([]string{"指标", "数值"}, [][]string{
				{"报告期内新增发现", fmt.Sprint(r.NewFindings)},
				{"报告期内关闭", fmt.Sprint(r.ClosedFindings)},
				{"当前未关闭", fmt.Sprint(r.OpenFindings)},
			}, []bool{false, false, att.OpenFindings})
		} else {
			d.line("报告期内无风险发现。")
		}
	}

	if tpl.Show(SectionAPIRiskDist) {
		var riskChart *ChartImage
		if api.Risk != nil {
			riskChart = ac.RiskType
		}
		d.secTitleForChart("发现类型与严重度分布", riskChart)
		if r := api.Risk; r != nil {
			if err := d.chart(ac.RiskType); err != nil {
				return err
			}
			d.tableOrEmpty("报告期内无新增发现。", []string{"发现类型", "数量", "占比"}, kvRows(findingTypeDisplayKVs(r.TypeDist), r.NewFindings))
			if err := d.chart(ac.RiskSev); err != nil {
				return err
			}
			d.tableMarkedOrEmpty("报告期内无新增发现。", []string{"严重度", "数量", "占比"}, kvRows(severityDisplayKVs(r.SeverityDist), r.NewFindings), severityMarks(r.SeverityDist))
		} else {
			d.line("报告期内无风险发现。")
		}
	}

	if tpl.Show(SectionAPIRiskTop) {
		d.secTitle("风险端点 TOP10")
		var rows [][]string
		if r := api.Risk; r != nil {
			for _, e := range r.TopEndpoints {
				rows = append(rows, []string{e.Method, e.Path, fmt.Sprint(e.Findings), fmt.Sprint(e.High)})
			}
		}
		d.tableOrEmptyW("报告期内无风险端点记录。", []string{"方法", "路径", "新增发现", "高危及以上"}, rows, []float64{18, 112, 30, 30})
	}

	if tpl.Show(SectionAPISubjects) {
		d.secTitle("风险主体 TOP10")
		var rows [][]string
		if r := api.Risk; r != nil {
			for _, s := range r.TopSubjects {
				rows = append(rows, []string{s.SubjectType, s.SubjectID, fmt.Sprint(s.Findings)})
			}
		}
		d.tableOrEmpty("报告期内无风险主体记录。", []string{"主体类型", "主体指纹", "新增发现"}, rows)
	}

	if tpl.Show(SectionAPIWeakness) {
		d.secTitle("API 弱点整改")
		if w := api.Weakness; w != nil {
			d.tableMarked([]string{"指标", "数值"}, [][]string{
				{"报告期内新派生弱点", fmt.Sprint(w.NewInRange)},
				{"报告期内完成整改", fmt.Sprint(w.FixedInRange)},
				{"超期未闭环", fmt.Sprint(w.OverdueOpen)},
				{"报告期内复测通过", fmt.Sprint(w.RetestPass)},
				{"报告期内复测失败", fmt.Sprint(w.RetestFail)},
			}, []bool{false, false, att.Overdue, false, att.RetestFail})
			if err := d.chart(ac.WeakStatus); err != nil {
				return err
			}
			var dist [][]string
			for _, kv := range w.StatusDist {
				dist = append(dist, []string{WeaknessStatusName(kv.Key), fmt.Sprint(kv.Value)})
			}
			d.tableOrEmpty("暂无API弱点记录。", []string{"状态", "数量"}, dist)
		} else {
			d.line("暂无API弱点记录。")
		}
	}

	if tpl.Show(SectionAPIWeakOverdue) {
		d.secTitle("超期未修清单")
		var rows [][]string
		var marks []bool
		if w := api.Weakness; w != nil {
			for _, item := range w.OverdueList {
				due := "-"
				if item.DueDate != nil {
					due = item.DueDate.Format("2006-01-02")
				}
				rows = append(rows, []string{item.Name, SeverityName(item.Severity), WeaknessStatusName(item.Status), orDash(item.Owner), due})
				marks = append(marks, severityAttention(item.Severity))
			}
		}
		d.tableMarkedOrEmptyW("当前无超期未修弱点。", []string{"弱点", "严重度", "状态", "负责人", "整改期限"}, rows, marks, []float64{70, 25, 30, 30, 35})
	}

	if tpl.Show(SectionAPISensitive) {
		d.secTitle("API 敏感数据")
		if s := api.Sensitive; s != nil {
			d.table([]string{"指标", "数值"}, [][]string{
				{"敏感字段总数", fmt.Sprint(s.TotalFields)},
				{"报告期内新识别", fmt.Sprint(s.NewInRange)},
			})
			if err := d.chart(ac.SensType); err != nil {
				return err
			}
			var dist [][]string
			for _, kv := range s.TypeDist {
				dist = append(dist, []string{SensitiveDataTypeName(kv.Key), fmt.Sprint(kv.Value),
					fmt.Sprintf("%.1f%%", pct(kv.Value, s.TotalFields))})
			}
			d.tableOrEmpty("暂无敏感数据字段。", []string{"数据类型", "字段数", "占比"}, dist)
			if err := d.chart(ac.SensTrend); err != nil {
				return err
			}
		} else {
			d.line("暂无敏感数据字段。")
		}
	}

	if tpl.Show(SectionAPISensitiveTop) {
		d.secTitle("涉敏端点 TOP10")
		var rows [][]string
		if s := api.Sensitive; s != nil {
			for _, e := range s.TopEndpoints {
				rows = append(rows, []string{e.Method, e.Path, fmt.Sprint(e.Fields), fmt.Sprint(e.Types)})
			}
		}
		d.tableOrEmptyW("暂无涉敏端点。", []string{"方法", "路径", "敏感字段数", "涉及类型数"}, rows, []float64{18, 112, 30, 30})
	}
	return nil
}

// tableOrEmpty 有数据画表格，无数据输出占位文案。
func (d *pdfDoc) tableOrEmpty(empty string, header []string, rows [][]string) {
	if len(rows) == 0 {
		d.line(empty)
		return
	}
	d.table(header, rows)
}

// tableMarkedOrEmpty tableOrEmpty 的标红变体（marks 命中行红色加粗）。
func (d *pdfDoc) tableMarkedOrEmpty(empty string, header []string, rows [][]string, marks []bool) {
	if len(rows) == 0 {
		d.line(empty)
		return
	}
	d.tableMarked(header, rows, marks)
}

// tableOrEmptyW 自定义列宽表格（无数据输出占位文案）。
func (d *pdfDoc) tableOrEmptyW(empty string, header []string, rows [][]string, widths []float64) {
	if len(rows) == 0 {
		d.line(empty)
		return
	}
	d.tableMarkedW(header, rows, nil, widths)
}

// tableMarkedOrEmptyW 自定义列宽 + 标红行表格（无数据输出占位文案）。
func (d *pdfDoc) tableMarkedOrEmptyW(empty string, header []string, rows [][]string, marks []bool, widths []float64) {
	if len(rows) == 0 {
		d.line(empty)
		return
	}
	d.tableMarkedW(header, rows, marks, widths)
}

// chartImageSizeMM 图表嵌入尺寸（900x420px 按版宽等比缩放，横向限高保持页面比例协调）。
func (d *pdfDoc) chartImageSizeMM() (float64, float64) {
	w := d.contentWidth()
	h := w * 420.0 / 900.0
	if h > pdfMaxChartH {
		h = pdfMaxChartH
		w = h * 900.0 / 420.0
	}
	return w, h
}

// chart 嵌入图表 PNG（居中放置并附柔和细边框；版面不足时先换页）。
func (d *pdfDoc) chart(img *ChartImage) error {
	if img == nil || len(img.PNG) == 0 {
		return nil
	}
	d.imgSeq++
	name := fmt.Sprintf("chart-%d", d.imgSeq)
	opt := gofpdf.ImageOptions{ImageType: "PNG"}
	info := d.pdf.RegisterImageOptionsReader(name, opt, bytes.NewReader(img.PNG))
	if info == nil {
		if err := d.pdf.Error(); err != nil {
			return fmt.Errorf("embed chart image: %w", err)
		}
		return fmt.Errorf("embed chart image: register failed")
	}
	chartW, chartH := d.chartImageSizeMM()
	trigger := d.effectiveBottomTrigger()
	if d.pdf.GetY()+chartH > trigger {
		d.pdf.AddPage()
	}
	lMargin, _, _, _ := d.pdf.GetMargins()
	x := lMargin + (d.contentWidth()-chartW)/2
	y := d.pdf.GetY()
	d.pdf.ImageOptions(name, x, y, chartW, chartH, false, opt, 0, "")

	// 柔和细灰外框，提升白底图表视觉边界感
	d.setDrawRGB(colorBorderLight)
	d.pdf.SetLineWidth(0.2)
	d.pdf.Rect(x, y, chartW, chartH, "D")
	d.setDrawRGB(colorBorder)

	nextY := y + chartH
	if nextY+4 <= trigger {
		nextY += 4
	}
	d.pdf.SetXY(lMargin, nextY)
	return nil
}

// trendRows 趋势点转表格行（限制行数防超长，PDF/DOCX 共用）。
func trendRows(points []Point, limit int) [][]string {
	if len(points) == 0 {
		return nil
	}
	format := "2006-01-02 15:04"
	rows := make([][]string, 0, len(points))
	for i, p := range points {
		if i >= limit {
			rows = append(rows, []string{fmt.Sprintf("……（共%d个时间点）", len(points)), ""})
			break
		}
		rows = append(rows, []string{p.Time.Format(format), fmt.Sprint(p.Value)})
	}
	return rows
}

// kvRows 计数对转表格行（含占比）。
func kvRows(kvs []KV, total int64) [][]string {
	var rows [][]string
	for _, kv := range kvs {
		rows = append(rows, []string{kv.Key, fmt.Sprint(kv.Value), fmt.Sprintf("%.1f%%", pct(kv.Value, total))})
	}
	return rows
}
