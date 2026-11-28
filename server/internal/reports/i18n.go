package reports

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/jiuzhang-waf/server/internal/wafrules"
)

// 报告展示文案中文化：采集层保持英文枚举词表（与数据库/网关一致），
// 展示层（HTML/PDF/Word 共用）经本文件映射为中文。词表与前端 utils 的
// *_META 标签保持一致，避免同一状态在界面与报告中两种叫法。

// ReportTypeName 报告类型中文名（封面用；API 域类型走 APIReportTypeName）。
func ReportTypeName(t string) string {
	switch t {
	case TypeDaily:
		return "日报"
	case TypeWeekly:
		return "周报"
	case TypeMonthly:
		return "月报"
	case TypeCustom:
		return "自定义"
	}
	if IsAPIReportType(t) {
		return APIReportTypeName(t)
	}
	return t
}

// SeverityName 事件严重度中文名（CRITICAL 严重 / HIGH 高危 / MEDIUM 中危 / LOW 低危 / INFO 提示）。
func SeverityName(sev string) string {
	switch sev {
	case "CRITICAL":
		return "严重"
	case "HIGH":
		return "高危"
	case "MEDIUM":
		return "中危"
	case "LOW":
		return "低危"
	case "INFO":
		return "提示"
	}
	return sev
}

// severityDisplayKVs 严重度分布展示副本（Key 中文化；标红判定仍用原始英文键）。
func severityDisplayKVs(kvs []KV) []KV {
	out := make([]KV, len(kvs))
	for i, kv := range kvs {
		out[i] = KV{Key: SeverityName(kv.Key), Value: kv.Value}
	}
	return out
}

// findingTypeDisplayKVs 发现类型分布展示副本（Key 中文化）。
func findingTypeDisplayKVs(kvs []KV) []KV {
	out := make([]KV, len(kvs))
	for i, kv := range kvs {
		out[i] = KV{Key: FindingTypeName(kv.Key), Value: kv.Value}
	}
	return out
}

// DispositionName 事件处置状态中文名（词表见 security_events.disposition_status）。
func DispositionName(s string) string {
	switch s {
	case "UNPROCESSED":
		return "未处置"
	case "ANALYZING":
		return "分析中"
	case "CONFIRMED_ATTACK":
		return "确认攻击"
	case "CONFIRMED_FALSE_POSITIVE":
		return "确认误报"
	case "IGNORED":
		return "已忽略"
	case "RESOLVED":
		return "已处置"
	}
	return s
}

// UpstreamStatusName 源站/组件健康状态中文名（DISABLED 为报告展示专用：未启用健康检查）。
func UpstreamStatusName(s string) string {
	switch s {
	case "UP":
		return "正常"
	case "DOWN":
		return "故障"
	case "DEGRADED":
		return "降级"
	case "DISABLED":
		return "未启用"
	case "UNKNOWN":
		return "未知"
	}
	return s
}

// ComponentStatusName 系统组件状态中文名（与源站同词表）。
func ComponentStatusName(s string) string {
	return UpstreamStatusName(s)
}

// CertStatusName 证书状态中文名。
func CertStatusName(s string) string {
	switch s {
	case "VALID":
		return "有效"
	case "EXPIRING":
		return "即将到期"
	case "EXPIRED":
		return "已过期"
	case "INVALID":
		return "无效"
	case "KEY_MISMATCH":
		return "密钥不匹配"
	}
	return s
}

// PublishTaskTypeName 发布任务类型中文名。
func PublishTaskTypeName(t string) string {
	switch t {
	case "PUBLISH":
		return "发布"
	case "ROLLBACK":
		return "回滚"
	}
	return t
}

// PublishStatusName 发布任务状态中文名。
func PublishStatusName(s string) string {
	switch s {
	case "PENDING":
		return "待执行"
	case "RUNNING":
		return "进行中"
	case "SUCCESS":
		return "成功"
	case "FAILED":
		return "失败"
	case "CANCELLED":
		return "已取消"
	}
	return s
}

// RiskLevelName 综合风险等级中文名（取值同严重度词表）。
func RiskLevelName(level string) string {
	return SeverityName(level)
}

// ContentScopeName 内容范围中文名。
func ContentScopeName(s string) string {
	switch NormalizeContentScope(s) {
	case ScopeWAF:
		return "Web 应用防护"
	case ScopeAPI:
		return "API 动态防护"
	default:
		return "Web 应用防护 + API 动态防护"
	}
}

// ActionName 事件动作中文名。
func ActionName(a string) string {
	switch a {
	case "BLOCK":
		return "阻断"
	case "OBSERVE":
		return "观察"
	}
	return a
}

// peakHour 攻击高峰时段（返回 "14" 时段与事件数；全 0 返回 "", 0）。
func peakHour(hours []KV) (string, int64) {
	peak := int64(-1)
	name := ""
	for _, kv := range hours {
		if kv.Value > peak {
			peak = kv.Value
			name = kv.Key
		}
	}
	if peak <= 0 {
		return "", 0
	}
	return name, peak
}

// peakHourText 攻击高峰时段展示文案（无事件返回空串）。
func peakHourText(hours []KV) string {
	name, n := peakHour(hours)
	if n <= 0 {
		return ""
	}
	return fmt.Sprintf("攻击高峰时段：%s:00-%s:59（%d 起）。", name, name, n)
}

// FindingTypeName API 运行时发现类型中文名（词表见 api_runtime_findings.finding_type，
// 支持精确词表、WAF_<规则号> 与检测域前缀兜底；未知值原样返回）。
func FindingTypeName(t string) string {
	upper := strings.ToUpper(strings.TrimSpace(t))
	switch upper {
	case "SHADOW":
		return "影子API"
	case "ZOMBIE":
		return "僵尸API"
	case "DEPRECATED":
		return "已下线API"
	case "BOLA":
		return "对象级越权"
	case "BFLA":
		return "功能级越权"
	case "BOLA_UNAUTHENTICATED_OBJECT_ACCESS":
		return "未认证对象越权访问"
	case "ADMISSION_UNCONFIRMED":
		return "未确认API准入命中"
	case "SCHEMA_DEVIATION":
		return "模型偏离"
	case "SENSITIVE_LEAK":
		return "敏感数据泄露"
	case "SENSITIVE_IN_QUERY":
		return "URL查询含敏感字段"
	case "SENSITIVE_VALUE_IN_QUERY":
		return "URL查询含敏感数据"
	case "SENSITIVE_FIELD":
		return "请求含敏感字段名"
	case "SENSITIVE_VALUE":
		return "请求含敏感数据值"
	case "SENSITIVE_RESPONSE_FIELD":
		return "响应含敏感字段名"
	case "SENSITIVE_RESPONSE_VALUE":
		return "响应包含敏感数据"
	case "MASS_ASSIGNMENT":
		return "批量赋值"
	case "BEHAVIOR_ANOMALY":
		return "行为异常"
	case "SHARED_DEVICE_ACCOUNTS":
		return "同设备多账号"
	case "SERVER_VERSION_DISCLOSURE":
		return "服务端版本信息泄露"
	case "SERVER_ERROR_DISCLOSURE":
		return "服务端错误详情泄露"
	case "WAF_DOWNSTREAM_INTERCEPT":
		return "WAF下游阻断"
	case "RESPONSE_MASK_FAILED":
		return "响应脱敏失败"
	case "FILE_BULK_DOWNLOAD":
		return "同身份文件批量下载"
	}
	if strings.HasPrefix(upper, "WAF_") {
		if id, err := strconv.Atoi(strings.TrimPrefix(upper, "WAF_")); err == nil && id > 0 {
			for _, c := range crsRuleCategories {
				if id >= c.min && id <= c.max {
					return fmt.Sprintf("WAF %s（%d）", c.name, id)
				}
			}
			return fmt.Sprintf("WAF 规则命中（%d）", id)
		}
		return "WAF安全检测"
	}
	prefixFallbacks := []struct {
		prefix string
		label  string
	}{
		{"RESPONSE_SCHEMA_", "响应模型偏离"},
		{"RESPONSE_", "响应安全异常"},
		{"REQUEST_", "请求安全异常"},
		{"SCHEMA_", "请求模型偏离"},
		{"PARSER_", "报文解析异常"},
		{"RATELIMIT_", "频率限速触发"},
		{"SENSITIVE_", "敏感数据风险"},
		{"SERVER_", "服务端信息泄露"},
		{"AUTHZ_", "授权安全异常"},
		{"AUTH_", "认证凭据异常"},
		{"CREDENTIAL_", "凭据安全风险"},
		{"BOLA_", "对象级越权风险"},
		{"BFLA_", "功能级越权风险"},
		{"FLOWGUARD_", "强流程防护异常"},
		{"FLOW_", "业务流程异常"},
		{"FILE_", "文件安全告警"},
		{"LLM_", "LLM安全告警"},
		{"MCPGUARD_", "MCP安全防护告警"},
		{"MCP_", "MCP工具安全告警"},
		{"GRPCGUARD_", "gRPC安全防护告警"},
		{"GRPC_", "gRPC协议异常"},
		{"GRAPHQL_", "GraphQL安全告警"},
		{"GQL_", "GraphQL安全告警"},
		{"MACHINEID_", "机器身份异常"},
		{"IDENTITY_", "身份信号异常"},
		{"RESOURCE_", "资源访问异常"},
		{"SCANNER_", "扫描器异常"},
		{"BEHAVIOR_", "异常行为检测"},
		{"WEBSHELL_", "WebShell通信风险"},
		{"MIRROR_", "镜像旁路观测"},
	}
	for _, p := range prefixFallbacks {
		if strings.HasPrefix(upper, p.prefix) {
			return p.label
		}
	}
	return t
}

// countryCodeNames ISO 3166-1 alpha-2 国家码 → 中文名（常见国家/地区；
// 未收录的合法国家码原样展示，空码为「未知地区」）。
var countryCodeNames = map[string]string{
	"CN": "中国", "HK": "中国香港", "TW": "中国台湾", "MO": "中国澳门",
	"US": "美国", "CA": "加拿大", "MX": "墨西哥", "BR": "巴西", "AR": "阿根廷",
	"CL": "智利", "CO": "哥伦比亚", "PE": "秘鲁",
	"GB": "英国", "DE": "德国", "FR": "法国", "NL": "荷兰", "BE": "比利时",
	"ES": "西班牙", "PT": "葡萄牙", "IT": "意大利", "CH": "瑞士", "AT": "奥地利",
	"SE": "瑞典", "NO": "挪威", "DK": "丹麦", "FI": "芬兰", "IE": "爱尔兰",
	"PL": "波兰", "UA": "乌克兰", "TR": "土耳其", "CZ": "捷克", "GR": "希腊",
	"RU": "俄罗斯", "KZ": "哈萨克斯坦", "UZ": "乌兹别克斯坦", "MN": "蒙古",
	"JP": "日本", "KR": "韩国", "KP": "朝鲜",
	"SG": "新加坡", "MY": "马来西亚", "TH": "泰国", "VN": "越南", "ID": "印度尼西亚",
	"PH": "菲律宾", "KH": "柬埔寨", "MM": "缅甸", "LA": "老挝",
	"IN": "印度", "PK": "巴基斯坦", "BD": "孟加拉国", "LK": "斯里兰卡", "NP": "尼泊尔",
	"IR": "伊朗", "IQ": "伊拉克", "SA": "沙特阿拉伯", "AE": "阿联酋", "IL": "以色列",
	"AU": "澳大利亚", "NZ": "新西兰",
	"ZA": "南非", "EG": "埃及", "NG": "尼日利亚", "KE": "肯尼亚",
}

// CountryCodeName 国家码中文名（空码「未知地区」，未收录原样返回码）。
func CountryCodeName(code string) string {
	if code == "" {
		return "未知地区"
	}
	if n, ok := countryCodeNames[code]; ok {
		return n
	}
	return code
}

// crsRuleCategories CRS 规则 ID 段 → 攻击类别中文名（CRS 4.x 规则集结构；
// 段内规则均为同一攻击类别，用于给英文规则名加中文类别前缀）。
var crsRuleCategories = []struct {
	min, max int
	name     string
}{
	{920000, 920999, "协议合规检查"},
	{921000, 921999, "HTTP请求走私"},
	{930000, 930999, "本地文件包含"},
	{931000, 931999, "远程文件包含"},
	{932000, 932999, "远程命令执行"},
	{933000, 933999, "PHP注入"},
	{934000, 934999, "命令注入"},
	{941000, 941999, "XSS跨站脚本"},
	{942000, 942999, "SQL注入"},
	{943000, 943999, "会话固定"},
	{944000, 944999, "Java攻击"},
	{949000, 949999, "异常评分拦截评估"},
}

// RuleDisplayName 规则展示名：优先映射为完整中文规则名（覆盖 OWASP CRS/插件/第三方/扩展规则包）；
// 自研中文规则名原样保留；未收录的 CRS 段英文名加中文类别前缀；无法归类时原样返回。
func RuleDisplayName(ruleID int, name string) string {
	if name == "" {
		return "-"
	}
	if localized := wafrules.LocalizeMatchMessage(ruleID, name); hasCJK(localized) {
		return localized
	}
	if hasCJK(name) {
		return name
	}
	for _, c := range crsRuleCategories {
		if ruleID >= c.min && ruleID <= c.max {
			return "【" + c.name + "】" + name
		}
	}
	return name
}

// hasCJK 判断字符串是否含 CJK 字符（用于识别已是中文的规则名）。
func hasCJK(s string) bool {
	for _, r := range s {
		if (r >= 0x2E80 && r <= 0x9FFF) || (r >= 0xF900 && r <= 0xFAFF) {
			return true
		}
	}
	return false
}

// ProtectionModeName 应用防护模式中文名。
func ProtectionModeName(m string) string {
	switch strings.ToUpper(strings.TrimSpace(m)) {
	case "BLOCK":
		return "正式阻断"
	case "OBSERVE":
		return "观察模式（不拦截）"
	case "BYPASS", "OFF":
		return "旁路/关闭"
	case "":
		return "-"
	default:
		return m
	}
}

// AlertStatusName 系统告警状态中文名。
func AlertStatusName(s string) string {
	switch strings.ToUpper(strings.TrimSpace(s)) {
	case "OPEN":
		return "未处理"
	case "ACKNOWLEDGED":
		return "已确认"
	case "RESOLVED":
		return "已解决"
	case "IGNORED":
		return "已忽略"
	default:
		return s
	}
}

// BackupTypeName 备份类型中文名。
func BackupTypeName(t string) string {
	switch strings.ToUpper(strings.TrimSpace(t)) {
	case "FULL":
		return "全量备份"
	case "CONFIG_ONLY":
		return "配置备份"
	case "DATABASE_ONLY":
		return "数据库备份"
	case "CERTIFICATE_ONLY":
		return "证书备份"
	default:
		return t
	}
}

// DirectionName API 敏感字段方向中文名。
func DirectionName(dir string) string {
	switch strings.ToUpper(strings.TrimSpace(dir)) {
	case "REQUEST":
		return "请求入参"
	case "RESPONSE":
		return "响应出参"
	default:
		return dir
	}
}

// WeaknessCategoryName API 弱点分类中文名。
func WeaknessCategoryName(cat string) string {
	switch strings.ToUpper(strings.TrimSpace(cat)) {
	case "AUTHN":
		return "身份认证"
	case "AUTHZ":
		return "越权与业务滥用"
	case "LIFECYCLE":
		return "生命周期治理"
	case "SENSITIVE":
		return "敏感数据安全"
	case "SCHEMA":
		return "接口规范治理"
	default:
		return cat
	}
}

// ExecAttackTypeName 面向领导决策专报的攻击类型业务通俗译名（图表与表格共用）。
func ExecAttackTypeName(t string) string {
	return LookupWebRemediation(t).ExecBizName
}
