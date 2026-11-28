package reports

import "strings"

// 报告受众视角（audience）：独立于时间周期（DAILY/WEEKLY/MONTHLY/CUSTOM）与内容范围（WAF/API/WAF_API）。
// 空串为历史任务兼容值，归一化为 AudienceComprehensive（保留现有 38 章节全量报告）。
const (
	AudienceComprehensive = "COMPREHENSIVE" // 综合完整版（历史兼容默认，全量 38 章节）
	AudienceDev           = "DEV"           // 客户研发整改版（风险接口/触发参数/CVE/API弱点与敏感字段/代码级修复方案）
	AudienceOps           = "OPS"           // 安全运维运营版（运行健康/源站时延/告警/证书/发布/备份/规则调优/全栈访问控制）
	AudienceExec          = "EXEC"          // 领导决策专报（国企/政企管理层视角：一页纸总览/红绿灯评分/业务红黑榜/合规对标/督办清单）
)

// 行业属性（industry_profile）：控制合规对标标准、业务风险叙事口径、流转标注与评分敏感度。
// 空串为历史任务兼容值，归一化为 IndustryGeneral。
const (
	IndustryGeneral        = "GENERAL"         // 通用国企/政企
	IndustryFinance        = "FINANCE"         // 金融行业（银行/证券/保险/基金）
	IndustryEnergy         = "ENERGY"          // 能源电力（电网/石油石化/发电/能源）
	IndustryPublicSecurity = "PUBLIC_SECURITY" // 公安政务（公安网信/政务云/一网通办）
	IndustryDefense        = "DEFENSE"         // 军工国防（军工集团/科研院所/涉密配套）
)

// validAudience 校验报告视角（空串允许作为兼容值）。
func validAudience(s string) bool {
	switch s {
	case "", AudienceComprehensive, AudienceDev, AudienceOps, AudienceExec:
		return true
	}
	return false
}

// NormalizeAudience 归一化报告视角（空串或未知值 → COMPREHENSIVE）。
func NormalizeAudience(s string) string {
	switch strings.ToUpper(strings.TrimSpace(s)) {
	case AudienceDev:
		return AudienceDev
	case AudienceOps:
		return AudienceOps
	case AudienceExec:
		return AudienceExec
	default:
		return AudienceComprehensive
	}
}

// validIndustryProfile 校验行业属性（空串允许作为兼容值）。
func validIndustryProfile(s string) bool {
	switch s {
	case "", IndustryGeneral, IndustryFinance, IndustryEnergy, IndustryPublicSecurity, IndustryDefense:
		return true
	}
	return false
}

// NormalizeIndustryProfile 归一化行业属性（空串或未知值 → GENERAL）。
func NormalizeIndustryProfile(s string) string {
	switch strings.ToUpper(strings.TrimSpace(s)) {
	case IndustryFinance:
		return IndustryFinance
	case IndustryEnergy:
		return IndustryEnergy
	case IndustryPublicSecurity:
		return IndustryPublicSecurity
	case IndustryDefense:
		return IndustryDefense
	default:
		return IndustryGeneral
	}
}

// AudienceName 返回报告受众视角中文名称。
func AudienceName(a string) string {
	switch NormalizeAudience(a) {
	case AudienceDev:
		return "客户研发整改版"
	case AudienceOps:
		return "安全运维运营版"
	case AudienceExec:
		return "领导决策专报"
	default:
		return "综合完整版"
	}
}

// AudienceCoverTitle 返回封面主标题后缀（与产品名拼接）。
func AudienceCoverTitle(a string) string {
	switch NormalizeAudience(a) {
	case AudienceDev:
		return "应用与接口安全整改报告"
	case AudienceOps:
		return "安全运维运营报告"
	case AudienceExec:
		return "网络安全态势决策专报"
	default:
		return "安全报告"
	}
}

// AudienceSubtitle 返回封面受众说明副标题。
func AudienceSubtitle(a string) string {
	switch NormalizeAudience(a) {
	case AudienceDev:
		return "面向应用研发团队 · 风险定位、源码修复指南与整改闭环"
	case AudienceOps:
		return "面向安全运维团队 · 平台保障、攻防处置与策略调优"
	case AudienceExec:
		return "面向管理决策层 · 态势研判、责任落实与合规底线核查"
	default:
		return "全量综合版 · Web 应用防护与 API 动态防护全维分析"
	}
}

// IndustryComplianceDomain 行业定制的单个合规核查维度元信息。
type IndustryComplianceDomain struct {
	DomainName string // 合规领域名称
	Standard   string // 对标法规/标准名称
}

// IndustrySpec 行业属性完整定义（确定性只读元数据）。
type IndustrySpec struct {
	Code                   string
	Name                   string
	BadgeLabel             string
	RegulatoryBasis        string
	ExecClassificationNote string
	ExecMissionFrame       string
	ComplianceDomains      [4]IndustryComplianceDomain
	DevIndustryRedlines    []string
	OpsIndustryFocus       []string
	ObserveModeStrict      bool // 对观察模式零容忍/加严评分（金融/公安/军工）
	SensitiveStrict        bool // 对敏感数据裸奔/越权加严评分（金融/公安/军工）
	AvailabilityStrict     bool // 对源站/证书连续性加严评分（金融/能源）
}

var industrySpecs = map[string]IndustrySpec{
	IndustryGeneral: {
		Code:                   IndustryGeneral,
		Name:                   "通用国企/政企",
		BadgeLabel:             "政企/国企通用",
		RegulatoryBasis:        "网络安全等级保护 2.0、关键信息基础设施安全保护条例、数据安全法、国资委网信隐患动态清零要求",
		ExecClassificationNote: "内部资料 · 供管理决策参阅",
		ExecMissionFrame:       "护航核心业务系统平稳运行，守牢边界防护与数据安全底线",
		ComplianceDomains: [4]IndustryComplianceDomain{
			{DomainName: "边界防护与入侵防范", Standard: "网络安全等级保护 2.0（安全区域边界）"},
			{DomainName: "业务连续与运行保障", Standard: "关基安全保护条例（可用性与灾备保障）"},
			{DomainName: "数据防泄露与接口治理", Standard: "数据安全法 / 个人信息保护法"},
			{DomainName: "隐患排查与动态清零", Standard: "国资委及上级主管单位网信考核要求"},
		},
		DevIndustryRedlines: []string{
			"严禁将未经过身份认证或未做对象归属校验的敏感业务接口暴露至互联网或跨部门网络。",
			"所有对外表单与 API 入参须执行服务端强校验与参数化查询，不得仅依赖前端校验或边界 WAF 虚拟补丁。",
			"涉及身份证号、手机号、银行卡号及口令凭据的接口须遵循数据最小化与出参脱敏原则，严禁通过 URL 查询串传输。",
		},
		OpsIndustryFocus: []string{
			"持续核查核心业务系统防护模式，原则上互联网暴露系统应尽快由「观察模式」切换为「阻断模式」。",
			"建立证书 30 天到期预警、定期灾备验证与离线规则包同步核查机制，确保边界设备零单点故障。",
		},
	},
	IndustryFinance: {
		Code:                   IndustryFinance,
		Name:                   "金融行业",
		BadgeLabel:             "金融行业（银行/证券/保险）",
		RegulatoryBasis:        "JR/T 0071《金融行业网络安全等级保护实施指引》、JR/T 0197《金融数据安全分级指南》、国家金融监管总局业务连续性与个人金融信息保护规范",
		ExecClassificationNote: "内部管控资料 · 仅供金融信息安全管理决策参阅",
		ExecMissionFrame:       "严守账户资金与个人金融信息保护红线，保障金融交易系统高可用平稳运行",
		ComplianceDomains: [4]IndustryComplianceDomain{
			{DomainName: "金融边界防护与入侵阻断", Standard: "JR/T 0071 金融行业网络安全等级保护"},
			{DomainName: "交易连续性与证书灾备", Standard: "金融行业信息科技风险与业务连续性监管指引"},
			{DomainName: "金融敏感数据与越权防控", Standard: "JR/T 0197 金融数据分级 / 个人金融信息保护规范"},
			{DomainName: "监管隐患闭环与审计留痕", Standard: "人民银行 / 金融监管总局网络安全自查与整改闭环要求"},
		},
		DevIndustryRedlines: []string{
			"资金、账户、订单及客户资料查询接口须强制实施对象级权限校验（防 BOLA 越权）与交易幂等/防重放机制。",
			"严禁在 URL、Cookie 或非脱敏响应中暴露银行卡号、身份证号、手机号及交易令牌，须符合 JR/T 0197 分级脱敏要求。",
			"核心交易接口发现高危注入、反序列化或越权缺陷须列为 P0 级紧急变更，严禁带病上线。",
		},
		OpsIndustryFocus: []string{
			"重点保障清算、开闭市及业务高峰时段的源站时延与网关稳定性，严控重要业务窗口期的策略变更与发布校验。",
			"面向公网的金融门户、网银及移动 API 须全面启用阻断模式与抗自动化/CC 策略，证书须提前 30 天以上完成续期演练。",
		},
		ObserveModeStrict:  true,
		SensitiveStrict:    true,
		AvailabilityStrict: true,
	},
	IndustryEnergy: {
		Code:                   IndustryEnergy,
		Name:                   "能源电力",
		BadgeLabel:             "能源电力（电网/石化/能源）",
		RegulatoryBasis:        "国家能源局《电力行业网络安全管理办法》、电力监控系统安全防护规定、关键信息基础设施安全保护条例、等保 2.0",
		ExecClassificationNote: "内部资料 · 能源网络安全管理决策专报",
		ExecMissionFrame:       "筑牢互联网大区与业务门户防线，严防外部威胁向生产控制区横向渗透，保障能源保供稳产",
		ComplianceDomains: [4]IndustryComplianceDomain{
			{DomainName: "互联网大区边界纵深防御", Standard: "电力/能源行业网络安全管理办法与等保 2.0"},
			{DomainName: "关基保供与 7×24 连续运行", Standard: "关键信息基础设施安全保护条例（可用性红线）"},
			{DomainName: "调度/营销接口与数据管控", Standard: "数据安全法 / 能源重要业务接口纳管规范"},
			{DomainName: "重点隐患限期治理闭环", Standard: "能源行业网络安全监督检查与重保考核要求"},
		},
		DevIndustryRedlines: []string{
			"面向互联网的营销、供应链、调度协同与移动巡检接口须彻底消除远程代码执行（RCE）、命令注入与文件上传漏洞，严防边界失陷引发横向渗透。",
			"及时清理历史遗留与测试接口（僵尸/影子 API），严禁在接口报错中泄露内部拓扑、主机路径或框架版本号。",
			"涉及用户用能、计量及供应链结算的敏感接口须落实强认证与细粒度授权校验。",
		},
		OpsIndustryFocus: []string{
			"严密监控源站健康状态与响应时延，确保迎峰度夏/度冬及重要保电、保供时期网关与业务零中断。",
			"强化对扫描器探测、RCE 及高频 CC 冲击的主动封禁策略，定期核验系统全量备份与离线规则包版本一致性。",
		},
		AvailabilityStrict: true,
	},
	IndustryPublicSecurity: {
		Code:                   IndustryPublicSecurity,
		Name:                   "公安政务",
		BadgeLabel:             "公安政务（公安/政务服务）",
		RegulatoryBasis:        "公安部网络安全等级保护 2.0（三级/四级核心要求）、政务数据安全管理与公民个人信息保护规范、重大安保（重保）零事故要求",
		ExecClassificationNote: "内部工作资料 · 供公安/政务网信领导决策参阅",
		ExecMissionFrame:       "守牢重大安保与政务门户防篡改底线，严防公民个人信息批量拖库与接口越权泄露",
		ComplianceDomains: [4]IndustryComplianceDomain{
			{DomainName: "门户防篡改与高危攻击阻断", Standard: "公安部网络安全等级保护 2.0（安全区域边界）"},
			{DomainName: "重保值守与政务平稳运行", Standard: "政务服务连续性与重大安保保障规范"},
			{DomainName: "公民个人信息与接口防拖库", Standard: "个人信息保护法 / 政务数据共享安全规范"},
			{DomainName: "风险隐患动态清零与追责", Standard: "公安/政务网信办通报整改与闭环考核机制"},
		},
		DevIndustryRedlines: []string{
			"涉及公民身份证号、手机号、户籍/业务档案的查询接口须严格校验操作员身份与数据归属范围，防范批量遍历与越权拖库。",
			"门户网站与办事大厅须彻底修复 XSS、文件上传与 SQL 注入隐患，杜绝网页篡改与挂马事件。",
			"所有政务对外接口须纳入统一资产目录登记，严禁存在未登记的影子测试接口或已下线仍可调用的僵尸接口。",
		},
		OpsIndustryFocus: []string{
			"重大安保与专项演练期间应确保全部对外站点处于「阻断模式」，对高危攻击源 IP 与异常遍历主体实施快速封堵。",
			"压实高危安全事件与系统告警的日清日结机制，降低未处置事件积压率，保障完整审计留痕可随时迎检。",
		},
		ObserveModeStrict: true,
		SensitiveStrict:   true,
	},
	IndustryDefense: {
		Code:                   IndustryDefense,
		Name:                   "军工国防",
		BadgeLabel:             "军工国防（军工集团/科研院所）",
		RegulatoryBasis:        "国防科工局网络安全与保密管理规范、军工非密/外网业务边界防护要求、供应链软件漏洞清零与自主可控运维标准",
		ExecClassificationNote: "内部资料 · 严禁外传 · 请按单位保密管理规定流转",
		ExecMissionFrame:       "严防外部高级持续性渗透与远程控制，守牢科研数据防失泄密与暴露面收敛底线",
		ComplianceDomains: [4]IndustryComplianceDomain{
			{DomainName: "外网边界严控与防渗透阻断", Standard: "国防科工局网络安全边界防护与等保 2.0"},
			{DomainName: "自主可控运行与离线灾备", Standard: "军工信息系统高可靠运行与灾备管理规范"},
			{DomainName: "科研敏数与暴露面收敛治理", Standard: "军工数据安全与接口资产全纳管保密要求"},
			{DomainName: "高危漏洞与隐患刚性清零", Standard: "国防科工网络安全检查与限期清零要求"},
		},
		DevIndustryRedlines: []string{
			"对 RCE、WebShell、反序列化、命令注入、SSRF 及路径穿越等可导致主机控制权失陷的缺陷须执行最高级别刚性清零。",
			"严禁任何对外接口未经强认证返回科研项目、人员、组织或凭据信息；全面清理未登记影子接口与历史下线接口。",
			"及时跟踪并升级存在高危 CVE/CNNVD 漏洞的开源框架与中间件组件，消除供应链安全短板。",
		},
		OpsIndustryFocus: []string{
			"严格遵循纯离线规则包验签更新与灾备校验流程，确保防护策略、规则特征库及证书处于受控最新状态。",
			"严禁对外暴露系统长期滞留「观察模式」；对境外/异常扫描源与高频探测 IP 实施严密阻断与溯源留痕。",
		},
		ObserveModeStrict: true,
		SensitiveStrict:   true,
	},
}

// GetIndustrySpec 返回行业属性规格（空或未知值回退 GENERAL）。
func GetIndustrySpec(code string) IndustrySpec {
	if spec, ok := industrySpecs[NormalizeIndustryProfile(code)]; ok {
		return spec
	}
	return industrySpecs[IndustryGeneral]
}

// IndustryProfileName 返回行业属性中文名。
func IndustryProfileName(code string) string {
	return GetIndustrySpec(code).Name
}
