package reports

import (
	"strings"
	"unicode"
)

// 确定性安全风险知识库：
//   1) 面向客户研发（DEV）：提供攻击原理与危害、代码级修复方案、自测验证要点与基准优先级；
//   2) 面向国企/政企领导（EXEC）：提供去技术黑话的业务通俗译名与业务后果说明；
//   3) 全部为内置确定性映射，不依赖外部网络或 AI，离线可复现。

// RemediationGuide 单类安全风险（Web 攻击或 API 弱点/发现）的结构化说明与修复指南。
type RemediationGuide struct {
	ExecBizName     string // 面向领导层的业务通俗译名
	ExecBizImpact   string // 面向领导层的业务影响说明
	RiskPrinciple   string // 面向研发的详细风险说明（原理与危害）
	FixGuide        string // 面向研发的代码/架构级修复方案
	VerifyGuide     string // 面向研发的自测与复测验证要点
	DefaultPriority string // P0 / P1 / P2
}

var webAttackRemediations = map[string]RemediationGuide{
	"SQL_INJECTION": {
		ExecBizName:     "数据库非法窃取与篡改企图",
		ExecBizImpact:   "可能导致核心业务数据库泄露、数据被恶意篡改或删除。",
		RiskPrinciple:   "接口未对用户输入做参数化绑定，攻击者可拼接 SQL 语法改变查询逻辑，造成全库拖库、越权登录甚至通过数据库扩展执行系统命令。",
		FixGuide:        "1) 全面改用预编译参数化查询（PreparedStatement / ORM 绑定参数），杜绝字符串拼接 SQL；2) 排序字段、表名等无法参数化的动态标识必须使用严格白名单枚举；3) 遵循数据库账号最小权限原则，禁用高危存储过程与写文件权限。",
		VerifyGuide:     "对触发参数构造单引号、布尔条件及注释符（如 `' OR '1'='1`、`1; --`），确认服务端返回参数校验错误或安全空结果，且 SQL 执行计划不随输入结构改变。",
		DefaultPriority: "P0",
	},
	"NOSQL_INJECTION": {
		ExecBizName:     "非关系型数据库注入企图",
		ExecBizImpact:   "可能导致文档/缓存数据库中的业务记录被绕过鉴权批量读取。",
		RiskPrinciple:   "应用直接将客户端 JSON 对象或查询操作符（如 `$ne`、`$gt`、`$where`）传入 NoSQL 查询条件，导致认证绕过或全集合数据泄露。",
		FixGuide:        "1) 服务端强制校验入参为标量基础类型（string/int），拒绝嵌套操作符对象；2) 禁用 `$where` 等服务端脚本执行特性；3) 使用 Schema 强类型 DTO 反序列化后再构造查询。",
		VerifyGuide:     "向目标参数提交包含 `$ne`/`$regex` 对象的 JSON 请求体或数组参数，确认接口直接返回 400 类型校验错误。",
		DefaultPriority: "P0",
	},
	"LDAP_INJECTION": {
		ExecBizName:     "目录服务认证绕过企图",
		ExecBizImpact:   "可能导致统一身份目录账号被绕过登录或组织架构信息外泄。",
		RiskPrinciple:   "登录或人员检索接口将用户输入直接拼入 LDAP 过滤表达式，攻击者可利用 `*`、`(`、`)` 等元字符绕过认证或遍历目录树。",
		FixGuide:        "使用语言标准 LDAP 转义函数对 DN 与 Filter 参数分别转义（转义 `* ( ) \\ NUL`），并对账号名执行严格字符白名单校验。",
		VerifyGuide:     "在登录或检索参数中输入 `*)(uid=*))(|(uid=*`，确认返回认证失败且无额外目录条目返回。",
		DefaultPriority: "P0",
	},
	"XSS": {
		ExecBizName:     "网页篡改与用户会话劫持企图",
		ExecBizImpact:   "可能导致门户页面挂马、用户登录态被窃取或冒充内部人员操作业务。",
		RiskPrinciple:   "用户输入未经按输出上下文转义即回显到 HTML/JS/DOM 中，攻击者可注入恶意脚本在受害者浏览器内窃取凭据、篡改页面或伪造业务提交。",
		FixGuide:        "1) 按输出位置实施上下文编码（HTML 实体编码、JS/URL 编码），启用前端框架默认自动转义并严禁对不可信数据使用 `innerHTML`/`v-html`/`dangerouslySetInnerHTML`；2) 富文本场景使用白名单消毒库（如 DOMPurify/OWASP Java HTML Sanitizer）；3) 配置 `Content-Security-Policy` 响应头并为会话 Cookie 设置 `HttpOnly`。",
		VerifyGuide:     "提交含 `<script>`、`onerror=`、`javascript:` 的测试串，检查响应源码已被安全转义且浏览器控制台不触发脚本执行。",
		DefaultPriority: "P1",
	},
	"COMMAND_INJECTION": {
		ExecBizName:     "服务器系统命令非法执行企图",
		ExecBizImpact:   "可能导致业务服务器被直接接管，并成为向内网横向渗透的跳板。",
		RiskPrinciple:   "接口将外部参数拼接至操作系统命令行（如 `sh -c`、`cmd /c`、`Runtime.exec`、`os.system`），攻击者可通过 `;`、`|`、`$()` 等元字符执行任意系统命令。",
		FixGuide:        "1) 优先改用语言原生库替代外部命令调用；2) 确需调用系统程序时，禁止经过 Shell 解析，必须使用参数数组形式（如 `exec.Command(bin, arg1, arg2)` / `ProcessBuilder`）；3) 对所有外部入参执行严格白名单正则校验（仅允许字母/数字/指定符号）。",
		VerifyGuide:     "向触发参数提交含 `;id`、`|whoami`、`` `id` `` 的请求，确认返回 400 校验错误且主机侧无子进程派生。",
		DefaultPriority: "P0",
	},
	"RCE": {
		ExecBizName:     "服务器远程接管企图（远程代码执行）",
		ExecBizImpact:   "极高风险，一旦被利用将导致应用服务器完全沦陷与核心数据失窃。",
		RiskPrinciple:   "应用存在表达式注入（OGNL/SpEL/EL）、危险动态求值（`eval`/`exec`）或已知组件高危漏洞，攻击者可远程在服务端执行任意代码。",
		FixGuide:        "1) 立即排查并升级命中的框架/中间件至官方安全版本（对照下方 CVE/CNNVD 编号）；2) 禁止将外部输入直接传入表达式引擎、脚本引擎或动态代码执行函数；3) 严格收窄应用运行账号系统权限与容器出网能力。",
		VerifyGuide:     "使用对应漏洞无害验证载荷（或升级后版本核验）进行回归测试，确认漏洞触发路径已关闭且表达式不再被解析执行。",
		DefaultPriority: "P0",
	},
	"REMOTE_CODE_EXECUTION": {
		ExecBizName:     "服务器远程接管企图（远程代码执行）",
		ExecBizImpact:   "极高风险，一旦被利用将导致应用服务器完全沦陷与核心数据失窃。",
		RiskPrinciple:   "应用存在表达式注入、危险动态求值或组件远程代码执行漏洞，攻击者可直接获取服务端执行权限。",
		FixGuide:        "1) 升级受影响框架/组件至已修复版本；2) 禁用危险动态执行与不安全表达式解析；3) 收敛运行账户权限并加固沙箱隔离。",
		VerifyGuide:     "核对依赖版本清单并复测原触发接口，确认恶意表达式仅作为普通文本处理或被直接拒绝。",
		DefaultPriority: "P0",
	},
	"PATH_TRAVERSAL": {
		ExecBizName:     "服务器敏感文件窃取企图",
		ExecBizImpact:   "可能导致系统配置文件、数据库密钥或应用源码被非法下载。",
		RiskPrinciple:   "文件下载/预览接口直接拼接用户传入的文件名或路径，未阻断 `../` 相对路径穿越，导致可读取根目录外任意系统文件。",
		FixGuide:        "1) 禁止客户端直接传物理路径，改用业务文件 ID 查库映射真实路径；2) 若必须接收文件名，仅取 `filepath.Base` 并校验白名单字符集；3) 解析规范绝对路径（`Realpath`/`filepath.EvalSymlinks`）后，强制断言其以授权根目录前缀开头。",
		VerifyGuide:     "提交 `../../etc/passwd`、`..%2f..%2f` 及符号链接测试请求，确认接口统一返回 400/403 且不泄露真实磁盘路径。",
		DefaultPriority: "P0",
	},
	"LFI": {
		ExecBizName:     "本地敏感文件非法读取/包含企图",
		ExecBizImpact:   "可能导致配置文件、密钥泄露，甚至结合日志/上传文件升级为远程代码执行。",
		RiskPrinciple:   "应用将外部参数传入文件读取或动态包含函数（如 PHP `include`/`require`），攻击者可读取本地敏感文件或执行恶意脚本。",
		FixGuide:        "1) 禁止使用用户输入动态构造 `include`/`require` 或模板文件路径，改用固定枚举映射表（`switch/map`）；2) 规范化路径并限制在独立非敏感目录内。",
		VerifyGuide:     "传入相对路径穿越或伪协议（如 `php://filter`、`file://`），确认全部被拦截并返回参数非法。",
		DefaultPriority: "P0",
	},
	"LOCAL_FILE_INCLUSION": {
		ExecBizName:     "本地敏感文件非法读取/包含企图",
		ExecBizImpact:   "可能导致敏感配置泄露或演变为远程代码执行。",
		RiskPrinciple:   "服务端动态包含或读取受用户输入控制的本地文件路径，缺乏目录边界与白名单校验。",
		FixGuide:        "使用固定白名单映射表替代动态文件包含；确需读取文件时校验规范化路径前缀并禁用危险流协议。",
		VerifyGuide:     "构造 `../` 与流协议输入复测，验证返回 400/403 且无文件内容泄露。",
		DefaultPriority: "P0",
	},
	"RFI": {
		ExecBizName:     "远程恶意脚本加载企图",
		ExecBizImpact:   "可能导致服务器加载执行外部恶意代码，造成系统被远程控制。",
		RiskPrinciple:   "应用允许文件包含函数加载外部 URL 资源（如 PHP 开启 `allow_url_include`），攻击者可托管恶意脚本触发远程执行。",
		FixGuide:        "1) 在运行环境强制关闭远程文件包含开关（如 `allow_url_include=Off`）；2) 代码层面严禁将外部 URL 作为模板或脚本包含来源，仅使用本地白名单映射。",
		VerifyGuide:     "尝试传入 `http://` 或 `https://` 远程地址至目标参数，验证直接被拒且无对外回连请求。",
		DefaultPriority: "P0",
	},
	"REMOTE_FILE_INCLUSION": {
		ExecBizName:     "远程恶意脚本加载企图",
		ExecBizImpact:   "可能导致服务器加载执行外部恶意代码，引发系统失陷。",
		RiskPrinciple:   "服务端文件包含点未限制远程协议，攻击者可引入外部恶意脚本执行。",
		FixGuide:        "关闭运行环境远程包含能力，并对所有文件加载入口使用静态白名单映射。",
		VerifyGuide:     "提交远程 URL 参数验证接口拒绝执行且出口网络无外部回连。",
		DefaultPriority: "P0",
	},
	"PHP_INJECTION": {
		ExecBizName:     "PHP 应用代码注入企图",
		ExecBizImpact:   "可能导致 PHP 业务站点被植入后门或窃取业务数据。",
		RiskPrinciple:   "PHP 接口使用危险动态函数（`eval`/`assert`/`preg_replace /e`/`unserialize`）或伪协议处理用户输入，存在代码执行风险。",
		FixGuide:        "1) 清除危险动态执行函数，在 `php.ini` 禁用 `exec`/`system`/`passthru`/`shell_exec`/`eval` 等高危函数；2) 反序列化改用 JSON；3) 升级老旧 PHP 及框架版本。",
		VerifyGuide:     "对触发参数提交 PHP 标签、伪协议及序列化字符串，确认不再解析执行。",
		DefaultPriority: "P0",
	},
	"JAVA_INJECTION": {
		ExecBizName:     "Java 应用漏洞利用企图",
		ExecBizImpact:   "可能导致核心 Java 业务系统被远程执行命令或接管。",
		RiskPrinciple:   "请求命中 Java 生态典型漏洞特征（如 Log4j2 JNDI 注入、Spring SpEL/ClassLoader 操控、Struts2 OGNL、Fastjson/Jackson 反序列化）。",
		FixGuide:        "1) 核对 POM/Gradle 依赖树，将受影响组件升级至官方安全版本；2) 禁止将外部输入直接传入 JNDI lookup、SpEL 表达式解析或开启多态反序列化（`enableDefaultTyping`/`AutoType`）；3) 为 JVM 配置低权限运行用户并限制非必要外联。",
		VerifyGuide:     "通过 `mvn dependency:tree` 确认漏洞组件版本已彻底清除，并重放无害探测请求验证无 JNDI/表达式解析行为。",
		DefaultPriority: "P0",
	},
	"SSRF": {
		ExecBizName:     "内网探测与服务端请求伪造企图",
		ExecBizImpact:   "可能利用业务服务器作为跳板探测内网系统、窃取云元数据或内网接口数据。",
		RiskPrinciple:   "接口允许用户指定 URL 并由服务端直接发起 HTTP/Socket 请求，未限制目标协议、内网网段或 DNS 重绑定。",
		FixGuide:        "1) 优先采用业务白名单域名/服务标识替代自由 URL；2) 仅允许 `http`/`https` 协议，禁用 `file`/`gopher`/`dict`；3) 在真正建立 TCP 拨号前解析 DNS 并阻断回环（127.0.0.0/8）、私有网段（10/172.16/192.168）、链路本地（169.254.0.0/16）及 IPv6 内网地址，且禁用或逐跳复检 HTTP 3xx 重定向。",
		VerifyGuide:     "分别提交 `http://127.0.0.1`、`http://169.254.169.254` 及指向内网的 302 跳转 URL，确认均被服务端拒绝且无内网探测包发出。",
		DefaultPriority: "P0",
	},
	"XXE": {
		ExecBizName:     "XML 外部实体敏感信息窃取企图",
		ExecBizImpact:   "可能导致服务器本地文件泄露、内网端口探测或服务端拒绝服务。",
		RiskPrinciple:   "XML 解析器默认启用了外部实体（External Entity）与 DTD 解析，攻击者可通过 `<!DOCTYPE>` 与 `SYSTEM` 实体读取本地文件或触发 SSRF。",
		FixGuide:        "在所有 XML 解析器（DocumentBuilderFactory/SAXParser/XMLInputFactory/lxml 等）显式禁用 DOCTYPE 声明与外部实体加载（如 `disallow-doctype-decl=true`、`external-general-entities=false`、`external-parameter-entities=false`）；条件允许时优先改用 JSON。",
		VerifyGuide:     "提交含 `<!DOCTYPE foo [<!ENTITY xxe SYSTEM \"file:///etc/hostname\">]>` 的 XML 报文，确认解析器直接报错拒绝而非展开实体。",
		DefaultPriority: "P0",
	},
	"XXE_INJECTION": {
		ExecBizName:     "XML 外部实体敏感信息窃取企图",
		ExecBizImpact:   "可能导致服务器本地文件泄露或触发内网探测。",
		RiskPrinciple:   "XML 解析入口未关闭 DTD 和外部实体加载，易被利用读取敏感文件或引发实体扩展拒绝服务。",
		FixGuide:        "全面禁用 XML 解析器的 DTD 及外部实体解析特性，优先迁移至 JSON 数据交换格式。",
		VerifyGuide:     "发送含外部实体声明的 XML 请求，验证服务端返回格式拒绝错误且不解析外部资源。",
		DefaultPriority: "P0",
	},
	"DESERIALIZATION": {
		ExecBizName:     "不安全反序列化远程攻击企图",
		ExecBizImpact:   "极高风险，可能导致服务端执行恶意构造对象链进而完全失陷。",
		RiskPrinciple:   "接口直接对不可信的二进制或带类型标识的数据流执行反序列化（如 Java ObjectInputStream、Fastjson AutoType、PHP unserialize、Python pickle），攻击者可构造 Gadget 链执行代码。",
		FixGuide:        "1) 弃用原生二进制反序列化，改用纯数据格式（JSON/Protobuf）并映射到固定强类型 DTO；2) 必须使用反序列化时配置严格的允许类白名单（如 JDK `ObjectInputFilter`）并移除无用高危依赖链。",
		VerifyGuide:     "向接口提交携带 `@type` 或未知序列化类标识的报文，确认直接触发类型白名单拦截。",
		DefaultPriority: "P0",
	},
	"SSTI": {
		ExecBizName:     "服务端模板注入攻击企图",
		ExecBizImpact:   "可能导致攻击者突破模板沙箱读取环境变量甚至执行系统命令。",
		RiskPrinciple:   "应用将用户输入直接拼接进服务端模板源码（Jinja2/Freemarker/Velocity/Thymeleaf）并渲染，攻击者可注入 `{{...}}` / `${...}` 表达式执行任意代码。",
		FixGuide:        "1) 严禁将用户输入作为模板内容动态编译，始终以模板变量参数方式传入数据；2) 开启模板引擎沙箱模式并禁用访问底层类加载器/系统对象。",
		VerifyGuide:     "向参数提交 `{{7*7}}`、`${7*7}`，确认页面原样输出字面文本而非计算结果 `49`。",
		DefaultPriority: "P0",
	},
	"TEMPLATE_INJECTION": {
		ExecBizName:     "服务端模板注入攻击企图",
		ExecBizImpact:   "可能导致服务端信息泄露或远程代码执行。",
		RiskPrinciple:   "外部可控输入被直接作为模板片段参与引擎编译求值。",
		FixGuide:        "将数据与模板严格分离，只允许以受控上下文变量传参，并启用模板引擎安全沙箱。",
		VerifyGuide:     "提交模板算术表达式验证未被解析计算。",
		DefaultPriority: "P0",
	},
	"FILE_UPLOAD": {
		ExecBizName:     "恶意脚本文件上传企图",
		ExecBizImpact:   "可能导致网站被植入木马后门（WebShell）并被远程操控。",
		RiskPrinciple:   "文件上传接口未校验真实文件内容类型、允许脚本后缀或将上传文件存入可执行脚本目录，攻击者可上传 WebShell 获取服务器权限。",
		FixGuide:        "1) 实施严格扩展名白名单（如仅 `.jpg/.png/.pdf/.docx`）并校验文件魔数（Magic Bytes）与图片二次重绘；2) 服务端随机重命名文件（UUID）并存放于独立对象存储或禁止脚本执行的静态目录；3) 限制单文件大小与上传频率。",
		VerifyGuide:     "尝试上传 `.jsp`/`.php`/双后缀 `.jpg.php` 及伪造 Content-Type 的脚本文件，确认服务端拒绝接收且下载链接带 `Content-Disposition: attachment`。",
		DefaultPriority: "P0",
	},
	"WEBSHELL": {
		ExecBizName:     "网站木马后门通信/植入企图",
		ExecBizImpact:   "严重威胁，意味着攻击者试图植入或连接已潜伏的木马控制服务器。",
		RiskPrinciple:   "检测到典型 WebShell 特征或隐蔽管理端通信行为，需立即核查目标路径对应源站是否存在未授权脚本文件。",
		FixGuide:        "1) 研发与运维协同立即排查目标路径及关联上传/静态目录是否存在异常脚本文件并留证清除；2) 溯源入侵入口（常见为文件上传、反序列化或组件 RCE）并彻底修复源码漏洞；3) 轮换受影响应用数据库密钥与凭据。",
		VerifyGuide:     "对照代码仓库基线校验线上文件完整性，确认无未知可执行文件，且原访问路径返回 404。",
		DefaultPriority: "P0",
	},
	"INFORMATION_DISCLOSURE": {
		ExecBizName:     "系统敏感信息与报错详情泄露风险",
		ExecBizImpact:   "会向外部攻击者暴露数据库结构、组件版本或源码细节，降低定向攻击门槛。",
		RiskPrinciple:   "应用异常堆栈、SQL 报错、调试页面（如 Swagger/Actuator/phpinfo）或备份源码文件对外暴露，泄露内部实现与凭据线索。",
		FixGuide:        "1) 生产环境关闭 Debug 模式，统一全局异常处理仅返回脱敏错误码与通用提示，详细堆栈仅写入服务端日志；2) 下线或内网隔离 Swagger/Druid/Actuator 等管理调试端点；3) 禁止发布目录残留 `.git`/`.env`/`.bak` 文件。",
		VerifyGuide:     "向接口提交畸形参数触发异常，确认响应体不含类名、SQL 语句、文件路径及中间件版本号。",
		DefaultPriority: "P1",
	},
	"SESSION_FIXATION": {
		ExecBizName:     "用户登录会话劫持企图",
		ExecBizImpact:   "可能导致攻击者冒用合法员工或客户登录身份执行敏感业务操作。",
		RiskPrinciple:   "应用接受 URL/外部指定的 SessionID 或在登录鉴权成功后未轮换会话标识，易引发会话固定劫持。",
		FixGuide:        "1) 仅从受保护的 Cookie 读取会话标识，拒绝 URL 参数传递 SessionID；2) 登录成功及权限提升时强制销毁旧会话并签发全新高熵 SessionID；3) 为会话 Cookie 配置 `HttpOnly`、`Secure`、`SameSite=Lax/Strict`。",
		VerifyGuide:     "对比登录前后的 Cookie 会话值，确认每次登录均签发全新标识且旧标识立即失效。",
		DefaultPriority: "P1",
	},
	"MASS_ASSIGNMENT": {
		ExecBizName:     "非法篡改业务敏感属性企图（批量赋值）",
		ExecBizImpact:   "可能导致普通用户通过多传字段非法提权（如改为管理员）或篡改金额/审批状态。",
		RiskPrinciple:   "后端接口直接将请求 JSON/表单自动绑定到数据库实体模型，未限制可写字段集合，攻击者可注入 `role`/`is_admin`/`status` 等敏感属性。",
		FixGuide:        "1) 禁止直接绑定 ORM 实体，必须为每个写接口定义独立的 Request DTO，仅包含允许外部修改的字段；2) 开启反序列化严格模式（拒绝未知字段）。",
		VerifyGuide:     "在更新用户信息/单据接口额外附加 `role=ADMIN`、`status=APPROVED` 等非预期字段，确认服务端忽略或返回 400 且数据库对应字段未变更。",
		DefaultPriority: "P1",
	},
	"PROTOCOL_VIOLATION": {
		ExecBizName:     "异常网络报文与协议绕过探测",
		ExecBizImpact:   "攻击者常通过畸形 HTTP 报文尝试绕过安全检测或触发请求走私。",
		RiskPrinciple:   "请求存在畸形请求头、非法编码、重复 `Content-Length`/`Transfer-Encoding` 或不规范请求体，可能被用于 HTTP 请求走私或绕过解析校验。",
		FixGuide:        "1) 确保应用前端代理与后端 Web 容器对请求头解析标准一致，禁用 HTTP/1.1 模糊分块容错；2) 规范合法客户端/第三方调用方的 `Content-Type` 与字符集编码，避免触发误报。",
		VerifyGuide:     "排查正常调用方是否存在不规范 HTTP 客户端代码；测试畸形报文确认被网关与后端一致拒绝。",
		DefaultPriority: "P2",
	},
	"SCANNER": {
		ExecBizName:     "外部自动化漏洞扫描与踩点探测",
		ExecBizImpact:   "表明外部正在集中搜集我方系统暴露面与已知弱点，常为定向攻击前奏。",
		RiskPrinciple:   "外部扫描工具批量探测常见管理后台、备份文件、未授权接口与历史组件漏洞路径。",
		FixGuide:        "1) 收敛公网暴露面，将管理后台、测试接口及调试页面迁至内网或增加强认证；2) 核查被高频探测路径对应的业务接口是否已存在真实权限校验与补丁加固。",
		VerifyGuide:     "检查被高频扫描的敏感路径均返回统一 404/403 且不泄露指纹信息。",
		DefaultPriority: "P2",
	},
	"SCANNER_DETECTION": {
		ExecBizName:     "外部自动化漏洞扫描与踩点探测",
		ExecBizImpact:   "表明外部正在集中搜集我方系统暴露面与已知弱点，常为定向攻击前奏。",
		RiskPrinciple:   "外部自动化扫描器正在对暴露站点进行目录爆破、指纹探测与漏洞试探。",
		FixGuide:        "收敛非必要公网管理面与遗留路径，隐藏框架指纹头，并核查核心组件补丁版本。",
		VerifyGuide:     "验证常见后台/备份探测路径均不可达且响应头不暴露组件版本。",
		DefaultPriority: "P2",
	},
	"DOS": {
		ExecBizName:     "恶意耗尽系统资源攻击（拒绝服务）",
		ExecBizImpact:   "可能导致核心业务系统响应缓慢甚至服务中断。",
		RiskPrinciple:   "攻击者通过超大请求体、慢速连接、正则回溯（ReDoS）或高频复杂查询消耗应用线程与数据库连接。",
		FixGuide:        "1) 为所有接口设置合理的请求体大小上限、分页大小上限（如 `page_size <= 100`）与下游超时；2) 排查高开销模糊搜索与导出接口，增加缓存与业务级限流；3) 避免在用户输入上使用易回溯的嵌套正则表达式。",
		VerifyGuide:     "对接口压测超大分页、深层嵌套 JSON 及长字符串输入，确认服务端在毫秒级拒绝且 CPU/内存保持平稳。",
		DefaultPriority: "P1",
	},
}

// LookupWebRemediation 返回 Web 攻击类型的确定性修复指南与领导层业务译名。
func LookupWebRemediation(attackType string) RemediationGuide {
	key := strings.ToUpper(strings.TrimSpace(attackType))
	if g, ok := webAttackRemediations[key]; ok {
		return g
	}
	name := AttackTypeName(key)
	return RemediationGuide{
		ExecBizName:     name + "风险威胁",
		ExecBizImpact:   "可能破坏业务系统正常运行或造成非授权访问与数据风险。",
		RiskPrinciple:   "该接口在报告期内触发了「" + name + "」类安全检测规则，存在潜在的恶意输入利用风险。",
		FixGuide:        "对目标接口的全部外部输入（查询串、请求体、请求头与 Cookie）实施严格白名单类型/长度/格式校验，复核接口权限控制，并参照命中规则 ID 与安全团队联合排查代码实现。",
		VerifyGuide:     "在测试环境按命中规则场景构造异常输入进行回归测试，确认接口能安全拒绝并无异常报错回显。",
		DefaultPriority: "P2",
	}
}

// API 弱点码（apiweakness 全部 13 类）与核心 API 运行时发现类型的确定性修复知识库。
var apiRemediationKB = map[string]RemediationGuide{
	// ---------- 13 类 API 弱点码 ----------
	"UNAUTHENTICATED_SENSITIVE_API": {
		ExecBizName:     "核心敏感接口「未鉴权裸奔」",
		ExecBizImpact:   "无需登录即可直接访问涉敏业务数据，存在极高数据泄露与监管问责风险。",
		RiskPrinciple:   "涉敏 API 接口未强制校验有效身份凭据（JWT/Session/API Key），匿名访问者可直接获取或操作敏感业务数据。",
		FixGuide:        "1) 在网关/后端统一认证拦截器中将该路径纳入强制鉴权白名单外（默认拒绝匿名访问）；2) 服务端严格校验 Token 签名、有效期与签发方，严禁仅靠前端路由拦截或隐藏入口替代后端鉴权。",
		VerifyGuide:     "清除 Authorization 头与 Cookie 后直接请求该接口，确认严格返回 HTTP 401 且响应体不含业务数据。",
		DefaultPriority: "P0",
	},
	"DEPRECATED_STILL_CALLED": {
		ExecBizName:     "已下线遗留接口仍在对外提供服务",
		ExecBizImpact:   "脱离维护的老旧接口往往缺少最新安全补丁与权限控制，易成突破口。",
		RiskPrinciple:   "标记为已下线的历史版本接口在源站路由中尚未彻底移除，仍有外部或遗留客户端持续调用。",
		FixGuide:        "1) 排查历史调用方并推动其迁移至现行受控版本接口；2) 迁移完成后从后端路由表彻底删除该 Controller/Handler 代码，并在网关侧同步配置下线阻断。",
		VerifyGuide:     "直接调用该下线路径确认返回 404/410，且连续观测周期内不再产生有效业务响应。",
		DefaultPriority: "P2",
	},
	"SENSITIVE_IN_QUERY": {
		ExecBizName:     "敏感数据通过网址明文暴露传输",
		ExecBizImpact:   "身份证号、手机号等敏感信息将明文落入代理、网关与浏览器历史日志，违反数据安全合规要求。",
		RiskPrinciple:   "接口将敏感业务数据放在 URL Query 查询参数中传递，URL 会被反向代理日志、浏览器历史、Referer 头及监控链路明文留存。",
		FixGuide:        "1) 将涉及敏感信息的请求由 GET 改为 HTTPS POST，将敏感字段移入加密传输的 JSON 请求体；2) 同步排查日志打印组件，避免记录请求体中的明文敏感字段。",
		VerifyGuide:     "抓包核对接口请求 URL 中不再出现任何敏感字段名与敏感值，且全链路强制 HTTPS。",
		DefaultPriority: "P1",
	},
	"CREDENTIAL_IN_URL": {
		ExecBizName:     "账号密码或访问令牌通过网址明文泄露",
		ExecBizImpact:   "登录凭据极易从网络日志与浏览器记录中被窃取，导致账号全面沦陷。",
		RiskPrinciple:   "密码、Token、Secret 或 API Key 出现在 URL 查询串中，极易在中间节点、网关访问日志和终端历史中被截获复用。",
		FixGuide:        "1) 立即将凭据参数迁移至 `Authorization: Bearer` 请求头或 HTTPS POST Body；2) 服务端拒绝接受 URL 中携带凭据的请求；3) 对已暴露的历史密钥/令牌立即执行轮换吊销。",
		VerifyGuide:     "通过 URL 传入原凭据参数验证接口返回 400/401，确认仅接受标准 Header/Body 传参。",
		DefaultPriority: "P0",
	},
	"SENSITIVE_COOKIE": {
		ExecBizName:     "浏览器 Cookie 明文存放敏感凭据风险",
		ExecBizImpact:   "一旦发生脚本攻击或网络劫持，用户敏感信息与凭据将直接泄露。",
		RiskPrinciple:   "Cookie 中直接存放明文口令、个人敏感信息或缺少安全属性保护的凭据字段。",
		FixGuide:        "1) 禁止在 Cookie 中存放明文密码、身份证、手机号等敏感信息，仅保留服务端无意义高熵会话 ID；2) 为全部认证 Cookie 强制启用 `HttpOnly`、`Secure`、`SameSite=Strict/Lax`。",
		VerifyGuide:     "检查响应 `Set-Cookie` 头，确认不含明文业务敏感值且具备完整安全标记属性。",
		DefaultPriority: "P1",
	},
	"SERVER_INFO_DISCLOSURE": {
		ExecBizName:     "接口报错泄露服务器内部技术信息",
		ExecBizImpact:   "为外部攻击者提供精确的组件版本与系统架构情报，便于发动定向漏洞利用。",
		RiskPrinciple:   "API 响应头（`Server`/`X-Powered-By`）或异常响应体中返回了详细框架版本、异常堆栈、SQL 语句或内部路径。",
		FixGuide:        "1) 在 Web 框架与网关隐藏 `Server`/`X-Powered-By` 版本头；2) 建立统一全局异常处理器，对外仅返回标准错误码与用户友好提示，堆栈仅写后台日志。",
		VerifyGuide:     "触发 400/404/500 异常场景检查响应头与响应体，确认零版本号、零堆栈、零内部路径回显。",
		DefaultPriority: "P2",
	},
	"OBJECT_ENUMERATION_RISK": {
		ExecBizName:     "越权批量遍历窃取他人业务数据风险",
		ExecBizImpact:   "攻击者可通过递增修改单号/ID 批量拖取其他部门或客户的敏感业务记录。",
		RiskPrinciple:   "接口使用连续可预测的数字 ID 定位资源且缺乏严格的对象归属鉴权（BOLA），单个主体在短时间内可遍历大量不同对象记录。",
		FixGuide:        "1) 在数据查询与修改层强制叠加当前登录用户的租户/归属条件（`WHERE id = ? AND owner_id = current_user_id` 或校验数据权限域）；2) 对外暴露的对象主键优先采用不可预测的 UUID/雪花加密 ID；3) 对详情接口叠加单用户访问频控。",
		VerifyGuide:     "使用普通账号 A 的 Token 尝试访问账号 B 拥有的资源 ID，确认服务端严格返回 403/404，且连续遍历被拦截。",
		DefaultPriority: "P0",
	},
	"FLOW_SEQUENCE_DEVIATION": {
		ExecBizName:     "业务审批/操作流程被绕过风险",
		ExecBizImpact:   "可能跳过前置校验、审批或核验步骤直接完成敏感业务操作。",
		RiskPrinciple:   "客户端未按既定业务前置步骤（如短信校验、审批确认、风控核验）直接调用后置核心接口，服务端未校验状态机前置状态。",
		FixGuide:        "在服务端持久化业务流程状态机，核心提交接口必须先校验前置步骤已完成且由同一可信主体在有效时间窗内发起，禁止依赖前端页面跳转顺序控制流程。",
		VerifyGuide:     "跳过前置步骤直接构造后置接口请求，确认服务端返回状态非法（400/409）且不落库变更。",
		DefaultPriority: "P0",
	},
	"FLOW_REPLAY_OR_BURST": {
		ExecBizName:     "业务接口被重放或短时并发滥用风险",
		ExecBizImpact:   "可能导致重复扣款、重复发放权益或恶意刷单造成直接业务损失。",
		RiskPrinciple:   "关键写接口缺乏幂等防重放控制与并发互斥保护，同一请求可被短时间内重复提交或并发击穿。",
		FixGuide:        "1) 引入一次性业务幂等键（Idempotency-Key / Nonce + 时间窗）并在服务端缓存/数据库唯一索引防重；2) 对资金/库存/审批等临界操作增加分布式锁或数据库乐观锁版本校验。",
		VerifyGuide:     "并发重放同一合法请求 10 次，验证仅首次生效，其余请求均返回幂等拦截或已处理提示。",
		DefaultPriority: "P1",
	},
	"FILE_CONTENT_TYPE_MISMATCH": {
		ExecBizName:     "上传文件伪装类型绕过安全检查风险",
		ExecBizImpact:   "攻击者可能将恶意脚本或病毒伪装为普通文档/图片上传至业务系统。",
		RiskPrinciple:   "上传文件声明的扩展名或 `Content-Type` 与文件实际二进制魔数不符，存在伪造文件类型绕过校验的隐患。",
		FixGuide:        "服务端读取文件头部字节检测真实 MIME/魔数并与扩展名白名单双向比对，不一致一律拒绝；图片类文件执行服务端重解码清洗。",
		VerifyGuide:     "将文本/脚本文件改后缀为 `.png` 并伪造 `image/png` 上传，确认服务端直接拒绝。",
		DefaultPriority: "P1",
	},
	"SENSITIVE_FILE_CONTENT": {
		ExecBizName:     "文件传输包含明文敏感信息风险",
		ExecBizImpact:   "可能导致批量个人或业务敏感数据经由导出/上传文件非受控外流。",
		RiskPrinciple:   "通过接口上传或下载的文件内容中检出大量身份证号、手机号、银行卡号或凭据信息，缺乏审批与脱敏管控。",
		FixGuide:        "1) 导出类接口默认对非必要敏感列实施掩码脱敏，全量明文导出须经二次鉴权、审批与水印留痕；2) 限制单次导出行数并记录操作审计。",
		VerifyGuide:     "执行导出接口下载样本文件，确认敏感列已按合规要求脱敏且审计日志完整记录下载人与范围。",
		DefaultPriority: "P1",
	},
	"SENSITIVE_RESPONSE_UNMASKED": {
		ExecBizName:     "接口响应返回未脱敏敏感数据",
		ExecBizImpact:   "直接暴露客户/员工身份证、手机号、银行卡等敏感原文，不满足数据安全最小化合规要求。",
		RiskPrinciple:   "API 响应报文持续返回明文敏感字段且未观察到服务端或网关侧有效脱敏处理。",
		FixGuide:        "1) 审查接口出参 DTO，删除前端页面无需使用的冗余敏感字段（遵循最小够用原则）；2) 必须展示的字段在服务端统一执行掩码脱敏（如手机号保留前3后4、身份证保留首尾）；3) 与运维配合在网关配置兜底响应脱敏策略。",
		VerifyGuide:     "调用该接口核查返回 JSON 报文，确认敏感字段已删除或完成规范掩码脱敏。",
		DefaultPriority: "P1",
	},
	"SCHEMA_DRIFT_PERSISTENT": {
		ExecBizName:     "接口实际行为与设计文档长期不一致",
		ExecBizImpact:   "脱离规范管控的未登记参数易引入越权、批量赋值与数据外泄盲区。",
		RiskPrinciple:   "线上接口长期出现超出 OpenAPI 规范定义的未声明字段、类型偏离或结构漂移，导致静态审查与安全策略失效。",
		FixGuide:        "1) 研发团队核对接口最新代码并同步更新 OpenAPI 规范提交评审；2) 服务端开启请求体强类型校验，拒绝未声明的冗余入参字段。",
		VerifyGuide:     "重新导入更新后的 OpenAPI 规范并回归测试，确认不再产生 Schema 漂移告警。",
		DefaultPriority: "P2",
	},

	// ---------- 核心 API 运行时发现类型 ----------
	"BOLA": {
		ExecBizName:     "对象级越权访问风险（BOLA）",
		ExecBizImpact:   "普通用户可能通过修改请求中的对象 ID 查看或篡改他人核心数据。",
		RiskPrinciple:   "接口未校验当前认证主体是否对请求参数中的目标对象（如订单号、用户 ID、档案 ID）具备操作权限。",
		FixGuide:        "在服务层与数据访问层强制绑定当前登录用户/租户身份执行对象归属校验，禁止信任客户端传入的 `user_id`/`tenant_id`。",
		VerifyGuide:     "使用不同账号交叉访问对方资源 ID，验证服务端一律返回 403/404。",
		DefaultPriority: "P0",
	},
	"BFLA": {
		ExecBizName:     "功能级越权操作风险（BFLA）",
		ExecBizImpact:   "低权限账号可能直接调用管理员接口执行删除、审批或配置篡改。",
		RiskPrinciple:   "高权限管理接口缺乏服务端角色/权限注解校验，仅依赖前端隐藏按钮，低权限用户直接发包即可调用。",
		FixGuide:        "在后端路由/控制器统一实施基于角色的声明式鉴权中间件（默认拒绝策略），为每个管理接口显式绑定所需权限点。",
		VerifyGuide:     "持普通用户 Token 直接向该管理接口发起请求，确认返回 HTTP 403 且无数据变更。",
		DefaultPriority: "P0",
	},
	"BOLA_UNAUTHENTICATED_OBJECT_ACCESS": {
		ExecBizName:     "未登录即可直接越权访问对象数据",
		ExecBizImpact:   "任何匿名外部人员均可直接获取内部业务对象记录，风险极高。",
		RiskPrinciple:   "携带对象标识的接口未执行身份认证且直接返回业务对象数据。",
		FixGuide:        "为该接口强制接入统一身份认证与对象归属权限校验，拒绝一切匿名访问。",
		VerifyGuide:     "移除所有认证凭据请求该接口，确认返回 HTTP 401。",
		DefaultPriority: "P0",
	},
	"SHADOW": {
		ExecBizName:     "未登记的「影子接口」暴露风险",
		ExecBizImpact:   "脱离组织台账与安全基线审查的隐藏接口易成为外部攻击突破口。",
		RiskPrinciple:   "线上流量中发现未在正式 OpenAPI 规范或资产清单登记的活跃接口（常见于遗留测试路由、临时调试接口或漏报新接口）。",
		FixGuide:        "1) 核实接口业务归属：确属测试/临时接口须立即从生产代码下线；2) 确属正常业务接口须立即补全鉴权校验、更新 OpenAPI 规范并通知安全团队纳入资产与防护基线。",
		VerifyGuide:     "完成下线（返回 404）或补录规范并完成资产确认，确认不再触发影子发现。",
		DefaultPriority: "P1",
	},
	"ZOMBIE": {
		ExecBizName:     "已下线「僵尸接口」仍有外部访问",
		ExecBizImpact:   "长期无人维护的过期版本接口极易存在未修复历史漏洞。",
		RiskPrinciple:   "接口已声明废弃下线，但后端服务仍保留路由响应，持续承接外部请求。",
		FixGuide:        "定位剩余调用来源完成版本升级后，从后端代码仓库彻底删除废弃路由并在网关侧启用下线阻断。",
		VerifyGuide:     "直接访问该历史路径确认返回 404/410。",
		DefaultPriority: "P2",
	},
	"SENSITIVE_LEAK": {
		ExecBizName:     "接口敏感数据异常外泄风险",
		ExecBizImpact:   "可能导致批量个人敏感信息或核心业务机密流出。",
		RiskPrinciple:   "运行时在接口响应中检出异常敏感数据暴露或超出基线的敏感字段返回。",
		FixGuide:        "收缩接口响应 DTO 字段集，服务端实施敏感数据脱敏，并复核该接口的访问权限与频控阈值。",
		VerifyGuide:     "抽检接口响应报文确认敏感字段已裁剪或脱敏，无明文外泄。",
		DefaultPriority: "P0",
	},
	"SCHEMA_DEVIATION": {
		ExecBizName:     "接口报文偏离既定安全规范",
		ExecBizImpact:   "未受控的异常入参或出参可能诱发注入、批量赋值或敏感字段泄露。",
		RiskPrinciple:   "运行时请求或响应结构与已评审的 API 参数/响应模型不符（如多余字段、类型不匹配、缺失必填校验）。",
		FixGuide:        "检查调用方是否传入非法冗余字段，服务端启用严格 Schema 校验；如系合法业务迭代，及时同步更新 OpenAPI 规范。",
		VerifyGuide:     "发送含未定义字段或错误类型参数的请求，确认接口严格返回 400 校验错误。",
		DefaultPriority: "P2",
	},
	"SERVER_ERROR_DISCLOSURE": {
		ExecBizName:     "接口异常返回内部报错详情",
		ExecBizImpact:   "暴露框架堆栈、数据库语句或内部路径，辅助攻击者精准利用。",
		RiskPrinciple:   "接口在触发异常时将未脱敏的堆栈跟踪、SQL 错误或调试信息直接输出至客户端响应体。",
		FixGuide:        "统一全局异常拦截器，生产环境屏蔽所有内部异常堆栈，对外仅返回标准业务错误码与请求追踪 ID。",
		VerifyGuide:     "构造异常入参触发错误分支，确认响应体不含堆栈与内部实现信息。",
		DefaultPriority: "P1",
	},
	"RESPONSE_MASK_FAILED": {
		ExecBizName:     "接口敏感数据脱敏执行异常",
		ExecBizImpact:   "可能导致本应脱敏保护的敏感字段以明文透传出去。",
		RiskPrinciple:   "网关响应脱敏规则未成功覆盖目标报文格式（如非标准编码或嵌套结构变化），存在明文暴露隐患。",
		FixGuide:        "由研发在业务服务端源头实现字段裁剪与规范掩码脱敏，并通知运维同步核对网关响应内容类型与脱敏规则。",
		VerifyGuide:     "验证业务接口响应报文已从服务端直接输出脱敏后的规范 JSON。",
		DefaultPriority: "P1",
	},
	"FILE_BULK_DOWNLOAD": {
		ExecBizName:     "单账号异常批量下载文件风险",
		ExecBizImpact:   "疑似内部账号失陷或恶意爬虫批量拖取业务文档与附件。",
		RiskPrinciple:   "同一身份主体在短时间内频繁下载大量文件，超出正常业务基线。",
		FixGuide:        "为文件下载接口叠加按账号/租户的频率限速、单日配额控制、操作审计留痕及必要的二次认证。",
		VerifyGuide:     "模拟单账号高频连续下载，确认触发限流或二次认证拦截。",
		DefaultPriority: "P1",
	},
	"SHARED_DEVICE_ACCOUNTS": {
		ExecBizName:     "异常多账号共享终端访问行为",
		ExecBizImpact:   "疑似撞库攻击、自动化脚本或账号违规共用。",
		RiskPrinciple:   "同一设备/会话特征短时间内切换大量不同业务账号调用核心接口。",
		FixGuide:        "强化登录与核心接口的设备风控、异常切换二次验证与账号并发会话数限制。",
		VerifyGuide:     "在测试环境模拟同客户端高频切换账号，确认触发风控校验或限流。",
		DefaultPriority: "P1",
	},
}

// LookupAPIRemediation 返回 API 弱点码或运行时发现类型的确定性修复指南与领导译名。
func LookupAPIRemediation(code string) RemediationGuide {
	upper := strings.ToUpper(strings.TrimSpace(code))
	if g, ok := apiRemediationKB[upper]; ok {
		return g
	}
	// 前缀归类兜底
	switch {
	case strings.HasPrefix(upper, "BOLA_"):
		return apiRemediationKB["BOLA"]
	case strings.HasPrefix(upper, "BFLA_"):
		return apiRemediationKB["BFLA"]
	case strings.HasPrefix(upper, "SENSITIVE_"):
		return apiRemediationKB["SENSITIVE_LEAK"]
	case strings.HasPrefix(upper, "SCHEMA_"), strings.HasPrefix(upper, "RESPONSE_SCHEMA_"):
		return apiRemediationKB["SCHEMA_DEVIATION"]
	case strings.HasPrefix(upper, "SERVER_"):
		return apiRemediationKB["SERVER_ERROR_DISCLOSURE"]
	case strings.HasPrefix(upper, "AUTHZ_"):
		return apiRemediationKB["BFLA"]
	case strings.HasPrefix(upper, "AUTH_"), strings.HasPrefix(upper, "CREDENTIAL_"):
		return apiRemediationKB["UNAUTHENTICATED_SENSITIVE_API"]
	case strings.HasPrefix(upper, "FLOW"):
		return apiRemediationKB["FLOW_SEQUENCE_DEVIATION"]
	case strings.HasPrefix(upper, "FILE_"):
		return apiRemediationKB["FILE_CONTENT_TYPE_MISMATCH"]
	}
	name := FindingTypeName(upper)
	return RemediationGuide{
		ExecBizName:     name + "异常风险",
		ExecBizImpact:   "可能影响接口数据安全或导致非授权业务访问。",
		RiskPrinciple:   "接口在运行时触发了「" + name + "」安全异常检测，需核查对应接口的鉴权、输入校验与响应数据边界。",
		FixGuide:        "核查接口身份认证、权限校验、入参强类型校验与响应最小化策略，必要时结合安全运维提供的 `request_id` 日志联合定位。",
		VerifyGuide:     "完成代码修复后提交安全复测，确认同类异常发现清零。",
		DefaultPriority: "P2",
	}
}

// ComputeDevPriority 确定性计算研发整改优先级（P0 紧急 / P1 高优先 / P2 常规治理）。
func ComputeDevPriority(severity string, unobserved int64, overdue bool, defaultPriority string) string {
	sev := strings.ToUpper(strings.TrimSpace(severity))
	if overdue && (sev == "CRITICAL" || sev == "HIGH") {
		return "P0"
	}
	if sev == "CRITICAL" {
		return "P0"
	}
	if sev == "HIGH" && (unobserved > 0 || defaultPriority == "P0") {
		return "P0"
	}
	if sev == "HIGH" || overdue || defaultPriority == "P1" {
		return "P1"
	}
	if defaultPriority == "P0" {
		return "P1"
	}
	return "P2"
}

// PriorityLabel 优先级中文展示标签。
func PriorityLabel(p string) string {
	switch p {
	case "P0":
		return "P0 紧急（24-72h）"
	case "P1":
		return "P1 高优（7天内）"
	default:
		return "P2 常规（30天内）"
	}
}

// PriorityShort 优先级短标签（宽表单元格用）。
func PriorityShort(p string) string {
	switch p {
	case "P0":
		return "P0 紧急"
	case "P1":
		return "P1 高优"
	default:
		return "P2 常规"
	}
}

// sanitizeMatchedVariable 安全消毒触发参数位置（仅保留变量定位名，如 ARGS:id / REQUEST_HEADERS:User-Agent），
// 严格剥离潜在值片段（= 之后）、空白控制字符并截断长度，防止泄露未脱敏攻击载荷。
func sanitizeMatchedVariable(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	// 仅取首个空白或 '=' 之前，杜绝将参数值/载荷带入报告
	if idx := strings.IndexAny(s, "=\r\n\t "); idx >= 0 {
		s = s[:idx]
	}
	var b strings.Builder
	for _, r := range s {
		if unicode.IsControl(r) {
			continue
		}
		b.WriteRune(r)
	}
	return truncateRunes(b.String(), 64)
}
