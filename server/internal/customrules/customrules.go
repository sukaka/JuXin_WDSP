// Package customrules 提供九章自定义WAF规则：结构化编辑 → SecLang 生成与校验。
package customrules

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/jiuzhang-waf/server/internal/validation"
)

// 规则 ID 规划
const (
	JiuzhangBuiltinMin = 7000000
	JiuzhangBuiltinMax = 7099999
	UserCustomMin      = 7100000
	UserCustomMax      = 7199999
)

// 错误
var (
	ErrNotFound         = errors.New("custom rule not found")
	ErrIDConflict       = errors.New("rule id conflict")
	ErrIDOutOfRange     = errors.New("rule id out of allowed range")
	ErrInvalidRule      = errors.New("invalid custom rule")
	ErrDangerousContent = errors.New("dangerous content in rule")
)

// 允许的操作符（白名单，禁止任意命令执行/文件读取）
var allowedOperators = map[string]bool{
	"rx": true, "pm": true, "pmFromFile": false, // pmFromFile 禁止（任意文件读取）
	"streq": true, "contains": true, "beginsWith": true, "endsWith": true,
	"eq": true, "ne": true, "gt": true, "lt": true, "ge": true, "le": true,
	"ipMatch": true, "validateUrlEncoding": true, "validateUtf8Encoding": true,
	"detectSQLi": true, "detectXSS": true,
}

// 允许的检测变量（白名单：18 个请求变量 + 7 个 Coraza v3.7.0 实测合法响应变量；
// 不引入 Coraza 未实现的 STATUS_LINE 或内部变量 TX/ENV/RULE）。
var allowedVariables = map[string]bool{
	// 请求侧（阶段 1 / 阶段 2）
	"ARGS": true, "ARGS_GET": true, "ARGS_POST": true, "ARGS_NAMES": true,
	"QUERY_STRING": true, "REQUEST_URI": true, "REQUEST_METHOD": true,
	"REQUEST_HEADERS": true, "REQUEST_HEADERS_NAMES": true, "REQUEST_COOKIES": true,
	"REQUEST_BODY": true, "REQUEST_FILENAME": true, "REQUEST_BASENAME": true,
	"REMOTE_ADDR": true, "HTTP_USER_AGENT": true, "CONTENT_TYPE": true,
	"REQUEST_PROTOCOL": true, "REQUEST_LINE": true,
	// 响应侧（阶段 3 / 阶段 4）
	"RESPONSE_STATUS": true, "RESPONSE_HEADERS": true, "RESPONSE_HEADERS_NAMES": true,
	"RESPONSE_CONTENT_TYPE": true, "RESPONSE_PROTOCOL": true,
	"RESPONSE_BODY": true, "RESPONSE_CONTENT_LENGTH": true,
}

// 允许携带 :选择器 的集合类检测变量（与 Coraza v3.7.0 RuleVariable.CanBeSelected() 严格一致）。
// 非集合变量携带 :selector 会被 Coraza 解析器直接拒载，必须在 ValidateInput 阶段拦截。
var selectableVariables = map[string]bool{
	"ARGS":                   true,
	"ARGS_GET":               true,
	"ARGS_POST":              true,
	"ARGS_NAMES":             true,
	"REQUEST_HEADERS":        true,
	"REQUEST_HEADERS_NAMES":  true,
	"REQUEST_COOKIES":        true,
	"REQUEST_COOKIES_NAMES":  true,
	"RESPONSE_HEADERS":       true,
	"RESPONSE_HEADERS_NAMES": true,
}

// 依赖请求体解析后才完整可用的检测变量基名集合（阶段 2）。
var bodyDependentVariables = map[string]bool{
	"REQUEST_BODY": true,
	"ARGS_POST":    true,
	"ARGS":         true,
	"ARGS_NAMES":   true,
}

// 依赖响应头就绪后才可用的检测变量基名集合（阶段 3）。
var responseHeaderVariables = map[string]bool{
	"RESPONSE_STATUS":        true,
	"RESPONSE_HEADERS":       true,
	"RESPONSE_HEADERS_NAMES": true,
	"RESPONSE_CONTENT_TYPE":  true,
	"RESPONSE_PROTOCOL":      true,
}

// 依赖响应体缓冲完成后才可用的检测变量基名集合（阶段 4）。
var responseBodyVariables = map[string]bool{
	"RESPONSE_BODY":           true,
	"RESPONSE_CONTENT_LENGTH": true,
}

func isResponseVariableBase(base string) bool {
	return responseHeaderVariables[base] || responseBodyVariables[base]
}

func variableMinPhase(v string) int {
	base, _, _ := strings.Cut(v, ":")
	switch {
	case responseBodyVariables[base]:
		return 4
	case responseHeaderVariables[base]:
		return 3
	case bodyDependentVariables[base]:
		return 2
	default:
		return 1
	}
}

// InferPhase 根据 target_variables 自动推导 Coraza 执行阶段：
// 按全部目标变量所需最小阶段取最大值：
// 响应体（RESPONSE_BODY / RESPONSE_CONTENT_LENGTH）→ 4；
// 响应头（RESPONSE_STATUS / RESPONSE_HEADERS / RESPONSE_HEADERS_NAMES / RESPONSE_CONTENT_TYPE / RESPONSE_PROTOCOL）→ 3；
// 请求体（REQUEST_BODY / ARGS_POST / ARGS / ARGS_NAMES）→ 2；
// 其余请求头/请求行变量（及空列表）→ 1。
func InferPhase(targetVariables []string) int {
	phase := 1
	for _, v := range targetVariables {
		if p := variableMinPhase(v); p > phase {
			phase = p
		}
	}
	return phase
}

// normalizeSecLangVariable 将历史上白名单保留的非 Coraza 原生别名规范化为 Coraza v3.7.0 合法变量，
// 保持旧 API/存量数据输入兼容，同时保证生成的 SecRule 100% 可被 Coraza 无错编译。
func normalizeSecLangVariable(v string) string {
	switch v {
	case "HTTP_USER_AGENT":
		return "REQUEST_HEADERS:User-Agent"
	case "CONTENT_TYPE":
		return "REQUEST_HEADERS:Content-Type"
	default:
		return v
	}
}

// 检测变量形态白名单：变量名[:选择器]，整体限定字符集。
// GenerateSecLang 将变量以 | 原样拼接进 SecRule 首参，不转义——
// 必须在此拒绝引号、空白与一切控制字符，否则可注入独立指令行（如 SecAction ctl:ruleEngine=Off）。
var variablePattern = regexp.MustCompile(`^[A-Z_]+(:[A-Za-z0-9_.-]+)?$`)

// AttackType / Tags 严格白名单：禁止反斜杠、引号、逗号与控制字符，防 Coraza SecLang 动作注入。
var tagPattern = regexp.MustCompile(`^[A-Za-z0-9._:/ -]{1,64}$`)

// 允许的动作
var allowedActions = map[string]bool{
	"LOG": true, "OBSERVE": true, "BLOCK": true,
}

// 危险内容模式（禁止出现在规则中）
var dangerousPatterns = []*regexp.Regexp{
	regexp.MustCompile(`(?i)exec\s*\(`),
	regexp.MustCompile(`(?i)@exec\b`),
	regexp.MustCompile(`(?i)@readFile\b`),
	regexp.MustCompile(`(?i)@pmFromFile\s+/`),
	regexp.MustCompile("(?i)`[^`]*`"), // 命令替换
	regexp.MustCompile(`\$\{[^}]*\}`),
	regexp.MustCompile(`(?i)/etc/passwd`),
	regexp.MustCompile(`(?i)/etc/shadow`),
}

// CustomRule 是自定义规则。
type CustomRule struct {
	ID              uuid.UUID `json:"id"`
	RuleID          int       `json:"rule_id"`
	Name            string    `json:"name"`
	Description     string    `json:"description"`
	AttackType      string    `json:"attack_type"`
	Severity        string    `json:"severity"`
	Phase           int       `json:"phase"`
	Operator        string    `json:"operator"`
	OperatorValue   string    `json:"operator_value"`
	TargetVariables []string  `json:"target_variables"`
	Action          string    `json:"action"`
	Tags            []string  `json:"tags"`
	// CNNVDIDs/CVEIDs 漏洞编号标注（CNNVD 兼容性 P1）：JSONB 数组列，
	// 空恒为 [] 非 null；取信「编号 ↔ 规则 ↔ 事件」交叉关联（设计 §2.1）。
	CNNVDIDs      []string `json:"cnnvd_ids"`
	CVEIDs        []string `json:"cve_ids"`
	Status        string   `json:"status"`
	ScopeType     string   `json:"scope_type"`
	ScopeIDs      []string `json:"scope_ids"`
	GeneratedRule string   `json:"generated_rule"`
	Version       int      `json:"version"`
}

// ValidateInput 校验自定义规则输入并生成 SecLang。
func ValidateInput(r *CustomRule) (generated string, err error) {
	// 规则 ID 范围
	if r.RuleID < UserCustomMin || r.RuleID > UserCustomMax {
		return "", fmt.Errorf("%w: 自定义规则ID必须在 %d-%d 之间", ErrIDOutOfRange, UserCustomMin, UserCustomMax)
	}
	// 名称：拒绝反斜杠、双引号与控制字符（防 Coraza parseActions 单/双引号边界逃逸）
	if r.Name == "" || len(r.Name) > 128 {
		return "", fmt.Errorf("%w: 规则名称不能为空且不超过128字符", ErrInvalidRule)
	}
	if strings.ContainsAny(r.Name, `\"`) || validation.ContainsControlChars(r.Name) {
		return "", fmt.Errorf("%w: 规则名称包含非法字符（禁止反斜杠、双引号与控制字符）", ErrInvalidRule)
	}
	// AttackType 严格白名单（非空时校验）
	if r.AttackType != "" {
		if strings.ContainsAny(r.AttackType, `\"`) || validation.ContainsControlChars(r.AttackType) || !tagPattern.MatchString(r.AttackType) {
			return "", fmt.Errorf("%w: 攻击类型格式非法 %q", ErrInvalidRule, r.AttackType)
		}
	}
	// Tags 严格白名单
	for _, t := range r.Tags {
		if strings.ContainsAny(t, `\"`) || validation.ContainsControlChars(t) || !tagPattern.MatchString(t) {
			return "", fmt.Errorf("%w: 规则标签格式非法 %q", ErrInvalidRule, t)
		}
	}
	// 操作符白名单
	op := strings.TrimSpace(r.Operator)
	if !allowedOperators[op] {
		return "", fmt.Errorf("%w: 不支持的操作符 %q", ErrInvalidRule, op)
	}
	// 操作值必填（除部分无值操作符）
	if op != "detectSQLi" && op != "detectXSS" && op != "validateUrlEncoding" && op != "validateUtf8Encoding" {
		if strings.TrimSpace(r.OperatorValue) == "" {
			return "", fmt.Errorf("%w: 操作符 %q 需要匹配内容", ErrInvalidRule, op)
		}
	}
	// 操作值嵌入双引号 SecLang 参数；引号、控制字符及尾部奇数个反斜杠会破坏指令边界，必须拒绝。
	if strings.ContainsAny(r.OperatorValue, "\"\r\n") || validation.ContainsControlChars(r.OperatorValue) {
		return "", fmt.Errorf("%w: 操作值包含非法 SecLang 控制字符", ErrInvalidRule)
	}
	if hasOddTrailingBackslashes(r.OperatorValue) {
		return "", fmt.Errorf("%w: 操作值不能以奇数个反斜杠结尾（会吞并 SecLang 闭合引号）", ErrInvalidRule)
	}
	// 危险内容检测（覆盖全部进入 SecLang 的自由文本面，含攻击类型、标签与检测变量）
	fullText := r.OperatorValue + " " + r.Name + " " + r.Description + " " + r.AttackType + " " + strings.Join(r.Tags, " ") + " " + strings.Join(r.TargetVariables, " ")
	for _, dp := range dangerousPatterns {
		if dp.MatchString(fullText) {
			return "", fmt.Errorf("%w: 规则包含禁止内容（命令执行/文件读取/危险引用）", ErrDangerousContent)
		}
	}
	// 正则语法校验（rx 操作符）
	if op == "rx" {
		if _, err := regexp.Compile(r.OperatorValue); err != nil {
			return "", fmt.Errorf("%w: 正则表达式语法错误: %v", ErrInvalidRule, err)
		}
	}
	// 检测变量白名单、集合选择器校验与请求/响应方向隔离
	if len(r.TargetVariables) == 0 {
		return "", fmt.Errorf("%w: 至少选择一个检测变量", ErrInvalidRule)
	}
	hasRequestVar := false
	hasResponseVar := false
	for _, v := range r.TargetVariables {
		// 先校验整体形态（拒绝空白/引号/管道符/分号/换行等 SecLang 元字符），再查白名单与选择器合法性
		if !variablePattern.MatchString(v) {
			return "", fmt.Errorf("%w: 检测变量格式非法 %q（仅允许 变量名[:选择器]）", ErrInvalidRule, v)
		}
		base, _, hasSelector := strings.Cut(v, ":")
		if !allowedVariables[base] {
			return "", fmt.Errorf("%w: 不支持的检测变量 %q", ErrInvalidRule, v)
		}
		if hasSelector && !selectableVariables[base] {
			return "", fmt.Errorf("%w: 检测变量 %q 不支持 :选择器 语法（仅集合类变量如 ARGS/REQUEST_HEADERS/RESPONSE_HEADERS 支持）", ErrInvalidRule, v)
		}
		if isResponseVariableBase(base) {
			hasResponseVar = true
		} else {
			hasRequestVar = true
		}
	}
	if hasRequestVar && hasResponseVar {
		return "", fmt.Errorf("%w: 不能在同一条规则中混选请求变量与响应变量（单条规则多变量为「或」逻辑，且请求与响应分属不同处理阶段，请拆分为两条独立规则）", ErrInvalidRule)
	}
	// 动作白名单
	action := strings.ToUpper(strings.TrimSpace(r.Action))
	if !allowedActions[action] {
		return "", fmt.Errorf("%w: 不支持的动作 %q（允许 LOG/OBSERVE/BLOCK）", ErrInvalidRule, action)
	}
	// 阶段：未指定或为 0 时按已校验的检测变量自动推导；显式提供 1-5 保持向后兼容，
	// 但不得低于所选变量的最小就绪阶段（避免规则静默永不命中）。
	if r.Phase < 0 || r.Phase > 5 {
		return "", fmt.Errorf("%w: 执行阶段必须在1至5之间", ErrInvalidRule)
	}
	requiredPhase := InferPhase(r.TargetVariables)
	if r.Phase == 0 {
		r.Phase = requiredPhase
	} else if r.Phase < requiredPhase {
		return "", fmt.Errorf("%w: 所选检测变量至少需要在阶段 %d 执行，当前阶段 %d 无法获取该变量", ErrInvalidRule, requiredPhase, r.Phase)
	}
	// 风险等级
	sev := strings.ToUpper(strings.TrimSpace(r.Severity))
	if sev != "CRITICAL" && sev != "ERROR" && sev != "WARNING" && sev != "NOTICE" {
		sev = "WARNING"
	}

	// 漏洞编号标注（CNNVD 兼容性 P1）：格式校验 + 大写归一 + 去重（就地规范化落库）
	cnnvdIDs, err := validation.NormalizeCNNVDIDs(r.CNNVDIDs)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrInvalidRule, err)
	}
	cveIDs, err := validation.NormalizeCVEIDs(r.CVEIDs)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrInvalidRule, err)
	}
	r.CNNVDIDs = cnnvdIDs
	r.CVEIDs = cveIDs

	// 生成 SecLang
	generated = GenerateSecLang(r.RuleID, r.Name, r.TargetVariables, op, r.OperatorValue, action, sev, r.Phase, r.AttackType, r.Tags)
	return generated, nil
}

// GenerateSecLang 生成 SecLang 规则文本（安全转义）。
func GenerateSecLang(ruleID int, name string, variables []string, operator, operatorValue, action, severity string, phase int, attackType string, tags []string) string {
	// 变量列表（兼容旧别名 HTTP_USER_AGENT / CONTENT_TYPE 归一为 Coraza v3.7.0 合法变量）
	normalizedVars := make([]string, len(variables))
	for i, v := range variables {
		normalizedVars[i] = normalizeSecLangVariable(v)
	}
	vars := strings.Join(normalizedVars, "|")
	// 操作表达式
	var opExpr string
	switch operator {
	case "detectSQLi", "detectXSS", "validateUrlEncoding", "validateUtf8Encoding":
		opExpr = "@" + operator
	default:
		opExpr = "@" + operator + " " + escapeSecLangArg(operatorValue)
	}
	// 动作
	var actionParts []string
	actionParts = append(actionParts, "id:"+strconv.Itoa(ruleID))
	actionParts = append(actionParts, "phase:"+strconv.Itoa(phase))
	switch action {
	case "BLOCK":
		actionParts = append(actionParts, "deny", "status:403", "log")
	case "OBSERVE":
		actionParts = append(actionParts, "pass", "log")
	default: // LOG
		actionParts = append(actionParts, "pass", "log")
	}
	actionParts = append(actionParts, "msg:'"+escapeSecLangString(name)+"'")
	actionParts = append(actionParts, "severity:'"+severity+"'")
	actionParts = append(actionParts, "tag:'jiuzhang-custom'")
	if attackType != "" && attackType != "OTHER" {
		actionParts = append(actionParts, "tag:'"+escapeSecLangString(attackType)+"'")
	}
	for _, t := range tags {
		actionParts = append(actionParts, "tag:'"+escapeSecLangString(t)+"'")
	}

	return fmt.Sprintf("SecRule %s \"%s\" \"%s\"", vars, opExpr, strings.Join(actionParts, ","))
}

// hasOddTrailingBackslashes 判断字符串是否以奇数个连续反斜杠结尾。
// Coraza cutQuotedString 在闭合双引号前遇到奇数个反斜杠会将其视作转义引号并吞并后续内容。
func hasOddTrailingBackslashes(s string) bool {
	count := 0
	for i := len(s) - 1; i >= 0 && s[i] == '\\'; i-- {
		count++
	}
	return count%2 == 1
}

// escapeSecLangArg 转义 SecLang 操作值参数（防注入）。
func escapeSecLangArg(s string) string {
	// 正则反斜杠是语义的一部分，不能像普通字符串那样加倍；引号、控制字符与尾部奇数个反斜杠
	// 由输入校验拒绝，此处做纵深兜底保证直接调用 GenerateSecLang 时仍不会破坏双引号参数边界。
	var b strings.Builder
	for _, c := range s {
		if c >= 0x20 && c != 0x7f && c != '"' {
			b.WriteRune(c)
		}
	}
	out := b.String()
	if hasOddTrailingBackslashes(out) {
		out = out[:len(out)-1]
	}
	return out
}

// escapeSecLangString 转义 SecLang 单引号字符串。
func escapeSecLangString(s string) string {
	// Coraza parseActions 仅检查前驱单字符是否为 '\'，双反斜杠在闭合单引号前仍会吞并引号；
	// 输入校验已拒绝反斜杠/双引号/控制字符，此处兜底剔除它们并转义单引号。
	var b strings.Builder
	for _, c := range s {
		if c < 0x20 || c == 0x7f || c == '\\' || c == '"' {
			continue
		}
		if c == '\'' {
			b.WriteString(`\'`)
			continue
		}
		b.WriteRune(c)
	}
	return b.String()
}

// Store 是自定义规则仓储。
type Store struct {
	db *pgxpool.Pool
}

// NewStore 创建仓储。
func NewStore(db *pgxpool.Pool) *Store {
	return &Store{db: db}
}

// Create 创建自定义规则。
func (s *Store) Create(ctx context.Context, r *CustomRule, createdBy uuid.UUID) error {
	generated, err := ValidateInput(r)
	if err != nil {
		return err
	}
	r.GeneratedRule = generated
	// ID 冲突检查（全库）
	var exists bool
	err = s.db.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM custom_rules WHERE rule_id = $1)`, r.RuleID).Scan(&exists)
	if err != nil {
		return err
	}
	if exists {
		return ErrIDConflict
	}
	tagsJSON := mustJSON(r.Tags)
	varsJSON := mustJSON(r.TargetVariables)
	scopeJSON := mustJSON(r.ScopeIDs)
	cnnvdJSON := mustJSON(r.CNNVDIDs)
	cveJSON := mustJSON(r.CVEIDs)
	err = s.db.QueryRow(ctx, `
INSERT INTO custom_rules (rule_id, name, description, attack_type, severity, phase, operator,
  operator_value, target_variables, action, tags, cnnvd_ids, cve_ids, status, scope_type, scope_ids, generated_rule, created_by)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12::jsonb,$13::jsonb,$14,$15,$16,$17,$18)
RETURNING id, version`,
		r.RuleID, r.Name, r.Description, r.AttackType, r.Severity, r.Phase, r.Operator,
		r.OperatorValue, varsJSON, r.Action, tagsJSON, cnnvdJSON, cveJSON, defaultStatus(r.Status), r.ScopeType, scopeJSON, r.GeneratedRule, createdBy,
	).Scan(&r.ID, &r.Version)
	if err != nil {
		if strings.Contains(err.Error(), "custom_rules_rule_id_key") {
			return ErrIDConflict
		}
		return err
	}
	return nil
}

// ruleColumns 规则查询列清单（与 scanRule/scanRuleRows 顺序一致）。
const ruleColumns = `id, rule_id, name, description, attack_type, severity, phase, operator, operator_value,
  target_variables, action, tags, cnnvd_ids, cve_ids, status, scope_type, scope_ids, generated_rule, version`

// GetByID 查询规则。
func (s *Store) GetByID(ctx context.Context, id uuid.UUID) (*CustomRule, error) {
	row := s.db.QueryRow(ctx, `
SELECT `+ruleColumns+`
FROM custom_rules WHERE id = $1`, id)
	return scanRule(row)
}

// List 分页查询。cnnvdID/cveID 非空时按编号精确反查（JSONB 包含匹配，走 GIN 索引）。
func (s *Store) List(ctx context.Context, keyword, status, cnnvdID, cveID string, page, pageSize int) ([]CustomRule, int64, error) {
	if page <= 0 {
		page = 1
	}
	if pageSize <= 0 || pageSize > 100 {
		pageSize = 20
	}
	where := "1=1"
	args := []interface{}{}
	argIdx := 1
	if keyword != "" {
		where += fmt.Sprintf(" AND (name ILIKE $%d OR description ILIKE $%d OR rule_id::text ILIKE $%d)", argIdx, argIdx, argIdx)
		args = append(args, "%"+keyword+"%")
		argIdx++
	}
	if status != "" {
		where += fmt.Sprintf(" AND status = $%d", argIdx)
		args = append(args, status)
		argIdx++
	}
	if cnnvdID != "" {
		where += fmt.Sprintf(" AND cnnvd_ids @> $%d::jsonb", argIdx)
		args = append(args, mustJSON([]string{cnnvdID}))
		argIdx++
	}
	if cveID != "" {
		where += fmt.Sprintf(" AND cve_ids @> $%d::jsonb", argIdx)
		args = append(args, mustJSON([]string{cveID}))
		argIdx++
	}
	var total int64
	if err := s.db.QueryRow(ctx, `SELECT count(*) FROM custom_rules WHERE `+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	query := `
SELECT ` + ruleColumns + `
FROM custom_rules WHERE ` + where + fmt.Sprintf(" ORDER BY rule_id LIMIT $%d OFFSET $%d", argIdx, argIdx+1)
	args = append(args, pageSize, (page-1)*pageSize)
	rows, err := s.db.Query(ctx, query, args...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	var out []CustomRule
	for rows.Next() {
		r, err := scanRuleRows(rows)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, *r)
	}
	return out, total, rows.Err()
}

// Update 更新规则。
func (s *Store) Update(ctx context.Context, r *CustomRule) error {
	generated, err := ValidateInput(r)
	if err != nil {
		return err
	}
	r.GeneratedRule = generated
	res, err := s.db.Exec(ctx, `
UPDATE custom_rules SET name=$1, description=$2, attack_type=$3, severity=$4, phase=$5,
  operator=$6, operator_value=$7, target_variables=$8, action=$9, tags=$10, cnnvd_ids=$11::jsonb,
  cve_ids=$12::jsonb, scope_type=$13, scope_ids=$14, generated_rule=$15, updated_at=now(), version=version+1
WHERE id=$16 AND version=$17`,
		r.Name, r.Description, r.AttackType, r.Severity, r.Phase, r.Operator, r.OperatorValue,
		mustJSON(r.TargetVariables), r.Action, mustJSON(r.Tags), mustJSON(r.CNNVDIDs), mustJSON(r.CVEIDs),
		r.ScopeType, mustJSON(r.ScopeIDs), r.GeneratedRule, r.ID, r.Version)
	if err != nil {
		return err
	}
	if res.RowsAffected() == 0 {
		return ErrNotFound
	}
	r.Version++
	return nil
}

// SetStatus 设置规则状态。
func (s *Store) SetStatus(ctx context.Context, id uuid.UUID, status string) error {
	res, err := s.db.Exec(ctx, `UPDATE custom_rules SET status=$1, updated_at=now(), version=version+1 WHERE id=$2`, status, id)
	if err != nil {
		return err
	}
	if res.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// ListEnabledSecLang 返回所有 ENABLED 自定义规则的 SecLang（按 rule_id 升序，确定性）。
func (s *Store) ListEnabledSecLang(ctx context.Context) ([]string, error) {
	rows, err := s.db.Query(ctx, `
SELECT generated_rule FROM custom_rules
WHERE status = 'ENABLED' AND generated_rule <> ''
ORDER BY rule_id ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var line string
		if err := rows.Scan(&line); err != nil {
			return nil, err
		}
		line = strings.TrimSpace(line)
		if line != "" {
			out = append(out, line)
		}
	}
	if out == nil {
		out = []string{}
	}
	return out, rows.Err()
}

// Delete 删除规则。
func (s *Store) Delete(ctx context.Context, id uuid.UUID) error {
	res, err := s.db.Exec(ctx, `DELETE FROM custom_rules WHERE id = $1`, id)
	if err != nil {
		return err
	}
	if res.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func scanRule(row pgx.Row) (*CustomRule, error) {
	var r CustomRule
	var vars, tags, cnnvd, cve, scope []byte
	err := row.Scan(&r.ID, &r.RuleID, &r.Name, &r.Description, &r.AttackType, &r.Severity,
		&r.Phase, &r.Operator, &r.OperatorValue, &vars, &r.Action, &tags, &cnnvd, &cve, &r.Status,
		&r.ScopeType, &scope, &r.GeneratedRule, &r.Version)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	fillJSONFields(&r, vars, tags, cnnvd, cve, scope)
	return &r, nil
}

func scanRuleRows(rows pgx.Rows) (*CustomRule, error) {
	var r CustomRule
	var vars, tags, cnnvd, cve, scope []byte
	err := rows.Scan(&r.ID, &r.RuleID, &r.Name, &r.Description, &r.AttackType, &r.Severity,
		&r.Phase, &r.Operator, &r.OperatorValue, &vars, &r.Action, &tags, &cnnvd, &cve, &r.Status,
		&r.ScopeType, &scope, &r.GeneratedRule, &r.Version)
	if err != nil {
		return nil, err
	}
	fillJSONFields(&r, vars, tags, cnnvd, cve, scope)
	return &r, nil
}

// fillJSONFields 反序列化 JSONB 列；编号字段空恒为 []（冻结契约：空为 [] 非 null）。
func fillJSONFields(r *CustomRule, vars, tags, cnnvd, cve, scope []byte) {
	r.TargetVariables = fromJSON(vars)
	r.Tags = fromJSON(tags)
	r.CNNVDIDs = fromJSON(cnnvd)
	if r.CNNVDIDs == nil {
		r.CNNVDIDs = []string{}
	}
	r.CVEIDs = fromJSON(cve)
	if r.CVEIDs == nil {
		r.CVEIDs = []string{}
	}
	r.ScopeIDs = fromJSON(scope)
}

func defaultStatus(s string) string {
	if s == "DISABLED" {
		return "DISABLED"
	}
	return "ENABLED"
}

func mustJSON(v []string) string {
	if len(v) == 0 {
		return "[]"
	}
	data, err := json.Marshal(v)
	if err != nil {
		// []string 序列化不会失败；兜底返回空数组而非损坏数据
		return "[]"
	}
	return string(data)
}

func fromJSON(data []byte) []string {
	if len(data) == 0 || string(data) == "[]" || string(data) == "null" {
		return nil
	}
	var out []string
	if err := json.Unmarshal(data, &out); err != nil {
		return nil
	}
	return out
}
