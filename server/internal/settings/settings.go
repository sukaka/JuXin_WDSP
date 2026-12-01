// Package settings 提供系统设置读取与更新。
package settings

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/netip"
	"path"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/jiuzhang-waf/server/internal/security"
	"github.com/jiuzhang-waf/server/internal/sysconsole"
	"github.com/jiuzhang-waf/server/internal/validation"
)

// ErrNotFound 设置不存在。
var ErrNotFound = errors.New("setting not found")

// Setting 是一条系统设置。
type Setting struct {
	ID          uuid.UUID       `json:"id"`
	Group       string          `json:"setting_group"`
	Key         string          `json:"setting_key"`
	Value       json.RawMessage `json:"setting_value"`
	ValueType   string          `json:"value_type"`
	IsSensitive bool            `json:"is_sensitive"`
	Description string          `json:"description"`
	UpdatedAt   time.Time       `json:"updated_at"`
	Version     int             `json:"version"`
}

// Service 是系统设置服务。
type Service struct {
	db *pgxpool.Pool
}

// NewService 创建设置服务。
func NewService(db *pgxpool.Pool) *Service {
	return &Service{db: db}
}

// GetString 读取字符串设置。
func (s *Service) GetString(ctx context.Context, group, key, def string) string {
	v, err := s.getValue(ctx, group, key)
	if err != nil {
		return def
	}
	var str string
	if err := json.Unmarshal(v, &str); err != nil {
		return def
	}
	return str
}

// GetStringWithSource 读取字符串设置并报告是否命中数据库记录（覆盖来源判定用）。
// 无记录返回 found=false；数据库错误如实返回，不静默回退默认值。
func (s *Service) GetStringWithSource(ctx context.Context, group, key string) (value string, found bool, err error) {
	v, err := s.getValue(ctx, group, key)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return "", false, nil
		}
		return "", false, err
	}
	str, err := scalarString(v)
	if err != nil {
		return "", false, err
	}
	return str, true, nil
}

// scalarString 将 JSON 标量转为字符串：字符串原样；布尔/数值按 JSON 文本返回
// （gateway_runtime 的 debug_cc_counter 等布尔开关以 value_type=boolean 落库，
// 发布通道按字符串消费）；对象/数组等复合值如实报错。
func scalarString(v json.RawMessage) (string, error) {
	var str string
	if err := json.Unmarshal(v, &str); err == nil {
		return str, nil
	}
	var scalar interface{}
	if err := json.Unmarshal(v, &scalar); err != nil {
		return "", fmt.Errorf("setting value is not a scalar: %w", err)
	}
	switch scalar.(type) {
	case bool, float64:
		return string(v), nil
	default:
		return "", fmt.Errorf("setting value is not a string or scalar")
	}
}

// SensitiveSettingKeys 秘密材料设置键清单（group:key）。
// 用途：1) 运行期写入（UpsertString）命中时强制 is_sensitive=true，List 不回显原文；
// 2) List/Update 审计对该清单内的键脱敏（兼容清单生效前已写入的 is_sensitive=false 行）。
// 与 guardconfig 快照脱敏（provider.go RedactGuardConfig）同一口径。
var SensitiveSettingKeys = map[string]bool{
	// 身份指纹盐 / TLS 会话票据密钥（明文，经系统设置 API 维护，随发布下发）
	"gateway_runtime:identity_salt":          true,
	"gateway_runtime:tls_session_ticket_key": true,
	// 文件签名密钥 / 扫描签名密钥 / Agent CA 材料（密文，由轮换/签发接口运行期写入）
	"gateway_runtime:api_file_signature_key":       true,
	"gateway_runtime:ai_crawl_labyrinth_key":       true,
	"gateway_runtime:api_sensitive_sample_keyring": true,
	"api_scan:signing_key":                   true,
	"api_authz:object_hmac_key":              true,
	"apm_agent:ca_material":                  true,
	"traffic_agent_ca:ca_material":           true,
	"ip_library:proxy_auth_encrypted":        true,
	"geoip:maxmind_license_key_encrypted":    true,
}

// isSensitiveSetting 判定设置是否敏感（DB 行标记或敏感键清单命中）。
func isSensitiveSetting(group, key string, rowSensitive bool) bool {
	return rowSensitive || SensitiveSettingKeys[group+":"+key]
}

// UpsertString 覆盖写入字符串设置（不存在则插入；命中则更新值并自增版本）。
// 用于运行期功能开关类设置（如 api_protection.mode），区别于管理界面带乐观锁的 Update。
// 命中 SensitiveSettingKeys 的键强制按敏感行写入（等价 UpsertSensitiveString）。
func (s *Service) UpsertString(ctx context.Context, group, key, value, description string, operatorID uuid.UUID) error {
	return s.upsertString(ctx, group, key, value, description, false, operatorID)
}

// CreateStringIfAbsent 原子地创建字符串设置；若设置已存在则保留现值并返回 false。
// 用于并发首次初始化：只有返回 true 的调用方可以使用自己生成的值，竞争失败者必须重新读取数据库赢家。
func (s *Service) CreateStringIfAbsent(ctx context.Context, group, key, value, description string, operatorID uuid.UUID) (bool, error) {
	sensitive := SensitiveSettingKeys[group+":"+key]
	raw, err := json.Marshal(value)
	if err != nil {
		return false, err
	}
	result, err := s.db.Exec(ctx, `
INSERT INTO system_settings (setting_group, setting_key, setting_value, value_type, is_sensitive, description, updated_by)
VALUES ($1, $2, $3::jsonb, 'string', $4, $5, $6)
ON CONFLICT (setting_group, setting_key) DO NOTHING`,
		group, key, string(raw), sensitive, description, operatorID)
	if err != nil {
		return false, err
	}
	return result.RowsAffected() == 1, nil
}

// CreateStringIfAbsentOrEmpty 原子地初始化字符串设置：
//   - 若设置行不存在则插入；
//   - 若设置行已存在且当前值为 JSON 空串 ""（迁移预置占位行）则仅在仍为空串时原位填充；
//   - 若已存在非空值则保留现值并返回 false，绝不覆盖既有密文或密钥材料。
func (s *Service) CreateStringIfAbsentOrEmpty(ctx context.Context, group, key, value, description string, operatorID uuid.UUID) (bool, error) {
	sensitive := SensitiveSettingKeys[group+":"+key]
	raw, err := json.Marshal(value)
	if err != nil {
		return false, err
	}
	result, err := s.db.Exec(ctx, `
INSERT INTO system_settings (setting_group, setting_key, setting_value, value_type, is_sensitive, description, updated_by)
VALUES ($1, $2, $3::jsonb, 'string', $4, $5, $6)
ON CONFLICT (setting_group, setting_key) DO UPDATE
SET setting_value = EXCLUDED.setting_value,
    is_sensitive  = EXCLUDED.is_sensitive,
    updated_by    = EXCLUDED.updated_by,
    updated_at    = now(),
    version       = system_settings.version + 1
WHERE system_settings.setting_value = '""'::jsonb`,
		group, key, string(raw), sensitive, description, operatorID)
	if err != nil {
		return false, err
	}
	return result.RowsAffected() == 1, nil
}

// UpsertSensitiveString 覆盖写入敏感字符串设置（is_sensitive=true，List 接口脱敏
// 不回显原文）。用于含口令的连接串类设置（如 apm:clickhouse_dsn）。
func (s *Service) UpsertSensitiveString(ctx context.Context, group, key, value, description string, operatorID uuid.UUID) error {
	return s.upsertString(ctx, group, key, value, description, true, operatorID)
}

func (s *Service) upsertString(ctx context.Context, group, key, value, description string, sensitive bool, operatorID uuid.UUID) error {
	// 秘密材料键统一按敏感行落库（调用方漏标时兜底，List/审计脱敏以该标记为准）
	sensitive = sensitive || SensitiveSettingKeys[group+":"+key]
	raw, err := json.Marshal(value)
	if err != nil {
		return err
	}
	_, err = s.db.Exec(ctx, `
INSERT INTO system_settings (setting_group, setting_key, setting_value, value_type, is_sensitive, description, updated_by)
VALUES ($1, $2, $3::jsonb, 'string', $4, $5, $6)
ON CONFLICT (setting_group, setting_key) DO UPDATE
SET setting_value = EXCLUDED.setting_value, is_sensitive = EXCLUDED.is_sensitive,
    updated_by = EXCLUDED.updated_by,
    updated_at = now(), version = system_settings.version + 1`,
		group, key, string(raw), sensitive, description, operatorID)
	return err
}

// UpsertBool 覆盖写入布尔设置（与 UpsertString 同语义，value_type='boolean'）。
// 用于运行期总开关类设置（如 apm:enabled）。
func (s *Service) UpsertBool(ctx context.Context, group, key string, value bool, description string, operatorID uuid.UUID) error {
	raw, err := json.Marshal(value)
	if err != nil {
		return err
	}
	_, err = s.db.Exec(ctx, `
INSERT INTO system_settings (setting_group, setting_key, setting_value, value_type, description, updated_by)
VALUES ($1, $2, $3::jsonb, 'boolean', $4, $5)
ON CONFLICT (setting_group, setting_key) DO UPDATE
SET setting_value = EXCLUDED.setting_value, updated_by = EXCLUDED.updated_by,
    updated_at = now(), version = system_settings.version + 1`,
		group, key, string(raw), description, operatorID)
	return err
}

// Delete 删除设置行（清除界面覆盖、回退环境变量兜底值用；不存在不报错）。
func (s *Service) Delete(ctx context.Context, group, key string) error {
	_, err := s.db.Exec(ctx,
		`DELETE FROM system_settings WHERE setting_group = $1 AND setting_key = $2`, group, key)
	return err
}

// GetBoolWithSource 读取布尔设置并报告是否命中数据库记录（镜像 GetStringWithSource，
// 覆盖来源判定用）。无记录返回 found=false；数据库错误如实返回，不静默回退默认值。
func (s *Service) GetBoolWithSource(ctx context.Context, group, key string) (value bool, found bool, err error) {
	v, err := s.getValue(ctx, group, key)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return false, false, nil
		}
		return false, false, err
	}
	var b bool
	if err := json.Unmarshal(v, &b); err != nil {
		return false, false, err
	}
	return b, true, nil
}

// GetInt 读取整数设置。
func (s *Service) GetInt(ctx context.Context, group, key string, def int) int {
	v, err := s.getValue(ctx, group, key)
	if err != nil {
		return def
	}
	var n int
	if err := json.Unmarshal(v, &n); err != nil {
		return def
	}
	return n
}

// GetFloat 读取浮点设置（JSON 数字；APM 告警比率阈值等小数值用）。
func (s *Service) GetFloat(ctx context.Context, group, key string, def float64) float64 {
	v, err := s.getValue(ctx, group, key)
	if err != nil {
		return def
	}
	var n float64
	if err := json.Unmarshal(v, &n); err != nil {
		return def
	}
	return n
}

// GetBool 读取布尔设置。
func (s *Service) GetBool(ctx context.Context, group, key string, def bool) bool {
	v, err := s.getValue(ctx, group, key)
	if err != nil {
		return def
	}
	var b bool
	if err := json.Unmarshal(v, &b); err != nil {
		return def
	}
	return b
}

func (s *Service) getValue(ctx context.Context, group, key string) (json.RawMessage, error) {
	var v json.RawMessage
	err := s.db.QueryRow(ctx,
		`SELECT setting_value FROM system_settings WHERE setting_group = $1 AND setting_key = $2`,
		group, key).Scan(&v)
	if err != nil {
		return nil, err
	}
	return v, nil
}

// PasswordPolicy 读取密码策略。
func (s *Service) PasswordPolicy(ctx context.Context) security.PasswordPolicy {
	def := security.DefaultPasswordPolicy()
	return security.PasswordPolicy{
		MinLength:        s.GetInt(ctx, "password", "min_length", def.MinLength),
		RequireUpper:     s.GetBool(ctx, "password", "require_uppercase", def.RequireUpper),
		RequireLower:     s.GetBool(ctx, "password", "require_lowercase", def.RequireLower),
		RequireDigit:     s.GetBool(ctx, "password", "require_digit", def.RequireDigit),
		RequireSpecial:   s.GetBool(ctx, "password", "require_special", def.RequireSpecial),
		HistoryCount:     s.GetInt(ctx, "password", "history_count", def.HistoryCount),
		ExpireDays:       s.GetInt(ctx, "password", "expire_days", def.ExpireDays),
		ExpireRemindDays: s.GetInt(ctx, "password", "expire_remind_days", def.ExpireRemindDays),
		CheckWeak:        s.GetBool(ctx, "password", "check_weak", def.CheckWeak),
	}
}

// LoginPolicy 是登录策略。
type LoginPolicy struct {
	MaxFailedAttempts    int
	LockMinutes          int
	CaptchaEnabled       bool
	CaptchaExpireSecs    int
	CaptchaCaseSensitive bool
	RateLimitPerMinute   int
	AllowMultiSession    bool
}

// LoginPolicy 读取登录策略。
func (s *Service) LoginPolicy(ctx context.Context) LoginPolicy {
	return LoginPolicy{
		MaxFailedAttempts:    s.GetInt(ctx, "login", "max_failed_attempts", 5),
		LockMinutes:          s.GetInt(ctx, "login", "lock_minutes", 15),
		CaptchaEnabled:       s.GetBool(ctx, "login", "captcha_enabled", true),
		CaptchaExpireSecs:    s.GetInt(ctx, "login", "captcha_expire_seconds", 120),
		CaptchaCaseSensitive: s.GetBool(ctx, "login", "captcha_case_sensitive", false),
		RateLimitPerMinute:   s.GetInt(ctx, "login", "rate_limit_per_minute", 10),
		AllowMultiSession:    s.GetBool(ctx, "login", "allow_multi_session", true),
	}
}

// SessionPolicyValues 读取会话策略（转换为 sessions.Policy 由 app 层完成）。
func (s *Service) SessionPolicyValues(ctx context.Context) (idleMin, absHours, maxPerUser int, allowMulti bool) {
	return s.GetInt(ctx, "session", "idle_timeout_minutes", 30),
		s.GetInt(ctx, "session", "absolute_timeout_hours", 8),
		s.GetInt(ctx, "session", "max_sessions_per_user", 5),
		s.GetBool(ctx, "login", "allow_multi_session", true)
}

// List 按分组列出设置（敏感值脱敏）。
func (s *Service) List(ctx context.Context, group string) ([]Setting, error) {
	var rows pgx.Rows
	var err error
	if group == "" {
		rows, err = s.db.Query(ctx, `
SELECT id, setting_group, setting_key, setting_value, value_type, is_sensitive, description, updated_at, version
FROM system_settings ORDER BY setting_group, setting_key`)
	} else {
		rows, err = s.db.Query(ctx, `
SELECT id, setting_group, setting_key, setting_value, value_type, is_sensitive, description, updated_at, version
FROM system_settings WHERE setting_group = $1 ORDER BY setting_key`, group)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Setting
	for rows.Next() {
		var st Setting
		if err := rows.Scan(&st.ID, &st.Group, &st.Key, &st.Value, &st.ValueType,
			&st.IsSensitive, &st.Description, &st.UpdatedAt, &st.Version); err != nil {
			return nil, err
		}
		if isSensitiveSetting(st.Group, st.Key, st.IsSensitive) {
			st.IsSensitive = true
			st.Value = json.RawMessage(`"********"`)
		}
		out = append(out, st)
	}
	return out, rows.Err()
}

// Update 更新设置（乐观锁 + 类型校验 + 数值范围校验）。
// 返回 sensitive 报告该设置是否为敏感行（DB 标记或 SensitiveSettingKeys 命中），
// 供调用方对审计摘要脱敏。
func (s *Service) Update(ctx context.Context, group, key string, value json.RawMessage, expectedVersion int, operatorID uuid.UUID) (bool, error) {
	// 校验值类型与设置存在性
	var valueType string
	var curVersion int
	var rowSensitive bool
	err := s.db.QueryRow(ctx,
		`SELECT value_type, version, is_sensitive FROM system_settings WHERE setting_group = $1 AND setting_key = $2`,
		group, key).Scan(&valueType, &curVersion, &rowSensitive)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return false, ErrNotFound
		}
		return false, err
	}
	if curVersion != expectedVersion {
		return false, fmt.Errorf("version conflict")
	}
	if err := validateValueType(valueType, value); err != nil {
		return false, err
	}
	if err := validateValueRange(group, key, valueType, value); err != nil {
		return false, err
	}
	if err := validateStringLen(group, key, valueType, value); err != nil {
		return false, err
	}
	if err := validateServerList(group, key, valueType, value); err != nil {
		return false, err
	}
	if err := validateCIDRList(group, key, valueType, value); err != nil {
		return false, err
	}
	if err := validateTproxyPassthroughAllowlist(group, key, valueType, value); err != nil {
		return false, err
	}
	res, err := s.db.Exec(ctx, `
UPDATE system_settings SET setting_value = $1, updated_by = $2, updated_at = now(), version = version + 1
WHERE setting_group = $3 AND setting_key = $4 AND version = $5`,
		value, operatorID, group, key, expectedVersion)
	if err != nil {
		return false, err
	}
	if res.RowsAffected() == 0 {
		return false, fmt.Errorf("version conflict")
	}
	return isSensitiveSetting(group, key, rowSensitive), nil
}

// settingValueRanges 数值类安全策略的取值范围（group:key → [min, max]）。
// 防 0/负数等异常值削弱安全控制（如 max_failed_attempts=0 关闭账号锁定、
// min_length=0 放行弱口令）；expire_days/history_count 的 0 为合法语义
// （不过期/不记历史，消费侧已按 0 特判），故下限取 0。
var settingValueRanges = map[string][2]int{
	"password:min_length":            {8, 128},
	"password:history_count":         {0, 50},
	"password:expire_days":           {0, 3650},
	"password:expire_remind_days":    {0, 365},
	"login:max_failed_attempts":      {1, 20},
	"login:lock_minutes":             {1, 1440},
	"login:captcha_expire_seconds":   {30, 3600},
	"login:rate_limit_per_minute":    {1, 10000},
	"session:idle_timeout_minutes":   {1, 1440},
	"session:absolute_timeout_hours": {1, 720},
	"session:max_sessions_per_user":  {1, 100},
	"logging:body_limit_kb":          {1, 1024},
	"logging:retention_days":         {1, 3650},
	// 阶段5 §十五：CC 自动封禁共享出口（NAT）风险检查（temporaryblocks/natguard.go 消费侧另有默认回落）
	"cc_auto_block:nat_identity_threshold": {2, 1000},
	"cc_auto_block:nat_block_minutes":      {1, 1440},
	// WDSP 暴露面判定引擎数值阈值（apiexposure/config.go 消费侧带同口径夹取回落）
	"exposure_engine:observation_days":         {1, 30},
	"exposure_engine:min_requests":             {1, 100000},
	"exposure_engine:min_days":                 {1, 30},
	"software_bypass:cpu_threshold_percent":    {1, 100},
	"software_bypass:memory_threshold_percent": {1, 100},
	"software_bypass:min_hold_seconds":         {1, 300},
	// Phase 9D-2：内核级 eBPF/XDP 快速丢包加速同步周期（1..300 秒）
	"xdp_acceleration:sync_interval_seconds": {1, 300},
}

// validateValueRange 校验数值类安全策略的取值范围（命中 settingValueRanges 的整数键，
// 以及 gateway_runtime / xdp_acceleration 的受控设置；错误信息含 "value must be"，handler 据此映射 400）。
func validateValueRange(group, key, valueType string, value json.RawMessage) error {
	if group == "xdp_acceleration" && key != "sync_interval_seconds" {
		return validateXDPAccelerationSetting(key, valueType, value)
	}
	if group == "gateway_runtime" && key == "credential_rate_per_minute" {
		return validateCredentialRatePerMinute(valueType, value)
	}
	if group == "gateway_runtime" && key == "tenant_rate_per_minute" {
		return validateTenantRatePerMinute(valueType, value)
	}
	if group == "gateway_runtime" && key == "action_rate_per_minute" {
		return validateActionRatePerMinute(valueType, value)
	}
	if group == "gateway_runtime" && key == "group_rate_per_minute" {
		return validateGroupRatePerMinute(valueType, value)
	}
	if group == "gateway_runtime" && key == "api_rate_limit_action" {
		return validateAPIRateLimitAction(valueType, value)
	}
	if group == "gateway_runtime" && key == "api_temp_block_seconds" {
		return validateAPITempBlockSeconds(valueType, value)
	}
	if group == "gateway_runtime" && key == "api_response_sample_ratio" {
		return validateResponseSampleRatio(valueType, value)
	}
	r, ok := settingValueRanges[group+":"+key]
	if !ok || valueType != "integer" {
		return nil
	}
	var n int
	if err := json.Unmarshal(value, &n); err != nil {
		return fmt.Errorf("value must be integer")
	}
	if n < r[0] || n > r[1] {
		return fmt.Errorf("value must be in range [%d, %d]（%s:%s）", r[0], r[1], group, key)
	}
	return nil
}

func validateCredentialRatePerMinute(valueType string, value json.RawMessage) error {
	if valueType != "string" {
		return nil
	}
	var raw string
	if err := json.Unmarshal(value, &raw); err != nil {
		return fmt.Errorf("value must be string")
	}
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 0 {
		return fmt.Errorf("value must be non-negative integer（gateway_runtime:credential_rate_per_minute）")
	}
	return nil
}

func validateTenantRatePerMinute(valueType string, value json.RawMessage) error {
	if valueType != "string" {
		return nil
	}
	var raw string
	if err := json.Unmarshal(value, &raw); err != nil {
		return fmt.Errorf("value must be string")
	}
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 0 {
		return fmt.Errorf("value must be non-negative integer（gateway_runtime:tenant_rate_per_minute）")
	}
	return nil
}

func validateActionRatePerMinute(valueType string, value json.RawMessage) error {
	if valueType != "string" {
		return nil
	}
	var raw string
	if err := json.Unmarshal(value, &raw); err != nil {
		return fmt.Errorf("value must be string")
	}
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 0 {
		return fmt.Errorf("value must be non-negative integer（gateway_runtime:action_rate_per_minute）")
	}
	return nil
}

func validateGroupRatePerMinute(valueType string, value json.RawMessage) error {
	if valueType != "string" {
		return nil
	}
	var raw string
	if err := json.Unmarshal(value, &raw); err != nil {
		return fmt.Errorf("value must be string")
	}
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 0 {
		return fmt.Errorf("value must be non-negative integer（gateway_runtime:group_rate_per_minute）")
	}
	return nil
}

func validateAPIRateLimitAction(valueType string, value json.RawMessage) error {
	if valueType != "string" {
		return nil
	}
	var raw string
	if err := json.Unmarshal(value, &raw); err != nil {
		return fmt.Errorf("value must be string")
	}
	switch strings.ToUpper(strings.TrimSpace(raw)) {
	case "", "RATE_LIMIT", "BLOCK", "TEMP_BLOCK":
		return nil
	default:
		return fmt.Errorf("value must be one of RATE_LIMIT, BLOCK, TEMP_BLOCK（gateway_runtime:api_rate_limit_action）")
	}
}

func validateAPITempBlockSeconds(valueType string, value json.RawMessage) error {
	if valueType != "string" {
		return nil
	}
	var raw string
	if err := json.Unmarshal(value, &raw); err != nil {
		return fmt.Errorf("value must be string")
	}
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 1 || n > 86400 {
		return fmt.Errorf("value must be integer in range [1, 86400]（gateway_runtime:api_temp_block_seconds）")
	}
	return nil
}

func validateResponseSampleRatio(valueType string, value json.RawMessage) error {
	if valueType != "string" {
		return nil
	}
	var raw string
	if err := json.Unmarshal(value, &raw); err != nil {
		return fmt.Errorf("value must be string")
	}
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	ratio, err := strconv.ParseFloat(raw, 64)
	if err != nil {
		return fmt.Errorf("value must be numeric in range [0, 1]（gateway_runtime:api_response_sample_ratio）")
	}
	if math.IsNaN(ratio) || math.IsInf(ratio, 0) || ratio < 0 || ratio > 1 {
		return fmt.Errorf("value must be in range [0, 1]（gateway_runtime:api_response_sample_ratio）")
	}
	return nil
}

// settingStringMaxLen 字符串类设置的取值长度上限（字节，group:key → max）。
// 防超大文本落库（如自定义阻断页面正文）；发布侧（gatewayconfig）与网关装配期
// 另有同口径硬上限校验，本表为保存期前置校验，给操作者即时 400 反馈。
var settingStringMaxLen = map[string]int{
	"block_response:html_title":   128,
	"block_response:html_body":    4096,
	"block_response:json_code":    128,
	"block_response:json_message": 512,
	// network 组 DNS/NTP 服务器列表（逗号分隔原文总长上限）、透明模式 TLS SNI 透传白名单与源站内网测试 CIDR 白名单
	"network:ntp_servers":                         255,
	"network:dns_servers":                         255,
	"network:tproxy_passthrough_allowlist":        4096,
	"network:upstream_test_allowed_private_cidrs": 2048,
	// 暴露面引擎：公网 DNS 服务器列表同口径；合作方出口网段为逗号分隔 CIDR 列表
	"exposure_engine:public_dns_servers":   255,
	"exposure_engine:partner_egress_cidrs": 2048,
	"software_bypass:session_cookie_names": 512,
	"xdp_acceleration:socket_path":         256,
}

// validateStringLen 校验字符串设置的取值长度上限（仅命中 settingStringMaxLen 的字符串键；
// 错误信息含 "value must be"，handler 据此映射 400）。
func validateStringLen(group, key, valueType string, value json.RawMessage) error {
	maxLen, ok := settingStringMaxLen[group+":"+key]
	if !ok || valueType != "string" {
		return nil
	}
	var s string
	if err := json.Unmarshal(value, &s); err != nil {
		return fmt.Errorf("value must be string")
	}
	if len(s) > maxLen {
		return fmt.Errorf("value must be at most %d bytes（%s:%s）", maxLen, group, key)
	}
	return nil
}

// serverListSettingKeys 逗号分隔主机列表类设置键（group:key；network 组 DNS/NTP
// 服务器）。列表语义：各项去空白、丢弃空项、每项须为合法 IP 或主机名
// （sysconsole.ValidHost 语义），项数上限 maxServerListItems；总长上限登记于
// settingStringMaxLen。空串合法（= 继承宿主机现状，不下发）。
var serverListSettingKeys = map[string]bool{
	"network:ntp_servers": true,
	"network:dns_servers": true,
	// 暴露面引擎公网视角 DNS 服务器（与 network 组同一主机列表语义）
	"exposure_engine:public_dns_servers": true,
}

// cidrListSettingKeys 逗号分隔 CIDR 列表类设置键（group:key）。列表语义：各项去空白、
// 丢弃空项、每项须为合法 CIDR（netip.ParsePrefix），项数上限 maxCIDRListItems；
// 总长上限登记于 settingStringMaxLen。空串合法（= 不配置）。
var cidrListSettingKeys = map[string]bool{
	"exposure_engine:partner_egress_cidrs":        true,
	"network:upstream_test_allowed_private_cidrs": true,
}

// maxCIDRListItems CIDR 列表项数上限（合作方出口网段与源站内网测试白名单为低频维护配置，32 项充足）。
const maxCIDRListItems = 32

// validateCIDRList 校验逗号分隔 CIDR 列表（仅命中 cidrListSettingKeys 的字符串键；
// 错误信息含 "value must be"，handler 据此映射 400）。
func validateCIDRList(group, key, valueType string, value json.RawMessage) error {
	if !cidrListSettingKeys[group+":"+key] || valueType != "string" {
		return nil
	}
	var s string
	if err := json.Unmarshal(value, &s); err != nil {
		return fmt.Errorf("value must be string")
	}
	items := 0
	for _, part := range strings.Split(s, ",") {
		p := strings.TrimSpace(part)
		if p == "" {
			continue
		}
		items++
		prefix, err := netip.ParsePrefix(p)
		if err != nil {
			return fmt.Errorf("value must be 逗号分隔的合法 CIDR 列表（%s:%s）: 第 %d 项 %q 非法", group, key, items, p)
		}
		if group == "network" && key == "upstream_test_allowed_private_cidrs" {
			if err := validation.ValidateAllowedPrivateUpstreamPrefix(prefix); err != nil {
				return fmt.Errorf("value must be 合法的内网源站 CIDR 白名单（%s:%s）: %v", group, key, err)
			}
		}
	}
	if items > maxCIDRListItems {
		return fmt.Errorf("value must be 至多 %d 项的 CIDR 列表（%s:%s）", maxCIDRListItems, group, key)
	}
	return nil
}

// maxServerListItems 单列表项数上限（与 netconfig/network.json 下发契约一致）。
const maxServerListItems = 4

// validateServerList 校验逗号分隔主机列表类设置（仅命中 serverListSettingKeys 的
// 字符串键；错误信息含 "value must be"，handler 据此映射 400）。
func validateServerList(group, key, valueType string, value json.RawMessage) error {
	if !serverListSettingKeys[group+":"+key] || valueType != "string" {
		return nil
	}
	var s string
	if err := json.Unmarshal(value, &s); err != nil {
		return fmt.Errorf("value must be string")
	}
	if _, err := sysconsole.ParseHostList(s, maxServerListItems); err != nil {
		return fmt.Errorf("value must be 逗号分隔的合法主机列表（%s:%s）: %v", group, key, err)
	}
	return nil
}

// validateTproxyPassthroughAllowlist 校验 network:tproxy_passthrough_allowlist：
// 允许空串、逗号/分号/换行分隔的域名列表或 JSON 字符串数组，每项须为精确域名或
// RFC 单级前导通配符（*.example.com），与 gateway/tproxyd 同口径。
func validateTproxyPassthroughAllowlist(group, key, valueType string, value json.RawMessage) error {
	if group != "network" || key != "tproxy_passthrough_allowlist" {
		return nil
	}
	var parts []string
	if valueType == "string" {
		var raw string
		if err := json.Unmarshal(value, &raw); err != nil {
			return fmt.Errorf("value must be string")
		}
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			return nil
		}
		if strings.HasPrefix(trimmed, "[") {
			if err := json.Unmarshal([]byte(trimmed), &parts); err != nil {
				return fmt.Errorf("value must be 合法域名列表或 JSON 字符串数组（%s:%s）", group, key)
			}
		} else {
			parts = strings.FieldsFunc(trimmed, func(r rune) bool {
				return r == ',' || r == ';' || r == '\n' || r == '\r'
			})
		}
	} else {
		if err := json.Unmarshal(value, &parts); err != nil {
			return fmt.Errorf("value must be 合法域名列表或 JSON 字符串数组（%s:%s）", group, key)
		}
	}
	for _, p := range parts {
		h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(p), "."))
		if h == "" {
			continue
		}
		if !validTproxyHostName(h) {
			return fmt.Errorf("value must be 合法域名或单级通配符 *.example.com（%s:%s）: 非法项 %q", group, key, p)
		}
	}
	return nil
}

func validTproxyHostName(h string) bool {
	if len(h) == 0 || len(h) > 253 {
		return false
	}
	base := h
	if strings.HasPrefix(h, "*.") {
		base = h[2:]
		if !strings.Contains(base, ".") {
			return false
		}
	}
	if len(base) == 0 || base[0] == '.' || base[len(base)-1] == '.' {
		return false
	}
	prevDot := false
	for _, r := range base {
		if r == '.' {
			if prevDot {
				return false
			}
			prevDot = true
			continue
		}
		prevDot = false
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '-', r == '_':
		default:
			return false
		}
	}
	return true
}

var xdpInterfaceNameRE = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,14}$`)

var xdpForbiddenVirtualPrefixes = []string{
	"docker", "br-", "veth", "virbr", "cni", "flannel", "cali", "tun", "tap", "wg",
}

// validateXDPAccelerationSetting 校验 xdp_acceleration 组除 sync_interval_seconds 外的受控键，
// 防止绕过 /api/v1/xdp-acceleration/config 直接写入非法 Socket 路径、挂载模式或虚拟网卡。
// 错误信息统一包含 "value must be"，与 settings handler 400 映射保持一致。
func validateXDPAccelerationSetting(key, valueType string, value json.RawMessage) error {
	switch key {
	case "socket_path":
		if valueType != "string" {
			return nil
		}
		var s string
		if err := json.Unmarshal(value, &s); err != nil {
			return fmt.Errorf("value must be string（xdp_acceleration:socket_path）")
		}
		if err := validateXDPSocketPath(s); err != nil {
			return err
		}
	case "attach_mode":
		if valueType != "string" {
			return nil
		}
		var mode string
		if err := json.Unmarshal(value, &mode); err != nil {
			return fmt.Errorf("value must be string（xdp_acceleration:attach_mode）")
		}
		switch mode {
		case "auto", "native", "generic":
			return nil
		default:
			return fmt.Errorf("value must be one of auto, native, generic（xdp_acceleration:attach_mode）")
		}
	case "interfaces":
		trimmed := strings.TrimSpace(string(value))
		if trimmed == "" || trimmed == "null" || !strings.HasPrefix(trimmed, "[") {
			return fmt.Errorf("value must be JSON array of physical NIC names（xdp_acceleration:interfaces）")
		}
		var ifaces []string
		if err := json.Unmarshal(value, &ifaces); err != nil {
			return fmt.Errorf("value must be JSON array of physical NIC names（xdp_acceleration:interfaces）")
		}
		if len(ifaces) > 16 {
			return fmt.Errorf("value must be at most 16 physical NIC names（xdp_acceleration:interfaces）")
		}
		seen := make(map[string]bool, len(ifaces))
		for _, raw := range ifaces {
			if raw == "" || !xdpInterfaceNameRE.MatchString(raw) {
				return fmt.Errorf("value must be valid physical NIC name（xdp_acceleration:interfaces）: 非法网卡 %q", raw)
			}
			lower := strings.ToLower(raw)
			if lower == "lo" {
				return fmt.Errorf("value must be physical NIC name, rejecting loopback lo（xdp_acceleration:interfaces）")
			}
			for _, pfx := range xdpForbiddenVirtualPrefixes {
				if strings.HasPrefix(lower, pfx) {
					return fmt.Errorf("value must be physical NIC name, rejecting virtual interface %q（xdp_acceleration:interfaces）", raw)
				}
			}
			if seen[raw] {
				return fmt.Errorf("value must be unique physical NIC names（xdp_acceleration:interfaces）: 重复网卡 %q", raw)
			}
			seen[raw] = true
		}
	}
	return nil
}

func validateXDPSocketPath(s string) error {
	const (
		pfxCaddy = "/var/run/caddy/sidecars/"
		pfxRun   = "/run/jiuzhang/"
	)
	if s == "" || len(s) > 256 {
		return fmt.Errorf("value must be valid unix socket path within 1..256 chars（xdp_acceleration:socket_path）")
	}
	for _, r := range s {
		if r < 0x20 || r == 0x7f || r == ' ' || r == '\t' || r == '\\' {
			return fmt.Errorf("value must be valid unix socket path without whitespace or control chars（xdp_acceleration:socket_path）")
		}
	}
	lower := strings.ToLower(s)
	if strings.Contains(lower, "://") ||
		strings.HasPrefix(lower, "http:") ||
		strings.HasPrefix(lower, "https:") ||
		strings.HasPrefix(lower, "tcp:") ||
		strings.HasPrefix(lower, "unix:") {
		return fmt.Errorf("value must be local unix socket path without URL scheme（xdp_acceleration:socket_path）")
	}
	if strings.Contains(s, "..") || strings.Contains(s, "//") || strings.HasSuffix(s, "/") {
		return fmt.Errorf("value must be normalized unix socket file path without '..'（xdp_acceleration:socket_path）")
	}
	allowed := (strings.HasPrefix(s, pfxCaddy) && len(s) > len(pfxCaddy)) ||
		(strings.HasPrefix(s, pfxRun) && len(s) > len(pfxRun))
	if !allowed {
		return fmt.Errorf("value must be under %s or %s（xdp_acceleration:socket_path）", pfxCaddy, pfxRun)
	}
	cleaned := path.Clean(s)
	allowedClean := (strings.HasPrefix(cleaned, pfxCaddy) && len(cleaned) > len(pfxCaddy)) ||
		(strings.HasPrefix(cleaned, pfxRun) && len(cleaned) > len(pfxRun))
	if cleaned != s || !allowedClean {
		return fmt.Errorf("value must be clean unix socket path inside allowed directory（xdp_acceleration:socket_path）")
	}
	return nil
}

// validateValueType 校验 JSON 值与声明类型一致。
func validateValueType(valueType string, value json.RawMessage) error {
	switch valueType {
	case "integer":
		var n int
		if err := json.Unmarshal(value, &n); err != nil {
			return fmt.Errorf("value must be integer")
		}
	case "boolean":
		var b bool
		if err := json.Unmarshal(value, &b); err != nil {
			return fmt.Errorf("value must be boolean")
		}
	case "string":
		var str string
		if err := json.Unmarshal(value, &str); err != nil {
			return fmt.Errorf("value must be string")
		}
	default:
		var any interface{}
		if err := json.Unmarshal(value, &any); err != nil {
			return fmt.Errorf("value must be valid json")
		}
	}
	return nil
}

// AllowedSettingKeys 返回允许通过接口修改的设置键白名单（防注入未知设置）。
var AllowedSettingKeys = map[string]bool{
	"password:min_length": true, "password:require_uppercase": true,
	"password:require_lowercase": true, "password:require_digit": true,
	"password:require_special": true, "password:history_count": true,
	"password:expire_days": true, "password:expire_remind_days": true,
	"password:check_weak":       true,
	"login:max_failed_attempts": true, "login:lock_minutes": true,
	"login:captcha_enabled": true, "login:captcha_expire_seconds": true,
	"login:captcha_case_sensitive": true, "login:rate_limit_per_minute": true,
	"login:allow_multi_session":    true,
	"session:idle_timeout_minutes": true, "session:absolute_timeout_hours": true,
	"session:revoke_on_password_change": true, "session:max_sessions_per_user": true,
	"session:cookie_samesite": true,
	"display:system_name":     true, "display:system_short_name": true,
	"display:login_title": true, "display:support_info": true,
	"display:default_timezone": true, "display:default_language": true,
	// 全量访问日志（二期）：logging 组
	"logging:access_log_enabled": true, "logging:capture_request_headers": true,
	"logging:capture_request_body": true, "logging:capture_response_headers": true,
	"logging:capture_response_body": true, "logging:body_limit_kb": true,
	"logging:retention_days": true,
	// syslog 外发（三期）：logging 组
	"logging:syslog_enabled": true, "logging:syslog_protocol": true,
	"logging:syslog_address": true, "logging:syslog_facility": true,
	"logging:syslog_forward_security_events":       true,
	"logging:syslog_forward_access_control_events": true,
	"logging:syslog_forward_access_logs":           true,
	"logging:syslog_forward_operation_audits":      true,
	"logging:syslog_forward_login_logs":            true,
	"logging:syslog_forward_system_alerts":         true,
	// 告警通知外发（一期）：notify 组通知层风暴抑制参数
	"notify:notify_rate_limit_per_minute": true, "notify:notify_mute_minutes": true,
	"notify:notify_group_window_seconds": true, "notify:notify_resolved": true,
	// 告警通知外发（二期）：notify 组安全事件聚合告警阈值
	"notify:notify_security_spike_threshold": true, "notify:notify_cc_spike_threshold": true,
	// 阶段8 / WDSP：API 学习自动化调优（learningjobs 消费侧带校验与默认回落）
	"api_learning:sweep_interval_seconds": true, "api_learning:min_valid_samples": true,
	"api_learning:min_unique_ips": true, "api_learning:min_unique_identities": true,
	"api_learning:min_learning_duration_seconds": true, "api_learning:max_learning_duration_seconds": true,
	"api_learning:minimum_success_ratio": true, "api_learning:auto_start_on_confirm": true,
	// 阶段8 / WDSP：网关运行时设置（发布通道下发；非法值中止发布）
	"gateway_runtime:behavior_store": true, "gateway_runtime:behavior_store_ttl_seconds": true,
	"gateway_runtime:identity_salt": true, "gateway_runtime:tls_session_ticket_key": true,
	"gateway_runtime:credential_ip_spread_limit":   true,
	"gateway_runtime:credential_concurrency_limit": true, "gateway_runtime:credential_rate_per_minute": true,
	"gateway_runtime:tenant_rate_per_minute": true, "gateway_runtime:action_rate_per_minute": true,
	"gateway_runtime:group_rate_per_minute": true, "gateway_runtime:api_write_rate_per_minute": true,
	"gateway_runtime:api_rate_limit_action": true, "gateway_runtime:api_temp_block_seconds": true,
	"gateway_runtime:api_response_fail_policy": true, "gateway_runtime:api_response_capture_max_bytes": true,
	"gateway_runtime:api_response_sample_ratio": true,
	"gateway_runtime:api_llm_allowed_models":    true,
	"gateway_runtime:api_grpc_max_frame_bytes":  true, "gateway_runtime:api_grpc_allow_compression": true,
	// NG-AZ-02：节点心跳周期（0=关闭或 30~300s）与授权快照时钟漂移上限（10~300s，缺省 60）
	"gateway_runtime:api_node_heartbeat_seconds": true, "gateway_runtime:authz_clock_skew_max_seconds": true,
	"gateway_runtime:api_file_watermark_enabled": true, "gateway_runtime:api_file_watermark_template": true,
	"gateway_runtime:api_file_watermark_content_types": true, "gateway_runtime:api_file_watermark_json_key": true,
	"gateway_runtime:api_file_watermark_include_inline_html": true,
	// 阶段8 §36 限流下发面：配额/对象/分页/批量阈值（种子见迁移 000152；
	// 字符串数值，空串 = 不启用不下发，发布侧 guardconfig 解析校验，非法值中止发布）
	"gateway_runtime:api_quota_per_hour": true, "gateway_runtime:api_quota_per_day": true,
	"gateway_runtime:object_rate_per_minute": true, "gateway_runtime:max_page_size": true,
	"gateway_runtime:max_batch_size": true,
	// 阶段5 §十七 CC_EXACT 探针：CC 计数调试回显端点开关（种子见迁移 000157；
	// 端点仅回环/内网可访问且不回显键材料，缺省 true 使发布后冒烟开箱可用）
	"gateway_runtime:debug_cc_counter": true,
	// 阶段8 / WDSP：数据出境本土地区配置（apigeo 消费侧校验）
	"api_data:home_regions": true,
	// 阶段8 / WDSP：文件批量下载风险阈值（apifiles 风险规则）
	"api_data:file_bulk_download_threshold": true,
	// 阶段8 / WDSP：文件签名验证时间窗（apifiles 签名验证）
	"api_data:file_signature_max_age_days": true,
	// 阶段5 §5.1：自定义 429/阻断响应页面（发布通道下发网关 block_response 段；
	// 字符串长度上限见 settingStringMaxLen，空串 = 网关内置默认模板）
	"block_response:html_title": true, "block_response:html_body": true,
	"block_response:json_code": true, "block_response:json_message": true,
	// APM 端点性能告警阈值（systemalerts/endpoint_perf.go 消费侧带区间校验与默认回落；种子见迁移 000089）
	"apm_alert:endpoint_p95_ms": true, "apm_alert:endpoint_error_rate": true,
	"apm_alert:min_requests": true, "apm_alert:sustain_minutes": true,
	// APM 数据面采集滞后阈值（systemalerts/ingest_lag.go 消费侧带区间校验与默认回落；种子见迁移 000094）
	"apm_alert:ingest_lag_seconds": true,
	// APM 深度诊断 kill switch（阶段4；种子见迁移 000093——专用接口
	// POST /apm/diagnostics/kill-switch 之外，允许经系统设置 Update API 在线调整）
	"apm_diagnostics:kill_switch": true,
	// 节点 DNS/NTP 服务器（种子见迁移 000162；保存/重写 sidecars/network.json 时
	// netconfig 直查合并下发；逗号分隔主机列表校验见 validateServerList，
	// 空串 = 继承宿主机现状不下发）及透明模式 TLS SNI 透传白名单（迁移 000234；
	// 逗号/换行分隔或 JSON 字符串数组，支持 *.example.com 单级通配符）
	"network:ntp_servers": true, "network:dns_servers": true,
	"network:tproxy_passthrough_allowlist":        true,
	"network:upstream_test_allow_private":         true,
	"network:upstream_test_allowed_private_cidrs": true,
	// 阶段5 §十五：CC 自动封禁共享出口（NAT）风险检查（种子见迁移 000153；
	// 消费侧 temporaryblocks/natguard.go 带默认值与区间回落）
	"cc_auto_block:nat_guard_enabled": true, "cc_auto_block:nat_identity_threshold": true,
	"cc_auto_block:nat_block_minutes": true,
	// WDSP 暴露面判定引擎（apiexposure；种子见迁移 000190。观察窗/阈值数值区间见
	// settingValueRanges；合作方出口网段 CIDR 列表校验见 validateCIDRList；
	// 公网 DNS 服务器主机列表校验见 validateServerList）
	"exposure_engine:observation_days": true, "exposure_engine:partner_egress_cidrs": true,
	"exposure_engine:public_dns_servers": true, "exposure_engine:min_requests": true,
	"exposure_engine:min_days": true,
	// 节点软件旁路与 HTTP 会话监控（迁移 000194；发布通道下发网关，阈值越界拒绝）
	"software_bypass:enabled": true, "software_bypass:cpu_threshold_percent": true,
	"software_bypass:memory_threshold_percent": true, "software_bypass:min_hold_seconds": true,
	"software_bypass:session_cookie_names": true,
}
