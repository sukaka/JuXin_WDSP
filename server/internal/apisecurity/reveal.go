// reveal.go 敏感字段单条按需揭秘接口（POST /api/v1/api-security/sensitive-fields/{id}/reveal）。
//
// 安全纪律：
//   - 仅支持单条按 ID 揭秘，且必须 POST（强制走认证 + CSRF + Origin 校验）；
//   - 响应头强制 Cache-Control: no-store 与 Pragma: no-cache；
//   - 权限在 Handler 内显式校验 api_data.raw_sample.read 与 api_runtime.read，越权拒绝同样写审计；
//   - 全结果（成功 / 越权 / 非法 ID / 不存在 / 无密文 / 密钥不可用 / 解密失败）均写入 operation_audits；
//   - 成功路径遵循 audit-before-return：审计写库及持久降级均失败时拒绝返回明文（500）；
//   - 审计摘要为合法 JSON 对象，严禁包含 raw_sample、sealed_sample 或任何私钥/密钥材料。
package apisecurity

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jiuzhang-waf/server/internal/audits"
	"github.com/jiuzhang-waf/server/internal/authz"
	"github.com/jiuzhang-waf/server/internal/middleware"
	"github.com/jiuzhang-waf/server/internal/response"
)

const (
	// PermSensitiveRawRead 单条按需查看敏感数据未脱敏原文权限点（迁移 000260，仅授予 SECURITY_ADMIN）。
	PermSensitiveRawRead = "api_data.raw_sample.read"

	auditActionRevealRawSample = "reveal_raw_sample"
	auditObjectSensitiveField  = "api_sensitive_field"
	maxAuditObjectNameRunes    = 255
	maxAuditObjectIDLen        = 64
)

// RevealSensitiveFieldResponse 单条敏感字段未脱敏原始样本揭秘响应。
type RevealSensitiveFieldResponse struct {
	ID             uuid.UUID `json:"id"`
	EndpointID     uuid.UUID `json:"endpoint_id"`
	EndpointKey    string    `json:"endpoint_key"`
	Direction      string    `json:"direction"`
	StructuredPath string    `json:"structured_path"`
	DataType       string    `json:"data_type"`
	MaskedSample   string    `json:"masked_sample"`
	RawSample      string    `json:"raw_sample"`
	Truncated      bool      `json:"truncated"`
	RevealedAt     string    `json:"revealed_at"`
	AuditRecorded  bool      `json:"audit_recorded"`
}

// revealAuditSummary 揭秘操作审计 JSON 摘要（严禁出现 raw_sample/sealed_sample/私钥，
// 且键名避免命中 audits.sensitiveFields 以保留完整可审计上下文）。
type revealAuditSummary struct {
	Outcome         string   `json:"outcome"`
	ActorRoles      []string `json:"actor_roles"`
	FieldID         string   `json:"field_id,omitempty"`
	EndpointID      string   `json:"endpoint_id,omitempty"`
	EndpointKey     string   `json:"endpoint_key,omitempty"`
	Direction       string   `json:"direction,omitempty"`
	StructuredPath  string   `json:"structured_path,omitempty"`
	DataType        string   `json:"data_type,omitempty"`
	DetectionSource string   `json:"detection_source,omitempty"`
	MaskedSample    string   `json:"masked_sample,omitempty"`
	SampleLength    *int     `json:"sample_length,omitempty"`
	Truncated       *bool    `json:"truncated,omitempty"`
	KeyID           string   `json:"key_id,omitempty"`
	SourceEventID   string   `json:"source_event_id,omitempty"`
}

// RevealSensitiveFieldSample POST /api/v1/api-security/sensitive-fields/{id}/reveal
func (h *Handler) RevealSensitiveFieldSample(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")

	p := authz.PrincipalFrom(r.Context())
	if p == nil {
		response.Error(w, r, http.StatusUnauthorized, response.CodeUnauthenticated, "未登录或会话已过期")
		return
	}

	rawID := strings.TrimSpace(r.PathValue("id"))
	safeObjID := truncateASCII(rawID, maxAuditObjectIDLen)
	roles := append([]string{}, p.Roles...)
	if roles == nil {
		roles = []string{}
	}

	// 1. 显式鉴权（无权同样记录 HIGH 审计后返 403）
	if !p.HasPermission(PermSensitiveRawRead) || !p.HasPermission("api_runtime.read") {
		_ = h.recordRevealAudit(r, p, safeObjID, safeObjID, revealAuditSummary{
			Outcome:    "DENIED",
			ActorRoles: roles,
			FieldID:    safeObjID,
		}, audits.ResultFailure, "无权查看未脱敏敏感样本", audits.RiskHigh)
		response.Error(w, r, http.StatusForbidden, response.CodePermissionDenied, "无权查看未脱敏敏感样本")
		return
	}

	// 2. 校验路径 UUID
	id, err := uuid.Parse(rawID)
	if err != nil {
		_ = h.recordRevealAudit(r, p, safeObjID, safeObjID, revealAuditSummary{
			Outcome:    "INVALID_ID",
			ActorRoles: roles,
			FieldID:    safeObjID,
		}, audits.ResultFailure, "无效的敏感字段ID", audits.RiskHigh)
		response.Error(w, r, http.StatusBadRequest, response.CodeInvalidArgument, "无效的敏感字段ID")
		return
	}

	if h.sensitiveFields == nil {
		_ = h.recordRevealAudit(r, p, id.String(), id.String(), revealAuditSummary{
			Outcome:    "INTERNAL_ERROR",
			ActorRoles: roles,
			FieldID:    id.String(),
		}, audits.ResultFailure, "敏感字段仓储未装配", audits.RiskHigh)
		response.Error(w, r, http.StatusInternalServerError, response.CodeInternalError, "敏感字段仓储未装配")
		return
	}

	// 3. 查询单条敏感字段记录（含密文列，内部视图不外泄）
	field, err := h.sensitiveFields.GetSensitiveFieldForReveal(r.Context(), id)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			_ = h.recordRevealAudit(r, p, id.String(), id.String(), revealAuditSummary{
				Outcome:    "NOT_FOUND",
				ActorRoles: roles,
				FieldID:    id.String(),
			}, audits.ResultFailure, "敏感字段记录不存在", audits.RiskHigh)
			response.Error(w, r, http.StatusNotFound, response.CodeResourceNotFound, "敏感字段记录不存在")
			return
		}
		_ = h.recordRevealAudit(r, p, id.String(), id.String(), revealAuditSummary{
			Outcome:    "INTERNAL_ERROR",
			ActorRoles: roles,
			FieldID:    id.String(),
		}, audits.ResultFailure, "读取敏感字段记录失败", audits.RiskHigh)
		response.InternalError(w, r, err)
		return
	}

	objName := formatSensitiveFieldObjectName(field)
	riskLevel := revealAuditRiskLevel(field.DataType)
	baseSummary := revealAuditSummary{
		ActorRoles:      roles,
		FieldID:         field.ID.String(),
		EndpointID:      field.EndpointID.String(),
		EndpointKey:     field.EndpointKey,
		Direction:       field.Direction,
		StructuredPath:  field.StructuredPath,
		DataType:        field.DataType,
		DetectionSource: field.DetectionSource,
		MaskedSample:    field.MaskedSample,
		SourceEventID:   extractSourceEventID(field.SourceDetail),
	}

	// 4. 无密封密文样本 → 409
	if strings.TrimSpace(field.SealedSample) == "" {
		s := baseSummary
		s.Outcome = "NO_SAMPLE"
		_ = h.recordRevealAudit(r, p, field.ID.String(), objName, s,
			audits.ResultFailure, "该字段暂无可查看的加密原始样本", riskLevel)
		response.Error(w, r, http.StatusConflict, response.CodeResourceConflict, "该字段暂无可查看的加密原始样本")
		return
	}

	// 5. 解封器未装配 → 503
	if h.sampleOpener == nil {
		s := baseSummary
		s.Outcome = "KEY_UNAVAILABLE"
		_ = h.recordRevealAudit(r, p, field.ID.String(), objName, s,
			audits.ResultFailure, "敏感样本解密密钥未配置或不可用", riskLevel)
		response.Error(w, r, http.StatusServiceUnavailable, response.CodeServiceUnavailable, "敏感样本解密密钥未配置或不可用")
		return
	}

	// 6. 使用管理面私钥按绑定 AAD（direction + structured_path）解封
	payload, kid, err := h.sampleOpener.OpenSample(r.Context(), field.SealedSample, field.Direction, field.StructuredPath)
	if err != nil {
		s := baseSummary
		s.KeyID = kid
		if errors.Is(err, ErrSampleKeyUnavailable) {
			s.Outcome = "KEY_UNAVAILABLE"
			_ = h.recordRevealAudit(r, p, field.ID.String(), objName, s,
				audits.ResultFailure, "敏感样本解密密钥未配置或不可用", riskLevel)
			response.Error(w, r, http.StatusServiceUnavailable, response.CodeServiceUnavailable, "敏感样本解密密钥未配置或不可用")
			return
		}
		s.Outcome = "DECRYPT_FAILED"
		_ = h.recordRevealAudit(r, p, field.ID.String(), objName, s,
			audits.ResultFailure, "加密样本解密失败或密钥已轮换", riskLevel)
		response.Error(w, r, http.StatusUnprocessableEntity, response.CodeInvalidArgument, "加密样本解密失败或密钥已轮换")
		return
	}

	// 7. 成功路径强制 audit-before-return：审计写库及持久降级均彻底失败时拒绝返回明文（500）
	sampleLen := utf8.RuneCountInString(payload.Value)
	truncated := payload.Truncated
	okSummary := baseSummary
	okSummary.Outcome = "REVEALED"
	okSummary.SampleLength = &sampleLen
	okSummary.Truncated = &truncated
	okSummary.KeyID = kid
	if err := h.recordRevealAudit(r, p, field.ID.String(), objName, okSummary,
		audits.ResultSuccess, "", riskLevel); err != nil {
		response.Error(w, r, http.StatusInternalServerError, response.CodeInternalError, "操作审计记录失败，已拒绝返回未脱敏数据")
		return
	}

	response.JSON(w, r, http.StatusOK, RevealSensitiveFieldResponse{
		ID:             field.ID,
		EndpointID:     field.EndpointID,
		EndpointKey:    field.EndpointKey,
		Direction:      field.Direction,
		StructuredPath: field.StructuredPath,
		DataType:       field.DataType,
		MaskedSample:   field.MaskedSample,
		RawSample:      payload.Value,
		Truncated:      payload.Truncated,
		RevealedAt:     time.Now().UTC().Format(time.RFC3339),
		AuditRecorded:  true,
	})
}

// recordRevealAudit 同步记录敏感样本揭秘审计（支持 FailureReason + context.WithoutCancel）。
// 使用 h.audits.Record 直接返回持久化结果：*audits.Service.Record 已内置 DB + 本地持久 JSONL 降级队列，
// 仅当 DB 与本地队列均失败时才返回错误，从而确保成功路径可 fail-closed 拒绝返回明文。
func (h *Handler) recordRevealAudit(
	r *http.Request,
	p *authz.Principal,
	objID, objName string,
	summary revealAuditSummary,
	result, failureReason, risk string,
) error {
	if h.audits == nil || p == nil {
		return errors.New("audit recorder is not configured")
	}
	afterBytes, err := json.Marshal(summary)
	if err != nil {
		return err
	}
	return h.audits.Record(context.WithoutCancel(r.Context()), audits.RecordInput{
		UserID:        &p.UserID,
		Username:      p.Username,
		SourceIP:      middleware.RemoteIP(r),
		ConnectionIP:  middleware.ConnectionIP(r),
		UserAgent:     r.UserAgent(),
		Module:        "api_security",
		Action:        auditActionRevealRawSample,
		ObjectType:    auditObjectSensitiveField,
		ObjectID:      truncateASCII(objID, maxAuditObjectIDLen),
		ObjectName:    truncateRunes(objName, maxAuditObjectNameRunes),
		BeforeSummary: "",
		AfterSummary:  string(afterBytes),
		Result:        result,
		FailureReason: failureReason,
		RiskLevel:     risk,
		RequestID:     response.RequestIDFrom(r),
	})
}

func formatSensitiveFieldObjectName(f *SensitiveFieldForReveal) string {
	if f == nil {
		return ""
	}
	parts := []string{}
	if ep := strings.TrimSpace(f.EndpointKey); ep != "" {
		parts = append(parts, ep)
	}
	if dir := strings.TrimSpace(f.Direction); dir != "" {
		parts = append(parts, dir)
	}
	if sp := strings.TrimSpace(f.StructuredPath); sp != "" {
		parts = append(parts, sp)
	}
	if len(parts) == 0 {
		return f.ID.String()
	}
	return truncateRunes(strings.Join(parts, " | "), maxAuditObjectNameRunes)
}

func revealAuditRiskLevel(dataType string) string {
	switch strings.ToLower(strings.TrimSpace(dataType)) {
	case "credential", "password", "passwd", "pwd", "token", "jwt", "secret",
		"api_key", "apikey", "access_key", "private_key", "auth", "authorization":
		return audits.RiskCritical
	default:
		return audits.RiskHigh
	}
}

func extractSourceEventID(sourceDetail json.RawMessage) string {
	if len(sourceDetail) == 0 {
		return ""
	}
	var m map[string]string
	if err := json.Unmarshal(sourceDetail, &m); err != nil {
		return ""
	}
	return strings.TrimSpace(m["event_id"])
}

func truncateASCII(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen]
}

func truncateRunes(s string, maxRunes int) string {
	if maxRunes <= 0 || utf8.RuneCountInString(s) <= maxRunes {
		return s
	}
	runes := []rune(s)
	return string(runes[:maxRunes])
}
