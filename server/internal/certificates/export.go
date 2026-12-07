package certificates

import (
	"archive/zip"
	"bytes"
	"encoding/pem"
	"errors"
	"fmt"
	"mime"
	"net/http"
	"strconv"
	"strings"
	"unicode"

	"github.com/google/uuid"
	"github.com/jiuzhang-waf/server/internal/audits"
	"github.com/jiuzhang-waf/server/internal/authz"
	"github.com/jiuzhang-waf/server/internal/response"
)

type certificateExportFile struct {
	name       string
	pem        string
	privateKey bool
}

// Export 下载完整证书、证书链及对应私钥 ZIP 包。
func (h *Handler) Export(w http.ResponseWriter, r *http.Request) {
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		response.Error(w, r, http.StatusBadRequest, response.CodeInvalidArgument, "无效的证书ID")
		return
	}
	getMaterial := h.exportFn
	if getMaterial == nil {
		getMaterial = h.store.GetExportMaterial
	}
	material, err := getMaterial(r.Context(), id)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			response.Error(w, r, http.StatusNotFound, response.CodeResourceNotFound, "证书不存在")
			return
		}
		response.InternalError(w, r, err)
		return
	}
	filename, content, err := buildCertificateExport(material)
	if err != nil {
		response.InternalError(w, r, err)
		return
	}
	c := material.Certificate

	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": filename}))
	w.Header().Set("Content-Length", strconv.Itoa(len(content)))
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(content)
	h.recordAudit(r, authz.PrincipalFrom(r.Context()), "certificates", "export", "certificate", c.ID.String(), c.Name,
		"", certSummary(c), audits.ResultSuccess, audits.RiskHigh)
}

func buildCertificateExport(material *ExportMaterial) (string, []byte, error) {
	if material == nil || material.Certificate == nil {
		return "", nil, ErrNotFound
	}
	c := material.Certificate
	files := []certificateExportFile{
		{name: "certificate.pem", pem: c.certPEM},
		{name: "private-key.pem", pem: material.KeyPEM, privateKey: true},
	}
	if c.EffectiveProtocolType() == ProtocolSMTLCP {
		files = []certificateExportFile{
			{name: "sign-certificate.pem", pem: c.certPEM},
			{name: "sign-private-key.pem", pem: material.KeyPEM, privateKey: true},
			{name: "encryption-certificate.pem", pem: c.encCertPEM},
			{name: "encryption-private-key.pem", pem: material.EncKeyPEM, privateKey: true},
		}
	}
	if strings.TrimSpace(c.chainPEM) != "" {
		files = append(files, certificateExportFile{name: "chain.pem", pem: c.chainPEM})
	}

	var archive bytes.Buffer
	zw := zip.NewWriter(&archive)
	for _, file := range files {
		var content []byte
		var err error
		if file.privateKey {
			content, err = privateKeyPEM(file.pem)
		} else {
			content, err = publicCertificatesPEM(file.pem)
		}
		if err != nil {
			return "", nil, fmt.Errorf("%s: %w", file.name, err)
		}
		header := &zip.FileHeader{Name: file.name, Method: zip.Deflate}
		if file.privateKey {
			header.SetMode(0o600)
		} else {
			header.SetMode(0o644)
		}
		entry, err := zw.CreateHeader(header)
		if err != nil {
			return "", nil, fmt.Errorf("创建证书导出文件失败: %w", err)
		}
		if _, err := entry.Write(content); err != nil {
			return "", nil, fmt.Errorf("写入证书导出文件失败: %w", err)
		}
	}
	if err := zw.Close(); err != nil {
		return "", nil, fmt.Errorf("生成证书导出文件失败: %w", err)
	}
	return certificateExportFilename(c), archive.Bytes(), nil
}

func publicCertificatesPEM(content string) ([]byte, error) {
	rest := []byte(strings.TrimSpace(content))
	if len(rest) == 0 {
		return nil, fmt.Errorf("证书内容为空")
	}
	var out bytes.Buffer
	count := 0
	for len(bytes.TrimSpace(rest)) > 0 {
		block, remaining := pem.Decode(rest)
		if block == nil {
			return nil, fmt.Errorf("证书 PEM 格式无效")
		}
		if block.Type != "CERTIFICATE" {
			return nil, fmt.Errorf("证书包含非证书 PEM 块 %q，拒绝导出", block.Type)
		}
		if err := pem.Encode(&out, block); err != nil {
			return nil, fmt.Errorf("编码证书 PEM 失败: %w", err)
		}
		count++
		rest = remaining
	}
	if count == 0 {
		return nil, fmt.Errorf("证书内容为空")
	}
	return out.Bytes(), nil
}

func privateKeyPEM(content string) ([]byte, error) {
	block, rest := pem.Decode([]byte(strings.TrimSpace(content)))
	if block == nil || len(bytes.TrimSpace(rest)) > 0 {
		return nil, fmt.Errorf("私钥必须且只能包含一个 PEM 块")
	}
	if !strings.HasSuffix(block.Type, "PRIVATE KEY") ||
		strings.Contains(block.Type, "ENCRYPTED") ||
		strings.Contains(strings.ToUpper(block.Headers["Proc-Type"]), "ENCRYPTED") {
		return nil, fmt.Errorf("私钥 PEM 块类型无效或仍被口令加密")
	}
	var out bytes.Buffer
	if err := pem.Encode(&out, block); err != nil {
		return nil, fmt.Errorf("编码私钥 PEM 失败: %w", err)
	}
	return out.Bytes(), nil
}

func certificateExportFilename(c *Certificate) string {
	var name strings.Builder
	for _, r := range strings.TrimSpace(c.Name) {
		if unicode.IsControl(r) || strings.ContainsRune(`<>:"/\|?*`, r) {
			name.WriteRune('_')
			continue
		}
		name.WriteRune(r)
	}
	base := strings.Trim(name.String(), " .")
	if base == "" {
		base = "certificate-" + c.ID.String()
	}
	return base + ".zip"
}
