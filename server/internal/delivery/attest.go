// attest.go 构建期交付合规证明生成、解析与校验（供 deliveryattest 与运行期交付检查共用）。
package delivery

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

// AttestationSchemaVersion 交付合规证明结构版本号。
const AttestationSchemaVersion = 1

// FileAttestation 通用合规文件元信息（不含正文）。
type FileAttestation struct {
	Present bool   `json:"present"`
	Size    int64  `json:"size"`
	SHA256  string `json:"sha256,omitempty"`
}

// SBOMAttestation SPDX SBOM 文件元信息与校验摘要。
type SBOMAttestation struct {
	Present   bool   `json:"present"`
	ValidJSON bool   `json:"valid_json"`
	Size      int64  `json:"size"`
	SHA256    string `json:"sha256,omitempty"`
}

// VulnScanAttestation 构建期漏洞扫描脚本与高危登记表状态。
type VulnScanAttestation struct {
	ScriptsOK           bool     `json:"scripts_ok"`
	BrokenScripts       []string `json:"broken_scripts,omitempty"`
	RegisterPresent     bool     `json:"register_present"`
	RegisterUpdatedAt   string   `json:"register_updated_at,omitempty"`
	UnresolvedHighCount int      `json:"unresolved_high_count"`
}

// DocsAttestation 关键交付文档盘点（仅记录相对路径，不含正文）。
type DocsAttestation struct {
	RequiredCount int      `json:"required_count"`
	PresentCount  int      `json:"present_count"`
	Missing       []string `json:"missing,omitempty"`
}

// TestReportsAttestation 阶段测试报告盘点（仅记录文件名，不含正文）。
type TestReportsAttestation struct {
	Count   int      `json:"count"`
	Reports []string `json:"reports,omitempty"`
}

// DeliveryAttestation 生产运行态合规证明（仅含元数据与密码学摘要，零文档/报告正文）。
type DeliveryAttestation struct {
	SchemaVersion     int                    `json:"schema_version"`
	GeneratedAt       string                 `json:"generated_at"`
	ThirdPartyNotices FileAttestation        `json:"third_party_notices"`
	SBOM              SBOMAttestation        `json:"sbom"`
	VulnScan          VulnScanAttestation    `json:"vuln_scan"`
	Docs              DocsAttestation        `json:"docs"`
	TestReports       TestReportsAttestation `json:"test_reports"`
}

var vulnScanDateRE = regexp.MustCompile(`(?i)^(?:[-*]\s*)?(?:扫描日期|last[-_\s]*scanned)\s*[:：]\s*(\d{4}-\d{2}-\d{2})(?:\s.*)?$`)

// ParseVulnRegister 解析 docs/VULN_KNOWN_HIGH.md：
//   - 优先提取显式元信息行（如 "扫描日期：YYYY-MM-DD" 或 "Last-Scanned: YYYY-MM-DD"），
//     解决 Git/Docker 构建层 mtime 漂移问题；未显式标注时回退 fallbackModTime；
//   - 统计行首 "- [ ]" 条目数作为未修复高危数量。
func ParseVulnRegister(content []byte, fallbackModTime time.Time) (updatedAt time.Time, unresolved int) {
	for _, line := range strings.Split(string(content), "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "- [ ]") {
			unresolved++
		}
		if updatedAt.IsZero() {
			if m := vulnScanDateRE.FindStringSubmatch(trimmed); len(m) == 2 {
				if parsed, err := time.Parse("2006-01-02", m[1]); err == nil {
					updatedAt = parsed.UTC()
				}
			}
		}
	}
	if updatedAt.IsZero() && !fallbackModTime.IsZero() {
		updatedAt = fallbackModTime.UTC()
	}
	return updatedAt, unresolved
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func readNonDirFile(paths ...string) ([]byte, os.FileInfo, bool, error) {
	for _, p := range paths {
		info, err := os.Stat(p)
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return nil, nil, false, err
		}
		if info.IsDir() {
			continue
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return nil, nil, false, err
		}
		return b, info, true, nil
	}
	return nil, nil, false, nil
}

// BuildAttestation 扫描源码根目录并生成真实的构建期合规证明（绝不掩盖缺失或失败项）。
func BuildAttestation(root string, now time.Time) (*DeliveryAttestation, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	att := &DeliveryAttestation{
		SchemaVersion: AttestationSchemaVersion,
		GeneratedAt:   now.Format(time.RFC3339),
	}

	if b, _, found, err := readNonDirFile(
		filepath.Join(root, "THIRD_PARTY_NOTICES.md"),
		filepath.Join(root, "THIRD_PARTY_NOTICES"),
	); err != nil {
		return nil, fmt.Errorf("read third party notices: %w", err)
	} else if found && len(b) > 0 {
		att.ThirdPartyNotices = FileAttestation{
			Present: true,
			Size:    int64(len(b)),
			SHA256:  sha256Hex(b),
		}
	}

	if b, _, found, err := readNonDirFile(
		filepath.Join(root, "docs", "SBOM.spdx.json"),
		filepath.Join(root, "SBOM.spdx.json"),
	); err != nil {
		return nil, fmt.Errorf("read SBOM: %w", err)
	} else if found && len(b) > 0 {
		att.SBOM = SBOMAttestation{
			Present:   true,
			ValidJSON: json.Valid(b),
			Size:      int64(len(b)),
			SHA256:    sha256Hex(b),
		}
	}

	var broken []string
	for _, s := range []string{"generate-sbom.sh", "license-audit.sh"} {
		p := filepath.Join(root, "scripts", s)
		info, err := os.Stat(p)
		if err != nil || info.IsDir() || info.Size() == 0 {
			broken = append(broken, s+"(缺失)")
			continue
		}
		if info.Mode()&0o111 == 0 {
			broken = append(broken, s+"(不可执行)")
		}
	}
	att.VulnScan.ScriptsOK = len(broken) == 0
	att.VulnScan.BrokenScripts = broken

	if b, info, found, err := readNonDirFile(filepath.Join(root, "docs", "VULN_KNOWN_HIGH.md")); err != nil {
		return nil, fmt.Errorf("read vuln register: %w", err)
	} else if found {
		updatedAt, unresolved := ParseVulnRegister(b, info.ModTime())
		att.VulnScan.RegisterPresent = true
		if !updatedAt.IsZero() {
			att.VulnScan.RegisterUpdatedAt = updatedAt.UTC().Format(time.RFC3339)
		}
		att.VulnScan.UnresolvedHighCount = unresolved
	}

	att.Docs.RequiredCount = len(requiredDocs)
	for _, doc := range requiredDocs {
		info, err := os.Stat(filepath.Join(root, doc))
		if err != nil || info.IsDir() || info.Size() == 0 {
			att.Docs.Missing = append(att.Docs.Missing, doc)
			continue
		}
		att.Docs.PresentCount++
	}

	matches, err := filepath.Glob(filepath.Join(root, "docs", "STAGE*_TEST_REPORT.md"))
	if err == nil && len(matches) > 0 {
		sort.Strings(matches)
		reports := make([]string, 0, len(matches))
		for _, m := range matches {
			info, statErr := os.Stat(m)
			if statErr != nil || info.IsDir() || info.Size() == 0 {
				continue
			}
			reports = append(reports, filepath.Base(m))
		}
		att.TestReports = TestReportsAttestation{
			Count:   len(reports),
			Reports: reports,
		}
	}

	return att, nil
}

// LoadAttestation 从指定路径加载并校验交付合规证明。
func LoadAttestation(path string) (*DeliveryAttestation, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if len(b) == 0 {
		return nil, fmt.Errorf("empty attestation file: %s", path)
	}
	var att DeliveryAttestation
	if err := json.Unmarshal(b, &att); err != nil {
		return nil, err
	}
	if att.SchemaVersion != AttestationSchemaVersion {
		return nil, fmt.Errorf("unsupported attestation schema_version: %d", att.SchemaVersion)
	}
	return &att, nil
}
