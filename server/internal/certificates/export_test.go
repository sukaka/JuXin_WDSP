package certificates

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/pem"
	"errors"
	"io"
	"io/fs"
	"mime"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jiuzhang-waf/server/internal/encryption"
)

func testPublicPEM(blockType, content string) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: blockType, Bytes: []byte(content)}))
}

type certificateExportEntry struct {
	content string
	mode    fs.FileMode
}

func readCertificateExportZIP(t *testing.T, data []byte) map[string]certificateExportEntry {
	t.Helper()
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		t.Fatalf("open export zip: %v", err)
	}
	files := make(map[string]certificateExportEntry, len(zr.File))
	for _, entry := range zr.File {
		r, err := entry.Open()
		if err != nil {
			t.Fatalf("open zip entry %s: %v", entry.Name, err)
		}
		content, err := io.ReadAll(r)
		_ = r.Close()
		if err != nil {
			t.Fatalf("read zip entry %s: %v", entry.Name, err)
		}
		files[entry.Name] = certificateExportEntry{content: string(content), mode: entry.Mode()}
	}
	return files
}

func TestBuildCertificateExport(t *testing.T) {
	certPEM := testPublicPEM("CERTIFICATE", "sign-certificate")
	encCertPEM := testPublicPEM("CERTIFICATE", "encryption-certificate")
	chainPEM := testPublicPEM("CERTIFICATE", "issuer") + testPublicPEM("CERTIFICATE", "root")
	keyPEM := testPublicPEM("PRIVATE KEY", "sign-secret")
	encKeyPEM := testPublicPEM("SM2 PRIVATE KEY", "enc-secret")

	tests := []struct {
		name         string
		material     *ExportMaterial
		wantFiles    map[string]string
		privateFiles []string
	}{
		{
			name: "international certificate key and chain",
			material: &ExportMaterial{
				Certificate: &Certificate{
					ID: uuid.New(), Name: "官网/生产", ProtocolType: ProtocolInternational,
					certPEM: certPEM, chainPEM: chainPEM, encryptedKey: "database-ciphertext",
				},
				KeyPEM: keyPEM,
			},
			wantFiles:    map[string]string{"certificate.pem": certPEM, "private-key.pem": keyPEM, "chain.pem": chainPEM},
			privateFiles: []string{"private-key.pem"},
		},
		{
			name: "GM dual certificates and keys",
			material: &ExportMaterial{
				Certificate: &Certificate{
					ID: uuid.New(), Name: "国密证书", ProtocolType: ProtocolSMTLCP,
					certPEM: certPEM, encCertPEM: encCertPEM,
					encryptedKey: "sign-ciphertext", encryptedEncKey: "enc-ciphertext",
				},
				KeyPEM: keyPEM, EncKeyPEM: encKeyPEM,
			},
			wantFiles: map[string]string{
				"sign-certificate.pem": certPEM, "sign-private-key.pem": keyPEM,
				"encryption-certificate.pem": encCertPEM, "encryption-private-key.pem": encKeyPEM,
			},
			privateFiles: []string{"sign-private-key.pem", "encryption-private-key.pem"},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			filename, archive, err := buildCertificateExport(tc.material)
			if err != nil {
				t.Fatalf("buildCertificateExport: %v", err)
			}
			if !strings.HasSuffix(filename, ".zip") || strings.ContainsAny(filename, "/\\\r\n") {
				t.Fatalf("unsafe export filename %q", filename)
			}
			files := readCertificateExportZIP(t, archive)
			if len(files) != len(tc.wantFiles) {
				t.Fatalf("zip entries = %v, want %v", files, tc.wantFiles)
			}
			for name, want := range tc.wantFiles {
				if got := files[name].content; got != want {
					t.Errorf("%s = %q, want %q", name, got, want)
				}
			}
			for _, name := range tc.privateFiles {
				if got := files[name].mode.Perm(); got != 0o600 {
					t.Errorf("%s mode = %04o, want 0600", name, got)
				}
			}
			for name, entry := range files {
				if !strings.Contains(name, "private-key") && strings.Contains(entry.content, "PRIVATE KEY") {
					t.Errorf("%s unexpectedly contains private key material", name)
				}
			}
		})
	}
}

func TestBuildCertificateExportRejectsInvalidMaterial(t *testing.T) {
	certPEM := testPublicPEM("CERTIFICATE", "certificate")
	keyPEM := testPublicPEM("PRIVATE KEY", "secret")
	for _, tc := range []struct {
		name string
		cert string
		key  string
	}{
		{name: "appended private key in certificate", cert: certPEM + keyPEM, key: keyPEM},
		{name: "unknown certificate block", cert: testPublicPEM("PUBLIC KEY", "not-a-certificate"), key: keyPEM},
		{name: "trailing certificate garbage", cert: certPEM + "not-pem", key: keyPEM},
		{name: "empty certificate", cert: "", key: keyPEM},
		{name: "empty key", cert: certPEM, key: ""},
		{name: "multiple keys", cert: certPEM, key: keyPEM + keyPEM},
		{name: "certificate instead of key", cert: certPEM, key: certPEM},
		{name: "encrypted private key", cert: certPEM, key: testPublicPEM("ENCRYPTED PRIVATE KEY", "secret")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			material := &ExportMaterial{
				Certificate: &Certificate{ID: uuid.New(), Name: "invalid", certPEM: tc.cert},
				KeyPEM:      tc.key,
			}
			_, _, err := buildCertificateExport(material)
			if err == nil {
				t.Fatal("expected export to reject invalid certificate material")
			}
		})
	}

	t.Run("missing GM encryption key", func(t *testing.T) {
		material := &ExportMaterial{
			Certificate: &Certificate{
				ID: uuid.New(), Name: "invalid-gm", ProtocolType: ProtocolSMTLCP,
				certPEM: certPEM, encCertPEM: certPEM,
			},
			KeyPEM: keyPEM,
		}
		if _, _, err := buildCertificateExport(material); err == nil {
			t.Fatal("expected export to reject missing GM encryption key")
		}
	})
}

func TestCertificateExportCanBeValidatedForReupload(t *testing.T) {
	now := time.Now()
	certPEM, keyPEM, _ := makeTestCert(t, "migration.example.com", []string{"migration.example.com"}, now.Add(-time.Hour), now.Add(24*time.Hour))
	material := &ExportMaterial{
		Certificate: &Certificate{ID: uuid.New(), Name: "migration", ProtocolType: ProtocolInternational, certPEM: certPEM},
		KeyPEM:      keyPEM,
	}
	_, archive, err := buildCertificateExport(material)
	if err != nil {
		t.Fatalf("buildCertificateExport: %v", err)
	}
	files := readCertificateExportZIP(t, archive)
	cert, _, err := ParseCertificatePEM(files["certificate.pem"].content)
	if err != nil {
		t.Fatalf("parse exported certificate: %v", err)
	}
	if err := ValidatePrivateKeyPEM(files["private-key.pem"].content, cert); err != nil {
		t.Fatalf("exported private key cannot be used with exported certificate: %v", err)
	}
}

func TestDecryptExportMaterial(t *testing.T) {
	enc, err := encryption.NewWithKey(bytes.Repeat([]byte{0x42}, 32))
	if err != nil {
		t.Fatalf("create encryption service: %v", err)
	}
	keyPEM := testPublicPEM("PRIVATE KEY", "sign-secret")
	encKeyPEM := testPublicPEM("SM2 PRIVATE KEY", "enc-secret")
	encryptedKey, err := enc.Encrypt(keyPEM)
	if err != nil {
		t.Fatalf("encrypt signing key: %v", err)
	}
	encryptedEncKey, err := enc.Encrypt(encKeyPEM)
	if err != nil {
		t.Fatalf("encrypt encryption key: %v", err)
	}
	c := &Certificate{
		ID: uuid.New(), ProtocolType: ProtocolSMTLCP,
		encryptedKey: encryptedKey, encryptedEncKey: encryptedEncKey,
	}
	material, err := decryptExportMaterial(c, enc)
	if err != nil {
		t.Fatalf("decryptExportMaterial: %v", err)
	}
	if material.Certificate != c || material.KeyPEM != keyPEM || material.EncKeyPEM != encKeyPEM {
		t.Fatal("decrypted export material does not match the original private keys")
	}
}

func TestHandlerExport(t *testing.T) {
	id := uuid.New()
	certPEM := testPublicPEM("CERTIFICATE", "certificate")
	keyPEM := testPublicPEM("PRIVATE KEY", "secret")
	h := NewHandler(nil, nil)
	h.exportFn = func(_ context.Context, gotID uuid.UUID) (*ExportMaterial, error) {
		if gotID != id {
			t.Fatalf("certificate id = %s, want %s", gotID, id)
		}
		return &ExportMaterial{
			Certificate: &Certificate{ID: id, Name: "官网", ProtocolType: ProtocolInternational, certPEM: certPEM},
			KeyPEM:      keyPEM,
		}, nil
	}
	req := httptest.NewRequest(http.MethodGet, "/api/v1/certificates/"+id.String()+"/export", nil)
	req.SetPathValue("id", id.String())
	rec := httptest.NewRecorder()
	h.Export(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("Content-Type"); got != "application/zip" {
		t.Fatalf("Content-Type = %q", got)
	}
	if got := rec.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("Cache-Control = %q", got)
	}
	_, params, err := mime.ParseMediaType(rec.Header().Get("Content-Disposition"))
	if err != nil || params["filename"] != "官网.zip" {
		t.Fatalf("Content-Disposition = %q, filename = %q, err = %v", rec.Header().Get("Content-Disposition"), params["filename"], err)
	}
	files := readCertificateExportZIP(t, rec.Body.Bytes())
	if files["certificate.pem"].content != certPEM || files["private-key.pem"].content != keyPEM || len(files) != 2 {
		t.Fatalf("unexpected export files: %v", files)
	}
}

func TestHandlerExportErrors(t *testing.T) {
	t.Run("invalid id", func(t *testing.T) {
		h := NewHandler(nil, nil)
		req := httptest.NewRequest(http.MethodGet, "/api/v1/certificates/not-a-uuid/export", nil)
		req.SetPathValue("id", "not-a-uuid")
		rec := httptest.NewRecorder()
		h.Export(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
		}
	})

	t.Run("not found", func(t *testing.T) {
		h := NewHandler(nil, nil)
		h.exportFn = func(context.Context, uuid.UUID) (*ExportMaterial, error) { return nil, ErrNotFound }
		id := uuid.New()
		req := httptest.NewRequest(http.MethodGet, "/api/v1/certificates/"+id.String()+"/export", nil)
		req.SetPathValue("id", id.String())
		rec := httptest.NewRecorder()
		h.Export(rec, req)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
		}
	})

	t.Run("store failure", func(t *testing.T) {
		h := NewHandler(nil, nil)
		h.exportFn = func(context.Context, uuid.UUID) (*ExportMaterial, error) {
			return nil, errors.New("database unavailable")
		}
		id := uuid.New()
		req := httptest.NewRequest(http.MethodGet, "/api/v1/certificates/"+id.String()+"/export", nil)
		req.SetPathValue("id", id.String())
		rec := httptest.NewRecorder()
		h.Export(rec, req)
		if rec.Code != http.StatusInternalServerError || strings.Contains(rec.Body.String(), "database unavailable") {
			t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
		}
	})
}
