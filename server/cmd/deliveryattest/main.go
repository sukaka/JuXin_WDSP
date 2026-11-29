// deliveryattest 在镜像/裸机包构建期扫描合规源资产并生成 delivery-attestation.json。
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/jiuzhang-waf/server/internal/delivery"
)

func main() {
	var root string
	var out string
	flag.StringVar(&root, "root", ".", "compliance source root directory")
	flag.StringVar(&out, "out", "", "output delivery-attestation.json path")
	flag.Parse()

	if strings.TrimSpace(out) == "" {
		fmt.Fprintln(os.Stderr, "deliveryattest: --out is required")
		os.Exit(2)
	}

	att, err := delivery.BuildAttestation(root, time.Now().UTC())
	if err != nil {
		fmt.Fprintf(os.Stderr, "deliveryattest: build attestation failed: %v\n", err)
		os.Exit(1)
	}

	data, err := json.MarshalIndent(att, "", "  ")
	if err != nil {
		fmt.Fprintf(os.Stderr, "deliveryattest: encode json failed: %v\n", err)
		os.Exit(1)
	}
	data = append(data, '\n')

	if err := os.MkdirAll(filepath.Dir(out), 0o755); err != nil {
		fmt.Fprintf(os.Stderr, "deliveryattest: create output dir failed: %v\n", err)
		os.Exit(1)
	}
	if err := os.WriteFile(out, data, 0o644); err != nil {
		fmt.Fprintf(os.Stderr, "deliveryattest: write output failed: %v\n", err)
		os.Exit(1)
	}
}
