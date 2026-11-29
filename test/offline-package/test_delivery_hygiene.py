"""Regression tests for delivery hygiene hardening across offline, upgrade, baremetal, and Docker builds."""
from __future__ import annotations

import gzip
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[2]
SCANNER = ROOT / "ops/offline-package/scan.py"
RUNTIME_IMAGE_PATH = ROOT / "ops/offline-package/runtime-image.py"
IMAGE_DELTA_PATH = ROOT / "ops/upgrade/image-delta.py"
BUILD_SH = ROOT / "ops/offline-package/build.sh"
BUILD_ALL_SH = ROOT / "ops/offline-package/build-all.sh"
BUILD_UPGRADE_SH = ROOT / "ops/upgrade/build-upgrade-pack.sh"
ASSEMBLE_SH = ROOT / "ops/baremetal/assemble.sh"


def load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


RUNTIME_IMAGE = load_module("runtime_image_hygiene", RUNTIME_IMAGE_PATH)
IMAGE_DELTA = load_module("image_delta_hygiene", IMAGE_DELTA_PATH)


def host_arch() -> str:
    return {"x86_64": "amd64", "amd64": "amd64", "aarch64": "arm64", "arm64": "arm64"}[platform.machine()]


def make_layer(entries: list[tuple[str, bytes | str, int]]) -> tuple[bytes, str]:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.PAX_FORMAT) as tf:
        for name, payload, etype in entries:
            ti = tarfile.TarInfo(name)
            ti.type = etype
            ti.mtime = 1700000000
            if etype == tarfile.REGTYPE:
                assert isinstance(payload, bytes)
                ti.size = len(payload)
                ti.mode = 0o644
                tf.addfile(ti, io.BytesIO(payload))
            elif etype == tarfile.SYMTYPE:
                assert isinstance(payload, str)
                ti.linkname = payload
                ti.mode = 0o777
                tf.addfile(ti)
            elif etype == tarfile.DIRTYPE:
                ti.mode = 0o755
                tf.addfile(ti)
            else:
                raise ValueError(etype)
    raw = buf.getvalue()
    return raw, "sha256:" + hashlib.sha256(raw).hexdigest()


def make_docker_archive(out_path: Path, repo_tag: str, layers: list[tuple[bytes, str]], *, arch: str, gzip_outer: bool = False):
    diff_ids = [did for _, did in layers]
    cfg = {
        "architecture": arch,
        "os": "linux",
        "config": {"Labels": {}},
        "rootfs": {"type": "layers", "diff_ids": diff_ids},
    }
    cfg_bytes = json.dumps(cfg, sort_keys=True, separators=(",", ":")).encode("utf-8")
    cfg_name = hashlib.sha256(cfg_bytes).hexdigest() + ".json"
    layer_names = []
    with tarfile.open(out_path, "w:gz" if gzip_outer else "w") as tf:
        cti = tarfile.TarInfo(cfg_name)
        cti.size = len(cfg_bytes)
        cti.mode = 0o644
        tf.addfile(cti, io.BytesIO(cfg_bytes))
        for idx, (raw, did) in enumerate(layers):
            lname = f"{idx}-{did.split(':', 1)[1]}/layer.tar"
            lti = tarfile.TarInfo(lname)
            lti.size = len(raw)
            lti.mode = 0o644
            tf.addfile(lti, io.BytesIO(raw))
            layer_names.append(lname)
        man = json.dumps([{"Config": cfg_name, "RepoTags": [repo_tag], "Layers": layer_names}]).encode("utf-8")
        mti = tarfile.TarInfo("manifest.json")
        mti.size = len(man)
        mti.mode = 0o644
        tf.addfile(mti, io.BytesIO(man))
    return diff_ids


class DeliveryHygieneTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="wdsp-hygiene-")
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)

    def test_dockerignore_files_exist_and_exclude_tests_and_secrets_while_preserving_build_inputs(self):
        root_ignore = (ROOT / ".dockerignore").read_text(encoding="utf-8")
        for required in (
            ".env",
            "**/*.key",
            "test/",
            "server/tests/",
            "**/*_test.go",
            "docs/*",
            "!docs/SBOM.spdx.json",
            "!docs/VULN_KNOWN_HIGH.md",
            "scripts/*",
            "!scripts/generate-sbom.sh",
            "!scripts/license-audit.sh",
            "!deployment/containerops",
            "!web/public/assets/geo/*.mmdb",
            "!gateway/dynamic_security",
            "!gateway/pcapevidence",
            "!gateway/rules",
            "gateway/rules/**/.gitignore",
            "gateway/rules/**/*.example",
        ):
            self.assertIn(required, root_ignore)
        # Must not bare-ignore docs/ or scripts/, nor exclude real Go production packages.
        self.assertNotIn("\ndocs/\n", root_ignore)
        self.assertNotIn("\nscripts/\n", root_ignore)
        self.assertNotIn("**/coverage/", root_ignore)

        gw_ignore = (ROOT / "gateway/.dockerignore").read_text(encoding="utf-8")
        for required in ("**/*_test.go", "**/testdata/", "**/lab/", "stek-lab/", "**/*.key", "rules/"):
            self.assertIn(required, gw_ignore)
        self.assertNotIn("**/coverage/", gw_ignore)

        web_ignore = (ROOT / "web/.dockerignore").read_text(encoding="utf-8")
        for required in ("e2e", "src/**/__tests__", "src/**/*.test.tsx", "src/setupTests.ts", "public/.gitkeep", ".env"):
            self.assertIn(required, web_ignore)

    def test_runtime_image_and_image_delta_share_exact_pruning_policy(self):
        cases = [
            ("usr/bin/install", False, False),
            ("usr/bin/test", False, False),
            ("usr/share/licenses/LICENSE", False, False),
            ("app/assets/fonts/NotoSansCJKsc-VF.ttf", False, False),
            ("app/compliance", True, False),
            ("app/compliance/THIRD_PARTY_NOTICES", False, False),
            ("app/compliance/SBOM.spdx.json", False, False),
            ("app/compliance/delivery-attestation.json", False, False),
            ("app/docs/ARCHITECTURE.md", False, True),
            ("app/THIRD_PARTY_NOTICES.md", False, True),
            ("app/gateway/rules/coraza.conf", False, False),
            ("app/gateway/rules/crs/plugins/incubator-plugin/INSTALL", False, True),
            ("app/gateway/rules/crs/plugins/incubator-plugin/.gitignore", False, True),
            ("app/gateway/rules/contrib/CUSTOM_PACK/.gitkeep", False, True),
            ("usr/share/caddy/.gitkeep", False, True),
            ("app/gateway/rules/crs/crs-setup.conf.example", False, True),
            ("web/src/App.test.tsx", False, True),
            ("web/src/App.spec.tsx", False, True),
            ("usr/share/caddy/assets/index.js.sourcemap", False, True),
            ("usr/local/lib/postgresql/pgxs/src/test/regress/pg_regress", False, True),
        ]
        for path, is_dir, expected in cases:
            with self.subTest(path=path):
                rt = RUNTIME_IMAGE.excluded(path, is_dir)
                dl = IMAGE_DELTA.excluded_runtime_entry(path, is_dir)
                self.assertEqual(rt, expected, f"runtime-image mismatch for {path}")
                self.assertEqual(dl, expected, f"image-delta mismatch for {path}")

    def test_runtime_image_preserves_compliance_assets_and_passes_scan_py(self):
        arch = host_arch()
        attestation = json.dumps({
            "schema_version": 1,
            "generated_at": "2026-11-29T11:00:00Z",
            "third_party_notices": {"present": True, "size": 100, "sha256": "a" * 64},
            "sbom": {"present": True, "valid_json": True, "size": 100, "sha256": "b" * 64},
            "vuln_scan": {
                "scripts_ok": True,
                "register_present": True,
                "register_updated_at": "2026-11-29T00:00:00Z",
                "unresolved_high_count": 0,
            },
            "docs": {"required_count": 8, "present_count": 8},
            "test_reports": {"count": 7, "reports": ["STAGE8_TEST_REPORT.md"]},
        }, indent=2).encode("utf-8")
        layer = make_layer([
            ("app/compliance/THIRD_PARTY_NOTICES", (ROOT / "THIRD_PARTY_NOTICES.md").read_bytes(), tarfile.REGTYPE),
            ("app/compliance/SBOM.spdx.json", (ROOT / "docs/SBOM.spdx.json").read_bytes(), tarfile.REGTYPE),
            ("app/compliance/delivery-attestation.json", attestation, tarfile.REGTYPE),
            ("app/docs/ARCHITECTURE.md", b"# doc should be pruned\n", tarfile.REGTYPE),
            ("app/THIRD_PARTY_NOTICES.md", b"# root md should be pruned\n", tarfile.REGTYPE),
            ("usr/local/bin/jiuzhang-api", b"ELF", tarfile.REGTYPE),
        ])
        src_tar = self.dir / "server-src.tar"
        pkg_dir = self.dir / "pkg"
        (pkg_dir / "images").mkdir(parents=True)
        out_tar = pkg_dir / "images" / f"server-{arch}.tar"
        make_docker_archive(src_tar, "jiuzhang-server:1.24.0", [layer], arch=arch)
        summary = RUNTIME_IMAGE.sanitize(str(src_tar), str(out_tar), "jiuzhang-server", "jiuzhang-server:1.24.0")
        self.assertGreaterEqual(summary["removed_entries"], 2)

        members: set[str] = set()
        with tarfile.open(out_tar, "r") as tf:
            manifest = json.load(tf.extractfile("manifest.json"))
            for lname in manifest[0]["Layers"]:
                with tarfile.open(fileobj=tf.extractfile(lname), mode="r") as ltf:
                    members.update(ltf.getnames())
        self.assertIn("app/compliance/THIRD_PARTY_NOTICES", members)
        self.assertIn("app/compliance/SBOM.spdx.json", members)
        self.assertIn("app/compliance/delivery-attestation.json", members)
        self.assertNotIn("app/docs/ARCHITECTURE.md", members)
        self.assertNotIn("app/THIRD_PARTY_NOTICES.md", members)

        rep = self.dir / "server-scan.json"
        proc = subprocess.run(
            [sys.executable, str(SCANNER), "--root", str(pkg_dir), "--output", str(rep),
             "--product", "wdsp", "--version", "1.24.0", "--platform", arch],
            capture_output=True, text=True, timeout=60,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertEqual(json.loads(rep.read_text())["result"], "PASS")

    def test_build_sh_and_build_all_default_to_runtime_only_without_docs_or_rule_junk(self):
        out_default = self.dir / "default-build"
        env = dict(os.environ)
        env.pop("WDSP_SIGNING_KEY", None)
        proc = subprocess.run(
            ["bash", str(BUILD_SH), "-v", "9.9.9", "-p", "wdsp", "-a", "amd64",
             "--skip-images", "--development", "-o", str(out_default)],
            env=env, capture_output=True, text=True, timeout=120,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        pkg = out_default / "jiuzhang-wdsp-offline-9.9.9-amd64.tar.gz"
        with tarfile.open(pkg, "r:gz") as tf:
            names = tf.getnames()
        self.assertFalse(any("/docs/" in n or n.endswith("/docs") for n in names))
        self.assertFalse(any(n.endswith((".md", ".gitignore", ".gitkeep", ".conf.example", "/INSTALL")) for n in names))
        self.assertTrue(any(n.endswith("/licenses/THIRD_PARTY_NOTICES") for n in names))

        # build-all.sh defaults to forwarding --runtime-only
        out_all = self.dir / "all-build"
        proc_all = subprocess.run(
            ["bash", str(BUILD_ALL_SH), "-v", "9.9.9", "-p", "wdsp", "-a", "amd64",
             "--skip-images", "--development", "-o", str(out_all)],
            env=env, capture_output=True, text=True, timeout=120,
        )
        self.assertEqual(proc_all.returncode, 0, proc_all.stdout + proc_all.stderr)
        with tarfile.open(out_all / "jiuzhang-wdsp-offline-9.9.9-amd64.tar.gz", "r:gz") as tf:
            all_names = tf.getnames()
        self.assertFalse(any("/docs/" in n or n.endswith("/docs") for n in all_names))

        # --with-docs explicitly opts back into docs/
        out_docs = self.dir / "docs-build"
        proc_docs = subprocess.run(
            ["bash", str(BUILD_SH), "-v", "9.9.9", "-p", "wdsp", "-a", "amd64",
             "--with-docs", "--skip-images", "--development", "-o", str(out_docs)],
            env=env, capture_output=True, text=True, timeout=120,
        )
        self.assertEqual(proc_docs.returncode, 0, proc_docs.stdout + proc_docs.stderr)
        with tarfile.open(out_docs / "jiuzhang-wdsp-offline-9.9.9-amd64.tar.gz", "r:gz") as tf:
            docs_names = tf.getnames()
        self.assertTrue(any(n.endswith("/docs/THIRD_PARTY_NOTICES.md") for n in docs_names))

    def test_scan_py_validates_layer_delta_symlinks_and_platform(self):
        base_layer = make_layer([("usr/share/geo.mmdb", b"G" * 2048, tarfile.REGTYPE)])
        delta_layer_ok = make_layer([
            ("usr/bin/app", b"ELF", tarfile.REGTYPE),
            ("bin/sh", "/bin/busybox", tarfile.SYMTYPE),
        ])
        target_tar = self.dir / "target-ok.tar"
        make_docker_archive(target_tar, "jiuzhang-web:1.2.3", [base_layer, delta_layer_ok], arch="amd64")

        delta_gz = self.dir / "web-amd64.tar.gz"
        subprocess.check_call(
            [
                sys.executable, str(IMAGE_DELTA_PATH), "create",
                "--target-tar", str(target_tar),
                "--target-image", "jiuzhang-web:1.2.3",
                "--base-diff-ids-json", json.dumps([base_layer[1]]),
                "--output", str(delta_gz),
                "--min-savings-bytes", "512",
            ],
            stdout=subprocess.DEVNULL,
        )

        # Matching platform + valid container-root absolute symlink -> PASS
        rep_ok = self.dir / "delta-ok.json"
        p_ok = subprocess.run(
            [sys.executable, str(SCANNER), "--root", str(delta_gz), "--output", str(rep_ok),
             "--product", "wdsp", "--version", "1.2.3", "--platform", "amd64"],
            capture_output=True, text=True, timeout=30,
        )
        self.assertEqual(p_ok.returncode, 0, p_ok.stdout + p_ok.stderr)
        self.assertEqual(json.loads(rep_ok.read_text())["result"], "PASS")

        # Wrong platform -> REJECT with container-platform-mismatch
        rep_arch = self.dir / "delta-arch.json"
        p_arch = subprocess.run(
            [sys.executable, str(SCANNER), "--root", str(delta_gz), "--output", str(rep_arch),
             "--product", "wdsp", "--version", "1.2.3", "--platform", "arm64"],
            capture_output=True, text=True, timeout=30,
        )
        self.assertNotEqual(p_arch.returncode, 0)
        rules = {f["rule"] for f in json.loads(rep_arch.read_text())["findings"]}
        self.assertIn("container-platform-mismatch", rules)

    def test_build_upgrade_pack_rejects_test_source_and_sourcemap_in_image(self):
        arch = host_arch()
        bad_images = self.dir / "bad-images"
        bad_images.mkdir()
        bad_layer = make_layer([
            ("usr/share/caddy/index.html", b"<html>ok</html>", tarfile.REGTYPE),
            ("usr/share/caddy/assets/app.js.map", b'{"version":3}', tarfile.REGTYPE),
        ])
        make_docker_archive(bad_images / f"web-{arch}.tar.gz", "jiuzhang-web:1.99.0", [bad_layer], arch=arch, gzip_outer=True)

        out_dir = self.dir / "out-bad-upgrade"
        env = dict(os.environ)
        env.pop("WDSP_SIGNING_KEY", None)
        proc = subprocess.run(
            [
                "bash", str(BUILD_UPGRADE_SH),
                "--from", "1.98.0", "--to", "1.99.0", "--arch", arch,
                "--components", "web", "--images-dir", str(bad_images),
                "--unsigned", "--output-dir", str(out_dir),
            ],
            env=env, capture_output=True, text=True, timeout=60,
        )
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("安全扫描未通过", proc.stderr)
        self.assertFalse((out_dir / f"jiuzhang-wdsp-upgrade-1.99.0-{arch}.tar.gz").exists())

        # Mutual exclusion between --runtime-only and --no-runtime-only
        proc_mut = subprocess.run(
            ["bash", str(BUILD_UPGRADE_SH), "--from", "1.98.0", "--to", "1.99.0",
             "--components", "web", "--runtime-only", "--no-runtime-only", "--plan"],
            env=env, capture_output=True, text=True, timeout=15,
        )
        self.assertEqual(proc_mut.returncode, 2)

    def test_baremetal_assemble_prunes_rule_junk_and_blocks_sourcemaps_via_scanner(self):
        repo = self.dir / "bm-repo"
        for rel in (
            "ops/baremetal/package/console",
            "ops/baremetal/package/gateway",
            "ops/baremetal/package/systemd",
            "ops/baremetal/package/tmpfiles.d",
            "ops/install",
            "ops/lib",
            "ops/offline-package",
            "gateway/rules/crs/plugins/incubator-plugin",
            "gateway/configs",
            "docs",
            "server/migrations",
            "server/assets/fonts",
            "server/assets/geoip",
            "web/public/assets/geo",
            "dist/jiuzhang-wdsp-baremetal-linux-amd64/bin/pg/lib/postgresql/16/bin",
            "dist/jiuzhang-wdsp-baremetal-linux-amd64/bin/valkey",
        ):
            (repo / rel).mkdir(parents=True, exist_ok=True)

        shutil.copy2(ASSEMBLE_SH, repo / "ops/baremetal/assemble.sh")
        shutil.copy2(SCANNER, repo / "ops/offline-package/scan.py")
        (repo / "VERSION.md").write_text("当前已发布版本：`1.22.0`\n", encoding="utf-8")
        (repo / "THIRD_PARTY_NOTICES.md").write_text("Apache-2.0 / MIT\n", encoding="utf-8")
        (repo / "docs/SBOM.spdx.json").write_text('{"spdxVersion":"SPDX-2.3","packages":[]}\n', encoding="utf-8")

        bin_dir = repo / "dist/jiuzhang-wdsp-baremetal-linux-amd64/bin"
        for name in ("caddy", "jiuzhang-api", "netmgrd", "mirrorcap", "tproxyd", "havipd", "hasyncd", "xdpguard", "logrotator.sh"):
            (bin_dir / name).write_bytes(b"#!/bin/sh\nexit 0\n")
        pg = bin_dir / "pg/lib/postgresql/16/bin/postgres"
        pg.write_bytes(b"ELF")
        pg.chmod(0o755)
        (bin_dir / "valkey/valkey-server").write_bytes(b"ELF")

        (repo / "server/assets/fonts/NotoSansCJKsc-VF.ttf").write_bytes(b"\x00\x01\x00\x00" + b"\x00" * 1048576)
        (repo / "server/assets/geoip/ip2region_v4.xdb").write_bytes(b"xdb")
        (repo / "web/public/assets/geo/city-ipv6.mmdb").write_bytes(b"mmdb6")
        (repo / "web/public/assets/geo/country.mmdb").write_bytes(b"mmdb")
        (repo / "server/migrations/000001_init.up.sql").write_text("SELECT 1;\n", encoding="utf-8")
        (repo / "gateway/configs/blockpage.html").write_text("<html>blocked</html>\n", encoding="utf-8")

        # Populate gateway/rules with valid rule + non-runtime junk that must be stripped
        (repo / "gateway/rules/coraza.conf").write_text("SecRuleEngine On\n", encoding="utf-8")
        (repo / "gateway/rules/crs/crs-setup.conf.example").write_text("# example\n", encoding="utf-8")
        (repo / "gateway/rules/crs/plugins/incubator-plugin/README.md").write_text("# doc\n", encoding="utf-8")
        (repo / "gateway/rules/crs/plugins/incubator-plugin/INSTALL").write_text("install\n", encoding="utf-8")
        (repo / "gateway/rules/crs/plugins/incubator-plugin/.gitignore").write_text("*.tmp\n", encoding="utf-8")

        (repo / "ops/install/console-cert.sh").write_text(
            '#!/usr/bin/env bash\nsource "$SCRIPT_DIR/../lib/common.sh"\n', encoding="utf-8"
        )
        for libf in ("common.sh", "fingerprint.sh", "pg-tune.sh"):
            (repo / "ops/lib" / libf).write_text("#!/usr/bin/env bash\n", encoding="utf-8")
        pkg_src = repo / "ops/baremetal/package"
        for f in ("env.template", "install.sh", "uninstall.sh", "backup.sh", "restore.sh", "README.md"):
            (pkg_src / f).write_text("# fixture\n", encoding="utf-8")
        (pkg_src / "gateway/Caddyfile.bootstrap.template").write_text(":80 {}\n", encoding="utf-8")

        fake_bin = self.dir / "fake-bin"
        fake_bin.mkdir()
        npm_stub = fake_bin / "npm"
        npm_stub.write_text(
            '#!/usr/bin/env bash\n'
            'if [[ "$1" == "run" && "$2" == "build" ]]; then\n'
            '  mkdir -p dist/assets\n'
            '  printf "<html>app</html>\\n" > dist/index.html\n'
            '  : > dist/.gitkeep\n'
            '  if [[ "${INJECT_SOURCEMAP:-0}" == "1" ]]; then\n'
            '    printf \'{"version":3}\\n\' > dist/assets/app.js.map\n'
            '  fi\n'
            'fi\n',
            encoding="utf-8",
        )
        npm_stub.chmod(0o755)
        go_stub = fake_bin / "go"
        go_stub.write_text(
            '#!/usr/bin/env bash\n'
            'out=""\n'
            'while [[ $# -gt 0 ]]; do\n'
            '  if [[ "$1" == "--out" ]]; then\n'
            '    out="$2"\n'
            '    shift 2\n'
            '    continue\n'
            '  fi\n'
            '  shift\n'
            'done\n'
            'mkdir -p "$(dirname "$out")"\n'
            'printf \'{"schema_version":1,"generated_at":"2026-11-29T11:00:00Z"}\\n\' > "$out"\n',
            encoding="utf-8",
        )
        go_stub.chmod(0o755)

        env_ok = dict(os.environ, PATH=f"{fake_bin}:{os.environ['PATH']}", INJECT_SOURCEMAP="0")
        p_ok = subprocess.run(
            ["bash", str(repo / "ops/baremetal/assemble.sh")],
            env=env_ok, capture_output=True, text=True, timeout=60,
        )
        self.assertEqual(p_ok.returncode, 0, p_ok.stdout + p_ok.stderr)
        tarball = repo / "dist/jiuzhang-wdsp-baremetal-linux-amd64.tar.gz"
        self.assertTrue(tarball.is_file())
        with tarfile.open(tarball, "r:gz") as tf:
            members = tf.getnames()
        self.assertTrue(any(m.endswith("/gateway/rules/coraza.conf") for m in members))
        self.assertTrue(any(m.endswith("/compliance/THIRD_PARTY_NOTICES") for m in members))
        self.assertTrue(any(m.endswith("/compliance/SBOM.spdx.json") for m in members))
        self.assertTrue(any(m.endswith("/compliance/delivery-attestation.json") for m in members))
        self.assertFalse(any("/gateway/rules/" in m and m.endswith((".md", "/INSTALL", "/.gitignore", ".conf.example")) for m in members))
        self.assertFalse(any(m.endswith("/web/.gitkeep") for m in members))

        # Inject a sourcemap into web/dist -> assemble.sh must reject and delete tarball
        env_bad = dict(os.environ, PATH=f"{fake_bin}:{os.environ['PATH']}", INJECT_SOURCEMAP="1")
        p_bad = subprocess.run(
            ["bash", str(repo / "ops/baremetal/assemble.sh")],
            env=env_bad, capture_output=True, text=True, timeout=60,
        )
        self.assertNotEqual(p_bad.returncode, 0)
        self.assertIn("安全扫描未通过", p_bad.stderr)
        self.assertFalse(tarball.exists(), "rejected baremetal tarball must be removed")


if __name__ == "__main__":
    unittest.main()
