"""XDP acceleration sidecar (xdpguard) offline package, compose, Dockerfile, and baremetal delivery tests."""
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tarfile
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[2]
BUILD_SCRIPT = ROOT / "ops/offline-package/build.sh"
PACKAGE_RUNTIME_RUN = ROOT / "ops/offline-package/package-runtime-run.sh"
BUILD_UPDATE_FULL = ROOT / "ops/offline-package/build-update-full.sh"
STAGE5_COMPOSE = ROOT / "deployment/docker-compose.stage5.yml"
NETMGRD_DOCKERFILE = ROOT / "gateway/images/netmgrd/Dockerfile"
XDPGUARD_DOCKERFILE = ROOT / "gateway/images/xdpguard/Dockerfile"
BAREMETAL_DIR = ROOT / "ops/baremetal"
XDPGUARD_UNIT = BAREMETAL_DIR / "package/systemd/jiuzhang-xdpguard.service"
BAREMETAL_ENV = BAREMETAL_DIR / "package/env.template"

EXPECTED_XDPGUARD_CAPS = sorted(["BPF", "NET_ADMIN", "SETUID", "SETGID", "SETPCAP"])


class XdpguardDeliveryTests(unittest.TestCase):
    def render_compose(self, compose_path):
        if not shutil.which("docker"):
            self.skipTest("docker CLI unavailable")
        version = subprocess.run(
            ["docker", "compose", "version"],
            capture_output=True, text=True, timeout=10,
        )
        if version.returncode != 0:
            self.skipTest("docker compose plugin unavailable")
        env = {
            "PATH": os.environ.get("PATH", ""),
            "HOME": os.environ.get("HOME", ""),
            "POSTGRES_PASSWORD": "render-test-only",
            "VALKEY_PASSWORD": "render-test-only",
            "JIUZHANG_MASTER_KEY": "render-test-only",
        }
        if os.environ.get("DOCKER_HOST"):
            env["DOCKER_HOST"] = os.environ["DOCKER_HOST"]
        result = subprocess.run(
            [
                "docker", "compose", "-f", str(compose_path),
                "--env-file", "/dev/null", "config", "--format", "json",
            ],
            cwd=compose_path.parent,
            env=env,
            capture_output=True,
            text=True,
            timeout=45,
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        return json.loads(result.stdout)

    def assert_xdpguard_hardening(self, xdpguard, expected_admin_vol):
        self.assertEqual(xdpguard.get("network_mode"), "host")
        self.assertEqual(xdpguard.get("user"), "0:0")
        self.assertIs(xdpguard.get("read_only"), True)
        self.assertEqual(xdpguard.get("cap_drop"), ["ALL"])
        self.assertEqual(sorted(xdpguard.get("cap_add") or []), EXPECTED_XDPGUARD_CAPS)
        self.assertIn("no-new-privileges:true", xdpguard.get("security_opt") or [])
        self.assertIn("/tmp:size=8m,mode=1777", xdpguard.get("tmpfs") or [])
        memlock = (xdpguard.get("ulimits") or {}).get("memlock") or {}
        self.assertEqual(memlock.get("soft"), -1)
        self.assertEqual(memlock.get("hard"), -1)

        env = xdpguard.get("environment") or {}
        self.assertEqual(env.get("XDPGUARD_DROP_PRIVS"), "1")
        self.assertEqual(env.get("XDPGUARD_SOCKET"), "/var/run/caddy/sidecars/xdpguard.sock")
        self.assertEqual(env.get("XDPGUARD_ATTACH_MODE"), "auto")

        mounts = xdpguard.get("volumes") or []
        admin_mounts = [m for m in mounts if m.get("target") == "/var/run/caddy"]
        self.assertEqual(len(admin_mounts), 1, mounts)
        self.assertEqual(admin_mounts[0].get("type"), "volume")
        self.assertEqual(admin_mounts[0].get("source"), expected_admin_vol)
        self.assertIsNot(admin_mounts[0].get("read_only"), True)

    def test_xdpguard_dockerfile_locks_digests_and_hardening(self):
        netmgrd_df = NETMGRD_DOCKERFILE.read_text(encoding="utf-8")
        go_digest = re.search(r"ARG\s+GOLANG_IMAGE_DIGEST=(sha256:[0-9a-f]{64})", netmgrd_df)
        alpine_digest = re.search(r"ARG\s+ALPINE_IMAGE_DIGEST=(sha256:[0-9a-f]{64})", netmgrd_df)
        self.assertIsNotNone(go_digest)
        self.assertIsNotNone(alpine_digest)

        df = XDPGUARD_DOCKERFILE.read_text(encoding="utf-8")
        self.assertNotIn(":latest", df)
        self.assertIn(f"ARG GOLANG_IMAGE_DIGEST={go_digest.group(1)}", df)
        self.assertIn(f"ARG ALPINE_IMAGE_DIGEST={alpine_digest.group(1)}", df)
        self.assertIn("${GOLANG_IMAGE_DIGEST:+@$GOLANG_IMAGE_DIGEST}", df)
        self.assertIn("${ALPINE_IMAGE_DIGEST:+@$ALPINE_IMAGE_DIGEST}", df)
        self.assertIn("RUN go mod download", df)
        self.assertIn("CGO_ENABLED=0 GOAMD64=v1 GOOS=$TARGETOS GOARCH=$TARGETARCH", df)
        self.assertIn("-o /out/xdpguard ./cmd/xdpguard", df)
        self.assertRegex(df, r"addgroup\s+-g\s+1000\s+-S\s+xdpguard")
        self.assertRegex(df, r"adduser\s+-u\s+1000\s+-S\s+-G\s+xdpguard")
        self.assertIn("ENV XDPGUARD_DROP_PRIVS=1", df)
        self.assertIn("ENV XDPGUARD_SOCKET=/var/run/caddy/sidecars/xdpguard.sock", df)
        self.assertRegex(df, r"(?m)^USER\s+0:0\s*$")
        self.assertRegex(
            df,
            r'HEALTHCHECK\b[\s\S]*?CMD\s*\[\s*"/usr/local/bin/xdpguard"\s*,\s*"--healthcheck"\s*\]',
        )
        self.assertRegex(df, r'(?m)^ENTRYPOINT\s*\[\s*"/usr/local/bin/xdpguard"\s*\]\s*$')

    def test_stage5_compose_renders_xdpguard(self):
        rendered = self.render_compose(STAGE5_COMPOSE)
        services = rendered["services"]
        self.assertIn("xdpguard", services)
        self.assert_xdpguard_hardening(services["xdpguard"], "stage5-gateway-admin")

        allowed = [
            s.strip()
            for s in services["containerops"]
            .get("environment", {})
            .get("CONTAINEROPS_ALLOWED_SERVICES", "")
            .split(",")
        ]
        self.assertIn("xdpguard", allowed)

    def test_offline_package_manifest_and_rendered_compose_xdpguard_contract(self):
        version = "0.0.0-xdp-test"
        with tempfile.TemporaryDirectory(prefix="wdsp-xdp-pkg-") as tmp:
            work = Path(tmp)
            out_dir = work / "out"
            env = {
                "PATH": os.environ.get("PATH", ""),
                "HOME": os.environ.get("HOME", ""),
                "TMPDIR": str(work),
            }
            result = subprocess.run(
                [
                    "bash", str(BUILD_SCRIPT),
                    "--skip-images", "--development", "--runtime-only",
                    "--version", version,
                    "--product", "wdsp",
                    "--arch", "amd64",
                    "--output", str(out_dir),
                ],
                cwd=ROOT,
                env=env,
                capture_output=True,
                text=True,
                timeout=120,
            )
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

            archive = out_dir / f"jiuzhang-wdsp-offline-{version}-amd64.tar.gz"
            unpacked = (work / "unpacked").resolve()
            unpacked.mkdir(parents=True, exist_ok=True)
            with tarfile.open(archive, "r:gz") as tf:
                if hasattr(tarfile, "data_filter"):
                    tf.extractall(path=unpacked, filter="data")
                else:
                    tf.extractall(path=unpacked)

            pkg_root = unpacked / f"jiuzhang-wdsp-offline-{version}-amd64"
            manifest = json.loads((pkg_root / "manifest.json").read_text(encoding="utf-8"))
            images = manifest.get("images") or []
            self.assertEqual(len(images), 16, f"expected 16 images, got {len(images)}: {images}")
            image_refs = [item.get("image") for item in images]
            self.assertIn(f"jiuzhang-xdpguard:{version}", image_refs)
            for ref in image_refs:
                self.assertNotIn(":latest", ref or "")

            rendered = self.render_compose(pkg_root / "docker-compose.yml")
            services = rendered["services"]
            self.assertIn("xdpguard", services)
            self.assertEqual(services["xdpguard"].get("image"), f"jiuzhang-xdpguard:{version}")
            self.assert_xdpguard_hardening(services["xdpguard"], "gateway-admin")

            allowed = [
                s.strip()
                for s in services["containerops"]
                .get("environment", {})
                .get("CONTAINEROPS_ALLOWED_SERVICES", "")
                .split(",")
            ]
            self.assertIn("xdpguard", allowed)

    def test_package_runtime_run_and_build_update_full_include_xdpguard(self):
        with tempfile.TemporaryDirectory(prefix="wdsp-xdp-run-") as tmp:
            work = Path(tmp)
            rpm_dir = work / "openeuler-rpms"
            rpm_dir.mkdir()
            (rpm_dir / "docker-compose-plugin-2.29.7-1.x86_64.rpm").touch()
            env = dict(os.environ)
            env.pop("WDSP_SIGNING_KEY", None)
            result = subprocess.run(
                [
                    "bash", str(PACKAGE_RUNTIME_RUN),
                    "--dry-run", "--version", "9.9.9",
                    "--output", str(work / "out"),
                    "--rpm-dir", str(rpm_dir),
                ],
                cwd=ROOT,
                env=env,
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertIn("jiuzhang-xdpguard:9.9.9", result.stdout)
            self.assertIn("gateway/images/xdpguard/Dockerfile", result.stdout)

        runtime_run_src = PACKAGE_RUNTIME_RUN.read_text(encoding="utf-8")
        self.assertIn("(.images | length) == 16", runtime_run_src)
        self.assertIn("jiuzhang-xdpguard", runtime_run_src)

        update_full_src = BUILD_UPDATE_FULL.read_text(encoding="utf-8")
        self.assertIn("jiuzhang-xdpguard", update_full_src)
        self.assertIn("gateway/images/xdpguard/Dockerfile", update_full_src)
        self.assertIn("(.images | length) == 16", update_full_src)
        self.assertIn("([.images[].image] | unique | length) == 16", update_full_src)
        self.assertIn(".services.xdpguard.network_mode == \"host\"", update_full_src)

    def test_baremetal_delivery_unit_env_and_scripts_include_xdpguard(self):
        unit = XDPGUARD_UNIT.read_text(encoding="utf-8")
        self.assertRegex(unit, r"(?m)^User=__USER__\s*$")
        self.assertRegex(unit, r"(?m)^Group=__USER__\s*$")
        self.assertNotIn("User=root", unit)
        self.assertIn("AmbientCapabilities=CAP_BPF CAP_NET_ADMIN", unit)
        self.assertIn("CapabilityBoundingSet=CAP_BPF CAP_NET_ADMIN", unit)
        self.assertRegex(unit, r"(?m)^NoNewPrivileges=yes\s*$")
        self.assertRegex(unit, r"(?m)^ProtectSystem=strict\s*$")
        self.assertRegex(unit, r"(?m)^EnvironmentFile=__ROOT__/env\s*$")
        self.assertRegex(unit, r"(?m)^ExecStart=__ROOT__/bin/xdpguard\s*$")

        env_template = BAREMETAL_ENV.read_text(encoding="utf-8")
        self.assertIn("XDPGUARD_SOCKET=/var/run/caddy/sidecars/xdpguard.sock", env_template)
        self.assertIn("XDPGUARD_ATTACH_MODE=auto", env_template)

        build_binaries = (BAREMETAL_DIR / "build-binaries.sh").read_text(encoding="utf-8")
        self.assertIn("./cmd/xdpguard", build_binaries)

        assemble = (BAREMETAL_DIR / "assemble.sh").read_text(encoding="utf-8")
        self.assertIn("xdpguard", assemble)

        install_sh = (BAREMETAL_DIR / "package/install.sh").read_text(encoding="utf-8")
        self.assertIn("jiuzhang-xdpguard", install_sh)
        self.assertIn("/var/run/caddy/sidecars", install_sh)
        self.assertIn("compliance", install_sh)

        for script_rel in ("package/restore.sh", "package/uninstall.sh", "package/README.md"):
            text = (BAREMETAL_DIR / script_rel).read_text(encoding="utf-8")
            self.assertIn("jiuzhang-xdpguard", text, script_rel)


if __name__ == "__main__":
    unittest.main()
