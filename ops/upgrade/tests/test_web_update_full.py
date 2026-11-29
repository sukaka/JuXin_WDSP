"""Phase 1 Web update-full host contract, security, WAL 2PC recovery, and self-update tests.

注意：本文件为 Layer 1 自动化脚本与契约测试（隔离临时目录 + 受控 stub），
不替代 Linux/amd64 目标真机的安装、升级、回滚与外部访问验收（Layer 2）。
"""

from __future__ import annotations

import base64
import fcntl
import hashlib
import io
import json
import os
from pathlib import Path
import platform
import shutil
import socket
import stat
import subprocess
import sys
import tarfile
import tempfile
import unittest
import uuid


ROOT = Path(__file__).resolve().parents[3]
SIGNING_SH = ROOT / "ops/lib/signing.sh"
COMMON_SH = ROOT / "ops/lib/common.sh"
BUILD_SH = ROOT / "ops/offline-package/build.sh"
BUILD_UPDATE_FULL_SH = ROOT / "ops/offline-package/build-update-full.sh"
EXECUTOR_SH = ROOT / "ops/upgrade/upgrade-executor.sh"
INSTALL_EXECUTOR_SH = ROOT / "ops/upgrade/install-executor.sh"
PREPARE_CONTAINEROPS_SH = ROOT / "ops/install/prepare-containerops.sh"
INSTALL_SH = ROOT / "ops/install/install.sh"
UPDATE_FULL_SH = ROOT / "ops/upgrade/update-full.sh"
APPLY_SH = ROOT / "ops/upgrade/apply.sh"
ROLLBACK_SH = ROOT / "ops/upgrade/rollback.sh"
CHECK_SH = ROOT / "ops/healthcheck/check.sh"


def host_arch() -> str:
    m = platform.machine().lower()
    if m in ("x86_64", "amd64"):
        return "amd64"
    if m in ("aarch64", "arm64"):
        return "arm64"
    return m


def generate_ed25519_keypair(work: Path) -> tuple[Path, Path]:
    priv = work / "test-ed25519.key"
    pub = work / "test-ed25519.pub"
    subprocess.run(
        ["openssl", "genpkey", "-algorithm", "ED25519", "-out", str(priv)],
        check=True, capture_output=True, text=True,
    )
    subprocess.run(
        ["openssl", "pkey", "-in", str(priv), "-pubout", "-out", str(pub)],
        check=True, capture_output=True, text=True,
    )
    return priv, pub


def sign_manifest_bytes(priv_key: Path, manifest_path: Path) -> str:
    with tempfile.NamedTemporaryFile(delete=False) as raw_sig:
        raw_path = Path(raw_sig.name)
    try:
        subprocess.run(
            [
                "openssl", "pkeyutl", "-sign", "-inkey", str(priv_key),
                "-rawin", "-in", str(manifest_path), "-out", str(raw_path),
            ],
            check=True, capture_output=True, text=True,
        )
        return base64.b64encode(raw_path.read_bytes()).decode("ascii") + "\n"
    finally:
        raw_path.unlink(missing_ok=True)


def compute_compact_files_manifest_sha256(files_list: list[dict]) -> str:
    normalized = [
        {"path": item["path"], "sha256": item["sha256"], "size": item["size"]}
        for item in files_list
    ]
    compact = json.dumps(normalized, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(compact.encode("utf-8")).hexdigest()


def build_signed_update_full_tarball(
    out_dir: Path,
    priv_key: Path,
    *,
    version_to: str = "1.23.0",
    arch: str | None = None,
    delivery_mode: str = "production",
    signed: bool = True,
    apply_script: str = "#!/usr/bin/env bash\nexit 0\n",
    rollback_script: str = "#!/usr/bin/env bash\nexit 0\n",
    install_executor_script: str | None = None,
    upgrade_executor_script: str | None = None,
    extra_files: dict[str, bytes] | None = None,
    unmanifested_files: dict[str, bytes] | None = None,
    omit_from_tar: set[str] | None = None,
    add_symlink: tuple[str, str] | None = None,
    tamper_sig: bool = False,
    tamper_files_hash: bool = False,
    min_version_from: str = "",
    min_executor_protocol: int = 2,
    min_executor_version: str = "1.23.0",
) -> tuple[Path, str]:
    arch = arch or host_arch()
    root_name = f"jiuzhang-wdsp-offline-{version_to}-{arch}"
    stage = out_dir / f"stage-{uuid.uuid4().hex[:8]}" / root_name
    stage.mkdir(parents=True)

    if install_executor_script is None:
        install_executor_script = (
            "#!/usr/bin/env bash\n"
            "set -euo pipefail\n"
            'printf "%s\\n" "$*" >> "${TEST_INSTALL_EXECUTOR_LOG:-/dev/null}"\n'
            'bin_dir=""\n'
            'while [[ $# -gt 0 ]]; do\n'
            '  case "$1" in\n'
            '    --bin-dir) bin_dir="$2"; shift 2 ;;\n'
            '    --no-start-service) shift ;;\n'
            '    *) shift ;;\n'
            '  esac\n'
            'done\n'
            'if [[ -n "$bin_dir" ]]; then\n'
            '  mkdir -p "$bin_dir"\n'
            '  printf "#!/usr/bin/env bash\\nexit 0\\n" > "$bin_dir/jiuzhang-upgrade-executor"\n'
            '  chmod 0755 "$bin_dir/jiuzhang-upgrade-executor"\n'
            'fi\n'
        )
    if upgrade_executor_script is None:
        upgrade_executor_script = "#!/usr/bin/env bash\nexit 0\n"

    payload_files: dict[str, tuple[bytes, int]] = {
        "docker-compose.yml": (b"name: jiuzhang-wdsp\nservices:\n  api:\n    image: jiuzhang-server:1.23.0\n", 0o644),
        "images/jiuzhang-server.tar": (b"fake-image-payload", 0o644),
        "ops/upgrade/apply.sh": (apply_script.encode("utf-8"), 0o755),
        "ops/upgrade/rollback.sh": (rollback_script.encode("utf-8"), 0o755),
        "ops/upgrade/install-executor.sh": (install_executor_script.encode("utf-8"), 0o755),
        "ops/upgrade/upgrade-executor.sh": (upgrade_executor_script.encode("utf-8"), 0o755),
        "ops/upgrade/image-delta.py": (b"#!/usr/bin/env python3\nprint('ok')\n", 0o755),
        "ops/install/install-hostctl.sh": (b"#!/usr/bin/env bash\nexit 0\n", 0o755),
    }
    if extra_files:
        for rel, content in extra_files.items():
            payload_files[rel] = (content, 0o644)

    manifest_files = []
    for rel in sorted(payload_files.keys()):
        content, mode = payload_files[rel]
        fp = stage / rel
        fp.parent.mkdir(parents=True, exist_ok=True)
        fp.write_bytes(content)
        fp.chmod(mode)
        manifest_files.append({
            "path": rel,
            "sha256": hashlib.sha256(content).hexdigest(),
            "size": len(content),
        })

    files_hash = compute_compact_files_manifest_sha256(manifest_files)
    if tamper_files_hash:
        files_hash = "0" * 64

    manifest = {
        "schema_version": "1",
        "format_version": "1",
        "package_type": "update-full",
        "image_mode": "full",
        "edition": "wdsp",
        "version": version_to,
        "version_from": "*",
        "version_to": version_to,
        "min_version_from": min_version_from,
        "target_schema_version": 260,
        "min_executor_protocol": min_executor_protocol,
        "min_executor_version": min_executor_version,
        "compose_changes": ["docker-compose.yml"],
        "host_components": ["hostctl", "upgrade-executor"],
        "arch": arch,
        "delivery_mode": delivery_mode,
        "signed": signed,
        "files_manifest_sha256": files_hash,
        "files": manifest_files,
    }
    manifest_path = stage / "manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")

    sig_text = sign_manifest_bytes(priv_key, manifest_path)
    if tamper_sig:
        sig_text = base64.b64encode(b"\x00" * 64).decode("ascii") + "\n"
    (stage / "manifest.sig").write_text(sig_text, encoding="ascii")

    if unmanifested_files:
        for rel, content in unmanifested_files.items():
            fp = stage / rel
            fp.parent.mkdir(parents=True, exist_ok=True)
            fp.write_bytes(content)

    tar_path = out_dir / f"jiuzhang-wdsp-update-full-{version_to}-{arch}-{uuid.uuid4().hex[:6]}.tar.gz"
    omit = omit_from_tar or set()
    with tarfile.open(tar_path, "w:gz") as tf:
        for dirpath, dirnames, filenames in os.walk(stage):
            dirnames.sort()
            filenames.sort()
            rel_dir = Path(dirpath).relative_to(stage.parent)
            dinfo = tarfile.TarInfo(rel_dir.as_posix())
            dinfo.type = tarfile.DIRTYPE
            dinfo.mode = 0o755
            tf.addfile(dinfo)
            for fn in filenames:
                fp = Path(dirpath) / fn
                rel_in_root = fp.relative_to(stage).as_posix()
                if rel_in_root in omit:
                    continue
                arc = fp.relative_to(stage.parent).as_posix()
                tf.add(fp, arcname=arc, recursive=False)
        if add_symlink is not None:
            link_rel, link_target = add_symlink
            sinfo = tarfile.TarInfo(f"{root_name}/{link_rel}")
            sinfo.type = tarfile.SYMTYPE
            sinfo.linkname = link_target
            tf.addfile(sinfo)

    sha = hashlib.sha256(tar_path.read_bytes()).hexdigest()
    return tar_path, sha


class SigningAndPackagingContractTests(unittest.TestCase):
    def test_signing_sh_emits_single_line_base64_even_with_76col_wrapping(self):
        with tempfile.TemporaryDirectory(prefix="wdsp-sign-") as tmp:
            base = Path(tmp)
            priv, pub = generate_ed25519_keypair(base)
            payload = base / "manifest.json"
            payload.write_text('{"version":"1.23.0"}\n', encoding="utf-8")
            sig_out = base / "manifest.sig"

            # Simulate GNU coreutils `base64` default 76-col wrapping
            fake_bin = base / "bin"
            fake_bin.mkdir()
            fake_b64 = fake_bin / "base64"
            fake_b64.write_text(
                "#!/usr/bin/env python3\n"
                "import base64, sys\n"
                "if '-d' in sys.argv or '--decode' in sys.argv:\n"
                "    sys.stdout.buffer.write(base64.b64decode(sys.stdin.buffer.read()))\n"
                "else:\n"
                "    s = base64.b64encode(sys.stdin.buffer.read()).decode('ascii')\n"
                "    for i in range(0, len(s), 76):\n"
                "        print(s[i:i+76])\n",
                encoding="utf-8",
            )
            fake_b64.chmod(0o755)

            env = os.environ.copy()
            env["PATH"] = f"{fake_bin}:{env['PATH']}"
            cmd = (
                f'source "{COMMON_SH}"\n'
                f'source "{SIGNING_SH}"\n'
                f'ed25519_sign_file "{priv}" "{payload}" "{sig_out}"\n'
                f'ed25519_verify_file "{pub}" "{payload}" "{sig_out}"\n'
            )
            res = subprocess.run(["bash", "-ec", cmd], env=env, capture_output=True, text=True, timeout=15)
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)

            raw_text = sig_out.read_text(encoding="ascii")
            self.assertTrue(raw_text.endswith("\n"))
            lines = raw_text.splitlines()
            self.assertEqual(len(lines), 1, f"expected single-line base64, got {raw_text!r}")
            self.assertEqual(len(base64.b64decode(lines[0], validate=True)), 64)

    def test_common_sh_manifest_files_verify_skips_manifest_sig_and_detects_tamper(self):
        with tempfile.TemporaryDirectory(prefix="wdsp-common-") as tmp:
            rel_dir = Path(tmp) / "release"
            rel_dir.mkdir()
            data = b"hello world\n"
            (rel_dir / "app.txt").write_bytes(data)
            (rel_dir / "manifest.sig").write_text("dummy-sig\n", encoding="ascii")
            manifest = {
                "files": [
                    {"path": "app.txt", "sha256": hashlib.sha256(data).hexdigest(), "size": len(data)}
                ]
            }
            (rel_dir / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")

            cmd = f'source "{COMMON_SH}"\nmanifest_files_verify "{rel_dir}/manifest.json" "{rel_dir}"\n'
            res = subprocess.run(["bash", "-ec", cmd], capture_output=True, text=True, timeout=15)
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            self.assertNotIn("manifest.sig", res.stderr)

            # Tampered payload must still fail
            (rel_dir / "app.txt").write_bytes(b"tampered\n")
            res2 = subprocess.run(["bash", "-ec", cmd], capture_output=True, text=True, timeout=15)
            self.assertNotEqual(res2.returncode, 0)

    def test_build_sh_compact_files_manifest_sha256_and_manifest_fields(self):
        build_src = BUILD_SH.read_text(encoding="utf-8")
        update_full_src = BUILD_UPDATE_FULL_SH.read_text(encoding="utf-8")
        for token in (
            '--arg format_version "1"',
            '--arg package_type "update-full"',
            '--arg image_mode "full"',
            '--arg version_from "*"',
            '--arg version_to "$VERSION"',
            'MIN_EXECUTOR_PROTOCOL=2',
            'min_executor_version:$min_executor_version',
            'compose_changes:["docker-compose.yml"]',
            'host_components:["hostctl","upgrade-executor"]',
            "manifest.sig",
        ):
            self.assertIn(token, build_src)
        self.assertIn("manifest.sig", update_full_src)
        self.assertIn("files_manifest_sha256", update_full_src)

        # Execute the exact Python compact files_manifest_sha256 generator from build.sh
        py_block = build_src.split('files_info="$(python3 - "$pkg_dir" <<\'PY\'', 1)[1].split("\nPY\n", 1)[0]
        with tempfile.TemporaryDirectory(prefix="wdsp-build-hash-") as tmp:
            pkg_dir = Path(tmp) / "pkg"
            pkg_dir.mkdir()
            (pkg_dir / "manifest.json").write_text("{}\n", encoding="utf-8")
            (pkg_dir / "manifest.sig").write_text("sig\n", encoding="ascii")
            (pkg_dir / "docker-compose.yml").write_bytes(b"services: {}\n")
            (pkg_dir / "ops").mkdir()
            (pkg_dir / "ops/apply.sh").write_bytes(b"#!/bin/bash\n")

            res = subprocess.run(
                ["python3", "-c", py_block, str(pkg_dir)],
                capture_output=True, text=True, timeout=15,
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            out_lines = res.stdout.strip().splitlines()
            self.assertEqual(len(out_lines), 2)
            files_list = json.loads(out_lines[0])
            paths = [item["path"] for item in files_list]
            self.assertEqual(paths, ["docker-compose.yml", "ops/apply.sh"])
            self.assertEqual(out_lines[1], compute_compact_files_manifest_sha256(files_list))

            # Illegal path character (<) must be rejected
            (pkg_dir / "bad<name>.txt").write_bytes(b"x")
            res_bad = subprocess.run(
                ["python3", "-c", py_block, str(pkg_dir)],
                capture_output=True, text=True, timeout=15,
            )
            self.assertNotEqual(res_bad.returncode, 0)


class ExecutorV2AndWALTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="wdsp-exec-v2-")
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name).resolve()
        self.priv_key, self.pub_key = generate_ed25519_keypair(self.base)

        self.install_root = self.base / "opt" / "jiuzhang-wdsp"
        self.arch = host_arch()
        self.old_release = self.install_root / "releases" / "1.22.0-20261120" / f"jiuzhang-wdsp-offline-1.22.0-{self.arch}"
        self.old_release.mkdir(parents=True)
        (self.old_release / "manifest.json").write_text(
            json.dumps({"edition": "wdsp", "version": "1.22.0", "arch": self.arch}) + "\n",
            encoding="utf-8",
        )
        (self.old_release / "docker-compose.yml").write_text("name: jiuzhang-wdsp\n", encoding="utf-8")
        (self.old_release / ".env").write_text(
            "POSTGRES_PASSWORD=secret\nGATEWAY_PUBLISH_SMOKE_ADDR=127.0.0.1\n",
            encoding="utf-8",
        )
        self.shared_runtime = self.old_release / "runtime"
        self.shared_runtime.mkdir()
        (self.shared_runtime / "backups").mkdir()
        self.current_link = self.install_root / "current"
        self.current_link.symlink_to(self.old_release)

        self.runtime_dir = self.base / "runtime-vol"
        for sub in ("upgrade-packages", "upgrade-executor/jobs", "upgrade-executor/results", "upgrade-executor/progress"):
            (self.runtime_dir / sub).mkdir(parents=True)
        self.host_state_dir = self.base / "host-state"
        for sub in ("work", "state", "state/retired-overrides", "compose-overrides.d"):
            (self.host_state_dir / sub).mkdir(parents=True)

        self.config_file = self.base / "test-executor.conf"
        self.config_file.write_text(
            f"RUNTIME_DIR={self.runtime_dir}\n"
            f"HOST_STATE_DIR={self.host_state_dir}\n"
            f"COMPOSE_FILE={self.old_release / 'docker-compose.yml'}\n"
            f"ENV_FILE={self.old_release / '.env'}\n"
            f"API_URL=http://127.0.0.1:18081\n"
            f"TIMEOUT=30\n"
            f"INSTALL_ROOT={self.install_root}\n"
            f"CURRENT_LINK={self.current_link}\n",
            encoding="utf-8",
        )

        # Minimal stub bin for docker / systemctl
        self.stub_bin = self.base / "stub-bin"
        self.stub_bin.mkdir()
        self._write_stub(
            "docker",
            "#!/usr/bin/env bash\n"
            'case "$1" in\n'
            '  info) printf "%s\\n" "$TEST_DOCKER_ROOT" ;;\n'
            '  compose)\n'
            '    if [[ "$*" == *"config --format json"* ]]; then\n'
            '      printf \'{"name":"jiuzhang-wdsp","services":{"api":{"image":"a"},"gateway":{"image":"g","volumes":[]}}}\\n\'\n'
            '    fi\n'
            '    ;;\n'
            '  volume) exit 1 ;;\n'
            '  *) exit 0 ;;\n'
            'esac\n',
        )
        self._write_stub(
            "systemctl",
            "#!/usr/bin/env bash\n"
            'if [[ "$1" == "is-active" ]]; then echo active; exit 0; fi\n'
            "exit 0\n",
        )
        if shutil.which("flock") is None:
            self._write_stub(
                "flock",
                "#!/usr/bin/env python3\n"
                "import fcntl, sys\n"
                "nb = '-n' in sys.argv[1:]\n"
                "fd_s = [a for a in sys.argv[1:] if not a.startswith('-')][-1]\n"
                "flags = fcntl.LOCK_EX | (fcntl.LOCK_NB if nb else 0)\n"
                "try:\n"
                "    fcntl.flock(int(fd_s), flags)\n"
                "except BlockingIOError:\n"
                "    sys.exit(1)\n",
            )
        if shutil.which("sha256sum") is None:
            self._write_stub(
                "sha256sum",
                "#!/usr/bin/env python3\n"
                "import hashlib, sys\n"
                "for p in sys.argv[1:]:\n"
                "    h = hashlib.sha256()\n"
                "    with open(p, 'rb') as fh:\n"
                "        for chunk in iter(lambda: fh.read(1 << 20), b''):\n"
                "            h.update(chunk)\n"
                "    print(f'{h.hexdigest()}  {p}')\n",
            )
        if shutil.which("timeout") is None:
            self._write_stub(
                "timeout",
                "#!/usr/bin/env bash\n"
                "shift\n"
                'exec "$@"\n',
            )
        self.test_bin_dir = self.base / "installed-libexec"
        self.test_bin_dir.mkdir()
        self.test_unit_dir = self.base / "installed-units"
        self.test_unit_dir.mkdir()
        self.install_log = self.base / "install-executor.log"

        # Build a non-root sandbox copy of EXECUTOR_SH for unit execution on non-root dev hosts
        # (Unmodified EXECUTOR_SH is also tested explicitly for root enforcement & prod guard.)
        uid = os.getuid()
        sandbox_src = EXECUTOR_SH.read_text(encoding="utf-8")
        sandbox_src = sandbox_src.replace(
            '[[ $EUID -eq 0 ]] || { printf \'%s\\n\' \'必须以 root 运行\' >&2; exit 1; }',
            f'[[ $EUID -eq {uid} ]] || {{ printf \'%s\\n\' \'必须以 root 运行\' >&2; exit 1; }}',
            1,
        )
        sandbox_src = sandbox_src.replace(
            '[[ "$owner" == 0 ]] && (( (0$mode & 022) == 0 )) || {',
            f'[[ "$owner" == {uid} ]] && (( (0$mode & 022) == 0 )) || {{',
            1,
        )
        sandbox_src = sandbox_src.replace(
            'st.st_uid != 0',
            f'st.st_uid not in (0, {uid})',
        )
        sandbox_src = sandbox_src.replace(
            'install -m 0755 -o root -g root',
            'install -m 0755',
        )
        sandbox_src = sandbox_src.replace(
            'install -m 0600 -o root -g root',
            'install -m 0600',
        )
        self.sandbox_executor = self.base / "upgrade-executor-sandbox.sh"
        self.sandbox_executor.write_text(sandbox_src, encoding="utf-8")
        self.sandbox_executor.chmod(0o755)
        self.config_file.chmod(0o600)
        self.host_state_dir.chmod(0o700)

    def _write_stub(self, name: str, body: str) -> Path:
        p = self.stub_bin / name
        p.write_text(body, encoding="utf-8")
        p.chmod(0o755)
        return p

    def _env(self, extra: dict[str, str] | None = None) -> dict[str, str]:
        env = os.environ.copy()
        env["PATH"] = f"{self.stub_bin}:{env['PATH']}"
        env["TEST_DOCKER_ROOT"] = str(self.base)
        env["TEST_MIN_RELEASE_FREE_BYTES"] = "1024"
        env["TEST_MIN_DOCKER_FREE_BYTES"] = "1024"
        env["TEST_RECOVERY_WAIT_SECONDS"] = "0"
        env["TEST_EXECUTOR_BIN_DIR"] = str(self.test_bin_dir)
        env["TEST_SYSTEMD_UNIT_DIR"] = str(self.test_unit_dir)
        env["TEST_INSTALL_EXECUTOR_LOG"] = str(self.install_log)
        if extra:
            env.update(extra)
        return env

    def _submit_job(self, pkg_path: Path, pkg_sha: str, *, version_from: str = "1.22.0", version_to: str = "1.23.0",
                    backup_id: str | None = None, pkg_type: str = "update-full") -> str:
        job_id = str(uuid.uuid4())
        dst_pkg = self.runtime_dir / "upgrade-packages" / pkg_path.name
        shutil.copy2(pkg_path, dst_pkg)
        req = {
            "job_id": job_id,
            "package_file": pkg_path.name,
            "package_sha256": pkg_sha,
            "package_type": pkg_type,
            "version_from": version_from,
            "version_to": version_to,
            "requested_at": "2026-11-29T03:00:00Z",
        }
        if backup_id is not None:
            req["existing_backup_id"] = backup_id
        (self.runtime_dir / "upgrade-executor/jobs" / f"{job_id}.json").write_text(
            json.dumps(req), encoding="utf-8"
        )
        return job_id

    def test_write_capabilities_schema_no_host_paths_and_lock_free(self):
        # Hold executor.lock exclusively to prove --write-capabilities does not block on it
        lock_file = self.host_state_dir / "executor.lock"
        with open(lock_file, "w") as lf:
            fcntl.flock(lf.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            res = subprocess.run(
                ["bash", str(self.sandbox_executor), "--config", str(self.config_file), "--write-capabilities"],
                env=self._env(), capture_output=True, text=True, timeout=15,
            )
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)

        cap_path = self.runtime_dir / "upgrade-executor/capabilities.json"
        self.assertTrue(cap_path.is_file())
        self.assertEqual(stat.S_IMODE(cap_path.stat().st_mode), 0o640)
        raw = cap_path.read_text(encoding="utf-8")
        cap = json.loads(raw)
        self.assertEqual(cap["schema_version"], 1)
        self.assertEqual(cap["protocol_version"], 2)
        self.assertIn("update-full", cap["supported_package_types"])
        for feat in ("layer-delta", "update-full", "existing-backup-id", "progress-reporting", "self-update", "boot-recovery"):
            self.assertIn(feat, cap["capabilities"])
        self.assertEqual(cap["max_expanded_bytes"], 17179869184)
        self.assertEqual(cap["release_layout"], "slots")
        self.assertGreater(cap["release_disk_free_bytes"], 0)
        self.assertGreater(cap["docker_disk_free_bytes"], 0)
        # Never leak host absolute paths
        self.assertNotIn("compose_file", cap)
        self.assertNotIn("current_release", cap)
        self.assertNotIn(str(self.install_root), raw)
        self.assertNotIn(str(self.old_release), raw)

    def test_prod_config_symlink_still_rejects_test_pubkey_and_non_root(self):
        # Unmodified EXECUTOR_SH rejects --test-pubkey on prod config
        res = subprocess.run(
            ["bash", str(EXECUTOR_SH), "--config", "/etc/jiuzhang/upgrade-executor.conf", "--test-pubkey", str(self.pub_key)],
            capture_output=True, text=True, timeout=10,
        )
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("--test-pubkey", res.stderr)
        if os.getuid() != 0:
            res_nr = subprocess.run(
                ["bash", str(EXECUTOR_SH), "--config", str(self.config_file), "--write-capabilities"],
                capture_output=True, text=True, timeout=10,
            )
            self.assertNotEqual(res_nr.returncode, 0)
            self.assertIn("必须以 root 运行", res_nr.stderr)

    def test_update_full_security_rejections_fail_closed_pre_switch(self):
        cases = [
            ("tampered_sig", {"tamper_sig": True}, str(uuid.uuid4()), "UNPACK_FAILED", None),
            ("tampered_files_hash", {"tamper_files_hash": True}, str(uuid.uuid4()), "UNPACK_FAILED", None),
            ("extra_unmanifested_file", {"unmanifested_files": {"rogue.sh": b"pwn"}}, str(uuid.uuid4()), "UNPACK_FAILED", None),
            ("missing_manifested_file", {"omit_from_tar": {"images/jiuzhang-server.tar"}}, str(uuid.uuid4()), "UNPACK_FAILED", None),
            ("symlink_in_tar", {"add_symlink": ("evil-link", "/etc/passwd")}, str(uuid.uuid4()), "UNPACK_FAILED", None),
            ("contains_env_file", {"extra_files": {".env": b"FOO=bar\n"}}, str(uuid.uuid4()), "UNPACK_FAILED", None),
            ("contains_runtime_file", {"extra_files": {"runtime/leak": b"x"}}, str(uuid.uuid4()), "UNPACK_FAILED", None),
            ("same_version", {"version_to": "1.22.0"}, str(uuid.uuid4()), "UNPACK_FAILED", None),
            ("downgrade_version", {"version_to": "1.21.9"}, str(uuid.uuid4()), "UNPACK_FAILED", None),
            ("development_mode", {"delivery_mode": "development"}, str(uuid.uuid4()), "UNPACK_FAILED", None),
            ("min_protocol_too_high", {"min_executor_protocol": 3}, str(uuid.uuid4()), "EXECUTOR_CAPABILITY_MISMATCH", None),
            ("min_version_too_high", {"min_executor_version": "9.9.9"}, str(uuid.uuid4()), "EXECUTOR_CAPABILITY_MISMATCH", None),
            ("missing_backup_id", {}, None, "BACKUP_VERIFY_FAILED", None),
            ("disk_space_insufficient", {}, str(uuid.uuid4()), "DISK_SPACE_INSUFFICIENT",
             {"TEST_MIN_RELEASE_FREE_BYTES": str(10**18)}),
        ]
        for label, build_kw, bid, expected_code, extra_env in cases:
            with self.subTest(case=label):
                vto = build_kw.get("version_to", "1.23.0")
                tar_p, sha = build_signed_update_full_tarball(self.base, self.priv_key, **build_kw)
                job_id = self._submit_job(tar_p, sha, version_to=vto, backup_id=bid)
                res = subprocess.run(
                    ["bash", str(self.sandbox_executor), "--config", str(self.config_file), "--test-pubkey", str(self.pub_key)],
                    env=self._env(extra_env), capture_output=True, text=True, timeout=20,
                )
                self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
                result_file = self.runtime_dir / "upgrade-executor/results" / f"{job_id}.json"
                self.assertTrue(result_file.is_file(), f"{label}: missing result file")
                result = json.loads(result_file.read_text(encoding="utf-8"))
                self.assertEqual(result["status"], "FAILED", result)
                self.assertEqual(result["error_code"], expected_code, result)
                self.assertFalse(result["switch_started"], result)
                self.assertEqual(result["rollback_status"], "NOT_NEEDED", result)
                # Current link untouched and no stray slots left behind
                self.assertEqual(self.current_link.resolve(), self.old_release.resolve())
                self.assertFalse((self.host_state_dir / "state/active-tx.json").exists())
                slots = [p.name for p in (self.install_root / "releases").iterdir()]
                self.assertEqual(slots, ["1.22.0-20261120"], f"{label}: stray slots {slots}")

    def test_update_full_e2e_success_retires_overrides_switches_current_and_self_updates(self):
        (self.host_state_dir / "compose-overrides.d/component-mirrorcap.yml").write_text("services: {}\n")
        apply_ok = (
            "#!/usr/bin/env bash\n"
            "set -euo pipefail\n"
            'printf "%s\\n" "$*" > "${TEST_APPLY_ARGS_FILE}"\n'
            "exit 0\n"
        )
        apply_args_file = self.base / "apply-args.txt"
        tar_p, sha = build_signed_update_full_tarball(self.base, self.priv_key, apply_script=apply_ok)
        backup_id = str(uuid.uuid4())
        job_id = self._submit_job(tar_p, sha, backup_id=backup_id)

        res = subprocess.run(
            ["bash", str(self.sandbox_executor), "--config", str(self.config_file), "--test-pubkey", str(self.pub_key)],
            env=self._env({"TEST_APPLY_ARGS_FILE": str(apply_args_file)}),
            capture_output=True, text=True, timeout=30,
        )
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)

        result = json.loads((self.runtime_dir / "upgrade-executor/results" / f"{job_id}.json").read_text())
        self.assertEqual(result["status"], "SUCCESS", result)
        self.assertTrue(result["switch_started"])
        self.assertEqual(result["rollback_status"], "NOT_NEEDED")
        self.assertEqual(result["warnings"], [])

        # Current symlink switched to new lifecycle-compatible release slot
        new_rel = self.current_link.resolve()
        self.assertNotEqual(new_rel, self.old_release.resolve())
        self.assertEqual(new_rel.name, f"jiuzhang-wdsp-offline-1.23.0-{self.arch}")
        self.assertEqual(new_rel.parent.parent, self.install_root / "releases")
        # .env copied 0600 and GATEWAY_PUBLISH_SMOKE_ADDR patched
        env_text = (new_rel / ".env").read_text(encoding="utf-8")
        self.assertIn("GATEWAY_PUBLISH_SMOKE_ADDR=host.docker.internal", env_text)
        self.assertEqual(stat.S_IMODE((new_rel / ".env").stat().st_mode), 0o600)
        self.assertEqual((new_rel / "runtime").resolve(), self.shared_runtime.resolve())

        # apply.sh received locked flags
        apply_args = apply_args_file.read_text(encoding="utf-8")
        self.assertIn(f"--existing-backup-id {backup_id}", apply_args)
        self.assertIn("--skip-executor-reinstall", apply_args)
        self.assertIn("--tx-file", apply_args)
        self.assertIn("--progress-file", apply_args)

        # Old compose-overrides.d retired & install-executor.sh called with --no-start-service
        self.assertFalse((self.host_state_dir / "compose-overrides.d/component-mirrorcap.yml").exists())
        self.assertTrue((self.host_state_dir / "state/retired-overrides" / job_id / "component-mirrorcap.yml").is_file())
        self.assertIn("--no-start-service", self.install_log.read_text(encoding="utf-8"))

        # WAL cleaned up and job archived .done
        self.assertFalse((self.host_state_dir / "state/active-tx.json").exists())
        self.assertTrue((self.runtime_dir / "upgrade-executor/jobs" / f"{job_id}.done").is_file())

    def test_self_update_failure_emits_non_fatal_warning_without_rolling_back_healthy_stack(self):
        # Pre-seed an existing executor binary to verify restore on failed self-update
        existing_bin = self.test_bin_dir / "jiuzhang-upgrade-executor"
        existing_bin.write_text("#!/usr/bin/env bash\n# old-working-bin\nexit 0\n")
        existing_bin.chmod(0o755)

        failing_installer = "#!/usr/bin/env bash\nexit 1\n"
        tar_p, sha = build_signed_update_full_tarball(
            self.base, self.priv_key, install_executor_script=failing_installer
        )
        job_id = self._submit_job(tar_p, sha, backup_id=str(uuid.uuid4()))
        res = subprocess.run(
            ["bash", str(self.sandbox_executor), "--config", str(self.config_file), "--test-pubkey", str(self.pub_key)],
            env=self._env(), capture_output=True, text=True, timeout=30,
        )
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        result = json.loads((self.runtime_dir / "upgrade-executor/results" / f"{job_id}.json").read_text())
        self.assertEqual(result["status"], "SUCCESS", result)
        self.assertEqual([w["code"] for w in result["warnings"]], ["EXECUTOR_SELF_UPDATE_WARNING"])
        # Healthy business stack stayed on new release and old binary preserved
        self.assertEqual(self.current_link.resolve().name, f"jiuzhang-wdsp-offline-1.23.0-{self.arch}")
        self.assertIn("old-working-bin", existing_bin.read_text(encoding="utf-8"))

    def test_update_full_apply_failure_after_switch_reports_rolled_back_and_keeps_current(self):
        apply_fail_with_rb = (
            "#!/usr/bin/env bash\n"
            "set -euo pipefail\n"
            'tx=""\n'
            'while [[ $# -gt 0 ]]; do\n'
            '  case "$1" in --tx-file) tx="$2"; shift 2 ;; *) shift ;; esac\n'
            'done\n'
            'if [[ -n "$tx" ]]; then\n'
            '  jq \'.phase = "SWITCHING"\' "$tx" > "${tx}.tmp" && mv -f "${tx}.tmp" "$tx"\n'
            'fi\n'
            'cat > "$WDSP_EXECUTOR_ERROR_FILE" <<\'EOF\'\n'
            '{"error_code":"COMPOSE_RECREATE_FAILED","message":"新容器健康检查失败","switch_started":true,"rollback_status":"SUCCEEDED","rollback_message":"宿主机已自动回滚"}\n'
            'EOF\n'
            "exit 1\n"
        )
        tar_p, sha = build_signed_update_full_tarball(
            self.base, self.priv_key, apply_script=apply_fail_with_rb
        )
        job_id = self._submit_job(tar_p, sha, backup_id=str(uuid.uuid4()))
        res = subprocess.run(
            ["bash", str(self.sandbox_executor), "--config", str(self.config_file), "--test-pubkey", str(self.pub_key)],
            env=self._env(), capture_output=True, text=True, timeout=30,
        )
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        result = json.loads((self.runtime_dir / "upgrade-executor/results" / f"{job_id}.json").read_text())
        self.assertEqual(result["status"], "FAILED", result)
        self.assertEqual(result["error_code"], "COMPOSE_RECREATE_FAILED", result)
        self.assertTrue(result["switch_started"])
        self.assertEqual(result["rollback_status"], "SUCCEEDED")
        self.assertEqual(self.current_link.resolve(), self.old_release.resolve())
        self.assertFalse((self.host_state_dir / "state/active-tx.json").exists())
        self.assertTrue((self.runtime_dir / "upgrade-executor/jobs" / f"{job_id}.failed").is_file())

    def test_job_id_spoofing_non_uuid_quarantine_and_empty_package_type_field_parsing(self):
        # 1. Non-UUID queued filename must be quarantined to .invalid without touching results/ or work/
        bad_job = self.runtime_dir / "upgrade-executor/jobs/not-a-uuid.json"
        bad_job.write_text('{"job_id":"not-a-uuid"}', encoding="utf-8")
        # 2. Spoofed job_id inside <uuid-A>.json targeting <uuid-B> must fail <uuid-A> and never touch <uuid-B>
        victim_id = str(uuid.uuid4())
        spoof_id = str(uuid.uuid4())
        victim_result = self.runtime_dir / "upgrade-executor/results" / f"{victim_id}.json"
        victim_result.write_text('{"status":"SUCCESS","sentinel":true}\n', encoding="utf-8")
        victim_work = self.host_state_dir / "work" / victim_id
        victim_work.mkdir(parents=True)
        (victim_work / "keep").write_text("safe", encoding="utf-8")
        tar_p, sha = build_signed_update_full_tarball(self.base, self.priv_key)
        shutil.copy2(tar_p, self.runtime_dir / "upgrade-packages" / tar_p.name)
        (self.runtime_dir / "upgrade-executor/jobs" / f"{spoof_id}.json").write_text(json.dumps({
            "job_id": victim_id,
            "package_file": tar_p.name,
            "package_sha256": sha,
            "package_type": "update-full",
            "version_from": "1.22.0",
            "version_to": "1.23.0",
            "existing_backup_id": str(uuid.uuid4()),
            "requested_at": "2026-11-29T03:00:00Z",
        }), encoding="utf-8")

        res = subprocess.run(
            ["bash", str(self.sandbox_executor), "--config", str(self.config_file), "--test-pubkey", str(self.pub_key)],
            env=self._env(), capture_output=True, text=True, timeout=20,
        )
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertFalse(bad_job.exists())
        self.assertTrue((self.runtime_dir / "upgrade-executor/jobs/not-a-uuid.invalid").is_file())
        self.assertFalse((self.runtime_dir / "upgrade-executor/results/not-a-uuid.json").exists())
        # Victim untouched
        self.assertIn('"sentinel":true', victim_result.read_text(encoding="utf-8"))
        self.assertTrue((victim_work / "keep").is_file())
        # Spoofed job failed under its own filename UUID
        spoof_res = json.loads((self.runtime_dir / "upgrade-executor/results" / f"{spoof_id}.json").read_text())
        self.assertEqual(spoof_res["status"], "FAILED")
        self.assertIn("不一致", spoof_res["message"])

        # 3. Empty package_type with non-empty existing_backup_id must NOT shift fields (IFS='|' fix)
        apply_args_file = self.base / "apply-args-empty-pkgtype.txt"
        apply_ok = '#!/usr/bin/env bash\nprintf "%s\\n" "$*" > "${TEST_APPLY_ARGS_FILE}"\nexit 0\n'
        tar_p2, sha2 = build_signed_update_full_tarball(self.base, self.priv_key, apply_script=apply_ok)
        bid = str(uuid.uuid4())
        job_id2 = self._submit_job(tar_p2, sha2, backup_id=bid, pkg_type="")
        res2 = subprocess.run(
            ["bash", str(self.sandbox_executor), "--config", str(self.config_file), "--test-pubkey", str(self.pub_key)],
            env=self._env({"TEST_APPLY_ARGS_FILE": str(apply_args_file)}),
            capture_output=True, text=True, timeout=30,
        )
        self.assertEqual(res2.returncode, 0, res2.stdout + res2.stderr)
        r2 = json.loads((self.runtime_dir / "upgrade-executor/results" / f"{job_id2}.json").read_text())
        self.assertEqual(r2["status"], "SUCCESS", r2)
        self.assertIn(f"--existing-backup-id {bid}", apply_args_file.read_text(encoding="utf-8"))

    def test_wal_boot_recovery_across_preparing_switching_committing_and_orphans(self):
        tx_file = self.host_state_dir / "state/active-tx.json"

        # 1. PREPARING recovery: cleans up staged slot and writes FAILED / NOT_NEEDED
        j1 = str(uuid.uuid4())
        slot1 = self.install_root / "releases" / "1.23.0-prep"
        rel1 = slot1 / f"jiuzhang-wdsp-offline-1.23.0-{self.arch}"
        rel1.mkdir(parents=True)
        proc1 = self.runtime_dir / "upgrade-executor/jobs" / f"{j1}.processing"
        proc1.write_text("{}", encoding="utf-8")
        tx_file.write_text(json.dumps({
            "schema_version": 1, "job_id": j1, "package_type": "update-full", "phase": "PREPARING",
            "old_release": str(self.old_release), "new_release": str(rel1), "slot_dir": str(slot1),
            "processing_file": str(proc1),
        }), encoding="utf-8")
        res = subprocess.run(
            ["bash", str(self.sandbox_executor), "--config", str(self.config_file), "--recover"],
            env=self._env(), capture_output=True, text=True, timeout=20,
        )
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertFalse(slot1.exists())
        self.assertFalse(tx_file.exists())
        r1 = json.loads((self.runtime_dir / "upgrade-executor/results" / f"{j1}.json").read_text())
        self.assertEqual(r1["status"], "FAILED")
        self.assertEqual(r1["error_code"], "EXECUTOR_INTERRUPTED")
        self.assertFalse(r1["switch_started"])
        self.assertEqual(r1["rollback_status"], "NOT_NEEDED")
        self.assertTrue((self.runtime_dir / "upgrade-executor/jobs" / f"{j1}.failed").is_file())

        # 2. SWITCHING recovery (rollback succeeds): runs rollback.sh --skip-executor-reinstall
        j2 = str(uuid.uuid4())
        slot2 = self.install_root / "releases" / "1.23.0-switch"
        rel2 = slot2 / f"jiuzhang-wdsp-offline-1.23.0-{self.arch}"
        (rel2 / "ops/upgrade").mkdir(parents=True)
        (rel2 / "ops/upgrade/.upgrade-state.env").write_text("FULL_UPGRADE=true\n")
        rb_log = self.base / "rb-recover.log"
        rb_sh = rel2 / "ops/upgrade/rollback.sh"
        rb_sh.write_text(f'#!/usr/bin/env bash\nprintf "%s\\n" "$*" > "{rb_log}"\nexit 0\n')
        rb_sh.chmod(0o755)
        proc2 = self.runtime_dir / "upgrade-executor/jobs" / f"{j2}.processing"
        proc2.write_text("{}", encoding="utf-8")
        tx_file.write_text(json.dumps({
            "schema_version": 1, "job_id": j2, "package_type": "update-full", "phase": "SWITCHING",
            "old_release": str(self.old_release), "new_release": str(rel2), "slot_dir": str(slot2),
            "processing_file": str(proc2),
        }), encoding="utf-8")
        res = subprocess.run(
            ["bash", str(self.sandbox_executor), "--config", str(self.config_file), "--recover"],
            env=self._env(), capture_output=True, text=True, timeout=20,
        )
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertIn("--skip-executor-reinstall", rb_log.read_text())
        r2 = json.loads((self.runtime_dir / "upgrade-executor/results" / f"{j2}.json").read_text())
        self.assertEqual(r2["error_code"], "EXECUTOR_INTERRUPTED")
        self.assertTrue(r2["switch_started"])
        self.assertEqual(r2["rollback_status"], "SUCCEEDED")
        self.assertFalse(tx_file.exists())

        # 3. SWITCHING recovery (rollback fails): archives tx to prevent reboot loop & preserves diagnostics
        j3 = str(uuid.uuid4())
        rb_sh.write_text("#!/usr/bin/env bash\necho 'POSTGRES_DOWN_DIAGNOSTIC' >&2\nexit 1\n")
        proc3 = self.runtime_dir / "upgrade-executor/jobs" / f"{j3}.processing"
        proc3.write_text("{}", encoding="utf-8")
        tx_file.write_text(json.dumps({
            "schema_version": 1, "job_id": j3, "package_type": "update-full", "phase": "SWITCHING",
            "old_release": str(self.old_release), "new_release": str(rel2), "slot_dir": str(slot2),
            "processing_file": str(proc3),
        }), encoding="utf-8")
        res = subprocess.run(
            ["bash", str(self.sandbox_executor), "--config", str(self.config_file), "--recover"],
            env=self._env(), capture_output=True, text=True, timeout=20,
        )
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertIn("POSTGRES_DOWN_DIAGNOSTIC", res.stderr)
        r3 = json.loads((self.runtime_dir / "upgrade-executor/results" / f"{j3}.json").read_text())
        self.assertEqual(r3["error_code"], "ROLLBACK_FAILED")
        self.assertEqual(r3["rollback_status"], "FAILED")
        self.assertIn("POSTGRES_DOWN_DIAGNOSTIC", r3["rollback_message"])
        self.assertFalse(tx_file.exists())
        self.assertTrue((self.host_state_dir / "state" / f"failed-tx-{j3}.json").is_file())

        # 4. COMMITTING recovery: forward-commits 6a–6f to SUCCESS
        j4 = str(uuid.uuid4())
        slot4 = self.install_root / "releases" / "1.23.0-commit"
        rel4 = slot4 / f"jiuzhang-wdsp-offline-1.23.0-{self.arch}"
        (rel4 / "ops/upgrade").mkdir(parents=True)
        (rel4 / "docker-compose.yml").write_text("name: jiuzhang-wdsp\n")
        (rel4 / ".env").write_text("POSTGRES_PASSWORD=secret\n")
        (rel4 / "ops/upgrade/upgrade-executor.sh").write_text("#!/usr/bin/env bash\nexit 0\n")
        (rel4 / "ops/upgrade/image-delta.py").write_text("print('ok')\n")
        inst4 = rel4 / "ops/upgrade/install-executor.sh"
        inst4.write_text(
            "#!/usr/bin/env bash\nset -euo pipefail\n"
            'bin_dir=""\n'
            'while [[ $# -gt 0 ]]; do\n'
            '  case "$1" in --bin-dir) bin_dir="$2"; shift 2 ;; *) shift ;; esac\n'
            'done\n'
            'if [[ -n "$bin_dir" ]]; then\n'
            '  printf "#!/usr/bin/env bash\\nexit 0\\n" > "$bin_dir/jiuzhang-upgrade-executor"\n'
            '  chmod 0755 "$bin_dir/jiuzhang-upgrade-executor"\n'
            'fi\n'
        )
        inst4.chmod(0o755)
        proc4 = self.runtime_dir / "upgrade-executor/jobs" / f"{j4}.processing"
        proc4.write_text("{}", encoding="utf-8")
        tx_file.write_text(json.dumps({
            "schema_version": 1, "job_id": j4, "package_type": "update-full", "phase": "COMMITTING",
            "old_release": str(self.old_release), "new_release": str(rel4), "slot_dir": str(slot4),
            "new_compose": str(rel4 / "docker-compose.yml"), "new_env": str(rel4 / ".env"),
            "current_link": str(self.current_link), "install_root": str(self.install_root),
            "processing_file": str(proc4),
        }), encoding="utf-8")
        res = subprocess.run(
            ["bash", str(self.sandbox_executor), "--config", str(self.config_file), "--recover"],
            env=self._env(), capture_output=True, text=True, timeout=20,
        )
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        r4 = json.loads((self.runtime_dir / "upgrade-executor/results" / f"{j4}.json").read_text())
        self.assertEqual(r4["status"], "SUCCESS", r4)
        self.assertEqual(self.current_link.resolve(), rel4.resolve())
        self.assertFalse(tx_file.exists())
        self.assertTrue((self.runtime_dir / "upgrade-executor/jobs" / f"{j4}.done").is_file())

        # 5. Orphan .processing without active-tx.json
        j5 = str(uuid.uuid4())
        (self.runtime_dir / "upgrade-executor/jobs" / f"{j5}.processing").write_text("{}", encoding="utf-8")
        res = subprocess.run(
            ["bash", str(self.sandbox_executor), "--config", str(self.config_file), "--recover"],
            env=self._env(), capture_output=True, text=True, timeout=20,
        )
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        r5 = json.loads((self.runtime_dir / "upgrade-executor/results" / f"{j5}.json").read_text())
        self.assertEqual(r5["error_code"], "EXECUTOR_INTERRUPTED")
        self.assertTrue((self.runtime_dir / "upgrade-executor/jobs" / f"{j5}.failed").is_file())

    def test_update_full_executor_syncs_docker_gid_atomically_and_keeps_old_env_untouched(self):
        with tempfile.TemporaryDirectory(dir="/tmp", prefix="wdsp-dsock-") as sdir:
            sock_path = Path(sdir) / "docker.sock"
            srv = socket.socket(socket.AF_UNIX)
            srv.bind(str(sock_path))
            self.addCleanup(srv.close)
            expected_gid = str(os.stat(sock_path).st_gid)

            apply_ok = "#!/usr/bin/env bash\nexit 0\n"

            # Case 1: missing CONTAINEROPS_DOCKER_GID and no trailing newline in old .env
            old_env = self.old_release / ".env"
            orig_no_nl = "POSTGRES_PASSWORD=secret\nGATEWAY_PUBLISH_SMOKE_ADDR=127.0.0.1"
            old_env.write_text(orig_no_nl, encoding="utf-8")
            tar_p, sha = build_signed_update_full_tarball(self.base, self.priv_key, version_to="1.23.0", apply_script=apply_ok)
            j1 = self._submit_job(tar_p, sha, version_to="1.23.0", backup_id=str(uuid.uuid4()))
            res = subprocess.run(
                ["bash", str(self.sandbox_executor), "--config", str(self.config_file), "--test-pubkey", str(self.pub_key)],
                env=self._env({"DOCKER_HOST_SOCKET": str(sock_path)}),
                capture_output=True, text=True, timeout=30,
            )
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            self.assertEqual(json.loads((self.runtime_dir / "upgrade-executor/results" / f"{j1}.json").read_text())["status"], "SUCCESS")
            new_env1 = self.current_link.resolve() / ".env"
            text1 = new_env1.read_text(encoding="utf-8")
            self.assertEqual(stat.S_IMODE(new_env1.stat().st_mode), 0o600)
            self.assertIn("GATEWAY_PUBLISH_SMOKE_ADDR=host.docker.internal\n", text1)
            self.assertEqual(text1.splitlines().count(f"CONTAINEROPS_DOCKER_GID={expected_gid}"), 1, text1)
            self.assertEqual(old_env.read_text(encoding="utf-8"), orig_no_nl)

            # Case 2: replace stale and deduplicate repeated CONTAINEROPS_DOCKER_GID
            self.current_link.unlink()
            self.current_link.symlink_to(self.old_release)
            old_env.write_text(
                "POSTGRES_PASSWORD=secret\nCONTAINEROPS_DOCKER_GID=99999\nCONTAINEROPS_DOCKER_GID=12345\n",
                encoding="utf-8",
            )
            tar_p2, sha2 = build_signed_update_full_tarball(self.base, self.priv_key, version_to="1.24.0", apply_script=apply_ok)
            j2 = self._submit_job(tar_p2, sha2, version_to="1.24.0", backup_id=str(uuid.uuid4()))
            res2 = subprocess.run(
                ["bash", str(self.sandbox_executor), "--config", str(self.config_file), "--test-pubkey", str(self.pub_key)],
                env=self._env({"DOCKER_HOST_SOCKET": str(sock_path)}),
                capture_output=True, text=True, timeout=30,
            )
            self.assertEqual(res2.returncode, 0, res2.stdout + res2.stderr)
            self.assertEqual(json.loads((self.runtime_dir / "upgrade-executor/results" / f"{j2}.json").read_text())["status"], "SUCCESS")
            new_env2 = self.current_link.resolve() / ".env"
            lines2 = new_env2.read_text(encoding="utf-8").splitlines()
            gid_lines = [ln for ln in lines2 if ln.startswith("CONTAINEROPS_DOCKER_GID=")]
            self.assertEqual(gid_lines, [f"CONTAINEROPS_DOCKER_GID={expected_gid}"])
            self.assertIn("CONTAINEROPS_DOCKER_GID=99999", old_env.read_text(encoding="utf-8"))


class ApplyRollbackInstallExecutorAndCheckTests(unittest.TestCase):
    def setUp(self):
        sys.path.insert(0, str(Path(__file__).resolve().parent))
        import test_gateway_runtime_contract as gateway_contract
        self.gateway_contract = gateway_contract
        self.base = gateway_contract.GatewayRuntimeContractTests("test_apply_dual_compose_uses_old_ids_and_target_runtime")
        self.base.setUp()
        self.addCleanup(self.base.tearDown)
        self.work = self.base.work
        self.runtime_mp = self.work / "runtime-mount"
        (self.runtime_mp / "backups").mkdir(parents=True)
        self.caddy_mp = self.work / "caddy-mount"
        self.caddy_mp.mkdir()

        for old in (True, False):
            config = self.base.compose_config(old=old)
            suffix = "old" if old else "target"
            config["services"]["api"].update({
                "read_only": True,
                "cap_drop": ["ALL"],
                "security_opt": ["no-new-privileges:true"],
            })
            for service in ("web", "logrotator"):
                config["services"][service] = {"image": f"fixture-{service}:{suffix}-stable"}
            config["services"]["containerops"] = {
                "image": f"fixture-containerops:{suffix}-stable",
                "network_mode": "none",
                "read_only": True,
                "cap_drop": ["ALL"],
                "security_opt": ["no-new-privileges:true"],
            }
            path = self.base.old_compose if old else self.base.new_compose
            path.write_text(json.dumps(config))

        fixture = json.loads(self.base.fixture_file.read_text())
        for service in ("web", "logrotator", "containerops"):
            for suffix in ("old", "target"):
                fixture["images"][f"fixture-{service}:{suffix}-stable"] = {
                    "id": f"sha256:{service}-{suffix}", "entrypoint": None,
                }
        running = fixture.setdefault("running", {})
        running["api"] = {
            "id": "1" * 64, "image": "fixture-server:old-stable", "image_id": "sha256:server-old",
            "mounts": [{"Destination": "/app/runtime", "Source": str(self.runtime_mp)}],
        }
        running["gateway"] = {
            "id": "2" * 64, "image": "fixture-gateway:old-stable", "image_id": "sha256:gateway-old",
            "mounts": [{"Destination": "/var/run/caddy", "Source": str(self.caddy_mp)}],
        }
        fixture.update({
            "schema": 250,
            "target_schema": 251,
            "postgres_id": "a" * 64,
            "migrate_api": True,
        })
        self.base.fixture_file.write_text(json.dumps(fixture))

        # Wrap docker stub to intercept backup_jobs psql queries and add gateway mount on up
        self._wrap_docker_for_backup_queries()
        self.images = self.base.target_release / "images"
        self.images.mkdir()
        (self.images / "jiuzhang-server.tar").write_bytes(b"fixture")
        self.current = self.work / "current"
        self.current.symlink_to(self.work, target_is_directory=True)

    def _wrap_docker_for_backup_queries(self):
        real_docker = self.base.bin / "docker-orig"
        (self.base.bin / "docker").rename(real_docker)
        wrapper = self.base.bin / "docker"
        wrapper.write_text(
            "#!/usr/bin/env python3\n"
            "import json, os, subprocess, sys\n"
            "from pathlib import Path\n"
            "args = sys.argv[1:]\n"
            "if args[:1] == ['exec'] and 'backup_jobs' in ' '.join(args):\n"
            "    row = os.environ.get('TEST_BACKUP_SQL_ROW', '')\n"
            "    if row:\n"
            "        print(row)\n"
            "    sys.exit(0)\n"
            "# Support merging JSON-formatted compose-overrides.d/*.yml files in compose config/up\n"
            "if args[:1] == ['compose']:\n"
            "    files, profiles = [], []\n"
            "    i = 1\n"
            "    while i < len(args):\n"
            "        if args[i] == '-f' and i + 1 < len(args):\n"
            "            files.append(args[i + 1]); i += 2; continue\n"
            "        if args[i] == '--profile' and i + 1 < len(args):\n"
            "            profiles.append(args[i + 1]); i += 2; continue\n"
            "        i += 1\n"
            "    if len(files) > 1:\n"
            "        merged = json.loads(Path(files[0]).read_text())\n"
            "        all_json_overrides = True\n"
            "        for extra_f in files[1:]:\n"
            "            try:\n"
            "                ov = json.loads(Path(extra_f).read_text())\n"
            "            except Exception:\n"
            "                all_json_overrides = False; break\n"
            "            for k, v in (ov.get('services') or {}).items():\n"
            "                merged.setdefault('services', {})[k] = v\n"
            "        if all_json_overrides:\n"
            "            if os.environ.get('TEST_COMPOSE_CALLS_LOG'):\n"
            "                with open(os.environ['TEST_COMPOSE_CALLS_LOG'], 'a') as lf:\n"
            "                    lf.write(json.dumps({'files': files, 'profiles': profiles, 'args': args}) + '\\n')\n"
            "            if 'config' in args:\n"
            "                print(json.dumps(merged))\n"
            "                sys.exit(0)\n"
            "            tmp_merged = Path(files[0]).parent / '.merged-compose-test.json'\n"
            "            tmp_merged.write_text(json.dumps(merged))\n"
            "            new_args = ['compose', '-f', str(tmp_merged)]\n"
            "            j = 1\n"
            "            while j < len(args):\n"
            "                if args[j] == '-f': j += 2; continue\n"
            "                new_args.append(args[j]); j += 1\n"
            "            args = new_args\n"
            f"res = subprocess.run(['{real_docker}', *args])\n"
            "if res.returncode == 0 and args[:1] == ['compose'] and 'up' in args:\n"
            "    fp = Path(os.environ['DOCKER_FIXTURE'])\n"
            "    fx = json.loads(fp.read_text())\n"
            "    if 'gateway' in fx.get('running', {}) and os.environ.get('TEST_CADDY_MP'):\n"
            "        fx['running']['gateway']['mounts'] = [{'Destination': '/var/run/caddy', 'Source': os.environ['TEST_CADDY_MP']}]\n"
            "        fp.write_text(json.dumps(fx))\n"
            "sys.exit(res.returncode)\n",
            encoding="utf-8",
        )
        wrapper.chmod(0o755)

    def _run_with_env(self, script, *args, extra_env: dict[str, str] | None = None):
        saved = {}
        extra = extra_env or {}
        for k, v in extra.items():
            saved[k] = os.environ.get(k)
            os.environ[k] = v
        try:
            return self.base.run_script(script, *args)
        finally:
            for k, old in saved.items():
                if old is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = old

    def test_apply_existing_backup_id_rejects_invalid_and_accepts_verified_backup(self):
        bid = str(uuid.uuid4())
        bref = f"backup-{bid}.jzbk"
        bcontent = b"encrypted-jzbk-content-12345"
        bhash = hashlib.sha256(bcontent).hexdigest()
        bfile = self.runtime_mp / "backups" / bref
        bfile.write_bytes(bcontent)

        # Reject invalid SQL rows / tampered files before switch (BACKUP_VERIFY_FAILED)
        bad_cases = [
            ("missing_row", ""),
            ("not_full", f"CONFIG_ONLY|SUCCESS|t|{len(bcontent)}|{bhash}|{bref}|10"),
            ("not_success", f"FULL|FAILED|t|{len(bcontent)}|{bhash}|{bref}|10"),
            ("not_verified", f"FULL|SUCCESS|f|{len(bcontent)}|{bhash}|{bref}|10"),
            ("stale_backup", f"FULL|SUCCESS|t|{len(bcontent)}|{bhash}|{bref}|9000"),
            ("wrong_ref", f"FULL|SUCCESS|t|{len(bcontent)}|{bhash}|../evil.jzbk|10"),
            ("hash_mismatch", f"FULL|SUCCESS|t|{len(bcontent)}|{'f'*64}|{bref}|10"),
        ]
        for label, sql_row in bad_cases:
            with self.subTest(case=label):
                err_file = self.work / f"err-{label}.json"
                res = self._run_with_env(
                    self.base.apply,
                    "--full", "--images-dir", self.images,
                    "--server-image", "fixture-server:new", "--gateway-image", "fixture-gateway:new",
                    "--compose-file", self.base.old_compose, "--env-file", self.base.env_file,
                    "--new-compose-file", self.base.new_compose,
                    "--previous-compose-file", self.base.old_compose,
                    "--current-link", self.current, "--timeout", "2",
                    "--existing-backup-id", bid, "--skip-executor-reinstall",
                    extra_env={
                        "TEST_BACKUP_SQL_ROW": sql_row,
                        "WDSP_EXECUTOR_ERROR_FILE": str(err_file),
                    },
                )
                self.assertNotEqual(res.returncode, 0, label)
                err_data = json.loads(err_file.read_text())
                self.assertEqual(err_data["error_code"], "BACKUP_VERIFY_FAILED", err_data)
                self.assertFalse(err_data["switch_started"])

        # Reject symlinked backup file on disk
        outside = self.work / "outside.jzbk"
        outside.write_bytes(bcontent)
        bfile.unlink()
        bfile.symlink_to(outside)
        err_sym = self.work / "err-symlink.json"
        res_sym = self._run_with_env(
            self.base.apply,
            "--full", "--images-dir", self.images,
            "--server-image", "fixture-server:new", "--gateway-image", "fixture-gateway:new",
            "--compose-file", self.base.old_compose, "--env-file", self.base.env_file,
            "--new-compose-file", self.base.new_compose,
            "--previous-compose-file", self.base.old_compose,
            "--current-link", self.current, "--timeout", "2",
            "--existing-backup-id", bid, "--skip-executor-reinstall",
            extra_env={
                "TEST_BACKUP_SQL_ROW": f"FULL|SUCCESS|t|{len(bcontent)}|{bhash}|{bref}|10",
                "WDSP_EXECUTOR_ERROR_FILE": str(err_sym),
            },
        )
        self.assertNotEqual(res_sym.returncode, 0)
        self.assertEqual(json.loads(err_sym.read_text())["error_code"], "BACKUP_VERIFY_FAILED")

        # Restore regular file -> valid backup succeeds without calling api_login/backups API,
        # updates active-tx.json to SWITCHING, and emits progress JSON!
        bfile.unlink()
        bfile.write_bytes(bcontent)
        tx_file = self.work / "active-tx.json"
        tx_file.write_text(json.dumps({"phase": "PREPARING", "job_id": bid}))
        prog_file = self.work / "progress.json"
        res_ok = self._run_with_env(
            self.base.apply,
            "--full", "--images-dir", self.images,
            "--server-image", "fixture-server:new", "--gateway-image", "fixture-gateway:new",
            "--compose-file", self.base.old_compose, "--env-file", self.base.env_file,
            "--new-compose-file", self.base.new_compose,
            "--previous-compose-file", self.base.old_compose,
            "--current-link", self.current, "--timeout", "2",
            "--existing-backup-id", bid, "--skip-executor-reinstall",
            "--tx-file", tx_file, "--progress-file", prog_file, "--job-id", bid,
            extra_env={
                "TEST_BACKUP_SQL_ROW": f"FULL|SUCCESS|t|{len(bcontent)}|{bhash}|{bref}|10",
                "TEST_CADDY_MP": str(self.caddy_mp),
            },
        )
        self.assertEqual(res_ok.returncode, 0, res_ok.stdout + res_ok.stderr)
        self.assertEqual(json.loads(tx_file.read_text())["phase"], "SWITCHING")
        prog = json.loads(prog_file.read_text())
        self.assertEqual(prog["stage"], "VERIFY_HEALTH_SWITCH")
        self.assertEqual(prog["job_id"], bid)

    def test_apply_rejects_unsafe_compose_before_mutating_gateway_rules_symlink(self):
        # Set up gateway-rules volume pointing to builtin-1.22.0, then inject docker.sock into target api
        new_cfg = json.loads(self.base.new_compose.read_text())
        new_cfg["services"]["api"]["volumes"] = [
            {"type": "bind", "source": "/var/run/docker.sock", "target": "/var/run/docker.sock"}
        ]
        self.base.new_compose.write_text(json.dumps(new_cfg))

        bid = str(uuid.uuid4())
        bref = f"backup-{bid}.jzbk"
        bcontent = b"encrypted-jzbk"
        bhash = hashlib.sha256(bcontent).hexdigest()
        (self.runtime_mp / "backups" / bref).write_bytes(bcontent)
        err_file = self.work / "err-sec.json"

        res = self._run_with_env(
            self.base.apply,
            "--full", "--images-dir", self.images,
            "--server-image", "fixture-server:new", "--gateway-image", "fixture-gateway:new",
            "--compose-file", self.base.old_compose, "--env-file", self.base.env_file,
            "--new-compose-file", self.base.new_compose,
            "--previous-compose-file", self.base.old_compose,
            "--current-link", self.current, "--timeout", "2",
            "--existing-backup-id", bid, "--skip-executor-reinstall",
            extra_env={
                "TEST_BACKUP_SQL_ROW": f"FULL|SUCCESS|t|{len(bcontent)}|{bhash}|{bref}|10",
                "WDSP_EXECUTOR_ERROR_FILE": str(err_file),
            },
        )
        self.assertNotEqual(res.returncode, 0)
        err_data = json.loads(err_file.read_text())
        self.assertEqual(err_data["error_code"], "COMPOSE_RECREATE_FAILED", err_data)
        self.assertFalse(err_data["switch_started"])

    def test_rollback_allowlist_blocks_env_injection_skips_executor_reinstall_and_restores_overrides(self):
        # Run a successful full upgrade first to produce valid .upgrade-state.env
        bid = str(uuid.uuid4())
        bref = f"backup-{bid}.jzbk"
        bcontent = b"encrypted-jzbk"
        bhash = hashlib.sha256(bcontent).hexdigest()
        (self.runtime_mp / "backups" / bref).write_bytes(bcontent)
        ov_dir = self.work / "host-state/compose-overrides.d"
        ret_dir = self.work / "host-state/state/retired-overrides" / bid
        ov_dir.mkdir(parents=True)
        ret_dir.mkdir(parents=True)
        # Override adds mirrorcap (not present in base old_compose) + enable active pcapd profile!
        (ret_dir / "component-mirrorcap.yml").write_text(json.dumps({
            "services": {"mirrorcap": {"image": "fixture-mirrorcap:old-stable"}}
        }))
        new_cfg = json.loads(self.base.new_compose.read_text())
        new_cfg["services"]["mirrorcap"] = {"image": "fixture-mirrorcap:target-stable"}
        new_cfg["services"]["pcapd"] = {"image": "fixture-pcapd:target-stable"}
        self.base.new_compose.write_text(json.dumps(new_cfg))
        old_cfg = json.loads(self.base.old_compose.read_text())
        old_cfg["services"]["pcapd"] = {"image": "fixture-pcapd:old-stable"}
        self.base.old_compose.write_text(json.dumps(old_cfg))
        fx = json.loads(self.base.fixture_file.read_text())
        fx["images"]["fixture-mirrorcap:old-stable"] = {"id": "sha256:mirrorcap-old", "entrypoint": None}
        fx["images"]["fixture-mirrorcap:target-stable"] = {"id": "sha256:mirrorcap-target", "entrypoint": None}
        fx["images"]["fixture-pcapd:old-stable"] = {"id": "sha256:pcapd-old", "entrypoint": None}
        fx["images"]["fixture-pcapd:target-stable"] = {"id": "sha256:pcapd-target", "entrypoint": None}
        fx["running"]["pcapd"] = {"id": "9" * 64, "image": "fixture-pcapd:old-stable", "image_id": "sha256:pcapd-old"}
        self.base.fixture_file.write_text(json.dumps(fx))
        # Seed active override before apply.sh, then simulate 6b retirement before rollback
        (ov_dir / "component-mirrorcap.yml").write_text((ret_dir / "component-mirrorcap.yml").read_text())
        (ret_dir / "component-mirrorcap.yml").unlink()

        res = self._run_with_env(
            self.base.apply,
            "--full", "--images-dir", self.images,
            "--server-image", "fixture-server:new", "--gateway-image", "fixture-gateway:new",
            "--compose-file", self.base.old_compose, "--env-file", self.base.env_file,
            "--new-compose-file", self.base.new_compose,
            "--previous-compose-file", self.base.old_compose,
            "--current-link", self.current, "--timeout", "2",
            "--existing-backup-id", bid, "--skip-executor-reinstall",
            "--old-compose-overrides-dir", ov_dir, "--job-id", bid,
            extra_env={
                "TEST_BACKUP_SQL_ROW": f"FULL|SUCCESS|t|{len(bcontent)}|{bhash}|{bref}|10",
                "TEST_CADDY_MP": str(self.caddy_mp),
            },
        )
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        # Simulate step 6b retiring overrides prior to manual rollback
        (ov_dir / "component-mirrorcap.yml").rename(ret_dir / "component-mirrorcap.yml")

        # Inject malicious env vars into .upgrade-state.env
        with open(self.base.state, "a", encoding="utf-8") as fh:
            fh.write("PATH=/nonexistent/pwn\nLD_PRELOAD=/nonexistent/evil.so\n")

        # Install a marker install-executor.sh in old release that must NOT be executed
        exec_marker = self.work / "executor-reinstalled.flag"
        self.base.write_executable(
            self.work / "ops/upgrade/install-executor.sh",
            f'#!/usr/bin/env bash\ntouch "{exec_marker}"\n',
        )

        calls_log = self.work / "rollback-compose-calls.jsonl"
        rb = self._run_with_env(
            self.base.rollback, "--yes", "--timeout", "2", "--api-url", "http://127.0.0.1:18081",
            "--skip-executor-reinstall",
            extra_env={"TEST_COMPOSE_CALLS_LOG": str(calls_log)},
        )
        self.assertEqual(rb.returncode, 0, rb.stdout + rb.stderr)
        self.assertFalse(exec_marker.exists(), "--skip-executor-reinstall must skip install-executor.sh")
        self.assertTrue((ov_dir / "component-mirrorcap.yml").is_file(), "retired override must be restored")
        self.assertIn("未授权键", rb.stderr)
        calls = [json.loads(line) for line in calls_log.read_text().splitlines()]
        up_calls = [c for c in calls if "up" in c["args"]]
        self.assertTrue(up_calls, "rollback compose up must include restored overrides")
        self.assertIn(str(ov_dir / "component-mirrorcap.yml"), up_calls[-1]["files"])
        self.assertIn("request-pcap", up_calls[-1]["profiles"])

    def test_apply_pre_upgrade_health_failure_reports_precheck_failed(self):
        self.base.write_executable(
            self.work / "ops/healthcheck/check.sh",
            "#!/usr/bin/env bash\nexit 1\n",
        )
        err_file = self.work / "err-prehealth.json"
        res = self._run_with_env(
            self.base.apply,
            "--full", "--images-dir", self.images,
            "--server-image", "fixture-server:new", "--gateway-image", "fixture-gateway:new",
            "--compose-file", self.base.old_compose, "--env-file", self.base.env_file,
            "--new-compose-file", self.base.new_compose,
            "--previous-compose-file", self.base.old_compose,
            "--current-link", self.current, "--timeout", "2",
            "--existing-backup-id", str(uuid.uuid4()), "--skip-executor-reinstall",
            extra_env={"WDSP_EXECUTOR_ERROR_FILE": str(err_file)},
        )
        self.assertNotEqual(res.returncode, 0)
        err_data = json.loads(err_file.read_text())
        self.assertEqual(err_data["error_code"], "PRECHECK_FAILED", err_data)
        self.assertFalse(err_data["switch_started"])

    def test_install_executor_no_start_service_and_prod_guard(self):
        src = INSTALL_EXECUTOR_SH.read_text(encoding="utf-8")
        for required in (
            "--no-start-service",
            "TimeoutStartSec=3600",
            "jiuzhang-upgrade-capabilities.timer",
            "jiuzhang-upgrade-capabilities.service",
            "jiuzhang-upgrade-recovery.service",
            "atomic_install_file",
            "upgrade-executor/progress",
            "INSTALL_ROOT=%q",
            "CURRENT_LINK=%q",
            "--write-capabilities",
            'if [[ "$NO_START_SERVICE" != true ]]; then',
        ):
            self.assertIn(required, src)
        # Ensure systemctl start/restart jiuzhang-upgrade-executor.service is NEVER called unconditionally
        self.assertNotIn("systemctl restart jiuzhang-upgrade-executor.service", src)
        self.assertEqual(src.count("systemctl start jiuzhang-upgrade-executor.service"), 2)  # guarded + --patch only

    def test_check_sh_probes_mirrorcap_havipd_and_containerops(self):
        src = CHECK_SH.read_text(encoding="utf-8")
        self.assertIn("probe_sidecar_healthcheck mirrorcap /usr/local/bin/mirrorcap", src)
        self.assertIn("probe_sidecar_healthcheck havipd /usr/local/bin/havipd", src)
        self.assertIn("probe_sidecar_healthcheck xdpguard /usr/local/bin/xdpguard", src)
        self.assertIn("probe_containerops_socket", src)
        self.assertIn("CONTAINEROPS_SOCKET", src)
        self.assertIn("--strict-containerops", src)
        self.assertIn("Config.Healthcheck.Test", src)

    def test_apply_probes_containerops_healthcheck_and_passes_strict_flag(self):
        fx = json.loads(self.base.fixture_file.read_text())
        fx["images"]["fixture-containerops:target-stable"]["healthcheck_test"] = [
            "CMD", "/usr/local/bin/containeropsd", "--healthcheck",
        ]
        self.base.fixture_file.write_text(json.dumps(fx))
        bid = str(uuid.uuid4())
        bref = f"backup-{bid}.jzbk"
        bcontent = b"encrypted-jzbk"
        bhash = hashlib.sha256(bcontent).hexdigest()
        (self.runtime_mp / "backups" / bref).write_bytes(bcontent)

        res = self._run_with_env(
            self.base.apply,
            "--full", "--images-dir", self.images,
            "--server-image", "fixture-server:new", "--gateway-image", "fixture-gateway:new",
            "--compose-file", self.base.old_compose, "--env-file", self.base.env_file,
            "--new-compose-file", self.base.new_compose,
            "--previous-compose-file", self.base.old_compose,
            "--current-link", self.current, "--timeout", "2",
            "--existing-backup-id", bid, "--skip-executor-reinstall",
            extra_env={
                "TEST_BACKUP_SQL_ROW": f"FULL|SUCCESS|t|{len(bcontent)}|{bhash}|{bref}|10",
                "TEST_CADDY_MP": str(self.caddy_mp),
            },
        )
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        events = self.base.events()
        exec_cmds = [" ".join(e["args"]) for e in events if e["kind"] == "exec"]
        self.assertTrue(any("/usr/local/bin/containeropsd --healthcheck" in c for c in exec_cmds), exec_cmds)
        health_calls = self.base.health_log.read_text(encoding="utf-8").splitlines()
        self.assertTrue(any("--strict-containerops" in line for line in health_calls), health_calls)

    def test_rollback_containerops_legacy_vs_healthcheck_probe(self):
        for label, old_hc, expect_hc in (
            ("legacy", None, False),
            ("modern", ["CMD", "/usr/local/bin/containeropsd", "--healthcheck"], True),
        ):
            with self.subTest(mode=label):
                self.setUp()
                fx = json.loads(self.base.fixture_file.read_text())
                fx["images"]["fixture-containerops:old-stable"]["healthcheck_test"] = old_hc
                fx["images"]["fixture-containerops:target-stable"]["healthcheck_test"] = [
                    "CMD", "/usr/local/bin/containeropsd", "--healthcheck",
                ]
                self.base.fixture_file.write_text(json.dumps(fx))
                bid = str(uuid.uuid4())
                bref = f"backup-{bid}.jzbk"
                bcontent = b"encrypted-jzbk"
                bhash = hashlib.sha256(bcontent).hexdigest()
                (self.runtime_mp / "backups" / bref).write_bytes(bcontent)
                res = self._run_with_env(
                    self.base.apply,
                    "--full", "--images-dir", self.images,
                    "--server-image", "fixture-server:new", "--gateway-image", "fixture-gateway:new",
                    "--compose-file", self.base.old_compose, "--env-file", self.base.env_file,
                    "--new-compose-file", self.base.new_compose,
                    "--previous-compose-file", self.base.old_compose,
                    "--current-link", self.current, "--timeout", "2",
                    "--existing-backup-id", bid, "--skip-executor-reinstall",
                    extra_env={
                        "TEST_BACKUP_SQL_ROW": f"FULL|SUCCESS|t|{len(bcontent)}|{bhash}|{bref}|10",
                        "TEST_CADDY_MP": str(self.caddy_mp),
                    },
                )
                self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
                # Clear docker log to inspect only rollback.sh exec events
                self.base.docker_log.write_text("", encoding="utf-8")
                rb = self._run_with_env(
                    self.base.rollback, "--yes", "--timeout", "2",
                    "--api-url", "http://127.0.0.1:18081", "--skip-executor-reinstall",
                )
                self.assertEqual(rb.returncode, 0, rb.stdout + rb.stderr)
                rb_execs = [" ".join(e["args"]) for e in self.base.events() if e["kind"] == "exec"]
                has_hc = any("/usr/local/bin/containeropsd --healthcheck" in c for c in rb_execs)
                self.assertEqual(has_hc, expect_hc, f"{label}: {rb_execs}")
                if not expect_hc:
                    self.assertTrue(any("CONTAINEROPS_SOCKET" in c for c in rb_execs), rb_execs)

    def test_prepare_containerops_install_and_update_full_gid_sync(self):
        with tempfile.TemporaryDirectory(dir="/tmp", prefix="wdsp-prep-") as sdir:
            sdir_p = Path(sdir)
            sock_path = sdir_p / "docker.sock"
            srv = socket.socket(socket.AF_UNIX)
            srv.bind(str(sock_path))
            self.addCleanup(srv.close)
            expected_gid = str(os.stat(sock_path).st_gid)

            # 1) prepare-containerops.sh: create missing .env atomically with 0600
            missing_env = sdir_p / "fresh.env"
            res = subprocess.run(
                ["bash", str(PREPARE_CONTAINEROPS_SH), "-e", str(missing_env)],
                env=dict(os.environ, DOCKER_HOST_SOCKET=str(sock_path)),
                capture_output=True, text=True, timeout=10,
            )
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            self.assertEqual(stat.S_IMODE(missing_env.stat().st_mode), 0o600)
            self.assertEqual(missing_env.read_text(encoding="utf-8"), f"CONTAINEROPS_DOCKER_GID={expected_gid}\n")

            # 2) no trailing newline + deduplicate/replace
            no_nl_env = sdir_p / "nonl.env"
            no_nl_env.write_text("FOO=bar", encoding="utf-8")
            res2 = subprocess.run(
                ["bash", str(PREPARE_CONTAINEROPS_SH), "-e", str(no_nl_env)],
                env=dict(os.environ, DOCKER_HOST_SOCKET=str(sock_path)),
                capture_output=True, text=True, timeout=10,
            )
            self.assertEqual(res2.returncode, 0, res2.stdout + res2.stderr)
            self.assertEqual(no_nl_env.read_text(encoding="utf-8"), f"FOO=bar\nCONTAINEROPS_DOCKER_GID={expected_gid}\n")

            dup_env = sdir_p / "dup.env"
            dup_env.write_text("A=1\nCONTAINEROPS_DOCKER_GID=999\nCONTAINEROPS_DOCKER_GID=888\nB=2\n", encoding="utf-8")
            res3 = subprocess.run(
                ["bash", str(PREPARE_CONTAINEROPS_SH), "-e", str(dup_env)],
                env=dict(os.environ, DOCKER_HOST_SOCKET=str(sock_path)),
                capture_output=True, text=True, timeout=10,
            )
            self.assertEqual(res3.returncode, 0, res3.stdout + res3.stderr)
            self.assertEqual(stat.S_IMODE(dup_env.stat().st_mode), 0o600)
            self.assertEqual(
                dup_env.read_text(encoding="utf-8").splitlines(),
                ["A=1", f"CONTAINEROPS_DOCKER_GID={expected_gid}", "B=2"],
            )

            # 3) reject symlink ENV_FILE
            sym_env = sdir_p / "sym.env"
            sym_env.symlink_to(dup_env)
            res4 = subprocess.run(
                ["bash", str(PREPARE_CONTAINEROPS_SH), "-e", str(sym_env)],
                env=dict(os.environ, DOCKER_HOST_SOCKET=str(sock_path)),
                capture_output=True, text=True, timeout=10,
            )
            self.assertNotEqual(res4.returncode, 0)

            # 4) SELinux Enforcing + Docker selinux diagnostic warning
            stub_bin = sdir_p / "bin"
            stub_bin.mkdir()
            (stub_bin / "getenforce").write_text("#!/usr/bin/env bash\necho Enforcing\n", encoding="utf-8")
            (stub_bin / "getenforce").chmod(0o755)
            (stub_bin / "docker").write_text("#!/usr/bin/env bash\necho '[\"name=seccomp\",\"name=selinux\"]'\n", encoding="utf-8")
            (stub_bin / "docker").chmod(0o755)
            res5 = subprocess.run(
                ["bash", str(PREPARE_CONTAINEROPS_SH)],
                env=dict(
                    os.environ,
                    PATH=str(stub_bin) + os.pathsep + os.environ["PATH"],
                    DOCKER_HOST_SOCKET=str(sock_path),
                ),
                capture_output=True, text=True, timeout=10,
            )
            self.assertEqual(res5.returncode, 0, res5.stdout + res5.stderr)
            self.assertEqual(res5.stdout.strip(), f"CONTAINEROPS_DOCKER_GID={expected_gid}")
            self.assertIn("SELinux", res5.stderr)

            # 5) install.sh unconditionally syncs GID even with --reuse-env; update-full.sh syncs in stage_release
            install_src = INSTALL_SH.read_text(encoding="utf-8")
            self.assertNotIn('if [[ "$REUSE_ENV" != "true" ]] || ! grep -q \'^CONTAINEROPS_DOCKER_GID=\'', install_src)
            self.assertIn('DOCKER_SOCK_PATH="${DOCKER_HOST_SOCKET:-/var/run/docker.sock}"', install_src)
            self.assertIn('bash "$SCRIPT_DIR/prepare-containerops.sh" -e "$JZ_ENV_FILE"', install_src)

            uf_src = UPDATE_FULL_SH.read_text(encoding="utf-8")
            stage_start = uf_src.index("stage_release() {")
            digest_start = uf_src.index("LOGIN_DIGEST=\"$(python3", stage_start)
            stage_block = uf_src[stage_start:digest_start]
            self.assertIn('bash "$NEW_RELEASE/ops/install/prepare-containerops.sh" -e "$NEW_RELEASE/.env"', stage_block)


if __name__ == "__main__":
    unittest.main()
