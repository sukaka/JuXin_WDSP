"""Unit and integration tests for Docker & packaging PDF report font guarantees."""
from __future__ import annotations

import gzip
import hashlib
import importlib.util
import io
import json
import os
import platform
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
VERIFIER_PATH = ROOT / "ops/offline-package/verify-image-asset.py"
RUNTIME_IMAGE_PATH = ROOT / "ops/offline-package/runtime-image.py"
IMAGE_DELTA_PATH = ROOT / "ops/upgrade/image-delta.py"
BUILD_SH = ROOT / "ops/offline-package/build.sh"
BUILD_UPDATE_FULL_SH = ROOT / "ops/offline-package/build-update-full.sh"
PACKAGE_RUNTIME_RUN_SH = ROOT / "ops/offline-package/package-runtime-run.sh"
BUILD_UPGRADE_PACK_SH = ROOT / "ops/upgrade/build-upgrade-pack.sh"
BAREMETAL_ASSEMBLE_SH = ROOT / "ops/baremetal/assemble.sh"
COMMON_SH = ROOT / "ops/lib/common.sh"
SIGNING_SH = ROOT / "ops/lib/signing.sh"
SERVER_DOCKERFILE = ROOT / "server/Dockerfile"

FONT_CONTAINER_PATH = "app/assets/fonts/NotoSansCJKsc-VF.ttf"
ONE_MIB = 1048576

_VERIFIER_SPEC = importlib.util.spec_from_file_location("verify_image_asset", VERIFIER_PATH)
VERIFIER = importlib.util.module_from_spec(_VERIFIER_SPEC)
assert _VERIFIER_SPEC and _VERIFIER_SPEC.loader
_VERIFIER_SPEC.loader.exec_module(VERIFIER)

_RUNTIME_SPEC = importlib.util.spec_from_file_location("runtime_image", RUNTIME_IMAGE_PATH)
RUNTIME_IMAGE = importlib.util.module_from_spec(_RUNTIME_SPEC)
assert _RUNTIME_SPEC and _RUNTIME_SPEC.loader
_RUNTIME_SPEC.loader.exec_module(RUNTIME_IMAGE)


def host_arch() -> str:
    m = platform.machine()
    return {"x86_64": "amd64", "amd64": "amd64", "aarch64": "arm64", "arm64": "arm64"}[m]


def make_layer(entries: list[tuple[str, bytes | str, int]]) -> tuple[bytes, str]:
    """Create an uncompressed tar layer.

    Each entry is (name, payload_or_linkname, tarfile_type).
    """
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.PAX_FORMAT) as tf:
        for name, payload, entry_type in entries:
            ti = tarfile.TarInfo(name)
            ti.type = entry_type
            ti.mtime = 1700000000
            if entry_type == tarfile.REGTYPE:
                assert isinstance(payload, bytes)
                ti.size = len(payload)
                ti.mode = 0o644
                tf.addfile(ti, io.BytesIO(payload))
            elif entry_type == tarfile.DIRTYPE:
                ti.mode = 0o755
                tf.addfile(ti)
            elif entry_type == tarfile.SYMTYPE:
                assert isinstance(payload, str)
                ti.linkname = payload
                ti.mode = 0o777
                tf.addfile(ti)
            else:
                raise ValueError(f"unsupported tar type: {entry_type!r}")
    raw = buf.getvalue()
    return raw, "sha256:" + hashlib.sha256(raw).hexdigest()


def make_docker_archive(
    out_path: Path,
    repo_tag: str,
    layers: list[tuple[bytes, str]],
    *,
    gzip_outer: bool = False,
    containerd_gzip_blobs: bool = False,
    arch: str = "amd64",
) -> list[str]:
    diff_ids = [did for _, did in layers]
    config = {
        "architecture": arch,
        "os": "linux",
        "config": {"Env": ["REPORT_FONT_PATH=/app/assets/fonts/NotoSansCJKsc-VF.ttf"]},
        "rootfs": {"type": "layers", "diff_ids": diff_ids},
    }
    cfg_bytes = json.dumps(config, sort_keys=True, separators=(",", ":")).encode("utf-8")
    cfg_name = hashlib.sha256(cfg_bytes).hexdigest() + ".json"
    layer_names: list[str] = []

    mode = "w:gz" if gzip_outer else "w"
    with tarfile.open(out_path, mode) as tf:
        cti = tarfile.TarInfo(cfg_name)
        cti.size = len(cfg_bytes)
        cti.mode = 0o644
        tf.addfile(cti, io.BytesIO(cfg_bytes))

        for idx, (raw, did) in enumerate(layers):
            blob = gzip.compress(raw) if containerd_gzip_blobs else raw
            layer_name = (
                f"blobs/sha256/{hashlib.sha256(blob).hexdigest()}"
                if containerd_gzip_blobs
                else f"{idx}-{did.split(':', 1)[1]}/layer.tar"
            )
            lti = tarfile.TarInfo(layer_name)
            lti.size = len(blob)
            lti.mode = 0o644
            tf.addfile(lti, io.BytesIO(blob))
            layer_names.append(layer_name)

        man_bytes = json.dumps(
            [{"Config": cfg_name, "RepoTags": [repo_tag], "Layers": layer_names}]
        ).encode("utf-8")
        mti = tarfile.TarInfo("manifest.json")
        mti.size = len(man_bytes)
        mti.mode = 0o644
        tf.addfile(mti, io.BytesIO(man_bytes))

    return diff_ids


class VerifyImageAssetTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="wdsp-font-verify-")
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)

    def run_cli(self, archive: Path, *extra: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, str(VERIFIER_PATH), "--archive", str(archive), *extra],
            capture_output=True,
            text=True,
            timeout=30,
        )

    def test_valid_font_passes_in_raw_tar_gzip_tar_and_containerd_blobs(self):
        valid_font = b"\x00\x01\x00\x00" + b"\x00" * (ONE_MIB - 4)
        layer_base = make_layer([("app/bin/jiuzhang-api", b"ELF", tarfile.REGTYPE)])
        layer_font = make_layer([(f"./{FONT_CONTAINER_PATH}", valid_font, tarfile.REGTYPE)])

        cases = [
            ("classic.tar", False, False),
            ("classic.tar.gz", True, False),
            ("containerd.tar", False, True),
            ("containerd.tar.gz", True, True),
        ]
        for filename, gz_outer, cd_blobs in cases:
            with self.subTest(filename=filename):
                archive = self.dir / filename
                make_docker_archive(
                    archive,
                    "jiuzhang-server:1.21.2",
                    [layer_base, layer_font],
                    gzip_outer=gz_outer,
                    containerd_gzip_blobs=cd_blobs,
                )
                info = VERIFIER.verify_image_asset(archive)
                self.assertTrue(info["ok"])
                self.assertEqual(info["path"], FONT_CONTAINER_PATH)
                self.assertEqual(info["size"], ONE_MIB)
                self.assertEqual(info["layer_index"], 1)

                proc = self.run_cli(archive)
                self.assertEqual(proc.returncode, 0, proc.stderr)
                parsed = json.loads(proc.stdout)
                self.assertTrue(parsed["ok"])
                self.assertEqual(parsed["size"], ONE_MIB)

    def test_missing_font_fails(self):
        layer = make_layer([("usr/local/bin/jiuzhang-api", b"ELF", tarfile.REGTYPE)])
        archive = self.dir / "missing.tar"
        make_docker_archive(archive, "jiuzhang-server:1.21.2", [layer])

        with self.assertRaises(VERIFIER.AssetVerificationError):
            VERIFIER.verify_image_asset(archive)

        proc = self.run_cli(archive)
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("缺少目标资产", proc.stderr)

    def test_empty_and_undersized_font_fail(self):
        for size in (0, 16, ONE_MIB - 1):
            with self.subTest(size=size):
                layer = make_layer([(FONT_CONTAINER_PATH, b"A" * size, tarfile.REGTYPE)])
                archive = self.dir / f"tiny-{size}.tar"
                make_docker_archive(archive, "jiuzhang-server:1.21.2", [layer])

                with self.assertRaises(VERIFIER.AssetVerificationError):
                    VERIFIER.verify_image_asset(archive)

                proc = self.run_cli(archive)
                self.assertNotEqual(proc.returncode, 0)
                self.assertIn("大小不足", proc.stderr)

    def test_whiteout_and_non_regular_override_in_later_layer_fail(self):
        valid_font = b"F" * ONE_MIB
        layer0 = make_layer([(FONT_CONTAINER_PATH, valid_font, tarfile.REGTYPE)])

        override_cases = [
            ("file-whiteout", [("app/assets/fonts/.wh.NotoSansCJKsc-VF.ttf", b"", tarfile.REGTYPE)]),
            ("parent-dir-whiteout", [("app/assets/.wh.fonts", b"", tarfile.REGTYPE)]),
            ("root-dir-whiteout", [(".wh.app", b"", tarfile.REGTYPE)]),
            ("opaque-fonts-dir", [("app/assets/fonts/.wh..wh..opq", b"", tarfile.REGTYPE)]),
            ("opaque-app-dir", [("app/.wh..wh..opq", b"", tarfile.REGTYPE)]),
            ("replaced-by-symlink", [(FONT_CONTAINER_PATH, "/tmp/other.ttf", tarfile.SYMTYPE)]),
            ("replaced-by-dir", [(FONT_CONTAINER_PATH, b"", tarfile.DIRTYPE)]),
            ("ancestor-replaced-by-file", [("app/assets/fonts", b"not-a-dir", tarfile.REGTYPE)]),
            ("overwritten-with-empty", [(FONT_CONTAINER_PATH, b"", tarfile.REGTYPE)]),
        ]
        for label, layer1_entries in override_cases:
            with self.subTest(case=label):
                layer1 = make_layer(layer1_entries)
                archive = self.dir / f"wh-{label}.tar"
                make_docker_archive(archive, "jiuzhang-server:1.21.2", [layer0, layer1])

                with self.assertRaises(VERIFIER.AssetVerificationError):
                    VERIFIER.verify_image_asset(archive)

                proc = self.run_cli(archive)
                self.assertNotEqual(proc.returncode, 0)

    def test_same_layer_opaque_whiteout_plus_recreated_font_passes(self):
        old_font = b"O" * 128
        new_font = b"N" * ONE_MIB
        layer0 = make_layer([(FONT_CONTAINER_PATH, old_font, tarfile.REGTYPE)])
        # Even if .wh..wh..opq appears AFTER the newly added font in the tar stream,
        # OCI layer rules apply whiteouts to lower layers BEFORE same-layer additions.
        layer1 = make_layer([
            (FONT_CONTAINER_PATH, new_font, tarfile.REGTYPE),
            ("app/assets/fonts/.wh..wh..opq", b"", tarfile.REGTYPE),
        ])
        archive = self.dir / "recreated.tar"
        make_docker_archive(archive, "jiuzhang-server:1.21.2", [layer0, layer1])

        info = VERIFIER.verify_image_asset(archive)
        self.assertTrue(info["ok"])
        self.assertEqual(info["layer_index"], 1)
        self.assertEqual(info["size"], ONE_MIB)

    def test_non_docker_archive_fails(self):
        fake = self.dir / "not-docker.tar.gz"
        with tarfile.open(fake, "w:gz") as tf:
            data = b"plain file"
            ti = tarfile.TarInfo("payload.txt")
            ti.size = len(data)
            tf.addfile(ti, io.BytesIO(data))
        proc = self.run_cli(fake)
        self.assertNotEqual(proc.returncode, 0)


class RuntimeImageAndDeltaFontPreservationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="wdsp-font-rt-")
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)

    def test_runtime_image_py_preserves_ttf_font(self):
        font_bytes = b"\x00\x01\x00\x00" + b"\x11" * ONE_MIB
        layer0 = make_layer([
            (FONT_CONTAINER_PATH, font_bytes, tarfile.REGTYPE),
            ("app/assets/fonts/README.md", b"should be stripped", tarfile.REGTYPE),
            ("docs/manual.md", b"strip docs", tarfile.REGTYPE),
            ("usr/local/bin/jiuzhang-api", b"ELF-BINARY", tarfile.REGTYPE),
        ])
        src_tar = self.dir / "server-raw.tar"
        dst_tar = self.dir / "server-runtime.tar"
        make_docker_archive(src_tar, "jiuzhang-server:1.21.2", [layer0])

        meta = RUNTIME_IMAGE.sanitize(
            str(src_tar),
            str(dst_tar),
            "jiuzhang-runtime-jiuzhang-server",
            "jiuzhang-server:1.21.2",
        )
        self.assertEqual(meta["removed_entries"], 2)
        info = VERIFIER.verify_image_asset(dst_tar)
        self.assertTrue(info["ok"])
        self.assertEqual(info["size"], len(font_bytes))

    def test_image_delta_py_preserves_ttf_font_across_sanitize_and_apply(self):
        font_bytes = b"\x00\x01\x00\x00" + b"\x22" * ONE_MIB
        font_layer = make_layer([
            (FONT_CONTAINER_PATH, font_bytes, tarfile.REGTYPE),
            ("app/assets/fonts/README.md", b"strip me", tarfile.REGTYPE),
        ])
        bin_v1 = make_layer([("usr/local/bin/jiuzhang-api", b"v1", tarfile.REGTYPE)])
        bin_v2 = make_layer([("usr/local/bin/jiuzhang-api", b"v2", tarfile.REGTYPE)])

        raw_v1 = self.dir / "v1-raw.tar"
        rt_v1 = self.dir / "v1-rt.tar"
        raw_v2 = self.dir / "v2-raw.tar"
        make_docker_archive(raw_v1, "jiuzhang-server:1.21.1", [font_layer, bin_v1])
        make_docker_archive(raw_v2, "jiuzhang-server:1.21.2", [font_layer, bin_v2])

        RUNTIME_IMAGE.sanitize(
            str(raw_v1),
            str(rt_v1),
            "jiuzhang-runtime-jiuzhang-server",
            "jiuzhang-server:1.21.1",
        )
        base_info = json.loads(
            subprocess.check_output(
                [sys.executable, str(IMAGE_DELTA_PATH), "inspect-base", "--archive", str(rt_v1), "--component", "api"],
                text=True,
            )
        )
        delta_gz = self.dir / "api-delta.tar.gz"
        create_res = json.loads(
            subprocess.check_output(
                [
                    sys.executable,
                    str(IMAGE_DELTA_PATH),
                    "create",
                    "--target-tar",
                    str(raw_v2),
                    "--target-image",
                    "jiuzhang-server:1.21.2",
                    "--base-diff-ids-json",
                    json.dumps(base_info["api"]["diff_ids"]),
                    "--output",
                    str(delta_gz),
                    "--sanitize-runtime",
                    "--min-savings-bytes",
                    "1024",
                ],
                text=True,
            )
        )
        self.assertEqual(create_res["delivery_mode"], "layer-delta")
        self.assertEqual(len(create_res["base_layers"]), 1)

        reconstructed = self.dir / "reconstructed.tar"
        subprocess.check_call(
            [
                sys.executable,
                str(IMAGE_DELTA_PATH),
                "apply",
                "--delta-tar",
                str(delta_gz),
                "--base-tar",
                str(rt_v1),
                "--expected-base-layers-json",
                json.dumps(create_res["base_layers"]),
                "--expected-image",
                "jiuzhang-server:1.21.2",
                "--output",
                str(reconstructed),
            ],
            stdout=subprocess.DEVNULL,
        )
        info = VERIFIER.verify_image_asset(reconstructed)
        self.assertTrue(info["ok"])
        self.assertEqual(info["size"], len(font_bytes))


class DockerfileAndComposeFontContractTests(unittest.TestCase):
    def test_server_dockerfile_uses_explicit_non_glob_copy_sets_env_and_keeps_layer_order(self):
        text = SERVER_DOCKERFILE.read_text(encoding="utf-8")
        explicit_copy = (
            "COPY --chown=jiuzhang:jiuzhang "
            "server/assets/fonts/NotoSansCJKsc-VF.ttf "
            "/app/assets/fonts/NotoSansCJKsc-VF.ttf"
        )
        self.assertIn(explicit_copy, text)
        self.assertNotIn("server/assets/fonts/*.ttf", text)
        self.assertNotIn("server/assets/fonts/*.otf", text)
        self.assertRegex(text, r"(?m)^ENV REPORT_FONT_PATH=/app/assets/fonts/NotoSansCJKsc-VF\.ttf\s*$")

        # Keep static font layer before migrations and binary for layer-delta reuse.
        font_pos = text.index(explicit_copy)
        migrations_pos = text.index("COPY --chown=jiuzhang:jiuzhang server/migrations/ /app/migrations/")
        binary_pos = text.index("COPY --from=builder /out/jiuzhang-api /usr/local/bin/jiuzhang-api")
        self.assertLess(font_pos, migrations_pos)
        self.assertLess(migrations_pos, binary_pos)

    def test_build_sh_generated_compose_sets_report_font_path(self):
        with tempfile.TemporaryDirectory(prefix="wdsp-compose-font-") as out_dir:
            env = dict(os.environ)
            env.pop("WDSP_SIGNING_KEY", None)
            env.pop("WDSP_AGENT_BINARY", None)
            proc = subprocess.run(
                [
                    "bash",
                    str(BUILD_SH),
                    "-v",
                    "9.9.9",
                    "-p",
                    "wdsp",
                    "-a",
                    "amd64",
                    "--runtime-only",
                    "--skip-images",
                    "--development",
                    "-o",
                    out_dir,
                ],
                cwd=ROOT,
                env=env,
                capture_output=True,
                text=True,
                timeout=120,
            )
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            archive = Path(out_dir) / "jiuzhang-wdsp-offline-9.9.9-amd64.tar.gz"
            with tarfile.open(archive, "r:gz") as tf:
                compose_member = next(n for n in tf.getnames() if n.endswith("/docker-compose.yml"))
                compose_text = tf.extractfile(compose_member).read().decode("utf-8")
            api_block = compose_text.split("\n  api:\n", 1)[1].split("\n  web:\n", 1)[0]
            self.assertIn("REPORT_FONT_PATH: /app/assets/fonts/NotoSansCJKsc-VF.ttf", api_block)

        # Ensure release-side verification scripts assert the same contract.
        update_full_src = BUILD_UPDATE_FULL_SH.read_text(encoding="utf-8")
        self.assertIn('require_report_font_asset "$REPO_ROOT"', update_full_src)
        self.assertIn('.services.api.environment.REPORT_FONT_PATH == "/app/assets/fonts/NotoSansCJKsc-VF.ttf"', update_full_src)

        pkg_run_src = PACKAGE_RUNTIME_RUN_SH.read_text(encoding="utf-8")
        self.assertIn('require_report_font_asset "$REPO_ROOT"', pkg_run_src)
        self.assertIn('.services.api.environment.REPORT_FONT_PATH == "/app/assets/fonts/NotoSansCJKsc-VF.ttf"', pkg_run_src)

        build_src = BUILD_SH.read_text(encoding="utf-8")
        self.assertIn("verify-image-asset.py", build_src)
        self.assertIn("app/assets/fonts/NotoSansCJKsc-VF.ttf", build_src)


class PackagingScriptFontGuardTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="wdsp-font-guard-")
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)

    def _run_common_font_check(self, repo_dir: Path) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            ["bash", "-ec", f'source "{COMMON_SH}"; require_report_font_asset "$1"', "t", str(repo_dir)],
            capture_output=True,
            text=True,
            timeout=15,
        )

    def test_require_report_font_asset_checks_existence_symlink_and_min_size(self):
        repo = self.dir / "repo"
        font_file = repo / "server/assets/fonts/NotoSansCJKsc-VF.ttf"
        font_file.parent.mkdir(parents=True)

        # 1. Missing
        res = self._run_common_font_check(repo)
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("server/assets/fonts/README.md", res.stderr)

        # 2. Tiny (< 1 MiB)
        font_file.write_bytes(b"tiny")
        res = self._run_common_font_check(repo)
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("不完整", res.stderr)

        # 3. Symlink to valid >= 1 MiB file outside repo must be rejected (Docker build context safety)
        font_file.unlink()
        external = self.dir / "external-font.ttf"
        external.write_bytes(b"\x00" * ONE_MIB)
        font_file.symlink_to(external)
        res = self._run_common_font_check(repo)
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("符号链接", res.stderr)

        # 4. Regular file >= 1 MiB passes
        font_file.unlink()
        font_file.write_bytes(b"\x00" * ONE_MIB)
        res = self._run_common_font_check(repo)
        self.assertEqual(res.returncode, 0, res.stderr)

    def _make_upgrade_fixture_repo(self) -> Path:
        repo = self.dir / "upg-repo"
        for sub in ("ops/upgrade", "ops/lib", "ops/offline-package", "server/migrations"):
            (repo / sub).mkdir(parents=True, exist_ok=True)
        for src in (
            BUILD_UPGRADE_PACK_SH,
            ROOT / "ops/upgrade/install-executor.sh",
            ROOT / "ops/upgrade/upgrade-executor.sh",
            IMAGE_DELTA_PATH,
        ):
            shutil.copy2(src, repo / "ops/upgrade" / src.name)
        for src in (COMMON_SH, SIGNING_SH):
            shutil.copy2(src, repo / "ops/lib" / src.name)
        shutil.copy2(VERIFIER_PATH, repo / "ops/offline-package/verify-image-asset.py")
        shutil.copy2(ROOT / "ops/offline-package/scan.py", repo / "ops/offline-package/scan.py")
        (repo / "VERSION.md").write_text("当前已发布版本：`1.21.1`\n", encoding="utf-8")
        (repo / "server/migrations/000001_init.up.sql").write_text("SELECT 1;\n", encoding="utf-8")
        (repo / "server/Dockerfile").write_text("FROM scratch\n", encoding="utf-8")
        return repo

    def test_build_upgrade_pack_fails_prebuild_when_repo_font_missing(self):
        repo = self._make_upgrade_fixture_repo()
        fake_bin = self.dir / "fake-bin"
        fake_bin.mkdir()
        docker_called = self.dir / "docker-called"
        docker_stub = fake_bin / "docker"
        docker_stub.write_text(
            f'#!/usr/bin/env bash\ntouch "{docker_called}"\nexit 99\n',
            encoding="utf-8",
        )
        docker_stub.chmod(0o755)

        env = dict(os.environ, PATH=f"{fake_bin}:{os.environ['PATH']}")
        env.pop("WDSP_SIGNING_KEY", None)
        proc = subprocess.run(
            [
                "bash",
                str(repo / "ops/upgrade/build-upgrade-pack.sh"),
                "--from",
                "1.21.1",
                "--to",
                "1.21.2",
                "--arch",
                host_arch(),
                "--components",
                "api",
                "--unsigned",
                "--output-dir",
                str(self.dir / "out-prebuild"),
            ],
            env=env,
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("server/assets/fonts/README.md", proc.stderr)
        self.assertFalse(docker_called.exists(), "docker must not be invoked when font pre-build check fails")

    def test_build_upgrade_pack_enforces_api_font_for_images_dir_and_layer_delta(self):
        repo = self._make_upgrade_fixture_repo()
        arch = host_arch()

        valid_font_layer = make_layer([(FONT_CONTAINER_PATH, b"\x00\x01\x00\x00" + b"\x00" * ONE_MIB, tarfile.REGTYPE)])
        v1_bin = make_layer([("usr/local/bin/jiuzhang-api", b"v1", tarfile.REGTYPE)])
        v2_bin = make_layer([("usr/local/bin/jiuzhang-api", b"v2", tarfile.REGTYPE)])
        wh_layer = make_layer([("app/assets/fonts/.wh.NotoSansCJKsc-VF.ttf", b"", tarfile.REGTYPE)])

        # 1. Pre-exported --images-dir (full mode): missing font -> REJECT
        bad_dir = self.dir / "images-missing"
        bad_dir.mkdir()
        make_docker_archive(bad_dir / f"api-{arch}.tar.gz", "jiuzhang-server:1.21.2", [v2_bin], gzip_outer=True)
        env = dict(os.environ)
        env.pop("WDSP_SIGNING_KEY", None)
        res_bad = subprocess.run(
            [
                "bash",
                str(repo / "ops/upgrade/build-upgrade-pack.sh"),
                "--from",
                "1.21.1",
                "--to",
                "1.21.2",
                "--arch",
                arch,
                "--components",
                "api",
                "--images-dir",
                str(bad_dir),
                "--unsigned",
                "--output-dir",
                str(self.dir / "out-bad-full"),
            ],
            env=env,
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertNotEqual(res_bad.returncode, 0)
        self.assertIn("NotoSansCJKsc-VF.ttf", res_bad.stderr)

        # 2. Pre-exported --images-dir (full mode): whited-out font -> REJECT
        wh_dir = self.dir / "images-wh"
        wh_dir.mkdir()
        make_docker_archive(
            wh_dir / f"api-{arch}.tar.gz",
            "jiuzhang-server:1.21.2",
            [valid_font_layer, wh_layer],
            gzip_outer=True,
        )
        res_wh = subprocess.run(
            [
                "bash",
                str(repo / "ops/upgrade/build-upgrade-pack.sh"),
                "--from",
                "1.21.1",
                "--to",
                "1.21.2",
                "--arch",
                arch,
                "--components",
                "api",
                "--images-dir",
                str(wh_dir),
                "--unsigned",
                "--output-dir",
                str(self.dir / "out-wh-full"),
            ],
            env=env,
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertNotEqual(res_wh.returncode, 0)
        self.assertIn("NotoSansCJKsc-VF.ttf", res_wh.stderr)

        # 3. Layer-delta mode (--base-archive + --images-dir):
        #    build base offline archive with valid_font_layer + v1_bin
        base_server_tar = self.dir / "base-server.tar"
        make_docker_archive(base_server_tar, "jiuzhang-server:1.21.1", [valid_font_layer, v1_bin], arch=arch)
        base_offline = self.dir / f"jiuzhang-wdsp-update-full-1.21.1-{arch}.tar.gz"
        root_off = f"jiuzhang-wdsp-offline-1.21.1-{arch}"
        with tarfile.open(base_offline, "w:gz") as otf:
            man = json.dumps({"edition": "wdsp", "version": "1.21.1"}).encode()
            mti = tarfile.TarInfo(f"{root_off}/manifest.json")
            mti.size = len(man)
            otf.addfile(mti, io.BytesIO(man))
            otf.add(base_server_tar, arcname=f"{root_off}/images/jiuzhang-server.tar")

        # 3a. Target missing font in layer-delta mode -> REJECT before pruning
        delta_env = dict(env, WDSP_DELTA_MIN_SAVINGS_BYTES="1024")
        res_delta_bad = subprocess.run(
            [
                "bash",
                str(repo / "ops/upgrade/build-upgrade-pack.sh"),
                "--from",
                "1.21.1",
                "--to",
                "1.21.2",
                "--arch",
                arch,
                "--components",
                "api",
                "--images-dir",
                str(bad_dir),
                "--base-archive",
                str(base_offline),
                "--unsigned",
                "--output-dir",
                str(self.dir / "out-bad-delta"),
            ],
            env=delta_env,
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertNotEqual(res_delta_bad.returncode, 0)
        self.assertIn("NotoSansCJKsc-VF.ttf", res_delta_bad.stderr)

        # 3b. Valid target in layer-delta mode -> PASS and reuse font layer
        good_dir = self.dir / "images-good"
        good_dir.mkdir()
        make_docker_archive(
            good_dir / f"api-{arch}.tar.gz",
            "jiuzhang-server:1.21.2",
            [valid_font_layer, v2_bin],
            gzip_outer=True,
            arch=arch,
        )
        out_good = self.dir / "out-good-delta"
        res_delta_good = subprocess.run(
            [
                "bash",
                str(repo / "ops/upgrade/build-upgrade-pack.sh"),
                "--from",
                "1.21.1",
                "--to",
                "1.21.2",
                "--arch",
                arch,
                "--components",
                "api",
                "--images-dir",
                str(good_dir),
                "--base-archive",
                str(base_offline),
                "--unsigned",
                "--output-dir",
                str(out_good),
            ],
            env=delta_env,
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertEqual(res_delta_good.returncode, 0, res_delta_good.stdout + res_delta_good.stderr)
        pkg = out_good / f"jiuzhang-wdsp-upgrade-1.21.2-{arch}.tar.gz"
        with tarfile.open(pkg, "r:gz") as tf:
            man_name = next(n for n in tf.getnames() if n.endswith("/manifest.json"))
            manifest = json.loads(tf.extractfile(man_name).read().decode("utf-8"))
        self.assertEqual(manifest["images"][0]["delivery_mode"], "layer-delta")
        self.assertEqual(manifest["images"][0]["base_layers"], [valid_font_layer[1]])

    def test_baremetal_assemble_fails_cleanly_when_font_missing_before_npm(self):
        repo = self.dir / "bm-repo"
        (repo / "ops/baremetal/package").mkdir(parents=True)
        shutil.copy2(BAREMETAL_ASSEMBLE_SH, repo / "ops/baremetal/assemble.sh")
        bin_dir = repo / "dist/jiuzhang-wdsp-baremetal-linux-amd64/bin"
        (bin_dir / "pg/lib/postgresql/16/bin").mkdir(parents=True)
        (bin_dir / "valkey").mkdir(parents=True)
        for name in ("caddy", "jiuzhang-api", "netmgrd", "mirrorcap", "tproxyd", "havipd", "hasyncd", "xdpguard", "logrotator.sh"):
            (bin_dir / name).write_bytes(b"stub")
        pg_bin = bin_dir / "pg/lib/postgresql/16/bin/postgres"
        pg_bin.write_bytes(b"stub")
        pg_bin.chmod(0o755)
        (bin_dir / "valkey/valkey-server").write_bytes(b"stub")

        fake_bin = self.dir / "bm-fake-bin"
        fake_bin.mkdir()
        npm_called = self.dir / "npm-called"
        npm_stub = fake_bin / "npm"
        npm_stub.write_text(f'#!/usr/bin/env bash\ntouch "{npm_called}"\nexit 99\n', encoding="utf-8")
        npm_stub.chmod(0o755)

        env = dict(os.environ, PATH=f"{fake_bin}:{os.environ['PATH']}")
        proc = subprocess.run(
            ["bash", str(repo / "ops/baremetal/assemble.sh")],
            env=env,
            capture_output=True,
            text=True,
            timeout=15,
        )
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("NotoSansCJKsc-VF.ttf", proc.stderr)
        self.assertIn("server/assets/fonts/README.md", proc.stderr)
        self.assertFalse(npm_called.exists(), "npm must not run when font preflight fails")


if __name__ == "__main__":
    unittest.main()
