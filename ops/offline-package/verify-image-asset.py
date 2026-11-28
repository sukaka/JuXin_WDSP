#!/usr/bin/env python3
"""Verify that a Docker image archive contains a required regular file asset.

Zero external dependencies (Python 3 standard library only), architecture-independent
(no docker run / QEMU required). Supports both classic Docker Archive (.tar / .tar.gz)
and Docker 25+ containerd image-store exports with gzip-compressed layer blobs.

Evaluates OCI / OverlayFS layer order including:
  - explicit file whiteouts (dir/.wh.<file>)
  - ancestor directory whiteouts (parent/.wh.<dir>)
  - opaque directory whiteouts (dir/.wh..wh..opq)
  - same-layer opaque/whiteout + re-creation semantics (whiteouts remove lower layers first)
  - replacement of target or ancestor directories by non-regular / non-directory entries
"""
from __future__ import annotations

import argparse
import json
import posixpath
import sys
import tarfile
from pathlib import Path


DEFAULT_FONT_PATH = "app/assets/fonts/NotoSansCJKsc-VF.ttf"
DEFAULT_MIN_BYTES = 1048576  # 1 MiB


class AssetVerificationError(RuntimeError):
    """Raised when the target asset is missing, whited out, invalid, or undersized."""


def _normalize_tar_path(name: str) -> str:
    if not isinstance(name, str) or "\x00" in name:
        raise AssetVerificationError(f"归档路径非法: {name!r}")
    s = name.replace("\\", "/")
    while s.startswith("./"):
        s = s[2:]
    s = s.lstrip("/")
    if not s:
        return ""
    norm = posixpath.normpath(s)
    if norm == ".":
        return ""
    if norm == ".." or norm.startswith("../"):
        raise AssetVerificationError(f"归档路径存在目录穿越: {name!r}")
    return norm


def _normalize_target_path(path: str) -> str:
    norm = _normalize_tar_path(path)
    if not norm:
        raise AssetVerificationError(f"目标资产路径不能为空: {path!r}")
    return norm


def _lookup_outer_member(tf: tarfile.TarFile, rel_path: str) -> tarfile.TarInfo:
    wanted = _normalize_tar_path(rel_path)
    for member in tf.getmembers():
        if not member.isfile():
            continue
        try:
            norm = _normalize_tar_path(member.name)
        except AssetVerificationError:
            continue
        if norm == wanted:
            return member
    raise AssetVerificationError(f"镜像归档缺少必需成员: {wanted}")


def _build_whiteout_sets(target_norm: str) -> tuple[set[str], set[str], set[str]]:
    """Return (explicit_whiteouts, opaque_whiteouts, ancestor_dirs) for target_norm."""
    parts = target_norm.split("/")
    explicit_whiteouts: set[str] = set()
    opaque_whiteouts: set[str] = {".wh..wh..opq"}
    ancestor_dirs: set[str] = set()

    prefix = ""
    for idx, part in enumerate(parts):
        wh_path = f"{prefix}/.wh.{part}" if prefix else f".wh.{part}"
        explicit_whiteouts.add(wh_path)
        cur = f"{prefix}/{part}" if prefix else part
        if idx < len(parts) - 1:
            ancestor_dirs.add(cur)
            opaque_whiteouts.add(f"{cur}/.wh..wh..opq")
        prefix = cur
    return explicit_whiteouts, opaque_whiteouts, ancestor_dirs


def verify_image_asset(
    archive_path: str | Path,
    asset_path: str = DEFAULT_FONT_PATH,
    min_bytes: int = DEFAULT_MIN_BYTES,
) -> dict[str, object]:
    """Verify asset_path exists as a regular file >= min_bytes in final overlaid rootfs."""
    if min_bytes < 0:
        raise AssetVerificationError(f"min_bytes 不能为负数: {min_bytes}")
    target = _normalize_target_path(asset_path)
    explicit_wh, opaque_wh, ancestor_dirs = _build_whiteout_sets(target)

    archive = Path(archive_path)
    if not archive.is_file():
        raise AssetVerificationError(f"镜像归档不存在: {archive}")

    present = False
    size = 0
    last_layer_idx: int | None = None
    removed_reason: str | None = None

    try:
        with tarfile.open(archive, mode="r:*") as outer:
            manifest_member = _lookup_outer_member(outer, "manifest.json")
            manifest_fh = outer.extractfile(manifest_member)
            if manifest_fh is None:
                raise AssetVerificationError("无法读取镜像归档中的 manifest.json")
            manifests = json.loads(manifest_fh.read().decode("utf-8"))
            if not isinstance(manifests, list) or len(manifests) != 1:
                raise AssetVerificationError("镜像归档 manifest.json 必须恰好包含单个镜像条目")
            entry = manifests[0]
            if not isinstance(entry, dict):
                raise AssetVerificationError("镜像归档 manifest.json 条目格式非法")
            config_name = entry.get("Config")
            layers = entry.get("Layers")
            if not isinstance(config_name, str) or not config_name:
                raise AssetVerificationError("镜像归档 manifest.json 缺少 Config 字段")
            if not isinstance(layers, list) or not layers or not all(isinstance(x, str) and x for x in layers):
                raise AssetVerificationError("镜像归档 manifest.json 缺少有效的 Layers 清单")

            # Confirm Config JSON exists and is parseable (guards against fake non-Docker tars).
            cfg_member = _lookup_outer_member(outer, config_name)
            cfg_fh = outer.extractfile(cfg_member)
            if cfg_fh is None:
                raise AssetVerificationError(f"无法读取镜像配置文件: {config_name}")
            json.loads(cfg_fh.read().decode("utf-8"))

            for idx, layer_name in enumerate(layers):
                layer_member = _lookup_outer_member(outer, layer_name)
                layer_stream = outer.extractfile(layer_member)
                if layer_stream is None:
                    raise AssetVerificationError(f"无法读取第 {idx} 层数据: {layer_name}")

                layer_removed_reason: str | None = None
                layer_added: tuple[bool, int, bytes] | None = None

                with tarfile.open(fileobj=layer_stream, mode="r|*") as layer_tf:
                    for item in layer_tf:
                        item_path = _normalize_tar_path(item.name)
                        if not item_path:
                            continue
                        if item_path in explicit_wh:
                            layer_removed_reason = f"第 {idx} 层存在 whiteout 删除标记: {item_path}"
                        elif item_path in opaque_wh:
                            layer_removed_reason = f"第 {idx} 层存在目录清空标记（opaque whiteout）: {item_path}"
                        elif item_path in ancestor_dirs and not item.isdir():
                            layer_removed_reason = (
                                f"第 {idx} 层将上级目录 {item_path} 替换为非目录条目（type={item.type!r}）"
                            )
                        elif item_path == target:
                            layer_added = (item.isreg(), item.size, item.type)

                # OCI layer rule: whiteouts in a layer remove lower-layer entries BEFORE
                # same-layer additions take effect.
                if layer_removed_reason is not None:
                    present = False
                    size = 0
                    last_layer_idx = None
                    removed_reason = layer_removed_reason

                if layer_added is not None:
                    is_reg, member_size, member_type = layer_added
                    if is_reg:
                        present = True
                        size = member_size
                        last_layer_idx = idx
                        removed_reason = None
                    else:
                        present = False
                        size = 0
                        last_layer_idx = None
                        removed_reason = (
                            f"第 {idx} 层中 {target} 不是常规文件（type={member_type!r}）"
                        )
    except AssetVerificationError:
        raise
    except (tarfile.TarError, json.JSONDecodeError, UnicodeDecodeError, OSError, EOFError) as exc:
        raise AssetVerificationError(f"镜像归档解析失败（{archive}）: {exc}") from exc

    if not present:
        if removed_reason:
            raise AssetVerificationError(
                f"镜像归档中目标资产 {target} 无效或已被后续层覆盖删除（{removed_reason}）"
            )
        raise AssetVerificationError(f"镜像归档中缺少目标资产: {target}")

    if size < min_bytes:
        raise AssetVerificationError(
            f"镜像归档中目标资产 {target} 大小不足: 实际 {size} 字节，要求 >= {min_bytes} 字节"
        )

    return {
        "ok": True,
        "archive": str(archive),
        "path": target,
        "size": size,
        "layer_index": last_layer_idx,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="校验 Docker 镜像归档最终文件系统是否包含指定常规文件且满足最小字节数。"
    )
    parser.add_argument("--archive", required=True, help="Docker 镜像归档路径（.tar 或 .tar.gz）")
    parser.add_argument(
        "--path",
        default=DEFAULT_FONT_PATH,
        help=f"镜像内目标文件路径（默认: {DEFAULT_FONT_PATH}）",
    )
    parser.add_argument(
        "--min-bytes",
        type=int,
        default=DEFAULT_MIN_BYTES,
        help=f"最小文件大小字节数（默认: {DEFAULT_MIN_BYTES}）",
    )
    args = parser.parse_args(argv)
    try:
        result = verify_image_asset(args.archive, asset_path=args.path, min_bytes=args.min_bytes)
    except AssetVerificationError as exc:
        sys.stderr.write(f"verify-image-asset: {exc}\n")
        return 1
    print(json.dumps(result, ensure_ascii=False, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
