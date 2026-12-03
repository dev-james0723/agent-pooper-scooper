"""Bounded, local-only publication of immutable visual receipt bundles.

This module never collects artifacts or removes old reports. Its cooperative
same-UID filesystem checks do not protect against a hostile process running as
the owner. Failed staging directories are intentionally retained for diagnosis.
"""
from __future__ import annotations

import fcntl
import hashlib
import json
import math
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import uuid
import xml.etree.ElementTree as ET
import zlib

EXPORT_VERSION = "1.0.1"
MAX_SOURCE_BYTES = 8 * 1024 * 1024
MAX_FILE_BYTES = 12 * 1024 * 1024
MAX_BUNDLE_BYTES = 24 * 1024 * 1024
MAX_ROOT_BYTES = 128 * 1024 * 1024
MAX_BUNDLES = 256
MAX_ROOT_ENTRIES = 520
ID_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,95}\Z")
MARKER = ".jualm-visual-root.json"
LOCK = ".jualm-visual.lock"
OWNER = "jualm.visual-receipt-root.v1"
MANIFEST_SCHEMA = "jualm.visual-receipt-manifest.v1"
_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_DIRECTORY = getattr(os, "O_DIRECTORY", 0)
_FILES = frozenset({"receipt.json", "receipt.svg", "receipt-dark.svg", "index.html", "receipt.png", "receipt.svg.png", "raster-input.svg", "raster-input.svg.png"})


class ExportError(ValueError):
    """A bounded public error code, never an exception containing private data."""


def _digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _json_bytes(value: object) -> bytes:
    return (json.dumps(value, ensure_ascii=False, sort_keys=True, indent=2, allow_nan=False) + "\n").encode("utf-8")


def _source_bytes(receipt: dict) -> bytes:
    if not isinstance(receipt, dict) or not isinstance(receipt.get("receipt_id"), str) or not ID_RE.fullmatch(receipt["receipt_id"]):
        raise ExportError("invalid_receipt_id")
    if receipt.get("schema") not in {"jualm.cleanup-receipt.v1", "jualm.session-inventory.v1"}:
        raise ExportError("unsupported_receipt_schema")
    pending = [(receipt, 0)]
    nodes = 0
    while pending:
        value, depth = pending.pop()
        nodes += 1
        if nodes > 50000 or depth > 16:
            raise ExportError("source_structure_limit")
        if isinstance(value, dict):
            if any(not isinstance(key, str) or len(key) > 256 for key in value):
                raise ExportError("invalid_source_key")
            pending.extend((v, depth + 1) for v in value.values())
        elif isinstance(value, list):
            if len(value) > 10000:
                raise ExportError("source_list_limit")
            pending.extend((v, depth + 1) for v in value)
        elif isinstance(value, str) and len(value) > 16384:
            raise ExportError("source_string_limit")
        elif value is not None and not isinstance(value, (str, int, float, bool)):
            raise ExportError("invalid_source_value")
    try:
        data = _json_bytes(receipt)
    except (ValueError, TypeError, OverflowError, UnicodeError):
        raise ExportError("invalid_source_json") from None
    if len(data) > MAX_SOURCE_BYTES:
        raise ExportError("source_size_limit")
    return data


def _read(fd: int, name: str, limit: int = MAX_FILE_BYTES) -> bytes:
    child = os.open(name, os.O_RDONLY | _NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
    try:
        info = os.fstat(child)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid != os.getuid() or info.st_size > limit:
            raise ExportError("unsafe_report_file")
        data = bytearray()
        while len(data) <= limit:
            chunk = os.read(child, min(65536, limit + 1 - len(data)))
            if not chunk:
                return bytes(data)
            data.extend(chunk)
        raise ExportError("report_file_size_limit")
    finally:
        os.close(child)


def _write(fd: int, name: str, data: bytes) -> None:
    if len(data) > MAX_FILE_BYTES:
        raise ExportError("report_file_size_limit")
    child = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | _NOFOLLOW, 0o600, dir_fd=fd)
    try:
        view = memoryview(data)
        while view:
            n = os.write(child, view)
            if n <= 0:
                raise ExportError("report_write_failed")
            view = view[n:]
        os.fsync(child)
    finally:
        os.close(child)


def _names(fd: int, limit: int = MAX_ROOT_ENTRIES) -> list[str]:
    names = []
    with os.scandir(fd) as entries:
        for entry in entries:
            names.append(entry.name)
            if len(names) > limit:
                raise ExportError("directory_entry_limit")
    return names


def _open_root(path: str) -> tuple[int, str]:
    if not _NOFOLLOW or not _DIRECTORY:
        raise ExportError("safe_filesystem_api_unavailable")
    if not isinstance(path, str) or not os.path.isabs(path) or "\x00" in path or ".." in Path(path).parts:
        raise ExportError("absolute_output_directory_required")
    normalized = os.path.normpath(path)
    if normalized == os.path.sep:
        raise ExportError("unsafe_output_directory")
    fd = os.open(os.path.sep, os.O_RDONLY | _DIRECTORY | _NOFOLLOW)
    try:
        for part in Path(normalized).parts[1:]:
            try:
                nxt = os.open(part, os.O_RDONLY | _DIRECTORY | _NOFOLLOW, dir_fd=fd)
            except FileNotFoundError:
                try:
                    os.mkdir(part, 0o700, dir_fd=fd)
                except FileExistsError:
                    pass
                nxt = os.open(part, os.O_RDONLY | _DIRECTORY | _NOFOLLOW, dir_fd=fd)
            os.close(fd)
            fd = nxt
        info = os.fstat(fd)
        if info.st_uid != os.getuid():
            raise ExportError("output_directory_not_owned")
        names = _names(fd)
        if MARKER not in names:
            if names:
                raise ExportError("output_directory_not_owned")
            marker = {"schema": OWNER, "uid": os.getuid(), "inode": info.st_ino}
            try:
                _write(fd, MARKER, _json_bytes(marker))
            except FileExistsError:
                pass
        marker = json.loads(_read(fd, MARKER, 2048))
        if marker != {"schema": OWNER, "uid": os.getuid(), "inode": info.st_ino}:
            raise ExportError("output_directory_identity_mismatch")
        os.fchmod(fd, 0o700)
        return fd, normalized
    except BaseException:
        os.close(fd)
        raise


def _open_existing_root(path: str) -> tuple[int, str]:
    """Open an existing report root without creating or changing anything."""
    if not _NOFOLLOW or not _DIRECTORY:
        raise ExportError("safe_filesystem_api_unavailable")
    if not isinstance(path, str) or not os.path.isabs(path) or "\x00" in path or ".." in Path(path).parts:
        raise ExportError("absolute_output_directory_required")
    normalized = os.path.normpath(path)
    if normalized == os.path.sep:
        raise ExportError("unsafe_output_directory")
    fd = os.open(os.path.sep, os.O_RDONLY | _DIRECTORY | _NOFOLLOW)
    try:
        for part in Path(normalized).parts[1:]:
            nxt = os.open(part, os.O_RDONLY | _DIRECTORY | _NOFOLLOW, dir_fd=fd)
            os.close(fd)
            fd = nxt
        info = os.fstat(fd)
        if info.st_uid != os.getuid():
            raise ExportError("output_directory_not_owned")
        marker = json.loads(_read(fd, MARKER, 2048))
        if marker != {"schema": OWNER, "uid": os.getuid(), "inode": info.st_ino}:
            raise ExportError("output_directory_identity_mismatch")
        return fd, normalized
    except BaseException:
        os.close(fd)
        raise


def _lock(fd: int) -> int:
    try:
        lock = os.open(LOCK, os.O_RDWR | os.O_CREAT | os.O_EXCL | _NOFOLLOW, 0o600, dir_fd=fd)
        os.write(lock, (OWNER + "\n").encode("ascii"))
        os.fsync(lock)
    except FileExistsError:
        lock = os.open(LOCK, os.O_RDWR | _NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
    try:
        st = os.fstat(lock)
        if not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid() or st.st_nlink != 1 or st.st_size > 128:
            raise ExportError("unsafe_export_lock")
        # Never block a hook behind another PNG conversion.
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise ExportError("export_busy") from None
        os.lseek(lock, 0, os.SEEK_SET)
        if os.read(lock, 128) != (OWNER + "\n").encode("ascii"):
            raise ExportError("unsafe_export_lock")
        return lock
    except BaseException:
        os.close(lock)
        raise


def _usage(fd: int) -> tuple[int, int]:
    names = _names(fd)
    if len(names) > MAX_ROOT_ENTRIES:
        raise ExportError("report_entry_limit")
    total = 0
    bundles = 0
    for name in names:
        st = os.stat(name, dir_fd=fd, follow_symlinks=False)
        if name in {MARKER, LOCK}:
            total += st.st_size
            continue
        if not stat.S_ISDIR(st.st_mode) or not (ID_RE.fullmatch(name) or name.startswith(".stage-")):
            raise ExportError("unknown_output_entry")
        child = os.open(name, os.O_RDONLY | _DIRECTORY | _NOFOLLOW, dir_fd=fd)
        try:
            entries = _names(child, 10)
            if len(entries) > 10:
                raise ExportError("unknown_bundle_entry")
            for entry in entries:
                info = os.stat(entry, dir_fd=child, follow_symlinks=False)
                if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid != os.getuid():
                    raise ExportError("unsafe_bundle_entry")
                total += info.st_size
        finally:
            os.close(child)
        bundles += 1
    return total, bundles


def _check_svg(data: bytes) -> None:
    low = data.lower()
    if b"<!doctype" in low or b"<!entity" in low:
        raise ExportError("unsafe_svg")
    tree = ET.fromstring(data)
    if tree.tag.rsplit("}", 1)[-1] != "svg":
        raise ExportError("unsafe_svg")
    for node in tree.iter():
        if node.tag.rsplit("}", 1)[-1].lower() in {"script", "foreignobject", "image", "use"}:
            raise ExportError("unsafe_svg")
        for key, value in node.attrib.items():
            local = key.rsplit("}", 1)[-1].lower()
            scrubbed = re.sub(r"url\(\s*#[A-Za-z][A-Za-z0-9_.-]*\s*\)", "", value, flags=re.I)
            if local.startswith("on") or local in {"href", "src"} or "url(" in scrubbed.lower():
                raise ExportError("unsafe_svg")
        if node.tag.rsplit("}", 1)[-1].lower() == "style" and any(s in (node.text or "").lower() for s in ("url(", "@import")):
            raise ExportError("unsafe_svg")


def _png_dimensions(data: bytes) -> tuple[int, int]:
    if not data.startswith(b"\x89PNG\r\n\x1a\n"):
        raise ExportError("invalid_png_output")
    offset = 8
    dims = None
    image_data = False
    chunks = 0
    while offset + 12 <= len(data):
        length = int.from_bytes(data[offset:offset + 4], "big")
        tag = data[offset + 4:offset + 8]
        end = offset + 8 + length
        chunks += 1
        if end + 4 > len(data) or chunks > 2048:
            raise ExportError("invalid_png_output")
        if zlib.crc32(data[offset + 4:end]) & 0xffffffff != int.from_bytes(data[end:end + 4], "big"):
            raise ExportError("invalid_png_output")
        if dims is None:
            if tag != b"IHDR" or length != 13:
                raise ExportError("invalid_png_output")
            dims = (int.from_bytes(data[offset + 8:offset + 12], "big"), int.from_bytes(data[offset + 12:offset + 16], "big"))
            if not (1 <= dims[0] <= 4096 and 1 <= dims[1] <= 8192):
                raise ExportError("png_dimension_limit")
        elif tag == b"IHDR":
            raise ExportError("invalid_png_output")
        if tag == b"IDAT":
            image_data = True
        if tag == b"IEND":
            if length or not image_data or end + 4 != len(data):
                raise ExportError("invalid_png_output")
            return dims
        offset = end + 4
    raise ExportError("invalid_png_output")


def _render_files(receipt: dict, raw: bytes) -> dict[str, bytes]:
    from .receipt_visual import render_html, render_svg
    files = {"receipt.json": raw, "receipt.svg": render_svg(receipt).encode("utf-8"),
             "receipt-dark.svg": render_svg(receipt, theme="dark").encode("utf-8"),
             "index.html": render_html(receipt).encode("utf-8")}
    for name, data in files.items():
        if len(data) > MAX_FILE_BYTES:
            raise ExportError("report_file_size_limit")
        if name.endswith(".svg"):
            _check_svg(data)
    if sum(map(len, files.values())) > MAX_BUNDLE_BYTES:
        raise ExportError("bundle_size_limit")
    return files


def _square_canvas(data: bytes) -> tuple[bytes, dict]:
    """Pad only the native raster input; Quick Look otherwise crops wide SVGs.

    Quick Look uses a square thumbnail viewport. Equal intrinsic dimensions and
    a square viewBox preserve every source coordinate without scaling to cover.
    The original semantic SVG is never changed.
    """
    _check_svg(data)
    tree = ET.fromstring(data)
    try:
        values = [float(v) for v in tree.attrib["viewBox"].replace(",", " ").split()]
    except (KeyError, ValueError):
        raise ExportError("svg_canvas_geometry_missing") from None
    if len(values) != 4 or not all(math.isfinite(v) and abs(v) <= 8192 for v in values):
        raise ExportError("svg_canvas_geometry_invalid")
    x, y, width, height = values
    if width <= 0 or height <= 0:
        raise ExportError("svg_canvas_geometry_invalid")
    side = max(width, height)
    ns = "{http://www.w3.org/2000/svg}"
    background = "#ffffff"
    for child in tree:
        if child.tag == ns + "rect" and re.fullmatch(r"#[A-Fa-f0-9]{6}", child.get("fill", "")):
            background = child.get("fill")
            break
    tree.set("width", f"{side:g}")
    tree.set("height", f"{side:g}")
    tree.set("viewBox", f"{x:g} {y:g} {side:g} {side:g}")
    tree.set("preserveAspectRatio", "xMinYMin meet")
    tree.insert(0, ET.Element(ns + "rect", {"x": f"{x:g}", "y": f"{y:g}",
                                         "width": f"{side:g}", "height": f"{side:g}", "fill": background}))
    ET.register_namespace("", ns[1:-1])
    encoded = ET.tostring(tree, encoding="utf-8")
    if len(encoded) > MAX_FILE_BYTES:
        raise ExportError("raster_input_size_limit")
    return encoded, {"canvas_mode": "square_padding_v1", "source_viewbox": values,
                     "raster_viewbox": [x, y, side, side], "source_svg_sha256": _digest(data)}


def _convert_png(stage: str) -> dict:
    executable = "/usr/bin/qlmanage"
    if sys.platform != "darwin" or not os.path.isfile(executable):
        return {"status": "unavailable", "engine": "qlmanage", "reason": "native_converter_unavailable"}
    stagefd = None
    geometry = {}
    try:
        stagefd = os.open(stage, os.O_RDONLY | _DIRECTORY | _NOFOLLOW)
        raster, geometry = _square_canvas(_read(stagefd, "receipt.svg"))
        _write(stagefd, "raster-input.svg", raster)
        run = subprocess.run([executable, "-t", "-s", "1440", "-o", stage, os.path.join(stage, "raster-input.svg")],
                             stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                             timeout=10, check=False)
        if run.returncode == 0:
            # Destination is inside our fresh private stage. Opaque native
            # output is subsequently checked as a bounded regular PNG file.
            os.rename("raster-input.svg.png", "receipt.svg.png", src_dir_fd=stagefd, dst_dir_fd=stagefd)
        return {"status": "converted" if run.returncode == 0 else "failed", "engine": "qlmanage",
                "reason": "native_converter_exit_" + str(run.returncode), **geometry}
    except subprocess.TimeoutExpired:
        return {"status": "failed", "engine": "qlmanage", "reason": "native_converter_timeout", **geometry}
    except (OSError, ExportError, ET.ParseError):
        return {"status": "failed", "engine": "qlmanage", "reason": "native_converter_failed", **geometry}
    finally:
        if stagefd is not None:
            os.close(stagefd)


def _paths(root: str, rid: str, names: dict) -> dict:
    labels = {"json": "receipt.json", "svg": "receipt.svg", "svg_dark": "receipt-dark.svg", "html": "index.html",
              "png": "receipt.png", "manifest": "manifest.json"}
    return {key: os.path.join(root, rid, name) for key, name in labels.items() if name in names or key == "manifest"}


def _existing(rootfd: int, root: str, rid: str, raw_sha: str, want_png: bool) -> dict | None:
    try:
        fd = os.open(rid, os.O_RDONLY | _DIRECTORY | _NOFOLLOW, dir_fd=rootfd)
    except FileNotFoundError:
        return None
    try:
        try:
            manifest = json.loads(_read(fd, "manifest.json", 16384))
        except (OSError, ValueError):
            raise ExportError("existing_bundle_not_owned") from None
        if not isinstance(manifest, dict) or manifest.get("schema") != MANIFEST_SCHEMA or manifest.get("receipt_id") != rid:
            raise ExportError("existing_bundle_not_owned")
        if manifest.get("source_sha256") != raw_sha:
            raise ExportError("receipt_identity_conflict")
        if manifest.get("export_version") != EXPORT_VERSION:
            raise ExportError("renderer_revision_conflict")
        if manifest.get("status") not in {"ready", "partial"} or not isinstance(manifest.get("converter"), dict):
            raise ExportError("invalid_existing_manifest")
        files = manifest.get("files")
        if not isinstance(files, dict) or not {"receipt.json", "receipt.svg", "receipt-dark.svg", "index.html"}.issubset(files):
            raise ExportError("invalid_existing_manifest")
        if not set(files).issubset(_FILES) or set(_names(fd, 10)) != set(files) | {"manifest.json"}:
            raise ExportError("existing_bundle_modified")
        for name, expected in files.items():
            data = _read(fd, name)
            if not isinstance(expected, dict) or expected.get("sha256") != _digest(data) or expected.get("bytes") != len(data):
                raise ExportError("existing_bundle_modified")
        if files["receipt.json"]["sha256"] != raw_sha:
            raise ExportError("source_binding_mismatch")
        converter = manifest.get("converter", {})
        errors = manifest.get("errors", [])
        if not isinstance(errors, list) or any(not isinstance(error, str) for error in errors):
            raise ExportError("invalid_existing_manifest")
        status = manifest["status"]
        if want_png and "receipt.png" not in files:
            status = "partial"
            errors = errors or ["png_not_in_existing_bundle"]
        return {"status": status, "receipt_id": rid, "paths": _paths(root, rid, files),
                "converter": converter, "errors": errors, "reused": True}
    finally:
        os.close(fd)


def verify_visual_receipt(receipt: dict, output_dir: str) -> dict:
    """Read-only verification before advertising already-published assets.

    Does not render, convert, create folders, acquire locks or repair permissions.
    A caller must retain the underlying raw receipt when verification fails.
    """
    rootfd = None
    rid = ""
    try:
        raw = _source_bytes(receipt)
        rid = json.loads(raw)["receipt_id"]
        rootfd, root = _open_existing_root(output_dir)
        result = _existing(rootfd, root, rid, _digest(raw), False)
        if result is None:
            raise ExportError("visual_receipt_not_found")
        return result
    except ExportError as exc:
        return {"status": "error", "receipt_id": rid, "paths": {}, "errors": [str(exc)], "reused": False}
    except (OSError, ValueError, TypeError, KeyError, RecursionError, OverflowError):
        return {"status": "error", "receipt_id": rid, "paths": {}, "errors": ["visual_verification_failed"], "reused": False}
    finally:
        if rootfd is not None:
            os.close(rootfd)


def export_visual_receipt(receipt: dict, output_dir: str, *, png: bool = True) -> dict:
    """Publish one immutable local bundle, or return a bounded explicit failure.

    Quota exhaustion preserves every previous report. The caller must retain its
    raw collector receipt and may offer separate policy-controlled retention.
    """
    rootfd = lockfd = stagefd = None
    rid = ""
    try:
        raw = _source_bytes(receipt)
        snapshot = json.loads(raw)
        rid = snapshot["receipt_id"]
        files = _render_files(snapshot, raw)
        rootfd, root = _open_root(output_dir)
        lockfd = _lock(rootfd)
        existing = _existing(rootfd, root, rid, _digest(raw), png)
        if existing is not None:
            return existing
        used, count = _usage(rootfd)
        # Reserve worst-case converter and manifest bytes before publishing.
        required = sum(map(len, files.values())) + (2 * MAX_FILE_BYTES if png else 0) + 16384
        if count >= MAX_BUNDLES or used + required > MAX_ROOT_BYTES:
            raise ExportError("visual_report_quota_reached")
        stage_name = ".stage-" + rid + "-" + uuid.uuid4().hex
        os.mkdir(stage_name, 0o700, dir_fd=rootfd)
        stagefd = os.open(stage_name, os.O_RDONLY | _DIRECTORY | _NOFOLLOW, dir_fd=rootfd)
        stage_identity = os.fstat(stagefd)
        for name, data in files.items():
            _write(stagefd, name, data)
        converter = _convert_png(os.path.join(root, stage_name)) if png else {"status": "not_requested", "engine": None}
        if png and converter["status"] == "converted":
            try:
                picture = _read(stagefd, "receipt.svg.png")
                width, height = _png_dimensions(picture)
                if converter.get("canvas_mode") == "square_padding_v1" and width != height:
                    raise ExportError("native_canvas_mismatch")
                os.rename("receipt.svg.png", "receipt.png", src_dir_fd=stagefd, dst_dir_fd=stagefd)
                converter = {**converter, "status": "ready", "engine": "qlmanage", "width": width, "height": height}
            except (OSError, ExportError):
                converter = {"status": "failed", "engine": "qlmanage", "reason": "png_verification_failed"}
        file_hashes = {}
        for name in _names(stagefd, 10):
            if name not in _FILES:
                raise ExportError("unexpected_converter_output")
            data = _read(stagefd, name)
            child = os.open(name, os.O_RDONLY | _NOFOLLOW | os.O_NONBLOCK, dir_fd=stagefd)
            try:
                os.fchmod(child, 0o600)
                os.fsync(child)
            finally:
                os.close(child)
            file_hashes[name] = {"sha256": _digest(data), "bytes": len(data)}
        if sum(item["bytes"] for item in file_hashes.values()) > MAX_BUNDLE_BYTES:
            raise ExportError("bundle_size_limit")
        status = "ready" if converter["status"] in {"ready", "not_requested"} else "partial"
        errors = [] if status == "ready" else [converter.get("reason", "png_unavailable")]
        manifest = {"schema": MANIFEST_SCHEMA, "receipt_id": rid, "source_sha256": _digest(raw),
                    "export_version": EXPORT_VERSION, "renderer_version": "1.0.0", "status": status,
                    "converter": converter, "files": file_hashes, "errors": errors,
                    "retention": {"policy": "quota_admission_no_deletion", "max_bundles": MAX_BUNDLES, "max_bytes": MAX_ROOT_BYTES}}
        _write(stagefd, "manifest.json", _json_bytes(manifest))
        os.fsync(stagefd)
        current = os.stat(stage_name, dir_fd=rootfd, follow_symlinks=False)
        if (current.st_dev, current.st_ino) != (stage_identity.st_dev, stage_identity.st_ino):
            raise ExportError("staging_identity_changed")
        try:
            os.stat(rid, dir_fd=rootfd, follow_symlinks=False)
        except FileNotFoundError:
            pass
        else:
            raise ExportError("receipt_destination_exists")
        # flock serializes cooperating writers; unknown pre-existing paths are
        # checked above. No same-UID adversarial namespace guarantee is claimed.
        os.rename(stage_name, rid, src_dir_fd=rootfd, dst_dir_fd=rootfd)
        os.fsync(rootfd)
        return {"status": status, "receipt_id": rid, "paths": _paths(root, rid, file_hashes),
                "converter": converter, "errors": errors, "reused": False}
    except ExportError as exc:
        return {"status": "error", "receipt_id": rid, "paths": {}, "errors": [str(exc)], "reused": False}
    except (OSError, ValueError, TypeError, KeyError, RecursionError, OverflowError, ET.ParseError):
        return {"status": "error", "receipt_id": rid, "paths": {}, "errors": ["visual_export_failed"], "reused": False}
    finally:
        for fd in (stagefd, lockfd, rootfd):
            if fd is not None:
                os.close(fd)
