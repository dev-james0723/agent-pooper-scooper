"""Safety tests for report-only filesystem mutation; no collector is invoked."""
import concurrent.futures
import copy
import hashlib
import json
import os
from pathlib import Path
import stat
import struct
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch
import zlib

# Bind imports to this source snapshot, including isolated publication checks.
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from agent_pooper_scooper import receipt_export as export


SVG = b'<svg xmlns="http://www.w3.org/2000/svg" width="100" height="100"><title>Receipt</title><text x="10" y="20">Test</text></svg>'


def fixture(rid="rcpt_export_1"):
    return {"schema": "jualm.cleanup-receipt.v1", "schema_version": 1, "receipt_id": rid,
            "session_id": "session-test", "status": "ACTIVE_NOOP_OR_RETAINED", "generated": {"count": 1},
            "artifact_snapshot": {"items": [{"basename": "active-session.json", "role": "canonical"}]}}


def files(receipt, raw):
    return {"receipt.json": raw, "receipt.svg": SVG, "receipt-dark.svg": SVG,
            "index.html": b'<!doctype html><html lang="zh-Hant"><title>Receipt</title><p>Test</p></html>'}


def png_bytes():
    def chunk(tag, data):
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", zlib.crc32(tag + data) & 0xffffffff)
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", 1, 1, 8, 2, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(b"\x00\xff\xff\xff")) + chunk(b"IEND", b""))


class ReceiptExportTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name).resolve()
        self.root = self.base / "visual-receipts"
        self.render = patch.object(export, "_render_files", side_effect=files)
        self.render.start()
        self.addCleanup(self.render.stop)

    def run_export(self, receipt=None, **kwargs):
        return export.export_visual_receipt(receipt or fixture(), str(self.root), **kwargs)

    def test_bundle_hashes_and_private_modes(self):
        result = self.run_export(png=False)
        self.assertEqual(result["status"], "ready", result)
        self.assertFalse(result["reused"])
        manifest = json.loads(Path(result["paths"]["manifest"]).read_text())
        for name, evidence in manifest["files"].items():
            path = self.root / fixture()["receipt_id"] / name
            self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(), evidence["sha256"])
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(self.root.stat().st_mode), 0o700)
        self.assertEqual(manifest["source_sha256"], manifest["files"]["receipt.json"]["sha256"])

    def test_existing_empty_output_directory_becomes_private(self):
        self.root.mkdir(mode=0o755)
        self.assertEqual(self.run_export(png=False)["status"], "ready")
        self.assertEqual(stat.S_IMODE(self.root.stat().st_mode), 0o700)

    def test_session_inventory_schema_accepted(self):
        data = fixture()
        data["schema"] = "jualm.session-inventory.v1"
        self.assertEqual(self.run_export(data, png=False)["status"], "ready")

    def test_renderer_receives_serialized_snapshot_not_live_input(self):
        data = fixture()
        def render(snapshot, raw):
            data["generated"]["count"] = 99
            self.assertEqual(snapshot["generated"]["count"], 1)
            self.assertEqual(json.loads(raw)["generated"]["count"], 1)
            return files(snapshot, raw)
        with patch.object(export, "_render_files", side_effect=render):
            result = self.run_export(data, png=False)
        self.assertEqual(result["status"], "ready")
        self.assertEqual(json.loads(Path(result["paths"]["json"]).read_bytes())["generated"]["count"], 1)

    def test_verify_reuses_only_exact_untouched_bundle(self):
        first = self.run_export(png=False)
        result = export.verify_visual_receipt(fixture(), str(self.root))
        self.assertEqual(result["status"], "ready")
        self.assertTrue(result["reused"])
        self.assertEqual(result["paths"], first["paths"])
        changed = fixture()
        changed["generated"]["count"] = 999
        conflict = export.verify_visual_receipt(changed, str(self.root))
        self.assertEqual(conflict["errors"], ["receipt_identity_conflict"])
        self.assertEqual(conflict["paths"], {})

    def test_verify_rejects_tampered_svg_without_advertising_paths(self):
        first = self.run_export(png=False)
        svg = Path(first["paths"]["svg"])
        svg.write_text("owner changed the report")
        result = export.verify_visual_receipt(fixture(), str(self.root))
        self.assertEqual(result["status"], "error")
        self.assertEqual(result["errors"], ["existing_bundle_modified"])
        self.assertEqual(result["paths"], {})
        self.assertEqual(svg.read_text(), "owner changed the report")

    def test_verify_missing_root_and_unowned_empty_root_create_nothing(self):
        missing = self.base / "does-not-exist" / "reports"
        self.assertEqual(export.verify_visual_receipt(fixture(), str(missing))["status"], "error")
        self.assertFalse(missing.parent.exists())
        self.root.mkdir(mode=0o755)
        result = export.verify_visual_receipt(fixture(), str(self.root))
        self.assertEqual(result["status"], "error")
        self.assertEqual(list(self.root.iterdir()), [])
        self.assertEqual(stat.S_IMODE(self.root.stat().st_mode), 0o755)

    def test_verify_symlink_root_and_ancestor_reject_without_modification(self):
        self.run_export(png=False)
        alias = self.base / "alias"
        alias.symlink_to(self.root, target_is_directory=True)
        first = export.verify_visual_receipt(fixture(), str(alias))
        self.assertEqual(first["status"], "error")
        self.assertEqual(first["paths"], {})
        ancestor = self.base / "ancestor"
        ancestor.symlink_to(self.base, target_is_directory=True)
        second = export.verify_visual_receipt(fixture(), str(ancestor / self.root.name))
        self.assertEqual(second["status"], "error")
        self.assertEqual(second["paths"], {})
        self.assertEqual(export.verify_visual_receipt(fixture(), str(self.root))["status"], "ready")

    def test_verify_has_no_render_lock_permission_or_source_mutation(self):
        self.run_export(png=False)
        os.chmod(self.root, 0o750)
        data = fixture()
        original = copy.deepcopy(data)
        before = {str(p.relative_to(self.root)): (p.stat().st_mtime_ns, p.stat().st_mode, p.read_bytes())
                  for p in self.root.rglob("*") if p.is_file()}
        with patch.object(export, "_render_files", side_effect=AssertionError("must not render")), \
             patch.object(export, "_convert_png", side_effect=AssertionError("must not convert")), \
             patch.object(export, "_lock", side_effect=AssertionError("must not lock")), \
             patch.object(export.os, "mkdir", side_effect=AssertionError("must not mkdir")), \
             patch.object(export.os, "fchmod", side_effect=AssertionError("must not chmod")):
            result = export.verify_visual_receipt(data, str(self.root))
        self.assertEqual(result["status"], "ready")
        self.assertEqual(data, original)
        self.assertEqual(stat.S_IMODE(self.root.stat().st_mode), 0o750)
        after = {str(p.relative_to(self.root)): (p.stat().st_mtime_ns, p.stat().st_mode, p.read_bytes())
                 for p in self.root.rglob("*") if p.is_file()}
        self.assertEqual(before, after)

    def test_verify_fifo_manifest_and_receipt_return_without_blocking(self):
        for name in ("manifest.json", "receipt.json"):
            with self.subTest(name=name):
                data = fixture("rcpt_fifo_" + name.replace(".", "_"))
                root = self.base / ("reports_" + name.replace(".", "_"))
                result = export.export_visual_receipt(data, str(root), png=False)
                target = Path(result["paths"]["manifest"]).parent / name
                preserved = self.base / (data["receipt_id"] + "_original")
                target.rename(preserved)
                original = preserved.read_bytes()
                os.mkfifo(target, 0o600)
                program = ("import json,sys; sys.path.insert(0,sys.argv[2]); from agent_pooper_scooper.receipt_export import verify_visual_receipt; "
                           "print(json.dumps(verify_visual_receipt(json.loads(sys.stdin.read()),sys.argv[1])))")
                source = str(Path(__file__).resolve().parents[1] / "src")
                process = subprocess.run([sys.executable, "-B", "-c", program, str(root), source], input=json.dumps(data),
                                         capture_output=True, text=True, timeout=5, check=True)
                checked = json.loads(process.stdout)
                self.assertEqual(checked["status"], "error")
                self.assertEqual(checked["paths"], {})
                self.assertTrue(stat.S_ISFIFO(target.stat().st_mode))
                self.assertEqual(preserved.read_bytes(), original)

    def test_repeated_export_reuses_exact_unchanged_bundle(self):
        first = self.run_export(png=False)
        before = {p.name: (p.stat().st_mtime_ns, p.read_bytes()) for p in Path(first["paths"]["json"]).parent.iterdir()}
        second = self.run_export(png=False)
        after = {p.name: (p.stat().st_mtime_ns, p.read_bytes()) for p in Path(second["paths"]["json"]).parent.iterdir()}
        self.assertTrue(second["reused"])
        self.assertEqual(before, after)

    def test_same_id_changed_source_is_conflict_not_overwrite(self):
        first = self.run_export(png=False)
        original = Path(first["paths"]["json"]).read_bytes()
        changed = fixture()
        changed["generated"]["count"] = 9
        result = self.run_export(changed, png=False)
        self.assertEqual(result["errors"], ["receipt_identity_conflict"])
        self.assertEqual(Path(first["paths"]["json"]).read_bytes(), original)

    def test_edited_receipt_bundle_is_preserved(self):
        first = self.run_export(png=False)
        p = Path(first["paths"]["svg"])
        p.write_text("owner annotation")
        result = self.run_export(png=False)
        self.assertEqual(result["errors"], ["existing_bundle_modified"])
        self.assertEqual(p.read_text(), "owner annotation")

    def test_existing_unknown_output_directory_is_not_adopted(self):
        self.root.mkdir()
        f = self.root / "source.py"
        f.write_text("uncommitted work")
        result = self.run_export(png=False)
        self.assertEqual(result["errors"], ["output_directory_not_owned"])
        self.assertEqual(list(self.root.iterdir()), [f])
        self.assertEqual(f.read_text(), "uncommitted work")

    def test_active_resumable_worktree_and_unknown_files_never_changed(self):
        protected = self.base / "active-worktree"
        protected.mkdir()
        for name in ("session.json", "resume.db", "source.py", "unknown.bin"):
            (protected / name).write_bytes(b"retain exact bytes")
        before = {p.name: p.read_bytes() for p in protected.iterdir()}
        data = fixture()
        data["artifact_snapshot"]["items"] = [{"basename": name, "relative_path": str(protected / name), "state": "REVIEW"} for name in before]
        result = self.run_export(data, png=False)
        self.assertEqual(result["status"], "ready")
        self.assertEqual({p.name: p.read_bytes() for p in protected.iterdir()}, before)

    def test_symlink_output_and_ancestor_rejected(self):
        target = self.base / "do-not-touch"
        target.mkdir()
        self.root.symlink_to(target, target_is_directory=True)
        result = self.run_export(png=False)
        self.assertEqual(result["status"], "error")
        self.assertEqual(list(target.iterdir()), [])
        result = export.export_visual_receipt(fixture(), str(self.root / "nested"), png=False)
        self.assertEqual(result["status"], "error")
        self.assertEqual(list(target.iterdir()), [])

    def test_existing_destination_symlink_is_not_followed(self):
        self.run_export(fixture("rcpt_initial"), png=False)
        target = self.base / "active-session"
        target.mkdir()
        secret = target / "manifest.json"
        secret.write_text("keep")
        (self.root / fixture()["receipt_id"]).symlink_to(target, target_is_directory=True)
        result = self.run_export(png=False)
        self.assertEqual(result["status"], "error")
        self.assertEqual(secret.read_text(), "keep")

    def test_source_symlink_replacement_is_detected(self):
        first = self.run_export(png=False)
        source = Path(first["paths"]["json"])
        original = source.read_bytes()
        source.rename(source.with_name("original-json"))
        target = self.base / "user-data.json"
        target.write_bytes(original)
        source.symlink_to(target)
        result = self.run_export(png=False)
        self.assertEqual(result["status"], "error")
        self.assertEqual(target.read_bytes(), original)

    def test_invalid_ids_are_rejected_before_directory_creation(self):
        for rid in ("../escape", "bad/child", "x" * 97, "$(touch file)", "x\x00", 123):
            with self.subTest(rid=rid):
                self.assertEqual(self.run_export(fixture(rid), png=False)["errors"], ["invalid_receipt_id"])
        self.assertFalse(self.root.exists())

    def test_nonfinite_and_oversize_source_rejected(self):
        data = fixture()
        data["bad"] = float("nan")
        self.assertEqual(self.run_export(data, png=False)["errors"], ["invalid_source_json"])
        data["bad"] = "x" * 16385
        self.assertEqual(self.run_export(data, png=False)["errors"], ["source_string_limit"])
        self.assertFalse(self.root.exists())

    def test_png_failure_leaves_svg_html_json_and_explicit_fallback(self):
        with patch.object(export, "_convert_png", return_value={"status": "failed", "engine": "qlmanage", "reason": "native_converter_timeout"}):
            result = self.run_export()
        self.assertEqual(result["status"], "partial")
        self.assertNotIn("png", result["paths"])
        self.assertEqual(result["errors"], ["native_converter_timeout"])
        for kind in ("svg", "svg_dark", "html", "json", "manifest"):
            self.assertTrue(Path(result["paths"][kind]).is_file())

    def test_png_verified_output_included_with_hash(self):
        def convert(stage):
            (Path(stage) / "receipt.svg.png").write_bytes(png_bytes())
            return {"status": "converted", "engine": "qlmanage"}
        with patch.object(export, "_convert_png", side_effect=convert):
            result = self.run_export()
        self.assertEqual(result["status"], "ready", result)
        self.assertEqual(Path(result["paths"]["png"]).read_bytes(), png_bytes())
        self.assertEqual(result["converter"]["width"], 1)

    def test_invalid_png_keeps_valid_reports_without_claiming_png(self):
        def convert(stage):
            (Path(stage) / "receipt.svg.png").write_bytes(b"not a png")
            return {"status": "converted", "engine": "qlmanage"}
        with patch.object(export, "_convert_png", side_effect=convert):
            result = self.run_export()
        self.assertEqual(result["status"], "partial", result)
        self.assertNotIn("png", result["paths"])
        self.assertTrue(Path(result["paths"]["svg"]).exists())

    def test_png_later_requested_is_not_claimed_for_svg_only_bundle(self):
        self.run_export(png=False)
        result = self.run_export(png=True)
        self.assertTrue(result["reused"])
        self.assertEqual(result["status"], "partial")
        self.assertEqual(result["errors"], ["png_not_in_existing_bundle"])

    def test_quota_admission_preserves_all_existing_reports(self):
        first = self.run_export(png=False)
        original = Path(first["paths"]["json"]).read_bytes()
        with patch.object(export, "MAX_BUNDLES", 1):
            result = self.run_export(fixture("rcpt_next"), png=False)
        self.assertEqual(result["errors"], ["visual_report_quota_reached"])
        self.assertEqual(Path(first["paths"]["json"]).read_bytes(), original)
        self.assertFalse((self.root / "rcpt_next").exists())

    def test_concurrent_writer_is_bounded_and_deduplicated(self):
        entered = threading.Event()
        proceed = threading.Event()
        def convert(stage):
            entered.set()
            self.assertTrue(proceed.wait(5))
            return {"status": "failed", "reason": "fixture_no_converter"}
        with patch.object(export, "_convert_png", side_effect=convert), concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            first = pool.submit(self.run_export)
            self.assertTrue(entered.wait(5))
            second = pool.submit(self.run_export).result(timeout=5)
            self.assertEqual(second["errors"], ["export_busy"])
            proceed.set()
            self.assertEqual(first.result(timeout=5)["status"], "partial")
        self.assertTrue(self.run_export()["reused"])
        self.assertEqual([p.name for p in self.root.iterdir() if p.is_dir()], [fixture()["receipt_id"]])

    def test_failed_stage_is_retained_without_publishing_destination(self):
        real_write = export._write
        def fail(fd, name, data):
            if name == "index.html":
                raise OSError("simulated disk error")
            return real_write(fd, name, data)
        with patch.object(export, "_write", side_effect=fail):
            result = self.run_export(png=False)
        self.assertEqual(result["status"], "error")
        self.assertFalse((self.root / fixture()["receipt_id"]).exists())
        stages = list(self.root.glob(".stage-*"))
        self.assertEqual(len(stages), 1)
        self.assertTrue((stages[0] / "receipt.json").is_file())

    def test_raster_padding_preserves_source_bounds_and_binding(self):
        for width, height in ((1100, 973), (973, 1100)):
            source = (f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" viewBox="0 0 {width} {height}">'
                      f'<rect width="{width}" height="{height}" fill="#F3F6FB"/><text x="{width - 20}" y="{height - 20}">edge</text></svg>').encode()
            raster, metadata = export._square_canvas(source)
            tree = export.ET.fromstring(raster)
            self.assertEqual(tree.get("viewBox"), "0 0 1100 1100")
            self.assertEqual(tree.get("width"), tree.get("height"))
            self.assertEqual(metadata["source_viewbox"], [0, 0, width, height])
            self.assertEqual(metadata["source_svg_sha256"], hashlib.sha256(source).hexdigest())
            edge = tree.find("{http://www.w3.org/2000/svg}text")
            self.assertEqual((edge.get("x"), edge.get("y"), edge.text), (str(width - 20), str(height - 20), "edge"))
        with self.assertRaises(export.ExportError):
            export._square_canvas(b'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 NaN 900"/>')

    def test_previous_export_revision_is_not_advertised(self):
        self.run_export(png=False)
        with patch.object(export, "EXPORT_VERSION", "next-fixed-raster-version"):
            checked = export.verify_visual_receipt(fixture(), str(self.root))
        self.assertEqual(checked["errors"], ["renderer_revision_conflict"])
        self.assertEqual(checked["paths"], {})

    @unittest.skipUnless(sys.platform == "darwin" and os.path.isfile("/usr/bin/qlmanage") and os.path.isfile("/usr/bin/sips"), "native raster canvas test requires macOS")
    def test_native_png_preserves_all_four_source_canvas_corners(self):
        stage = self.base / "native-canvas"
        stage.mkdir(mode=0o700)
        source = (b'<svg xmlns="http://www.w3.org/2000/svg" width="1100" height="973" viewBox="0 0 1100 973">'
                  b'<rect width="1100" height="973" fill="#ffffff"/>'
                  b'<rect x="10" y="10" width="20" height="20" fill="#ff0000"/>'
                  b'<rect x="1070" y="10" width="20" height="20" fill="#00ff00"/>'
                  b'<rect x="10" y="943" width="20" height="20" fill="#0000ff"/>'
                  b'<rect x="1070" y="943" width="20" height="20" fill="#ff00ff"/></svg>')
        (stage / "receipt.svg").write_bytes(source)
        result = export._convert_png(str(stage))
        self.assertEqual(result["status"], "converted", result)
        raster = stage / "receipt.svg.png"
        bitmap = stage / "canvas.bmp"
        subprocess.run(["/usr/bin/sips", "-s", "format", "bmp", "-Z", "1100", str(raster), "--out", str(bitmap)],
                       capture_output=True, timeout=10, check=True)
        bmp = bitmap.read_bytes()
        self.assertEqual(bmp[:2], b"BM")
        offset = struct.unpack_from("<I", bmp, 10)[0]
        width, height = struct.unpack_from("<ii", bmp, 18)
        bits = struct.unpack_from("<H", bmp, 28)[0]
        self.assertEqual((width, abs(height)), (1100, 1100))
        self.assertIn(bits, (24, 32))
        stride = ((width * bits + 31) // 32) * 4
        def pixel(x, y):
            row = height - 1 - y if height > 0 else y
            position = offset + row * stride + x * (bits // 8)
            b, g, r = bmp[position:position + 3]
            return r, g, b
        for x, y, color in [(20, 20, (255, 0, 0)), (1080, 20, (0, 255, 0)),
                            (20, 953, (0, 0, 255)), (1080, 953, (255, 0, 255))]:
            with self.subTest(x=x, y=y):
                actual = pixel(x, y)
                self.assertTrue(all(abs(a - b) <= 15 for a, b in zip(actual, color)), (actual, color))
        self.assertEqual((stage / "receipt.svg").read_bytes(), source)

    def test_svg_external_content_rejected_and_internal_paint_allowed(self):
        for svg in (b'<svg xmlns="http://www.w3.org/2000/svg"><script/></svg>',
                    b'<svg xmlns="http://www.w3.org/2000/svg"><image href="file:///private"/></svg>',
                    b'<svg xmlns="http://www.w3.org/2000/svg"><rect fill="url(https://invalid)"/></svg>',
                    b'<svg xmlns="http://www.w3.org/2000/svg"><style>@import "https://invalid";</style></svg>'):
            with self.assertRaises(export.ExportError):
                export._check_svg(svg)
        export._check_svg(b'<svg xmlns="http://www.w3.org/2000/svg"><rect fill="url(#paint)"/></svg>')


if __name__ == "__main__":
    unittest.main()
