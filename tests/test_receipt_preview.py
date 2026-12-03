"""Synthetic checks for previews that never publish local image/source files."""
import base64
import copy
from contextlib import ExitStack
import hashlib
import json
import os
from pathlib import Path
import struct
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch
import zlib

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from agent_pooper_scooper import receipt_preview as preview


def fixture():
    return {
        "schema": "jualm.cleanup-receipt.v1", "receipt_id": "rcpt_memory",
        "status": "PAUSED", "collection_state": {"global_paused": True},
        "generated": {"count": 1, "logical_bytes": 12, "allocated_bytes": 4096},
        "verified_removed": {"count": 0, "logical_bytes": 0, "allocated_bytes": 0},
        "retained": {"count": 1, "logical_bytes": 12},
        "unknown": {"count": 0, "bytes": 0},
        "artifact_snapshot": {"schema": "jualm.artifact-snapshot.v1", "total_count": 1, "omitted_count": 0, "items": [{
            "basename": "成果.txt", "relative_path": "work/成果.txt",
            "role": "canonical", "state": "KEEP", "logical_bytes": 12,
            "allocated_bytes": 4096, "keep_reason": "protected"}]},
    }


def decoded(result):
    data = base64.b64decode(result["image"]["data"], validate=True)
    assert len(data) == result["image"]["bytes"]
    assert hashlib.sha256(data).hexdigest() == result["image"]["sha256"]
    return data


class MemoryPreviewTests(unittest.TestCase):
    def test_default_svg_has_no_io_process_or_companion_paths(self):
        receipt = fixture()
        receipt["private_unrendered_metadata"] = "/outside/private/source.json"
        before = copy.deepcopy(receipt)
        with ExitStack() as stack:
            for name in ("builtins.open", "os.open", "os.mkdir", "os.unlink",
                         "subprocess.Popen", "tempfile.mkdtemp"):
                stack.enter_context(patch(name, side_effect=AssertionError("unexpected IO")))
            result = preview.preview_visual_receipt(receipt)
        self.assertEqual(result["status"], "ready")
        self.assertEqual(result["schema"], "jualm.visual-preview.v1")
        self.assertEqual(result["receipt_id"], receipt["receipt_id"])
        self.assertEqual(result["image"]["mime_type"], "image/svg+xml")
        self.assertEqual(result["retention"], {"policy": "memory_only", "local_files_written": 0})
        self.assertEqual(result["presentation"], "not_confirmed")
        text = decoded(result).decode()
        self.assertIn("即時預覽", text)
        self.assertNotIn("index.html", text)
        self.assertNotIn("receipt.json", text)
        self.assertNotIn("HTML", text)
        self.assertNotIn("/outside/private", json.dumps(result))
        self.assertEqual(set(result), {"schema", "status", "receipt_id", "source_sha256",
                                      "image", "retention", "presentation"})
        self.assertEqual(receipt, before)

    def test_non_string_schema_returns_bounded_error_without_io(self):
        for schema in ([], {}, None, 7, False):
            receipt = fixture()
            receipt["schema"] = schema
            with self.subTest(schema=schema), patch("os.open", side_effect=AssertionError("file access")):
                result = preview.preview_visual_receipt(receipt)
            self.assertEqual(result["errors"], ["unsupported_receipt_schema"])
            self.assertEqual(result["status"], "error")
            self.assertNotIn("image", result)
            self.assertEqual(result["presentation"], "not_confirmed")

    def test_repeat_is_stable_and_does_not_accumulate_files(self):
        with patch("os.open", side_effect=AssertionError("file access")):
            results = [preview.preview_visual_receipt(fixture()) for _ in range(12)]
        self.assertTrue(all(r == results[0] for r in results))
        self.assertEqual(results[0]["status"], "ready")

    def test_dark_theme_and_inventory_are_supported(self):
        receipt = fixture()
        receipt["schema"] = "jualm.session-inventory.v1"
        light = preview.preview_visual_receipt(receipt)
        dark = preview.preview_visual_receipt(receipt, theme="dark")
        self.assertEqual(dark["status"], "ready")
        self.assertNotEqual(decoded(light), decoded(dark))
        self.assertEqual(light["source_sha256"], dark["source_sha256"])

    def test_malicious_text_is_escaped_and_not_an_external_reference(self):
        receipt = fixture()
        receipt["artifact_snapshot"]["items"][0]["relative_path"] = (
            '<script onload="x">file:///outside/secret</script>')
        result = preview.preview_visual_receipt(receipt)
        self.assertEqual(result["status"], "ready")
        data = decoded(result)
        self.assertIn(b"&lt;script", data)
        self.assertNotIn(b"<script", data)
        self.assertNotIn(b' href="', data)

    def test_invalid_inputs_return_bounded_codes_without_paths(self):
        cases = [None, [], {"schema": "other", "receipt_id": "okay"},
                 {"schema": "jualm.cleanup-receipt.v1", "receipt_id": "../private"}]
        for receipt in cases:
            with self.subTest(receipt=receipt):
                result = preview.preview_visual_receipt(receipt)
                self.assertEqual(result["status"], "error")
                self.assertNotIn("image", result)
                self.assertNotIn("../private", json.dumps(result))
                self.assertLess(len(json.dumps(result)), 512)

    def test_source_bounds_and_invalid_counts_fail_before_bridge(self):
        cases = []
        r = fixture(); r["excess"] = "x" * 16385; cases.append(r)
        r = fixture(); r["excess"] = [0] * 10001; cases.append(r)
        r = fixture(); r["excess"] = ["x" * 16384] * 600; cases.append(r)
        r = fixture(); r["excess"] = float("nan"); cases.append(r)
        r = fixture(); r["generated"]["count"] = True; cases.append(r)
        r = fixture(); r["cycle"] = r; cases.append(r)
        with patch("subprocess.Popen", side_effect=AssertionError("unexpected bridge")):
            for receipt in cases:
                self.assertEqual(preview.preview_visual_receipt(receipt)["status"], "error")

    def test_format_and_theme_are_explicit(self):
        for kwargs in ({"format": "html"}, {"format": []}, {"theme": "outside"}, {"theme": {}}):
            with self.subTest(kwargs=kwargs):
                result = preview.preview_visual_receipt(fixture(), **kwargs)
                self.assertEqual(result["status"], "error")
                self.assertNotIn("image", result)

    def test_unsafe_renderer_output_is_refused(self):
        unsafe = [
            '<svg width="1" height="1" viewBox="0 0 1 1"><image href="file:///private"/></svg>',
            '<?xml-stylesheet href="https://invalid.example/x"?><svg width="1" height="1" viewBox="0 0 1 1"/>',
            '<!DOCTYPE svg [<!ENTITY x SYSTEM "file:///private">]><svg width="1" height="1" viewBox="0 0 1 1"/>',
            '<svg width="99999" height="1" viewBox="0 0 99999 1"/>',
            '<svg width="1" height="1" viewBox="0 0 1 1"><foreignObject/></svg>',
            'x' * (preview.MAX_SVG_BYTES + 1),
        ]
        with patch("subprocess.Popen", side_effect=AssertionError("unexpected bridge")):
            for svg in unsafe:
                with self.subTest(svg=svg[:60]), patch.object(preview, "render_svg", return_value=svg):
                    result = preview.preview_visual_receipt(fixture(), format="png")
                    self.assertEqual(result["status"], "error")
                    self.assertNotIn("image", result)

    def test_renderer_exception_cannot_leak_a_path(self):
        with patch.object(preview, "render_svg", side_effect=RuntimeError("/outside/private")):
            result = preview.preview_visual_receipt(fixture())
        self.assertEqual(result["errors"], ["preview_render_failed"])
        self.assertNotIn("/outside/private", json.dumps(result))

    def test_png_unavailable_platform_has_no_fallback_files(self):
        with patch.object(preview.sys, "platform", "linux"), \
                patch("subprocess.Popen", side_effect=AssertionError("unexpected child")), \
                patch("tempfile.mkdtemp", side_effect=AssertionError("unexpected file")):
            result = preview.preview_visual_receipt(fixture(), format="png")
        self.assertEqual(result["errors"], ["png_memory_renderer_unavailable"])
        self.assertEqual(result["retention"]["local_files_written"], 0)
        self.assertNotIn("image", result)

    def test_png_invalid_buffer_and_bad_crc_are_rejected(self):
        bad_png = b"\x89PNG\r\n\x1a\n" + b"\0" * 30
        with patch.object(preview.sys, "platform", "darwin"):
            for output in (b"not base64", base64.b64encode(bad_png)):
                with patch.object(preview, "_run_bridge", return_value=output):
                    result = preview.preview_visual_receipt(fixture(), format="png")
                    self.assertEqual(result["errors"], ["invalid_preview_png"])
                    self.assertNotIn("image", result)

    def test_png_output_size_is_bounded(self):
        with patch.object(preview.sys, "platform", "darwin"), \
                patch.object(preview, "MAX_BRIDGE_BYTES", 16), \
                patch.object(preview, "_run_bridge", return_value=b"x" * 17):
            result = preview.preview_visual_receipt(fixture(), format="png")
        self.assertEqual(result["errors"], ["png_output_size_limit"])

    def test_timeout_kills_and_reaps_native_child_without_file_fallback(self):
        process = Mock()
        process.stdin.closed = False
        process.stdout.closed = False
        process.poll.return_value = None
        selector = Mock()
        selector.get_map.return_value = {"pending": True}
        with patch.object(preview.subprocess, "Popen", return_value=process) as spawn, \
                patch.object(preview.selectors, "DefaultSelector", return_value=selector), \
                patch.object(preview.os, "set_blocking"), \
                patch.object(preview.time, "monotonic", side_effect=[0, 10]), \
                patch("tempfile.mkdtemp", side_effect=AssertionError("unexpected file")):
            with self.assertRaisesRegex(preview.PreviewError, "png_render_timeout"):
                preview._run_bridge(b"<svg/>")
        process.kill.assert_called_once()
        process.wait.assert_called()
        self.assertEqual(spawn.call_args.args[0][:3], ["/usr/bin/osascript", "-l", "JavaScript"])

    def test_pipe_read_limit_kills_child(self):
        process = Mock()
        process.stdin.closed = False
        process.stdout.closed = False
        process.poll.return_value = None
        selector = Mock()
        selector.get_map.return_value = {"pending": True}
        selector.select.return_value = [(SimpleNamespace(fileobj=process.stdout), 1)]
        with patch.object(preview.subprocess, "Popen", return_value=process), \
                patch.object(preview.selectors, "DefaultSelector", return_value=selector), \
                patch.object(preview.os, "set_blocking"), \
                patch.object(preview.os, "read", return_value=b"x" * 17), \
                patch.object(preview, "MAX_BRIDGE_BYTES", 16):
            with self.assertRaisesRegex(preview.PreviewError, "png_output_size_limit"):
                preview._run_bridge(b"<svg/>")
        process.kill.assert_called_once()
        process.wait.assert_called()

    def test_missing_native_executable_is_bounded_error(self):
        with patch.object(preview.sys, "platform", "darwin"), \
                patch.object(preview.subprocess, "Popen", side_effect=FileNotFoundError("/private/path")):
            result = preview.preview_visual_receipt(fixture(), format="png")
        self.assertEqual(result["errors"], ["png_memory_renderer_unavailable"])
        self.assertNotIn("/private/path", json.dumps(result))


@unittest.skipUnless(sys.platform == "darwin" and os.path.isfile("/usr/bin/osascript"), "macOS native bridge")
class NativeMemoryPreviewTests(unittest.TestCase):
    def test_synthetic_receipt_png_stays_in_memory(self):
        with patch("tempfile.mkdtemp", side_effect=AssertionError("no temporary images")), \
                patch("pathlib.Path.write_bytes", side_effect=AssertionError("no output image")):
            result = preview.preview_visual_receipt(fixture(), format="png")
        self.assertEqual(result["status"], "ready", result.get("errors"))
        data = decoded(result)
        self.assertEqual(result["image"]["mime_type"], "image/png")
        self.assertLessEqual(max(preview._png_dimensions(data)), preview.MAX_EDGE)
        self.assertEqual(result["retention"]["local_files_written"], 0)

    def test_synthetic_four_corner_svg_has_no_crop(self):
        svg = b'<svg xmlns="http://www.w3.org/2000/svg" width="240" height="160" viewBox="0 0 240 160"><rect width="240" height="160" fill="#fff"/><rect width="24" height="24" fill="#f00"/><rect x="216" width="24" height="24" fill="#0f0"/><rect y="136" width="24" height="24" fill="#00f"/><rect x="216" y="136" width="24" height="24" fill="#f0f"/><text x="30" y="82" font-size="18">Memory SVG</text></svg>'
        data = preview._render_png(svg, preview._svg_dimensions(svg))
        width, height = preview._png_dimensions(data)
        offset, compressed = 8, bytearray()
        while offset < len(data):
            length = int.from_bytes(data[offset:offset + 4], "big")
            tag = data[offset + 4:offset + 8]
            body = data[offset + 8:offset + 8 + length]
            if tag == b"IHDR":
                self.assertEqual((body[8], body[9]), (8, 6))
            if tag == b"IDAT":
                compressed.extend(body)
            offset += length + 12
        raw = zlib.decompress(compressed)
        stride = width * 4
        self.assertEqual(len(raw), height * (stride + 1))
        previous = bytearray(stride)
        samples = {}
        for y in range(height):
            start = y * (stride + 1)
            kind, row = raw[start], bytearray(raw[start + 1:start + 1 + stride])
            for x in range(stride):
                a = row[x - 4] if x >= 4 else 0
                b = previous[x]
                c = previous[x - 4] if x >= 4 else 0
                if kind == 1: row[x] = (row[x] + a) & 255
                elif kind == 2: row[x] = (row[x] + b) & 255
                elif kind == 3: row[x] = (row[x] + (a + b) // 2) & 255
                elif kind == 4:
                    p = a + b - c
                    distances = (abs(p-a), abs(p-b), abs(p-c))
                    predict = (a, b, c)[distances.index(min(distances))]
                    row[x] = (row[x] + predict) & 255
                else: self.assertEqual(kind, 0)
            if y in (20, height - 20):
                for x in (20, width - 20):
                    samples[(x, y)] = tuple(row[x * 4:x * 4 + 4])
            previous = row
        self.assertEqual(set(samples.values()), {(255,0,0,255),(0,255,0,255),
                                                 (0,0,255,255),(255,0,255,255)})


if __name__ == "__main__":
    unittest.main()
