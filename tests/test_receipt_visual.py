"""Public synthetic checks for the deterministic receipt presentation layer."""
import copy
import math
from pathlib import Path
import sys
import unittest
import xml.etree.ElementTree as ET
from html.parser import HTMLParser
from unittest.mock import patch

# Bind imports to this source snapshot, including isolated publication checks.
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from agent_pooper_scooper.receipt_visual import render_html, render_svg


def fixture():
    return {
        "schema": "jualm.cleanup-receipt.v1", "schema_version": 1,
        "receipt_id": "rcpt_synthetic", "session_id": "session-example",
        "task_id": "task-example", "producer_id": "example-agent",
        "provider": "codex", "timestamp": "2026-12-03T10:00:00Z",
        "status": "ACTIVE_NOOP_OR_RETAINED", "trigger": "session_end",
        "generated": {"count": 3, "logical_bytes": 9000, "allocated_bytes": 12288},
        "verified_removed": {"count": 0, "logical_bytes": 0, "allocated_bytes": 0,
                             "cumulative_session_count": 1},
        "retained": {"count": 2, "logical_bytes": 6000, "by_reason": {"protected": 1}},
        "unknown": {"count": 1, "bytes": 3000, "completeness": "complete_for_enrolled_roots"},
        "capacity": {"free_before_bytes": None, "free_after_bytes": None,
                     "free_delta_bytes": None, "causal_reclaim_bytes": None},
        "collection_state": {"global_paused": False},
        "artifact_snapshot": {
            "schema": "jualm.artifact-snapshot.v1", "inventory_kind": "registered_artifacts",
            "creation_attribution": "not_recorded", "total_count": 3, "limit": 1000,
            "omitted_count": 0, "items": [
                {"artifact_id": "a", "basename": "成果.md", "relative_path": "reports/成果.md",
                 "role": "canonical", "state": "SEALED", "logical_bytes": 3000,
                 "allocated_bytes": 4096, "keep_reason": "protected"},
                {"artifact_id": "b", "basename": "capture.png", "relative_path": "scratch/capture.png",
                 "role": "scratch", "state": "VERIFIED_REMOVED", "logical_bytes": 3000,
                 "allocated_bytes": 4096, "keep_reason": ""},
                {"artifact_id": "c", "basename": "trace.json", "relative_path": "scratch/trace.json",
                 "role": "unknown", "state": "REVIEW", "logical_bytes": 3000,
                 "allocated_bytes": 4096, "keep_reason": "writer_open"},
            ],
        },
    }


class Tags(HTMLParser):
    def __init__(self):
        super().__init__()
        self.tags = []

    def handle_starttag(self, tag, attrs):
        self.tags.append((tag, dict(attrs)))


class VisualReceiptTests(unittest.TestCase):
    def test_svg_is_accessible_and_deterministic(self):
        r = fixture()
        text = render_svg(r)
        root = ET.fromstring(text)
        self.assertEqual(root.attrib["role"], "img")
        self.assertIsNotNone(root.find("{http://www.w3.org/2000/svg}title"))
        self.assertIsNotNone(root.find("{http://www.w3.org/2000/svg}desc"))
        self.assertEqual(text, render_svg(r))
        self.assertIn("已登記產物", text)
        self.assertIn("建立來源未獨立記錄", text)

    def test_paused_delta_does_not_claim_removal(self):
        r = fixture()
        r["collection_state"]["global_paused"] = True
        r["capacity"]["free_delta_bytes"] = int(8.46 * 1024 ** 3)
        text = render_svg(r)
        self.assertIn("清理已暫停", text)
        self.assertIn("+8.46 GiB", text)
        self.assertIn("未能歸因於 GC", text)
        self.assertIn("本次已驗證刪除", text)
        self.assertNotIn("已釋放 8.46", text)

    def test_missing_and_zero_are_different(self):
        r = fixture()
        unknown = render_svg(r)
        r["capacity"]["free_delta_bytes"] = 0
        zero = render_svg(r)
        self.assertIn("未量度", unknown)
        self.assertIn("0 B", zero)
        self.assertNotEqual(zero, unknown)

    def test_legacy_receipt_does_not_invent_files(self):
        r = fixture()
        del r["artifact_snapshot"]
        r["sample_basenames"] = ["example-that-is-not-a-detail.txt"]
        for text in [render_svg(r), render_html(r)]:
            self.assertIn("未記錄逐檔快照", text)
            self.assertNotIn("example-that-is-not-a-detail.txt", text)

    def test_xml_and_html_injection_are_escaped(self):
        r = fixture()
        attack = '</script><img src="https://example.invalid/leak" onerror="alert(1)">'
        r["producer_id"] = attack
        r["artifact_snapshot"]["items"][0]["basename"] = attack
        r["artifact_snapshot"]["items"][0]["relative_path"] = attack
        r["artifact_snapshot"]["items"][0]["keep_reason"] = attack
        svg = render_svg(r)
        parsed = ET.fromstring(svg)
        self.assertFalse(any(e.tag.endswith("script") or e.tag.endswith("image") for e in parsed.iter()))
        page = render_html(r)
        parser = Tags()
        parser.feed(page)
        self.assertEqual(sum(t == "script" for t, _ in parser.tags), 1)
        self.assertFalse(any("onerror" in a or t == "img" for t, a in parser.tags))
        self.assertIn("&lt;/script&gt;", page)

    def test_controls_surrogates_and_long_chinese_are_safe(self):
        r = fixture()
        r["artifact_snapshot"]["items"][0]["basename"] = "長檔案名" * 500 + "\x00\ud800\u202e"
        r["artifact_snapshot"]["items"][0]["relative_path"] = r["artifact_snapshot"]["items"][0]["basename"]
        svg = render_svg(r)
        ET.fromstring(svg)
        svg.encode("utf-8")
        self.assertNotIn("\x00", svg)
        self.assertNotIn("\u202e", svg)
        self.assertIn("…", svg)

    def test_no_file_or_network_io(self):
        r = fixture()
        with patch("builtins.open", side_effect=AssertionError("unexpected IO")):
            render_svg(r)
            render_html(r)

    def test_themes(self):
        light, dark = render_svg(fixture()), render_svg(fixture(), theme="dark")
        self.assertNotEqual(light, dark)
        self.assertIn("prefers-color-scheme", render_html(fixture()))
        with self.assertRaises(ValueError):
            render_svg(fixture(), theme="external")

    def test_rejects_wrong_schema(self):
        for obj in [None, [], {"schema": "untrusted"}]:
            with self.subTest(obj=obj), self.assertRaises(ValueError):
                render_svg(obj)

    def test_rejects_nonfinite_negative_and_boolean_counts(self):
        for bad in [math.nan, math.inf, -1, True, "5", 2 ** 80]:
            r = fixture()
            r["generated"]["count"] = bad
            with self.subTest(value=bad), self.assertRaises(ValueError):
                render_svg(r)

    def test_allows_negative_measured_delta(self):
        r = fixture()
        r["capacity"]["free_delta_bytes"] = -4096
        self.assertIn("−4.00 KiB", render_svg(r))

    def test_html_filters_are_accessible_and_use_text_content(self):
        text = render_html(fixture())
        parser = Tags()
        parser.feed(text)
        self.assertTrue(any(t == "label" and a.get("for") == "file-search" for t, a in parser.tags))
        self.assertTrue(any(t == "select" and a.get("id") == "file-filter" for t, a in parser.tags))
        self.assertTrue(any(t == "a" and a.get("href") == "receipt.json" for t, a in parser.tags))
        self.assertIn("textContent", text)
        self.assertNotIn("innerHTML", text)
        self.assertIn("data-state=\"removed\"", text)
        self.assertIn("data-state=\"review\"", text)

    def test_large_list_reports_omissions(self):
        r = fixture()
        item = r["artifact_snapshot"]["items"][0]
        r["artifact_snapshot"]["items"] = [dict(item, artifact_id=str(i)) for i in range(20)]
        r["artifact_snapshot"]["total_count"] = 25
        r["artifact_snapshot"]["omitted_count"] = 5
        text = render_svg(r)
        self.assertIn("顯示 8 / 25", text)
        self.assertIn("快照另有 5 項未收錄", render_html(r))

    def test_rejects_oversized_snapshot(self):
        r = fixture()
        r["artifact_snapshot"]["items"] *= 334
        with self.assertRaises(ValueError):
            render_html(r)

    def test_rejects_inconsistent_snapshot_counts(self):
        r = fixture()
        r["artifact_snapshot"]["total_count"] = 2
        with self.assertRaises(ValueError):
            render_svg(r)

    def test_per_volume_measurements(self):
        r = fixture()
        r["capacity"]["volumes"] = [{"volume_id": "volume-a", "label": "外置 SSD",
            "free_before_bytes": 1024, "free_after_bytes": 2048, "free_delta_bytes": 1024,
            "measured_at_start": "2026-12-03T09:59:00Z", "measured_at_end": "2026-12-03T10:00:00Z"}]
        text = render_html(r)
        self.assertIn("外置 SSD", text)
        self.assertIn("volume-a", text)
        self.assertIn("09:59:00", text)

    def test_input_is_not_mutated(self):
        r = fixture()
        prior = copy.deepcopy(r)
        render_svg(r)
        render_html(r)
        self.assertEqual(r, prior)

    def test_cumulative_is_not_current_removal(self):
        r = fixture()
        r["verified_removed"]["cumulative_session_count"] = 15
        for text in [render_svg(r), render_html(r)]:
            self.assertIn("本次已驗證刪除", text)
            self.assertIn("目前登記紀錄已刪除 15", text)

    def test_inventory_is_not_a_fresh_cleanup(self):
        r = fixture()
        r["schema"] = "jualm.session-inventory.v1"
        r["verified_removed"].update(count=None, logical_bytes=None, allocated_bytes=None)
        for text in [render_svg(r), render_html(r)]:
            self.assertIn("登記紀錄中已刪除", text)
            self.assertIn("本次只讀盤點，未執行清理", text)
            self.assertNotIn("本次已驗證刪除</h2>", text)

    def test_missing_session_is_unknown_not_observed_empty(self):
        r = fixture()
        r["schema"] = "jualm.session-inventory.v1"
        r["generated"] = {}
        r["artifact_snapshot"].update(total_count=None, omitted_count=None, items=[])
        for text in [render_svg(r), render_html(r)]:
            self.assertIn("未找到可核實的 Session 登記資料", text)
            self.assertNotIn("此收據沒有登記產物", text)


    def test_preview_has_no_nonexistent_companion_promises(self):
        r = fixture()
        r["capacity"]["volumes"] = [{"volume_id": str(i), "free_delta_bytes": 0} for i in range(3)]
        text = render_svg(r, preview=True)
        self.assertIn("即時預覽 · 不另存圖片", text)
        self.assertIn("詳見原始收據", text)
        for name in ("index.html", "receipt.json", "HTML"):
            self.assertNotIn(name, text)

    def test_archive_default_and_explicit_false_are_equal(self):
        r = fixture()
        self.assertEqual(render_svg(r), render_svg(r, preview=False))
        self.assertIn("index.html", render_svg(r))
        with self.assertRaises(ValueError):
            render_svg(r, preview="yes")

if __name__ == "__main__":
    unittest.main()
