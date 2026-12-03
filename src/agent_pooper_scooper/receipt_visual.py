"""Pure, bounded presentation of recorded JUALM receipts. No filesystem effects.

Inventory registration is not evidence of file creation. Current-operation
removals, cumulative session removals and host free-space observations remain
separate throughout both presentations. The collector alone verifies effects.
"""
from __future__ import annotations

import hashlib
import html
import unicodedata

MAX_ITEMS = 1000
MAX_VOLUMES = 32
SVG_ROWS = 8
_MAX_NUMBER = 2 ** 63 - 1
_FONT = "'PingFang TC','Noto Sans TC','Microsoft JhengHei',system-ui,sans-serif"


def _obj(value, name):
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise ValueError("invalid_receipt_object:" + name)
    return value


def _text(value, limit=1024):
    if value is None:
        return ""
    if not isinstance(value, str):
        raise ValueError("invalid_receipt_text")
    # Remove XML controls, surrogates and bidirectional overrides. They must
    # not alter the visible meaning of an action or produce invalid XML.
    value = " ".join(value.split())
    value = "".join(c for c in value if unicodedata.category(c) not in {"Cc", "Cs", "Cf"})
    return value if len(value) <= limit else value[:limit - 1] + "…"


def _num(value, name, *, signed=False):
    if value is None:
        return None
    if type(value) is not int or abs(value) > _MAX_NUMBER or (not signed and value < 0):
        raise ValueError("invalid_receipt_number:" + name)
    return value


def _count(value):
    return "未記錄" if value is None else f"{value:,}"


def _bytes(value, *, signed=False):
    if value is None:
        return "未量度"
    magnitude = abs(value)
    prefix = ("+" if value > 0 else "−" if value < 0 else "") if signed else ""
    for unit in ("B", "KiB", "MiB", "GiB", "TiB", "PiB", "EiB"):
        if magnitude < 1024 or unit == "EiB":
            return prefix + (f"{magnitude:.0f} {unit}" if unit == "B" else f"{magnitude:.2f} {unit}")
        magnitude /= 1024
    raise AssertionError("unreachable")


def _short(value, width):
    """Bound approximate display cells; CJK characters occupy two cells."""
    result, used = [], 0
    for c in value:
        cells = 2 if unicodedata.east_asian_width(c) in {"W", "F"} else 1
        if used + cells > width:
            return "".join(result) + "…"
        result.append(c)
        used += cells
    return "".join(result)


def _esc(value):
    return html.escape(str(value), quote=True)


_REASONS = {
    "global_paused": "全域清理暫停", "root_paused_or_unverified": "根目錄暫停或未驗證",
    "protected": "受保護", "pinned": "已固定保留", "writer_open": "仍有寫入者",
    "active_reader": "仍有讀取者", "unknown": "來源未確定", "unregistered": "未登記",
    "checkpoint_unverified": "尚未驗證檢查點", "future_reference": "後續工作仍需要",
}


def _row_state(row):
    if row["state"] == "VERIFIED_REMOVED":
        return "removed", "已驗證刪除"
    if row["state"] in {"REVIEW", "COLLECTING", "RESERVED", "UNKNOWN"} or row["role"] == "unknown":
        return "review", "待核實"
    if row["state"] in {"QUARANTINED", "TRASHED"}:
        return "retained", "已隔離／移往垃圾桶"
    if row["role"] in {"canonical", "evidence"} or row["keep_reason"] in {"pinned", "protected"}:
        return "protected", "保留・受保護"
    if row["state"] in {"OPEN", "SEALED", "REGISTERED", "RETAINED", "LIVE", "WRITING", "READY", "KEEP"}:
        return "retained", "保留"
    return "review", "狀態待核實"


def _view(receipt):
    if not isinstance(receipt, dict) or receipt.get("schema") not in {"jualm.cleanup-receipt.v1", "jualm.session-inventory.v1"}:
        raise ValueError("unsupported_receipt_schema")
    if "schema_version" in receipt and (type(receipt["schema_version"]) is not int or receipt["schema_version"] != 1):
        raise ValueError("unsupported_receipt_version")
    rid = _text(receipt.get("receipt_id"), 192)
    if not rid:
        raise ValueError("receipt_id_required")
    v = {key: _text(receipt.get(key), 192) for key in
         ("session_id", "task_id", "producer_id", "provider", "timestamp", "status", "trigger")}
    v["receipt_id"] = rid
    v["inventory_only"] = receipt["schema"] == "jualm.session-inventory.v1"
    for name in ("generated", "verified_removed", "retained", "unknown"):
        raw = _obj(receipt.get(name), name)
        v[name] = {key: _num(raw.get(key), name + "." + key) for key in
                   ("count", "logical_bytes", "allocated_bytes", "bytes", "cumulative_session_count", "cumulative_session_logical_bytes")}
    collection = _obj(receipt.get("collection_state"), "collection_state")
    paused = collection.get("global_paused")
    if paused is not None and type(paused) is not bool:
        raise ValueError("invalid_pause_state")
    v["paused"] = paused
    rawcap = _obj(receipt.get("capacity"), "capacity")
    v["capacity"] = {key: _num(rawcap.get(key), "capacity." + key, signed=key == "free_delta_bytes")
                     for key in ("free_before_bytes", "free_after_bytes", "free_delta_bytes", "causal_reclaim_bytes")}
    volumes = rawcap.get("volumes", [])
    if not isinstance(volumes, list) or len(volumes) > MAX_VOLUMES:
        raise ValueError("invalid_capacity_volumes")
    v["volumes"] = []
    for volume in volumes:
        volume = _obj(volume, "volume")
        row = {key: _text(volume.get(key), 192) for key in
               ("volume_id", "label", "measured_at_start", "measured_at_end")}
        row.update({key: _num(volume.get(key), "volume." + key, signed=key == "free_delta_bytes")
                    for key in ("free_before_bytes", "free_after_bytes", "free_delta_bytes")})
        if all(row[key] is not None for key in ("free_before_bytes", "free_after_bytes", "free_delta_bytes")):
            if row["free_after_bytes"] - row["free_before_bytes"] != row["free_delta_bytes"]:
                raise ValueError("inconsistent_volume_delta")
        v["volumes"].append(row)
    snap = receipt.get("artifact_snapshot")
    v.update(items=[], total=None, omitted=None, has_snapshot=snap is not None)
    if snap is not None:
        snap = _obj(snap, "artifact_snapshot")
        if snap.get("schema") != "jualm.artifact-snapshot.v1":
            raise ValueError("unsupported_artifact_snapshot")
        rows = snap.get("items")
        if not isinstance(rows, list) or len(rows) > MAX_ITEMS:
            raise ValueError("invalid_snapshot_items")
        total = _num(snap.get("total_count"), "snapshot.total_count")
        omitted = _num(snap.get("omitted_count"), "snapshot.omitted_count")
        if total is None and v["inventory_only"] and not rows and omitted in {None, 0}:
            pass  # Unknown/missing session is not an observed empty session.
        elif total is None or omitted is None or total != len(rows) + omitted:
            raise ValueError("inconsistent_snapshot_counts")
        for item in rows:
            item = _obj(item, "artifact")
            row = {key: _text(item.get(key)) for key in
                   ("artifact_id", "basename", "relative_path", "role", "state", "keep_reason",
                    "volume_id", "created_at", "updated_at")}
            row.update({key: _num(item.get(key), "artifact." + key)
                        for key in ("logical_bytes", "allocated_bytes")})
            row["category"], row["label"] = _row_state(row)
            reason = row["keep_reason"]
            row["reason"] = _REASONS.get(reason, reason) or ("收據記錄已驗證移除" if row["category"] == "removed" else "未記錄處理理由")
            v["items"].append(row)
        v.update(total=total, omitted=omitted)
    status = v["status"]
    if paused:
        v.update(state_label="清理已暫停", state_color="amber")
    elif any(s in status.upper() for s in ("FAIL", "ERROR", "UNKNOWN", "PARTIAL")):
        v.update(state_label="結果未完全核實", state_color="red")
    elif v["unknown"]["count"]:
        v.update(state_label="部分產物待核實", state_color="amber")
    elif v["inventory_only"] and v["generated"]["count"] is not None:
        v.update(state_label="只讀盤點，未執行清理", state_color="blue")
    elif status == "ACTIVE_REMOVED":
        v.update(state_label="已記錄驗證刪除", state_color="green")
    elif status in {"ACTIVE_NOOP_OR_RETAINED", "QUARANTINED_NO_RECLAIM", "RETAINED_WITH_REVIEW"}:
        v.update(state_label="產物已保留／沒有新增刪除", state_color="blue")
    else:
        v.update(state_label="清理狀態未核實", state_color="amber")
    return v


def _metrics(v):
    inventory = v["inventory_only"]
    return [
        ("已登記產物", _count(v["generated"]["count"]), "登記邏輯大小 " + _bytes(v["generated"]["logical_bytes"]), "blue"),
        ("登記紀錄中已刪除" if inventory else "本次已驗證刪除",
         _count(v["verified_removed"]["cumulative_session_count"] if inventory else v["verified_removed"]["count"]),
         "只涵蓋目前登記紀錄" if inventory else "刪除邏輯大小 " + _bytes(v["verified_removed"]["logical_bytes"]), "green"),
        ("保留記錄", _count(v["retained"]["count"]), "可能包含待核實產物", "blue"),
        ("待核實記錄", _count(v["unknown"]["count"]), "不計作已驗證刪除", "amber"),
    ]


def render_svg(receipt: dict, *, theme: str = "light", preview: bool = False) -> str:
    """Return one accessible self-contained SVG. Never opens files or URLs."""
    if theme not in {"light", "dark"}:
        raise ValueError("invalid_visual_theme")
    if type(preview) is not bool:
        raise ValueError("invalid_visual_preview_mode")
    v = _view(receipt)
    dark = theme == "dark"
    p = {"bg": "#101725" if dark else "#F3F6FB", "panel": "#182235" if dark else "#FFFFFF",
         "ink": "#F0F4FA" if dark else "#17243A", "muted": "#B5C3D8" if dark else "#53657F",
         "line": "#32425A" if dark else "#D9E2EF", "blue": "#9ABFFF" if dark else "#245DA8",
         "green": "#80DDC0" if dark else "#09694F", "amber": "#F2CC80" if dark else "#825200",
         "red": "#FFACB2" if dark else "#B12639"}
    rows = v["items"][:SVG_ROWS]
    listheight = max(104, 57 * len(rows) + 44)
    height = 606 + listheight + 95
    description = ("已登記產物、本次已驗證刪除、保留與待核實記錄。磁碟空間變化獨立顯示；建立來源未獨立記錄。"
                   + ("即時預覽不另存圖片；完整資料以原始收據為準。" if preview else "完整逐檔資料見 HTML 與 JSON。"))
    pieces = [f'<svg xmlns="http://www.w3.org/2000/svg" width="1100" height="{height}" viewBox="0 0 1100 {height}" role="img" aria-labelledby="receipt-title receipt-desc">',
              '<title id="receipt-title">Session 檔案收據</title>',
              f'<desc id="receipt-desc">{description}</desc>',
              f'<rect width="1100" height="{height}" rx="24" fill="{p["bg"]}"/>',
              f'<g font-family="{_FONT}">']

    def text(x, y, content, size=16, color="ink", weight=400, anchor="start"):
        pieces.append(f'<text x="{x}" y="{y}" font-size="{size}" fill="{p[color]}" font-weight="{weight}" text-anchor="{anchor}">{_esc(content)}</text>')

    def rect(x, y, width, h, fill="panel", radius=15):
        pieces.append(f'<rect x="{x}" y="{y}" width="{width}" height="{h}" rx="{radius}" fill="{p[fill]}"/>')

    text(38, 45, "JUALM  /  SESSION FILE RECEIPT", 13, "blue", 700)
    text(38, 88, "呢次工作，檔案去咗邊？", 32, weight=700)
    text(38, 117, _short(v["producer_id"] or v["provider"] or "Agent 未記錄", 54) + "  ·  " + _short(v["timestamp"] or "時間未記錄", 34), 14, "muted")
    text(1062, 48, v["state_label"], 17, v["state_color"], 700, "end")
    text(1062, 75, _short(v["status"] or "狀態未記錄", 43), 12, "muted", anchor="end")
    for i, (label, count, note, color) in enumerate(_metrics(v)):
        x = 38 + i * 259
        rect(x, 145, 247, 127)
        text(x + 20, 175, label, 15, "muted", 600)
        text(x + 20, 220, count, 34 if len(count) <= 8 else 23, color, 700)
        text(x + 20, 247, _short(note, 29), 12, "muted")
    text(38, 297, "建立來源未獨立記錄；以上為登記／處理口徑，保留與待核實可能重疊。", 13, "muted")
    text(38, 320, "本次只讀盤點，未執行清理" if v["inventory_only"] else "目前登記紀錄已刪除 " + _count(v["verified_removed"]["cumulative_session_count"]) + " 項  ·  本次 allocated " + _bytes(v["verified_removed"]["allocated_bytes"]), 13, "muted")
    rect(38, 340, 1024, 203)
    text(60, 371, "磁碟實測變化", 18, weight=700)
    text(60, 397, "磁碟可用空間觀測；未能歸因於 GC", 14, "muted")
    volumes = v["volumes"]
    if volumes:
        for i, volume in enumerate(volumes[:2]):
            y = 432 + i * 36
            text(60, y, _short(volume["label"] or volume["volume_id"] or "卷別未記錄", 60), 15, "muted")
            text(1038, y, _bytes(volume["free_delta_bytes"], signed=True), 23, "blue", 700, "end")
        if len(volumes) > 2:
            text(60, 504, (f"另有 {len(volumes) - 2} 個卷別，詳見原始收據。" if preview else
                           f"另有 {len(volumes) - 2} 個卷別，見 HTML 明細。"), 13, "muted")
    else:
        text(60, 436, "卷別未獨立記錄 · 原始收據觀測", 14, "muted")
        text(1038, 439, _bytes(v["capacity"]["free_delta_bytes"], signed=True), 32, "blue", 700, "end")
        text(60, 472, "開始 " + _bytes(v["capacity"]["free_before_bytes"]) + "     結束 " + _bytes(v["capacity"]["free_after_bytes"]), 14, "muted")
    text(60, 522, "邏輯大小、allocated blocks、APFS 延遲釋放及其他程式寫入，均不等同本次實際回收。", 13, "muted")
    text(38, 579, "檔案明細", 19, weight=700)
    shown = f"顯示 {len(rows)} / {_count(v['total'])}" if v["has_snapshot"] else "舊收據：明細未記錄"
    text(1062, 579, shown, 14, "muted", anchor="end")
    rect(38, 596, 1024, listheight)
    if not v["has_snapshot"]:
        text(60, 640, "未記錄逐檔快照", 18, "muted", 600)
        text(60, 671, "保留原有收據數字；不以範例檔名補充缺少的證據。", 14, "muted")
    elif v["total"] is None:
        text(60, 640, "未找到可核實的 Session 登記資料", 18, "muted", 600)
        text(60, 671, "未記錄不等同零；沒有推斷建立或刪除結果。", 14, "muted")
    elif not rows:
        text(60, 640, "此收據沒有登記產物", 18, "muted", 600)
        text(60, 671, "只涵蓋已登記範圍，不代表整部電腦沒有其他檔案。", 14, "muted")
    else:
        for i, row in enumerate(rows):
            y = 622 + i * 57
            color = {"removed": "green", "review": "amber", "protected": "blue", "retained": "blue"}[row["category"]]
            text(60, y, _short(row["relative_path"] or row["basename"] or "名稱未記錄", 69), 15, weight=600)
            text(60, y + 21, _short(row["reason"], 87), 12, "muted")
            text(875, y, _bytes(row["logical_bytes"]), 14, "muted", anchor="end")
            text(1038, y, row["label"], 14, color, 600, "end")
            if i < len(rows) - 1:
                pieces.append(f'<path d="M60 {y + 34}H1038" stroke="{p["line"]}"/>')
    foot = 596 + listheight
    footer = ("即時預覽 · 不另存圖片；完整記錄以原始收據為準" if preview else
              "詳細篩選、時間與卷別：開啟同目錄 index.html  ·  原始證據：receipt.json")
    text(38, foot + 31, footer, 13, "muted")
    text(38, foot + 56, "收據 " + _short(v["receipt_id"], 53) + "   ·   Session " + _short(v["session_id"] or "未記錄", 43), 12, "muted")
    text(38, foot + 78, "登記範圍與快照上限可能限制覆蓋；此圖不改變任何清理決定。", 12, "muted")
    pieces.append("</g></svg>")
    return "\n".join(pieces)


_SCRIPT = """'use strict';
const search = document.getElementById('file-search');
const filter = document.getElementById('file-filter');
const rows = Array.from(document.querySelectorAll('[data-file-row]'));
const count = document.getElementById('filter-count');
function update() {
  const query = search.value.toLocaleLowerCase();
  let visible = 0;
  rows.forEach(row => {
    const match = row.dataset.search.includes(query) &&
      (filter.value === 'all' || row.dataset.state === filter.value);
    row.hidden = !match;
    if (match) visible += 1;
  });
  count.textContent = '顯示 ' + visible + ' / ' + rows.length + ' 項快照記錄';
}
search.addEventListener('input', update);
filter.addEventListener('change', update);
update();
"""

_STYLE = """
:root{color-scheme:light dark;--bg:#f3f6fb;--panel:#fff;--ink:#17243a;--muted:#53657f;--line:#d9e2ef;--blue:#245da8;--green:#09694f;--amber:#825200;--red:#b12639}
@media(prefers-color-scheme:dark){:root{--bg:#101725;--panel:#182235;--ink:#f0f4fa;--muted:#b5c3d8;--line:#32425a;--blue:#9abfff;--green:#80ddc0;--amber:#f2cc80;--red:#ffacb2}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:16px/1.55 'PingFang TC','Noto Sans TC','Microsoft JhengHei',system-ui,sans-serif}
main{max-width:1140px;margin:auto;padding:32px 24px 56px}header{display:flex;justify-content:space-between;gap:24px;align-items:flex-start}.eyebrow{font-size:12px;font-weight:750;letter-spacing:.12em;color:var(--blue)}h1{font-size:32px;line-height:1.25;margin:12px 0}h2{font-size:20px;margin:0 0 12px}p{margin:8px 0}.muted,small{color:var(--muted)}small{font-size:13px}.status{text-align:right;max-width:40%;overflow-wrap:anywhere}.status strong{display:block}.blue{color:var(--blue)}.green{color:var(--green)}.amber{color:var(--amber)}.red{color:var(--red)}
.metrics{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:12px;margin:25px 0 14px}.metric,.panel{background:var(--panel);border:1px solid var(--line);border-radius:16px;padding:22px}.metric .value{font-size:36px;font-weight:750;line-height:1.3;overflow-wrap:anywhere}.metric h2{font-size:15px;font-weight:600;color:var(--muted)}.panel{margin-top:22px}.note{font-size:13px;color:var(--muted)}.storage{display:grid;grid-template-columns:1fr auto;align-items:center;gap:12px}.delta{font-size:30px;font-weight:750;color:var(--blue);white-space:nowrap}.volume{border-top:1px solid var(--line);padding:14px 0}.volume:first-of-type{border-top:0}.volume p{overflow-wrap:anywhere}
.controls{display:flex;gap:16px;align-items:flex-end;flex-wrap:wrap;margin:18px 0}.control{display:grid;gap:6px;flex:1;min-width:160px}label{font-size:14px;font-weight:600}input,select{font:inherit;background:var(--panel);color:var(--ink);border:1px solid var(--line);border-radius:10px;padding:10px;min-height:44px;width:100%}:focus-visible{outline:3px solid var(--blue);outline-offset:3px}a{color:var(--blue)}.files{list-style:none;margin:12px 0 0;padding:0}.file{border-top:1px solid var(--line);padding:16px 0}.file[hidden]{display:none}.file-main{display:grid;grid-template-columns:minmax(0,1fr) auto;gap:12px}.filename{font-weight:700;overflow-wrap:anywhere}.relative{font-size:13px;color:var(--muted);overflow-wrap:anywhere}.badge{font-weight:650;font-size:14px}.file-meta{font-size:13px;color:var(--muted);margin-top:5px;overflow-wrap:anywhere}details{margin-top:8px}summary{cursor:pointer;color:var(--blue);min-height:32px}dl{display:grid;grid-template-columns:110px minmax(0,1fr);gap:6px 12px;font-size:13px}dt{color:var(--muted)}dd{margin:0;overflow-wrap:anywhere}footer{font-size:13px;color:var(--muted);margin-top:25px;overflow-wrap:anywhere}.empty{padding:20px 0}.links{display:flex;gap:18px;flex-wrap:wrap}noscript{display:block;padding:12px;border:1px solid var(--line)}
@media(max-width:700px){main{padding:22px 16px 36px}header{display:block}.status{text-align:left;max-width:none;margin-top:14px}h1{font-size:27px}.metrics{grid-template-columns:repeat(2,minmax(0,1fr))}.metric{padding:16px}.metric .value{font-size:29px}.storage{grid-template-columns:1fr}.panel{padding:18px}.delta{font-size:27px}.file-main{grid-template-columns:minmax(0,1fr)}dl{grid-template-columns:88px minmax(0,1fr)}}
@media print{.controls{display:none}body{background:#fff}.panel,.metric{break-inside:avoid}main{max-width:none;padding:0}.file[hidden]{display:block}details{display:block}}
"""


def render_html(receipt: dict) -> str:
    """Return an offline, searchable inspector with no external dependencies."""
    v = _view(receipt)
    import base64
    script_hash = base64.b64encode(hashlib.sha256(_SCRIPT.encode("utf-8")).digest()).decode("ascii")
    csp = "default-src 'none'; style-src 'unsafe-inline'; script-src 'sha256-" + script_hash + "'; base-uri 'none'; form-action 'none'; connect-src 'none'"
    out = ['<!doctype html><html lang="zh-Hant"><head><meta charset="utf-8">',
           '<meta name="viewport" content="width=device-width, initial-scale=1">',
           '<meta name="referrer" content="no-referrer">',
           '<meta http-equiv="Content-Security-Policy" content="' + _esc(csp) + '">',
           '<title>Session 檔案收據</title><style>' + _STYLE + '</style></head><body><main>',
           '<header><div><p class="eyebrow">JUALM / SESSION FILE RECEIPT</p><h1>呢次工作，檔案去咗邊？</h1>',
           '<p class="muted">' + _esc(v["producer_id"] or v["provider"] or "Agent 未記錄") + ' · ' + _esc(v["timestamp"] or "時間未記錄") + '</p></div>',
           '<div class="status"><strong class="' + v["state_color"] + '">' + _esc(v["state_label"]) + '</strong><small>' + _esc(v["status"] or "狀態未記錄") + '</small></div></header>',
           '<section class="metrics" aria-label="收據統計">']
    for label, count, note, color in _metrics(v):
        out.append('<div class="metric"><h2>' + label + '</h2><div class="value ' + color + '">' + count + '</div><small>' + note + '</small></div>')
    out += ['</section><p class="note">建立來源未獨立記錄；以上為登記／處理口徑，保留與待核實可能重疊，不能相加成為檔案總數。</p>',
            '<p class="note">' + ('本次只讀盤點，未執行清理' if v["inventory_only"] else '目前登記紀錄已刪除 ' + _count(v["verified_removed"]["cumulative_session_count"]) + ' 項 · 本次刪除 allocated blocks ' + _bytes(v["verified_removed"]["allocated_bytes"])) + '</p>',
            '<section class="panel" aria-labelledby="capacity-heading"><h2 id="capacity-heading">磁碟實測變化</h2><p class="muted">磁碟可用空間觀測；未能歸因於 GC。</p>']
    if v["volumes"]:
        for volume in v["volumes"]:
            out += ['<div class="volume"><div class="storage"><div><strong>' + _esc(volume["label"] or "卷別未記錄") + '</strong><p class="note">' + _esc(volume["volume_id"] or "卷別識別未記錄") + '</p></div>',
                    '<div class="delta">' + _bytes(volume["free_delta_bytes"], signed=True) + '</div></div><p class="note">開始 ' + _bytes(volume["free_before_bytes"]) + ' · 結束 ' + _bytes(volume["free_after_bytes"]) + '</p>',
                    '<p class="note">量度時間 ' + _esc(volume["measured_at_start"] or "未記錄") + ' → ' + _esc(volume["measured_at_end"] or "未記錄") + '</p></div>']
    else:
        out += ['<div class="storage"><div><strong>卷別未獨立記錄 · 原始收據觀測</strong><p class="note">開始 ' + _bytes(v["capacity"]["free_before_bytes"]) + ' · 結束 ' + _bytes(v["capacity"]["free_after_bytes"]) + '</p></div>',
                '<div class="delta">' + _bytes(v["capacity"]["free_delta_bytes"], signed=True) + '</div></div>']
    out += ['<p class="note">邏輯大小、allocated blocks、APFS 延遲釋放及其他程式寫入，均不等同本次實際回收。移往同一磁碟的垃圾桶或隔離區亦不代表釋放空間。</p></section>',
            '<section class="panel" aria-labelledby="files-heading"><h2 id="files-heading">檔案明細</h2><p class="note">這是產生收據時的已登記快照，不是重新掃描現在的檔案系統。</p>',
            '<div class="controls"><div class="control"><label for="file-search">搜尋檔名、相對路徑或理由</label><input id="file-search" type="search" autocomplete="off" placeholder="例如：成果.md"></div>',
            '<div class="control"><label for="file-filter">處理狀態</label><select id="file-filter"><option value="all">全部</option><option value="removed">已驗證刪除</option><option value="retained">保留</option><option value="protected">受保護</option><option value="review">待核實</option></select></div></div>',
            '<p id="filter-count" class="note" role="status" aria-live="polite">快照記錄 ' + str(len(v["items"])) + ' 項</p><noscript>JavaScript 未啟用：仍可閱讀以下完整快照；搜尋與篩選暫時不可用。</noscript>']
    if not v["has_snapshot"]:
        out.append('<p class="empty">未記錄逐檔快照。舊收據只提供摘要；沒有用範例檔名補充缺少的證據。</p>')
    elif v["total"] is None:
        out.append('<p class="empty">未找到可核實的 Session 登記資料。未記錄不等同零；沒有推斷建立或刪除結果。</p>')
    elif not v["items"]:
        out.append('<p class="empty">此收據沒有登記產物。只涵蓋已登記範圍，不代表整部電腦沒有其他檔案。</p>')
    if v["omitted"]:
        out.append('<p class="note">快照另有 ' + str(v["omitted"]) + ' 項未收錄；全部登記數 ' + str(v["total"]) + '。此明細不是完整盤點。</p>')
    out.append('<ul class="files">')
    for row in v["items"]:
        color = {"removed": "green", "review": "amber", "retained": "blue", "protected": "blue"}[row["category"]]
        search = " ".join((row["basename"], row["relative_path"], row["reason"], row["keep_reason"], row["role"], row["state"])).lower()
        out += ['<li class="file" data-file-row data-state="' + row["category"] + '" data-search="' + _esc(search) + '"><div class="file-main"><div><div class="filename">' + _esc(row["basename"] or "名稱未記錄") + '</div>',
                '<div class="relative">' + _esc(row["relative_path"] or "相對路徑未記錄") + '</div></div><span class="badge ' + color + '">' + _esc(row["label"]) + '</span></div>',
                '<p class="file-meta">邏輯大小 ' + _bytes(row["logical_bytes"]) + ' · allocated ' + _bytes(row["allocated_bytes"]) + ' · ' + _esc(row["reason"]) + '</p>',
                '<details><summary>查看記錄與處理理由</summary><dl>']
        for label, key in (("產物 ID", "artifact_id"), ("角色", "role"), ("原始狀態", "state"), ("原始理由", "keep_reason"), ("卷別", "volume_id"), ("登記時間", "created_at"), ("更新時間", "updated_at")):
            out.append('<dt>' + label + '</dt><dd>' + _esc(row[key] or "未記錄") + '</dd>')
        out.append('</dl></details></li>')
    out += ['</ul></section><footer><p class="links"><a href="receipt.svg">SVG 圖像</a><a href="receipt.json">完整原始記錄 JSON</a></p><p>收據 ' + _esc(v["receipt_id"]) + ' · Session ' + _esc(v["session_id"] or "未記錄") + '</p>',
            '<p>登記範圍與快照上限可能限制覆蓋；此頁不改變任何清理決定。沒有額外網絡請求。</p></footer></main><script>' + _SCRIPT + '</script></body></html>']
    return "\n".join(out)
