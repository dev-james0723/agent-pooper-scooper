"""Memory-only visual receipts; presentation and viewer lifetime remain unconfirmed."""
from __future__ import annotations

import base64
import binascii
import hashlib
import json
import math
import os
import selectors
import subprocess
import sys
import time
import xml.etree.ElementTree as ET

from .receipt_export import ExportError, _check_svg, _png_dimensions, _source_bytes
from .receipt_visual import render_svg

MAX_SVG_BYTES = 1024 * 1024
MAX_PNG_BYTES = 10 * 1024 * 1024
MAX_BRIDGE_BYTES = 4 * ((MAX_PNG_BYTES + 2) // 3) + 2
MAX_EDGE = 1440
PNG_TIMEOUT = 6.0
_OSASCRIPT = "/usr/bin/osascript"

# Static program: caller data enters only stdin, never source code or a path.
_JXA = r"""ObjC.import('AppKit'); ObjC.import('Foundation');
(function () {
  var input = $.NSFileHandle.fileHandleWithStandardInput.readDataToEndOfFile;
  if (Number(input.length) > 1048576) { throw new Error('input limit'); }
  var image = $.NSImage.alloc.initWithData(input);
  if (!image) { throw new Error('SVG decode failed'); }
  var sw = Number(image.size.width), sh = Number(image.size.height);
  if (!isFinite(sw) || !isFinite(sh) || sw < 1 || sh < 1 || sw > 4096 || sh > 4096) {
    throw new Error('dimension limit');
  }
  var scale = 1440 / Math.max(sw, sh);
  var width = Math.max(1, Math.round(sw * scale));
  var height = Math.max(1, Math.round(sh * scale));
  var bitmap = $.NSBitmapImageRep.alloc.initWithBitmapDataPlanesPixelsWidePixelsHighBitsPerSampleSamplesPerPixelHasAlphaIsPlanarColorSpaceNameBytesPerRowBitsPerPixel(
    null, width, height, 8, 4, true, false, $.NSDeviceRGBColorSpace, width * 4, 32);
  var context = $.NSGraphicsContext.graphicsContextWithBitmapImageRep(bitmap);
  if (!bitmap || !context) { throw new Error('bitmap unavailable'); }
  $.NSGraphicsContext.saveGraphicsState;
  $.NSGraphicsContext.setCurrentContext(context);
  var rect = $.NSMakeRect(0, 0, width, height);
  $.NSColor.clearColor.setFill;
  $.NSRectFillUsingOperation(rect, $.NSCompositingOperationCopy);
  image.drawInRectFromRectOperationFraction(rect, $.NSZeroRect, $.NSCompositingOperationSourceOver, 1.0);
  $.NSGraphicsContext.restoreGraphicsState;
  var png = bitmap.representationUsingTypeProperties($.NSBitmapImageFileTypePNG, $({}));
  if (!png || Number(png.length) > 10485760) { throw new Error('PNG limit'); }
  return png.base64EncodedStringWithOptions(0).js;
})()
"""


class PreviewError(ValueError):
    """Only fixed, non-sensitive error codes cross the public boundary."""


def _svg_dimensions(data: bytes) -> tuple[float, float]:
    if not data or len(data) > MAX_SVG_BYTES:
        raise PreviewError("preview_svg_size_limit")
    try:
        _check_svg(data)
        if b"<?" in data:
            raise ValueError("processing instruction")
        tree = ET.fromstring(data)
        allowed = {"svg", "title", "desc", "rect", "g", "text", "path"}
        if any(node.tag.rsplit("}", 1)[-1] not in allowed for node in tree.iter()):
            raise ValueError("unsupported SVG node")
        width, height = float(tree.attrib["width"]), float(tree.attrib["height"])
        box = tuple(float(x) for x in tree.attrib["viewBox"].split())
        if (not all(math.isfinite(x) and 1 <= x <= 4096 for x in (width, height))
                or box != (0.0, 0.0, width, height)):
            raise ValueError("unsupported SVG dimensions")
        return width, height
    except (ExportError, ValueError, TypeError, KeyError, ET.ParseError):
        raise PreviewError("unsafe_preview_svg") from None


def _run_bridge(svg: bytes) -> bytes:
    """Bound both directions of the pipes and reap the one noninteractive child."""
    selector = selectors.DefaultSelector()
    try:
        process = subprocess.Popen(
            [_OSASCRIPT, "-l", "JavaScript", "-e", _JXA],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            close_fds=True,
        )
    except OSError:
        selector.close()
        raise PreviewError("png_memory_renderer_unavailable") from None
    output = bytearray()
    offset = 0
    deadline = time.monotonic() + PNG_TIMEOUT
    try:
        for stream, event in ((process.stdin, selectors.EVENT_WRITE),
                              (process.stdout, selectors.EVENT_READ)):
            os.set_blocking(stream.fileno(), False)
            selector.register(stream, event)
        while selector.get_map():
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise PreviewError("png_render_timeout")
            events = selector.select(remaining)
            if not events:
                raise PreviewError("png_render_timeout")
            for key, _ in events:
                stream = key.fileobj
                try:
                    if stream is process.stdin:
                        offset += os.write(stream.fileno(), svg[offset:offset + 65536])
                        if offset == len(svg):
                            selector.unregister(stream)
                            stream.close()
                    else:
                        chunk = os.read(stream.fileno(), min(65536, MAX_BRIDGE_BYTES + 1 - len(output)))
                        if not chunk:
                            selector.unregister(stream)
                            stream.close()
                        else:
                            output.extend(chunk)
                            if len(output) > MAX_BRIDGE_BYTES:
                                raise PreviewError("png_output_size_limit")
                except BlockingIOError:
                    continue
        try:
            process.wait(timeout=max(0.001, deadline - time.monotonic()))
        except subprocess.TimeoutExpired:
            raise PreviewError("png_render_timeout") from None
        if process.returncode:
            raise PreviewError("png_render_failed")
        return bytes(output)
    except OSError:
        raise PreviewError("png_render_failed") from None
    finally:
        selector.close()
        if process.poll() is None:
            process.kill()
        process.wait(timeout=1)
        for stream in (process.stdin, process.stdout):
            if not stream.closed:
                stream.close()


def _render_png(svg: bytes, dimensions: tuple[float, float]) -> bytes:
    if sys.platform != "darwin":
        raise PreviewError("png_memory_renderer_unavailable")
    encoded = _run_bridge(svg).strip()
    if not encoded or len(encoded) > MAX_BRIDGE_BYTES:
        raise PreviewError("png_output_size_limit")
    try:
        data = base64.b64decode(encoded, validate=True)
        if len(data) > MAX_PNG_BYTES:
            raise PreviewError("png_output_size_limit")
        actual = _png_dimensions(data)
        scale = MAX_EDGE / max(dimensions)
        expected = tuple(max(1, math.floor(x * scale + 0.5)) for x in dimensions)
        if actual != expected:
            raise PreviewError("png_dimension_mismatch")
    except (binascii.Error, ValueError, ExportError) as exc:
        if isinstance(exc, PreviewError):
            raise
        raise PreviewError("invalid_preview_png") from None
    return data


def preview_visual_receipt(receipt: dict, *, format: str = "svg", theme: str = "light") -> dict:
    """Return one bounded inline image; never publish source JSON or image files."""
    result = {
        "schema": "jualm.visual-preview.v1", "status": "error",
        "retention": {"policy": "memory_only", "local_files_written": 0},
        "presentation": "not_confirmed",
    }
    if format not in ("svg", "png"):
        return dict(result, errors=["unsupported_preview_format"])
    if theme not in ("light", "dark"):
        return dict(result, errors=["invalid_preview_theme"])
    if isinstance(receipt, dict) and not isinstance(receipt.get("schema"), str):
        return dict(result, errors=["unsupported_receipt_schema"])
    try:
        raw = _source_bytes(receipt)
    except ExportError as exc:
        return dict(result, errors=[str(exc)])
    frozen = json.loads(raw)
    result.update(receipt_id=frozen["receipt_id"], source_sha256=hashlib.sha256(raw).hexdigest())
    try:
        svg = render_svg(frozen, theme=theme, preview=True).encode("utf-8")
        dimensions = _svg_dimensions(svg)
        data = svg if format == "svg" else _render_png(svg, dimensions)
    except PreviewError as exc:
        return dict(result, errors=[str(exc)])
    except Exception:
        return dict(result, errors=["preview_render_failed"])
    result.update(status="ready", image={
        "mime_type": "image/svg+xml" if format == "svg" else "image/png",
        "encoding": "base64", "data": base64.b64encode(data).decode("ascii"),
        "sha256": hashlib.sha256(data).hexdigest(), "bytes": len(data),
    })
    return result
