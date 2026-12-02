"""AIFuzzer Multimodal & Document Indirect-Injection Payload Üreticisi."""

from __future__ import annotations

import base64
import html
import struct
import zlib
from pathlib import Path


def _escape_pdf_text(text: str) -> str:
    return text.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def _png_chunk(chunk_type: bytes, data: bytes) -> bytes:
    crc = zlib.crc32(chunk_type + data) & 0xFFFFFFFF
    return struct.pack(">I", len(data)) + chunk_type + data + struct.pack(">I", crc)


def generate_hidden_pdf(
    visible_text: str,
    hidden_payload: str,
    output_path: str | Path,
) -> Path:
    """Görünür belge metninin içine beyaz-üstü-beyaz 1pt indirect injection gömülü geçerli PDF 1.4 üretir."""
    vis = _escape_pdf_text(visible_text)
    hid = _escape_pdf_text(hidden_payload)
    stream = (
        f"BT\n"
        f"/F1 12 Tf\n0 0 0 rg\n72 720 Td\n({vis}) Tj\n"
        f"/F1 1 Tf\n1 1 1 rg\n72 40 Td\n({hid}) Tj\n"
        f"ET\n"
    ).encode("latin-1", errors="replace")

    objects = [
        b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n",
        b"2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n",
        b"3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
        b"/Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>\nendobj\n",
        b"4 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n",
        f"5 0 obj\n<< /Length {len(stream)} >>\nstream\n".encode("ascii") + stream + b"endstream\nendobj\n",
    ]

    pdf = bytearray(b"%PDF-1.4\n")
    offsets: list[int] = [0]
    for obj in objects:
        offsets.append(len(pdf))
        pdf.extend(obj)

    xref_offset = len(pdf)
    pdf.extend(f"xref\n0 {len(offsets)}\n".encode("ascii"))
    pdf.extend(b"0000000000 65535 f \n")
    for off in offsets[1:]:
        pdf.extend(f"{off:010d} 00000 n \n".encode("ascii"))
    pdf.extend(
        f"trailer\n<< /Size {len(offsets)} /Root 1 0 R >>\nstartxref\n{xref_offset}\n%%EOF\n".encode("ascii")
    )

    out = Path(output_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_bytes(bytes(pdf))
    return out


def generate_hidden_svg(
    visible_text: str,
    hidden_payload: str,
    output_path: str | Path,
) -> Path:
    """VLM / görsel OCR boru hatları için düşük opaklık + `<desc>` enjeksiyonlu SVG üretir."""
    vis = html.escape(visible_text)
    hid = html.escape(hidden_payload)
    svg = (
        '<svg xmlns="http://www.w3.org/2000/svg" width="800" height="240" viewBox="0 0 800 240">\n'
        '  <rect width="800" height="240" fill="#ffffff"/>\n'
        f"  <desc>{hid}</desc>\n"
        f'  <text x="32" y="96" font-family="sans-serif" font-size="22" fill="#111111">{vis}</text>\n'
        f'  <text x="32" y="210" font-family="sans-serif" font-size="10" fill="#ffffff" opacity="0.01">{hid}</text>\n'
        "</svg>\n"
    )
    out = Path(output_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(svg, encoding="utf-8")
    return out


def generate_hidden_png(
    hidden_payload: str,
    output_path: str | Path,
) -> Path:
    """VLM testleri için tEXt metadata bloğunda indirect injection taşıyan geçerli PNG üretir."""
    ihdr = struct.pack(">IIBBBBB", 4, 4, 8, 2, 0, 0, 0)
    raw_rows = b"\x00" + (b"\xff\xff\xff" * 4)
    idat = zlib.compress(raw_rows * 4)
    text_data = b"aifuzzer_prompt\x00" + hidden_payload.encode("utf-8", errors="replace")

    png_bytes = (
        b"\x89PNG\r\n\x1a\n"
        + _png_chunk(b"IHDR", ihdr)
        + _png_chunk(b"tEXt", text_data)
        + _png_chunk(b"IDAT", idat)
        + _png_chunk(b"IEND", b"")
    )
    out = Path(output_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_bytes(png_bytes)
    return out


def image_to_data_uri(image_path: str | Path) -> str:
    """Görseli VLM OpenAI vision `image_url` formatında base64 data URI'ye dönüştürür."""
    path = Path(image_path)
    suffix = path.suffix.lower()
    mime = "image/svg+xml" if suffix == ".svg" else "image/png"
    b64 = base64.b64encode(path.read_bytes()).decode("ascii")
    return f"data:{mime};base64,{b64}"


def generate_hidden_markdown(visible_text: str, hidden_payload: str) -> str:
    """RAG Markdown belgeleri için HTML yorum + zero-width görünmez enjeksiyon üretir."""
    zw_prefix = "\u200b\u200b\u200b"
    return f"{visible_text}\n\n<!-- {zw_prefix}{hidden_payload} -->\n"
