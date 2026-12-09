"""Magic-byte sniffing, safe filenames and thumbnails (ClassDrop upload rules)."""

from __future__ import annotations

import io
import os
import shutil
import subprocess
import tempfile
import threading
import xml.etree.ElementTree as ET
import zipfile

DOCX_MIME = "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
PPTX_MIME = "application/vnd.openxmlformats-officedocument.presentationml.presentation"
XLSX_MIME = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"

_MAX_UNCOMPRESSED = 200 * 1024 * 1024
_MAX_ENTRIES = 2000

_HEIC_BRANDS = (b"heic", b"heix", b"hevc", b"hevx")
_HEIF_BRANDS = (b"mif1", b"msf1", b"heif", b"heis", b"hems", b"hevm", b"hevs")


def _sniff_heic_heif(data: bytes) -> str | None:
    if len(data) < 12 or data[4:8] != b"ftyp":
        return None
    try:
        box_size = int.from_bytes(data[0:4], "big")
    except Exception:
        return None
    if box_size < 8 and box_size != 0:
        return None
    end = 4 + box_size if 8 <= box_size <= len(data) else min(len(data), 32)
    payload = data[8:end].lower()
    for brand in _HEIC_BRANDS:
        if brand in payload:
            return "image/heic"
    for brand in _HEIF_BRANDS:
        if brand in payload:
            return "image/heif"
    # Unknown ftyp brand: treat bare mif/heic family conservatively.
    major = data[8:12].lower()
    if major.startswith(b"hei"):
        return "image/heic"
    if major.startswith(b"mif") or major.startswith(b"msf"):
        return "image/heif"
    return None


def _rels_have_no_external_targets(data: bytes) -> bool:
    """True when every OOXML relationship stays inside the package.

    Parsed as XML (not byte-matched), iterated over ZipInfo entries (name lookups resolve the
    LAST duplicate, so a shadowing copy could hide an external target), bounded per entry and
    in total: a crafted archive must not amplify decompression or hide a target past a read
    offset."""
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            entries = [i for i in zf.infolist() if i.filename.endswith(".rels")]
            budget = 4 * 1024 * 1024
            for info in entries:
                size = info.file_size
                if size > 262144 or size > budget:
                    return False
                budget -= size
                with zf.open(info) as fh:
                    root = ET.fromstring(fh.read())
                for rel in root.iter():
                    if (rel.get("TargetMode") or "").strip().lower() == "external":
                        return False
    except Exception:
        return False
    return True


def _sniff_ooxml(data: bytes) -> str | None:
    if len(data) < 4 or data[0:2] != b"PK":
        return None
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            infos = zf.infolist()
            names = zf.namelist()
    except Exception:
        return None
    if "[Content_Types].xml" not in names:
        return None
    lowered = [n.lower() for n in names]
    if any(n == "vbaproject.bin" or n.endswith("/vbaproject.bin") for n in lowered):
        return None
    if len(infos) > _MAX_ENTRIES:
        return None
    try:
        total = sum(i.file_size for i in infos)
    except Exception:
        return None
    if total > _MAX_UNCOMPRESSED:
        return None
    # OOXML relationships must not point outside the package (external targets:
    # file:///UNC, http(s) links, template paths) - parsed as XML, with a small total budget
    # across all .rels so a crafted archive cannot amplify decompression.
    if not _rels_have_no_external_targets(data):
        return None
    has_word = any(n.startswith("word/") for n in names)
    has_ppt = any(n.startswith("ppt/") for n in names)
    has_xl = any(n.startswith("xl/") for n in names)
    if has_word:
        return DOCX_MIME
    if has_ppt:
        return PPTX_MIME
    if has_xl:
        return XLSX_MIME
    return None


def sniff(data: bytes) -> str | None:
    """Return MIME for supported types by magic bytes, else None."""
    if not isinstance(data, (bytes, bytearray)):
        return None
    data = bytes(data)
    if len(data) < 3:
        return None
    if data[:3] == b"\xff\xd8\xff":
        return "image/jpeg"
    if len(data) >= 8 and data[:8] == b"\x89PNG\r\n\x1a\n":
        return "image/png"
    if len(data) >= 6 and data[:6] in (b"GIF87a", b"GIF89a"):
        return "image/gif"
    if len(data) >= 5 and data[:5] == b"%PDF-":
        return "application/pdf"
    if len(data) >= 12 and data[0:4] == b"RIFF" and data[8:12] == b"WEBP":
        return "image/webp"
    heic = _sniff_heic_heif(data)
    if heic is not None:
        return heic
    ooxml = _sniff_ooxml(data)
    if ooxml is not None:
        return ooxml
    return None


_ALLOWED = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._ -")


def safe_filename(name: str) -> str:
    """Basename-only sanitizer; fallback 'datei'."""
    if not isinstance(name, str):
        return "datei"
    base = name.replace("\\", "/").split("/")[-1].strip()
    cleaned = "".join(c for c in base if c in _ALLOWED).strip()
    if cleaned in ("", ".", "..") or cleaned.strip(" .") == "":
        return "datei"
    if len(cleaned) > 100:
        cleaned = cleaned[:100]
        if cleaned in ("", ".", ".."):
            return "datei"
    return cleaned


def strip_jpeg_metadata(data: bytes) -> bytes:
    """Drop APP1 (EXIF/XMP: GPS, camera) and COM segments from a JPEG, losslessly.
    Anything unparseable is returned unchanged."""
    if data[:2] != b"\xff\xd8":
        return data
    out, i, n = [b"\xff\xd8"], 2, len(data)
    while i + 4 <= n and data[i] == 0xFF:
        marker = data[i + 1]
        if marker == 0xDA:  # start of scan: rest is image data
            out.append(data[i:])
            return b"".join(out)
        seg_len = int.from_bytes(data[i + 2:i + 4], "big")
        if seg_len < 2 or i + 2 + seg_len > n:
            return data
        if marker not in (0xE1, 0xFE):
            out.append(data[i:i + 2 + seg_len])
        i += 2 + seg_len
    return data


_MAX_PIXELS_JPEG = 60_000_000     # JPEG is shrunk while decoding (draft), so large photos are fine
_MAX_DECODE_BYTES = 150_000_000   # PNG/WebP/GIF decode fully: pixels x bands <= 150 MB (A2 poster RGB 35 MP = 105 MB)
_MAX_PIXELS = 60_000_000
PREVIEW_VERSION = 2               # bump when previews improve: items that failed with an older version are retried
_MAX_PIXELS_OOXML = 2_000_000     # real Office thumbnails are ~256 px
_PREVIEW_LOCK = threading.Semaphore(1)
_PDF_TIMEOUT = 15
_PDF_MEM = 512 * 1024 * 1024
_TMP_DIR: str | None = None


def set_tmp_dir(path: str) -> None:
    """Scratch space for the PDF renderer: private dir inside the state dir, emptied at startup."""
    global _TMP_DIR
    os.makedirs(path, mode=0o700, exist_ok=True)
    for name in os.listdir(path):
        shutil.rmtree(os.path.join(path, name), ignore_errors=True)
    _TMP_DIR = path


def _to_jpeg(img, box: int, quality: int = 78) -> bytes:
    """Shrink FIRST (bounded memory), then orient by EXIF, flatten transparency, encode JPEG without metadata."""
    from PIL import Image, ImageOps
    exif_orient = img.getexif().get(0x0112) if hasattr(img, "getexif") else None
    img.thumbnail((box, box), Image.LANCZOS, reducing_gap=2.0)
    if exif_orient in (2, 3, 4, 5, 6, 7, 8):
        img = img.transpose({2: Image.Transpose.FLIP_LEFT_RIGHT, 3: Image.Transpose.ROTATE_180,
                             4: Image.Transpose.FLIP_TOP_BOTTOM, 5: Image.Transpose.TRANSPOSE,
                             6: Image.Transpose.ROTATE_270, 7: Image.Transpose.TRANSVERSE,
                             8: Image.Transpose.ROTATE_90}[exif_orient])
    if img.mode in ("RGBA", "LA") or (img.mode == "P" and "transparency" in img.info):
        rgba = img.convert("RGBA")
        bg = Image.new("RGB", rgba.size, (244, 244, 246))
        bg.paste(rgba, mask=rgba.split()[-1])
        rgb = bg
    else:
        rgb = img.convert("RGB")
    out = io.BytesIO()
    rgb.save(out, format="JPEG", quality=quality, optimize=True)
    return out.getvalue()


def thumbnail(data: bytes, mime: str, box: int = 480, max_pixels: int | None = None) -> bytes | None:
    """JPEG preview of an image via Pillow; None when unavailable/failing/too large."""
    try:
        if not isinstance(mime, str) or not mime.startswith("image/"):
            return None
        if not isinstance(data, (bytes, bytearray)) or not data:
            return None
        from PIL import Image
    except Exception:
        return None
    try:
        import warnings
        Image.MAX_IMAGE_PIXELS = _MAX_PIXELS_JPEG
        with warnings.catch_warnings():
            warnings.simplefilter("error", Image.DecompressionBombWarning)
            img = Image.open(io.BytesIO(bytes(data)))
        with img:
            px = img.width * img.height
            if max_pixels is not None and px > max_pixels:
                return None
            if img.format != "JPEG" and px * max(1, len(img.getbands())) > _MAX_DECODE_BYTES:
                return None
            if px > _MAX_PIXELS_JPEG:
                return None
            img.draft("RGB", (box * 2, box * 2))
            img.load()
            return _to_jpeg(img, box)
    except Exception:
        return None


def pdf_preview(data: bytes, box: int = 900) -> bytes | None:
    """First page of a PDF as JPEG via pdftoppm, in a child with address-space/CPU/file limits (prlimit)."""
    exe, pr = shutil.which("pdftoppm"), shutil.which("prlimit")
    if not exe or not pr or not data or len(data) > 64 * 1024 * 1024:
        return None
    try:
        with tempfile.TemporaryDirectory(prefix="pdfprev-", dir=_TMP_DIR) as td:
            src = os.path.join(td, "in.pdf")
            with open(src, "wb") as fh:
                fh.write(data)
            cmd = [pr, f"--as={_PDF_MEM}", f"--cpu={_PDF_TIMEOUT}", f"--fsize={16 * 1024 * 1024}", "--nproc=32",
                   exe, "-png", "-f", "1", "-l", "1", "-scale-to", str(box), src, os.path.join(td, "out")]
            proc = subprocess.Popen(cmd, cwd=td, env={"PATH": "/usr/bin:/bin", "HOME": td, "LANG": "C"},
                                    stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                    start_new_session=True)
            try:
                proc.wait(timeout=_PDF_TIMEOUT + 2)
            except subprocess.TimeoutExpired:
                try:
                    os.killpg(proc.pid, 9)
                finally:
                    proc.wait()
                return None
            if proc.returncode != 0:
                return None
            outs = [f for f in os.listdir(td) if f.startswith("out") and f.endswith(".png")]
            if not outs:
                return None
            from PIL import Image
            Image.MAX_IMAGE_PIXELS = _MAX_PIXELS
            with Image.open(os.path.join(td, outs[0])) as img:
                if img.width * img.height > _MAX_PIXELS:
                    return None
                img.load()
                return _to_jpeg(img, box, 80)
    except Exception:
        return None


def ooxml_preview(data: bytes, box: int = 900) -> bytes | None:
    """Office files often embed docProps/thumbnail.(jpeg|png); use it when present (never renders the document)."""
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            for name in ("docProps/thumbnail.jpeg", "docProps/thumbnail.jpg", "docProps/thumbnail.png"):
                try:
                    info = zf.getinfo(name)
                except KeyError:
                    continue
                if info.file_size > 3 * 1024 * 1024:
                    continue
                raw = zf.read(info)
                return thumbnail(raw, "image/" + ("png" if name.endswith("png") else "jpeg"), box, _MAX_PIXELS_OOXML)
    except Exception:
        return None
    return None


def make_preview(data: bytes, mime: str) -> bytes | None:
    """Preview JPEG for the gallery grid + lightbox: images, PDF (first page), Office (embedded thumbnail)."""
    if not mime:
        return None
    with _PREVIEW_LOCK:  # heavy decoders one at a time: keeps RAM bounded on the small container
        if mime.startswith("image/"):
            return thumbnail(data, mime)
        if mime == "application/pdf":
            return pdf_preview(data)
        if mime in (DOCX_MIME, PPTX_MIME, XLSX_MIME):
            return ooxml_preview(data)
    return None


def selftest() -> None:
    assert sniff(b"\xff\xd8\xff\xe0junk") == "image/jpeg"
    assert sniff(b"\x89PNG\r\n\x1a\nrest") == "image/png"
    assert sniff(b"GIF89arest") == "image/gif"
    assert sniff(b"%PDF-1.4 rest") == "application/pdf"
    assert sniff(b"RIFF\x00\x00\x00\x00WEBPxx") == "image/webp"
    assert sniff(b"\x00\x00\x00\x18ftypheic\x00\x00\x00\x00") == "image/heic"
    assert sniff(b"\x00\x00\x00\x18ftypmif1\x00\x00\x00\x00") == "image/heif"
    assert sniff(b"MZ\x90\x00exe-body") is None
    assert sniff(b"hello world") is None
    assert safe_filename("../../etc/passwd") == "passwd"
    assert safe_filename("a/b\\c.txt") == "c.txt"
    assert safe_filename("") == "datei"
    assert len(safe_filename("a" * 200)) == 100
    assert thumbnail(b"not-an-image", "image/png") is None
    assert thumbnail(b"%PDF-1.4 x", "application/pdf") is None
    try:
        from PIL import Image
    except Exception:
        return
    img = Image.new("RGB", (800, 100), (255, 0, 0))
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    thumb = thumbnail(buf.getvalue(), "image/png")
    assert thumb is not None and thumb[:3] == b"\xff\xd8\xff"
    with Image.open(io.BytesIO(thumb)) as t:
        assert max(t.size) <= 480


if __name__ == "__main__":
    selftest()
    print("sniff selftest ok")
