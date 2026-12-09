import io
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from onetime_drop.classdrop.sniff import sniff, safe_filename, thumbnail
from onetime_drop.classdrop.multipart import parse


def _ooxml(kind: str, with_vba: bool = False, n_extra: int = 0) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("[Content_Types].xml", "<Types/>")
        if kind == "docx":
            zf.writestr("word/document.xml", "<w:doc/>")
        elif kind == "pptx":
            zf.writestr("ppt/presentation.xml", "<p:pres/>")
        elif kind == "xlsx":
            zf.writestr("xl/workbook.xml", "<x:wb/>")
        if with_vba:
            zf.writestr("word/vbaProject.bin", "macro")
        for i in range(n_extra):
            zf.writestr(f"word/extra{i}.xml", "x")
    return buf.getvalue()


def test_jpeg_png_gif_pdf_webp():
    assert sniff(b"\xff\xd8\xff\xe0" + b"J" * 100) == "image/jpeg"
    assert sniff(b"\x89PNG\r\n\x1a\n" + b"P" * 10) == "image/png"
    assert sniff(b"GIF89a" + b"G" * 10) == "image/gif"
    assert sniff(b"GIF87a" + b"G" * 10) == "image/gif"
    assert sniff(b"%PDF-1.7\n" + b"P" * 10) == "application/pdf"
    assert sniff(b"RIFF\x12\x34\x56\x78WEBP" + b"W" * 10) == "image/webp"


def test_heic_heif():
    heic = b"\x00\x00\x00\x18ftypheic\x00\x00\x00\x00mif1"
    heif = b"\x00\x00\x00\x18ftypmif1\x00\x00\x00\x00"
    assert sniff(heic) == "image/heic"
    assert sniff(heif) == "image/heif"


def test_ooxml_ok():
    assert sniff(_ooxml("docx")) == "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
    assert sniff(_ooxml("pptx")) == "application/vnd.openxmlformats-officedocument.presentationml.presentation"
    assert sniff(_ooxml("xlsx")) == "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"


def test_renamed_exe_as_jpg_rejected():
    exe = b"MZ\x90\x00\x03\x00\x00\x00" + b"\x00" * 100
    assert sniff(exe) is None


def test_docm_with_vba_rejected():
    assert sniff(_ooxml("docx", with_vba=True)) is None


def test_zip_bomb_rejected():
    assert sniff(_ooxml("docx", n_extra=2001)) is None
    assert sniff(b"PK\x03\x04not-a-zip") is None


def test_plain_zip_rejected():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("hello.txt", "hi")
    assert sniff(buf.getvalue()) is None


def test_unknown_none():
    assert sniff(b"") is None
    assert sniff(b"hi") is None
    assert sniff(b"\x00\x01\x02\x03\x04") is None


def test_safe_filename():
    assert safe_filename("../../etc/passwd") == "passwd"
    assert safe_filename("a/b\\c.txt") == "c.txt"
    assert safe_filename("my file (1).jpg") == "my file 1.jpg"
    assert safe_filename("") == "datei"
    assert safe_filename("...") == "datei"
    long = safe_filename("a" * 200)
    assert len(long) == 100


def test_thumbnail_png():
    from PIL import Image

    img = Image.new("RGB", (800, 200), (10, 20, 30))
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    out = thumbnail(buf.getvalue(), "image/png")
    assert out is not None and out[:2] == b"\xff\xd8"
    with Image.open(io.BytesIO(out)) as t:
        assert max(t.size) <= 480


def test_thumbnail_rejects_nonimage():
    assert thumbnail(b"%PDF-1.4 xx", "application/pdf") is None
    assert thumbnail(b"zzz", "image/png") is None


def _encode(parts, boundary):
    body = b""
    for headers, payload in parts:
        body += f"--{boundary}\r\n".encode()
        for h in headers:
            body += h.encode() + b"\r\n"
        body += b"\r\n" + payload + b"\r\n"
    body += f"--{boundary}--\r\n".encode()
    return body


def test_multipart_roundtrip():
    boundary = "BOUND12345"
    ctype = f"multipart/form-data; boundary={boundary}"
    file_bytes = b"\xff\xd8\xff fake-jpeg-bytes \x00\x01\x02"
    body = _encode(
        [
            (['Content-Disposition: form-data; name="title"'], "hello".encode()),
            (
                [
                    'Content-Disposition: form-data; name="upload"; filename="pic.jpg"',
                    "Content-Type: image/jpeg",
                ],
                file_bytes,
            ),
        ],
        boundary,
    )
    fields, files = parse(ctype, body, max_files=5, max_file_bytes=1000)
    assert fields == {"title": "hello"}
    assert len(files) == 1
    assert files[0][0] == "pic.jpg"
    assert files[0][1] == file_bytes


def test_multipart_limits():
    import pytest

    boundary = "B2"
    ctype = f"multipart/form-data; boundary={boundary}"
    one = _encode(
        [(['Content-Disposition: form-data; name="f"; filename="a.bin"'], b"X" * 10)],
        boundary,
    )
    with pytest.raises(ValueError):
        parse(ctype, one, max_files=5, max_file_bytes=5)
    two = _encode(
        [
            (['Content-Disposition: form-data; name="f1"; filename="a.bin"'], b"a"),
            (['Content-Disposition: form-data; name="f2"; filename="b.bin"'], b"b"),
        ],
        boundary,
    )
    with pytest.raises(ValueError):
        parse(ctype, two, max_files=1, max_file_bytes=100)
    big_text = _encode(
        [(['Content-Disposition: form-data; name="t"'], b"y" * 4201)], boundary
    )
    with pytest.raises(ValueError):
        parse(ctype, big_text, max_files=5, max_file_bytes=100)
    with pytest.raises(ValueError):
        parse("text/plain", b"junk", 5, 100)
    with pytest.raises(ValueError):
        parse(ctype, b"not a multipart body --", 5, 100)


def test_strip_jpeg_metadata_removes_exif_keeps_image():
    from onetime_drop.classdrop.sniff import strip_jpeg_metadata
    exif = b"\xff\xe1" + (2 + 14).to_bytes(2, "big") + b"Exif\x00\x00GPS-LAT!"
    app0 = b"\xff\xe0\x00\x10JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00"
    scan = b"\xff\xda\x00\x08\x01\x01\x00\x00\x3f\x00IMAGEDATA\xff\xd9"
    out = strip_jpeg_metadata(b"\xff\xd8" + app0 + exif + scan)
    assert out == b"\xff\xd8" + app0 + scan and b"GPS" not in out
    assert strip_jpeg_metadata(b"not a jpeg") == b"not a jpeg"
    assert strip_jpeg_metadata(b"\xff\xd8\xff\xe1\xff\xff") == b"\xff\xd8\xff\xe1\xff\xff"  # truncated -> unchanged
def test_preview_orientation_transparency_and_limits():
    import io
    from PIL import Image
    from onetime_drop.classdrop import sniff as _sniff_module
    # phone photo: stored landscape with EXIF orientation 6 (rotate 90) -> preview must be portrait
    im = Image.new("RGB", (800, 400), (200, 30, 30))
    exif = Image.Exif(); exif[0x0112] = 6
    b = io.BytesIO(); im.save(b, "JPEG", exif=exif)
    t = Image.open(io.BytesIO(_sniff_module.thumbnail(b.getvalue(), "image/jpeg")))
    assert t.height > t.width
    # transparent PNG is flattened onto light grey, not black
    b = io.BytesIO(); Image.new("RGBA", (64, 64), (0, 0, 0, 0)).save(b, "PNG")
    t = Image.open(io.BytesIO(_sniff_module.thumbnail(b.getvalue(), "image/png"))).convert("RGB")
    assert min(t.getpixel((10, 10))) > 200
    # decoded size is bounded: a 35 MP RGB poster passes, 53 MP RGB is refused
    b = io.BytesIO(); Image.new("RGB", (4961, 7016), (9, 9, 9)).save(b, "PNG")    # A2 poster, 105 MB decoded: ok
    assert _sniff_module.thumbnail(b.getvalue(), "image/png") is not None
    b = io.BytesIO(); Image.new("RGB", (7600, 7000), (9, 9, 9)).save(b, "PNG")    # 160 MB decoded: refused
    assert _sniff_module.thumbnail(b.getvalue(), "image/png") is None
    # Office thumbnails are limited to 2 MP
    import zipfile
    big = io.BytesIO(); Image.new("L", (1800, 1200), 9).save(big, "PNG")
    z = io.BytesIO()
    with zipfile.ZipFile(z, "w") as zf:
        zf.writestr("[Content_Types].xml", "x"); zf.writestr("word/document.xml", "x")
        zf.writestr("docProps/thumbnail.png", big.getvalue())
    assert _sniff_module.ooxml_preview(z.getvalue()) is None
    small = io.BytesIO(); Image.new("RGB", (256, 180), (10, 90, 200)).save(small, "PNG")
    z = io.BytesIO()
    with zipfile.ZipFile(z, "w") as zf:
        zf.writestr("[Content_Types].xml", "x"); zf.writestr("word/document.xml", "x")
        zf.writestr("docProps/thumbnail.png", small.getvalue())
    assert _sniff_module.ooxml_preview(z.getvalue()) is not None


def test_pdf_preview_degrades_cleanly():
    from onetime_drop.classdrop import sniff as _sniff_module
    assert _sniff_module.pdf_preview(b"%PDF-1.4 not really a pdf") is None   # garbage never crashes (or no poppler -> None)
    assert _sniff_module.pdf_preview(b"") is None


"""B4: unit tests for the OOXML .rels rules (byte scan, shadowing, budget, big decks)."""
import io
import zipfile

from onetime_drop.classdrop import sniff as sniff_mod
from onetime_drop.classdrop.sniff import DOCX_MIME, PPTX_MIME

DOCS = "<Types/>", "<w:document/>"
EXT = ('<Relationships><Relationship Id="r" Target="http://evil.example/x" '
       'TargetMode="External"/></Relationships>')
INT = '<Relationships><Relationship Id="r" Target="styles.xml"/></Relationships>'


def _zip(entries, extra=None):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("[Content_Types].xml", "<Types/>")
        zf.writestr("word/document.xml", "<w:document/>")
        zf.writestr("word/_rels/document.xml.rels", entries)
        for n, b in (extra or {}).items():
            zf.writestr(n, b)
    return buf.getvalue()


def _deck(n_slides):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("[Content_Types].xml", "<Types/>")
        zf.writestr("ppt/presentation.xml", "<p/>")
        for n in range(1, n_slides + 1):
            zf.writestr(f"ppt/slides/slide{n}.xml", "<s/>")
            zf.writestr(f"ppt/slides/_rels/slide{n}.xml.rels",
                        f'<Relationships><Relationship Id="r" Target="../slide{n}.xml"/></Relationships>')
    return buf.getvalue()


def test_rels_external_target_refused():
    assert sniff_mod.sniff(_zip(EXT)) is None


def test_rels_external_target_with_whitespace_refused():
    ws = ('<Relationships><Relationship Id="r" Target = "http://e.example/x" '
          'TargetMode = "External"/></Relationships>')
    assert sniff_mod.sniff(_zip(ws)) is None


def test_rels_internal_target_passes():
    assert sniff_mod.sniff(_zip(INT)) == DOCX_MIME


"""B4 detail fixes: the duplicate-name warning comes from OUR writestr (pytest.warns is fine but
flaky); build it via ZipInfo only. The huge-budget case must be about the SUT, not the zip build."""
import io
import zipfile

from onetime_drop.classdrop import sniff as _sniff_module
DOCS_CT = "<Types/>"
EXT = ('<Relationships><Relationship Id="r" Target="http://evil.example/x" '
       'TargetMode="External"/></Relationships>')
INT = '<Relationships><Relationship Id="r" Target="styles.xml"/></Relationships>'


def test_rels_shadowed_duplicate_entry_refused():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("[Content_Types].xml", DOCS_CT)
        zf.writestr("word/document.xml", "<w:document/>")
        # a second entry with the identical name, written via ZipInfo (no dedup warning path)
        zf.writestr("word/_rels/a.xml.rels", EXT)
        zi = zipfile.ZipInfo("word/_rels/a.xml.rels")
        zf.writestr(zi, INT)
    assert sniff_mod.sniff(buf.getvalue()) is None


def test_rels_total_budget_over_many_entries_refused():
    """20k small internal .rels sum past the 4 MiB budget -> refused, no amplification."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("[Content_Types].xml", DOCS_CT)
        zf.writestr("word/document.xml", "<w:document/>")
        body = "<Relationships>" + '<Relationship Id="r" Target="s.xml"/>' * 9000 + "</Relationships>"
        for n in range(30):
            zf.writestr("word/_rels/r%d.xml.rels" % n, body)
    assert sniff_mod.sniff(buf.getvalue()) is None

def test_deck_with_many_rels_passes():
    assert sniff_mod.sniff(_deck(260)) == PPTX_MIME
