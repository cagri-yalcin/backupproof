"""Does a file hold what its name says? First bytes only."""

from __future__ import annotations

from pathlib import PurePosixPath

HEAD = 4096

_ZIP = (b"PK\x03\x04", b"PK\x05\x06")
_OLE = (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1",)
#: extension -> (offset, possible first bytes)
_MAGIC: dict[str, tuple[int, tuple[bytes, ...]]] = {
    "pdf": (0, (b"%PDF",)),
    "png": (0, (b"\x89PNG\r\n\x1a\n",)),
    "jpg": (0, (b"\xff\xd8\xff",)),
    "jpeg": (0, (b"\xff\xd8\xff",)),
    "gif": (0, (b"GIF8",)),
    # A password turns an Office file into the older container.
    "docx": (0, _ZIP + _OLE),
    "xlsx": (0, _ZIP + _OLE),
    "pptx": (0, _ZIP + _OLE),
    "odt": (0, _ZIP),
    "ods": (0, _ZIP),
    "zip": (0, _ZIP),
    "jar": (0, _ZIP),
    "doc": (0, (*_OLE, b"{\\rtf", *_ZIP)),
    "xls": (0, _OLE + _ZIP),
    "gz": (0, (b"\x1f\x8b",)),
    "tgz": (0, (b"\x1f\x8b",)),
    "xz": (0, (b"\xfd7zXZ\x00",)),
    "bz2": (0, (b"BZh",)),
    "mp4": (4, (b"ftyp",)),
}
_TEXT = frozenset(
    {"txt", "csv", "tsv", "json", "xml", "html", "htm", "md", "sql", "ini", "conf", "cfg", "yml"}
    | {"yaml", "toml", "log", "css", "js", "ts", "py", "php", "cs", "java", "sh", "ps1", "env"}
)


def holds_what_it_says(name: str, head: bytes) -> bool | None:
    """None when the name makes no promise that can be checked.

    ``report.docx.locked`` is judged as ``docx``: programs that encrypt files
    like to add an ending of their own.
    """
    if not head:
        return None
    endings = [s[1:].lower() for s in PurePosixPath(name.replace("\\", "/")).suffixes[-2:]]
    for ending in reversed(endings):
        if ending in _MAGIC:
            offset, marks = _MAGIC[ending]
            return head[offset:].startswith(marks)
        if ending in _TEXT:
            return looks_like_text(head)
    return None


def looks_like_text(head: bytes) -> bool:
    if head.startswith((b"\xff\xfe", b"\xfe\xff")):  # UTF-16, as Windows writes it
        return True
    if b"\x00" in head:
        return False
    # Any single-byte encoding is fine; unreadable control characters are not.
    odd = sum(1 for b in head if b < 32 and b not in b"\t\n\r\x0c\x1b")
    return odd / len(head) < 0.03
