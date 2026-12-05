"""sigbuild -- compact, memory-efficient .akavdb writer (same on-disk format as
tools/akavdb-tool, see src/database/sigdb.h). Handles millions of hashes.

Sections written: MD5 (16B hash + u32 name_idx, sorted), SHA256 (32B + u32, sorted),
YARA (concatenated rule source), STRING_TABLE. No bloom section: the engine's bloom
filter is keyed on MD5 only and would gate lookups, so we let it default to "pass".
"""
import struct
import time

AKAV_DB_MAGIC = 0x56414B41
AKAV_DB_VERSION = 1
AKAV_DB_HEADER_SIZE = 0x0118
SECTION_MD5, SECTION_SHA256, SECTION_YARA, SECTION_STRING_TABLE = 1, 2, 7, 0xFF


class StringTable:
    def __init__(self):
        self.data = bytearray()
        self.index = {}

    def add(self, s):
        off = self.index.get(s)
        if off is None:
            off = len(self.data)
            self.index[s] = off
            self.data += s.encode("utf-8") + b"\0"
        return off


def _hash_section(entries, size):
    """entries: dict raw_hash_bytes -> name_idx. Returns sorted packed bytes."""
    out = bytearray()
    pack = struct.Struct("<I").pack
    for h in sorted(entries):
        if len(h) == size:
            out += h
            out += pack(entries[h])
    return bytes(out)


def build(md5: dict, sha256: dict, yara_source: str, out_path: str):
    """md5 / sha256: {hex_or_bytes_hash: detection_name}. Writes out_path, returns stats."""
    st = StringTable()
    md5_e, sha_e = {}, {}
    for h, name in md5.items():
        b = bytes.fromhex(h) if isinstance(h, str) else h
        md5_e[b] = st.add(name)
    for h, name in sha256.items():
        b = bytes.fromhex(h) if isinstance(h, str) else h
        sha_e[b] = st.add(name)

    sections = []
    if md5_e:
        sections.append((SECTION_MD5, _hash_section(md5_e, 16), len(md5_e)))
    if sha_e:
        sections.append((SECTION_SHA256, _hash_section(sha_e, 32), len(sha_e)))
    yara_rules = 0
    if yara_source and yara_source.strip():
        yara_rules = yara_source.count("\nrule ") + yara_source.count("\nprivate rule ") + \
            yara_source.count("\nglobal rule ") + (1 if yara_source.startswith("rule ") else 0)
        sections.append((SECTION_YARA, yara_source.encode("utf-8"), max(1, yara_rules)))
    sections.append((SECTION_STRING_TABLE, bytes(st.data), 0))

    total = sum(c for t, _, c in sections if t != SECTION_STRING_TABLE)
    offset = AKAV_DB_HEADER_SIZE + 16 * len(sections)
    table = bytearray()
    for t, data, count in sections:
        table += struct.pack("<IIII", t, offset, len(data), count)
        offset += len(data)

    header = bytearray(AKAV_DB_HEADER_SIZE)
    struct.pack_into("<IIIqI", header, 0, AKAV_DB_MAGIC, AKAV_DB_VERSION, total,
                     int(time.time()), len(sections))
    with open(out_path, "wb") as f:
        f.write(header)
        f.write(table)
        for _, data, _ in sections:
            f.write(data)
    return {"md5": len(md5_e), "sha256": len(sha_e), "yara_rules": yara_rules, "total": total}
