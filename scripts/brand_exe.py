r"""Turn a copy of pythonw.exe into nAV.exe: nAV icon + version info, so Task Manager,
the firewall and Explorer show "nAV" instead of "Python".
  brand_exe.py <pythonw.exe> <out.exe> <icon.ico> <version>
"""
import shutil
import struct
import sys

import win32api
import win32con


def node(key, value=b"", text=False, children=b""):
    """One VS_VERSIONINFO block (header, key, value, children - all 4-byte aligned)."""
    pad = lambda b: b + b"\0" * (-len(b) % 4)
    body = pad(b"\0" * 6 + (key + "\0").encode("utf-16-le")) + value
    if children:
        body = pad(body) + children
    vlen = len(value) // 2 if text else len(value)
    return pad(struct.pack("<HHH", len(body), vlen, int(text)) + body[6:])


def version_info(fixed, ver, exe_name):
    strings = {"CompanyName": "nir-hl", "FileDescription": "nAV", "ProductName": "nAV",
               "InternalName": "nAV", "OriginalFilename": exe_name, "FileVersion": ver, "ProductVersion": ver,
               "LegalCopyright": "nir-hl"}
    table = b"".join(node(k, (v + "\0").encode("utf-16-le"), True) for k, v in strings.items())
    sfi = node("StringFileInfo", text=True, children=node("000004b0", text=True, children=table))
    vfi = node("VarFileInfo", text=True, children=node("Translation", struct.pack("<HH", 0, 1200)))
    return node("VS_VERSION_INFO", fixed, children=sfi + vfi)


def main(src, dst, ico, ver):
    shutil.copyfile(src, dst)
    # keep Python's VS_FIXEDFILEINFO (52 bytes after the 40-byte header)
    h = win32api.LoadLibraryEx(src, 0, win32con.LOAD_LIBRARY_AS_DATAFILE)
    fixed = win32api.LoadResource(h, win32con.RT_VERSION, 1, 1033)[40:92]
    old_icons = win32api.EnumResourceNames(h, win32con.RT_ICON)
    win32api.FreeLibrary(h)

    data = open(ico, "rb").read()
    count = struct.unpack_from("<HHH", data)[2]
    u = win32api.BeginUpdateResource(dst, False)
    group = struct.pack("<HHH", 0, 1, count)
    for i in range(count):
        e = data[6 + 16 * i: 22 + 16 * i]
        size, off = struct.unpack_from("<II", e, 8)
        win32api.UpdateResource(u, win32con.RT_ICON, i + 1, data[off:off + size], 1033)
        group += e[:12] + struct.pack("<H", i + 1)
    for n in old_icons:
        if n > count:
            win32api.UpdateResource(u, win32con.RT_ICON, n, None, 1033)
    win32api.UpdateResource(u, win32con.RT_GROUP_ICON, 1, group, 1033)
    win32api.UpdateResource(u, win32con.RT_VERSION, 1, version_info(fixed, ver, dst.split("\\")[-1]), 1033)
    win32api.EndUpdateResource(u, False)
    assert win32api.GetFileVersionInfo(dst, "\\StringFileInfo\\000004b0\\FileDescription") == "nAV"


if __name__ == "__main__":
    main(*sys.argv[1:5])
