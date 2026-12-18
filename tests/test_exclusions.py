"""Exclusions self-check (changes nothing outside a temp folder):  python tests/test_exclusions.py"""
import os
import sys
import tempfile
import types

os.environ["AKAV_DATA"] = tempfile.mkdtemp()
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "agent"))
import actions  # noqa: E402
import config  # noqa: E402
import exclusions as ex  # noqa: E402
import store  # noqa: E402

notes = []
actions.notify = lambda *a, **k: notes.append(a)
tmp = config.DATA_DIR / "proj"
(tmp / "sub").mkdir(parents=True)
f = tmp / "sub" / "a.bin"
f.write_bytes(b"x")

# what the user typed
assert ex.classify("E:") == ("drive", "E:\\") and ex.classify("d:\\") == ("drive", "D:\\")
assert ex.classify(".ISO") == ("ext", ".iso") and ex.classify("*.vhdx") == ("ext", ".vhdx")
assert ex.classify("*\\build\\*")[0] == "pattern"
assert ex.classify(str(tmp)) == ("folder", str(tmp))
assert ex.classify(str(f)) == ("file", str(f))
for bad in ("relative\\path", "", "\\\\server\\share"):
    try:
        ex.classify(bad)
        raise AssertionError("accepted " + bad)
    except ValueError:
        pass

# the worst holes are refused, risky ones need a confirm
for v in ("C:", "C:\\", os.environ.get("SystemRoot", r"C:\Windows"), r"C:\Users", str(config.HOME), "*"):
    try:
        ex.add(v)
        raise AssertionError("allowed " + v)
    except ValueError:
        pass
for v in (str(config.HOME / "Downloads"), str(config.HOME / "Downloads" / "x"), ".exe", r"C:\Windows\Temp", r"C:\ProgramData"):
    r = ex.add(v)
    assert r.get("confirm") and not r.get("ok"), (v, r)
assert not ex.items()

# scopes
watch_only = ex.add(str(tmp / "sub"), "watch", "build output", force=True)["item"]  # the temp folder warns
ex.add(".vhdx", "scan")
ex.add("Q:", "all")
ex.add("*\\node_cache\\*")
assert ex.excluded(str(f), "watch") and not ex.excluded(str(f), "scan")
assert ex.excluded(r"C:\x\disk.VHDX", "scan") and not ex.excluded(r"C:\x\disk.vhdx", "watch")
assert ex.excluded(r"Q:\anything\here.exe", "scan") and ex.excluded(r"q:\a", "watch")
assert ex.excluded(r"C:\p\node_cache\y.js", "watch")
assert not ex.excluded(str(tmp / "subway.txt"), "watch"), "prefix must stop at a folder boundary"
assert ex.excluded(str(tmp / "sub"), "watch"), "the folder itself"
# the same folder again updates it instead of adding a copy
ex.add(str(tmp / "sub") + "\\", "all", "build output", force=True)
assert len([i for i in ex.items() if i["type"] == "folder"]) == 1 and ex.excluded(str(f), "scan")
ev = store.events(50, ["info"])
assert any("Exclusion added" in e["title"] for e in ev)
assert not notes, "nAV's own adds don't alert"

# added behind nAV's back (config.json edited): alert once
cfg = config.load()
cfg["exclusions"]["items"].append({"id": "evil", "type": "folder", "value": r"C:\Users\Public\x", "scope": "all"})
config.save(cfg)
ex.excluded(r"C:\y", "scan")
assert len(notes) == 1 and "outside nAV" in notes[0][0], notes
ex.excluded(r"C:\y", "scan")
assert len(notes) == 1
assert any(e["severity"] == "critical" and "outside nAV" in e["title"] for e in store.events(50, ["info"]))

# remove
ex.remove(watch_only["id"])
assert not ex.excluded(str(f), "watch")
try:
    ex.remove("nope")
    raise AssertionError("removed unknown")
except ValueError:
    pass

# scan jobs: quick/full skip exclusions, a folder you scan yourself is scanned anyway
import jobs  # noqa: E402
import realtime  # noqa: E402
ex.add(str(tmp), "scan", force=True)
rt = types.SimpleNamespace(excl=(), excl_names=set())
rt.excluded = lambda p, where="watch": realtime.RealTime.excluded(rt, p, where)
mine = jobs.ScanJob("manual", [str(tmp)], None, rt)
assert str(f) in list(mine.files()), "explicit scan of an excluded folder"
full = jobs.ScanJob("full", [str(config.DATA_DIR)], None, rt)
assert str(f) not in list(full.files())
assert str(f) in list(jobs.ScanJob("full", [str(f)], None, rt).files()), "a file you picked is always scanned"
print("exclusions OK")
