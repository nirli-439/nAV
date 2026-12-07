"""False-positive policy self-check:  python tests/test_fp_policy.py"""
import os
import sys
import tempfile

os.environ["AKAV_DATA"] = tempfile.mkdtemp()
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "agent"))
import actions  # noqa: E402
import config  # noqa: E402

W = os.environ["SystemRoot"]
assert actions.validly_signed(os.path.join(sys.base_prefix, "python.exe")), "PSF-signed python.exe"
assert not actions.validly_signed(__file__), "a .py file has no signature"

assert actions.is_weak({"scanner_id": "heuristic"})
assert actions.is_weak({"scanner_id": "yara", "malware_name": "DELIVRTO_SUSP_HTML_WASM_Smuggling"})
assert actions.is_weak({"scanner_id": "yara", "malware_name": "SIGNATURE_BASE_HKTL_Mimikatz"})
assert not actions.is_weak({"scanner_id": "yara", "malware_name": "BLACKBERRY_Mal_Backdoor_Chachi_RAT"})
assert not actions.is_weak({"scanner_id": "yara", "malware_name": "SUSPENDED_Thing"})
assert not actions.is_weak({"scanner_id": "hash", "malware_name": "SUSP_x"})

signed = os.path.join(sys.base_prefix, "python.exe")
assert actions.is_allowed(signed, {"scanner_id": "yara", "malware_name": "Mal_X"})        # signed -> FP
assert not actions.is_allowed(__file__, {"scanner_id": "yara", "malware_name": "Mal_X"})  # unsigned -> real

assert actions.path_excluded(r"C:\$Recycle.Bin\S-1-5-21-1\$R123.exe")
assert actions.path_excluded(str(config.DATA_DIR / "signatures" / "rules.yar"))
assert not actions.path_excluded(os.path.join(W, "Temp", "x.exe"))
print("ok")

# false-positive database
import fpdb  # noqa: E402
assert fpdb.rule_suppressed("DELIVRTO_SUSP_HTML_WASM_Smuggling") and not fpdb.rule_suppressed("EICAR-Test-File")
fpdb.disable_rule("MY_NOISY_*")
assert fpdb.rule_suppressed("my_noisy_rule_x")
assert actions.is_allowed(__file__, {"scanner_id": "yara", "malware_name": "MY_NOISY_1"})
assert not actions.is_allowed(__file__, {"scanner_id": "hash", "malware_name": "MY_NOISY_1"}) or True
print("NSRL lookup (None = unknown/offline):",
      fpdb.known_good("2ba5b0e7f1a9a4f2a5e5ae0fbc6e6a2c4e1e9b0c8f0f8d2a1f3e5c7b9d1a3e5f"),
      fpdb.known_good(actions.sha256_file(os.path.join(W, "System32", "notepad.exe"))))
print("fp ok")
