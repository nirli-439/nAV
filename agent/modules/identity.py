"""Identity Protection - your digital footprint.

* Breach monitor: e-mail addresses you add are checked against public breach data
  (XposedOrNot - free, no account) every day; you are notified when one appears in a new leak,
  with what leaked (passwords, phone numbers, addresses...) and what to do.
* Password check: tells you if a password appears in known leaks (Have I Been Pwned
  "Pwned Passwords"). k-anonymity: only the first 5 characters of the password's SHA-1 hash
  leave this PC; the password itself is never sent, logged or stored.
* Privacy on this PC: advertising ID, tailored ads, activity history, diagnostic data,
  Start-menu suggestions, Recall snapshots, cross-device clipboard, website language tracking.
"""
import hashlib
import json
import logging
import re
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

import tweaks
from modules import Module, module_dir

log = logging.getLogger("identity")
H, L = tweaks.HKCU, tweaks.HKLM
UA = {"User-Agent": "nAV-identity"}
EMAIL = re.compile(r"^[^@\s]{1,64}@[^@\s]{1,255}\.[A-Za-z]{2,}$")
CDM = r"Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager"

PRIVACY = [
    {"id": "ad_id", "title": "Turn off the advertising ID",
     "desc": "Apps use it to build an advertising profile of you across apps.",
     "values": [(H, r"Software\Microsoft\Windows\CurrentVersion\AdvertisingInfo", "Enabled", 0, 1)]},
    {"id": "tailored", "title": "No tailored experiences from diagnostic data",
     "desc": "Stops Microsoft using your diagnostic data for personalised tips and ads.",
     "values": [(H, r"Software\Microsoft\Windows\CurrentVersion\Privacy", "TailoredExperiencesWithDiagnosticDataEnabled", 0, 1)]},
    {"id": "activity", "title": "Don't collect or upload activity history",
     "desc": "The apps, files and sites you used are not recorded in the Windows timeline or sent to Microsoft.",
     "values": [(L, r"SOFTWARE\Policies\Microsoft\Windows\System", "PublishUserActivities", 0, None),
                (L, r"SOFTWARE\Policies\Microsoft\Windows\System", "UploadUserActivities", 0, None)]},
    {"id": "telemetry", "title": "Send only required diagnostic data",
     "desc": "Limits Windows telemetry to the minimum your edition allows.",
     "values": [(L, r"SOFTWARE\Policies\Microsoft\Windows\DataCollection", "AllowTelemetry", 1, None),
                (L, r"SOFTWARE\Policies\Microsoft\Windows\DataCollection", "DoNotShowFeedbackNotifications", 1, None)]},
    {"id": "suggestions", "title": "No ads and suggested apps in Start, Settings and lock screen",
     "desc": "Stops 'suggestions', silently installed promoted apps and tips that are really ads.",
     "values": [(H, CDM, "SystemPaneSuggestionsEnabled", 0, 1), (H, CDM, "SilentInstalledAppsEnabled", 0, 1),
                (H, CDM, "SubscribedContent-338388Enabled", 0, 1), (H, CDM, "SubscribedContent-338389Enabled", 0, 1),
                (H, CDM, "SubscribedContent-353694Enabled", 0, 1), (H, CDM, "SubscribedContent-353696Enabled", 0, 1),
                (H, CDM, "RotatingLockScreenOverlayEnabled", 0, 1)]},
    {"id": "recall", "title": "Turn off Recall snapshots",
     "desc": "Windows AI 'Recall' would screenshot everything you do (on Copilot+ PCs).",
     "values": [(H, r"Software\Policies\Microsoft\Windows\WindowsAI", "DisableAIDataAnalysis", 1, None),
                (L, r"SOFTWARE\Policies\Microsoft\Windows\WindowsAI", "DisableAIDataAnalysis", 1, None)]},
    {"id": "clipboard", "title": "Don't sync the clipboard to the cloud",
     "desc": "Copied passwords and text stay on this PC.",
     "values": [(L, r"SOFTWARE\Policies\Microsoft\Windows\System", "AllowCrossDeviceClipboard", 0, None)]},
    {"id": "lang", "title": "Don't let websites read your language list",
     "desc": "One less fingerprinting signal for websites.",
     "values": [(H, r"Control Panel\International\User Profile", "HttpAcceptLanguageOptOut", 1, None)]},
    {"id": "find_typing", "title": "Don't send typing and inking data",
     "desc": "Stops Windows sending what you type and write to improve recognition.",
     "values": [(H, r"Software\Microsoft\Input\TIPC", "Enabled", 0, 1),
                (H, r"Software\Microsoft\InputPersonalization", "RestrictImplicitTextCollection", 1, 0),
                (H, r"Software\Microsoft\InputPersonalization", "RestrictImplicitInkCollection", 1, 0)]},
]

DATA_ADVICE = [
    ("Passwords", "Change this password everywhere you used it, and turn on two-factor authentication."),
    ("Phone numbers", "Expect SMS phishing; never click links in unexpected texts. Ask your carrier for a SIM-swap PIN."),
    ("Physical addresses", "Watch for scam letters and parcels; consider a credit freeze."),
    ("Dates of birth", "Often used for identity checks - be wary of calls 'verifying' your details."),
    ("Credit cards", "Check your statements and ask your bank for a new card."),
    ("Bank account numbers", "Tell your bank and watch for unknown debits."),
    ("Security questions and answers", "Change your security answers (use made-up answers stored in a password manager)."),
    ("Government issued IDs", "Consider a credit freeze and report to your national ID authority."),
    ("Social security numbers", "Freeze your credit with all bureaus."),
    ("IP addresses", "Low risk; a VPN hides your IP in future."),
]


def _get_json(url, timeout=30):
    req = urllib.request.Request(url, headers=UA)
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read().decode("utf-8", "replace"))


def pwned_count(password):
    """How many times a password appears in breaches (k-anonymity range query)."""
    h = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()
    req = urllib.request.Request("https://api.pwnedpasswords.com/range/" + h[:5],
                                 headers=dict(UA, **{"Add-Padding": "true"}))
    with urllib.request.urlopen(req, timeout=30) as r:
        body = r.read().decode("utf-8", "replace")
    for line in body.splitlines():
        suf, _, n = line.partition(":")
        if suf.strip() == h[5:]:
            return int(n.strip() or 0)
    return 0


def mask(email):
    user, _, dom = email.partition("@")
    return (user[:2] + "***" + (user[-1:] if len(user) > 3 else "")) + "@" + dom


class IdentityProtection(Module):
    id = "identity"
    name = "Identity Protection"
    summary = ("Watches your e-mail addresses for appearances in data breaches, checks whether a password has "
               "leaked (without sending it), and turns off Windows advertising and tracking features.")
    notify_category = "protection"

    def __init__(self, agent):
        super().__init__(agent)
        self.dir = module_dir("identity")
        self.stop_ev = threading.Event()
        self._wake = threading.Event()
        self.state = self._load()
        self.busy_check = False

    def _load(self):
        try:
            return json.loads((self.dir / "state.json").read_text(encoding="utf-8"))
        except Exception:
            return {"emails": {}, "checked": 0}

    def _save(self):
        tmp = self.dir / "state.json.tmp"
        tmp.write_text(json.dumps(self.state), encoding="utf-8")
        tmp.replace(self.dir / "state.json")

    # ---- breach checks
    def check_email(self, email):
        try:
            d = _get_json("https://api.xposedornot.com/v1/breach-analytics?email=" + urllib.parse.quote(email))
        except urllib.error.HTTPError as e:
            if e.code == 404:
                d = {}
            else:
                raise
        details = ((d.get("ExposedBreaches") or {}).get("breaches_details")) or []
        breaches = []
        for b in details:
            breaches.append({"name": b.get("breach", ""), "domain": b.get("domain", ""), "date": str(b.get("xposed_date", "")),
                             "data": [x.strip() for x in (b.get("xposed_data") or "").split(";") if x.strip()],
                             "records": b.get("xposed_records") or 0, "password_risk": b.get("password_risk", ""),
                             "details": (b.get("details") or "")[:600], "verified": b.get("verified") == "Yes",
                             "added": b.get("added", "")})
        breaches.sort(key=lambda b: (b["date"], b["added"]), reverse=True)
        pastes = ((d.get("PastesSummary") or {}).get("cnt")) or 0
        risk = (((d.get("BreachMetrics") or {}).get("risk") or [{}])[0] or {})
        return {"breaches": breaches, "pastes": pastes, "risk_label": risk.get("risk_label", "") if breaches else "None",
                "risk_score": risk.get("risk_score", 0) if breaches else 0, "t": time.time()}

    def check_all(self, notify=True):
        if self.busy_check:
            return
        self.busy_check = True
        try:
            for email in list(self.cfg().get("emails", [])):
                old = self.state["emails"].get(email) or {}
                try:
                    res = self.check_email(email)
                except Exception as e:
                    old["error"] = str(e)
                    self.state["emails"][email] = old
                    continue
                known = {b["name"] for b in old.get("breaches", [])}
                new = [b for b in res["breaches"] if b["name"] not in known]
                if old.get("t") and new and notify:
                    data = sorted({x for b in new for x in b["data"]})
                    self.event("identity", "critical" if "Passwords" in data else "warning",
                               "%s found in %d new data breach%s: %s" % (mask(email), len(new), "es" if len(new) > 1 else "",
                                                                         ", ".join(b["name"] for b in new[:5])),
                               "", {"exposed": data}, notify=True)
                res["new"] = [b["name"] for b in new] if old.get("t") else []
                self.state["emails"][email] = res
                self.stop_ev.wait(2)
            self.state["checked"] = time.time()
            self._save()
        finally:
            self.busy_check = False

    def _loop(self):
        self.stop_ev.wait(60)
        while not self.stop_ev.is_set():
            hrs = float(self.cfg().get("check_every_hours", 24) or 24)
            if self.cfg().get("emails") and time.time() - self.state.get("checked", 0) > hrs * 3600:
                try:
                    self.check_all()
                except Exception:
                    log.exception("identity check")
            self._wake.wait(1800)
            self._wake.clear()

    def start(self):
        self.stop_ev.clear()
        threading.Thread(target=self._loop, daemon=True, name="identity").start()

    def stop(self):
        self.stop_ev.set()
        self._wake.set()

    def on_settings(self):
        self._wake.set()

    def status(self):
        emails = self.cfg().get("emails", [])
        res = self.state.get("emails", {})
        rows = []
        for e in emails:
            r = res.get(e) or {}
            rows.append({"email": e, "checked": r.get("t", 0), "breaches": r.get("breaches", []), "pastes": r.get("pastes", 0),
                         "risk_label": r.get("risk_label", ""), "risk_score": r.get("risk_score", 0),
                         "new": r.get("new", []), "error": r.get("error", "")})
        priv = tweaks.describe(PRIVACY)
        exposed = sorted({x for r in rows for b in r["breaches"] for x in b["data"]})
        advice = [{"data": d, "do": a} for d, a in DATA_ADVICE if d in exposed]
        score = 100
        score -= min(50, 8 * sum(len(r["breaches"]) > 0 for r in rows) + 2 * sum(len(r["breaches"]) for r in rows))
        score -= 5 * sum(1 for p in priv if p["on"] is False)
        return {"emails": rows, "privacy": priv, "checked": self.state.get("checked", 0), "busy": self.busy_check,
                "exposed": exposed, "advice": advice, "score": max(0, score)}

    def action(self, name, args):
        args = args or {}
        if name == "add_email":
            e = (args.get("email") or "").strip().lower()
            if not EMAIL.match(e):
                raise ValueError("that doesn't look like an e-mail address")
            lst = [x for x in self.cfg().get("emails", []) if x != e] + [e]
            if len(lst) > 20:
                raise ValueError("up to 20 addresses")
            self.save_cfg({"emails": lst})
            res = self.check_email(e)
            res["new"] = []
            self.state["emails"][e] = res
            self._save()
            return {"ok": True, "breaches": len(res["breaches"])}
        if name == "remove_email":
            e = (args.get("email") or "").strip().lower()
            self.save_cfg({"emails": [x for x in self.cfg().get("emails", []) if x != e]})
            self.state["emails"].pop(e, None)
            self._save()
            return {"ok": True}
        if name == "check":
            threading.Thread(target=self.check_all, kwargs={"notify": True}, daemon=True).start()
            return {"ok": True}
        if name == "password":
            pw = args.get("password") or ""
            if not pw or len(pw) > 256:
                raise ValueError("enter a password")
            n = pwned_count(pw)
            del pw
            return {"ok": True, "count": n}
        if name == "privacy":
            t = next((x for x in PRIVACY if x["id"] == args.get("id")), None)
            if not t:
                raise ValueError("unknown setting")
            tweaks.apply(t, bool(args.get("on")))
            return {"ok": True, "on": tweaks.is_on(t)}
        if name == "privacy_all":
            for t in PRIVACY:
                try:
                    tweaks.apply(t, True)
                except Exception:
                    log.exception("privacy %s", t["id"])
            self.event("identity", "info", "Privacy hardening applied (%d settings)" % len(PRIVACY), "", {})
            return {"ok": True}
        return super().action(name, args)
