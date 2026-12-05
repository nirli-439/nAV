"""The two built-in modules: Real-Time Protection and Malware Protection."""
import time

import config
from modules import Module


class RealTimeModule(Module):
    id = "realtime"
    name = "Real-Time Protection"
    summary = ("Scans files the moment they are created or changed, scans every program as it starts "
               "and kills it if it is malicious, and scans USB drives when they are plugged in.")
    software = [{"name": "nAVFlt kernel minifilter (optional)",
                 "about": "Blocks a known-malicious program before it can run. Installed separately with "
                          "driver\\install-driver.ps1 (needs Windows test-signing mode)."}]

    def _section(self, cfg):
        return cfg["realtime"]

    def start(self):
        rt = self.agent.rt
        rt.paused_until = 0
        if not rt.enabled:
            rt.start()

    def stop(self):
        if self.agent.rt.enabled:
            self.agent.rt.stop("turned off by user")

    def on_settings(self):
        self.agent.apply_config()

    def status(self):
        rt = self.agent.rt
        return {"active": rt.active, "paused_until": rt.paused_until,
                "watching": sorted(p for p, w in rt.watchers.items() if w.is_alive()),
                "scanned": rt.stats["scanned"], "threats": rt.stats["threats"],
                "processes_seen": self.agent.proc.seen}

    def software_status(self):
        d = self.agent.state_driver()
        return [{"name": "nAVFlt kernel minifilter", "installed": d.get("loaded", False),
                 "detail": ("connected - %d checked, %d blocked" % (d.get("requests", 0), d.get("blocked", 0)))
                 if d.get("connected") else ("loaded, agent not connected" if d.get("loaded") else "not installed")}]


class MalwareModule(Module):
    id = "malware"
    name = "Malware Protection"
    summary = ("Signature engine (1.6M+ hashes and 5,000+ YARA rules, updated automatically), "
               "scheduled quick/full scans, automatic USB scans and the encrypted quarantine.")

    def start(self):
        pass        # the scheduler and USB scanning check enabled() themselves

    def status(self):
        st = self.agent.state_signatures()
        s = (st.get("status") or {})
        return {"signatures": (s.get("stats") or {}).get("total"), "version": s.get("version"),
                "updated": s.get("finished"), "next_quick": config.load()["schedule"].get("quick_scan_time"),
                "scan": (self.agent.jobs.progress() or {}).get("state") or "idle"}
