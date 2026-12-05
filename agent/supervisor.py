r"""Keeps the nAV agent running: starts agent/main.py and restarts it if it ever exits
abnormally (crash, native fault). A normal exit (tray "Exit nAV agent") stops it too.
This is what the "nAV Agent" scheduled task runs."""
import os
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import config  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))


def log(msg):
    try:
        with open(os.path.join(str(config.LOG_DIR), "supervisor.log"), "a", encoding="utf-8") as f:
            f.write("%s %s\n" % (time.strftime("%Y-%m-%d %H:%M:%S"), msg))
    except OSError:
        pass


def main():
    exe = sys.executable
    args = [a for a in sys.argv[1:]]
    crashes = []
    first = True
    while True:
        cmd = [exe, "-I", os.path.join(HERE, "main.py")] + (args if first else [a for a in args if a != "--boot"])
        first = False
        t0 = time.time()
        p = subprocess.Popen(cmd, cwd=str(config.ROOT))
        rc = p.wait()
        if rc == 0:
            log("agent exited normally - supervisor stopping")
            return
        crashes = [t for t in crashes if time.time() - t < 600] + [time.time()]
        log("agent exited with code 0x%08X after %ds - restarting (%d crash(es) in 10 min)" %
            (rc & 0xFFFFFFFF, time.time() - t0, len(crashes)))
        try:
            import store
            store.add_event("error", "critical", "nAV agent crashed (code 0x%08X) and was restarted" % (rc & 0xFFFFFFFF),
                            "", "supervisor")
            store.add_notification("protection", "warning", "nAV restarted after a problem",
                                   "The protection agent stopped unexpectedly and was restarted automatically.")
        except Exception:
            pass
        time.sleep(3 if len(crashes) < 5 else 60)


if __name__ == "__main__":
    main()
