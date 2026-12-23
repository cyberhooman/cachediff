"""Starts the test machine once, logs in and saves it as "ready", so later runs start in seconds."""
import os, sys, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from vm import RUN, Machine, direct_boot

T0 = time.time()
say = lambda *a: print(f"[{time.time() - T0:5.0f} s]", *a, flush=True)
disk = os.path.join(RUN, "lab.qcow2")
if os.path.exists(disk):
    os.remove(disk)
m = Machine("lab", extra=direct_boot())
try:
    m.login(int(sys.argv[1]) if len(sys.argv) > 1 else 200)
    say("logged in:", m.run("uname -r"), "|", m.run("systemctl is-system-running; findmnt -no FSTYPE,OPTIONS /"))
    m.monitor("savevm ready")
    say("saved")
finally:
    m.close()
