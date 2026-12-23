"""Runs the plugin on both images of one system side by side and scores it.     LAB=12 python lab/check_images.py"""
import os, subprocess, sys, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from vm import HERE, ROOT, RUN

t = time.time()
jobs = {}
for name in ("clean", "changed"):
    out = open(os.path.join(RUN, name + ".csv"), "w", encoding="utf8")
    err = open(os.path.join(RUN, name + ".err"), "w", encoding="utf8")
    jobs[name] = subprocess.Popen([sys.executable, os.path.join(ROOT, "vendor/volatility3/vol.py"), "-q", "-s", os.path.join(ROOT, "symbols"), "-p", os.path.join(ROOT, "plugins"),
        "-r", "csv", "-f", os.path.join(RUN, name + ".raw"), "linux.cachediff", "--reference", *(sys.argv[1:] or [os.path.join(RUN, "disk")])], stdout=out, stderr=err)
for name, job in jobs.items():
    job.wait()
    rows = [line for line in open(os.path.join(RUN, name + ".csv"), encoding="utf8") if line[:2] in ("0,", "1,")]
    print(name, f"{time.time() - t:.0f} s,", len(rows), "rows.", open(os.path.join(RUN, name + ".err"), encoding="utf8").read().strip().split("\n")[-1][-260:])
subprocess.run([sys.executable, os.path.join(HERE, "score.py"), os.path.join(RUN, "changed.csv"), os.path.join(RUN, "changes.json")])
