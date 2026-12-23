"""Files cached in large blocks (folios), where Volatility itself finds only the first page.

Makes files in a tmpfs with 2 MB blocks and in a normal one, saves the memory, changes 2 bytes from
outside, saves again, and checks what the plugin finds.     python lab/folio_test.py [plugin folder]
"""
import csv, io, os, shutil, subprocess, sys, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from vm import HERE, PORT, RUN, Machine, direct_boot, find_page

ROOT = os.path.dirname(HERE)
SIZES = {"p1": 4096, "p9": 9 * 4096, "p64": 64 * 4096, "p512": 512 * 4096, "p700": 700 * 4096, "cut": 700 * 4096 - 100}
WHEN = 1700000000
page = lambda name, i: (f"{name}:{i}:" * 600)[:4096].encode()
whole = lambda name, size: b"".join(page(name, i) for i in range((size + 4095) // 4096))[:size]
names = [(where, f, size) for where in ("huge", "small") for f, size in SIZES.items()]


def make():
    disk = os.path.join(RUN, "folio.qcow2")
    shutil.copyfile(os.path.join(RUN, "lab.qcow2"), disk)
    m = Machine("folio", port=PORT + 5, disk=disk, extra=direct_boot() + ["-loadvm", "ready"])
    try:
        m.run("mkdir -p /mnt/huge /mnt/small; mount -t tmpfs -o huge=always,size=100M none /mnt/huge; mount -t tmpfs -o size=100M none /mnt/small")
        m.run("""python3 -c "
import os
for w, f, size in %r:
    n = w + f
    p = '/mnt/' + w + '/' + f
    open(p, 'wb').write(b''.join((f'{n}:{i}:' * 600)[:4096].encode() for i in range((size + 4095) // 4096))[:size])
    os.chmod(p, 0o755); os.utime(p, (%d, %d))
" """ % (names, WHEN, WHEN))
        print(m.run("grep ShmemHugePages /proc/meminfo; sha256sum /mnt/huge/p700 | cut -c1-12"))
        m.pause(); m.save_memory(os.path.join(RUN, "folio.raw"))
        for i in (5, 300):  # every copy, also old ones in free memory: only the cached one matters
            m.write_memory([(at + 77, b"\x00") for at in find_page(os.path.join(RUN, "folio.raw"), page("hugep512", i))])
        m.save_memory(os.path.join(RUN, "folio_changed.raw"))
    finally:
        m.close()
    for where, f, size in names:
        path = os.path.join(RUN, "folio_ref", "mnt", where, f)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as o:
            o.write(whole(where + f, size))
        os.utime(path, (WHEN, WHEN))


def check(plugins):
    run = lambda image: subprocess.Popen([sys.executable, os.path.join(ROOT, "vendor/volatility3/vol.py"), "-q", "-s", os.path.join(ROOT, "symbols"), "-p", plugins, "-r", "csv",
        "-f", os.path.join(RUN, image), "linux.cachediff", "--reference", os.path.join(RUN, "folio_ref"), "--show-all"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    jobs, wrong = [(i, run(i)) for i in ("folio.raw", "folio_changed.raw")], 0
    for image, job in jobs:
        out, err = job.communicate()
        rows = [r for r in csv.reader(io.StringIO(out)) if len(r) > 6]
        for where, f, size in names:
            path, pages = f"/mnt/{where}/{f}", (size + 4095) // 4096
            got = [r for r in rows if r[1] == path]
            hit = image == "folio_changed.raw" and path == "/mnt/huge/p512"
            want = ("changed without a write" if hit else "same", f"{pages} of {pages}")
            fine = len(got) == 1 and (got[0][2], got[0][4]) == want
            if fine and hit:
                at = rows.index(got[0])
                fine = [int(r[6], 16) for r in rows[at + 1: at + 3]] == [5 * 4096 + 77, 300 * 4096 + 77]
            wrong += not fine
            print("ok   " if fine else "WRONG", image, path, [(r[2], r[4]) for r in got] or err[-300:])
    print("all right" if not wrong else f"{wrong} wrong")


if __name__ == "__main__":
    t = time.time()
    if not os.path.exists(os.path.join(RUN, "folio_changed.raw")):
        make(); print(f"images made in {time.time() - t:.0f} s")
    check(sys.argv[1] if len(sys.argv) > 1 else os.path.join(ROOT, "plugins"))
