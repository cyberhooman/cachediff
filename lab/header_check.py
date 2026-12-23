"""How often the header check is wrong on clean programs: every ELF file under a folder, first page only."""
import os, sys, time
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "plugins", "linux"))
import cachediff as cd
t, n, bad, ids, gap = time.time(), 0, [], 0, 0
for root in sys.argv[1:]:
    for d, _, names in os.walk(root):
        for name in names:
            p = os.path.join(d, name)
            if os.path.islink(p) or not os.path.isfile(p): continue
            with open(p, "rb") as f:
                if f.read(4) != b"\x7fELF": continue
                f.seek(0); data = f.read()
            n += 1; e = cd.Elf(data); ids += bool(e.build_id()); gap += bool(e.sections()) 
            if why := cd.odd_header({0: (data[:4096], False)}, len(data)): bad.append((p, why))
print(f"{n} ELF files, {len(bad)} wrong alarms, {ids} with a build ID, {gap} with sections, {time.time() - t:.0f} s"); print(*bad[:10], sep="\n")
