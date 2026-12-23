"""Makes the two test images: run/clean.raw, then run/changed.raw with known changes. Notes go to run/changes.json.

The changes are made from outside, in the paused machine's memory. The bytes are harmless: they do nothing or stop the program.
    python lab/make_images.py
"""
import hashlib, json, os, struct, sys, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from vm import HERE, RUN, Machine, direct_boot, find_page
sys.path.insert(0, os.path.join(HERE, "..", "plugins", "linux"))
import cachediff as cd

DISK = os.path.join(RUN, "disk")
say = lambda *a: print(f"[{time.time() - T0:5.0f} s]", *a, flush=True)
T0 = time.time()
good = lambda path: open(os.path.join(DISK, path.lstrip("/")), "rb").read()


def tiny_elf():
    """A whole program of 120 + 9 bytes that only ends itself with exit code 0."""
    code = bytes.fromhex("b83c00000031ff0f05")
    head = b"\x7fELF\x02\x01\x01" + bytes(9) + struct.pack("<HHIQQQIHHHHHH", 2, 62, 1, 0x400078, 64, 0, 0, 64, 56, 1, 0, 0, 0)
    return head + struct.pack("<IIQQQQQQ", 1, 5, 0, 0x400000, 0x400000, 129, 129, 0x1000) + code


def in_use(m, path, at, address, new, data):
    """Changes one copy, asks the machine for the file's bytes, and puts the old bytes back."""
    old = data[at: at + len(new)]
    m.write_memory([(address, new)]); m.go_on()
    seen = m.run(f"dd if={path} bs=1 skip={at} count={len(new)} status=none | od -An -v -tx1 | tr -d ' \\n'")
    m.pause(); m.write_memory([(address, old)])
    return seen == new.hex()


def main():
    m = Machine("lab", extra=direct_boot() + ["-loadvm", "ready"])  # made by make_ready.py
    try:
        m.run("bind 'set enable-bracketed-paste off'"); say("machine is back:", m.run("uname -r"))
        # Read a normal set of programs into the cache, and leave one program running from su
        m.run("cat /usr/bin/* /usr/sbin/* >/dev/null; find /usr/lib -name '*.so*' -type f -exec cat {} + >/dev/null; cat /etc/passwd /etc/pam.d/* >/dev/null", 240)
        m.run("useradd -m anna; (su anna -c 'sleep 90000' >/dev/null 2>&1 &) ; for i in $(seq 40); do pgrep -u anna sleep >/dev/null && break; sleep 0.5; done; sync", 60)
        say("files read:", m.run("ps -eo user,comm | grep -E ' (su|sleep)$'").replace("\n", ", "))
        m.pause(); m.save_memory(os.path.join(RUN, "clean.raw")); say("clean.raw saved")

        elf = cd.Elf(good("/usr/bin/su")); entry = elf.entry_offset()
        text = next(s for s in cd.Elf(good("/usr/bin/passwd")).sections() if s[2] == ".rodata")
        passwd_now = None
        jobs = [("/usr/bin/su", entry, b"\x90" * 40, "40 bytes at the entry point"),
                ("/usr/bin/chsh", 0, tiny_elf(), "a tiny program over the start"),
                ("/usr/bin/passwd", text[0] + 100, None, "1 byte in .rodata")]
        lib = "/usr/lib/x86_64-linux-gnu/" + next(f for f in os.listdir(os.path.join(DISK, "usr/lib/x86_64-linux-gnu")) if f.startswith("libpam.so.0."))
        code = next(s for s in cd.Elf(good(lib)).sections() if s[2] == ".text")
        jobs.append((lib, (code[0] // 4096 + 2) * 4096 - 6, b"\xcc" * 12, "12 bytes across two pages of .text"))
        notes, writes = [], []
        for path, at, new, what in jobs:
            data = good(path)
            new = new or bytes([data[at] ^ 1])
            done = 0
            while done < len(new):
                page, local = (at + done) // 4096, (at + done) % 4096
                part = new[done: done + 4096 - local]
                places = find_page(os.path.join(RUN, "clean.raw"), data[page * 4096: page * 4096 + 4096].ljust(4096, b"\0"))
                assert places, (path, page)
                if len(places) > 1:  # old copies in free memory: the right one is the one a normal read sees
                    places = [p for p in places if in_use(m, path, page * 4096 + local, p + local, part, data)]
                    say(path, "page", page, "was in memory more than once,", len(places), "copy is in use")
                assert len(places) == 1, (path, page, places)
                writes.append((places[0] + local, part)); done += len(part)
            differ = [i for i in range(len(new)) if data[at + i] != new[i]]
            notes.append({"file": path, "offset": at + differ[0], "bytes": len(differ), "what": what, "want": cd.MEMORY_ONLY})
        m.write_memory(writes); m.go_on(); say(len(writes), "pieces of memory changed from outside")

        # What a check on the machine itself says: through the cache, and straight from the disk
        for n in notes:
            n["sha256_cache"] = m.run(f"sha256sum < {n['file']}").split()[0]
            n["sha256_disk"] = m.run(f"dd if={n['file']} iflag=direct bs=1M status=none | sha256sum").split()[0]
            n["sha256_true"] = hashlib.sha256(good(n["file"])).hexdigest()
            say(n["file"], "| cache", n["sha256_cache"][:12], "| disk", n["sha256_disk"][:12], "| true", n["sha256_true"][:12])
        # Normal writes, which are not this attack
        m.run("printf Z | dd of=/usr/bin/chfn bs=1 seek=20000 conv=notrunc status=none; sync")
        m.run("cp /usr/bin/true /usr/bin/newgrp; sync")
        m.run("printf Z | dd of=/usr/bin/gpasswd bs=1 seek=20000 conv=notrunc status=none")
        notes += [{"file": "/usr/bin/chfn", "what": "1 byte written the normal way, on disk", "want": cd.CHANGED},
                  {"file": "/usr/bin/newgrp", "what": "replaced by another program", "want": cd.OTHER},
                  {"file": "/usr/bin/gpasswd", "what": "1 byte written, not on disk yet", "want": cd.PENDING}]
        m.pause(); m.save_memory(os.path.join(RUN, "changed.raw")); say("changed.raw saved")
        json.dump(notes, open(os.path.join(RUN, "changes.json"), "w"), indent=1)
    finally:
        m.close()
    say("done")


if __name__ == "__main__":
    main()
