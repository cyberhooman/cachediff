"""Downloads the debug package of one Debian kernel, checks it, and makes the Volatility symbols.
    python lab/get_kernel.py bookworm 6.1.0-59-amd64"""
import hashlib, lzma, os, re, subprocess, sys, urllib.request
HERE = os.path.dirname(os.path.abspath(__file__)); ROOT = os.path.dirname(HERE)
release, kernel = sys.argv[1:3]
for base, dist in (("https://deb.debian.org/debian-security/", release + "-security"), ("https://deb.debian.org/debian/", release)):
    index = lzma.decompress(urllib.request.urlopen(f"{base}dists/{dist}/main/binary-amd64/Packages.xz", timeout=90).read()).decode()
    found = [p for p in index.split("\n\n") if p.startswith(f"Package: linux-image-{kernel}-dbg\n")]
    if found:
        break
else:
    sys.exit(f"no debug package for {kernel}")
field = lambda name: re.search(rf"^{name}: (\S+)", found[-1], re.M)[1]
folder = os.path.join(ROOT, "dl", "kernel-" + kernel); os.makedirs(folder, exist_ok=True)
deb = os.path.join(folder, field("Filename").split("/")[-1])
print(os.path.basename(deb), int(field("Size")) // 10**6, "MB", flush=True)
# Old releases move to Debian's archive while the index still names them. The checksum below is from the index.
for place in (base, base, base.replace("deb.debian.org", "archive.debian.org"), base.replace("deb.debian.org", "archive.debian.org")):
    if subprocess.run(["curl", "-sfL", "--retry", "5", "-C", "-", "-o", deb, place + field("Filename")]).returncode == 0:
        break
else:
    sys.exit("download failed")
digest = hashlib.sha256()
with open(deb, "rb") as f:
    while part := f.read(1 << 22):
        digest.update(part)
if digest.hexdigest() != field("SHA256"):
    sys.exit("BAD CHECKSUM")
print("checksum OK", flush=True)
vmlinux = os.path.join(folder, "vmlinux")
subprocess.run([sys.executable, "-I", os.path.join(HERE, "get_vmlinux.py"), deb, vmlinux], check=True)
out = subprocess.run([os.path.join(ROOT, "dl/dwarf2json/dwarf2json-windows-amd64.exe"), "linux", "--elf", vmlinux], check=True, stdout=subprocess.PIPE).stdout
with lzma.open(os.path.join(ROOT, "symbols", "linux", f"debian-{kernel}.json.xz"), "wb", preset=1) as f:
    f.write(out)
os.remove(vmlinux)
print("symbols made", flush=True)
