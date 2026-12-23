"""Takes only the vmlinux file out of a Debian kernel debug package, without unpacking the rest."""
import lzma, shutil, sys, tarfile

deb, out = sys.argv[1:3]
with open(deb, "rb") as f:
    assert f.read(8) == b"!<arch>\n"
    while len(head := f.read(60)) == 60:
        name, size = head[:16].decode().strip().rstrip("/"), int(head[48:58])
        if name.startswith("data.tar.xz"):
            with tarfile.open(fileobj=lzma.open(f), mode="r|") as tar:
                for m in tar:
                    if "/boot/vmlinux-" in m.name and m.isreg():
                        with open(out, "wb") as o:
                            shutil.copyfileobj(tar.extractfile(m), o, 1 << 20)
                        print(m.name, m.size)
                        sys.exit()
            break
        f.seek(size + size % 2, 1)
sys.exit("no vmlinux found")
