"""A small Debian machine in QEMU for making memory images. No network.

Set LAB=11, 12 or 13 to choose the Debian version, 13 when it is not set. Each has its own folder lab/run/dNN.

The machine's memory is changed from outside while it is paused, through QEMU's debug port. Nothing runs
inside the machine to change it, and no attack code is needed or used.
"""
import json
import os
import re
import socket
import subprocess
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
QEMU = os.path.join(ROOT, "dl", "qemu", "app")
DEBIAN = os.environ.get("LAB", "13")
RUN = os.path.join(HERE, "run", "d" + DEBIAN)
BASE = os.path.join(ROOT, "dl", "debian" + DEBIAN, f"debian-{DEBIAN}-nocloud-amd64.qcow2")
PORT = 46000 + 10 * int(DEBIAN)  # so that machines can run side by side


def connect(port, tries=100):
    for _ in range(tries):
        try:
            return socket.create_connection(("127.0.0.1", port), timeout=5)
        except OSError:
            time.sleep(0.2)
    raise TimeoutError(f"port {port}")


def direct_boot():
    """Starts the kernel from the disk image itself, without the boot menu and without slow services."""
    boot = os.path.join(RUN, "boot", "boot")
    kernel = next(f for f in os.listdir(boot) if f.startswith("vmlinuz-"))
    off = ["serial-getty@ttyS0", "apparmor", "systemd-firstboot", "systemd-networkd-wait-online", "unattended-upgrades", "apt-daily.timer", "apt-daily-upgrade.timer"]
    line = "root=/dev/vda1 rw console=ttyS0,115200 apparmor=0 systemd.firstboot=off systemd.debug_shell=ttyS0 " + " ".join("systemd.mask=" + (n if "." in n else n + ".service") for n in off)
    return ["-kernel", os.path.join(boot, kernel), "-initrd", os.path.join(boot, kernel.replace("vmlinuz", "initrd.img")), "-append", line]


class Machine:
    def __init__(self, name, port=PORT, memory=1024, cpus=2, extra=(), disk=None):
        self.memory = memory
        os.makedirs(RUN, exist_ok=True)
        disk = disk or os.path.join(RUN, name + ".qcow2")
        if not os.path.exists(disk):  # writes go to this file, the downloaded image is never changed
            subprocess.run([os.path.join(QEMU, "qemu-img.exe"), "create", "-q", "-f", "qcow2", "-F", "qcow2", "-b", BASE, disk], check=True)
        self.process = subprocess.Popen(
            [os.path.join(QEMU, "qemu-system-x86_64.exe"), "-name", name, "-machine", "pc", "-accel", "tcg,thread=multi", "-cpu", "Haswell-noTSX",
             "-m", str(memory), "-smp", str(cpus), "-display", "none", "-nic", "none", "-drive", f"file={disk},if=virtio,format=qcow2",
             "-chardev", f"socket,id=con,host=127.0.0.1,port={port},server=on,wait=off,logfile={os.path.join(RUN, name + '.console')}", "-serial", "chardev:con", "-qmp", f"tcp:127.0.0.1:{port + 1},server=on,wait=off",
             "-gdb", f"tcp:127.0.0.1:{port + 2},server=on,wait=off", *extra],
            stdout=subprocess.DEVNULL, stderr=open(os.path.join(RUN, name + ".log"), "w"),
            creationflags=getattr(subprocess, "BELOW_NORMAL_PRIORITY_CLASS", 0))
        self.serial, self.qmp_socket, self.gdb_port, self.text = connect(port), connect(port + 1), port + 2, b""
        self.qmp_file = self.qmp_socket.makefile("rw")
        self.qmp_file.readline()
        self.qmp("qmp_capabilities")

    # ---- the console
    def until(self, pattern, seconds):
        end = time.time() + seconds
        self.serial.settimeout(1)
        while time.time() < end:
            if m := re.search(pattern, self.text):
                out, self.text = self.text[: m.end()], self.text[m.end():]
                return out
            try:
                self.text += self.serial.recv(65536)
            except socket.timeout:
                pass
        raise TimeoutError(f"no {pattern!r}, last: {self.text[-300:]!r}")

    def login(self, seconds=300):
        """The image has no password set. systemd's own debug shell gives a root prompt on the console."""
        self.until(rb"# ", seconds)
        self.run("stty -echo cols 400; PS1=; export PAGER=cat; dmesg -n 1")
        self.run("systemctl is-system-running --wait", seconds)

    def run(self, command, seconds=90):
        """Runs a command as root and returns what it printed."""
        self.count = getattr(self, "count", 0) + 1
        mark = f"END{self.count}"
        self.serial.sendall(f"{command}; echo {mark[:3]}''{mark[3:]}:$?:\n".encode())
        out = self.until(mark.encode() + rb":(\d+):\r?\n", seconds).decode(errors="replace")
        return re.sub(r"\r", "", out[: out.rindex(mark)]).strip()

    def monitor(self, line):
        """One line for QEMU's text console, for saving and loading a whole running machine."""
        self.qmp_socket.settimeout(300)
        answer = self.qmp("human-monitor-command", **{"command-line": line})
        if answer.strip():
            raise RuntimeError(answer)

    # ---- QEMU's own control port
    def qmp(self, command, **arguments):
        self.qmp_file.write(json.dumps({"execute": command, "arguments": arguments}) + "\n")
        self.qmp_file.flush()
        while True:
            answer = json.loads(self.qmp_file.readline())
            if "error" in answer:
                raise RuntimeError(answer["error"])
            if "return" in answer:
                return answer["return"]

    def pause(self):
        self.qmp("stop")

    def go_on(self):
        self.qmp("cont")

    def save_memory(self, path):
        """All memory as one raw file. Under 3 GB the place in the file is the physical address."""
        self.qmp_socket.settimeout(300)
        self.qmp("pmemsave", val=0, size=self.memory << 20, filename=path)

    def write_memory(self, changes):
        """[(physical address, bytes)], while the machine is paused. Checks each one by reading it back."""
        s = connect(self.gdb_port)

        def ask(text):
            s.sendall(b"$" + text.encode() + b"#%02x" % (sum(text.encode()) % 256))
            got = b""
            while not re.search(rb"\$[^#]*#..", got):
                got += s.recv(65536)
            s.sendall(b"+")
            return re.search(rb"\$([^#]*)#..", got)[1].decode()

        ask("qSupported")
        assert ask("Qqemu.PhyMemMode:1") == "OK"
        for at, data in changes:
            for i in range(0, len(data), 512):
                part = data[i: i + 512]
                assert ask(f"M{at + i:x},{len(part):x}:{part.hex()}") == "OK"
                assert ask(f"m{at + i:x},{len(part):x}") == part.hex()
        ask("Qqemu.PhyMemMode:0")
        s.sendall(b"$D#44")  # let go of the machine
        time.sleep(0.3)
        s.close()

    def close(self):
        try:
            self.qmp("quit")
        except (OSError, ValueError, RuntimeError):
            pass
        try:
            self.process.wait(10)
        except subprocess.TimeoutExpired:
            self.process.kill()


def find_page(memory_file, content, limit=8):
    """Physical addresses of the pages that hold exactly these 4096 bytes."""
    import mmap

    with open(memory_file, "rb") as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as m:
        out, at = [], m.find(content)
        while at >= 0 and len(out) < limit:
            if at % 4096 == 0:
                out.append(at)
            at = m.find(content, at + 1)
        return out
