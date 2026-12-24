# Donated under Volatility Foundation, Inc. Individual Contributor Licensing Agreement
"""linux.cachediff: programs that run with other bytes than the file on disk.

Linux keeps every file it reads in the page cache and runs programs from there. Bugs like Copy Fail
(CVE-2026-31431) and Dirty Pipe (CVE-2022-0847) let an attacker change those pages without a write. The
disk stays clean, the change is gone after a restart, and a check of the disk finds nothing.

This plugin takes the cached pages out of a memory image and compares them with a true copy: the disk
of the same machine, or the packages its files came from.

    vol -p plugins -f memory.img linux.cachediff --reference /mnt/disk
    vol -p plugins -f memory.img linux.cachediff --reference packages/     (a folder with .deb files)

The rule: every normal write sets the time of the file. When the size and the time are the same as in the
true copy and the bytes are not, nobody wrote to the file, and still it changed.
"""

import bisect
import dataclasses
import io
import logging
import lzma
import os
import re
import stat
import struct
import tarfile
import time
from typing import BinaryIO, Callable, Dict, Iterable, Iterator, List, Optional
from typing import Set, Tuple

from volatility3.framework import exceptions, interfaces, renderers
from volatility3.framework.configuration import requirements
from volatility3.framework.constants import architectures
from volatility3.framework.interfaces import plugins
from volatility3.framework.renderers import format_hints
from volatility3.framework.symbols import linux
from volatility3.plugins.linux import pagecache, pslist

vollog = logging.getLogger(__name__)

PAGE = 4096
Pages = Dict[int, Tuple[bytes, bool]]  # page number -> bytes, is a write pending


# ---------------------------------------------------------------- the true copies


class TrueFile:
    """A file as it should be. Files in a folder are read when they are needed, not before."""

    def __init__(
        self,
        data: Optional[bytes],
        mtime: Optional[int],
        origin: str,
        path: str = "",
        exact_names: bool = True,
    ) -> None:
        self._data, self._path = data, path
        self.mtime, self.origin, self.exact_names = mtime, origin, exact_names

    @property
    def data(self) -> bytes:
        if self._data is not None:
            return self._data
        with open(self._path, "rb") as f:
            return f.read()

    @property
    def size(self) -> int:
        return os.path.getsize(self._path) if self._data is None else len(self._data)


def clean_name(path: str) -> str:
    """The path without a leading ./ or /, as packages and folders spell it."""
    return re.sub(r"^(\.?/)+", "", path.replace("\\", "/"))


def spellings(path: str) -> List[str]:
    """The names a file can have in the true copy, best first.

    /bin and /usr/bin are one folder on most systems today, but packages still use both. And btrfs shows
    the name of the subvolume, often "@", in front of the path.
    """
    name = clean_name(path)
    names = [name]
    if name.startswith("@") and "/" in name:
        name = name.split("/", 1)[1]
        names.append(name)
    if re.match(r"(s?bin|lib(32|64|x32)?)/", name):
        names.append("usr/" + name)
    elif re.match(r"usr/(s?bin|lib(32|64|x32)?)/", name):
        names.append(name[4:])
    return names


def version_key(version: str) -> tuple:
    """Sorts Debian package versions the way dpkg does: 1.0~rc1 < 1.0 < 1.0a < 1.0+b1 < 1.10"""

    def rank(c: str) -> int:
        return -1 if c == "~" else ord(c) if c.isalpha() else ord(c) + 256

    def part(text: str) -> list:
        return [
            ([rank(c) for c in letters] + [0], int(number or 0))
            for letters, number in re.findall(r"(\D*)(\d*)", text)
        ]

    epoch, _, rest = version.rpartition(":")
    upstream, _, revision = rest.rpartition("-") if "-" in rest else (rest, "", "")
    return int(epoch) if epoch.isdigit() else 0, part(upstream), part(revision)


def newest_first(debs: Iterable[str]) -> List[str]:
    """Package files, with the newest version first. Names look like name_version_arch.deb"""

    def key(name: str) -> tuple:
        fields = os.path.basename(name).split("_")
        return version_key(fields[1].replace("%3a", ":") if len(fields) > 1 else "")

    return sorted(sorted(debs), key=key, reverse=True)


def open_deb(stream: BinaryIO) -> tarfile.TarFile:
    """Opens the files inside a Debian package. A .deb is an ar archive that holds data.tar.*"""
    if stream.read(8) != b"!<arch>\n":
        raise ValueError("not a Debian package")
    head = stream.read(60)
    while len(head) == 60:
        name, size = head[:16].decode("ascii", "replace").strip(" /"), int(head[48:58])
        if name.startswith("data.tar"):
            body: BinaryIO = io.BytesIO(stream.read(size))
            if name.endswith(".zst"):
                body = unzstd(body)
            elif name.endswith((".xz", ".lzma")):
                body = lzma.open(body)
            return tarfile.open(fileobj=body, mode="r|gz" if name.endswith("gz") else "r|")
        stream.seek(size + size % 2, 1)
        head = stream.read(60)
    raise ValueError("no data.tar in this package")


def unzstd(body: BinaryIO) -> BinaryIO:
    try:
        from compression import zstd  # Python 3.14 and later

        return io.BytesIO(zstd.decompress(body.read()))
    except ImportError:
        pass
    try:
        import zstandard

        return io.BytesIO(zstandard.ZstdDecompressor().stream_reader(body).read())
    except ImportError:
        raise ValueError("this package needs Python 3.14 or: pip install zstandard")


def read_archive(path: str, wanted: Set[str]) -> Dict[str, TrueFile]:
    """Takes the wanted files out of one .deb or tar archive."""
    found: Dict[str, TrueFile] = {}
    links: Dict[str, str] = {}
    for _ in range(2):  # a hard link can point to a file nobody asked for: then read again
        with open(path, "rb") as f:
            is_deb = f.read(8) == b"!<arch>\n"
            f.seek(0)
            with open_deb(f) if is_deb else tarfile.open(fileobj=f) as tar:
                for member in tar:
                    name = clean_name(member.name)
                    if name not in wanted or name in found:
                        continue
                    if member.isreg():
                        data = tar.extractfile(member).read()
                        origin = os.path.basename(path)
                        found[name] = TrueFile(data, int(member.mtime), origin)
                    elif member.islnk():
                        links[name] = clean_name(member.linkname)
        open_links = set(links.values()) - set(found)
        if not open_links:
            break
        wanted = open_links
    for name, target in links.items():
        if target in found:
            found.setdefault(name, found[target])
    return found


def ignores_case(folder: str) -> bool:
    """True on Windows and macOS disks, where README and readme are one file."""
    return any(
        name.swapcase() != name
        and name.swapcase() not in names
        and os.path.exists(os.path.join(folder, name.swapcase()))
        for names in [os.listdir(folder)]
        for name in names[:20]
    )


def read_folder(root: str, wanted: Iterable[str]) -> Dict[str, TrueFile]:
    """Finds files under a mounted or copied disk. Links that lead out of it are not followed."""
    found, real = {}, os.path.realpath(root)
    inside, exact = os.path.join(real, ""), not ignores_case(real)
    for name in wanted:
        path = os.path.join(real, *name.split("/"))
        try:
            info, target = os.lstat(path), os.path.realpath(path)
        except (OSError, ValueError):
            continue
        if stat.S_ISREG(info.st_mode) and target.startswith(inside):
            if exact or os.path.basename(target) == os.path.basename(path):
                found[name] = TrueFile(None, int(info.st_mtime), root, path, exact)
    return found


def load_reference(sources: List[str], paths: Iterable[str]) -> Dict[str, TrueFile]:
    """Finds the true copy of each path. The first source that has a file wins.

    A source is a folder (a mounted disk), a folder with .deb files, one .deb, or a tar archive.
    """
    found: Dict[str, TrueFile] = {}
    paths = set(paths)
    for source in sources:
        names = {name for p in paths if p not in found for name in spellings(p)}
        if not os.path.exists(source):
            raise FileNotFoundError(f"The reference {source} does not exist")
        archives, here = [source], {}
        if os.path.isdir(source):
            debs = [f for f in os.listdir(source) if f.endswith(".deb")]
            archives = [os.path.join(source, f) for f in newest_first(debs)]
            if not debs:
                here = read_folder(source, names)
        for archive in archives:
            try:
                for name, copy in read_archive(archive, names - set(here)).items():
                    here.setdefault(name, copy)
            except (ValueError, EOFError, tarfile.TarError, lzma.LZMAError) as why:
                vollog.warning(f"Could not read the reference {archive}: {why}")
        for path in paths - set(found):
            copy = next((here[n] for n in spellings(path) if n in here), None)
            if copy:
                found[path] = copy
    return found


# ---------------------------------------------------------------- the ELF parts that are needed


class Elf:
    """The few header fields the comparison needs. Every offset is checked, the file may be hostile."""

    def __init__(self, data: bytes) -> None:
        self.ok, self.data = False, data
        if len(data) < 64 or data[:4] != b"\x7fELF" or data[4] not in (1, 2):
            return
        self.wide, self.order = data[4] == 2, "<" if data[5] == 1 else ">"
        fields = self._read("QQQIHHHHHH" if self.wide else "IIIIHHHHHH", 24)
        self.entry, self.phoff, self.shoff = fields[:3]
        self.phentsize, self.phnum, self.shentsize, self.shnum, self.shstr = fields[5:]
        self.ok = True

    def _read(self, fields: str, at: int) -> Optional[tuple]:
        """Numbers at a place in the file, or None when the place is not in the file."""
        size = struct.calcsize(self.order + fields)
        if 0 <= at <= len(self.data) - size:
            return struct.unpack_from(self.order + fields, self.data, at)
        return None

    def segments(self) -> Iterator[Tuple[int, int, int, int]]:
        """type, offset, address, size in the file"""
        if not self.ok or self.phentsize < (56 if self.wide else 32):
            return
        for i in range(self.phnum):
            row = self._read(
                "IIQQQQ" if self.wide else "IIIII", self.phoff + i * self.phentsize
            )
            if row is None:
                return
            if self.wide:
                yield row[0], row[2], row[3], row[5]
            else:
                yield row[0], row[1], row[2], row[4]

    def build_id(self) -> Optional[str]:
        """The number the linker gives each build. Two files with the same one held the same bytes."""
        for kind, at, _, size in self.segments():
            end = min(at + size, len(self.data))
            while kind == 4 and at + 12 <= end:
                name, desc, note = self._read("III", at)
                body = at + 12 + (name + 3 & ~3)
                if note == 3 and self.data[at + 12 : at + 16] == b"GNU\0":
                    value = self.data[body : body + desc]
                    return value.hex() if desc and len(value) == desc else None
                at = body + (desc + 3 & ~3)
        return None

    def end(self) -> int:
        """The last byte of the file that the headers talk about."""
        ends = [self.phoff + self.phnum * self.phentsize]
        if self.shnum:
            ends.append(self.shoff + self.shnum * self.shentsize)
        return max(ends + [offset + size for _, offset, _, size in self.segments()])

    def entry_offset(self) -> int:
        """Where in the file the program starts to run, or -1."""
        for kind, offset, address, size in self.segments():
            if kind == 1 and address <= self.entry < address + size:
                return self.entry - address + offset
        return -1

    def sections(self) -> List[Tuple[int, int, str]]:
        """start, end, name of each part that takes room in the file, in file order"""
        if not self.ok or self.shentsize < (64 if self.wide else 40):
            return []
        rows = []
        for i in range(self.shnum):
            at = self.shoff + i * self.shentsize
            name = self._read("II", at)
            place = self._read(
                "QQ" if self.wide else "II", at + (24 if self.wide else 16)
            )
            if name is None or place is None:
                return []
            rows.append(name + place)
        if self.shstr >= len(rows):
            return []
        names, out = rows[self.shstr][2], []
        for name, kind, offset, size in rows:
            if kind not in (0, 8) and size:  # not the empty one, not .bss
                end = self.data.find(b"\0", min(names + name, len(self.data)))
                text = self.data[names + name : max(end, 0)].decode("ascii", "replace")
                out.append((offset, offset + size, text))
        return sorted(out)

    def place(self, at: int, sections: List[Tuple[int, int, str]]) -> str:
        """Names the part of the program a file offset is in."""
        if not self.ok:
            return ""
        if at < (64 if self.wide else 52):
            return "ELF header"
        if self.phoff <= at < self.phoff + self.phnum * self.phentsize:
            return "program headers"
        i = bisect.bisect_right(sections, (at, 1 << 64, "")) - 1
        inside = i >= 0 and at < sections[i][1]
        return sections[i][2] if inside else "between sections"


# ---------------------------------------------------------------- the comparison


@dataclasses.dataclass
class PageDiff:
    index: int
    first: int  # place in the file of the first changed byte
    count: int  # how many bytes differ
    in_memory: bytes
    true: bytes
    pending: bool  # the kernel still has to write this page to the disk
    place: str


@dataclasses.dataclass
class Result:
    verdict: str
    diffs: List[PageDiff]
    note: str = ""


# Alarms: a normal system does not do this
MEMORY_ONLY = "changed without a write"
ODD = "odd header"
# Normal writes: an update, an admin, a program that saves its settings
PENDING = "changed, write pending"
CHANGED = "changed, other file time"
# The rest
SAME = "same"
PARTIAL = "same so far, pages missing"
OTHER = "not compared, other version"
OTHER_SYSTEM = "not compared, other system"
NO_COPY = "not compared, no true copy"
NO_PAGE = "not compared, no page in memory"
ALARMS, WRITES = (MEMORY_ONLY, ODD), (PENDING, CHANGED)


def odd_header(pages: Pages, size: int) -> str:
    """The one check that needs no true copy: a tiny program laid over the start of a big one.

    A normal ELF file ends where its headers say it ends. The public attacks write a small ELF of a few
    hundred bytes over the first page, and the rest of the old file is still behind it.
    """
    elf = Elf(pages[0][0] if 0 in pages else b"")
    if not elf.ok or elf.shnum or not any(elf.segments()):
        return ""
    if elf.end() <= PAGE and size - elf.end() > PAGE:
        return f"the header describes {elf.end()} bytes, the file has {size}"
    return ""


def cached_build_id(pages: Pages) -> Optional[str]:
    """The build number of the copy in memory. It is near the start, so a few pages are enough."""
    start = b""
    for i in range(16):
        if i not in pages:
            break
        start += pages[i][0]
    return Elf(start).build_id()


def compare_file(
    pages: Pages,
    size: int,
    mtime: Optional[int],
    true: Optional[TrueFile],
    cached: int = 0,
    same_system: bool = True,
) -> Result:
    """Compares the cached pages of one file with its true copy.

    Args:
        pages: the cached pages that could be read
        size: size of the file, from the inode
        mtime: time of the last write, from the inode, in seconds
        true: the true copy, if there is one
        cached: how many pages the kernel says it has
        same_system: False for containers and snaps, which have their own /usr/bin/su
    """
    if not pages:
        return Result(NO_PAGE, [], "" if not cached else "the pages could not be read")
    odd = odd_header(pages, size)
    if true is None:
        return Result(ODD, [], odd) if odd else Result(NO_COPY, [])
    if size != true.size:
        note = f"{size} bytes here, {true.size} in the true copy"
        return Result(ODD, [], odd) if odd else Result(OTHER, [], note)

    data = true.data
    elf = Elf(data)
    here, there = cached_build_id(pages), elf.build_id()
    # Some systems set the time of every file to 0 or 1. Such a time says nothing
    not_written = mtime == true.mtime and (mtime or 0) > 1
    if not same_system and not not_written and not (here and here == there):
        return Result(ODD, [], odd) if odd else Result(OTHER_SYSTEM, [])

    diffs: List[PageDiff] = []
    sections, entry = None, elf.entry_offset()
    for index in sorted(pages):
        good = data[index * PAGE : (index + 1) * PAGE]
        content, pending = pages[index][0][: len(good)], pages[index][1]
        if content == good:
            continue
        places = [i for i, (a, b) in enumerate(zip(content, good)) if a != b]
        sections = elf.sections() if sections is None else sections
        at, start = index * PAGE + places[0], entry - index * PAGE
        place = elf.place(at, sections)
        if any(start <= i < start + 16 for i in places) and entry >= 0:
            place += ", entry point"
        diffs.append(
            PageDiff(index, at, len(places), content, good, pending, place)
        )

    missing = ""
    if len(pages) < cached:
        missing = f"{len(pages)} of {cached} cached pages could be read"
    if not diffs:
        return Result(PARTIAL if missing else SAME, [], missing)
    builds = f"build {here[:12]} here, {there[:12]} there" if here and there else ""
    if here == there:
        builds = ""
    if builds and not (not_written and true.exact_names):
        return Result(OTHER, [], builds)
    note = "; ".join(filter(None, (builds, missing)))
    if not_written:
        return Result(MEMORY_ONLY, diffs, note)
    if odd:
        return Result(ODD, diffs, odd)
    pending = any(d.pending for d in diffs)
    return Result(PENDING if pending else CHANGED, diffs, note)


# ---------------------------------------------------------------- reading the page cache


def tree_entries(
    head: int, read_node: Callable[[int], Optional[Tuple[int, tuple]]], broken: List[int]
) -> Iterator[Tuple[int, int]]:
    """Walks a kernel XArray and yields (index, pointer) for everything that is stored in it.

    Volatility has a walker for this tree, but it stops at the entries that belong to large folios
    (https://github.com/volatilityfoundation/volatility3/issues/2097).

    Args:
        head: the xa_head field
        read_node: gives (shift, slots) of the node at an address, or None when it can not be read
        broken: gets the address of each node that could not be read
    """
    # The two low bits say what a value is: 0 a pointer, 2 a node or a mark, 1 and 3 a plain number
    if head & 3 == 0 and head:
        yield 0, head
    if head & 3 != 2:
        return
    todo: List[Tuple[int, int, Optional[int]]] = [(head - 2, 0, None)]
    seen = set()
    while todo:
        address, first, want = todo.pop()
        node = read_node(address) if address not in seen else None
        if node is None or want not in (None, node[0]) or not 0 <= node[0] < 64:
            broken.append(address)
            continue
        seen.add(address)
        shift, slots = node
        down = shift - (len(slots).bit_length() - 1)
        children = []
        for i, value in enumerate(slots):
            index = first + (i << shift)
            if value & 3 == 0 and value:
                yield index, value
            elif value & 3 == 2 and value > PAGE:  # smaller ones are marks, not nodes
                children.append((value - 2, index, down))
        todo += reversed(children)


class CacheReader:
    """Reads the cached pages of files, large folios included."""

    def __init__(self, context, kernel_name: str) -> None:
        self.kernel = context.modules[kernel_name]
        self.layer = context.layers[self.kernel.layer_name]
        self.memory = context.layers[self.layer.config["memory_layer"]]
        bits = self.kernel.get_enumeration("pageflags").choices
        self.pending = 1 << bits["PG_dirty"] | 1 << bits["PG_writeback"]
        self.has_folios = self.kernel.has_type("folio")
        self.table_start: Optional[int] = None
        if self.kernel.has_type("xa_node"):  # 4.20 and later
            page, node = map(self.kernel.get_type, ("page", "xa_node"))
            folio = self.kernel.get_type("folio") if self.has_folios else page
            self.is_head, self.page_size = 1 << bits["PG_head"], page.size
            self.fields = [
                folio.relative_child_offset(name) for name in ("flags", "mapping", "index")
            ]
            if not self.has_folios:  # Linux 7 has no field with this name any more
                self.head_at = page.relative_child_offset("compound_head")
            # A folio is 2^order pages. The kernel has kept the order in three places so far,
            # each time in one byte at a fixed distance from the first page
            if folio.has_member("_folio_order"):  # 6.1 to 6.5
                self.order_at = folio.relative_child_offset("_folio_order")
            elif page.has_member("compound_order"):  # before 6.1, in the second page
                self.order_at = page.size + page.relative_child_offset("compound_order")
            else:  # 6.6 and later, the low byte
                self.order_at = folio.relative_child_offset("_flags_1")
            self.node_size, self.shift_at = node.size, node.relative_child_offset("shift")
            self.slots_at = node.relative_child_offset("slots")
            self.slots = node.child_template("slots").count
            self.number = "<Q" if self.layer.bits_per_register == 64 else "<I"

    def _node(self, address: int) -> Optional[Tuple[int, tuple]]:
        if not self.layer.is_valid(address, self.node_size):
            return None
        raw = self.layer.read(address, self.node_size)
        slots = struct.unpack_from(f"<{self.slots}{self.number[1]}", raw, self.slots_at)
        return raw[self.shift_at], tuple(s & self.layer.address_mask for s in slots)

    @staticmethod
    def _flags(value) -> int:
        """Since 6.18 the flags are a struct with one field."""
        return int(getattr(value, "f", value))

    def pages(self, inode, first_only: bool = False) -> Pages:
        """Every cached page of a file that can be read. The caller compares the count with nrpages."""
        pages: Pages = {}
        try:
            if self.has_folios:
                walk = self._folios
            elif self.kernel.has_type("xa_node"):
                walk = self._compound_pages
            else:
                walk = self._single_pages
            for index, physical, count, pending in walk(inode):
                for i in range(1 if first_only else count):
                    at = physical + i * PAGE
                    if self.memory.is_valid(at, PAGE):
                        pages[index + i] = (self.memory.read(at, PAGE), pending)
                if first_only:
                    break
        except (exceptions.VolatilityException, AttributeError) as why:
            vollog.debug(f"Inode {inode.vol.offset:#x} was read in part: {why}")
        return pages if not first_only or 0 in pages else {}

    def _physical(self, address: int) -> int:
        """Where the bytes of a page are. Volatility works it out once, the table is one long row."""
        if self.table_start is None:
            page = self.kernel.object("page", offset=address, absolute=True)
            self.table_start = address - page.to_paddr() // PAGE * self.page_size
        return (address - self.table_start) // self.page_size * PAGE

    def _folios(self, inode) -> Iterator[Tuple[int, int, int, bool]]:
        """index, physical address, number of pages, is a write pending

        A big image has millions of pages. So this reads the few numbers it needs straight from memory
        and does not build an object for each page.
        """
        mapping, broken = inode.i_mapping, []
        for index, address in tree_entries(
            int(mapping.i_pages.xa_head), self._node, broken
        ):
            head = self._head(address, mapping)
            if head and head[0] == index and not index % (1 << head[1]):
                yield index, self._physical(address), 1 << head[1], head[2]

    def _head(self, address: int, mapping) -> Optional[Tuple[int, int, bool]]:
        """index, order, is a write pending. None when the page is not a page of this file (any more)."""
        if not self.layer.is_valid(address, self.page_size):
            return None
        raw = self.layer.read(address, self.page_size)
        flags, owner, first = (
            struct.unpack_from(self.number, raw, at)[0] for at in self.fields
        )
        order = 0
        if flags & self.is_head:
            if not self.layer.is_valid(address + self.order_at, 1):
                return None
            order = self.layer.read(address + self.order_at, 1)[0]
        if owner & self.layer.address_mask != int(mapping) or order > 10:
            return None  # the memory changed while the image was made
        return first, order, bool(flags & self.pending)

    def _compound_pages(self, inode) -> Iterator[Tuple[int, int, int, bool]]:
        """The same for 4.20 to 5.15. A large block fills all its slots there.

        From 5.4 on each slot has the address of the first page of the block, before that the address of
        its own page. Either way the page belongs as far behind the first one as the slot does.
        """
        mapping, broken, heads = inode.i_mapping, [], {}
        for index, address in tree_entries(
            int(mapping.i_pages.xa_head), self._node, broken
        ):
            if not self.layer.is_valid(address, self.page_size):
                continue
            raw = self.layer.read(address, self.page_size)
            link = struct.unpack_from(self.number, raw, self.head_at)[0]
            if link & 1:
                address = link - 1 & self.layer.address_mask
            if address not in heads:
                heads[address] = self._head(address, mapping)
            if heads[address]:
                first, order, pending = heads[address]
                if 0 <= index - first < 1 << order:
                    place = address + (index - first) * self.page_size
                    yield index, self._physical(place), 1, pending

    def _single_pages(self, inode) -> Iterator[Tuple[int, int, int, bool]]:
        """The same for kernels before 4.20. They have another kind of tree, Volatility reads it."""
        for page in inode.get_pages():
            if page.mapping == inode.i_mapping:
                pending = bool(self._flags(page.flags) & self.pending)
                yield int(page.index), page.to_paddr(), 1, pending


# ---------------------------------------------------------------- the plugin


@dataclasses.dataclass
class CachedFile:
    path: str
    inode: interfaces.objects.ObjectInterface
    same_system: bool


class CacheDiff(plugins.PluginInterface):
    """Finds programs that were changed in memory while the file on disk stayed clean."""

    _required_framework_version = (2, 13, 0)
    _version = (1, 0, 0)

    @classmethod
    def get_requirements(cls) -> List[interfaces.configuration.RequirementInterface]:
        return [
            requirements.ModuleRequirement(
                name="kernel",
                description="Linux kernel",
                architectures=architectures.LINUX_ARCHS,
            ),
            requirements.VersionRequirement(
                name="files", component=pagecache.Files, version=(1, 1, 0)
            ),
            requirements.VersionRequirement(
                name="pslist", component=pslist.PsList, version=(4, 0, 0)
            ),
            requirements.VersionRequirement(
                name="linuxutils", component=linux.LinuxUtilities, version=(2, 1, 0)
            ),
            requirements.ListRequirement(
                name="reference",
                description="Where the true copies are: a mounted disk, a folder with .deb files, "
                "one .deb or a tar archive. With more than one, the first that has a file wins",
                element_type=str,
                optional=True,
            ),
            requirements.StringRequirement(
                name="find",
                description="Check only this file (full path)",
                optional=True,
            ),
            requirements.BooleanRequirement(
                name="every-file",
                description="Check every cached file, not only programs, libraries and /etc",
                default=False,
                optional=True,
            ),
            requirements.BooleanRequirement(
                name="show-all",
                description="Also list files that are the same or could not be compared",
                default=False,
                optional=True,
            ),
            requirements.BooleanRequirement(
                name="dump",
                description="Save each changed file as it is in memory, and its true copy",
                default=False,
                optional=True,
            ),
        ]

    # ---- finding the files

    def _progress(self, percent: float, text: str) -> None:
        """At most ten times a second, a terminal is slow."""
        if time.monotonic() - getattr(self, "_last_progress", 0.0) > 0.1:
            self._last_progress = time.monotonic()
            self._progress_callback(percent, text)

    def _mapped_files(self) -> Dict[int, Tuple[object, object, object, List[str]]]:
        """Inode address -> (task, file, inode, names of the processes that have it mapped)."""
        mapped: Dict[int, Tuple[object, object, object, List[str]]] = {}
        for task in pslist.PsList.list_tasks(self.context, self.config["kernel"]):
            try:
                if not (task.mm and task.mm.is_readable()):
                    continue
                comm = task.comm.cast("string", max_length=16, errors="replace")
                name = f"{int(task.pid)} {comm}"
                for vma in task.mm.get_vma_iter():
                    if not (vma.vm_file and vma.vm_file.is_readable()):
                        continue
                    inode = vma.vm_file.get_inode()
                    if not inode:
                        continue
                    row = mapped.setdefault(
                        int(inode.vol.offset), (task, vma.vm_file, inode, [])
                    )
                    if name not in row[3]:
                        row[3].append(name)
            except (exceptions.InvalidAddressException, AttributeError):
                continue  # what was found of this process stays
        return mapped

    def _host_superblocks(self) -> Set[int]:
        """The filesystems the first process sees. The others belong to containers and snaps."""
        for task in pslist.PsList.list_tasks(self.context, self.config["kernel"]):
            try:
                if task.pid == 1:
                    mounts = task.nsproxy.mnt_ns.get_mount_points()
                    return {int(mount.get_mnt_sb()) for mount in mounts if mount}
            except (exceptions.InvalidAddressException, AttributeError):
                break
        return set()

    def _wanted(self, path: str, inode, reader: CacheReader) -> bool:
        if not inode.is_reg or not inode.i_size:
            return False
        if self.config["find"]:
            return path == self.config["find"]
        if not inode.i_mapping.nrpages:
            return False
        if self.config["every-file"] or path.startswith("/etc/"):
            return True
        if inode.i_mode & 0o111 or re.search(r"\.so(\.|$)", path):
            return True
        first = reader.pages(inode, first_only=True)
        return bool(first) and first[0][0][:4] == b"\x7fELF"

    def _files(self, reader: CacheReader, mapped: dict) -> Iterator[CachedFile]:
        """Files from the folders of every mounted filesystem, then files only a process still has:
        deleted ones, and the ones behind the overlay of a container."""
        host, seen = self._host_superblocks(), set()
        for item in pagecache.Files.get_inodes(
            context=self.context,
            vmlinux_module_name=self.config["kernel"],
            follow_symlinks=False,
        ):
            seen.add(int(item.inode.vol.offset))
            try:
                if self._wanted(item.path, item.inode, reader):
                    on_host = not host or int(item.superblock.vol.offset) in host
                    yield CachedFile(item.path, item.inode, on_host)
            except exceptions.InvalidAddressException:
                continue
        for address, (task, file, inode, _) in mapped.items():
            if address in seen:
                continue
            try:
                path = linux.LinuxUtilities.path_for_file(self.context, task, file)
                path = path.replace(" (deleted)", "").strip()
                if path.startswith("/") and self._wanted(path, inode, reader):
                    on_host = not host or int(inode.i_sb) in host
                    yield CachedFile(path, inode, on_host)
            except (exceptions.InvalidAddressException, AttributeError):
                continue

    # ---- the report

    def _save(self, name: str, data: bytes) -> str:
        with self.open(self.open.sanitize_filename(name)) as f:
            f.write(data)
        return f.preferred_filename

    def _dump(self, file: CachedFile, reader: CacheReader, true: Optional[TrueFile]) -> str:
        """Saves the file as it is in memory. Pages that are not cached come from the true copy."""
        size = int(file.inode.i_size)
        same_size = true is not None and true.size == size
        whole = bytearray(true.data if same_size else bytes(size))
        for index, (content, _) in reader.pages(file.inode).items():
            if index * PAGE < size:
                end = min(size, (index + 1) * PAGE)
                whole[index * PAGE : end] = content[: end - index * PAGE]
        name = f"{file.path.strip('/').replace('/', '_')}.{file.inode.vol.offset:#x}"
        if true is not None:
            self._save(name + ".true", true.data)
        return self._save(name + ".memory", bytes(whole))

    def _compare(
        self, file: CachedFile, reader: CacheReader, true: Optional[TrueFile]
    ) -> Result:
        inode, size = file.inode, int(file.inode.i_size)
        # Without a true copy of the right size only the header check runs, on the first page
        first_only = true is None or true.size != size
        pages = reader.pages(inode, first_only)
        cached = max(int(inode.i_mapping.nrpages), 0)
        if first_only and not pages:
            return Result(NO_COPY if true is None else OTHER, [])
        if first_only or len(pages) >= cached:
            cached = 0  # nothing is missing
        written = inode.get_modification_time()  # not a date when the time is 0
        mtime = int(written.timestamp()) if hasattr(written, "timestamp") else None
        pages = {i: p for i, p in pages.items() if i * PAGE < size}
        return compare_file(pages, size, mtime, true, cached, file.same_system)

    def _generator(self):
        sources = self.config["reference"] or []
        if not sources:
            vollog.warning(
                "No --reference given. Only the header check runs, and it finds only one kind of change"
            )
        reader = CacheReader(self.context, self.config["kernel"])
        self._progress(0, "Listing processes")
        mapped, files = self._mapped_files(), []
        for file in self._files(reader, mapped):
            files.append(file)
            self._progress(0, f"Listing cached files: {len(files)}")
        self._progress(0, "Reading the true copies")
        true = load_reference(sources, [file.path for file in files])
        if any(not copy.exact_names for copy in true.values()):
            vollog.warning(
                "This reference folder ignores upper and lower case, so a few Linux files are missing "
                "in it. A tar archive or the packages do not have this problem"
            )

        counts: Dict[str, int] = {}
        rows = []
        for number, file in enumerate(files):
            self._progress(100 * number / len(files), "Comparing")
            try:
                result = self._compare(file, reader, true.get(file.path))
            except (exceptions.VolatilityException, OSError) as why:
                vollog.warning(f"Could not check {file.path}: {why}")
                continue
            counts[result.verdict] = counts.get(result.verdict, 0) + 1
            is_program = any(d.place for d in result.diffs)
            # A settings file that was written is daily life, a program that was written is not
            show = result.verdict in ALARMS or (result.verdict in WRITES and is_program)
            if show or self.config["show-all"]:
                rows.append((file, result))

        order = {verdict: i for i, verdict in enumerate(ALARMS + WRITES)}
        rows.sort(key=lambda row: (order.get(row[1].verdict, 9), row[0].path))
        for file, result in rows:
            yield from self._rows(file, result, reader, true.get(file.path), mapped)
        told = ", ".join(f"{counts[v]} {v}" for v in sorted(counts))
        if self.config["find"] and not files:
            vollog.warning(f"No file with the path {self.config['find']} is in the page cache")
            return
        vollog.warning(f"Checked {len(files)} cached files: {told or 'none'}")

    def _rows(self, file, result, reader, true, mapped) -> Iterator[Tuple[int, tuple]]:
        nothing = renderers.NotApplicableValue()
        saved = nothing
        if self.config["dump"] and result.verdict in ALARMS + WRITES:
            saved = self._dump(file, reader, true)
        address = int(file.inode.vol.offset)
        users = mapped[address][3] if address in mapped else []
        total = (int(file.inode.i_size) + PAGE - 1) // PAGE
        yield 0, (
            file.path,
            result.verdict,
            file.inode.get_file_mode(),
            f"{min(int(file.inode.i_mapping.nrpages), total)} of {total}",
            sum(d.count for d in result.diffs),
            nothing,
            result.note,
            "",
            true.origin if true else "",
            ", ".join(users) or nothing,
            saved,
        )
        for d in result.diffs:
            at = d.first % PAGE
            yield 1, (
                f"page {d.index}",
                "write pending" if d.pending else "no write pending",
                nothing,
                nothing,
                d.count,
                format_hints.Hex(d.first),
                d.place,
                d.in_memory[at : at + 8].hex(" "),
                d.true[at : at + 8].hex(" "),
                nothing,
                nothing,
            )

    def run(self):
        return renderers.TreeGrid(
            [
                ("File", str),
                ("Verdict", str),
                ("Mode", str),
                ("Cached pages", str),
                ("Changed bytes", int),
                ("First change", format_hints.Hex),
                ("Where", str),
                ("In memory", str),
                ("True copy", str),
                ("Used by", str),
                ("Saved as", str),
            ],
            self._generator(),
        )
