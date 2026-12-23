import os, sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "plugins", "linux"))
import cachediff as cd


def load(sources, paths):
    """load_reference answers with the paths as they were asked for. These tests look them up without the /"""
    return {cd.clean_name(k): v for k, v in cd.load_reference(sources, paths).items()}

import io
import random
import struct
import tarfile
import tempfile
import time
import unittest

PAGE = cd.PAGE


def build_elf64_le(
    build_id: bytes = bytes(range(1, 21)),
    total_size: int = 5 * PAGE,
    note_offset: int = 0x200,
    text_offset: int = 0x1000,
    text_size: int = 0x2000,
    entry_in_text: int = 0x20,
    text_fill: int = 0x90,
) -> bytes:
    """Build a valid ELF64 little-endian file (~5 pages) with PT_LOAD, PT_NOTE, .text, .shstrtab, and section table."""
    assert len(build_id) == 20
    vaddr_base = 0x400000
    ehsize = 64
    phentsize = 56
    phnum = 2
    shentsize = 64
    shnum = 4

    note_data = struct.pack("<III", 4, len(build_id), 3) + b"GNU\x00" + build_id
    shstrtab = b"\x00.note.gnu.build-id\x00.text\x00.shstrtab\x00"
    name_note = 1
    name_text = shstrtab.index(b".text\x00")
    name_shstr = shstrtab.index(b".shstrtab\x00")

    shstrtab_offset = text_offset + text_size
    shoff = total_size - shnum * shentsize
    assert shoff >= shstrtab_offset + len(shstrtab)
    assert note_offset >= ehsize + phnum * phentsize
    assert note_offset + len(note_data) <= text_offset or note_offset >= shstrtab_offset + len(shstrtab)

    buf = bytearray(total_size)

    # ELF64 header
    e_ident = b"\x7fELF\x02\x01\x01" + b"\x00" * 9
    e_entry = vaddr_base + text_offset + entry_in_text
    struct.pack_into(
        "<16sHHIQQQIHHHHHH",
        buf,
        0,
        e_ident,
        2,  # ET_EXEC
        62,  # EM_X86_64
        1,  # EV_CURRENT
        e_entry,
        ehsize,  # e_phoff
        shoff,  # e_shoff
        0,  # e_flags
        ehsize,
        phentsize,
        phnum,
        shentsize,
        shnum,
        3,  # e_shstrndx
    )

    # Program headers: PT_LOAD and PT_NOTE
    load_end = max(text_offset + text_size, note_offset + len(note_data))
    struct.pack_into(
        "<IIQQQQQQ",
        buf,
        ehsize,
        1,  # PT_LOAD
        5,  # PF_R | PF_X
        0,  # p_offset
        vaddr_base,  # p_vaddr
        vaddr_base,  # p_paddr
        load_end,  # p_filesz
        load_end,  # p_memsz
        PAGE,  # p_align
    )
    struct.pack_into(
        "<IIQQQQQQ",
        buf,
        ehsize + phentsize,
        4,  # PT_NOTE
        4,  # PF_R
        note_offset,
        vaddr_base + note_offset,
        vaddr_base + note_offset,
        len(note_data),
        len(note_data),
        4,
    )

    # Note, .text, .shstrtab
    buf[note_offset : note_offset + len(note_data)] = note_data
    buf[text_offset : text_offset + text_size] = bytes([text_fill]) * text_size
    buf[shstrtab_offset : shstrtab_offset + len(shstrtab)] = shstrtab

    # Section headers: NULL, .note.gnu.build-id, .text, .shstrtab
    # Index 0 is already all zeroes (SHT_NULL).
    struct.pack_into(
        "<IIQQQQIIQQ",
        buf,
        shoff + 1 * shentsize,
        name_note,
        7,  # SHT_NOTE
        2,  # SHF_ALLOC
        vaddr_base + note_offset,
        note_offset,
        len(note_data),
        0,
        0,
        4,
        0,
    )
    struct.pack_into(
        "<IIQQQQIIQQ",
        buf,
        shoff + 2 * shentsize,
        name_text,
        1,  # SHT_PROGBITS
        6,  # SHF_ALLOC | SHF_EXECINSTR
        vaddr_base + text_offset,
        text_offset,
        text_size,
        0,
        0,
        16,
        0,
    )
    struct.pack_into(
        "<IIQQQQIIQQ",
        buf,
        shoff + 3 * shentsize,
        name_shstr,
        3,  # SHT_STRTAB
        0,
        0,
        shstrtab_offset,
        len(shstrtab),
        0,
        0,
        1,
        0,
    )
    return bytes(buf)


def build_tiny_elf64_le(size: int = 200) -> bytes:
    """Build a tiny valid stripped ELF64 LE (header + 1 PT_LOAD, no sections)."""
    ehsize = 64
    phentsize = 56
    assert size >= ehsize + phentsize
    buf = bytearray(size)
    vaddr_base = 0x400000
    e_ident = b"\x7fELF\x02\x01\x01" + b"\x00" * 9
    struct.pack_into(
        "<16sHHIQQQIHHHHHH",
        buf,
        0,
        e_ident,
        2,
        62,
        1,
        vaddr_base + ehsize + phentsize,
        ehsize,
        0,  # e_shoff
        0,
        ehsize,
        phentsize,
        1,  # e_phnum
        0,  # e_shentsize
        0,  # e_shnum
        0,  # e_shstrndx
    )
    struct.pack_into(
        "<IIQQQQQQ",
        buf,
        ehsize,
        1,  # PT_LOAD
        5,  # PF_R | PF_X
        0,
        vaddr_base,
        vaddr_base,
        size,
        size,
        PAGE,
    )
    buf[ehsize + phentsize :] = b"\x90" * (size - ehsize - phentsize)
    return bytes(buf)


def build_elf32_be(
    build_id: bytes = bytes(range(21, 41)),
    total_size: int = 5 * PAGE,
    note_offset: int = 0x200,
    text_offset: int = 0x1000,
    text_size: int = 0x2000,
    entry_in_text: int = 0x44,
) -> bytes:
    """Build a valid ELF32 big-endian file with PT_LOAD, PT_NOTE, .text, .shstrtab, and section table."""
    assert len(build_id) == 20
    vaddr_base = 0x10000000
    ehsize = 52
    phentsize = 32
    phnum = 2
    shentsize = 40
    shnum = 4

    note_data = struct.pack(">III", 4, len(build_id), 3) + b"GNU\x00" + build_id
    shstrtab = b"\x00.note.gnu.build-id\x00.text\x00.shstrtab\x00"
    name_note = 1
    name_text = shstrtab.index(b".text\x00")
    name_shstr = shstrtab.index(b".shstrtab\x00")

    shstrtab_offset = text_offset + text_size
    shoff = total_size - shnum * shentsize
    assert shoff >= shstrtab_offset + len(shstrtab)

    buf = bytearray(total_size)

    # ELF32 big-endian header
    e_ident = b"\x7fELF\x01\x02\x01" + b"\x00" * 9
    e_entry = vaddr_base + text_offset + entry_in_text
    struct.pack_into(
        ">16sHHIIIIIHHHHHH",
        buf,
        0,
        e_ident,
        2,  # ET_EXEC
        20,  # EM_PPC
        1,  # EV_CURRENT
        e_entry,
        ehsize,  # e_phoff
        shoff,  # e_shoff
        0,  # e_flags
        ehsize,
        phentsize,
        phnum,
        shentsize,
        shnum,
        3,  # e_shstrndx
    )

    # Program headers: PT_LOAD and PT_NOTE (p_type, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_flags, p_align)
    load_end = text_offset + text_size
    struct.pack_into(
        ">IIIIIIII",
        buf,
        ehsize,
        1,  # PT_LOAD
        0,
        vaddr_base,
        vaddr_base,
        load_end,
        load_end,
        5,  # PF_R | PF_X
        PAGE,
    )
    struct.pack_into(
        ">IIIIIIII",
        buf,
        ehsize + phentsize,
        4,  # PT_NOTE
        note_offset,
        vaddr_base + note_offset,
        vaddr_base + note_offset,
        len(note_data),
        len(note_data),
        4,  # PF_R
        4,
    )

    # Note, .text, .shstrtab
    buf[note_offset : note_offset + len(note_data)] = note_data
    buf[text_offset : text_offset + text_size] = b"\x60\x00\x00\x00" * (text_size // 4)
    buf[shstrtab_offset : shstrtab_offset + len(shstrtab)] = shstrtab

    # Section headers (sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size, sh_link, sh_info, sh_addralign, sh_entsize)
    struct.pack_into(
        ">IIIIIIIIII",
        buf,
        shoff + 1 * shentsize,
        name_note,
        7,  # SHT_NOTE
        2,  # SHF_ALLOC
        vaddr_base + note_offset,
        note_offset,
        len(note_data),
        0,
        0,
        4,
        0,
    )
    struct.pack_into(
        ">IIIIIIIIII",
        buf,
        shoff + 2 * shentsize,
        name_text,
        1,  # SHT_PROGBITS
        6,  # SHF_ALLOC | SHF_EXECINSTR
        vaddr_base + text_offset,
        text_offset,
        text_size,
        0,
        0,
        4,
        0,
    )
    struct.pack_into(
        ">IIIIIIIIII",
        buf,
        shoff + 3 * shentsize,
        name_shstr,
        3,  # SHT_STRTAB
        0,
        0,
        shstrtab_offset,
        len(shstrtab),
        0,
        0,
        1,
        0,
    )
    return bytes(buf)


def build_tar_bytes(entries, compression: str = "xz") -> bytes:
    """Build tar archive bytes compressed with xz, gz, or zst.

    Each entry is either:
      ("file", name, data_bytes, mtime)
      ("link", name, target_name, mtime)
    """
    buf = io.BytesIO()
    if compression == "zst":
        from compression import zstd

        mode = "w"
    elif compression in ("xz", "gz"):
        mode = f"w:{compression}"
    else:
        raise ValueError(f"unsupported compression: {compression}")

    with tarfile.open(fileobj=buf, mode=mode) as tar:
        for entry in entries:
            kind = entry[0]
            if kind == "file":
                _, name, data, mtime = entry
                info = tarfile.TarInfo(name=name)
                info.size = len(data)
                info.mtime = mtime
                info.type = tarfile.REGTYPE
                tar.addfile(info, io.BytesIO(data))
            elif kind == "link":
                _, name, target, mtime = entry
                info = tarfile.TarInfo(name=name)
                info.mtime = mtime
                info.type = tarfile.LNKTYPE
                info.linkname = target
                tar.addfile(info)
            else:
                raise ValueError(f"unknown entry kind: {kind}")

    raw = buf.getvalue()
    if compression == "zst":
        from compression import zstd

        return zstd.compress(raw)
    return raw


def _ar_entry(name: str, payload: bytes) -> bytes:
    header = (
        f"{name:<16}"
        f"{'0':<12}"
        f"{'0':<6}"
        f"{'0':<6}"
        f"{'100644':<8}"
        f"{len(payload):<10}"
        "`\n"
    ).encode("ascii")
    assert len(header) == 60
    pad = b"\n" if len(payload) % 2 else b""
    return header + payload + pad


def build_deb(path: str, entries, compression: str = "xz") -> None:
    """Write a valid .deb (ar archive with debian-binary, control.tar.xz, data.tar.<compression>)."""
    control = build_tar_bytes(
        [("file", "./control", b"Package: sample\nVersion: 1.0\nArchitecture: amd64\n", 1700000000)],
        compression="xz",
    )
    data_tar = build_tar_bytes(entries, compression=compression)
    archive = (
        b"!<arch>\n"
        + _ar_entry("debian-binary", b"2.0\n")
        + _ar_entry("control.tar.xz", control)
        + _ar_entry(f"data.tar.{compression}", data_tar)
    )
    with open(path, "wb") as f:
        f.write(archive)


def to_pages(data: bytes, dirty=(), only=None):
    """Split file bytes into 4096-byte cached pages, zero-padding a short final page."""
    dirty_set = set(dirty)
    pages = {}
    total_pages = (len(data) + PAGE - 1) // PAGE
    for idx in range(total_pages):
        if only is not None and idx not in only:
            continue
        chunk = data[idx * PAGE : (idx + 1) * PAGE]
        if len(chunk) < PAGE:
            chunk = chunk + b"\x00" * (PAGE - len(chunk))
        pages[idx] = (chunk, idx in dirty_set)
    return pages


def flip_byte(data: bytes, offset: int) -> bytes:
    buf = bytearray(data)
    buf[offset] ^= 0xFF
    return bytes(buf)


def exercise_elf(data: bytes) -> None:
    elf = cd.Elf(data)
    if elf.ok:
        list(elf.segments())
        elf.build_id()
        elf.end()
        elf.entry_offset()
        elf.sections()


class TestCompare(unittest.TestCase):
    # ---- Case 1: same bytes ----

    def test_same_bytes_all_pages(self):
        elf_bytes = build_elf64_le()
        mtime = 1700000000
        true = cd.TrueFile(elf_bytes, mtime, "disk")
        result = cd.compare_file(to_pages(elf_bytes), len(elf_bytes), mtime, true)
        self.assertEqual(result.verdict, cd.SAME)
        self.assertEqual(result.diffs, [])

    def test_same_bytes_partial_pages(self):
        elf_bytes = build_elf64_le()
        mtime = 1700000000
        true = cd.TrueFile(elf_bytes, mtime, "disk")
        result = cd.compare_file(
            to_pages(elf_bytes, only={0, 2}), len(elf_bytes), mtime, true
        )
        self.assertEqual(result.verdict, cd.SAME)
        self.assertEqual(result.diffs, [])

    def test_same_bytes_short_last_page_zero_padded(self):
        short_size = 4 * PAGE + 512
        elf_bytes = build_elf64_le(total_size=short_size)
        mtime = 1700000000
        true = cd.TrueFile(elf_bytes, mtime, "disk")
        pages = to_pages(elf_bytes)
        self.assertEqual(len(pages[4][0]), PAGE)
        self.assertEqual(pages[4][0][512:], b"\x00" * (PAGE - 512))
        result = cd.compare_file(pages, short_size, mtime, true)
        self.assertEqual(result.verdict, cd.SAME)
        self.assertEqual(result.diffs, [])

    # ---- Case 2: 1 byte changed in .text -> MEMORY_ONLY ----

    def test_one_byte_changed_in_text_memory_only(self):
        elf_bytes = build_elf64_le()
        mtime = 1700000000
        target = 0x1500  # inside .text, well away from entry point at 0x1020
        patched = flip_byte(elf_bytes, target)
        true = cd.TrueFile(elf_bytes, mtime, "disk")

        result = cd.compare_file(to_pages(patched), len(elf_bytes), mtime, true)
        self.assertEqual(result.verdict, cd.MEMORY_ONLY)
        self.assertEqual(len(result.diffs), 1)
        diff = result.diffs[0]
        self.assertEqual(diff.count, 1)
        self.assertEqual(diff.first, target)
        self.assertEqual(diff.place, ".text")
        self.assertFalse(diff.pending)

    # ---- Case 3: same with dirty flag -> PENDING ----

    def test_one_byte_changed_in_text_dirty_is_pending(self):
        elf_bytes = build_elf64_le()
        mtime = 1700000000
        target = 0x1500
        patched = flip_byte(elf_bytes, target)
        true = cd.TrueFile(elf_bytes, mtime, "disk")

        result = cd.compare_file(
            to_pages(patched, dirty={target // PAGE}), len(elf_bytes), mtime + 5, true
        )
        self.assertEqual(result.verdict, cd.PENDING)
        self.assertEqual(len(result.diffs), 1)
        self.assertEqual(result.diffs[0].count, 1)
        self.assertEqual(result.diffs[0].first, target)
        self.assertEqual(result.diffs[0].place, ".text")
        self.assertTrue(result.diffs[0].pending)

    # ---- Case 4: same with another mtime -> CHANGED ----

    def test_one_byte_changed_in_text_other_mtime_is_changed(self):
        elf_bytes = build_elf64_le()
        mtime = 1700000000
        target = 0x1500
        patched = flip_byte(elf_bytes, target)
        true = cd.TrueFile(elf_bytes, mtime, "disk")

        result = cd.compare_file(to_pages(patched), len(elf_bytes), mtime + 60, true)
        self.assertEqual(result.verdict, cd.CHANGED)
        self.assertEqual(len(result.diffs), 1)
        self.assertEqual(result.diffs[0].count, 1)
        self.assertEqual(result.diffs[0].first, target)
        self.assertEqual(result.diffs[0].place, ".text")

    # ---- Case 5: changed bytes at entry point ----

    def test_changed_bytes_at_entry_point(self):
        elf_bytes = build_elf64_le(text_offset=0x1000, entry_in_text=0x20)
        entry_off = cd.Elf(elf_bytes).entry_offset()
        self.assertEqual(entry_off, 0x1020)

        mtime = 1700000000
        buf = bytearray(elf_bytes)
        buf[entry_off : entry_off + 4] = b"\xcc\xcc\xcc\xcc"
        true = cd.TrueFile(elf_bytes, mtime, "disk")

        result = cd.compare_file(to_pages(bytes(buf)), len(elf_bytes), mtime, true)
        self.assertEqual(result.verdict, cd.MEMORY_ONLY)
        self.assertEqual(len(result.diffs), 1)
        self.assertIn("entry point", result.diffs[0].place)

    # ---- Case 6: change in ELF header and in program headers ----

    def test_change_in_elf_header_place(self):
        elf_bytes = build_elf64_le()
        mtime = 1700000000
        patched = flip_byte(elf_bytes, 48)  # e_flags inside 64-byte ELF header
        true = cd.TrueFile(elf_bytes, mtime, "disk")

        result = cd.compare_file(to_pages(patched), len(elf_bytes), mtime, true)
        self.assertEqual(result.verdict, cd.MEMORY_ONLY)
        self.assertEqual(len(result.diffs), 1)
        self.assertEqual(result.diffs[0].place, "ELF header")

    def test_change_in_program_headers_place(self):
        elf_bytes = build_elf64_le()
        mtime = 1700000000
        patched = flip_byte(elf_bytes, 64 + 4)  # p_flags of first program header
        true = cd.TrueFile(elf_bytes, mtime, "disk")

        result = cd.compare_file(to_pages(patched), len(elf_bytes), mtime, true)
        self.assertEqual(result.verdict, cd.MEMORY_ONLY)
        self.assertEqual(len(result.diffs), 1)
        self.assertEqual(result.diffs[0].place, "program headers")

    # ---- Case 7: other size, other build ID, uncached build ID page ----

    def test_other_size_is_other(self):
        elf_bytes = build_elf64_le(total_size=5 * PAGE)
        mtime = 1700000000
        true = cd.TrueFile(elf_bytes, mtime, "disk")

        other_elf = build_elf64_le(total_size=5 * PAGE + 256)
        result = cd.compare_file(to_pages(other_elf), len(other_elf), mtime, true)
        self.assertEqual(result.verdict, cd.OTHER)

    def test_other_build_id_same_size_is_other(self):
        elf_a = build_elf64_le(build_id=b"\x11" * 20)
        elf_b = build_elf64_le(build_id=b"\x22" * 20)
        self.assertEqual(len(elf_a), len(elf_b))
        mtime = 1700000000
        true = cd.TrueFile(elf_a, mtime, "disk")

        result = cd.compare_file(to_pages(elf_b), len(elf_b), mtime + 5, true)
        self.assertEqual(result.verdict, cd.OTHER)

    def test_changed_build_id_does_not_hide_a_change(self):
        """Somebody who changes a program could change its build number too, to look like an update."""
        elf_a = build_elf64_le(build_id=b"\x11" * 20)
        elf_b = build_elf64_le(build_id=b"\x22" * 20)
        pages, when = to_pages(elf_b), 1700000000
        result = cd.compare_file(pages, len(elf_b), when, cd.TrueFile(elf_a, when, "disk"))
        self.assertEqual(result.verdict, cd.MEMORY_ONLY)
        self.assertIn("build 2222", result.note)
        # In a folder that mixes up README and readme the true copy itself can be the wrong file
        unsure = cd.TrueFile(elf_a, when, "disk", exact_names=False)
        self.assertEqual(cd.compare_file(pages, len(elf_b), when, unsure).verdict, cd.OTHER)

    def test_build_id_page_not_cached_judged_by_bytes(self):
        mtime = 1700000000
        # Subcase A: build ID on page 0, page 0 not cached, .text on page 1 changed
        elf_bytes = build_elf64_le(note_offset=0x200, text_offset=0x1000)
        patched = flip_byte(elf_bytes, 0x1500)
        true = cd.TrueFile(elf_bytes, mtime, "disk")
        result = cd.compare_file(
            to_pages(patched, only={1}), len(elf_bytes), mtime, true
        )
        self.assertEqual(result.verdict, cd.MEMORY_ONLY)
        self.assertEqual(result.diffs[0].first, 0x1500)

        # Subcase B: page 0 cached, build ID on page 1 not cached, .text on page 2 changed
        elf_b = build_elf64_le(note_offset=0x1000, text_offset=0x2000, text_size=0x1000)
        patched_b = flip_byte(elf_b, 0x2500)
        true_b = cd.TrueFile(elf_b, mtime, "disk")
        result_b = cd.compare_file(
            to_pages(patched_b, only={0, 2}), len(elf_b), mtime, true_b
        )
        self.assertEqual(result_b.verdict, cd.MEMORY_ONLY)
        self.assertEqual(result_b.diffs[0].first, 0x2500)

    # ---- Case 8: no true copy, no pages ----

    def test_no_true_copy_is_no_copy(self):
        elf_bytes = build_elf64_le()
        result = cd.compare_file(to_pages(elf_bytes), len(elf_bytes), 1700000000, None)
        self.assertEqual(result.verdict, cd.NO_COPY)

    def test_no_pages_is_no_page(self):
        elf_bytes = build_elf64_le()
        true = cd.TrueFile(elf_bytes, 1700000000, "disk")
        self.assertEqual(
            cd.compare_file({}, len(elf_bytes), 1700000000, true).verdict, cd.NO_PAGE
        )
        self.assertEqual(
            cd.compare_file({}, len(elf_bytes), 1700000000, None).verdict, cd.NO_PAGE
        )

    # ---- Case 9: tiny ELF laid over page 0 (ODD detection) ----

    def test_tiny_elf_over_page0_with_true_copy_is_memory_only(self):
        five_page = build_elf64_le()
        tiny = build_tiny_elf64_le(200)
        mtime = 1700000000
        overlaid = tiny + five_page[len(tiny) :]
        true = cd.TrueFile(five_page, mtime, "disk")

        result = cd.compare_file(to_pages(overlaid), len(five_page), mtime, true)
        self.assertEqual(result.verdict, cd.MEMORY_ONLY)

    def test_tiny_elf_over_page0_without_true_copy_is_odd(self):
        five_page = build_elf64_le()
        tiny = build_tiny_elf64_le(200)
        overlaid = tiny + five_page[len(tiny) :]

        result = cd.compare_file(to_pages(overlaid), len(five_page), 1700000000, None)
        self.assertEqual(result.verdict, cd.ODD)
        self.assertTrue(result.note)

    def test_normal_file_without_true_copy_not_odd(self):
        five_page = build_elf64_le()
        result = cd.compare_file(to_pages(five_page), len(five_page), 1700000000, None)
        self.assertNotEqual(result.verdict, cd.ODD)
        self.assertEqual(result.verdict, cd.NO_COPY)

    def test_small_stripped_elf_matching_size_not_odd(self):
        tiny = build_tiny_elf64_le(200)
        result = cd.compare_file(to_pages(tiny), len(tiny), 1700000000, None)
        self.assertNotEqual(result.verdict, cd.ODD)
        self.assertEqual(result.verdict, cd.NO_COPY)

    # ---- Case 10: text file like /etc/passwd ----

    def test_text_file_one_byte_changed(self):
        passwd = (
            b"root:x:0:0:root:/root:/bin/bash\n"
            b"daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
        )
        patched = bytearray(passwd)
        patched[5] = ord("y")
        patched = bytes(patched)
        mtime = 1700000000
        true = cd.TrueFile(passwd, mtime, "disk")

        result = cd.compare_file(to_pages(patched), len(passwd), mtime, true)
        self.assertEqual(result.verdict, cd.MEMORY_ONLY)
        self.assertEqual(len(result.diffs), 1)
        self.assertEqual(result.diffs[0].count, 1)
        self.assertEqual(result.diffs[0].first, 5)
        self.assertEqual(result.diffs[0].place, "")

    # ---- Case 11: same_name ----

    def test_spellings(self):
        for name in ("./bin/su", "/bin/su", "bin/su"):
            self.assertEqual(cd.spellings(name), ["bin/su", "usr/bin/su"])
        self.assertEqual(cd.spellings("/usr/bin/su"), ["usr/bin/su", "bin/su"])
        self.assertEqual(cd.spellings("/binaries/x"), ["binaries/x"])
        self.assertEqual(cd.spellings("/usr/share/x"), ["usr/share/x"])
        self.assertEqual(cd.spellings("/@/etc/passwd"), ["@/etc/passwd", "etc/passwd"])

    # ---- Case 12: load_reference ----

    def test_load_reference_folder(self):
        with tempfile.TemporaryDirectory() as tmp:
            os.makedirs(os.path.join(tmp, "usr", "bin"))
            os.makedirs(os.path.join(tmp, "etc"))
            with open(os.path.join(tmp, "usr", "bin", "tool"), "wb") as f:
                f.write(b"TOOL_DATA")
            with open(os.path.join(tmp, "etc", "passwd"), "wb") as f:
                f.write(b"PASSWD_DATA")

            found = load([tmp], ["/usr/bin/tool", "/etc/passwd"])
            self.assertEqual(found["usr/bin/tool"].data, b"TOOL_DATA")
            self.assertEqual(found["etc/passwd"].data, b"PASSWD_DATA")

    def test_load_reference_folder_bin_spelling(self):
        with tempfile.TemporaryDirectory() as tmp:
            os.makedirs(os.path.join(tmp, "bin"))
            with open(os.path.join(tmp, "bin", "su"), "wb") as f:
                f.write(b"SU_BINARY")

            found = load([tmp], ["/usr/bin/su"])
            self.assertIn("usr/bin/su", found)
            self.assertEqual(found["usr/bin/su"].data, b"SU_BINARY")

            found2 = load([tmp], ["/bin/su"])
            self.assertIn("bin/su", found2)
            self.assertEqual(found2["bin/su"].data, b"SU_BINARY")

    def test_load_reference_folder_link_outside_not_read(self):
        with tempfile.TemporaryDirectory() as outer:
            root = os.path.join(outer, "root")
            outside = os.path.join(outer, "outside")
            os.makedirs(os.path.join(root, "etc"))
            os.makedirs(outside)
            with open(os.path.join(root, "etc", "ok"), "wb") as f:
                f.write(b"INSIDE_OK")
            secret = os.path.join(outside, "secret")
            with open(secret, "wb") as f:
                f.write(b"OUTSIDE_SECRET")

            outside_paths = []
            file_link = os.path.join(root, "etc", "secret")
            dir_link = os.path.join(root, "escape_dir")
            try:
                os.symlink(secret, file_link)
                os.symlink(outside, dir_link, target_is_directory=True)
                outside_paths.extend(["/etc/secret", "/escape_dir/secret"])
            except OSError:
                if os.name == "nt":
                    import _winapi

                    _winapi.CreateJunction(outside, dir_link)
                    outside_paths.append("/escape_dir/secret")
                else:
                    raise

            # Confirm the link actually resolves to the outside file via normal OS access
            self.assertTrue(os.path.isfile(os.path.join(dir_link, "secret")))

            found = load([root], ["/etc/ok"] + outside_paths)
            self.assertEqual(found["etc/ok"].data, b"INSIDE_OK")
            for path in outside_paths:
                self.assertNotIn(cd.clean_name(path), found)

    def test_load_reference_deb_xz(self):
        with tempfile.TemporaryDirectory() as tmp:
            deb = os.path.join(tmp, "pkg.deb")
            build_deb(deb, [("file", "./usr/bin/app", b"XZ_APP", 1700000100)], "xz")
            found = load([deb], ["/usr/bin/app"])
            self.assertEqual(found["usr/bin/app"].data, b"XZ_APP")
            self.assertEqual(found["usr/bin/app"].mtime, 1700000100)

    def test_load_reference_deb_gz(self):
        with tempfile.TemporaryDirectory() as tmp:
            deb = os.path.join(tmp, "pkg.deb")
            build_deb(deb, [("file", "./usr/bin/app", b"GZ_APP", 1700000200)], "gz")
            found = load([deb], ["/usr/bin/app"])
            self.assertEqual(found["usr/bin/app"].data, b"GZ_APP")
            self.assertEqual(found["usr/bin/app"].mtime, 1700000200)

    def test_load_reference_deb_zst(self):
        try:
            from compression import zstd  # noqa: F401
        except ImportError:
            self.skipTest("compression.zstd is not available")

        with tempfile.TemporaryDirectory() as tmp:
            deb = os.path.join(tmp, "pkg.deb")
            build_deb(deb, [("file", "./usr/bin/app", b"ZST_APP", 1700000300)], "zst")
            found = load([deb], ["/usr/bin/app"])
            self.assertEqual(found["usr/bin/app"].data, b"ZST_APP")
            self.assertEqual(found["usr/bin/app"].mtime, 1700000300)

    def test_load_reference_folder_of_debs(self):
        with tempfile.TemporaryDirectory() as tmp:
            build_deb(
                os.path.join(tmp, "a.deb"),
                [("file", "./usr/bin/one", b"ONE", 1700000001)],
                "xz",
            )
            build_deb(
                os.path.join(tmp, "b.deb"),
                [("file", "./bin/two", b"TWO", 1700000002)],
                "gz",
            )
            found = load([tmp], ["/usr/bin/one", "/usr/bin/two"])
            self.assertEqual(found["usr/bin/one"].data, b"ONE")
            self.assertEqual(found["usr/bin/two"].data, b"TWO")

    def test_load_reference_tar_gz(self):
        with tempfile.TemporaryDirectory() as tmp:
            tgz = os.path.join(tmp, "rootfs.tar.gz")
            raw = build_tar_bytes(
                [("file", "./etc/hosts", b"127.0.0.1 localhost\n", 1700000400)],
                compression="gz",
            )
            with open(tgz, "wb") as f:
                f.write(raw)

            found = load([tgz], ["/etc/hosts"])
            self.assertEqual(found["etc/hosts"].data, b"127.0.0.1 localhost\n")
            self.assertEqual(found["etc/hosts"].mtime, 1700000400)

    def test_load_reference_hard_link_target_not_asked_for(self):
        with tempfile.TemporaryDirectory() as tmp:
            deb = os.path.join(tmp, "links.deb")
            build_deb(
                deb,
                [
                    ("file", "./usr/bin/real", b"SHARED_BINARY", 1700000500),
                    ("link", "./usr/bin/alias", "./usr/bin/real", 1700000500),
                ],
                "xz",
            )
            found = load([deb], ["/usr/bin/alias"])
            self.assertEqual(found["usr/bin/alias"].data, b"SHARED_BINARY")
            self.assertNotIn("usr/bin/real", found)

    def test_load_reference_first_source_wins(self):
        with tempfile.TemporaryDirectory() as tmp:
            first = os.path.join(tmp, "first.deb")
            second = os.path.join(tmp, "second.deb")
            build_deb(first, [("file", "./usr/bin/app", b"FIRST", 1)], "xz")
            build_deb(second, [("file", "./usr/bin/app", b"SECOND", 2)], "xz")

            found = load([first, second], ["/usr/bin/app"])
            self.assertEqual(found["usr/bin/app"].data, b"FIRST")
            self.assertEqual(found["usr/bin/app"].origin, "first.deb")

    def test_load_reference_broken_deb_warns_and_continues(self):
        with tempfile.TemporaryDirectory() as tmp:
            broken = os.path.join(tmp, "01_broken.deb")
            with open(broken, "wb") as f:
                f.write(b"!<arch>\n" + _ar_entry("data.tar.xz", b"not valid xz"))
            good = os.path.join(tmp, "02_good.deb")
            build_deb(good, [("file", "./usr/bin/ok", b"GOOD_DATA", 1700000600)], "xz")

            with self.assertLogs(cd.vollog, level="WARNING") as logs:
                found = load([tmp], ["/usr/bin/ok"])
            self.assertEqual(found["usr/bin/ok"].data, b"GOOD_DATA")
            self.assertTrue(any("01_broken.deb" in msg for msg in logs.output))

    def test_load_reference_missing_path_raises(self):
        with tempfile.TemporaryDirectory() as tmp:
            missing = os.path.join(tmp, "does_not_exist.deb")
            with self.assertRaises(FileNotFoundError):
                load([missing], ["/usr/bin/app"])

    # ---- Case 13: Elf robustness and speed ----

    def test_elf_random_bytes(self):
        rng = random.Random(2026)
        t0 = time.monotonic()
        for size in [0, 1, 16, 51, 52, 63, 64, 128, 512, 4096]:
            for _ in range(20):
                exercise_elf(rng.randbytes(size))
        for prefix in (b"\x7fELF\x02\x01", b"\x7fELF\x01\x02"):
            for _ in range(50):
                exercise_elf(prefix + rng.randbytes(256))
        self.assertLess(time.monotonic() - t0, 1.0)

    def test_elf_cut_off_every_length_0_to_300(self):
        elf64 = build_elf64_le()
        elf32 = build_elf32_be()
        t0 = time.monotonic()
        for n in range(0, 301):
            exercise_elf(elf64[:n])
            exercise_elf(elf32[:n])
        self.assertLess(time.monotonic() - t0, 1.0)

    @staticmethod
    def _make_elf64_header(
        e_entry=0,
        e_phoff=0,
        e_shoff=0,
        e_phentsize=56,
        e_phnum=0,
        e_shentsize=64,
        e_shnum=0,
        e_shstrndx=0,
        tail=b"",
    ) -> bytes:
        e_ident = b"\x7fELF\x02\x01\x01" + b"\x00" * 9
        hdr = struct.pack(
            "<16sHHIQQQIHHHHHH",
            e_ident,
            2,
            62,
            1,
            e_entry,
            e_phoff,
            e_shoff,
            0,
            64,
            e_phentsize,
            e_phnum,
            e_shentsize,
            e_shnum,
            e_shstrndx,
        )
        return hdr + tail

    def test_elf_absurd_phnum_65535(self):
        pt_note_body = (
            struct.pack("<IIQQQQQQ", 4, 4, 128, 0, 0, PAGE, PAGE, 4)
            + b"\x00" * 8
            + bytes(PAGE)
        )
        t0 = time.monotonic()
        exercise_elf(self._make_elf64_header(e_phoff=64, e_phnum=65535, e_phentsize=56))
        exercise_elf(
            self._make_elf64_header(
                e_phoff=64, e_phnum=65535, e_phentsize=0, tail=pt_note_body
            )
        )
        self.assertLess(time.monotonic() - t0, 1.0)

    def test_elf_absurd_phoff_near_2_64(self):
        near_u64 = (1 << 64) - 16
        t0 = time.monotonic()
        exercise_elf(
            self._make_elf64_header(e_phoff=near_u64, e_phnum=65535, e_phentsize=56)
        )
        self.assertLess(time.monotonic() - t0, 1.0)

    def test_elf_absurd_shoff_near_2_64(self):
        near_u64 = (1 << 64) - 16
        t0 = time.monotonic()
        exercise_elf(
            self._make_elf64_header(e_shoff=near_u64, e_shnum=65535, e_shentsize=64)
        )
        self.assertLess(time.monotonic() - t0, 1.0)

    def test_elf_absurd_segment_and_shstr_offsets_near_2_64(self):
        near_u64 = (1 << 64) - 16
        sh_near_u64_strtab = struct.pack(
            "<IIQQQQIIQQ", 0, 3, 0, 0, near_u64, 10, 0, 0, 1, 0
        )
        t0 = time.monotonic()
        exercise_elf(
            self._make_elf64_header(
                e_phoff=64,
                e_phnum=1,
                e_phentsize=56,
                tail=struct.pack(
                    "<IIQQQQQQ", 4, 4, near_u64, near_u64, near_u64, near_u64, near_u64, 4
                ),
            )
        )
        exercise_elf(
            self._make_elf64_header(
                e_shoff=64,
                e_shnum=1,
                e_shentsize=64,
                e_shstrndx=0,
                tail=sh_near_u64_strtab,
            )
        )
        self.assertLess(time.monotonic() - t0, 1.0)

    # ---- Case 14: ELF32 big-endian ----

    def test_elf32_big_endian(self):
        bid = bytes(range(0xA0, 0xA0 + 20))
        data = build_elf32_be(
            build_id=bid, note_offset=0x200, text_offset=0x1000, text_size=0x2000, entry_in_text=0x44
        )
        elf = cd.Elf(data)
        self.assertTrue(elf.ok)
        self.assertEqual(elf.entry_offset(), 0x1044)
        self.assertEqual(elf.build_id(), bid.hex())

        shstrtab_len = len(b"\x00.note.gnu.build-id\x00.text\x00.shstrtab\x00")
        self.assertEqual(
            elf.sections(),
            [
                (0x200, 0x200 + 36, ".note.gnu.build-id"),
                (0x1000, 0x3000, ".text"),
                (0x3000, 0x3000 + shstrtab_len, ".shstrtab"),
            ],
        )


class TestRules(unittest.TestCase):
    """What is an alarm and what is daily life."""

    when = 1700000000

    def check(self, mtime=None, dirty=(), true_mtime=None, change=0x1500, **more):
        good = build_elf64_le()
        true = cd.TrueFile(good, self.when if true_mtime is None else true_mtime, "disk")
        pages = to_pages(flip_byte(good, change) if change else good, dirty=dirty)
        mtime = self.when if mtime is None else mtime
        return cd.compare_file(pages, len(good), mtime, true, **more)

    def test_same_time_is_an_alarm_even_when_a_write_is_pending(self):
        """Files in a tmpfs are always waiting to be written, there is no disk under them."""
        self.assertEqual(self.check(dirty={1}).verdict, cd.MEMORY_ONLY)

    def test_a_time_of_zero_or_one_says_nothing(self):
        for when in (0, 1):
            self.assertEqual(self.check(mtime=when, true_mtime=when).verdict, cd.CHANGED)

    def test_unknown_time(self):
        good = build_elf64_le()
        true = cd.TrueFile(good, None, "disk")
        pages = to_pages(flip_byte(good, 0x1500))
        self.assertEqual(cd.compare_file(pages, len(good), None, true).verdict, cd.CHANGED)

    def test_containers(self):
        other = self.check(mtime=self.when + 9, same_system=False)
        self.assertEqual(other.verdict, cd.CHANGED)  # the build number is the same
        same = self.check(same_system=False)
        self.assertEqual(same.verdict, cd.MEMORY_ONLY)
        ids = b"a" * 32, b"b" * 32  # /etc/machine-id of a container and of the host
        result = cd.compare_file(
            {0: (ids[0].ljust(PAGE, b"\0"), False)}, 32, 5000, cd.TrueFile(ids[1], 9000, "x"), 0, False
        )
        self.assertEqual(result.verdict, cd.OTHER_SYSTEM)

    def test_missing_pages_are_never_called_the_same(self):
        self.assertEqual(self.check(change=0, cached=500).verdict, cd.PARTIAL)
        found = self.check(cached=500)
        self.assertEqual(found.verdict, cd.MEMORY_ONLY)
        self.assertIn("of 500", found.note)

    def test_small_program_over_a_big_one_with_a_new_time(self):
        good, tiny = build_elf64_le(), build_tiny_elf64_le()
        pages = to_pages(tiny + good[len(tiny):])
        result = cd.compare_file(pages, len(good), 5, cd.TrueFile(good, self.when, "disk"))
        self.assertEqual(result.verdict, cd.ODD)


class TestVersions(unittest.TestCase):
    def test_order(self):
        """The order of dpkg --compare-versions."""
        right = ["1.0~rc1", "1.0", "1.0-1", "1.0-1+b1", "1.0-1.1", "1.0-2", "1.0a", "1.2", "1.10", "1:0.5"]
        self.assertEqual(sorted(reversed(right), key=cd.version_key), right)

    def test_the_newest_package_wins(self):
        with tempfile.TemporaryDirectory() as tmp:
            for version in ("1.9-1", "1.10-1", "1.10~rc1-1"):
                build_deb(
                    os.path.join(tmp, f"app_{version}_amd64.deb"),
                    [("file", "./usr/bin/app", version.encode(), 1700000000)],
                )
            self.assertEqual(load([tmp], ["/usr/bin/app"])["usr/bin/app"].data, b"1.10-1")

    def test_exact_path_before_the_other_spelling(self):
        with tempfile.TemporaryDirectory() as tmp:
            for folder in ("bin", os.path.join("usr", "bin")):
                os.makedirs(os.path.join(tmp, folder))
                with open(os.path.join(tmp, folder, "x"), "w") as f:
                    f.write(folder.replace(os.sep, "/"))
            found = load([tmp], ["/bin/x", "/usr/bin/x"])
            self.assertEqual(found["bin/x"].data, b"bin")
            self.assertEqual(found["usr/bin/x"].data, b"usr/bin")


class TestTree(unittest.TestCase):
    """The kernel tree that holds the cached pages. Nodes here are {address: (shift, 64 slots)}"""

    def walk(self, head, nodes):
        broken = []
        return sorted(cd.tree_entries(head, nodes.get, broken)), broken

    @staticmethod
    def node(shift, **slots):
        row = [0] * 64
        for name, value in slots.items():
            row[int(name[1:])] = value
        return shift, tuple(row)

    def test_empty_and_one_page(self):
        self.assertEqual(self.walk(0, {}), ([], []))
        self.assertEqual(self.walk(0x9000, {}), ([(0, 0x9000)], []))

    def test_single_pages_and_marks(self):
        """A folio of 4 pages at index 4: one pointer and three marks that point back to slot 4."""
        mark = 4 << 2 | 2
        leaf = self.node(0, s0=0x9000, s3=0x9040, s4=0x9100, s5=mark, s6=mark, s7=mark, s9=0x77 << 1 | 1)
        self.assertEqual(
            self.walk(0x5002, {0x5000: leaf}), ([(0, 0x9000), (3, 0x9040), (4, 0x9100)], [])
        )

    def test_two_megabyte_folio_one_level_up(self):
        mark = 0 << 2 | 2
        marks = {f"s{i}": mark for i in range(1, 8)}
        top = self.node(6, s0=0x9000, s8=0x6002, **marks)
        nodes = {0x5000: top, 0x6000: self.node(0, s0=0xA000, s63=0xA040)}
        self.assertEqual(
            self.walk(0x5002, nodes), ([(0, 0x9000), (512, 0xA000), (575, 0xA040)], [])
        )

    def test_broken_trees_end(self):
        loop = {0x5000: self.node(6, s0=0x5002, s1=0x9000)}
        self.assertEqual(self.walk(0x5002, loop), ([(64, 0x9000)], [0x5000]))
        self.assertEqual(self.walk(0x5002, {}), ([], [0x5000]))
        wrong_level = {0x5000: self.node(12, s0=0x6002), 0x6000: self.node(0, s0=0x9000)}
        self.assertEqual(self.walk(0x5002, wrong_level), ([], [0x6000]))
        two_parents = {0x5000: self.node(6, s0=0x6002, s1=0x6002), 0x6000: self.node(0, s0=0x9000)}
        self.assertEqual(self.walk(0x5002, two_parents), ([(0, 0x9000)], [0x6000]))


if __name__ == "__main__":
    unittest.main()
