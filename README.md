# cachediff

A Volatility 3 plugin for people who investigate hacked Linux machines. It finds programs that were changed in memory while the file on disk stayed clean.

On 29 April 2026 a Linux bug called Copy Fail became public ([CVE-2026-31431](https://kb.cert.org/vuls/id/260001)). A normal user could change the copy of a program that Linux keeps in memory, for example `su`, and become root. The file on disk is never touched. Dirty Pipe did the same in 2022.

So the usual check gives the wrong answer. This is one test machine, where I changed four files from outside:

| File | Hash of the file on disk | Hash of what the machine runs |
|---|---|---|
| `/usr/bin/su` | `f90c09801a7d` clean | `070374a25c7b` |
| `/usr/bin/passwd` | `1abae66f6e8f` clean | `29145facef39` |
| `/usr/bin/chsh` | `57761f58dfff` clean | `3ff8059acfaf` |
| `libpam.so.0.85.1` | `7e61037c89b0` clean | `b6b300554cc6` |

After a restart the change is gone. The proof is in a memory image. When I published this on 23 December I knew no plugin that compares it with the real files. 13 hours later vol3-codediff came out (https://github.com/mohitb30/vol3-codediff). It starts from the running processes and compares their code. cachediff starts from the files in memory, so it also sees changed files that no process is running, changes in the data part of a program, and whole .deb packages work as the true copy.

## What it shows

```
$ vol -p plugins -f changed.raw linux.cachediff --reference packages/

File                Verdict                  Where               In memory                True copy
/usr/bin/su         changed without a write                                               util-linux_2.41.5-0+deb13u1_amd64.deb
  page 4            40 bytes from 0x4330     .text, entry point  90 90 90 90 90 90 90 90  31 ed 49 89 d1 5e 48 89
/usr/bin/passwd     changed without a write                                               passwd_4.17.5-0+deb13u1_amd64.deb
  page 20           1 byte at 0x14064        .rodata             6e 72 64 20 73 74 61 74  6f 72 64 20 73 74 61 74
```

This is shortened. The real table also has the mode, the page count and the processes that have the file open in memory. In this image `su` was used by process 479.

## How to use it

You need Volatility 3 (I tested with 2.29) and the symbols of the kernel, the same as for every Linux plugin.

```
git clone https://github.com/cyberhooman/cachediff
vol -p cachediff/plugins -f memory.img linux.cachediff --reference WHERE
```

`WHERE` is the place with the true copies. Any of these works:

1. The disk of the same machine, mounted read only. This is the best one.
2. A folder with the `.deb` files the machine has installed. Four packages (2.7 MB) were enough for the table above.
3. One `.deb` or a tar archive.

You can give more than one. The first that has a file wins.

| Option | What it does |
|---|---|
| `--find /usr/bin/su` | checks one file |
| `--dump` | saves each changed file as it is in memory, and its true copy, so you can open both in a disassembler |
| `--show-all` | also lists files that are the same and files it could not compare |
| `--every-file` | checks every cached file, not only programs, libraries and `/etc` |

## How it decides

Every normal write sets the time of the file. When the size and the time are the same as in the true copy and the bytes are not, nobody wrote to the file, and still it changed.

| Verdict | Meaning |
|---|---|
| changed without a write | The alarm. Same size, same time, other bytes |
| odd header | The other alarm, and it needs no true copy. The file starts with a tiny program, and the rest of a much bigger one is still behind it |
| changed, write pending | A normal write that is not on the disk yet |
| changed, other file time | A normal write after the true copy was made |
| not compared | An update, a container, or no true copy. The plugin says which |
| same so far, pages missing | No difference found, but some pages could not be read |

The plugin never prints "clean". It counts what it checked and what it could not check.

## What I measured

Three machines with 1 GB of memory each. I paused them and changed their memory from outside, through QEMU. No attack code was used, and there is none in this repository.

| Test | Debian 11, kernel 5.10 | Debian 12, kernel 6.1 | Debian 13, kernel 6.12 |
|---|---|---|---|
| 4 changes in memory (1, 12, 30 and 40 bytes) | 4 of 4 found | 4 of 4 found | 4 of 4 found |
| 3 normal writes | no alarm | no alarm | no alarm |
| Clean machine, disk as the true copy | 0 alarms in 1,395 files | 0 alarms in 1,364 files | 0 alarms in 1,334 files |
| Files cached in 2 MB blocks, 2 bytes changed | 2 of 2 found | 2 of 2 found | 2 of 2 found |

Every byte count and place was right. I ran three more tests on Debian 13 only:

| Test | Result |
|---|---|
| The same 7 cases with only 4 `.deb` files as the true copy | 7 of 7 right, 102 files could be compared |
| The same image with no true copy at all | 1 of 4 found, by its odd header |
| Header check on 1,818 clean programs and libraries | 0 wrong alarms |

One image takes 30 to 45 seconds on my laptop.

The block test matters because Volatility itself loses pages there ([issue 2097](https://github.com/volatilityfoundation/volatility3/issues/2097)). I made a file of 700 pages in 2 MB blocks. On kernel 6.12 `linux.pagecache.InodePages` in version 2.29 printed 0 pages and called the cache corrupt. On 5.10 it printed the first page of each block again and again. The plugin has its own reader and got all 700 on both.

My plugin was wrong twice on the way. On 5.10 it missed the changes in large blocks until I made that image and saw it. And the first version took "write pending" as proof of a normal write. Files in a memory filesystem are always pending, so it gave a real change there the wrong verdict. Now the file time decides.

## What it can not do

- A page that is not in memory can not be checked. An attacker's change can also be gone before the image is made.
- With packages as the true copy, the alarm means "changed without a write that Linux recorded". Somebody with root can write to the disk and set the time back. Compare with the disk to know which one it is.
- Changes in the private memory of one process are not in the page cache. Use `linux.malfind` for those.
- A folder on Windows can not hold two names that differ only in upper and lower case. A few Linux files get lost there. The plugin warns about it. Use a tar archive or the packages.
- Tested on three Debian kernels, 5.10, 6.1 and 6.12, and on Alpine 3.25 with Linux 7.3. I have not tested other distributions. Kernels before 4.20 use another kind of tree, and that part has not seen a real image.

## Check it yourself

1. `python -m unittest tests.test_compare` runs 53 tests in a second. No image needed, only Volatility 3.
2. Download the [memory sample](https://drive.google.com/file/d/1FzE2EovKH_IEaCDkQsttlIKhowPRqA1i/view) (251 MB) and unzip it next to this repository. It has both images, the four packages and the kernel symbols. SHA-256 of the zip: `2369b1eb10962fe8a24d4d801af70143d713880b457dc185aa901b28f3aea524`
3. In the folder of the sample, check the clean machine. It prints no rows:

```
vol -s symbols -p ../cachediff/plugins -f clean.raw linux.cachediff --reference packages
```

4. Now the changed one. It prints four alarms and two normal writes:

```
vol -s symbols -p ../cachediff/plugins -f changed.raw linux.cachediff --reference packages
```

5. Add `-r csv` to the second command, save the output as `report.csv`, and compare it with the list of changes I really made: `python ../cachediff/lab/score.py report.csv changes.json`

To build the images yourself, see `lab/`. You need QEMU and a Debian cloud image. `make_ready.py` starts the machine once, `make_images.py` makes both images in under a minute. Set `LAB=11`, `12` or `13` to choose the Debian version.

Why I made this and what went wrong on the way: [docs/post.md](docs/post.md).

## License

The same as Volatility 3, the [Volatility Software License 1.0](LICENSE.txt). The plugin is donated under the Volatility Foundation, Inc. Individual Contributor Licensing Agreement.
