# The file on disk was clean. The program in memory was not.

This is the write-up for cachediff, my entry for the 2026 Volatility Plugin Contest.

## The problem

You get a call. Somebody became root on a Linux server and nobody knows how. You hash `/usr/bin/su` and compare it with the package. It matches. You hash every program on the disk. All of them match.

With Copy Fail ([CVE-2026-31431](https://kb.cert.org/vuls/id/260001)) that result means nothing. Linux keeps the files it reads in memory, in the page cache, and it runs programs from there. Copy Fail lets a normal user change those pages. The kernel does not know that anything was written, so the disk keeps the good file. Restart the machine and the change is gone.

Dirty Pipe did the same in 2022.

The changed bytes are in a memory image. Volatility can already list cached files and save them with `linux.pagecache`. What I could not find was a plugin that tells you which of a thousand cached files is wrong. So I wrote one.

## The rule

Comparing bytes is the easy part. The hard part is that files change all the time for good reasons. Updates replace programs. Admins edit files in `/etc`. If the plugin shouted at each of them nobody would use it.

One thing separates them. Every normal write sets the time of the file. So the plugin looks at three things: the size, the time and the bytes.

- Same size, same time, same bytes: fine.
- Other time: somebody wrote to it, or it is another version. The plugin says so and does not raise an alarm.
- Same size, same time, other bytes: nobody wrote to this file, and still it changed. That is the alarm.

The true copy can be the disk of the same machine, or the `.deb` packages from the mirror. The packages matter, because often you have the memory image and nothing else. Debian keeps the file times inside the package, so the same rule works there.

## What went wrong on the way

The first version got a real change wrong. It saw that the page was waiting to be written to the disk and called it a normal write. But files in a memory filesystem like `/dev/shm` are always waiting, because there is no disk to write to. Now the file time decides and the waiting mark is only a note.

Then it said "same" for a file it had not read. Newer kernels keep big files in blocks of up to 2 MB, and Volatility 2.29 does not walk through them yet ([issue 2097](https://github.com/volatilityfoundation/volatility3/issues/2097)). I made a file of 700 pages in such blocks. `linux.pagecache.InodePages` printed 0 pages. The plugin now has its own reader and gets all 700. It also counts pages it could not read, and never calls such a file the same.

Kernel 5.10 does it in yet another way. There each place in a block points to the first page. My plugin read that first page and missed the changed byte further on. I only saw it because I made a Debian 11 image to be sure.

The last one was in my test, not in the plugin. I searched the memory for the page of a library and changed it, and nothing happened. The machine had two copies of that page and I had changed the one that nobody used. The test now changes a page, asks the running machine for the bytes of the file, and only goes on when it sees the change.

## How I tested it

I did not want an exploit in this, and it does not need one. The test machine runs in QEMU. I pause it and change its memory from outside through the debug port. The result in memory is the same: other bytes in the page, no write, clean disk.

I did this on Debian 11, 12 and 13, with kernels 5.10, 6.1 and 6.12.

| Test | Result |
|---|---|
| 4 changes in memory on each machine | 12 of 12 found |
| 3 normal writes on each machine | 9 of 9 told apart, no alarm |
| 3 clean machines, 4,093 cached files | 0 alarms |
| 2 changed bytes in large blocks on each machine | 6 of 6 found |
| No true copy at all, Debian 13 | 1 of 4 found |

The last line is the weak one. Without any true copy the plugin only finds a program that was replaced by a tiny one, because the start of the file no longer fits the rest. So bring a true copy when you can.

## What it can not do

It can not check a page that is not in memory. If the attacker put the old bytes back before the image was made, there is nothing left to find. And somebody with root can write to the disk and set the file time back. Compared with a package this looks the same as a change in memory. Compared with the disk there is no alarm, because the disk has the changed bytes too. If you have both, run both, and you know which one it is.

The plugin never prints "clean". It prints how many files it checked and how many it could not.

## Why I think it should win

- It answers one question that a responder has this year, and that a disk check answers wrong.
- It works when you only have the memory image, with packages anyone can download.
- It says why it raises an alarm: the file, the page, the bytes before and after, and which process has the file open.
- It reads large blocks, which the current version of Volatility does not.
- Everything in the table can be repeated. The scripts that make the machines, the changes and the score are in `lab/`.
