#!/usr/bin/env python3
"""Dump the running Hongen word process memory via /proc/<pid>/mem.

Runs entirely through docker exec as root inside redroid: no ptrace and no
frida, so TracerPid-driven anti-debug paths stay untouched. Dumps readable
anonymous/dex/.ss regions (page aligned) to /data/local/tmp/memdump and
copies them to ./memdump_out on the runner.
"""
import os
import re
import subprocess
import sys

PKG = "com.hongen.app.word"
OUT = "memdump_out"
LIMIT = 600 * 1024 * 1024
MAX_REGION = 192 * 1024 * 1024


def dexec(cmd):
    return subprocess.run(
        ["sudo", "docker", "exec", "redroid", "/system/bin/sh", "-c", cmd],
        capture_output=True, text=True)


def main():
    pid_out = dexec("pidof %s" % PKG).stdout.strip()
    if not pid_out:
        sys.exit("app not running")
    pid = pid_out.split()[0]
    print("PID", pid, flush=True)
    maps = dexec("cat /proc/%s/maps" % pid).stdout
    open("maps.txt", "w", encoding="utf-8").write(maps)
    print("maps lines", len(maps.splitlines()), flush=True)
    dexec("rm -rf /data/local/tmp/memdump; mkdir -p /data/local/tmp/memdump")
    total = 0
    dumped = 0
    for line in maps.splitlines():
        parts = line.split()
        if len(parts) < 5:
            continue
        rng, perms = parts[0], parts[1]
        path = parts[5] if len(parts) > 5 else ""
        if not perms.startswith("r"):
            continue
        try:
            a, b = rng.split("-")
            start, end = int(a, 16), int(b, 16)
        except ValueError:
            continue
        size = end - start
        if size <= 0 or size > MAX_REGION:
            continue
        interesting = (path == "" or "dex" in path or ".ss" in path
                       or "vdex" in path or "oat" in path)
        if not interesting:
            continue
        if total + size > LIMIT:
            continue
        total += size
        page = start // 4096 * 4096
        skip = page // 4096
        count = (end - page) // 4096
        if count <= 0:
            continue
        fn = "/data/local/tmp/memdump/%x.bin" % start
        dexec("dd if=/proc/%s/mem of=%s bs=4096 skip=%d count=%d 2>/dev/null"
              % (pid, fn, skip, count))
        dumped += 1
        print("dump", hex(start), size, path or "anon", flush=True)
    print("regions", dumped, "bytes", total, flush=True)
    os.makedirs(OUT, exist_ok=True)
    subprocess.run(["sudo", "docker", "cp",
                    "redroid:/data/local/tmp/memdump/.", OUT + "/"],
                   capture_output=True, text=True)


if __name__ == "__main__":
    main()
