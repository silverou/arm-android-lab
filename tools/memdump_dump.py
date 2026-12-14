#!/usr/bin/env python3
"""Dump the running Hongen word process memory via /proc/<pid>/mem.

Runs entirely through docker exec as root inside redroid: no ptrace and no
frida, so TracerPid-driven anti-debug paths stay untouched. Dumps readable
anonymous/loader/dex regions (page aligned) to /data/local/tmp/memdump and
copies them to ./memdump_out on the runner. Also copies small shell payload
files from files/.ss for offline inspection.
"""
import os
import subprocess
import sys

PKG = "com.hongen.app.word"
OUT = "memdump_out"
LIMIT = 1400 * 1024 * 1024
MAX_REGION = 192 * 1024 * 1024


def dexec(cmd):
    return subprocess.run(
        ["sudo", "docker", "exec", "redroid", "/system/bin/sh", "-c", cmd],
        capture_output=True, text=True)


def prio(path):
    p = path.lower()
    if ".ss" in p or p.endswith(".dex") or "dex" in p or "vdex" in p:
        return 0
    if "dalvik" in p:
        return 1
    if path == "" or path.startswith("["):
        return 2
    return 9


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
    regions = []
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
        p = prio(path)
        if p >= 9:
            continue
        regions.append((p, start, end, size, path))
    regions.sort(key=lambda r: (r[0], r[1]))
    for p, start, end, size, path in regions:
        if total + size > LIMIT:
            print("skip", hex(start), size, path or "anon", "over limit",
                  flush=True)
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
    ss = "/data/data/%s/files/.ss" % PKG
    print(dexec("ls -la %s" % ss).stdout, flush=True)
    print(dexec("ls /data/data/%s/files" % PKG).stdout, flush=True)
    dexec("mkdir -p /data/local/tmp/memdump/ss; "
          "cp %s/*.dex /data/local/tmp/memdump/ss/ 2>/dev/null; "
          "cp %s/*.json /data/local/tmp/memdump/ss/ 2>/dev/null" % (ss, ss))
    os.makedirs(OUT, exist_ok=True)
    subprocess.run(["sudo", "docker", "cp",
                    "redroid:/data/local/tmp/memdump/.", OUT + "/"],
                   capture_output=True, text=True)
    subprocess.run(["sudo", "chown", "-R",
                    "%d:%d" % (os.getuid(), os.getgid()), OUT],
                   capture_output=True, text=True)


if __name__ == "__main__":
    main()
