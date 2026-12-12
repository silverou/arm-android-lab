#!/usr/bin/env python3
"""Tap the Hongen privacy '同意' button via uiautomator, up to N rounds."""
import re
import subprocess
import sys
import time

ROUNDS = int(sys.argv[1]) if len(sys.argv) > 1 else 10


def gx(*args):
    return subprocess.run(["tools/gx.sh"] + list(args),
                          capture_output=True, text=True)


def dump():
    gx("uiautomator", "dump", "/data/local/tmp/u.xml")
    return subprocess.run(
        ["sudo", "docker", "exec", "redroid", "/system/bin/cat",
         "/data/local/tmp/u.xml"],
        capture_output=True, text=True).stdout


for _ in range(ROUNDS):
    time.sleep(4)
    xml = dump()
    hit = False
    for tag in re.findall(r"<node[^>]*>", xml):
        mt = re.search(r'text="([^"]*)"', tag)
        mb = re.search(r'bounds="\[(\d+),(\d+)\]\[(\d+),(\d+)\]"', tag)
        if not (mt and mb):
            continue
        t = mt.group(1)
        if "同意" in t and "不允许" not in t:
            x1, y1, x2, y2 = map(int, mb.groups())
            cx, cy = (x1 + x2) // 2, (y1 + y2) // 2
            print("tap", t, cx, cy, flush=True)
            gx("input", "tap", str(cx), str(cy))
            hit = True
            break
    if hit:
        break
