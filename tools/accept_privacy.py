#!/usr/bin/env python3
"""Tap the Hongen privacy 'agree' button via uiautomator, up to N rounds."""
import re
import subprocess
import sys
import time

ROUNDS = int(sys.argv[1]) if len(sys.argv) > 1 else 10
WORDS = ("同意", "确定", "继续", "我知道了", "我已知晓", "agree", "Agree")


def gx(*args):
    return subprocess.run(["tools/gx.sh"] + list(args),
                          capture_output=True, text=True)


def dump():
    r = gx("uiautomator", "dump", "/data/local/tmp/u.xml")
    print("dump rc=%d out=%r err=%r" % (r.returncode, r.stdout[-200:],
                                        r.stderr[-300:]), flush=True)
    gx("ls -l /data/local/tmp/u.xml /sdcard/u.xml")
    xml = subprocess.run(
        ["sudo", "docker", "exec", "redroid", "/system/bin/cat",
         "/data/local/tmp/u.xml"],
        capture_output=True, text=True).stdout
    if not xml:
        gx("uiautomator", "dump", "/sdcard/u.xml")
        xml = subprocess.run(
            ["sudo", "docker", "exec", "redroid", "/system/bin/cat",
             "/sdcard/u.xml"],
            capture_output=True, text=True).stdout
    print("xml len", len(xml), flush=True)
    return xml


def nodes(xml):
    for tag in re.findall(r"<node[^>]*>", xml):
        mt = re.search(r'text="([^"]*)"', tag)
        md = re.search(r'content-desc="([^"]*)"', tag)
        mb = re.search(r'bounds="\[(\d+),(\d+)\]\[(\d+),(\d+)\]"', tag)
        if not mb:
            continue
        yield ((mt.group(1) if mt else "") + "|" +
               (md.group(1) if md else ""), *map(int, mb.groups()))


for rnd in range(ROUNDS):
    time.sleep(4)
    xml = dump()
    if not xml:
        print("empty ui dump", flush=True)
        continue
    cand = list(nodes(xml))
    texts = [c[0] for c in cand if c[0].strip("|")]
    print("round", rnd, "texts", texts[:30], flush=True)
    hit = False
    for label, x1, y1, x2, y2 in cand:
        if any(w.lower() in label.lower() for w in WORDS):
            cx, cy = (x1 + x2) // 2, (y1 + y2) // 2
            print("tap", label, cx, cy, flush=True)
            gx("input", "tap", str(cx), str(cy))
            hit = True
            break
    if hit:
        break
