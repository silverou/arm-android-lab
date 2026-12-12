#!/usr/bin/env python3
"""Accept the Hongen privacy dialog.

The redroid guest shows a 'Viewing full screen' education overlay and the
SDK privacy page; uiautomator returns an empty hierarchy here, so we tap by
coordinates scaled from the 1280x720 reference screenshot, then fall back
to uiautomator text matching.
"""
import re
import subprocess
import sys
import time

ROUNDS = int(sys.argv[1]) if len(sys.argv) > 1 else 8
WORDS = ("同意", "确定", "继续", "我知道了", "我已知晓", "agree")


def gx(*args):
    return subprocess.run(["tools/gx.sh"] + list(args),
                          capture_output=True, text=True)


def screen_size():
    out = gx("wm", "size").stdout
    m = re.search(r"(\d+)x(\d+)", out)
    return (int(m.group(1)), int(m.group(2))) if m else (1280, 720)


def tap_xy(x, y, w, h):
    sx = x * w // 1280
    sy = y * h // 720
    print("tap_coord", sx, sy, flush=True)
    gx("input", "tap", str(sx), str(sy))


def dump():
    r = gx("uiautomator", "dump", "/data/local/tmp/u.xml")
    print("dump rc=%d out=%r" % (r.returncode, r.stdout[-160:]), flush=True)
    xml = subprocess.run(
        ["sudo", "docker", "exec", "redroid", "/system/bin/cat",
         "/data/local/tmp/u.xml"],
        capture_output=True, text=True).stdout
    print("xml len", len(xml), flush=True)
    return xml


def text_tap(xml, w, h):
    for tag in re.findall(r"<node[^>]*>", xml):
        mt = re.search(r'text="([^"]*)"', tag)
        mb = re.search(r'bounds="\[(\d+),(\d+)\]\[(\d+),(\d+)\]"', tag)
        if not (mt and mb):
            continue
        t = mt.group(1)
        if any(x in t for x in WORDS):
            x1, y1, x2, y2 = map(int, mb.groups())
            print("tap_text", t, (x1 + x2) // 2, (y1 + y2) // 2, flush=True)
            gx("input", "tap", str((x1 + x2) // 2), str((y1 + y2) // 2))
            return True
    return False


w, h = screen_size()
print("screen", w, h, flush=True)
tap_xy(1111, 403, w, h)
time.sleep(1)
tap_xy(593, 572, w, h)
time.sleep(5)
for rnd in range(ROUNDS):
    xml = dump()
    if not xml or text_tap(xml, w, h):
        continue
    time.sleep(3)
