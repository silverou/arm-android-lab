#!/usr/bin/env python3
"""Pad the compiled injector to the exact size of the libdu.so zip entry."""
import sys

src, dst, need = sys.argv[1], sys.argv[2], int(sys.argv[3])
d = open(src, "rb").read()
assert len(d) <= need, (len(d), need)
open(dst, "wb").write(d + b"\0" * (need - len(d)))
print("padded", len(d), "->", need)
