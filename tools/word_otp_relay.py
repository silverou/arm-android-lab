#!/usr/bin/env python3
"""Read the latest OTP posted as an issue comment by the workflow actor.

Usage: python3 tools/word_otp_relay.py <issue_number> <actor>
Prints the newest 4-8 digit comment body, or nothing. Used by word.yml to
bridge a user-supplied SMS code into the running redroid session.
"""
import json
import os
import re
import sys
import time
import urllib.request

REPO = "silverou/arm-android-lab"
issue = sys.argv[1] if len(sys.argv) > 1 else "1"
actor = sys.argv[2] if len(sys.argv) > 2 else ""
since = sys.argv[3] if len(sys.argv) > 3 else ""
token = os.environ.get("GH_TOKEN", "")

req = urllib.request.Request(
    "https://api.github.com/repos/%s/issues/%s/comments?per_page=100" % (REPO, issue),
    headers={"Authorization": "Bearer " + token,
             "Accept": "application/vnd.github+json",
             "User-Agent": "word-otp-relay",
             "Cache-Control": "no-cache"})
for attempt in range(5):
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            data = json.loads(r.read().decode("utf-8", "replace"))
        found = []
        for c in data:
            body = (c.get("body") or "").strip()
            who = (c.get("user") or {}).get("login", "")
            if re.fullmatch(r"[0-9]{4,8}", body) and (not actor or who == actor):
                created = c.get("created_at", "")
                if since and created < since:
                    continue
                found.append((created, body))
        if found:
            found.sort(key=lambda x: x[0])
            print(found[-1][1])
        break
    except Exception:
        time.sleep(3)
