#!/usr/bin/env python3
"""Member unlock helper: read freshly-logged-in ticket from app MMKV, call
shizi-auth authsignin_v1 to obtain session/utoken, then query resource-auth
for all word resource packages and save URLs.

Runs on the CI runner right after the same-session SMS login, while the
ticket is still fresh. Writes authsignin.json and member_resource_auth.json.
"""
import hashlib
import json
import re
import ssl
import subprocess
import sys
import time
import urllib.parse
import urllib.request
import zipfile

PKG = "com.hongen.app.word"
MMKV = "/data/user/0/%s/files/mmkv/ihuman_account_tmp" % PKG
DEVMMKV = "/data/user/0/%s/files/mmkv/ih_sdk_deviceId_sp_tag" % PKG
AUTHSIGN_URL = "https://shizi-auth.ihuman.com/shizi_auth/v1/authsignin_v1"
RESAUTH_URL = "https://resource-auth.ihuman.com/v1/get_resource_list"
CTX = ssl._create_unverified_context()


def varint(d, i):
    v = 0
    shift = 0
    while True:
        b = d[i]
        i += 1
        v |= (b & 0x7f) << shift
        if not (b & 0x80):
            break
        shift += 7
    return v, i


def get_str(d, key):
    pat = bytes([len(key)]) + key.encode()
    i = d.find(pat)
    if i < 0:
        return None
    j = i + len(pat)
    _, j = varint(d, j)
    slen, j2 = varint(d, j)
    return d[j2:j2 + slen].decode("utf-8", "replace")


def read_ticket():
    r = subprocess.run(
        ["sudo", "docker", "exec", "redroid", "/system/bin/cat", MMKV],
        capture_output=True, timeout=30)
    d = r.stdout
    ticket = get_str(d, "ticket")
    userid = get_str(d, "userid")
    r2 = subprocess.run(
        ["sudo", "docker", "exec", "redroid", "/system/bin/cat", DEVMMKV],
        capture_output=True, timeout=30)
    mm = re.search(rb"[0-9a-f]{32}", r2.stdout)
    deviceid = mm.group(0).decode() if mm else None
    return ticket, userid, deviceid


def post_form(url, params):
    q = "&".join("%s=%s" % (k, params[k]) for k in sorted(params))
    sign = hashlib.sha256(hashlib.md5(q.encode()).hexdigest().encode()).hexdigest()
    body = params.copy()
    body["sign"] = sign
    data = urllib.parse.urlencode(body).encode()
    req = urllib.request.Request(
        url, data=data, method="POST",
        headers={"Content-Type": "application/x-www-form-urlencoded"})
    with urllib.request.urlopen(req, timeout=30, context=CTX) as r:
        return json.loads(r.read().decode("utf-8", "replace"))


def resource_body(ids_md5, extra, deviceid):
    rl = [{"id": i, "md5": m} for i, m in ids_md5]
    fields = {
        "resource_list": json.dumps(rl, separators=(",", ":")),
        "appid": 1,
        "channel": "origin",
        "appversion": "4.5.4",
        "session_type": "session",
        "deviceid": deviceid,
        "unique_identification": "",
        "platform": "android",
        "timestamp": int(time.time()),
    }
    fields.update(extra)
    parts = ['"resource_list":' + fields.pop("resource_list")]
    for k, v in fields.items():
        if isinstance(v, bool):
            parts.append('"%s":%s' % (k, "true" if v else "false"))
        elif isinstance(v, int):
            parts.append('"%s":%d' % (k, v))
        else:
            parts.append('"%s":%s' % (k, json.dumps(v, ensure_ascii=False)))
    return "{" + ",".join(parts) + "}"


def resource_query(ids_md5, extra, deviceid):
    body = resource_body(ids_md5, extra, deviceid)
    sign = hashlib.sha256(hashlib.md5(body.encode()).hexdigest().encode()).hexdigest()
    req = urllib.request.Request(
        RESAUTH_URL, data=body.encode(), method="POST",
        headers={"Content-Type": "application/json; charset=utf-8", "sign": sign})
    with urllib.request.urlopen(req, timeout=60, context=CTX) as r:
        return json.loads(r.read().decode("utf-8", "replace"))


def main():
    out = {"time": int(time.time()), "steps": []}

    def log(msg):
        print(msg, flush=True)
        out["steps"].append(msg)

    try:
        ticket, userid, deviceid = read_ticket()
        log("mmkv ticket_len=%s userid=%s deviceid=%s" % (
            len(ticket or ""), userid, deviceid))
        if not ticket or not userid or not deviceid:
            raise RuntimeError("missing ticket/userid/deviceid in mmkv")

        auth = post_form(AUTHSIGN_URL, {
            "appid": "1",
            "deviceid": deviceid,
            "ticket": ticket,
            "timestamp": str(int(time.time())),
            "userid": userid,
        })
        out["authsignin"] = auth
        log("authsignin code=%s msg=%s" % (auth.get("code"), auth.get("message")))
        json.dump(out, open("authsignin.json", "w", encoding="utf-8"),
                  ensure_ascii=False, indent=2)

        result = auth.get("result") or {}
        session = result.get("session")
        utoken = result.get("utoken")
        uid = result.get("userid") or userid
        log("auth result session_len=%s utoken_len=%s uid=%s vip=%s" % (
            len(session or ""), len(utoken or ""), uid,
            json.dumps(result.get("vip_info"), ensure_ascii=False)[:200]))
        if auth.get("code") != 0 or not (session or utoken):
            return 0

        z = zipfile.ZipFile("app.apk")
        summary = json.loads(z.read("assets/pack_asset_summary.json"))["summaries"]
        by_id = {s["id"]: s for s in summary}
        test = [(i, by_id[i]["md5"]) for i in ("zi_0022", "zi_0001") if i in by_id]

        combos = [
            ("uid+utoken_st_utoken", {"userid": uid, "session": utoken,
                                      "session_type": "utoken"}),
            ("uid+session_st_session", {"userid": uid, "session": session}),
            ("uid+utoken_st_utoken+utoken", {"userid": uid, "session": utoken,
                                             "session_type": "utoken",
                                             "utoken": utoken}),
        ]
        chosen = None
        chosen_name = None
        probe = {}
        for name, extra in combos:
            try:
                resp = resource_query(test, extra, deviceid)
            except Exception as e:
                log("probe %s exc %r" % (name, e))
                continue
            items = (resp.get("result") or {}).get("resource_list") or []
            state = " ".join("%s:%s" % (x.get("id"), "URL" if x.get("url") else "empty")
                             for x in items)
            probe[name] = {"code": resp.get("code"), "message": resp.get("message"),
                           "state": state}
            log("probe %-26s code=%s %s" % (name, resp.get("code"), state))
            if resp.get("code") != 0:
                log("  msg=%s" % str(resp.get("message"))[:200])
            if resp.get("code") == 0 and any(
                    x.get("id") == "zi_0022" and x.get("url") for x in items):
                chosen = extra
                chosen_name = name
                break
        out["probe"] = probe
        out["chosen"] = chosen_name
        log("chosen combo=%s" % chosen_name)

        if chosen is None:
            json.dump(out, open("member_resource_auth.json", "w", encoding="utf-8"),
                      ensure_ascii=False, indent=2)
            return 0

        all_ids = [(s["id"], s["md5"]) for s in summary]
        resp = resource_query(all_ids, chosen, deviceid)
        out["resource_auth"] = resp
        items = (resp.get("result") or {}).get("resource_list") or []
        urls = [x for x in items if x.get("url")]
        log("resource_auth code=%s total=%d nonempty_urls=%d" % (
            resp.get("code"), len(items), len(urls)))
        save = {x["id"]: x for x in items}
        json.dump(save, open("member_resource_auth.json", "w", encoding="utf-8"),
                  ensure_ascii=False, indent=2)
    except Exception as e:
        log("ERROR %r" % (e,))
        try:
            json.dump(out, open("authsignin.json", "w", encoding="utf-8"),
                      ensure_ascii=False, indent=2)
        except Exception:
            pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
