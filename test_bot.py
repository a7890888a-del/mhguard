#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Offline unit test for mhguard's bot + analyzer logic.

Runs inside the container, imports the real module, stubs out the Telegram HTTP
layer, and drives every command / callback branch. Verifies that bans actually
land in the nft set.
"""
import os
import sys
import tempfile
import time

sys.path.insert(0, "/app")

DATA = tempfile.mkdtemp(prefix="mhguard-test-")
os.environ["DATA_DIR"] = DATA

import app as M  # noqa: E402

store = M.Store(os.path.join(DATA, "state.json"))
geo = M.GeoCN(os.path.join(DATA, "cn_cidr.txt"))
notifier = M.Notifier(store)
blocker = M.Blocker("nft")
analyzer = M.Analyzer(store, geo, blocker, notifier)
bot = M.Bot(store, analyzer, geo)

sent = []
bot.notifier.api = lambda method, params: (sent.append((method, params)) or {"ok": True})


def call(cmd, chat=12345):
    sent.clear()
    bot.handle({"text": cmd, "chat": {"id": chat}})
    return sent


def callback(data, chat=12345):
    sent.clear()
    bot.handle_callback({"id": "cb1", "data": data,
                         "message": {"chat": {"id": chat}}})
    return sent


def texts(msgs):
    return [m[1].get("text", "") for m in msgs if m[0] == "sendMessage"]


ok = 0
fail = 0


def check(name, cond, extra=""):
    global ok, fail
    if cond:
        ok += 1
        print("PASS  %-46s %s" % (name, extra))
    else:
        fail += 1
        print("FAIL  %-46s %s" % (name, extra))


print("=" * 70)
print("mhguard bot logic test")
print("=" * 70)

# --- 1. /status
r = texts(call("/status"))
check("/status replies", bool(r) and "mhguard" in r[0], r[0][:60] if r else "")

# --- 2. /help
r = texts(call("/help"))
check("/help lists commands", any("/ban" in t for t in r))

# --- 3. /ban
store.cfg["whitelist"] = ["127.0.0.0/8"]
r = texts(call("/ban 203.0.113.55"))
banned = "203.0.113.55" in store.data["blacklist"]
check("/ban adds to blacklist", banned, r[0][:40] if r else "")
check("/ban appears in nft set", "203.0.113.55" in blocker.list())

# --- 4. /list
r = texts(call("/list"))
check("/list shows the IP", any("203.0.113.55" in t for t in r))

# --- 5. /unban
r = texts(call("/unban 203.0.113.55"))
check("/unban removes from blacklist", "203.0.113.55" not in store.data["blacklist"])
check("/unban removes from nft set", "203.0.113.55" not in blocker.list())

# --- 6. inline callback: ban then unban
callback("ban:203.0.113.66")
check("callback ban works", "203.0.113.66" in store.data["blacklist"])
callback("unban:203.0.113.66")
check("callback unban works", "203.0.113.66" not in store.data["blacklist"])

# --- 7. callback: status / report / clear
r = callback("status:")
check("callback status replies", any("mhguard" in t for t in texts(r)))
r = callback("report:")
check("callback report replies", any("概览" in t for t in texts(r)))

# --- 8. /switch toggles block_foreign
before = store.cfg["block_foreign"]
r = callback("toggle:block_foreign")
check("toggle flips block_foreign", store.cfg["block_foreign"] != before,
      "%s -> %s" % (before, store.cfg["block_foreign"]))
store.cfg["block_foreign"] = False

# --- 9. /white
r = texts(call("/white 198.51.100.0/24"))
check("/white appends CIDR", "198.51.100.0/24" in store.cfg["whitelist"])
check("/white immediately effective", analyzer.is_whitelisted("198.51.100.9"))

# --- 10. whitelisted IP cannot be banned
r = texts(call("/ban 198.51.100.9"))
check("whitelist blocks ban", "198.51.100.9" not in store.data["blacklist"])

# --- 11. unauthorized chat is ignored
store.cfg["tg_chat_id"] = "999"
sent.clear()
bot.handle({"text": "/ban 203.0.113.77", "chat": {"id": 111}})
check("foreign chat ignored", "203.0.113.77" not in store.data["blacklist"])
store.cfg["tg_chat_id"] = ""

# --- 12. /geo (network may fail, must not crash)
r = texts(call("/geo"))
check("/geo replies", bool(r))

# --- 13. threshold auto-ban via analyzer
store.cfg["threshold"] = 3
store.cfg["window_seconds"] = 60
store.cfg["ban_seconds"] = 60
store.cfg["auto_ban"] = True
store.cfg["block_foreign"] = False
store.cfg["whitelist"] = ["127.0.0.0/8"]
for _ in range(3):
    analyzer.on_connection("192.0.2.77", 443)
check("threshold auto-ban works", "192.0.2.77" in store.data["blacklist"])

# --- 14. expire removes it
store.data["blacklist"]["192.0.2.77"]["until"] = int(time.time()) - 1
analyzer.expire()
check("expired ban removed", "192.0.2.77" not in store.data["blacklist"])

# --- 15. clear all
store.data["blacklist"]["203.0.113.88"] = {"until": 0, "reason": "manual", "who": "test"}
blocker.add("203.0.113.88", 0)
callback("clear:")
check("callback clear empties blacklist", not store.data["blacklist"])
check("callback clear empties nft set", not blocker.list())

# --- 16. persistence round-trip
store.cfg["threshold"] = 7
store.save()
store2 = M.Store(os.path.join(DATA, "state.json"))
check("config persists", store2.cfg["threshold"] == 7)

print("=" * 70)
print("PASS=%d FAIL=%d" % (ok, fail))
sys.exit(0 if fail == 0 else 1)
