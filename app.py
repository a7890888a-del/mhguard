#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""mhguard - foreign-IP blocker with Telegram control and a small web panel.

Zero third-party dependencies: standard library only, so it runs on
python:3.12-alpine with just `nftables` installed.

Pieces
------
GeoCN      : China CIDR table (downloaded from APNIC, refreshed daily)
Collector  : polls /proc/net/nf_conntrack for new connections; also accepts
             HTTP reports from other services (/api/report)
Analyzer   : sliding-window counter per source IP -> auto ban on threshold
Blocker    : nftables set `inet mhguard blocked` with per-element timeout
Bot        : Telegram long-polling, commands + inline buttons
Web        : admin panel (token protected)

Blocking policy
---------------
1. IP in whitelist (CIDR)              -> never touched
2. IP already banned                   -> ignored (already dropped)
3. block_foreign and IP not in CN      -> ban immediately  (reason: foreign)
4. auto_ban and hits >= threshold      -> ban               (reason: threshold)
"""
import ipaddress
import json
import os
import queue
import re
import signal
import socket
import subprocess
import sys
import threading
import time
import traceback
import urllib.parse
import urllib.request
from collections import defaultdict, deque
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

APP = "mhguard"
VERSION = "1.0.0"
DATA_DIR = os.environ.get("DATA_DIR", "/data")
WEB_PORT = int(os.environ.get("WEB_PORT", "8899"))
ADMIN_TOKEN = os.environ.get("ADMIN_TOKEN", "")
APNIC_URL = "https://ftp.apnic.net/apnic/stats/apnic/delegated-apnic-latest"
GEO_SOURCES = [
    ("APNIC", "https://ftp.apnic.net/apnic/stats/apnic/delegated-apnic-latest"),
    ("ARIN", "https://ftp.arin.net/pub/stats/arin/delegated-arin-extended-latest"),
    ("RIPE", "https://ftp.ripe.net/pub/stats/ripencc/delegated-ripencc-latest"),
    ("LACNIC", "https://ftp.lacnic.net/pub/stats/lacnic/delegated-lacnic-latest"),
    ("AFRINIC", "https://ftp.afrinic.net/pub/stats/afrinic/delegated-afrinic-latest"),
]
NFT_TABLE = "mhguard"
NFT_SET = "blocked"

CN_FALLBACK = [
    # minimal fallback if the APNIC download fails on first boot
    "1.0.1.0/24", "1.0.2.0/23", "1.0.8.0/21", "1.0.32.0/19", "1.1.0.0/24",
    "1.1.2.0/23", "1.1.4.0/22", "1.1.8.0/21", "1.1.16.0/20", "1.1.32.0/19",
    "1.2.0.0/23", "1.2.2.0/24", "14.0.0.0/8", "27.0.0.0/8", "36.0.0.0/8",
    "39.0.0.0/8", "42.0.0.0/8", "43.0.0.0/8", "49.0.0.0/8", "58.0.0.0/8",
    "59.0.0.0/8", "60.0.0.0/8", "61.0.0.0/8", "101.0.0.0/8", "106.0.0.0/8",
    "110.0.0.0/8", "111.0.0.0/8", "112.0.0.0/8", "113.0.0.0/8", "114.0.0.0/8",
    "115.0.0.0/8", "116.0.0.0/8", "117.0.0.0/8", "118.0.0.0/8", "119.0.0.0/8",
    "120.0.0.0/8", "121.0.0.0/8", "122.0.0.0/8", "123.0.0.0/8", "124.0.0.0/8",
    "125.0.0.0/8", "171.0.0.0/8", "175.0.0.0/8", "180.0.0.0/8", "182.0.0.0/8",
    "183.0.0.0/8", "202.0.0.0/8", "203.0.0.0/8", "210.0.0.0/8", "211.0.0.0/8",
    "218.0.0.0/8", "219.0.0.0/8", "220.0.0.0/8", "221.0.0.0/8", "222.0.0.0/8",
    "223.0.0.0/8",
]

DEFAULT_CONFIG = {
    "threshold": 5,
    "window_seconds": 300,
    "ban_seconds": 86400,
    "block_foreign": False,
    "block_countries": [],         # 命中这些国家代码即拦截，例如 ["US","RU"]
    "allow_countries": [],         # 只放行这些国家（优先级最高），例如 ["CN","HK","TW"]
    "auto_ban": True,
    "dry_run": False,
    "mode": "nft",                 # nft | none
    "sources": ["conntrack"],      # conntrack | report
    "watch_ports": [],             # empty = all ports
    "foreign_ports": [],           # empty = all ports; else only these get foreign-blocked
    "whitelist": ["127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12",
                  "192.168.0.0/16", "100.64.0.0/10"],
    "tg_token": "",
    "tg_chat_id": "",
    "notify_on_auto_ban": True,
    "notify_on_foreign": True,
    "geo_refresh_hours": 24,
    "report_hour": -1,             # 0-23: send a daily digest at this hour, -1 = off
    "poll_seconds": 2.0,
    "log_keep": 500,
}

LOG_LOCK = threading.Lock()
LOGS = deque(maxlen=int(os.environ.get("LOG_KEEP", "800")))
LOG_PATH = None          # set in main()
LOG_MAX_BYTES = 5 * 1024 * 1024


def _rotate_log(path):
    try:
        if os.path.getsize(path) > LOG_MAX_BYTES:
            os.replace(path, path + ".1")
    except OSError:
        pass


def now_ts():
    return int(time.time())


def iso(ts=None):
    return datetime.fromtimestamp(ts or now_ts(), timezone.utc).astimezone().strftime("%Y-%m-%d %H:%M:%S")


def log(level, msg):
    line = {"t": iso(), "level": level, "msg": msg}
    with LOG_LOCK:
        LOGS.append(line)
        if LOG_PATH:
            try:
                _rotate_log(LOG_PATH)
                with open(LOG_PATH, "a", encoding="utf-8") as f:
                    f.write("%s %-5s %s\n" % (line["t"], level, msg))
            except Exception:
                pass
    print("[%s] %-5s %s" % (line["t"], level, msg), flush=True)


class Store:
    """Tiny JSON persistence for config / state / audit."""

    def __init__(self, path):
        self.path = path
        self.lock = threading.RLock()
        self.data = {"config": dict(DEFAULT_CONFIG), "blacklist": {}, "stats": {}, "audit": []}
        self.load()

    def load(self):
        if not os.path.exists(self.path):
            return
        try:
            with open(self.path, encoding="utf-8") as f:
                d = json.load(f)
            cfg = dict(DEFAULT_CONFIG)
            cfg.update(d.get("config") or {})
            self.data["config"] = cfg
            self.data["blacklist"] = d.get("blacklist") or {}
            self.data["stats"] = d.get("stats") or {}
            self.data["audit"] = d.get("audit") or []
        except Exception as e:
            log("ERROR", "load state failed: %r" % e)

    def save(self):
        with self.lock:
            tmp = self.path + ".tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(self.data, f, ensure_ascii=False, indent=1)
            os.replace(tmp, self.path)

    @property
    def cfg(self):
        return self.data["config"]

    def audit(self, who, action, ip, note=""):
        with self.lock:
            self.data["audit"].append({"t": iso(), "who": who, "action": action, "ip": ip, "note": note})
            self.data["audit"] = self.data["audit"][-500:]


class GeoIP:
    """IPv4 -> country index built from APNIC delegated stats.

    Keeps two views:
      * global sorted interval list (start, end, cc) for O(log n) lookups
      * per-country network list, so `contains("CN", ip)` stays cheap

    Files:
      data/geo_all.json  -- {"CC": [[start, end], ...], ...}
      data/cn_cidr.txt   -- legacy CN list (kept for compatibility)
    """

    def __init__(self, data_dir):
        self.dir = data_dir
        self.all_path = os.path.join(data_dir, "geo_all.json")
        self.cn_path = os.path.join(data_dir, "cn_cidr.txt")
        self.lock = threading.Lock()
        self.cache = {}                 # ip -> cc
        self.cache_max = 20000
        self.starts = []
        self.ends = []
        self.ccs = []
        self.by_country = {}
        self.count = 0                  # CN interval count (compat)
        self.total = 0                  # all intervals
        self.updated_at = 0
        self.source = "none"
        self.load()

    # ---------- loading ----------
    def load(self):
        if os.path.exists(self.all_path):
            try:
                d = json.load(open(self.all_path, encoding="utf-8"))
                self._build(d, "file")
                return
            except Exception as e:
                log("ERROR", "load geo_all.json failed: %r" % e)
        # legacy fallback: CN only
        nets = {}
        if os.path.exists(self.cn_path):
            try:
                arr = []
                for line in open(self.cn_path, encoding="utf-8"):
                    line = line.strip()
                    if line and not line.startswith("#"):
                        n = ipaddress.ip_network(line, strict=False)
                        arr.append([int(n.network_address), int(n.broadcast_address)])
                if arr:
                    nets["CN"] = arr
            except Exception as e:
                log("ERROR", "load cn_cidr.txt failed: %r" % e)
        if not nets:
            arr = []
            for c in CN_FALLBACK:
                n = ipaddress.ip_network(c, strict=False)
                arr.append([int(n.network_address), int(n.broadcast_address)])
            nets = {"CN": arr}
            self._build(nets, "fallback")
        else:
            self._build(nets, "file")

    def _build(self, nets_by_cc, source):
        flat = []
        per = {}
        for cc, pairs in nets_by_cc.items():
            merged = []
            for s0, e0 in sorted(pairs):
                if merged and s0 <= merged[-1][1] + 1:
                    merged[-1][1] = max(merged[-1][1], e0)
                else:
                    merged.append([s0, e0])
            per[cc] = merged
            for s0, e0 in merged:
                flat.append((s0, e0, cc))
        flat.sort()
        with self.lock:
            self.starts = [x[0] for x in flat]
            self.ends = [x[1] for x in flat]
            self.ccs = [x[2] for x in flat]
            self.by_country = per
            self.total = len(flat)
            self.count = len(per.get("CN", []))
            self.cache.clear()
            self.updated_at = now_ts()
            self.source = source
        log("INFO", "geo loaded: %d intervals, %d countries (%s), CN=%d"
            % (len(flat), len(per), source, len(per.get("CN", []))))

    # ---------- queries ----------
    def country(self, ip):
        with self.lock:
            cc = self.cache.get(ip)
            if cc is not None:
                return cc
        try:
            v = int(ipaddress.IPv4Address(ip))
        except Exception:
            return None
        import bisect
        with self.lock:
            i = bisect.bisect_right(self.starts, v) - 1
            cc = self.ccs[i] if (i >= 0 and v <= self.ends[i]) else None
            if len(self.cache) > self.cache_max:
                self.cache.clear()
            self.cache[ip] = cc
        return cc

    def contains(self, ip, cc="CN"):
        """Backwards-compatible helper: is this IP inside `cc`?"""
        return self.country(ip) == cc

    def countries(self):
        with self.lock:
            return sorted(self.by_country.keys())

    # ---------- refresh ----------
    def _parse_rir(self, txt, buckets, cn_nets):
        n = 0
        for line in txt.splitlines():
            if "|ipv4|" not in line:
                continue
            p = line.split("|")
            if len(p) < 5:
                continue
            cc = p[1].strip().upper()
            if len(cc) != 2 or not cc.isalpha():
                continue
            try:
                start = int(ipaddress.IPv4Address(p[3]))
                cnt = int(p[4])
            except Exception:
                continue
            if cnt <= 0 or (cnt & (cnt - 1)):
                continue
            buckets.setdefault(cc, []).append([start, start + cnt - 1])
            n += 1
            if cc == "CN":
                try:
                    prefix = 32 - (cnt.bit_length() - 1)
                    cn_nets.append(ipaddress.ip_network("%s/%d" % (p[3], prefix), strict=False))
                except Exception:
                    pass
        return n

    def refresh(self):
        buckets = {}
        cn_nets = []
        total = 0
        ok_sources = []
        for name, url in GEO_SOURCES:
            try:
                req = urllib.request.Request(url, headers={"User-Agent": "mhguard/" + VERSION})
                with urllib.request.urlopen(req, timeout=240) as r:
                    txt = r.read().decode("utf-8", "replace")
                n = self._parse_rir(txt, buckets, cn_nets)
                if n:
                    ok_sources.append("%s:%d" % (name, n))
                    total += n
                    log("INFO", "geo source %s parsed (%d records)" % (name, n))
                else:
                    log("WARN", "geo source %s returned no ipv4 records" % name)
            except Exception as e:
                log("WARN", "geo source %s failed: %r" % (name, e))
        if not buckets:
            return False
        tmp = self.all_path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(buckets, f, separators=(",", ":"))
        os.replace(tmp, self.all_path)
        if cn_nets:
            with open(self.cn_path + ".tmp", "w", encoding="utf-8") as f:
                for n in cn_nets:
                    f.write(str(n) + "\n")
            os.replace(self.cn_path + ".tmp", self.cn_path)
        self._build(buckets, "rir")
        log("INFO", "geo refresh done: %d records from %s" % (total, ", ".join(ok_sources)))
        return True


# backwards compatibility: the rest of the code talks to `geo` the same way
GeoCN = GeoIP


class Blocker:
    """nftables set with per-element timeout."""

    def __init__(self, mode, table=None):
        self.mode = mode
        self.table = table or os.environ.get("MHGUARD_NFT_TABLE") or NFT_TABLE
        self.setname = NFT_SET
        self.ready = False
        self.lock = threading.Lock()
        if mode == "nft":
            self._init_nft()

    def _run(self, argv, stdin=None):
        return subprocess.run(argv, input=stdin, capture_output=True, text=True, timeout=20)

    def _nft(self, script):
        r = self._run(["nft", "-f", "-"], stdin=script)
        if r.returncode != 0:
            return r.stderr.strip()
        return None

    def _init_nft(self):
        t, sn = self.table, self.setname
        script = (
            "table inet %s\n"
            "delete table inet %s\n"
            "table inet %s {\n"
            "  set %s { type ipv4_addr; flags timeout; }\n"
            "  chain input {\n"
            "    type filter hook input priority -15; policy accept;\n"
            "    ip saddr @%s counter drop\n"
            "  }\n"
            "}\n"
        ) % (t, t, t, sn, sn)
        err = self._nft(script)
        if err:
            log("ERROR", "nft init failed: %s" % err)
            self.ready = False
            return
        self.ready = True
        log("INFO", "nftables table inet %s ready (set=%s)" % (t, sn))

    def drop_counter(self):
        """Packets actually dropped by the kernel rule (needs the `counter` flag)."""
        if self.mode != "nft" or not self.ready:
            return 0
        r = self._run(["nft", "-j", "list", "chain", "inet", self.table, "input"])
        if r.returncode != 0:
            return 0
        try:
            d = json.loads(r.stdout)
            for n in d.get("nftables", []):
                rule = n.get("rule")
                if not rule:
                    continue
                for expr in rule.get("expr", []):
                    c = expr.get("counter")
                    if c:
                        return int(c.get("packets", 0))
        except Exception:
            pass
        return 0

    def restore(self, entries):
        """Re-apply persisted bans after a restart (nft sets are not persistent)."""
        if self.mode != "nft" or not self.ready:
            return
        n = 0
        for ip, v in entries.items():
            until = v.get("until") or 0
            left = 0 if not until else until - now_ts()
            if until and left <= 0:
                continue
            self.add(ip, max(0, left))
            n += 1
        if n:
            log("INFO", "restored %d banned IPs into nft set" % n)

    def add(self, ip, seconds):
        if self.mode != "nft" or not self.ready:
            return
        tmo = " timeout %ds" % seconds if seconds and seconds > 0 else ""
        with self.lock:
            err = self._nft("add element inet %s %s { %s%s }\n" % (self.table, self.setname, ip, tmo))
        if err:
            log("ERROR", "nft add %s failed: %s" % (ip, err))

    def remove(self, ip):
        if self.mode != "nft" or not self.ready:
            return
        with self.lock:
            self._nft("delete element inet %s %s { %s }\n" % (self.table, self.setname, ip))

    @staticmethod
    def _flatten(v, depth=0):
        """nft -j wraps set elements in several layers; dig out the IP string."""
        while isinstance(v, dict) and depth < 6:
            v = v.get("val") or v.get("elem") or v.get("prefix") or v
            depth += 1
        return v if isinstance(v, str) else None

    def list(self):
        if self.mode != "nft" or not self.ready:
            return []
        r = self._run(["nft", "-j", "list", "set", "inet", self.table, self.setname])
        out = []
        if r.returncode == 0:
            try:
                d = json.loads(r.stdout)
                for n in d.get("nftables", []):
                    st = n.get("set") or {}
                    for item in (st.get("elem") or []):
                        ip = self._flatten(item)
                        if ip:
                            out.append(ip)
            except Exception as e:
                log("WARN", "nft list parse: %r" % e)
        return out

    def clear_all(self):
        if self.mode != "nft" or not self.ready:
            return
        with self.lock:
            self._nft("flush set inet %s %s\n" % (self.table, self.setname))


class Analyzer:
    """Sliding-window hit counter + policy decisions."""

    def __init__(self, store, geo, blocker, notifier):
        self.store = store
        self.geo = geo
        self.blocker = blocker
        self.notifier = notifier
        self.lock = threading.Lock()
        self.hits = defaultdict(deque)
        self._wl = []
        self._wl_stamp = 0

    def whitelist(self):
        with self.lock:
            if now_ts() - self._wl_stamp > 1:
                nets = []
                for c in self.store.cfg.get("whitelist") or []:
                    try:
                        nets.append(ipaddress.ip_network(c, strict=False))
                    except Exception:
                        pass
                self._wl = nets
                self._wl_stamp = now_ts()
            return list(self._wl)

    def invalidate_whitelist(self):
        with self.lock:
            self._wl_stamp = 0

    def is_whitelisted(self, ip):
        try:
            a = ipaddress.IPv4Address(ip)
        except Exception:
            return False
        for n in self.whitelist():
            if a in n:
                return True
        return False

    def _bump_daily(self, cc):
        """Per-day counters for the daily report (resets at local midnight)."""
        st = self.store.data["stats"]
        d = st.get("daily") or {}
        today = datetime.now().strftime("%Y-%m-%d")
        if d.get("date") != today:
            d = {"date": today, "blocked": 0, "countries": {}, "reasons": {}}
        d["blocked"] = d.get("blocked", 0) + 1
        if cc:
            cs = d.setdefault("countries", {})
            cs[cc] = cs.get(cc, 0) + 1
        st["daily"] = d

    def ban(self, ip, reason, who="auto", note=""):
        cfg = self.store.cfg
        if self.is_whitelisted(ip):
            log("WARN", "refuse to ban whitelisted %s (%s)" % (ip, reason))
            return False
        with self.store.lock:
            cur = self.store.data["blacklist"].get(ip)
            if cur and (cur.get("until", 0) == 0 or cur.get("until", 0) > now_ts()):
                return False
            secs = int(cfg.get("ban_seconds") or 0)
            until = 0 if secs <= 0 else now_ts() + secs
            self.store.data["blacklist"][ip] = {
                "until": until,
                "reason": reason,
                "who": who,
                "note": note,
                "created": iso(),
                "country": self.geo.country(ip) or "??",
            }
        if not cfg.get("dry_run"):
            self.blocker.add(ip, secs)
        self._bump_daily(self.geo.country(ip))
        self.store.audit(who, "ban", ip, "%s %s" % (reason, note))
        self.store.save()
        log("INFO", "BAN %s reason=%s by=%s%s" % (ip, reason, who, " (dry-run)" if cfg.get("dry_run") else ""))
        if cfg.get("notify_on_auto_ban") if who == "auto" else True:
            self.notifier.on_ban(ip, reason, who, self.store.data["blacklist"][ip])
        return True

    def unban(self, ip, who="manual", note=""):
        self.invalidate_whitelist()
        with self.store.lock:
            existed = self.store.data["blacklist"].pop(ip, None)
        self.blocker.remove(ip)
        with self.lock:
            self.hits.pop(ip, None)
        if existed:
            self.store.audit(who, "unban", ip, note)
            self.store.save()
            log("INFO", "UNBAN %s by=%s" % (ip, who))
        return bool(existed)

    def expire(self):
        changed = False
        t = now_ts()
        with self.store.lock:
            for ip, v in list(self.store.data["blacklist"].items()):
                if v.get("until") and v["until"] <= t:
                    self.store.data["blacklist"].pop(ip, None)
                    self.blocker.remove(ip)
                    changed = True
                    log("INFO", "expired ban for %s" % ip)
        if changed:
            self.store.save()

    def on_connection(self, ip, port, source="conntrack"):
        cfg = self.store.cfg
        if not ip:
            return
        if self.is_whitelisted(ip):
            return
        with self.store.lock:
            st = self.store.data["stats"]
            st["total"] = st.get("total", 0) + 1
            st["last_ip"] = ip
            st["last_ts"] = iso()
            if port:
                per = st.setdefault("ports", {})
                per[str(port)] = per.get(str(port), 0) + 1
        with self.store.lock:
            if ip in self.store.data["blacklist"]:
                return
        cc = self.geo.country(ip)
        allow = cfg.get("allow_countries") or []
        block = cfg.get("block_countries") or []
        fp = set(int(p) for p in (cfg.get("foreign_ports") or []) if str(p).isdigit())
        port_ok = (not fp) or (not port) or (port in fp)

        reason = None
        note = ""
        if allow and port_ok and cc not in allow:
            reason, note = "country", "国家 %s 不在放行名单 (%s)" % (cc or "未知", source)
        elif block and port_ok and cc in block:
            reason, note = "country", "命中拦截国家 %s (%s)" % (cc, source)
        elif cfg.get("block_foreign") and port_ok and cc != "CN":
            reason, note = "foreign", "非中国 IP %s (%s)" % (cc or "?", source)

        if reason:
            if self.ban(ip, reason, "auto", note):
                with self.store.lock:
                    self.store.data["stats"]["blocked"] = self.store.data["stats"].get("blocked", 0) + 1
            return
        if not cfg.get("auto_ban"):
            return
        win = int(cfg.get("window_seconds") or 300)
        thr = int(cfg.get("threshold") or 5)
        t = now_ts()
        with self.lock:
            dq = self.hits[ip]
            dq.append(t)
            while dq and dq[0] < t - win:
                dq.popleft()
            n = len(dq)
        if n >= thr:
            if self.ban(ip, "threshold", "auto", "%d 次/%ds" % (n, win)):
                with self.store.lock:
                    self.store.data["stats"]["blocked"] = self.store.data["stats"].get("blocked", 0) + 1
                with self.lock:
                    self.hits.pop(ip, None)


class Collector(threading.Thread):
    """Polls the conntrack table and reports new connections."""

    def __init__(self, analyzer, store):
        super().__init__(daemon=True, name="collector")
        self.analyzer = analyzer
        self.store = store
        self.seen = {}
        self.enabled = "conntrack" in (store.cfg.get("sources") or [])

    def _parse(self, line):
        if not line.startswith("ipv4"):
            return None
        m_src = re.search(r"src=(\d+\.\d+\.\d+\.\d+)", line)
        m_dst = re.search(r"dst=(\d+\.\d+\.\d+\.\d+)", line)
        m_dport = re.search(r"dport=(\d+)", line)
        m_sport = re.search(r"sport=(\d+)", line)
        if not m_src:
            return None
        key = (m_src.group(1), m_dst.group(1) if m_dst else "", m_sport.group(1) if m_sport else "",
               m_dport.group(1) if m_dport else "")
        return key, int(m_dport.group(1)) if m_dport else 0

    def run(self):
        if not self.enabled:
            log("INFO", "conntrack collector disabled")
            return
        path = "/proc/net/nf_conntrack"
        if not os.path.exists(path):
            log("WARN", "no %s - conntrack collector idle" % path)
            return
        ports = set(int(p) for p in (self.store.cfg.get("watch_ports") or []))
        while True:
            try:
                interval = float(self.store.cfg.get("poll_seconds") or 2.0)
            except Exception:
                interval = 2.0
            try:
                with open(path, "r", encoding="utf-8", errors="replace") as f:
                    lines = f.readlines()
                cur = {}
                for ln in lines:
                    p = self._parse(ln)
                    if not p:
                        continue
                    key, dport = p
                    cur[key] = dport
                for key, dport in cur.items():
                    if key in self.seen:
                        continue
                    ip = key[0]
                    if ports and dport not in ports:
                        continue
                    self.analyzer.on_connection(ip, dport, "conntrack")
                self.seen = cur
            except Exception as e:
                log("ERROR", "collector: %r" % e)
            time.sleep(interval)


class Notifier:
    def __init__(self, store):
        self.store = store
        self.lock = threading.Lock()

    def enabled(self):
        c = self.store.cfg
        return bool(c.get("tg_token") and c.get("tg_chat_id"))

    def api(self, method, params):
        cfg = self.store.cfg
        url = "https://api.telegram.org/bot%s/%s" % (cfg["tg_token"], method)
        data = json.dumps(params).encode()
        req = urllib.request.Request(url, data=data, headers={"Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=20) as r:
                return json.loads(r.read())
        except Exception as e:
            log("WARN", "tg %s failed: %r" % (method, e))
            return None

    def send(self, text, keyboard=None):
        if not self.enabled():
            return
        p = {"chat_id": self.store.cfg["tg_chat_id"], "text": text,
             "parse_mode": "HTML", "disable_web_page_preview": True}
        if keyboard:
            p["reply_markup"] = {"inline_keyboard": keyboard}
        self.api("sendMessage", p)

    def on_ban(self, ip, reason, who, entry):
        flag = "🌏" if reason == "foreign" else "🔥"
        why = "国外 IP" if reason == "foreign" else entry.get("note", "频率超限")
        text = (
            "%s <b>已拦截 %s</b>\n"
            "原因: %s\n"
            "操作人: %s\n"
            "时长: %s\n"
            "时间: %s"
        ) % (flag, ip, why, "自动" if who == "auto" else who,
             "永久" if not entry.get("until") else "%d 秒" % (entry["until"] - now_ts()),
             iso())
        kb = [[{"text": "✅ 取消拉黑", "callback_data": "unban:" + ip},
               {"text": "📋 当前状态", "callback_data": "status:"}]]
        self.send(text, kb)


class Bot(threading.Thread):
    def __init__(self, store, analyzer, geo):
        super().__init__(daemon=True, name="tg-bot")
        self.store = store
        self.analyzer = analyzer
        self.geo = geo
        self.offset = 0
        self.notifier = Notifier(store)

    # ---------- helpers ----------
    def reply(self, chat_id, text, keyboard=None):
        p = {"chat_id": chat_id, "text": text, "parse_mode": "HTML",
             "disable_web_page_preview": True}
        if keyboard:
            p["reply_markup"] = {"inline_keyboard": keyboard}
        self.notifier.api("sendMessage", p)

    def api_plain(self, method, params):
        return self.notifier.api(method, params)

    def status_text(self):
        c = self.store.cfg
        st = self.store.data["stats"]
        bl = self.store.data["blacklist"]
        active = sum(1 for v in bl.values() if not v.get("until") or v["until"] > now_ts())
        return (
            "<b>mhguard %s</b>\n"
            "状态: %s\n"
            "模式: %s%s\n"
            "累计连接: %d\n"
            "已拦截: %d\n"
            "当前黑名单: %d\n"
            "阈值: %d 次 / %d 秒\n"
            "封禁时长: %s\n"
            "国外拦截: %s\n"
            "CN 段: %d 条 (%s)\n"
            "最近活动: %s %s"
        ) % (
            VERSION, "运行中", c.get("mode"),
            " (dry-run)" if c.get("dry_run") else "",
            st.get("total", 0), st.get("blocked", 0), active,
            c.get("threshold", 0), c.get("window_seconds", 0),
            "永久" if not c.get("ban_seconds") else "%d 秒" % c["ban_seconds"],
            "开" if c.get("block_foreign") else "关",
            self.geo.count, self.geo.source,
            st.get("last_ip", "-"), st.get("last_ts", "-"),
        )

    def handle(self, msg):
        text = (msg.get("text") or "").strip()
        chat_id = msg.get("chat", {}).get("id")
        if not text:
            return
        allowed = str(self.store.cfg.get("tg_chat_id") or "")
        if allowed and str(chat_id) != allowed:
            log("WARN", "ignore command from unauthorized chat %s" % chat_id)
            return
        parts = text.split()
        cmd = parts[0].split("@")[0].lower()
        args = parts[1:]

        if cmd in ("/start", "/help"):
            self.reply(chat_id,
                "<b>mhguard 指令</b>\n"
                "/status  运行状态\n"
                "/top     访问最多的 IP\n"
                "/list    黑名单\n"
                "/ban &lt;ip&gt;   立即拉黑\n"
                "/unban &lt;ip&gt; 取消拉黑\n"
                "/white &lt;ip/CIDR&gt;  加入白名单\n"
                "/switch  快捷开关\n"
                "/geo     刷新中国 IP 段\n"
                "/report  今日概览",
                [[{"text": "🔄 刷新状态", "callback_data": "status:"},
                  {"text": "📊 概览", "callback_data": "report:"}]])
        elif cmd == "/status":
            self.reply(chat_id, self.status_text(),
                       [[{"text": "🔄 刷新", "callback_data": "status:"}]])
        elif cmd == "/top":
            st = self.store.data["stats"]
            ports = st.get("ports") or {}
            top = sorted(ports.items(), key=lambda kv: -kv[1])[:10]
            body = "\n".join("%s: %d" % (p, n) for p, n in top) or "(暂无)"
            self.reply(chat_id, "<b>端口命中 Top</b>\n" + body)
        elif cmd == "/list":
            bl = self.store.data["blacklist"]
            if not bl:
                self.reply(chat_id, "黑名单为空")
                return
            rows = []
            for ip, v in list(bl.items())[-20:]:
                left = "永久" if not v.get("until") else "%ds" % max(0, v["until"] - now_ts())
                rows.append("%s  %s  %s" % (ip, v.get("reason"), left))
            kb = [[{"text": "🧹 清空", "callback_data": "clear:"}]]
            self.reply(chat_id, "<b>黑名单 (%d)</b>\n<pre>%s</pre>" % (len(bl), "\n".join(rows)), kb)
        elif cmd == "/ban" and args:
            ip = args[0]
            ok = self.analyzer.ban(ip, "manual", "tg")
            self.reply(chat_id, ("已拉黑 " if ok else "未拉黑（已在黑名单或白名单）: ") + ip)
        elif cmd == "/unban" and args:
            ip = args[0]
            ok = self.analyzer.unban(ip, "tg")
            self.reply(chat_id, ("已放行 " if ok else "不在黑名单: ") + ip)
        elif cmd == "/white" and args:
            cidr = args[0]
            with self.store.lock:
                wl = self.store.cfg.setdefault("whitelist", [])
                if cidr not in wl:
                    wl.append(cidr)
            self.store.save()
            self.analyzer.invalidate_whitelist()
            self.reply(chat_id, "已加入白名单: " + cidr)
        elif cmd == "/switch":
            c = self.store.cfg
            kb = [
                [{"text": ("✅ " if c.get("block_foreign") else "⬜ ") + "国外拦截",
                  "callback_data": "toggle:block_foreign"},
                 {"text": ("✅ " if c.get("auto_ban") else "⬜ ") + "阈值拉黑",
                  "callback_data": "toggle:auto_ban"}],
                [{"text": ("🧪 dry-run: " + ("开" if c.get("dry_run") else "关")),
                  "callback_data": "toggle:dry_run"}],
            ]
            self.reply(chat_id, "<b>快捷开关</b>（点击切换）", kb)
        elif cmd == "/geo":
            self.reply(chat_id, "正在刷新中国 IP 段...")
            ok = self.geo.refresh()
            self.reply(chat_id, "刷新%s，当前 %d 条 (%s)" % ("成功" if ok else "失败", self.geo.count, self.geo.source))
        elif cmd == "/report":
            st = self.store.data["stats"]
            bl = self.store.data["blacklist"]
            active = sum(1 for v in bl.values() if not v.get("until") or v["until"] > now_ts())
            self.reply(chat_id,
                "<b>概览</b>\n累计连接: %d\n已拦截: %d\n黑名单: %d\n白名单: %d 条规则" % (
                    st.get("total", 0), st.get("blocked", 0), active,
                    len(self.store.cfg.get("whitelist") or [])))
        else:
            self.reply(chat_id, "未知指令，发 /help 查看")

    def handle_callback(self, cb):
        data = cb.get("data") or ""
        cb_id = cb.get("id")
        chat_id = (cb.get("message") or {}).get("chat", {}).get("id")
        allowed = str(self.store.cfg.get("tg_chat_id") or "")
        if allowed and str(chat_id) != allowed:
            self.api_plain("answerCallbackQuery", {"callback_query_id": cb_id, "text": "无权限"})
            return
        act, _, arg = data.partition(":")
        if act == "unban" and arg:
            ok = self.analyzer.unban(arg, "tg")
            self.api_plain("answerCallbackQuery",
                           {"callback_query_id": cb_id, "text": "已放行 " + arg if ok else "不在黑名单"})
            self.reply(chat_id, "✅ 已放行 <code>%s</code>" % arg)
        elif act == "ban" and arg:
            ok = self.analyzer.ban(arg, "manual", "tg")
            self.api_plain("answerCallbackQuery",
                           {"callback_query_id": cb_id, "text": "已拉黑 " + arg if ok else "已在黑名单"})
        elif act == "status":
            self.api_plain("answerCallbackQuery", {"callback_query_id": cb_id, "text": "刷新"})
            self.reply(chat_id, self.status_text())
        elif act == "report":
            self.api_plain("answerCallbackQuery", {"callback_query_id": cb_id, "text": "概览"})
            self.handle({"text": "/report", "chat": {"id": chat_id}})
        elif act == "toggle":
            c = self.store.cfg
            c[arg] = not bool(c.get(arg))
            self.store.save()
            self.api_plain("answerCallbackQuery",
                           {"callback_query_id": cb_id, "text": "%s = %s" % (arg, c[arg])})
            self.handle({"text": "/switch", "chat": {"id": chat_id}})
        elif act == "clear":
            n = len(self.store.data["blacklist"])
            with self.store.lock:
                self.store.data["blacklist"].clear()
            self.analyzer.blocker.clear_all()
            self.store.save()
            self.api_plain("answerCallbackQuery", {"callback_query_id": cb_id, "text": "已清空 %d 条" % n})
            self.reply(chat_id, "🧹 已清空黑名单 (%d 条)" % n)
        else:
            self.api_plain("answerCallbackQuery", {"callback_query_id": cb_id, "text": "未知操作"})

    def run(self):
        log("INFO", "telegram bot thread started")
        while True:
            if not self.notifier.enabled():
                time.sleep(5)
                continue
            try:
                r = self.notifier.api("getUpdates", {
                    "offset": self.offset, "timeout": 25,
                    "allowed_updates": ["message", "callback_query"]})
                if not r or not r.get("ok"):
                    time.sleep(5)
                    continue
                for u in r.get("result", []):
                    self.offset = u["update_id"] + 1
                    try:
                        if "message" in u:
                            self.handle(u["message"])
                        elif "callback_query" in u:
                            self.handle_callback(u["callback_query"])
                    except Exception as e:
                        log("ERROR", "bot handle: %r" % e)
            except Exception as e:
                log("ERROR", "bot loop: %r" % e)
                time.sleep(5)


CONFIG_NUMERIC = {
    "threshold": (1, 10000),
    "window_seconds": (10, 86400),
    "ban_seconds": (0, 31536000),
    "poll_seconds": (0.5, 60),
    "geo_refresh_hours": (1, 720),
}
CONFIG_BOOL = ("block_foreign", "auto_ban", "dry_run", "notify_on_auto_ban", "notify_on_foreign")
CONFIG_PORTS = ("watch_ports", "foreign_ports")
CONFIG_TEXT = ("mode", "tg_token", "tg_chat_id")


def validate_patch(b):
    """Validate a config patch. Returns (clean_dict, error_message)."""
    out = {}
    for k, (lo, hi) in CONFIG_NUMERIC.items():
        if k in b:
            try:
                v = float(b[k]) if k == "poll_seconds" else int(b[k])
            except Exception:
                return None, "%s 必须是数字" % k
            if not lo <= v <= hi:
                return None, "%s 超出范围 %s-%s" % (k, lo, hi)
            out[k] = v
    for k in CONFIG_BOOL:
        if k in b:
            out[k] = bool(b[k])
    for k in CONFIG_PORTS:
        if k in b:
            try:
                out[k] = sorted(set(int(x) for x in b[k]))
            except Exception:
                return None, "%s 必须是端口数字数组" % k
    if "whitelist" in b:
        wl = []
        for c in b["whitelist"] or []:
            try:
                wl.append(str(ipaddress.ip_network(str(c).strip(), strict=False)))
            except Exception:
                return None, "非法地址: %s" % c
        out["whitelist"] = wl
    for k in CONFIG_TEXT:
        if k in b:
            out[k] = str(b[k]).strip()
    for k in ("block_countries", "allow_countries"):
        if k in b:
            cc = []
            for x in (b[k] or []):
                s0 = str(x).strip().upper()
                if not s0:
                    continue
                if len(s0) != 2 or not s0.isalpha():
                    return None, "%s 里 %r 不是两位国家代码" % (k, x)
                cc.append(s0)
            out[k] = sorted(set(cc))
    if "report_hour" in b:
        try:
            v = int(b["report_hour"])
        except Exception:
            return None, "report_hour 必须是整数"
        if not -1 <= v <= 23:
            return None, "report_hour 范围 -1 到 23"
        out["report_hour"] = v
    if "mode" in out and out["mode"] not in ("nft", "none"):
        return None, "mode 只能是 nft 或 none"
    return out, None


class Handler(BaseHTTPRequestHandler):
    server_version = "mhguard/" + VERSION
    store = None
    analyzer = None
    geo = None
    notifier = None

    def log_message(self, fmt, *args):
        pass

    # ---------- plumbing ----------
    def _json(self, obj, code=200):
        body = json.dumps(obj, ensure_ascii=False).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _html(self):
        path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "web", "index.html")
        try:
            with open(path, "rb") as f:
                body = f.read()
        except Exception:
            body = b"<h1>mhguard</h1><p>index.html missing</p>"
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _authed(self, q):
        if not ADMIN_TOKEN:
            return True
        tok = (q.get("token", [""])[0] or self.headers.get("X-Admin-Token") or "")
        return tok == ADMIN_TOKEN

    def _body(self):
        n = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(n) if n else b"{}"
        try:
            return json.loads(raw.decode() or "{}")
        except Exception:
            return {}

    # ---------- routes ----------
    def do_GET(self):
        u = urllib.parse.urlparse(self.path)
        q = urllib.parse.parse_qs(u.query)
        p = u.path
        if p in ("/", "/index.html"):
            return self._html()
        if p == "/api/health":
            return self._json({"ok": True, "uptime": iso(), "version": VERSION})
        if not self._authed(q):
            return self._json({"ok": False, "error": "unauthorized"}, 401)
        if p == "/api/status":
            st = self.store.data["stats"]
            bl = self.store.data["blacklist"]
            active = [k for k, v in bl.items() if not v.get("until") or v["until"] > now_ts()]
            return self._json({
                "ok": True, "version": VERSION, "config": self.store.cfg,
                "geo": {"count": self.geo.count, "source": self.geo.source, "updated": iso(self.geo.updated_at or None)},
                "stats": {"total": st.get("total", 0), "blocked": st.get("blocked", 0),
                          "last_ip": st.get("last_ip"), "last_ts": st.get("last_ts"),
                          "ports": st.get("ports", {})},
                "blacklist_count": len(active),
                "blocker": {"mode": self.analyzer.blocker.mode, "ready": self.analyzer.blocker.ready,
                            "dropped_packets": self.analyzer.blocker.drop_counter()},
            })
        if p == "/api/blacklist":
            bl = self.store.data["blacklist"]
            rows = []
            for ip, v in sorted(bl.items(), key=lambda kv: kv[1].get("created", ""), reverse=True):
                rows.append({"ip": ip, "reason": v.get("reason"), "who": v.get("who"),
                             "note": v.get("note"), "until": v.get("until"),
                             "left": (0 if not v.get("until") else max(0, v["until"] - now_ts())),
                             "created": v.get("created"), "country": v.get("country")})
            return self._json({"ok": True, "rows": rows})
        if p == "/api/logs":
            n = int(q.get("n", ["200"])[0])
            with LOG_LOCK:
                return self._json({"ok": True, "rows": list(LOGS)[-n:]})
        if p == "/api/audit":
            return self._json({"ok": True, "rows": self.store.data["audit"][-200:]})
        if p == "/api/export":
            return self._json({
                "ok": True, "exported_at": iso(), "version": VERSION,
                "config": self.store.cfg,
                "blacklist": self.store.data["blacklist"],
            })
        if p == "/api/top":
            ports = self.store.data["stats"].get("ports") or {}
            top = sorted(ports.items(), key=lambda kv: -kv[1])[:20]
            return self._json({"ok": True, "ports": [{"port": k, "n": v} for k, v in top]})
        return self._json({"ok": False, "error": "not found"}, 404)

    def do_POST(self):
        u = urllib.parse.urlparse(self.path)
        q = urllib.parse.parse_qs(u.query)
        p = u.path
        if p == "/api/report":
            # unauthenticated on purpose: local services push connections here
            b = self._body()
            ip = (b.get("ip") or "").strip()
            port = int(b.get("port") or 0)
            if ip:
                self.analyzer.on_connection(ip, port, "report")
            return self._json({"ok": True})
        if not self._authed(q):
            return self._json({"ok": False, "error": "unauthorized"}, 401)
        b = self._body()
        if p == "/api/ban":
            ip = (b.get("ip") or "").strip()
            if not ip:
                return self._json({"ok": False, "error": "ip required"}, 400)
            ok = self.analyzer.ban(ip, "manual", "web", b.get("note", ""))
            return self._json({"ok": True, "banned": ok})
        if p == "/api/unban":
            ip = (b.get("ip") or "").strip()
            ok = self.analyzer.unban(ip, "web")
            return self._json({"ok": True, "unbanned": ok})
        if p == "/api/config":
            c = self.store.cfg
            clean, err = validate_patch(b)
            if err:
                return self._json({"ok": False, "error": err}, 400)
            for k, v in clean.items():
                c[k] = v
            self.store.save()
            if "whitelist" in clean:
                self.analyzer.invalidate_whitelist()
            log("INFO", "config updated via web: %s" % ", ".join(sorted(clean.keys())))
            return self._json({"ok": True, "config": c})
        if p == "/api/geo/refresh":
            ok = self.geo.refresh()
            return self._json({"ok": ok, "count": self.geo.count, "source": self.geo.source})
        if p == "/api/test-notify":
            self.notifier.send("🔔 <b>mhguard 测试消息</b>\n时间: %s" % iso(),
                               [[{"text": "📊 状态", "callback_data": "status:"}]])
            return self._json({"ok": True})
        return self._json({"ok": False, "error": "not found"}, 404)


def main():
    global LOG_PATH
    os.makedirs(DATA_DIR, exist_ok=True)
    LOG_PATH = os.path.join(DATA_DIR, "mhguard.log")
    store = Store(os.path.join(DATA_DIR, "state.json"))

    # bootstrap config from environment on first boot
    booted = False
    for env_key, cfg_key in (("TG_TOKEN", "tg_token"), ("TG_CHAT_ID", "tg_chat_id")):
        v = os.environ.get(env_key)
        if v and not store.cfg.get(cfg_key):
            store.cfg[cfg_key] = v
            booted = True
    for env_key, cfg_key in (("BLOCK_FOREIGN", "block_foreign"), ("AUTO_BAN", "auto_ban"),
                             ("DRY_RUN", "dry_run")):
        v = os.environ.get(env_key)
        if v is not None and v != "":
            store.cfg[cfg_key] = v.lower() in ("1", "true", "yes", "on")
            booted = True
    if os.environ.get("THRESHOLD"):
        try:
            store.cfg["threshold"] = int(os.environ["THRESHOLD"])
            booted = True
        except Exception:
            pass
    if os.environ.get("BAN_SECONDS"):
        try:
            store.cfg["ban_seconds"] = int(os.environ["BAN_SECONDS"])
            booted = True
        except Exception:
            pass
    if booted:
        store.save()

    geo = GeoIP(DATA_DIR)
    notifier = Notifier(store)
    blocker = Blocker(store.cfg.get("mode") or "nft")
    blocker.restore(store.data.get("blacklist") or {})
    analyzer = Analyzer(store, geo, blocker, notifier)

    # geo refresh loop: refresh shortly after boot, then every N hours
    def geo_loop():
        time.sleep(5)
        try:
            # need the full multi-RIR table for country rules
            if geo.source != "rir" or geo.total < 20000:
                log("INFO", "boot geo refresh from RIRs (source=%s total=%d)..." % (geo.source, geo.total))
                geo.refresh()
        except Exception as e:
            log("ERROR", "boot geo refresh: %r" % e)
        while True:
            try:
                hours = max(1, int(store.cfg.get("geo_refresh_hours", 24)))
                time.sleep(hours * 3600)
                geo.refresh()
            except Exception as e:
                log("ERROR", "geo loop: %r" % e)
                time.sleep(600)

    # housekeeping loop
    def house_loop():
        while True:
            try:
                analyzer.expire()
                store.save()
            except Exception as e:
                log("ERROR", "housekeep: %r" % e)
            time.sleep(30)

    # daily report loop
    def daily_loop():
        last_sent = ""
        while True:
            try:
                hour = int(store.cfg.get("report_hour", -1))
                now = datetime.now()
                if 0 <= hour <= 23 and now.hour == hour:
                    key = now.strftime("%Y-%m-%d")
                    if last_sent != key:
                        last_sent = key
                        d = (store.data["stats"].get("daily") or {})
                        if d.get("date") == key and d.get("blocked"):
                            top_c = sorted((d.get("countries") or {}).items(),
                                           key=lambda kv: -kv[1])[:6]
                            bl = store.data.get("blacklist") or {}
                            active = sum(1 for v in bl.values()
                                         if not v.get("until") or v["until"] > now_ts())
                            txt = ("<b>mhguard 日报 %s</b>\n"
                                   "今日拦截: <b>%d</b> 次\n"
                                   "国家分布: %s\n"
                                   "当前黑名单: %d\n"
                                   "累计连接: %d") % (
                                key, d.get("blocked", 0),
                                ", ".join("%s %d" % (c, n) for c, n in top_c) or "-",
                                active, store.data["stats"].get("total", 0))
                            notifier.send(txt, [[{"text": "📊 详情", "callback_data": "status:"}]])
                            log("INFO", "daily report sent for %s" % key)
            except Exception as e:
                log("ERROR", "daily loop: %r" % e)
            time.sleep(300)

    threading.Thread(target=geo_loop, daemon=True, name="geo").start()
    threading.Thread(target=house_loop, daemon=True, name="house").start()
    threading.Thread(target=daily_loop, daemon=True, name="daily").start()
    Collector(analyzer, store).start()
    Bot(store, analyzer, geo).start()

    Handler.store = store
    Handler.analyzer = analyzer
    Handler.geo = geo
    Handler.notifier = notifier

    srv = ThreadingHTTPServer(("0.0.0.0", WEB_PORT), Handler)
    log("INFO", "web panel on :%d  (auth=%s)" % (WEB_PORT, "on" if ADMIN_TOKEN else "OFF"))
    log("INFO", "config: threshold=%s/%ss block_foreign=%s auto_ban=%s mode=%s dry_run=%s" % (
        store.cfg["threshold"], store.cfg["window_seconds"], store.cfg["block_foreign"],
        store.cfg["auto_ban"], store.cfg["mode"], store.cfg["dry_run"]))

    def stop(*_):
        log("INFO", "shutting down")
        try:
            srv.shutdown()
        except Exception:
            pass
        sys.exit(0)

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    srv.serve_forever()


if __name__ == "__main__":
    main()
