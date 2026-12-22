"""Local indicator matching. Only explicitly released public IPv4s can leave the host."""
import hashlib
import ipaddress
import json
import logging
import os
import re
import sqlite3
import time
from collections import defaultdict
from contextlib import closing, contextmanager

import httpx

from app.services import database

DROP = "https://www.spamhaus.org/drop/drop_v4.json"
CHECK = "https://api.abuseipdb.com/api/v2/check"
IP = {"srcip", "dstip", "sourceip", "destinationip", "ipaddress", "ip", "clientip"}
DNS = {"domain", "queryname", "hostname", "destinationhostname", "sourcehostname", "dnsquery"}
HASH = {"md5", "sha1", "sha256", "sha512", "hash", "hashes", "sha256after", "sha1after",
        "md5after", "md5before", "sha1before", "sha256before"}
TECH = re.compile(r"T[0-9]{4}(?:\.[0-9]{3})?")
LOG = logging.getLogger(__name__)


def normalize(kind, value):
    v = value.strip().lower()
    if kind == "ip" and "%" not in v:
        try:
            addr = ipaddress.ip_address(v)
            return str(getattr(addr, "ipv4_mapped", None) or addr)
        except ValueError:
            return None
    if kind == "domain":
        try:
            name = v.removesuffix(".").encode("idna").decode()
        except UnicodeError:
            return None
        if len(name) <= 253 and re.fullmatch(r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]", name):
            return name
    if kind == "hash" and len(v) in (32, 40, 64, 128) and re.fullmatch("[a-f0-9]+", v):
        return v


def indicators(event):
    found = set()

    def visit(node, depth=0):
        if depth > 7 or len(found) >= 64:
            return
        if isinstance(node, dict):
            for key, value in node.items():
                k = key.lower().replace("_", "").replace("-", "")
                kind = "ip" if k in IP else "domain" if k in DNS else "hash" if k in HASH else None
                if isinstance(value, (dict, list)):
                    visit(value, depth+1)
                elif kind and isinstance(value, str) and len(value) <= 2048:
                    for part in (value.split(",") if kind == "hash" else [value]):
                        v = normalize(kind, part.split("=", 1)[-1] if kind == "hash" else part)
                        if v and len(found) < 64:
                            found.add((kind, v))
        elif isinstance(node, list):
            for entry in node[:64]:
                visit(entry, depth+1)

    for field in ("data", "syscheck", "file", "source", "destination", "dns"):
        visit(event.get(field))
    return sorted(found)


def path():
    return database.DATABASE_PATH.with_suffix(".ti.sqlite3")


@contextmanager
def store():
    with closing(sqlite3.connect(path(), timeout=2)) as db, db:
        db.row_factory = sqlite3.Row
        db.executescript("""
        CREATE TABLE IF NOT EXISTS evidence(
         event TEXT,kind TEXT,value TEXT,stamp TEXT,rule TEXT,tech TEXT,origin TEXT,
         PRIMARY KEY(event,kind,value));
        CREATE INDEX IF NOT EXISTS by_value ON evidence(value);
        CREATE TABLE IF NOT EXISTS cache(
         key TEXT PRIMARY KEY,body TEXT,checked INTEGER,expires INTEGER);
        CREATE TABLE IF NOT EXISTS calls(
         source TEXT, at INTEGER, state TEXT);
        """)
        yield db


def observe(hits, archive=False):
    rows = []
    for h in hits:
        e = h.get("_source", {})
        if not isinstance(e, dict):
            continue
        rule = e.get("rule")
        rule = rule if isinstance(rule, dict) else {}
        stamp = str(e.get("@timestamp") or e.get("timestamp") or "")[:35]
        tech = " ".join(sorted(set(TECH.findall(str(rule.get("mitre", {}))))))
        key = str(h.get("_id") or "")
        if not key:
            continue
        for kind, value in indicators(e):
            rows.append((key, kind, value, stamp, str(rule.get("id", ""))[:32], tech,
                         "archive" if archive else "indexer"))
    if rows:
        with store() as db:
            db.executemany("INSERT OR IGNORE INTO evidence VALUES(?,?,?,?,?,?,?)", rows)


def automatic(hits):
    try:
        observe(hits)
    except Exception:
        LOG.warning("TI indisponible après ingestion, page à réindexer.")


def released(value):
    try:
        ip = ipaddress.IPv4Address(value)
    except ValueError:
        return False
    allow = os.getenv("TI_RELEASED_IPV4", "").split(",")
    return (ip.is_global and not ip.is_private and not ip.is_multicast and not ip.is_reserved
            and str(ip) in allow and str(ip) == value
            and not str(ip).startswith(("192.0.0.", "192.88.99.")))


def fetch(key, client, now):
    feed = key == "DROP"
    source = "DROP" if feed else "AbuseIPDB"
    secret = os.getenv("ABUSEIPDB_API_KEY")
    if not feed and (not secret or not released(key)):
        return "disabled"
    with store() as db:
        db.execute("BEGIN IMMEDIATE")
        if db.execute("SELECT 1 FROM cache WHERE key=? AND expires>?", (key, now)).fetchone():
            return "cached"
        count, last = db.execute("SELECT count(*),max(at) FROM calls WHERE source=? AND at>?",
                                 (source, now-86400)).fetchone()
        if count >= (4 if feed else 50) or (last is not None and now-last < (3600 if feed else 10)):
            return "limited"
        ticket = db.execute("INSERT INTO calls VALUES(?,?,?)", (source, now, "pending")).lastrowid
    state = "ok"
    try:
        if feed:
            with client.stream("GET", DROP) as response:
                response.raise_for_status()
                buf = bytearray()
                for chunk in response.iter_bytes(65536):
                    buf.extend(chunk)
                    if len(buf) > 2_000_000:
                        raise ValueError()
            payload = []
            for line in buf.splitlines():
                if not line.strip():
                    continue
                row = json.loads(line)
                if "cidr" in row:
                    net = ipaddress.IPv4Network(row["cidr"])
                    if net.prefixlen < 8:
                        raise ValueError()
                    payload.append(str(net))
            if not payload:
                raise ValueError()
        else:
            r = client.get(CHECK, params={"ipAddress": key, "maxAgeInDays": 90},
                           headers={"Key": secret, "Accept": "application/json"})
            r.raise_for_status()
            data = r.json()["data"]
            payload = data["abuseConfidenceScore"]
            if data["ipAddress"] != key or type(payload) is not int or not 0 <= payload <= 100:
                raise ValueError()
    except httpx.HTTPStatusError as err:
        state = "limited" if err.response.status_code == 429 else "unavailable"
    except (httpx.HTTPError, ValueError, TypeError, KeyError, UnicodeError):
        state = "unavailable"
    with store() as db:
        db.execute("UPDATE calls SET state=? WHERE rowid=?", (state, ticket))
        if state == "ok":
            db.execute("INSERT OR REPLACE INTO cache VALUES(?,?,?,?)",
                       (key, json.dumps(payload), now, now+(86400 if feed else 21600)))
    return state


def refresh(source):
    with store() as db:
        values = [r[0] for r in db.execute("SELECT DISTINCT value FROM evidence WHERE kind='ip' ORDER BY value")
                  if released(r[0])]
        now = int(time.time())
        current = {r[0] for r in db.execute("SELECT key FROM cache WHERE expires>?", (now,))}
    if source == "AbuseIPDB":
        if not values or not os.getenv("ABUSEIPDB_API_KEY"):
            return "disabled"
        key = next((v for v in values if v not in current), values[0])
    else:
        key = "DROP"
    with httpx.Client(timeout=6, trust_env=False, follow_redirects=False) as client:
        return fetch(key, client, now)


def local(now):
    file = database.DATABASE_PATH.with_suffix(".ioc.json")
    if not file.exists():
        return {}, "disabled", None
    try:
        if file.stat().st_size > 1000000:
            raise ValueError()
        rows = json.loads(file.read_text(encoding="utf-8"))
        result = {}
        for row in rows:
            v = normalize(row["kind"], row["value"])
            if not v or row["status"] not in ("malicious", "suspicious") or type(row["expires"]) is not int:
                raise ValueError()
            if row["expires"] > now:
                result[v] = row["status"]
        return result, "ok" if result else "expired", now
    except (OSError, ValueError, KeyError, AttributeError, TypeError):
        return {}, "unavailable", now


def links():
    result = defaultdict(list)
    with closing(sqlite3.connect(database.DATABASE_PATH.as_uri()+"?mode=ro", uri=True)) as db:
        for event, ident, mitre in db.execute("""SELECT e.source_event_id,d.id,d.mitre_json
            FROM detection_events e JOIN detections d ON d.id=e.detection_id"""):
            result[event].append((ident, TECH.findall(mitre or "")))
    return result


def report(now=None):
    now = int(time.time()) if now is None else now
    manual, state, checked = local(now)
    sources = [dict(name="Local", state=state, at=checked)]
    related = links()
    with store() as db:
        active = db.execute("SELECT * FROM cache WHERE expires>?", (now,)).fetchall()
        cache = {r["key"]: json.loads(r["body"]) for r in active}
        checked_at = {r["key"]: r["checked"] for r in active}
        nets = defaultdict(set)
        for cidr in cache.get("DROP", []):
            n = ipaddress.IPv4Network(cidr)
            nets[int(n.netmask)].add(int(n.network_address))
        for name in ("DROP", "AbuseIPDB"):
            last = db.execute("SELECT state,at FROM calls WHERE source=? ORDER BY rowid DESC LIMIT 1", (name,)).fetchone()
            status = last["state"] if last else "idle"
            if status == "ok" and not (("DROP" in cache) if name == "DROP" else set(cache)-{"DROP"}):
                status = "expired"
            if name == "AbuseIPDB" and not (os.getenv("ABUSEIPDB_API_KEY") and os.getenv("TI_RELEASED_IPV4")):
                status = "disabled"
            sources.append(dict(name=name, state=status, at=last["at"] if last else None))
        items = {}
        for r in db.execute("SELECT * FROM evidence ORDER BY stamp DESC"):
            v = r["value"]
            if v not in items:
                verdict = manual.get(v, "unevaluated")
                refs = ["Local"] if v in manual else []
                score = cache.get(v)
                if r["kind"] == "ip" and released_public(v) and nets:
                    refs.append("DROP")
                    ip = int(ipaddress.IPv4Address(v))
                    if any((ip & mask) in group for mask, group in nets.items()):
                        verdict = "malicious"
                    elif verdict == "unevaluated":
                        verdict = "unknown"
                if score is not None:
                    refs.append("AbuseIPDB")
                    if score >= 90:
                        verdict = "malicious"
                    elif score >= 25 and verdict != "malicious":
                        verdict = "suspicious"
                    elif verdict == "unevaluated":
                        verdict = "unknown"
                items[v] = dict(value=v, kind=r["kind"], status=verdict, sources=refs, score=score,
                                checked=checked_at.get(v),
                                alerts=[], detections=set(), techniques=set(), count=0)
            obj = items[v]
            obj["count"] += 1
            if len(obj["alerts"]) < 20:
                obj["alerts"].append(dict(time=r["stamp"], rule=r["rule"], origin=r["origin"],
                    ref=hashlib.sha256(r["event"].encode()).hexdigest()[:12]))
            obj["techniques"].update(r["tech"].split())
            if r["origin"] == "indexer":
                for ident, techniques in related[r["event"]]:
                    obj["detections"].add(ident)
                    obj["techniques"].update(techniques)
        for obj in items.values():
            for field in ("detections", "techniques"):
                obj[field] = sorted(obj[field])
        return dict(items=list(items.values()), sources=sources)


def released_public(value):
    ip = ipaddress.ip_address(value)
    return ip.version == 4 and ip.is_global and not ip.is_multicast
