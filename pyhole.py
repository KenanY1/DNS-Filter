#!/usr/bin/env python3
"""
pyhole – ein schlanker DNS-Filter nach dem Vorbild von Pi-hole.

Nur Python-Standardbibliothek (>= 3.9), keine Abhängigkeiten.

Funktionen
----------
* DNS-Server über UDP und TCP (IPv4 und IPv6)
* Blocklisten ("Adlists") per URL oder lokaler Datei – hosts-Format,
  reine Domainlisten und einfache Adblock-Regeln (||domain^)
* Eigene Black-/Whitelist, Regex-Blacklist, lokale DNS-Einträge (custom.list)
* Blockt eine Domain inklusive aller Subdomains
* Deep-CNAME-Inspection: auch Antworten, deren CNAME-Ziel geblockt ist,
  werden gefiltert
* Blockmodus "null" (0.0.0.0 / ::) oder "nxdomain"
* TTL-bewusster LRU-Cache, zufällige Upstream-Query-IDs, Fallback-Upstreams
* Kein Forwarding von Einzelnamen und privaten Reverse-Lookups
  (wie dnsmasq domain-needed / bogus-priv)
* Firefox-DoH-Canary (use-application-dns.net) -> NXDOMAIN
* Nur Clients aus privaten Netzen werden bedient (kein offener Resolver)
* Desktop-Oberfläche pyhole_gui.py (Tkinter) über eine lokale JSON-API mit
  Token: Statistik, Verlauf, Query-Log, Listen bearbeiten, Blocken pausieren,
  Start/Stopp und Autostart als Hintergrunddienst
* Automatisches Aktualisieren der Blocklisten, Neuladen per SIGHUP
* Optional: Rechte abgeben (--user) nachdem Port 53 gebunden wurde

Beispiel
--------
    python3 pyhole_gui.py                      # Programmfenster (empfohlen): Start/Stopp,
                                               # Autostart, Statistik, Listen
    sudo python3 pyhole.py                     # ohne GUI im Terminal; stellt den WLAN-DNS
                                               # selbst um und beim Beenden zurück
    python3 pyhole.py --port 5353 -v           # Test ohne root
    sudo python3 pyhole.py --restore-dns       # nach einem Absturz von Hand zurücksetzen

    dig @127.0.0.1 -p 5353 doubleclick.net
    curl -H "X-Api-Key: $(cat pyhole_data/api_token)" http://127.0.0.1:8053/api/stats
"""
from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import logging
import os
import re
import secrets
import shlex
import shutil
import signal
import socket
import socketserver
import ssl
import struct
import subprocess
import sys
import threading
import time
import urllib.request
from collections import Counter, OrderedDict, deque
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from logging.handlers import RotatingFileHandler
from pathlib import Path
from urllib.parse import parse_qs, urlparse

__version__ = "1.0"

log = logging.getLogger("pyhole")
qlog = logging.getLogger("pyhole.queries")

# --------------------------------------------------------------------------
# DNS-Konstanten
# --------------------------------------------------------------------------
T_A, T_CNAME, T_PTR, T_AAAA, T_OPT = 1, 5, 12, 28, 41
QTYPE_NAMES = {1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 15: "MX",
               16: "TXT", 28: "AAAA", 33: "SRV", 64: "SVCB", 65: "HTTPS",
               255: "ANY"}
NOERROR, FORMERR, SERVFAIL, NXDOMAIN, NOTIMP, REFUSED = 0, 1, 2, 3, 4, 5

BLOCKED_TTL = 2          # wie Pi-hole: kurz, damit Whitelisting schnell wirkt
LOCAL_TTL = 60
MAX_LIST_BYTES = 200 * 1024 * 1024

# Domains, die immer mit NXDOMAIN beantwortet werden
FORCE_NXDOMAIN = {
    "use-application-dns.net",   # Firefox: schaltet automatisches DoH ab
}
# Nur mit --block-private-relay: Bei eingeschaltetem iCloud Private Relay kann
# das auf manchen macOS-Versionen JEDE Namensauflösung lahmlegen. Besser:
# Private Relay in den Systemeinstellungen ausschalten.
PRIVATE_RELAY = {"mask.icloud.com", "mask-h2.icloud.com", "mask-api.icloud.com"}

DEFAULT_ADLIST = "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts"


class DNSError(Exception):
    pass


# --------------------------------------------------------------------------
# DNS-Wire-Format
# --------------------------------------------------------------------------
def read_name(data: bytes, pos: int) -> tuple[str, int]:
    """Liest einen (ggf. komprimierten) Namen. Gibt (name, pos_danach) zurück."""
    labels: list[str] = []
    end = None
    hops = 0
    while True:
        if pos >= len(data):
            raise DNSError("Name über Paketende hinaus")
        ln = data[pos]
        if ln & 0xC0 == 0xC0:                      # Kompressionszeiger
            if pos + 1 >= len(data):
                raise DNSError("abgeschnittener Zeiger")
            if end is None:
                end = pos + 2
            pos = ((ln & 0x3F) << 8) | data[pos + 1]
            hops += 1
            if hops > 64:
                raise DNSError("Kompressionsschleife")
            continue
        if ln & 0xC0:
            raise DNSError("ungültiger Label-Typ")
        pos += 1
        if ln == 0:
            break
        if pos + ln > len(data):
            raise DNSError("Label über Paketende hinaus")
        labels.append(data[pos:pos + ln].decode("latin-1"))
        pos += ln
    return ".".join(labels).lower(), (end if end is not None else pos)


def encode_name(name: str) -> bytes:
    out = b""
    for label in name.strip(".").split("."):
        if label:
            raw = label.encode("idna") if not label.isascii() else label.encode()
            out += bytes([len(raw)]) + raw
    return out + b"\x00"


@dataclass
class Query:
    id: int
    flags: int
    name: str
    qtype: int
    qclass: int
    question: bytes          # Rohbytes der Question-Section
    max_udp: int = 512

    @property
    def opcode(self) -> int:
        return (self.flags >> 11) & 0xF


def parse_query(data: bytes) -> Query:
    if len(data) < 12:
        raise DNSError("Paket zu kurz")
    tid, flags, qd, an, ns, ar = struct.unpack_from("!HHHHHH", data)
    if flags & 0x8000:
        raise DNSError("keine Anfrage (QR=1)")
    if qd != 1:
        raise DNSError(f"qdcount={qd}")
    name, pos = read_name(data, 12)
    if pos + 4 > len(data):
        raise DNSError("Question abgeschnitten")
    qtype, qclass = struct.unpack_from("!HH", data, pos)
    qend = pos + 4

    max_udp = 512
    try:  # EDNS0-Puffergröße aus dem OPT-Record lesen
        p = qend
        for _ in range(an + ns + ar):
            _, p = read_name(data, p)
            rtype, rclass, _ttl, rdlen = struct.unpack_from("!HHIH", data, p)
            if rtype == T_OPT:
                max_udp = max(512, min(rclass, 4096))
            p += 10 + rdlen
    except (DNSError, struct.error):
        pass
    return Query(tid, flags, name, qtype, qclass, data[12:qend], max_udp)


def build_response(q: Query, rcode: int, answers: list[bytes] | None = None) -> bytes:
    answers = answers or []
    flags = 0x8000 | (q.flags & 0x7800) | (q.flags & 0x0100) | 0x0080 | rcode
    header = struct.pack("!HHHHHH", q.id, flags, 1, len(answers), 0, 0)
    return header + q.question + b"".join(answers)


def rr(rtype: int, rdata: bytes, ttl: int) -> bytes:
    """Resource Record, dessen Name per Zeiger auf die Question zeigt."""
    return b"\xc0\x0c" + struct.pack("!HHIH", rtype, 1, ttl, len(rdata)) + rdata


def formerr(data: bytes) -> bytes | None:
    if len(data) < 2:
        return None
    return data[:2] + struct.pack("!HHHHH", 0x8080 | FORMERR, 0, 0, 0, 0)


def truncated(q: Query) -> bytes:
    resp = bytearray(build_response(q, NOERROR))
    resp[2] |= 0x02                                 # TC-Bit
    return bytes(resp)


@dataclass
class ResponseInfo:
    flags: int
    ttl_offsets: list[int] = field(default_factory=list)
    min_ttl: int | None = None
    cnames: list[str] = field(default_factory=list)

    @property
    def rcode(self) -> int:
        return self.flags & 0xF


def scan_response(data: bytes) -> ResponseInfo:
    """Analysiert eine Upstream-Antwort: TTLs (für den Cache) und CNAME-Ziele."""
    try:
        _id, flags, qd, an, ns, ar = struct.unpack_from("!HHHHHH", data)
        info = ResponseInfo(flags)
        pos = 12
        for _ in range(qd):
            _, pos = read_name(data, pos)
            pos += 4
        ttls = []
        for i in range(an + ns + ar):
            _, pos = read_name(data, pos)
            rtype, _rclass, ttl, rdlen = struct.unpack_from("!HHIH", data, pos)
            if rtype != T_OPT:
                info.ttl_offsets.append(pos + 4)
                if i < an + ns:
                    ttls.append(ttl)
            if rtype == T_CNAME and i < an:
                target, _ = read_name(data, pos + 10)
                info.cnames.append(target)
            pos += 10 + rdlen
        if pos > len(data):
            raise DNSError("Antwort abgeschnitten")
        info.min_ttl = min(ttls) if ttls else None
        return info
    except struct.error as e:
        raise DNSError(str(e)) from e


# --------------------------------------------------------------------------
# Blocklisten
# --------------------------------------------------------------------------
_LABEL = r"[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?"
DOMAIN_RE = re.compile(rf"^(?=.{{1,253}}$){_LABEL}(?:\.{_LABEL})+$")
ADBLOCK_RE = re.compile(r"^\|\|([a-z0-9._-]+)\^(\$important)?$")
HOSTS_IGNORE = {"localhost", "localhost.localdomain", "local", "broadcasthost",
                "ip6-localhost", "ip6-loopback", "ip6-localnet", "ip6-mcastprefix",
                "ip6-allnodes", "ip6-allrouters", "ip6-allhosts", "0.0.0.0"}


def _is_ip(s: str) -> bool:
    try:
        ipaddress.ip_address(s.split("%", 1)[0])
        return True
    except ValueError:
        return False


def normalize_domain(token: str) -> str:
    """'https://ads.example.com/x', 'ads.example.com:443', 'ADS.example.com.' -> 'ads.example.com'"""
    t = token.strip().strip("'\"<>,;„“”‚‘’»«").lower()
    if "://" in t:
        t = urlparse(t).hostname or ""
    else:
        t = t.split("/", 1)[0]
        if t.count(":") == 1:                     # Port, aber keine IPv6-Adresse
            t = t.split(":", 1)[0]
    return t.rstrip(".")


def parse_list_line(line: str) -> list[str]:
    """Erkennt hosts-Zeilen, reine Domains und ||domain^-Regeln."""
    line = line.strip().lower()
    if not line or line[0] in "#![":
        return []
    line = line.split("#", 1)[0].strip()
    if line.startswith("||"):
        m = ADBLOCK_RE.match(line)
        candidates = [m.group(1)] if m else []
    else:
        parts = line.split()
        if len(parts) >= 2 and _is_ip(parts[0]):
            candidates = parts[1:]
        elif len(parts) == 1:
            candidates = parts
        else:
            candidates = []
    out = []
    for d in candidates:
        d = normalize_domain(d)
        if d.startswith("*."):                    # Subdomains blockt pyhole ohnehin mit
            d = d[2:]
        if d not in HOSTS_IGNORE and DOMAIN_RE.match(d):
            out.append(d)
    return out


def invalid_lines(name: str, text: str) -> list[str]:
    """Zeilen einer eigenen Liste, die pyhole nicht versteht (für Warnungen)."""
    bad = []
    for line in text.splitlines():
        l = line.strip()
        if not l or l.startswith("#"):
            continue
        if name == "blacklist.txt":
            ok = bool(parse_list_line(l))
        elif name == "whitelist.txt":
            d = normalize_domain(l)
            ok = bool(DOMAIN_RE.match(d[2:] if d.startswith("*.") else d))
        elif name == "regex.txt":
            try:
                re.compile(l)
                ok = True
            except re.error:
                ok = False
        else:
            ok = True
        if not ok:
            bad.append(l)
    return bad


def read_config_lines(path: Path) -> list[str]:
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except FileNotFoundError:
        return []
    out = []
    for line in text.splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            out.append(line)
    return out


def suffixes(name: str):
    """a.b.c.d -> a.b.c.d, b.c.d, c.d, d"""
    parts = name.split(".")
    for i in range(len(parts)):
        yield ".".join(parts[i:])


ALLOW, BLOCK, NONE = "allow", "block", "none"

# Übliche Orte der System-CA-Sammlung. Manche Python-Builds (python.org unter
# macOS, pyenv/uv mit eigenem OpenSSL, Conda) schauen nicht an der richtigen Stelle.
CA_CANDIDATES = (
    "/etc/ssl/certs/ca-certificates.crt",                 # Arch, Debian, Ubuntu, Gentoo
    "/etc/pki/tls/certs/ca-bundle.crt",                   # Fedora, RHEL
    "/etc/ssl/ca-bundle.pem",                             # openSUSE
    "/etc/ssl/cert.pem",                                  # macOS, Alpine, BSD
    "/opt/homebrew/etc/ca-certificates/cert.pem",         # Homebrew (Apple Silicon)
    "/usr/local/etc/ca-certificates/cert.pem",            # Homebrew (Intel)
)


def make_ssl_context(ca_file: str | None = None) -> ssl.SSLContext:
    """TLS-Kontext mit voller Zertifikatsprüfung. Lädt zusätzlich zur
    Python-Voreinstellung die CA-Sammlung des Systems bzw. von certifi."""
    if ca_file:
        log.info("Nutze CA-Datei %s", ca_file)
        return ssl.create_default_context(cafile=ca_file)
    ctx = ssl.create_default_context()
    extra = [c for c in CA_CANDIDATES if os.path.isfile(c)][:1]
    try:
        import certifi                                    # optional
        extra.append(certifi.where())
    except ImportError:
        pass
    for path in extra:
        try:
            ctx.load_verify_locations(cafile=path)
            log.debug("CA-Zertifikate geladen aus %s", path)
        except (OSError, ssl.SSLError) as e:
            log.debug("CA-Datei %s nicht nutzbar: %s", path, e)
    return ctx


@dataclass(frozen=True)
class FilterState:
    gravity: frozenset = frozenset()
    blacklist: frozenset = frozenset()
    allow_exact: frozenset = frozenset()
    allow_wild: frozenset = frozenset()
    regex: tuple = ()
    custom: dict = field(default_factory=dict)   # name -> [ip_address]
    ptr: dict = field(default_factory=dict)      # x.x.in-addr.arpa -> name


class Filter:
    FILES = {
        "adlists.txt": "# Blocklisten: eine URL oder ein lokaler Dateipfad pro Zeile\n"
                       f"{DEFAULT_ADLIST}\n"
                       "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/"
                       "wildcard/pro-onlydomains.txt\n",
        "blacklist.txt": "# Eigene Sperren: eine Domain pro Zeile (Subdomains werden mitgesperrt)\n",
        "whitelist.txt": "# Ausnahmen: 'example.com' = genau diese Domain,\n"
                         "# '*.example.com' = Domain und alle Subdomains\n",
        "regex.txt": "# Regex-Sperren (Python-Syntax), eine pro Zeile, z.B.\n"
                     "# ^ad[sx]?[0-9]*\\.\n",
        "custom.list": "# Lokale DNS-Einträge im hosts-Format, z.B.\n"
                       "# 192.168.1.10  nas.lan nas\n",
    }

    def __init__(self, data_dir: Path, refresh_seconds: int, ca_file: str | None = None):
        self.dir = data_dir
        self.lists_dir = data_dir / "lists"
        self.refresh_seconds = refresh_seconds
        self.state = FilterState()
        self._reload_lock = threading.Lock()
        self.ssl_context = make_ssl_context(ca_file)

    def init_files(self) -> None:
        self.lists_dir.mkdir(parents=True, exist_ok=True)
        for name, content in self.FILES.items():
            p = self.dir / name
            if not p.exists():
                p.write_text(content, encoding="utf-8")

    # ---- Blocklisten herunterladen ------------------------------------
    def _cache_path(self, url: str) -> Path:
        return self.lists_dir / (hashlib.sha1(url.encode()).hexdigest()[:16] + ".txt")

    def adlists(self) -> list[str]:
        return read_config_lines(self.dir / "adlists.txt")

    def update_gravity(self, force: bool = False) -> bool:
        """Lädt veraltete Listen neu. True, wenn sich etwas geändert hat."""
        changed = False
        for url in self.adlists():
            if not url.startswith(("http://", "https://")):
                continue
            p = self._cache_path(url)
            if (not force and p.exists()
                    and time.time() - p.stat().st_mtime < self.refresh_seconds):
                continue
            try:
                req = urllib.request.Request(url, headers={"User-Agent": f"pyhole/{__version__}"})
                with urllib.request.urlopen(req, timeout=60, context=self.ssl_context) as r:
                    data = r.read(MAX_LIST_BYTES + 1)
                if len(data) > MAX_LIST_BYTES:
                    raise ValueError("Liste zu groß")
                tmp = p.with_suffix(".tmp")
                tmp.write_bytes(data)
                os.replace(tmp, p)
                changed = True
                log.info("Blockliste aktualisiert: %s (%d KiB)", url, len(data) // 1024)
            except Exception as e:   # Netzwerkfehler sollen den Server nie stoppen
                log.warning("Download fehlgeschlagen (%s): %s – nutze Cache, falls vorhanden", url, e)
                if "CERTIFICATE_VERIFY_FAILED" in str(e):
                    log.warning("Tipp: Python findet keine CA-Zertifikate. Starte pyhole mit "
                                "--ca-file /pfad/zur/ca-bundle.crt oder installiere 'certifi' "
                                "(macOS mit python.org-Python: 'Install Certificates.command' "
                                "ausführen). Bricht ein Virenscanner oder Firmen-Proxy HTTPS "
                                "auf, gehört dessen Zertifikat in die --ca-file.")
        return changed

    # ---- Listen-Dateien für die GUI -----------------------------------------
    MAX_LIST_FILE = 5 * 1024 * 1024

    def _list_path(self, name: str) -> Path:
        if name not in self.FILES:                 # verhindert Path-Traversal
            raise KeyError(name)
        return self.dir / name

    def read_list(self, name: str) -> str:
        try:
            return self._list_path(name).read_text(encoding="utf-8", errors="replace")
        except FileNotFoundError:
            return ""

    def write_list(self, name: str, content: str) -> None:
        if len(content.encode()) > self.MAX_LIST_FILE:
            raise ValueError("Datei zu groß")
        p = self._list_path(name)
        tmp = p.with_suffix(p.suffix + ".tmp")
        tmp.write_text(content if content.endswith("\n") or not content else content + "\n",
                       encoding="utf-8")
        os.replace(tmp, p)

    def add_entry(self, name: str, entry: str) -> str:
        """Fügt eine Zeile hinzu. Bei Black-/Whitelist wird die Domain aus der
        jeweils anderen Liste entfernt (wie bei Pi-hole)."""
        entry = entry.strip()
        if name in ("blacklist.txt", "whitelist.txt"):
            entry = normalize_domain(entry)
            if name == "blacklist.txt" and entry.startswith("*."):
                entry = entry[2:]
            bare = entry[2:] if entry.startswith("*.") and name == "whitelist.txt" else entry
            if not DOMAIN_RE.match(bare):
                raise ValueError(f"Keine gültige Domain: {entry}")
            other = "whitelist.txt" if name == "blacklist.txt" else "blacklist.txt"
            lines = self.read_list(other).splitlines()
            kept = [l for l in lines if l.strip().lower() != entry]
            if len(kept) != len(lines):
                self.write_list(other, "\n".join(kept))
        elif name == "regex.txt":
            re.compile(entry)                       # wirft re.error bei Unsinn
        if not entry or "\n" in entry:
            raise ValueError("Leerer oder mehrzeiliger Eintrag")
        existing = [l.strip() for l in self.read_list(name).splitlines()]
        if entry not in existing:
            text = self.read_list(name)
            if text and not text.endswith("\n"):
                text += "\n"
            self.write_list(name, text + entry)
        return entry

    # ---- Alles neu einlesen ----------------------------------------------
    def reload(self, gravity_too: bool = True) -> None:
        """Liest alle Listen neu. gravity_too=False übernimmt die bereits
        geladenen Blocklisten – schnell, wenn nur eigene Listen geändert wurden."""
        with self._reload_lock:
            t0 = time.monotonic()
            gravity: set[str] | frozenset = set() if gravity_too else self.state.gravity
            for src in self.adlists() if gravity_too else []:
                p = self._cache_path(src) if src.startswith(("http://", "https://")) else Path(src)
                try:
                    with open(p, encoding="utf-8", errors="replace") as f:
                        before = len(gravity)
                        for line in f:
                            gravity.update(parse_list_line(line))
                    log.debug("%s: %d Domains", src, len(gravity) - before)
                except FileNotFoundError:
                    log.warning("Liste noch nicht vorhanden: %s", src)

            blacklist = set()
            for line in read_config_lines(self.dir / "blacklist.txt"):
                blacklist.update(parse_list_line(line))

            allow_exact, allow_wild = set(), set()
            for line in read_config_lines(self.dir / "whitelist.txt"):
                d = normalize_domain(line)
                if d.startswith("*."):
                    allow_wild.add(d[2:])
                elif d:
                    allow_exact.add(d)

            regex = []
            for line in read_config_lines(self.dir / "regex.txt"):
                try:
                    regex.append(re.compile(line, re.IGNORECASE))
                except re.error as e:
                    log.warning("Ungültige Regex %r: %s", line, e)

            custom: dict[str, list] = {}
            ptr: dict[str, str] = {}
            for line in read_config_lines(self.dir / "custom.list"):
                parts = line.split()
                if len(parts) < 2:
                    continue
                try:
                    ip = ipaddress.ip_address(parts[0])
                except ValueError:
                    log.warning("custom.list: ungültige IP in %r", line)
                    continue
                for host in parts[1:]:
                    host = host.lower().rstrip(".")
                    custom.setdefault(host, []).append(ip)
                ptr.setdefault(ip.reverse_pointer, parts[1].lower().rstrip("."))

            self.state = FilterState(frozenset(gravity), frozenset(blacklist),
                                     frozenset(allow_exact), frozenset(allow_wild),
                                     tuple(regex), custom, ptr)
            log.info("Listen geladen: %d Domains (Gravity), %d Blacklist, %d Whitelist, "
                     "%d Regex, %d lokale Namen in %.2fs",
                     len(gravity), len(blacklist), len(allow_exact) + len(allow_wild),
                     len(regex), len(custom), time.monotonic() - t0)

    # ---- Abfragen ----------------------------------------------------------
    def check(self, name: str) -> tuple[str, str | None]:
        st = self.state                      # eine Referenz -> konsistent bei Reload
        if name in st.allow_exact or any(s in st.allow_wild for s in suffixes(name)):
            return ALLOW, "whitelist"
        for s in suffixes(name):
            if s in st.blacklist:
                return BLOCK, "blacklist"
            if s in st.gravity:
                return BLOCK, "gravity"
        for r in st.regex:
            if r.search(name):
                return BLOCK, "regex"
        return NONE, None

    def local_answer(self, q: Query) -> bytes | None:
        st = self.state
        if q.qclass != 1:
            return None
        if q.qtype == T_PTR and q.name in st.ptr:
            return build_response(q, NOERROR, [rr(T_PTR, encode_name(st.ptr[q.name]), LOCAL_TTL)])
        ips = st.custom.get(q.name)
        if ips is None:
            return None
        answers = []
        for ip in ips:
            if q.qtype == T_A and ip.version == 4:
                answers.append(rr(T_A, ip.packed, LOCAL_TTL))
            elif q.qtype == T_AAAA and ip.version == 6:
                answers.append(rr(T_AAAA, ip.packed, LOCAL_TTL))
        return build_response(q, NOERROR, answers)   # andere Typen: NODATA


def is_private_reverse(name: str) -> bool:
    if not name.endswith(".in-addr.arpa"):
        return False
    parts = name[:-13].split(".")
    if len(parts) != 4:
        return False
    try:
        return ipaddress.ip_address(".".join(reversed(parts))).is_private
    except ValueError:
        return False


# --------------------------------------------------------------------------
# Cache
# --------------------------------------------------------------------------
class DNSCache:
    def __init__(self, max_entries: int, min_ttl: int, max_ttl: int, neg_ttl: int):
        self.max_entries = max_entries
        self.min_ttl, self.max_ttl, self.neg_ttl = min_ttl, max_ttl, neg_ttl
        self._data: OrderedDict = OrderedDict()
        self._lock = threading.Lock()

    def get(self, key, q: Query) -> bytes | None:
        now = time.monotonic()
        with self._lock:
            entry = self._data.get(key)
            if entry is None:
                return None
            data, offsets, stored, expires = entry
            if now >= expires:
                del self._data[key]
                return None
            self._data.move_to_end(key)
        elapsed = int(now - stored)
        buf = bytearray(data)
        struct.pack_into("!H", buf, 0, q.id)
        # Question des aktuellen Clients übernehmen (gleiche Länge, evtl. andere
        # Groß-/Kleinschreibung durch DNS-0x20)
        buf[12:12 + len(q.question)] = q.question
        for off in offsets:                          # TTLs herunterzählen
            old = struct.unpack_from("!I", buf, off)[0]
            struct.pack_into("!I", buf, off, max(0, old - elapsed))
        return bytes(buf)

    def put(self, key, data: bytes, info: ResponseInfo) -> None:
        if self.max_entries <= 0 or info.flags & 0x0200 or info.rcode not in (NOERROR, NXDOMAIN):
            return
        ttl = info.min_ttl if info.min_ttl is not None else self.neg_ttl
        ttl = max(self.min_ttl, min(ttl, self.max_ttl))
        if ttl <= 0:
            return
        now = time.monotonic()
        with self._lock:
            self._data[key] = (data, info.ttl_offsets, now, now + ttl)
            self._data.move_to_end(key)
            while len(self._data) > self.max_entries:
                self._data.popitem(last=False)

    def clear(self) -> None:
        with self._lock:
            self._data.clear()

    def __len__(self) -> int:
        return len(self._data)


# --------------------------------------------------------------------------
# Upstream
# --------------------------------------------------------------------------
def recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            if buf:
                raise DNSError("Verbindung mitten in Nachricht geschlossen")
            return b""
        buf += chunk
    return buf


def parse_hostport(s: str, default_port: int) -> tuple[str, int]:
    s = s.strip()
    if s.startswith("["):                    # [2001:db8::1]:53
        host, _, rest = s[1:].partition("]")
        return host, int(rest[1:]) if rest.startswith(":") else default_port
    if s.count(":") == 1:                    # 1.2.3.4:53
        host, port = s.split(":")
        return host, int(port)
    return s, default_port                   # 1.2.3.4 oder nackte IPv6


class Upstream:
    """Fragt die Upstream-Server. Fällt einer aus, wird er 60 s übersprungen
    (sonst wartet jede Anfrage erst den Timeout ab). Zusätzlich gibt es
    Ausweich-Server: die DNS-Server, die das Netz selbst per DHCP verteilt
    (Router, Hochschule …) – nötig in Netzen, die fremde DNS-Server sperren."""

    PENALTY = 60

    def __init__(self, servers: list[tuple[str, int]], timeout: float):
        self.servers = servers
        self.fallback: list[tuple[str, int]] = []
        self.timeout = timeout
        self._bad_until: dict[tuple[str, int], float] = {}
        self.last_ok = 0.0
        self.last_fail = 0.0

    @staticmethod
    def _family(host: str) -> int:
        return socket.AF_INET6 if ":" in host else socket.AF_INET

    def ordered(self) -> list[tuple[str, int]]:
        now = time.monotonic()
        allsrv = list(dict.fromkeys(self.servers + self.fallback))
        good = [s for s in allsrv if self._bad_until.get(s, 0) <= now]
        bad = [s for s in allsrv if s not in good]
        return good + bad

    def status(self) -> list[dict]:
        now = time.monotonic()
        return [{"server": f"{h}:{p}", "fallback": (h, p) not in self.servers,
                 "ok": self._bad_until.get((h, p), 0) <= now}
                for h, p in dict.fromkeys(self.servers + self.fallback)]

    def query(self, data: bytes, tcp: bool) -> bytes | None:
        # Eigene zufällige ID gegen Cache-Poisoning, danach Original-ID zurück
        new_id = secrets.token_bytes(2)
        out = new_id + data[2:]
        for srv in self.ordered():
            host, port = srv
            try:
                resp = self._tcp(out, host, port) if tcp else self._udp(out, host, port)
            except (OSError, DNSError) as e:
                log.debug("Upstream %s:%d Fehler: %s", host, port, e)
                resp = None
            if resp and resp[:2] == new_id:
                self._bad_until.pop(srv, None)
                self.last_ok = time.monotonic()
                return data[:2] + resp[2:]
            if self._bad_until.get(srv, 0) <= time.monotonic():
                log.warning("Upstream %s:%d antwortet nicht – nutze vorerst die anderen", host, port)
            self._bad_until[srv] = time.monotonic() + self.PENALTY
        self.last_fail = time.monotonic()
        return None

    def probe(self) -> bool:
        """Testanfrage (example.com, A) – True, wenn irgendein Server antwortet."""
        q = (secrets.token_bytes(2) + b"\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"
             + b"\x07example\x03com\x00\x00\x01\x00\x01")
        return self.query(q, tcp=False) is not None

    def _udp(self, data: bytes, host: str, port: int) -> bytes | None:
        with socket.socket(self._family(host), socket.SOCK_DGRAM) as s:
            s.settimeout(self.timeout)
            s.connect((host, port))          # verwirft Pakete fremder Absender
            s.send(data)
            deadline = time.monotonic() + self.timeout
            while True:
                resp = s.recv(65535)
                if len(resp) >= 12 and resp[:2] == data[:2]:
                    return resp
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return None
                s.settimeout(remaining)

    def _tcp(self, data: bytes, host: str, port: int) -> bytes | None:
        with socket.create_connection((host, port), timeout=self.timeout) as s:
            s.sendall(struct.pack("!H", len(data)) + data)
            hdr = recv_exact(s, 2)
            if not hdr:
                return None
            return recv_exact(s, struct.unpack("!H", hdr)[0])


# --------------------------------------------------------------------------
# Statistik
# --------------------------------------------------------------------------
class Stats:
    CAP = 50_000
    BUCKET = 600          # 10 Minuten je Balken im Verlauf
    BUCKETS = 144         # 24 Stunden

    def __init__(self, recent: int = 2000):
        self._lock = threading.Lock()
        self.started = time.time()
        self.counts: Counter = Counter()
        self.top_blocked: Counter = Counter()
        self.top_allowed: Counter = Counter()
        self.top_clients: Counter = Counter()
        self.history: dict[int, list[int]] = {}       # Bucket-Start -> [erlaubt, geblockt]
        self.recent: deque = deque(maxlen=recent)     # letzte Anfragen fürs Query-Log

    def record(self, client: str, name: str, qtype: str, status: str, ms: float) -> None:
        kind = status.split(":", 1)[0]
        now = time.time()
        with self._lock:
            self.counts["total"] += 1
            self.counts[kind] += 1
            self.top_clients[client] += 1
            target = self.top_blocked if kind == "blocked" else self.top_allowed
            target[name or "."] += 1
            for attr in ("top_blocked", "top_allowed", "top_clients"):
                c = getattr(self, attr)
                if len(c) > self.CAP:   # Speicher begrenzen
                    setattr(self, attr, Counter(dict(c.most_common(self.CAP // 10))))
            b = int(now // self.BUCKET) * self.BUCKET
            self.history.setdefault(b, [0, 0])[1 if kind == "blocked" else 0] += 1
            if len(self.history) > self.BUCKETS + 10:
                cutoff = b - self.BUCKETS * self.BUCKET
                for k in [k for k in self.history if k <= cutoff]:
                    del self.history[k]
            self.recent.append((now, client, qtype, name or ".", status, round(ms, 1)))

    def history_series(self) -> list[dict]:
        now_b = int(time.time() // self.BUCKET) * self.BUCKET
        with self._lock:
            return [{"t": b, "allowed": self.history.get(b, (0, 0))[0],
                     "blocked": self.history.get(b, (0, 0))[1]}
                    for b in range(now_b - (self.BUCKETS - 1) * self.BUCKET,
                                   now_b + 1, self.BUCKET)]

    def queries(self, n: int = 200, search: str = "", kind: str = "all") -> list[dict]:
        with self._lock:
            items = list(self.recent)
        search = search.lower()
        out = []
        for t, client, qtype, name, status, ms in reversed(items):
            blocked = status.startswith("blocked")
            if (kind == "blocked" and not blocked) or (kind == "allowed" and blocked):
                continue
            if search and search not in name and search not in client:
                continue
            out.append({"t": t, "client": client, "type": qtype, "domain": name,
                        "status": status, "ms": ms})
            if len(out) >= n:
                break
        return out

    def snapshot(self, n: int = 10) -> dict:
        with self._lock:
            total = self.counts["total"]
            blocked = self.counts["blocked"]
            return {
                "uptime_seconds": int(time.time() - self.started),
                "queries_total": total,
                "queries_blocked": blocked,
                "percent_blocked": round(100 * blocked / total, 1) if total else 0.0,
                "by_status": dict(self.counts),
                "top_blocked": self.top_blocked.most_common(n),
                "top_allowed": self.top_allowed.most_common(n),
                "top_clients": self.top_clients.most_common(n),
            }


# --------------------------------------------------------------------------
# Resolver – die eigentliche Logik
# --------------------------------------------------------------------------
class Resolver:
    def __init__(self, filt: Filter, cache: DNSCache, upstream: Upstream, stats: Stats,
                 block_mode: str, allowed_nets: list | None):
        self.filter = filt
        self.cache = cache
        self.upstream = upstream
        self.stats = stats
        self.block_mode = block_mode
        self.allowed_nets = allowed_nets
        self._disabled_until = 0.0
        self.system_dns = None

    # ---- Blocken an/aus ---------------------------------------------------
    def blocking_active(self) -> bool:
        return time.time() >= self._disabled_until

    def disable(self, seconds: int) -> None:
        self._disabled_until = time.time() + seconds if seconds > 0 else float("inf")
        self.flush_caches()
        log.warning("Blocken deaktiviert%s", f" für {seconds}s" if seconds > 0 else " (unbefristet)")

    def enable(self) -> None:
        self._disabled_until = 0.0
        self.flush_caches()
        log.warning("Blocken aktiviert")

    def flush_caches(self) -> None:
        """pyhole-Cache leeren und – wenn pyhole den System-DNS verwaltet – auch
        den DNS-Cache des Betriebssystems. Sonst liefert z.B. macOS frisch
        gesperrte Domains bis zum Ablauf ihrer TTL (teils Stunden) weiter aus."""
        self.cache.clear()
        if self.system_dns:
            threading.Thread(target=self.system_dns._flush, daemon=True).start()

    def blocking_status(self) -> dict:
        active = self.blocking_active()
        until = self._disabled_until
        return {"blocking": active,
                "resume_in": None if active or until == float("inf")
                else max(0, int(until - time.time()))}

    def info(self) -> dict:
        return {"version": __version__, "block_mode": self.block_mode,
                "upstreams": [f"{h}:{p}" for h, p in self.upstream.servers],
                "system_dns": self.system_dns.description if self.system_dns else None,
                "dns_suspended": bool(self.system_dns and self.system_dns.suspended),
                "upstream_status": self.upstream.status(),
                "allowed_clients": [str(n) for n in self.allowed_nets]
                if self.allowed_nets else ["private Netze", "Loopback"]}

    # ---- Hilfen -------------------------------------------------------------
    def _client_allowed(self, client: str) -> bool:
        try:
            ip = ipaddress.ip_address(client.split("%", 1)[0])
        except ValueError:
            return False
        if ip.version == 6 and ip.ipv4_mapped:
            ip = ip.ipv4_mapped
        if self.allowed_nets is None:
            return ip.is_private or ip.is_loopback or ip.is_link_local
        return any(ip in net for net in self.allowed_nets)

    def _blocked(self, q: Query) -> bytes:
        if self.block_mode == "nxdomain":
            return build_response(q, NXDOMAIN)
        if q.qtype == T_A:
            return build_response(q, NOERROR, [rr(T_A, b"\x00" * 4, BLOCKED_TTL)])
        if q.qtype == T_AAAA:
            return build_response(q, NOERROR, [rr(T_AAAA, b"\x00" * 16, BLOCKED_TTL)])
        return build_response(q, NOERROR)             # NODATA für alles andere

    # ---- Einstieg -----------------------------------------------------------
    def handle(self, data: bytes, client: str, tcp: bool) -> bytes | None:
        t0 = time.monotonic()
        try:
            q = parse_query(data)
        except DNSError as e:
            log.debug("Ungültige Anfrage von %s: %s", client, e)
            return formerr(data)

        status, resp = self._resolve(q, data, client, tcp)
        if not tcp and len(resp) > q.max_udp:
            resp = truncated(q)                      # Client wiederholt per TCP

        ms = (time.monotonic() - t0) * 1000
        qtype = QTYPE_NAMES.get(q.qtype, str(q.qtype))
        self.stats.record(client, q.name, qtype, status, ms)
        qlog.info("%s %-5s %s -> %s (%.1f ms)", client, qtype, q.name or ".", status, ms)
        return resp

    def _resolve(self, q: Query, data: bytes, client: str, tcp: bool) -> tuple[str, bytes]:
        if not self._client_allowed(client):
            return "refused", build_response(q, REFUSED)
        if q.opcode != 0:
            return "notimp", build_response(q, NOTIMP)

        local = self.filter.local_answer(q)
        if local is not None:
            return "local", local

        name = q.name
        if name in FORCE_NXDOMAIN:
            return "special", build_response(q, NXDOMAIN)
        if (name and "." not in name) or is_private_reverse(name):
            return "local-nx", build_response(q, NXDOMAIN)

        blocking = self.blocking_active()
        verdict = NONE
        if blocking:
            verdict, reason = self.filter.check(name)
            if verdict == BLOCK:
                return f"blocked:{reason}", self._blocked(q)

        key = (name, q.qtype, q.qclass)
        cached = self.cache.get(key, q)
        if cached is not None:
            return "cached", cached

        resp = self.upstream.query(data, tcp)
        if resp is None:
            return "servfail", build_response(q, SERVFAIL)
        try:
            info = scan_response(resp)
        except DNSError as e:
            log.debug("Kaputte Upstream-Antwort für %s: %s", name, e)
            return "servfail", build_response(q, SERVFAIL)

        # Deep-CNAME-Inspection (außer die Anfrage selbst ist gewhitelistet)
        if blocking and verdict != ALLOW:
            for target in info.cnames:
                v, reason = self.filter.check(target)
                if v == BLOCK:
                    return f"blocked:cname({target})", self._blocked(q)

        self.cache.put(key, resp, info)
        return "forwarded", resp


# --------------------------------------------------------------------------
# Netzwerk-Server
# --------------------------------------------------------------------------
class UDPHandler(socketserver.BaseRequestHandler):
    def handle(self):
        data, sock = self.request
        resp = self.server.resolver.handle(data, self.client_address[0], tcp=False)
        if resp:
            try:
                sock.sendto(resp, self.client_address)
            except OSError as e:
                log.debug("Senden an %s fehlgeschlagen: %s", self.client_address, e)


class TCPHandler(socketserver.BaseRequestHandler):
    def handle(self):
        sock = self.request
        sock.settimeout(10)
        try:
            while True:                              # mehrere Queries pro Verbindung
                hdr = recv_exact(sock, 2)
                if not hdr:
                    return
                data = recv_exact(sock, struct.unpack("!H", hdr)[0])
                if not data:
                    return
                resp = self.server.resolver.handle(data, self.client_address[0], tcp=True)
                if not resp:
                    return
                sock.sendall(struct.pack("!H", len(resp)) + resp)
        except (OSError, DNSError):
            pass


def make_server(kind: str, host: str, port: int, resolver: Resolver):
    base = socketserver.UDPServer if kind == "udp" else socketserver.TCPServer
    handler = UDPHandler if kind == "udp" else TCPHandler
    cls = type(f"{kind.upper()}Server", (socketserver.ThreadingMixIn, base), {
        "address_family": socket.AF_INET6 if ":" in host else socket.AF_INET,
        "daemon_threads": True,
        "allow_reuse_address": True,
        "max_packet_size": 65535,
    })
    srv = cls((host, port), handler)
    srv.resolver = resolver
    return srv


# --------------------------------------------------------------------------
# JSON-API (für pyhole_gui.py)
# --------------------------------------------------------------------------
MAX_BODY = 6 * 1024 * 1024

class APIError(Exception):
    def __init__(self, code: int, msg: str):
        super().__init__(msg)
        self.code = code


class APIHandler(BaseHTTPRequestHandler):
    server_version = f"pyhole/{__version__}"

    def log_message(self, fmt, *args):
        log.debug("API %s - %s", self.client_address[0], fmt % args)

    def _common_headers(self) -> None:
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")

    def _send(self, code: int, obj) -> None:
        body = json.dumps(obj, ensure_ascii=False).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self._common_headers()
        self.end_headers()
        self.wfile.write(body)

    def _authorized(self, qs: dict) -> bool:
        token = self.headers.get("X-Api-Key") or qs.get("key", [""])[0]
        return secrets.compare_digest(token.encode(), self.server.token.encode())

    def _body(self) -> dict:
        length = int(self.headers.get("Content-Length") or 0)
        if length > MAX_BODY:
            raise APIError(413, "Anfrage zu groß")
        if not length:
            return {}
        try:
            data = json.loads(self.rfile.read(length))
        except ValueError:
            raise APIError(400, "Ungültiges JSON")
        if not isinstance(data, dict):
            raise APIError(400, "JSON-Objekt erwartet")
        return data

    def do_GET(self):
        self._dispatch("GET")

    def do_POST(self):
        self._dispatch("POST")

    def _dispatch(self, method: str) -> None:
        url = urlparse(self.path)
        path = url.path.rstrip("/") or "/"
        if method == "GET" and path == "/":
            return self._send(200, {"pyhole": __version__, "api": "/api/stats"})
        qs = parse_qs(url.query)
        if not self._authorized(qs):
            return self._send(401, {"error": "Zugangsschlüssel fehlt oder ist falsch"})
        try:
            code, obj = self._route(method, path, qs)
        except APIError as e:
            code, obj = e.code, {"error": str(e)}
        except (KeyError, FileNotFoundError):
            code, obj = 404, {"error": "Unbekannte Liste oder Ressource"}
        except (ValueError, re.error) as e:
            code, obj = 400, {"error": str(e)}
        self._send(code, obj)

    def _reload_async(self, download: bool, gravity_too: bool = True) -> None:
        r: Resolver = self.server.resolver

        def job():
            try:
                if download:
                    r.filter.update_gravity(force=True)
                r.filter.reload(gravity_too=gravity_too)
                r.flush_caches()
            except Exception:
                log.exception("Neuladen fehlgeschlagen")
        threading.Thread(target=job, daemon=True).start()

    def _route(self, method: str, path: str, qs: dict) -> tuple[int, object]:
        r: Resolver = self.server.resolver
        arg = lambda k, d="": qs.get(k, [d])[0]

        if method == "GET":
            if path == "/api/stats":
                data = r.stats.snapshot(int(arg("n", "10")))
                data.update(r.blocking_status())
                data.update(cache_entries=len(r.cache),
                            gravity_domains=len(r.filter.state.gravity),
                            history=r.stats.history_series(),
                            bucket_seconds=Stats.BUCKET, info=r.info())
                return 200, data
            if path == "/api/queries":
                n = max(1, min(int(arg("n", "200")), 2000))
                return 200, {"queries": r.stats.queries(n, arg("search"), arg("kind", "all"))}
            if path == "/api/check":
                domain = arg("domain").strip().lower().rstrip(".")
                verdict, reason = r.filter.check(domain)
                return 200, {"domain": domain, "verdict": verdict, "reason": reason}
            if path.startswith("/api/lists/"):
                name = path.split("/", 3)[3]
                return 200, {"name": name, "content": r.filter.read_list(name)}
            # Kurzformen für curl (wie in Version 1.0)
            if path == "/api/disable":
                r.disable(int(arg("seconds", "0")))
                return 200, r.blocking_status()
            if path == "/api/enable":
                r.enable()
                return 200, r.blocking_status()
            if path == "/api/reload":
                self._reload_async(arg("download", "0") == "1")
                return 202, {"reloading": True}

        if method == "POST":
            body = self._body()
            if path == "/api/blocking":
                if body.get("enabled", True):
                    r.enable()
                else:
                    r.disable(int(body.get("seconds") or 0))
                return 200, r.blocking_status()
            if path == "/api/reload":
                self._reload_async(bool(body.get("download")))
                return 202, {"reloading": True}
            if path == "/api/cache/clear":
                r.flush_caches()
                return 200, {"cache_entries": 0}
            if path.startswith("/api/lists/"):
                parts = path.split("/")          # ['', 'api', 'lists', name, ('add')]
                name = parts[3]
                if len(parts) == 5 and parts[4] == "add":
                    entry = r.filter.add_entry(name, str(body.get("entry", "")))
                    msg = {"added": entry}
                elif len(parts) == 4:
                    content = str(body.get("content", ""))
                    r.filter.write_list(name, content)
                    msg = {"saved": name, "ignored": invalid_lines(name, content)}
                    if msg["ignored"]:
                        log.warning("%s: %d Zeile(n) nicht erkannt: %s", name,
                                    len(msg["ignored"]), ", ".join(msg["ignored"][:5]))
                else:
                    raise APIError(404, "Unbekannter Pfad")
                if name == "adlists.txt":        # neue URLs müssen erst geladen werden
                    def job():
                        r.filter.update_gravity()
                        r.filter.reload()
                        r.flush_caches()
                    threading.Thread(target=job, daemon=True).start()
                else:                            # eigene Listen: sofort und schnell
                    r.filter.reload(gravity_too=False)
                    r.flush_caches()
                return 200, msg

        raise APIError(404, "Unbekannter Endpunkt")


class WebServer(ThreadingHTTPServer):
    daemon_threads = True

    def server_bind(self):
        # HTTPServer.server_bind() ruft socket.getfqdn() auf – ein Reverse-DNS-
        # Lookup, der beim Start hängt, wenn das System pyhole selbst als DNS
        # nutzt und pyhole noch nicht antwortet. Den Namen brauchen wir nicht.
        socketserver.TCPServer.server_bind(self)
        host, port = self.server_address[:2]
        self.server_name, self.server_port = host, port


def load_token(data_dir: Path) -> str:
    p = data_dir / "api_token"
    if p.exists():
        return p.read_text().strip()
    token = secrets.token_urlsafe(24)
    p.write_text(token + "\n")
    p.chmod(0o600)
    return token


# --------------------------------------------------------------------------
# System-DNS automatisch auf pyhole umstellen (macOS / NetworkManager)
# --------------------------------------------------------------------------
class SystemDNS:
    """Stellt beim Start den DNS-Server der aktiven Verbindung auf pyhole um
    und beim Beenden auf die alten Werte zurück.

    Die alten Werte landen vorher in einer Datei. Wird pyhole hart beendet
    (Absturz, kill -9, Stromausfall), stellt der nächste Start oder
    'pyhole.py --restore-dns' die Einstellungen daraus wieder her."""

    def __init__(self, state_file: Path, server: str, service: str | None = None):
        self.state_file = state_file
        self.server = server
        self.service = service
        self.description = ""
        self._lock = threading.Lock()
        self._last_error: str | None = None
        self.suspended = False

    def network_dns(self) -> list[str]:
        """DNS-Server, die das Netz selbst verteilt (DHCP) – als Ausweich-Upstream."""
        servers = []
        try:
            servers += self._dhcp_dns()
        except Exception as e:
            log.debug("DHCP-DNS nicht ermittelbar: %s", e)
        state = self._load_state() or {}
        servers += state.get("servers", [])                       # macOS: alte manuelle
        servers += re.split(r"[,\s]+", state.get("values", {}).get("ipv4.dns", ""))  # NM
        out = []
        for s in servers:
            s = s.strip()
            try:
                ipaddress.ip_address(s)
            except ValueError:
                continue
            if not self._is_self(s) and s not in out:
                out.append(s)
        return out

    def _dhcp_dns(self) -> list[str]:
        return []

    def suspend(self) -> None:
        """System-DNS vorübergehend zurückstellen (kein Upstream erreichbar)."""
        with self._lock:
            self.suspended = True
            self._restore_locked(self._load_state())
            self.description = "vorübergehend zurückgesetzt – kein DNS-Server erreichbar"

    def resume(self) -> None:
        self.suspended = False
        self.ensure()

    @staticmethod
    def detect(state_file: Path, server: str, service: str | None) -> "SystemDNS":
        if sys.platform == "darwin":
            return MacDNS(state_file, server, service)
        if sys.platform.startswith("linux") and shutil.which("nmcli"):
            return NetworkManagerDNS(state_file, server, service)
        raise RuntimeError("Automatisches Umstellen geht nur unter macOS und Linux mit "
                           "NetworkManager. Bitte den DNS-Server von Hand eintragen.")

    @staticmethod
    def _run(*cmd: str, check: bool = True) -> str:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
        if check and r.returncode != 0:
            raise RuntimeError(f"{' '.join(cmd)} fehlgeschlagen: "
                               f"{(r.stderr or r.stdout).strip()}")
        return r.stdout

    def _is_self(self, addr: str) -> bool:
        """True, wenn die Adresse auf pyhole selbst zeigt (127.0.0.1, ::1, eigene IP)."""
        try:
            ip = ipaddress.ip_address(addr.strip())
        except ValueError:
            return False
        return ip.is_loopback or addr.strip() == self.server

    def _only_self(self, servers: list[str]) -> bool:
        servers = [s for s in servers if s.strip()]
        return bool(servers) and all(self._is_self(s) for s in servers)

    def _load_state(self) -> dict | None:
        try:
            return json.loads(self.state_file.read_text())
        except (FileNotFoundError, ValueError):
            return None

    # ---- öffentlich -----------------------------------------------------------
    def ensure(self) -> None:
        """Regelmäßig aufrufen: sorgt dafür, dass die gerade aktive Verbindung auf
        pyhole zeigt – auch nach dem Hochfahren (noch kein WLAN), nach einem
        Verbindungswechsel oder wenn jemand den DNS zurückgesetzt hat."""
        with self._lock:
            try:
                target = self._active_target()
                state = self._load_state()
                if state and state["target"] != target:
                    log.info("Aktive Verbindung gewechselt: %s → %s", state["target"], target)
                    self._restore_locked(state)
                    state = None
                if state is None:
                    self._apply_locked()
                else:
                    now = self._current_servers(state)
                    if now is not None and self.server not in now:
                        log.info("DNS von %s wurde verändert – stelle wieder auf pyhole um", target)
                        self._set_ours(state)
                        self._flush()
                    self.description = f"{state['target']} → {self.server}"
                self._last_error = None
            except Exception as e:      # z.B. noch kein Netz – beim nächsten Mal erneut
                self.description = ""
                if str(e) != self._last_error:
                    log.warning("System-DNS: %s", e)
                    self._last_error = str(e)

    def apply(self) -> None:
        with self._lock:
            if self.state_file.exists():
                log.warning("pyhole wurde beim letzten Mal nicht sauber beendet – "
                            "stelle zuerst die alten DNS-Einstellungen wieder her")
                self._restore_locked(self._load_state())
            self._apply_locked()

    def restore(self) -> bool:
        with self._lock:
            return self._restore_locked(self._load_state())

    def _apply_locked(self) -> None:
        state = self._read_current()
        self.state_file.write_text(json.dumps(state, indent=2))   # erst sichern …
        try:
            self._set_ours(state)                                 # … dann ändern
            self._flush()
            now = self._current_servers(state)
            if now is not None and self.server not in now:
                raise RuntimeError(f"Umstellen hat nicht gegriffen – {state['target']} nutzt "
                                   f"weiterhin {', '.join(now) or 'automatisch'}")
        except Exception:
            self._restore_locked(state)
            raise
        self.description = f"{state['target']} → {self.server}"
        log.info("System-DNS umgestellt: %s nutzt jetzt pyhole (%s), vorher: %s",
                 state["target"], self.server, state.get("summary") or "automatisch")

    def _restore_locked(self, state: dict | None) -> bool:
        if not state:
            self.state_file.unlink(missing_ok=True)
            return False
        summary = self._restore(state)
        self._flush()
        self.state_file.unlink(missing_ok=True)
        self.description = ""
        log.info("System-DNS wiederhergestellt: %s nutzt wieder %s",
                 state["target"], summary or "den automatischen DNS-Server")
        return True

    # ---- plattformspezifisch ----------------------------------------------------
    def _current_servers(self, state: dict) -> list[str] | None:
        return None   # optional: aktuelle Server zur Kontrolle

    def _active_target(self) -> str: raise NotImplementedError
    def _read_current(self) -> dict: raise NotImplementedError
    def _set_ours(self, state: dict) -> None: raise NotImplementedError
    def _restore(self, state: dict) -> str: raise NotImplementedError
    def _flush(self) -> None: pass


class MacDNS(SystemDNS):
    def _active_target(self) -> str:
        return self._service()

    def _device(self) -> str | None:
        m = re.search(r"interface:\s*(\S+)", self._run("route", "-n", "get", "default", check=False))
        return m.group(1) if m else None

    def _dhcp_dns(self) -> list[str]:
        dev = self._device()
        if not dev:
            return []
        out = self._run("ipconfig", "getoption", dev, "domain_name_server", check=False)
        return out.split()

    def _service(self) -> str:
        if self.service:
            return self.service
        # Schnittstelle der Standardroute (z.B. en0) -> Dienstname ("WLAN", "Wi-Fi" …)
        route = self._run("route", "-n", "get", "default", check=False)
        m = re.search(r"interface:\s*(\S+)", route)
        device = m.group(1) if m else None
        order = self._run("networksetup", "-listnetworkserviceorder")
        services = re.findall(r"^\((?:\d+|\*)\)\s+(.+?)\s*\n\(Hardware Port: .*?, Device: (.*?)\)",
                              order, re.M)
        for name, dev in services:
            if dev == device:
                return name
        if not device:
            raise RuntimeError("Noch keine Netzwerkverbindung – pyhole stellt den DNS um, "
                               "sobald eine besteht")
        raise RuntimeError(f"Kein Netzwerkdienst für Schnittstelle {device!r} gefunden – "
                           "bitte mit --dns-service angeben (siehe "
                           "'networksetup -listallnetworkservices')")

    def _read_current(self) -> dict:
        service = self._service()
        out = self._run("networksetup", "-getdnsservers", service)
        servers = self._parse_servers(out)
        if self._only_self(servers):
            log.warning("%s zeigt schon auf %s (wohl von Hand eingetragen) – beim Beenden "
                        "stellt pyhole auf den automatischen DNS-Server des Routers zurück",
                        service, ", ".join(servers))
            servers = []
        log.info("Netzwerkdienst: %s", service)
        return {"platform": "macos", "target": service, "servers": servers,
                "summary": ", ".join(servers)}

    @staticmethod
    def _parse_servers(out: str) -> list[str]:
        servers = []
        for word in out.split():
            try:
                servers.append(str(ipaddress.ip_address(word)))
            except ValueError:            # "There aren't any DNS Servers set …"
                pass
        return servers

    def _current_servers(self, state: dict) -> list[str]:
        return self._parse_servers(self._run("networksetup", "-getdnsservers", state["target"]))

    def _set_ours(self, state: dict) -> None:
        self._run("networksetup", "-setdnsservers", state["target"], self.server)

    def _restore(self, state: dict) -> str:
        servers = [s for s in state["servers"] if not self._is_self(s)]   # alte Backups
        self._run("networksetup", "-setdnsservers", state["target"], *(servers or ["empty"]))
        return ", ".join(servers)

    def _flush(self) -> None:
        self._run("dscacheutil", "-flushcache", check=False)
        self._run("killall", "-HUP", "mDNSResponder", check=False)


class NetworkManagerDNS(SystemDNS):
    FIELDS = ("ipv4.dns", "ipv4.ignore-auto-dns", "ipv6.dns", "ipv6.ignore-auto-dns")

    @staticmethod
    def _unescape(v: str) -> str:
        return v.replace("\\:", ":").replace("\\\\", "\\")

    def _active(self) -> list[tuple[str, str, str]]:
        out = self._run("nmcli", "-t", "-f", "NAME,DEVICE,TYPE", "con", "show", "--active")
        active = []
        for line in out.splitlines():
            parts = re.split(r"(?<!\\):", line)
            if len(parts) >= 3 and parts[1] and parts[2] != "loopback":
                active.append((self._unescape(parts[0]), parts[1], parts[2]))
        return active

    def _active_target(self) -> str:
        return self._connection()[0]

    def _dhcp_dns(self) -> list[str]:
        _, dev = self._connection()
        out = self._run("nmcli", "-g", "DHCP4.OPTION", "device", "show", dev, check=False)
        m = re.search(r"domain_name_servers\s*=\s*([0-9. ]+)", out)
        return m.group(1).split() if m else []

    def _current_servers(self, state: dict) -> list[str]:
        v = self._unescape(self._run("nmcli", "-g", "ipv4.dns", "con", "show",
                                     state["target"]).strip())
        return [x for x in re.split(r"[,\s]+", v) if x]

    def _connection(self) -> tuple[str, str]:
        active = self._active()
        if self.service:
            for name, dev, _ in active:
                if name == self.service:
                    return name, dev
            raise RuntimeError(f"Verbindung {self.service!r} ist nicht aktiv")
        route = self._run("ip", "route", "show", "default", check=False)
        m = re.search(r"\bdev\s+(\S+)", route)
        for name, dev, _ in active:
            if m and dev == m.group(1):
                return name, dev
        wifi = [a for a in active if "wireless" in a[2]]
        if wifi:
            return wifi[0][0], wifi[0][1]
        raise RuntimeError("Noch keine aktive Netzwerkverbindung – pyhole stellt den DNS um, "
                           "sobald eine besteht")

    def _read_current(self) -> dict:
        name, dev = self._connection()
        values = {f: self._unescape(self._run("nmcli", "-g", f, "con", "show", name).strip())
                  for f in self.FIELDS}
        values = self._sanitize(values)
        return {"platform": "networkmanager", "target": name, "device": dev,
                "values": values, "summary": values["ipv4.dns"]}

    def _modify(self, state: dict, values: dict) -> None:
        args = []
        for k, v in values.items():
            args += [k, v]
        self._run("nmcli", "con", "mod", state["target"], *args)
        # Nur übernehmen, wenn die Verbindung gerade aktiv ist – eine inaktive
        # (z.B. das alte WLAN nach einem Netzwechsel) darf nicht hochgefahren werden.
        if (state["target"], state["device"]) in {(n, d) for n, d, _ in self._active()}:
            try:   # ohne WLAN-Neuverbindung übernehmen, notfalls neu verbinden
                self._run("nmcli", "dev", "reapply", state["device"])
            except RuntimeError:
                self._run("nmcli", "con", "up", state["target"])

    def _sanitize(self, values: dict) -> dict:
        """Zeigt die 'alte' Einstellung schon auf pyhole, wäre das Zurückstellen
        wirkungslos – dann zurück auf automatisch (DNS vom Router)."""
        if self._only_self(re.split(r"[,\s]+", values.get("ipv4.dns", ""))):
            log.warning("Verbindung zeigt schon auf %s (wohl von Hand eingetragen) – beim "
                        "Beenden stellt pyhole auf den automatischen DNS-Server zurück",
                        values["ipv4.dns"])
            values = dict(values, **{"ipv4.dns": "", "ipv4.ignore-auto-dns": "no",
                                     "ipv6.ignore-auto-dns": "no"})
        return values

    def _set_ours(self, state: dict) -> None:
        self._modify(state, {"ipv4.dns": self.server, "ipv4.ignore-auto-dns": "yes",
                             "ipv6.dns": "", "ipv6.ignore-auto-dns": "yes"})

    def _restore(self, state: dict) -> str:
        values = self._sanitize(state["values"])
        self._modify(state, values)
        return values["ipv4.dns"]

    def _flush(self) -> None:
        if shutil.which("resolvectl"):
            self._run("resolvectl", "flush-caches", check=False)


# --------------------------------------------------------------------------
# Hintergrunddienst steuern (launchd auf macOS, systemd unter Linux)
#
# Die Desktop-GUI (pyhole_gui.py) ruft diese Aktionen mit Admin-Rechten auf:
#   pyhole.py --service start|stop|autostart-on|autostart-off|grant|uninstall
# Autostart ist standardmäßig AUS.
# --------------------------------------------------------------------------
SERVICE_LABEL = "de.pyhole"
CLEANUP_LABEL = "de.pyhole.cleanup"
LAUNCHD_PLIST = Path(f"/Library/LaunchDaemons/{SERVICE_LABEL}.plist")
CLEANUP_PLIST = Path(f"/Library/LaunchDaemons/{CLEANUP_LABEL}.plist")
SYSTEMD_UNIT = Path("/etc/systemd/system/pyhole.service")
SERVICE_ACTIONS = ("start", "stop", "autostart-on", "autostart-off", "grant", "uninstall")


FROZEN = bool(getattr(sys, "frozen", False))      # als App gebaut (PyInstaller)?


def app_root() -> Path | None:
    """Bei der gebauten App: der Ordner, der als Ganzes kopiert wird
    (macOS: pyhole.app, Linux: der dist-Ordner). Sonst None."""
    if not FROZEN:
        return None
    exe = Path(sys.executable).resolve()
    for p in exe.parents:
        if p.suffix == ".app":
            return p
    return exe.parent


def engine_cmd(base: Path | None = None) -> list[str]:
    """Befehl, der die pyhole-Engine startet – aus dem Dienstordner (base) oder von hier.
    Skript:  python3 …/pyhole.py      Gebaute App:  …/pyhole.app/Contents/MacOS/pyhole --engine"""
    if not FROZEN:
        script = base / "pyhole.py" if base else Path(__file__).resolve()
        return [sys.executable, str(script)]
    root = app_root()
    exe = Path(sys.executable).resolve()
    if base:
        exe = base / root.name / exe.relative_to(root)
    return [str(exe), "--engine"]


def service_base() -> Path:
    # Nicht in ~/Downloads o.ä. lassen: macOS verbietet Hintergrunddiensten den
    # Zugriff auf Schreibtisch, Dokumente und Downloads.
    if sys.platform == "darwin":
        return Path("/Library/Application Support/pyhole")
    if sys.platform.startswith("linux") and shutil.which("systemctl"):
        return Path("/opt/pyhole")
    raise RuntimeError("Der Dienst geht nur unter macOS (launchd) und Linux (systemd)")


def service_data() -> Path:
    return service_base() / "pyhole_data"


def service_status() -> dict:
    """Ohne Root-Rechte abfragbar – für die GUI."""
    if sys.platform == "darwin":
        installed = LAUNCHD_PLIST.exists()
        autostart = False
        if installed:
            import plistlib
            try:
                with open(LAUNCHD_PLIST, "rb") as f:
                    autostart = bool(plistlib.load(f).get("RunAtLoad"))
            except Exception:
                pass
    else:
        installed = SYSTEMD_UNIT.exists()
        r = subprocess.run(["systemctl", "is-enabled", "pyhole"], capture_output=True, text=True)
        autostart = r.stdout.strip() == "enabled"
    return {"installed": installed, "autostart": autostart, "data_dir": str(service_data())}


def passthrough_args(argv: list[str]) -> list[str]:
    """Kommandozeile für den Dienst: alles außer Steuer-Schaltern."""
    out, skip = [], False
    for a in argv:
        if skip:
            skip = False
            continue
        if a in ("--service", "--owner", "--data-dir"):
            skip = True
            continue
        if a.split("=", 1)[0] in ("--service", "--owner", "--data-dir") or \
                a in ("--uninstall-service", "--set-dns"):
            continue
        out.append(a)
    return out


def _port_free(port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        try:
            s.bind(("0.0.0.0", port))
            return True
        except OSError:
            return False


def _api_up(timeout: float) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", 8053), timeout=1):
                return True
        except OSError:
            time.sleep(0.3)
    return False


def _owner_ids(owner: str | None) -> tuple[int, int] | None:
    owner = owner or os.environ.get("SUDO_USER")
    if not owner or owner == "root":
        return None
    import pwd
    pw = pwd.getpwnam(owner)
    return pw.pw_uid, pw.pw_gid


def _prepare_files(owner: str | None) -> None:
    """pyhole.py ins Dienstverzeichnis kopieren, Daten übernehmen, Schlüssel freigeben."""
    base, data = service_base(), service_data()
    base.mkdir(parents=True, exist_ok=True)
    if FROZEN:
        _install_app(base)
        src_data = None
    else:
        src = Path(__file__).resolve()
        if src != (base / "pyhole.py").resolve():
            shutil.copy2(src, base / "pyhole.py")
        src_data = src.parent / "pyhole_data"
    if src_data and src_data.is_dir() and not data.exists():
        # Listen, Blocklisten-Cache und Zugangsschlüssel übernehmen
        shutil.copytree(src_data, data, ignore=shutil.ignore_patterns(
            "dns_backup.json", "*.log", "*.tmp"))
        log.info("Daten übernommen aus %s", src_data)
    data.mkdir(parents=True, exist_ok=True)
    data.chmod(0o755)
    Filter(data, 86400).init_files()
    _grant(owner)


def _install_app(base: Path) -> None:
    """Gebaute App ins Dienstverzeichnis kopieren – nur wenn sie sich geändert hat.
    So läuft der Dienst weiter, auch wenn pyhole.app verschoben oder gelöscht wird."""
    root = app_root()
    dest = base / root.name
    if root.resolve() == dest.resolve():
        return
    rel = Path(sys.executable).resolve().relative_to(root)
    src_exe, dst_exe = root / rel, dest / rel
    if dst_exe.exists():
        a, b = src_exe.stat(), dst_exe.stat()
        if a.st_size == b.st_size and int(a.st_mtime) == int(b.st_mtime):
            return                                   # gleiche Version, nichts zu tun
    tmp = base / (root.name + ".neu")
    shutil.rmtree(tmp, ignore_errors=True)
    shutil.copytree(root, tmp, symlinks=True)
    old = base / (root.name + ".alt")
    shutil.rmtree(old, ignore_errors=True)
    if dest.exists():
        os.rename(dest, old)
    os.rename(tmp, dest)
    shutil.rmtree(old, ignore_errors=True)
    log.info("App installiert nach %s", dest)


def _grant(owner: str | None) -> None:
    """Zugangsschlüssel für den Benutzer der GUI lesbar machen (nur für ihn)."""
    token = service_data() / "api_token"
    service_data().mkdir(parents=True, exist_ok=True)
    load_token(service_data())
    ids = _owner_ids(owner)
    if ids:
        os.chown(token, *ids)
    token.chmod(0o600)


def _write_launchd(autostart: bool, extra: list[str]) -> None:
    import plistlib
    base, data = service_base(), service_data()
    logfile = str(data / "pyhole.log")
    job = {
        "Label": SERVICE_LABEL,
        "ProgramArguments": [*engine_cmd(base), "--data-dir", str(data), *extra],
        "WorkingDirectory": str(base),
        "RunAtLoad": autostart,
        "ExitTimeOut": 30,                    # Zeit zum Zurückstellen des DNS
        "StandardOutPath": logfile,
        "StandardErrorPath": logfile,
    }
    if autostart:                             # nach Absturz neu starten, nach Stopp nicht
        job["KeepAlive"] = {"SuccessfulExit": False}
        job["ThrottleInterval"] = 5
    with open(LAUNCHD_PLIST, "wb") as f:
        plistlib.dump(job, f)
    LAUNCHD_PLIST.chmod(0o644)
    if autostart:
        CLEANUP_PLIST.unlink(missing_ok=True)
    else:
        # Ohne Autostart: beim Hochfahren nur prüfen, ob pyhole beim letzten Mal
        # (z.B. durch Absturz oder Stromausfall) den DNS umgestellt gelassen hat.
        with open(CLEANUP_PLIST, "wb") as f:
            plistlib.dump({
                "Label": CLEANUP_LABEL,
                "ProgramArguments": [*engine_cmd(base), "--data-dir", str(data),
                                     "--restore-dns"],
                "RunAtLoad": True,
                "StandardOutPath": logfile,
                "StandardErrorPath": logfile,
            }, f)
        CLEANUP_PLIST.chmod(0o644)


def _write_systemd(extra: list[str]) -> None:
    base, data = service_base(), service_data()
    engine = " ".join(shlex.quote(c) for c in engine_cmd(base))
    datadir = shlex.quote(str(data))
    SYSTEMD_UNIT.write_text(f"""[Unit]
Description=pyhole DNS-Filter
After=network-online.target NetworkManager.service
Wants=network-online.target

[Service]
ExecStart={engine} --data-dir {datadir} {" ".join(shlex.quote(a) for a in extra)}
# Sicherheitsnetz: DNS auch nach einem Absturz zurückstellen
ExecStopPost={engine} --data-dir {datadir} --restore-dns
Restart=on-failure
RestartSec=3
TimeoutStopSec=30

[Install]
WantedBy=multi-user.target
""")
    SystemDNS._run("systemctl", "daemon-reload")


def _log_tail(lines: int = 15) -> str:
    if sys.platform == "darwin":
        try:
            return "\n".join((service_data() / "pyhole.log").read_text(
                errors="replace").splitlines()[-lines:])
        except OSError:
            return ""
    r = subprocess.run(["journalctl", "-u", "pyhole", "-n", str(lines), "--no-pager"],
                       capture_output=True, text=True)
    return r.stdout


def _stop() -> None:
    if sys.platform == "darwin":
        # bootout schickt SIGTERM und wartet – pyhole stellt dabei den DNS zurück
        subprocess.run(["launchctl", "bootout", f"system/{SERVICE_LABEL}"], capture_output=True)
    else:
        subprocess.run(["systemctl", "stop", "pyhole"], capture_output=True)
    for _ in range(60):
        if _port_free(53):
            break
        time.sleep(0.5)


def service_action(action: str, args: argparse.Namespace, argv: list[str]) -> int:
    if os.geteuid() != 0:
        log.error("Dafür braucht pyhole Admin-Rechte: sudo python3 pyhole.py --service %s", action)
        return 1
    extra = passthrough_args(argv)
    mac = sys.platform == "darwin"
    status = service_status()

    if action == "start":
        _stop()                                         # evtl. alte Instanz beenden
        if not _port_free(53):
            log.error("Port 53 ist belegt. Läuft pyhole noch in einem Terminal? Dort mit "
                      "Strg+C beenden.")
            return 1
        _prepare_files(args.owner)
        if mac:
            _write_launchd(status["autostart"], extra)
            SystemDNS._run("launchctl", "bootstrap", "system", str(LAUNCHD_PLIST))
            subprocess.run(["launchctl", "kickstart", f"system/{SERVICE_LABEL}"],
                           capture_output=True)
        else:
            _write_systemd(extra)
            SystemDNS._run("systemctl", "start", "pyhole")
        if not _api_up(20):
            log.error("pyhole ist nicht hochgekommen. Letzte Zeilen im Protokoll:\n%s",
                      _log_tail())
            return 1
        log.info("pyhole läuft.")
        return 0

    if action == "stop":
        _stop()
        log.info("pyhole ist gestoppt.")
        return 0

    if action in ("autostart-on", "autostart-off"):
        on = action == "autostart-on"
        _prepare_files(args.owner)
        if mac:
            # Nur die Datei ändern – launchd liest sie beim nächsten Hochfahren.
            # Ein laufendes pyhole bleibt dabei unberührt.
            _write_launchd(on, extra)
        else:
            if not SYSTEMD_UNIT.exists():
                _write_systemd(extra)
            SystemDNS._run("systemctl", "enable" if on else "disable", "pyhole")
        log.info("Autostart beim Hochfahren: %s", "an" if on else "aus")
        return 0

    if action == "grant":
        _grant(args.owner)
        log.info("Zugangsschlüssel freigegeben.")
        return 0

    if action == "uninstall":
        _stop()
        if mac:
            subprocess.run(["launchctl", "bootout", f"system/{CLEANUP_LABEL}"],
                           capture_output=True)
            LAUNCHD_PLIST.unlink(missing_ok=True)
            CLEANUP_PLIST.unlink(missing_ok=True)
        else:
            subprocess.run(["systemctl", "disable", "pyhole"], capture_output=True)
            SYSTEMD_UNIT.unlink(missing_ok=True)
            subprocess.run(["systemctl", "daemon-reload"], capture_output=True)
        state = service_data() / "dns_backup.json"
        if state.exists():
            SystemDNS.detect(state, "", args.dns_service).restore()
        log.info("Dienst entfernt. Listen und Einstellungen liegen noch in %s", service_base())
        return 0

    log.error("Unbekannte Aktion: %s", action)
    return 1


# --------------------------------------------------------------------------
# Hauptprogramm
# --------------------------------------------------------------------------
def drop_privileges(user: str) -> None:
    import pwd
    pw = pwd.getpwnam(user)
    os.setgroups([])
    os.setgid(pw.pw_gid)
    os.setuid(pw.pw_uid)
    log.info("Rechte abgegeben an Benutzer %s (uid %d)", user, pw.pw_uid)


def main() -> int:
    ap = argparse.ArgumentParser(description="pyhole – DNS-Filter à la Pi-hole")
    ap.add_argument("--listen", action="append",
                    help="Adresse zum Lauschen, mehrfach möglich (Standard: 0.0.0.0; '::' = Dual-Stack)")
    ap.add_argument("--port", type=int, default=53)
    ap.add_argument("--upstream", action="append",
                    help="Upstream-DNS, z.B. 9.9.9.9 oder [2620:fe::fe]:53 (mehrfach = Fallback)")
    ap.add_argument("--timeout", type=float, default=2.0, help="Upstream-Timeout in Sekunden")
    ap.add_argument("--data-dir", type=Path, default=Path("pyhole_data"))
    ap.add_argument("--block-mode", choices=["null", "nxdomain"], default="null")
    ap.add_argument("--cache-size", type=int, default=10_000)
    ap.add_argument("--min-ttl", type=int, default=0)
    ap.add_argument("--max-ttl", type=int, default=86_400)
    ap.add_argument("--neg-ttl", type=int, default=60, help="Cache-TTL für Antworten ohne TTL")
    ap.add_argument("--refresh-hours", type=float, default=24, help="Blocklisten-Aktualisierung")
    ap.add_argument("--allow", action="append", metavar="CIDR",
                    help="Erlaubte Client-Netze (Standard: private Netze + Loopback)")
    ap.add_argument("--api", default="127.0.0.1:8053", help="host:port der API oder 'off'")
    ap.add_argument("--user", help="Nach dem Binden zu diesem Benutzer wechseln (nur Unix)")
    ap.add_argument("--query-log", type=Path, help="Datei für das Query-Log (rotierend)")
    ap.add_argument("--ca-file", help="CA-Zertifikate (PEM) für den Download der Blocklisten")
    ap.add_argument("--block-private-relay", action="store_true",
                    help="iCloud Private Relay im Netz abschalten (mask.icloud.com → NXDOMAIN). "
                         "Vorsicht: kann bei eingeschaltetem Private Relay alle Seiten lahmlegen")
    ap.add_argument("--no-set-dns", action="store_true",
                    help="System-DNS NICHT automatisch auf pyhole umstellen. Standard: beim "
                         "Start umstellen, beim Beenden zurücksetzen (macOS, NetworkManager)")
    ap.add_argument("--set-dns", action="store_true", help=argparse.SUPPRESS)  # alt, jetzt Standard
    ap.add_argument("--service", choices=SERVICE_ACTIONS,
                    help="Hintergrunddienst steuern (braucht Admin-Rechte; wird von "
                         "pyhole_gui.py benutzt). Autostart ist standardmäßig aus.")
    ap.add_argument("--owner", help=argparse.SUPPRESS)       # Benutzer der GUI
    ap.add_argument("--uninstall-service", action="store_true", help=argparse.SUPPRESS)
    ap.add_argument("--dns-service", metavar="NAME",
                    help="Statt der aktiven Verbindung diesen Netzwerkdienst bzw. diese "
                         "NetworkManager-Verbindung umstellen, z.B. \"WLAN\"")
    ap.add_argument("--restore-dns", action="store_true",
                    help="Nur die gesicherten DNS-Einstellungen wiederherstellen und beenden")
    ap.add_argument("-v", "--verbose", action="count", default=0)
    args = ap.parse_args()

    logging.basicConfig(level=logging.DEBUG if args.verbose > 1 else logging.INFO,
                        format="%(asctime)s %(levelname)-7s %(message)s", datefmt="%H:%M:%S")
    qlog.propagate = args.verbose > 0
    qlog.setLevel(logging.INFO)
    if args.query_log:
        h = RotatingFileHandler(args.query_log, maxBytes=10 * 1024 * 1024, backupCount=3)
        h.setFormatter(logging.Formatter("%(asctime)s %(message)s"))
        qlog.addHandler(h)

    if args.uninstall_service:
        args.service = "uninstall"
    if args.service:
        try:
            return service_action(args.service, args, sys.argv[1:])
        except (RuntimeError, OSError, subprocess.SubprocessError) as e:
            log.error("Aktion '%s' fehlgeschlagen: %s", args.service, e)
            return 1

    state_file = args.data_dir / "dns_backup.json"
    if args.restore_dns:
        try:
            if not SystemDNS.detect(state_file, "", args.dns_service).restore():
                log.info("Keine gesicherten DNS-Einstellungen gefunden – nichts zu tun")
            return 0
        except (RuntimeError, OSError) as e:
            log.error("%s", e)
            return 1
    sysdns = None
    if args.no_set_dns:
        log.info("System-DNS wird nicht angefasst (--no-set-dns)")
    elif args.port != 53:
        log.info("System-DNS wird nicht umgestellt: Port %d statt 53 (Testbetrieb)", args.port)
    elif args.user:
        log.warning("System-DNS wird nicht umgestellt: mit --user fehlen pyhole später die "
                    "Rechte, ihn beim Beenden zurückzusetzen")
    else:
        listen = args.listen or ["0.0.0.0"]
        own_ip = "127.0.0.1" if set(listen) & {"0.0.0.0", "::", "127.0.0.1"} else \
            next((h for h in listen if ":" not in h), listen[0])
        try:
            sysdns = SystemDNS.detect(state_file, own_ip, args.dns_service)
        except RuntimeError as e:
            log.warning("%s", e)

    if args.block_private_relay:
        FORCE_NXDOMAIN.update(PRIVATE_RELAY)
    filt = Filter(args.data_dir, int(args.refresh_hours * 3600), args.ca_file)
    filt.init_files()
    filt.reload()                    # erst nur aus dem Cache – Server startet sofort

    upstreams = [parse_hostport(u, 53) for u in (args.upstream or ["9.9.9.9", "1.1.1.1"])]
    allowed = [ipaddress.ip_network(n, strict=False) for n in args.allow] if args.allow else None
    resolver = Resolver(filt, DNSCache(args.cache_size, args.min_ttl, args.max_ttl, args.neg_ttl),
                        Upstream(upstreams, args.timeout), Stats(), args.block_mode, allowed)

    servers = []
    try:
        for host in args.listen or ["0.0.0.0"]:
            for kind in ("udp", "tcp"):
                servers.append(make_server(kind, host, args.port, resolver))
                log.info("DNS %s lauscht auf %s:%d", kind.upper(), host, args.port)
        if args.api != "off":
            host, port = parse_hostport(args.api, 8053)
            WebServer.address_family = socket.AF_INET6 if ":" in host else socket.AF_INET
            api = WebServer((host, port), APIHandler)
            api.resolver, api.token = resolver, load_token(args.data_dir)
            servers.append(api)
            log.info("API für die GUI auf http://%s:%d/ (Zugangsschlüssel in %s)",
                     host if ":" not in host else f"[{host}]", port,
                     args.data_dir / "api_token")
    except PermissionError:
        log.error("Keine Berechtigung für Port %d – als root starten (mit --user) oder "
                  "'sudo setcap cap_net_bind_service=+ep $(readlink -f $(which python3))'",
                  args.port)
        return 1
    except OSError as e:
        log.error("Binden fehlgeschlagen: %s (läuft schon ein DNS-Dienst, z.B. "
                  "systemd-resolved oder dnsmasq?)", e)
        return 1

    if args.user:
        drop_privileges(args.user)

    stop = threading.Event()
    for srv in servers:
        threading.Thread(target=srv.serve_forever, daemon=True).start()

    def gravity_loop():
        while not stop.is_set():
            try:
                if filt.update_gravity():
                    filt.reload()
                    resolver.flush_caches()
            except Exception:
                log.exception("Fehler beim Aktualisieren der Blocklisten")
            stop.wait(min(filt.refresh_seconds, 3600))
    threading.Thread(target=gravity_loop, daemon=True).start()

    def on_hup(*_):
        def job():
            filt.reload()
            resolver.flush_caches()
        threading.Thread(target=job, daemon=True).start()

    signal.signal(signal.SIGINT, lambda *_: stop.set())
    signal.signal(signal.SIGTERM, lambda *_: stop.set())
    if hasattr(signal, "SIGHUP"):
        signal.signal(signal.SIGHUP, on_hup)

    log.info("pyhole %s läuft – Upstreams: %s, Blockmodus: %s", __version__,
             ", ".join(f"{h}:{p}" for h, p in upstreams), args.block_mode)
    dns_thread = None
    try:
        if sysdns:               # erst umstellen, wenn pyhole schon antwortet
            resolver.system_dns = sysdns

            def dns_watch():
                """Hält die aktive Verbindung auf pyhole – aber nur, solange pyhole
                selbst Antworten bekommt. Sonst DNS zurückstellen, damit das
                Internet weiterläuft, und später automatisch wieder umstellen."""
                fails = 0
                while not stop.is_set():
                    try:
                        fb = [(ip, 53) for ip in sysdns.network_dns()]
                        if fb != resolver.upstream.fallback:
                            resolver.upstream.fallback = fb
                            if fb:
                                log.info("Ausweich-DNS des Netzes: %s",
                                         ", ".join(h for h, _ in fb))
                        ok = resolver.upstream.probe()
                    except Exception as e:
                        log.debug("Prüfung fehlgeschlagen: %s", e)
                        ok = False
                    if ok:
                        fails = 0
                        if sysdns.suspended:
                            log.warning("DNS-Server wieder erreichbar – stelle wieder auf "
                                        "pyhole um")
                            sysdns.resume()
                        else:
                            sysdns.ensure()
                    else:
                        fails += 1
                        if fails == 1 and not sysdns.description:
                            log.warning("Kein Upstream-DNS erreichbar (%s) – System-DNS wird "
                                        "nicht umgestellt", ", ".join(
                                            f"{h}:{p}" for h, p in resolver.upstream.ordered()))
                        if fails >= 2 and not sysdns.suspended and sysdns.description:
                            log.error("Kein DNS-Server antwortet pyhole mehr – stelle den "
                                      "System-DNS vorübergehend zurück, damit das Internet "
                                      "weiter funktioniert")
                            sysdns.suspend()
                    stop.wait(15)
            dns_thread = threading.Thread(target=dns_watch, daemon=True)
            dns_thread.start()
        while not stop.is_set():
            stop.wait(1)
    finally:
        stop.set()
        log.info("Beende …")
        if dns_thread:
            dns_thread.join(timeout=35)
        if sysdns:               # zurückstellen, solange pyhole noch antwortet
            try:
                sysdns.restore()
            except Exception as e:
                log.error("DNS-Einstellungen konnten nicht zurückgesetzt werden: %s – "
                          "bitte 'sudo python3 pyhole.py --restore-dns' ausführen", e)
        for srv in servers:
            srv.shutdown()
            srv.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
