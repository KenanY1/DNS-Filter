#!/usr/bin/env python3
"""
pyhole – Programmfenster

Steuert den DNS-Filter pyhole.py, der als Hintergrunddienst läuft:
Starten/Stoppen, Pausieren, Autostart beim Hochfahren, Statistik,
Abfragen, Listen bearbeiten.

Start:  python3 pyhole_gui.py        (ohne sudo – für Start/Stopp fragt das
                                      Fenster selbst nach dem Admin-Passwort)

pyhole.py muss im selben Ordner liegen. Nur Python-Standardbibliothek (Tkinter).
"""
from __future__ import annotations

import getpass
import json
import os
import queue
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import tkinter as tk
import tkinter.font as tkfont
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from tkinter import messagebox, ttk

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
try:
    import pyhole  # nur für Pfade und Dienststatus – läuft hier ohne Root-Rechte
except ImportError:
    sys.exit("pyhole.py muss im selben Ordner liegen wie pyhole_gui.py")

API = "http://127.0.0.1:8053"
REFRESH_MS = 3000
MAC = sys.platform == "darwin"

STATUS = {
    "forwarded": "Weitergeleitet", "cached": "Aus dem Cache", "local": "Lokaler Eintrag",
    "local-nx": "Lokal abgewiesen", "special": "Sonderregel", "servfail": "Upstream-Fehler",
    "refused": "Abgelehnt (fremdes Netz)", "notimp": "Nicht unterstützt",
}
REASON = {"gravity": "Blockliste", "blacklist": "Eigene Sperrliste", "regex": "Regex-Regel"}

LISTS = [
    ("blacklist.txt", "Sperrliste",
     "Domains, die immer geblockt werden, samt aller Subdomains.", "tracker.example.com"),
    ("whitelist.txt", "Ausnahmen",
     "Domains, die nie geblockt werden. Mit *.example.com gilt die Ausnahme auch für alle "
     "Subdomains.", "*.example.com"),
    ("regex.txt", "Regex-Regeln",
     "Reguläre Ausdrücke (Python-Syntax). Jede Domain, auf die einer passt, wird geblockt.",
     r"^ads?[0-9]*\."),
    ("adlists.txt", "Blocklisten-Quellen",
     "Eine URL oder ein lokaler Dateipfad pro Zeile. Neue Quellen werden nach dem Speichern "
     "heruntergeladen.", "https://…/hosts"),
    ("custom.list", "Lokale Namen",
     "Eigene DNS-Einträge im hosts-Format: erst die IP, dann ein oder mehrere Namen.",
     "192.168.1.10 nas.lan"),
]


# --------------------------------------------------------------------------
# Hilfen
# --------------------------------------------------------------------------
def fmt(n: float) -> str:
    return f"{n:,.0f}".replace(",", ".")


def pct(n: float) -> str:
    return f"{n:.1f}".replace(".", ",")


def clock(t: float, seconds: bool = True) -> str:
    return time.strftime("%H:%M:%S" if seconds else "%H:%M", time.localtime(t))


def duration(s: int) -> str:
    if s < 60:
        return f"{s} s"
    m, h, d = s // 60, s // 3600, s // 86400
    if d:
        return f"{d} T {h % 24} h"
    if h:
        return f"{h} h {m % 60} min"
    return f"{m} min"


def describe(status: str) -> tuple[bool, str]:
    if status.startswith("blocked:"):
        r = status[8:]
        if r.startswith("cname(") and r.endswith(")"):
            return True, f"Geblockt über CNAME {r[6:-1]}"
        return True, f"Geblockt ({REASON.get(r, r)})"
    return False, STATUS.get(status, status)


class AuthError(Exception):
    pass


class Offline(Exception):
    pass


class Api:
    """Spricht mit dem laufenden pyhole über die lokale JSON-API."""

    def __init__(self):
        self.token: str | None = None
        self.token_denied = False

    @staticmethod
    def token_paths() -> list[Path]:
        paths = []
        try:
            paths.append(pyhole.service_data() / "api_token")
        except RuntimeError:
            pass
        paths.append(HERE / "pyhole_data" / "api_token")
        return paths

    def candidate_tokens(self) -> list[str]:
        tokens, self.token_denied = [], False
        for p in self.token_paths():
            try:
                t = p.read_text().strip()
                if t and t not in tokens:
                    tokens.append(t)
            except PermissionError:
                self.token_denied = True
            except OSError:
                pass
        return tokens

    def call(self, path: str, body: dict | None = None, timeout: float = 4):
        tokens = [self.token] if self.token else []
        tokens += [t for t in self.candidate_tokens() if t != self.token]
        if not tokens:
            tokens = [""]
        last_auth = None
        for tok in tokens:
            req = urllib.request.Request(API + path, headers={"X-Api-Key": tok})
            if body is not None:
                req.data = json.dumps(body).encode()
                req.add_header("Content-Type", "application/json")
            try:
                with urllib.request.urlopen(req, timeout=timeout) as r:
                    self.token = tok
                    return json.loads(r.read() or b"{}")
            except urllib.error.HTTPError as e:
                if e.code == 401:
                    last_auth = e
                    continue
                try:
                    msg = json.loads(e.read()).get("error")
                except Exception:
                    msg = None
                raise RuntimeError(msg or f"Fehler {e.code}") from None
            except (urllib.error.URLError, OSError, TimeoutError):
                raise Offline() from None
        self.token = None
        raise AuthError() from last_auth


def run_admin(args: list[str], prompt: str) -> tuple[bool, str]:
    """Führt pyhole.py mit Admin-Rechten aus (macOS-Passwortdialog bzw. pkexec).

    pyhole.py wird vorher nach /tmp kopiert: macOS verbietet Admin-Befehlen sonst
    womöglich den Zugriff auf Downloads, Schreibtisch und Dokumente."""
    if pyhole.FROZEN:
        # Gebaute App: das App-Programm selbst startet die Engine (--engine)
        root = pyhole.app_root()
        home = Path.home()
        if MAC and any(root.resolve().is_relative_to(home / d)
                       for d in ("Downloads", "Desktop", "Documents")):
            return False, ("Bitte verschiebe pyhole.app zuerst in den Programme-Ordner. "
                           "Aus Downloads, Schreibtisch oder Dokumente darf macOS die App "
                           "nicht mit Admin-Rechten starten.")
        return _run_privileged([*pyhole.engine_cmd(), *args, "--owner", getpass.getuser()],
                               prompt)
    stage = Path(tempfile.mkdtemp(prefix="pyhole-"))
    try:
        shutil.copy2(HERE / "pyhole.py", stage / "pyhole.py")
        src = HERE / "pyhole_data"
        try:
            first_install = not pyhole.service_data().exists()
        except RuntimeError:
            first_install = False
        if src.is_dir() and first_install:      # Listen + Schlüssel beim 1. Mal übernehmen
            shutil.copytree(src, stage / "pyhole_data", ignore=shutil.ignore_patterns(
                "dns_backup.json", "*.log", "*.tmp"))
        os.chmod(stage, 0o755)
        cmd = [sys.executable, str(stage / "pyhole.py"), *args, "--owner", getpass.getuser()]
        return _run_privileged(cmd, prompt)
    finally:
        shutil.rmtree(stage, ignore_errors=True)


def _run_privileged(cmd: list[str], prompt: str) -> tuple[bool, str]:
    """cmd mit Admin-Rechten ausführen: macOS-Passwortdialog bzw. pkexec unter Linux."""
    if MAC:
        sh = " ".join(shlex.quote(c) for c in cmd) + " 2>&1"
        esc = lambda s: s.replace("\\", "\\\\").replace('"', '\\"')
        script = (f'do shell script "{esc(sh)}" with prompt "{esc(prompt)}" '
                  f'with administrator privileges')
        r = subprocess.run(["osascript", "-e", script], capture_output=True, text=True)
        if r.returncode != 0:
            if "-128" in r.stderr:
                return False, ""
            return False, r.stderr.replace("execution error:", "").strip()
        return True, r.stdout
    if shutil.which("pkexec"):
        r = subprocess.run(["pkexec", *cmd], capture_output=True, text=True)
        if r.returncode in (126, 127) and "Error" not in (r.stderr or ""):
            return False, ""
        return r.returncode == 0, (r.stdout + r.stderr)
    return False, ("pkexec fehlt. Bitte im Terminal ausführen:\nsudo "
                   + " ".join(shlex.quote(c) for c in cmd))


def last_error(text: str) -> str:
    lines = [l.split("ERROR", 1)[-1].strip() for l in text.splitlines() if "ERROR" in l]
    return "\n".join(lines) if lines else text.strip()[-600:]


# --------------------------------------------------------------------------
# Browser-Cache leeren (läuft mit den Rechten des Benutzers, kein Admin nötig)
# --------------------------------------------------------------------------
@dataclass
class BrowserInfo:
    name: str
    proc: str                    # Regex auf den Prozess (macOS: Programmpfad, Linux: Name)
    caches: tuple                # Glob-Muster relativ zum Home-Ordner – nur reine Cache-Ordner
    app: str = ""                # macOS: App-Name für Beenden/Öffnen
    launch: tuple = ()           # Linux: mögliche Startbefehle


if MAC:
    BROWSERS = [
        BrowserInfo("Safari", r"/Safari\.app/Contents/MacOS/Safari$",
                    ("Library/Caches/com.apple.Safari",
                     "Library/Containers/com.apple.Safari/Data/Library/Caches"), "Safari"),
        BrowserInfo("Google Chrome", r"/Google Chrome\.app/Contents/MacOS/Google Chrome$",
                    ("Library/Caches/Google/Chrome",), "Google Chrome"),
        BrowserInfo("Brave", r"/Brave Browser\.app/Contents/MacOS/Brave Browser$",
                    ("Library/Caches/BraveSoftware/Brave-Browser",), "Brave Browser"),
        BrowserInfo("Microsoft Edge", r"/Microsoft Edge\.app/Contents/MacOS/Microsoft Edge$",
                    ("Library/Caches/Microsoft Edge",), "Microsoft Edge"),
        BrowserInfo("Arc", r"/Arc\.app/Contents/MacOS/Arc$", ("Library/Caches/Arc",), "Arc"),
        BrowserInfo("Vivaldi", r"/Vivaldi\.app/Contents/MacOS/Vivaldi$",
                    ("Library/Caches/Vivaldi",), "Vivaldi"),
        BrowserInfo("Opera", r"/Opera\.app/Contents/MacOS/Opera$",
                    ("Library/Caches/com.operasoftware.Opera",), "Opera"),
        BrowserInfo("Chromium", r"/Chromium\.app/Contents/MacOS/Chromium$",
                    ("Library/Caches/Chromium",), "Chromium"),
        BrowserInfo("Firefox", r"/Firefox\.app/Contents/MacOS/firefox$",
                    ("Library/Caches/Firefox/Profiles/*/cache2",), "Firefox"),
    ]
else:
    BROWSERS = [
        BrowserInfo("Google Chrome", r"^chrome$",
                    (".cache/google-chrome", ".var/app/com.google.Chrome/cache/google-chrome"),
                    launch=("google-chrome-stable", "google-chrome")),
        BrowserInfo("Chromium", r"^chromium$",
                    (".cache/chromium", ".var/app/org.chromium.Chromium/cache/chromium"),
                    launch=("chromium",)),
        BrowserInfo("Brave", r"^brave$",
                    (".cache/BraveSoftware/Brave-Browser",
                     ".var/app/com.brave.Browser/cache/BraveSoftware/Brave-Browser"),
                    launch=("brave", "brave-browser")),
        BrowserInfo("Microsoft Edge", r"^msedge$", (".cache/microsoft-edge",),
                    launch=("microsoft-edge-stable", "microsoft-edge")),
        BrowserInfo("Vivaldi", r"^vivaldi-bin$", (".cache/vivaldi",), launch=("vivaldi",)),
        BrowserInfo("Opera", r"^opera$", (".cache/opera",), launch=("opera",)),
        BrowserInfo("Firefox", r"^(firefox|firefox-bin|GeckoMain)$",
                    (".cache/mozilla/firefox/*/cache2",
                     ".var/app/org.mozilla.firefox/cache/mozilla/firefox/*/cache2"),
                    launch=("firefox",)),
        BrowserInfo("LibreWolf", r"^librewolf$", (".cache/librewolf/*/cache2",),
                    launch=("librewolf",)),
    ]


def _processes() -> list[tuple[int, str]]:
    r = subprocess.run(["ps", "-A", "-o", "pid=,comm="], capture_output=True, text=True)
    out = []
    for line in r.stdout.splitlines():
        pid, _, comm = line.strip().partition(" ")
        if pid.isdigit():
            out.append((int(pid), comm.strip()))
    return out


def browser_pids(b: BrowserInfo, procs=None) -> list[int]:
    procs = _processes() if procs is None else procs
    me = os.getpid()
    return [pid for pid, comm in procs if pid != me and re.search(b.proc, comm)]


def cache_dirs(b: BrowserInfo) -> list[Path]:
    home = Path.home().resolve()
    out = []
    for pat in b.caches:
        for p in home.glob(pat):
            try:
                if p.is_dir() and not p.is_symlink() and p.resolve().is_relative_to(home):
                    out.append(p)
            except OSError:
                pass
    return out


def dir_size(path: Path) -> tuple[int, bool]:
    """Größe in Bytes und ob Teile wegen fehlender Rechte nicht lesbar waren."""
    total, denied = 0, False
    def err(e):
        nonlocal denied
        if isinstance(e, PermissionError):
            denied = True
    for root, dirs, files in os.walk(path, onerror=err):
        for f in files:
            try:
                total += os.lstat(os.path.join(root, f)).st_size
            except PermissionError:
                denied = True
            except OSError:
                pass
    return total, denied


def clear_dir(path: Path) -> tuple[int, int]:
    """Leert den Inhalt eines Cache-Ordners (der Ordner selbst bleibt).
    Gibt (gelöschte Bytes, nicht löschbare Bytes) zurück."""
    before, _ = dir_size(path)
    try:
        entries = list(os.scandir(path))
    except PermissionError:
        return 0, before
    for e in entries:
        try:
            if e.is_dir(follow_symlinks=False):
                shutil.rmtree(e.path, ignore_errors=True)
            else:
                os.unlink(e.path)
        except OSError:
            pass
    after, _ = dir_size(path)
    return max(0, before - after), after


def quit_browser(b: BrowserInfo, timeout: float = 20) -> bool:
    if MAC:
        subprocess.run(["osascript", "-e", f'tell application "{b.app}" to quit'],
                       capture_output=True, timeout=timeout + 10)
    else:
        for pid in browser_pids(b):
            try:
                os.kill(pid, 15)                       # SIGTERM: sauber beenden
            except OSError:
                pass
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if not browser_pids(b):
            return True
        time.sleep(0.3)
    return False


def launch_browser(b: BrowserInfo) -> bool:
    if MAC:
        return subprocess.run(["open", "-a", b.app], capture_output=True).returncode == 0
    for cmd in b.launch:
        if shutil.which(cmd):
            subprocess.Popen([cmd], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                             start_new_session=True)
            return True
    return False


def mb(n: int) -> str:
    return f"{n / 1_048_576:,.0f} MB".replace(",", ".") if n >= 1_048_576 else \
        f"{n / 1024:,.0f} KB".replace(",", ".")


class BrowserCacheDialog(tk.Toplevel):
    """Dialog: Cache aller Browser oder nur der laufenden leeren."""

    def __init__(self, app: "App"):
        super().__init__(app)
        self.app = app
        self.title("Browser-Cache leeren")
        self.transient(app)
        self.resizable(False, False)
        self.found: list[dict] = []
        self.scope = tk.StringVar(value="running")
        self.restart = tk.BooleanVar(value=True)

        f = ttk.Frame(self, padding=18)
        f.pack(fill="both", expand=True)
        ttk.Label(f, text="Browser-Cache leeren", style="H2.TLabel").pack(anchor="w")
        ttk.Label(f, style="Sub.TLabel", wraplength=460, justify="left",
                  text="Löscht gespeicherte Bilder, Skripte und Seiten. Lesezeichen, "
                       "Passwörter, Verlauf und Anmeldungen bleiben erhalten.").pack(
            anchor="w", pady=(2, 12))
        self.rb_running = ttk.Radiobutton(f, text="Nur laufende Browser", value="running",
                                          variable=self.scope, command=self._update)
        self.rb_running.pack(anchor="w")
        ttk.Radiobutton(f, text="Alle Browser", value="all", variable=self.scope,
                        command=self._update).pack(anchor="w", pady=(2, 10))

        self.table = ttk.Treeview(f, columns=("name", "size", "state"), show="headings",
                                  height=6, selectmode="none")
        for key, label, w, anchor in (("name", "Browser", 170, "w"), ("size", "Cache", 90, "e"),
                                      ("state", "Status", 180, "w")):
            self.table.heading(key, text=label, anchor=anchor)
            self.table.column(key, width=w, anchor=anchor, stretch=False)
        self.table.tag_configure("off", foreground=app.c_fg2)
        self.table.pack(fill="x")

        self.cb_restart = ttk.Checkbutton(
            f, text="Laufende Browser dafür kurz beenden und danach wieder öffnen",
            variable=self.restart)
        self.cb_restart.pack(anchor="w", pady=(12, 0))
        ttk.Label(f, style="Small.TLabel", wraplength=460, justify="left",
                  text="Empfohlen: Ein laufender Browser hält seinen Cache offen, Safari und "
                       "Firefox geben ihn sonst erst nach einem Neustart frei. Ob offene Tabs "
                       "zurückkommen, hängt von den Einstellungen des Browsers ab (Chrome: "
                       "Beim Start → Zuletzt geöffnete Seiten öffnen).").pack(anchor="w",
                                                                           pady=(2, 0))
        self.result = ttk.Label(f, wraplength=460, justify="left")
        self.result.pack(anchor="w", pady=(12, 0))

        btns = ttk.Frame(f)
        btns.pack(fill="x", pady=(14, 0))
        self.go_btn = ttk.Button(btns, text="Cache leeren", command=self.run)
        self.go_btn.pack(side="right")
        self.close_btn = ttk.Button(btns, text="Abbrechen", command=self.destroy)
        self.close_btn.pack(side="right", padx=(0, 8))
        self.go_btn.state(["disabled"])
        self.table.insert("", "end", values=("Suche Browser …", "", ""))
        app.bg(self._scan, self._scanned)
        self.update_idletasks()                       # über dem Hauptfenster zentrieren
        x = app.winfo_rootx() + (app.winfo_width() - self.winfo_reqwidth()) // 2
        y = app.winfo_rooty() + (app.winfo_height() - self.winfo_reqheight()) // 3
        self.geometry(f"+{max(0, x)}+{max(0, y)}")
        self.grab_set()

    # Browser finden und Cache-Größen messen (im Hintergrund)
    @staticmethod
    def _scan() -> list[dict]:
        procs = _processes()
        found = []
        for b in BROWSERS:
            dirs = cache_dirs(b)
            running = bool(browser_pids(b, procs))
            if not dirs and not running:
                continue
            size, denied = 0, False
            for d in dirs:
                s, den = dir_size(d)
                size += s
                denied |= den
            found.append({"b": b, "dirs": dirs, "running": running, "size": size,
                          "denied": denied})
        return found

    def _scanned(self, found: list[dict]):
        if not self.winfo_exists():
            return
        self.found = found
        if not any(x["running"] for x in found):
            self.scope.set("all")
            self.rb_running.configure(text="Nur laufende Browser (gerade läuft keiner)")
            self.rb_running.state(["disabled"])
        self._update()

    def _selected(self) -> list[dict]:
        if self.scope.get() == "running":
            return [x for x in self.found if x["running"]]
        return self.found

    def _update(self):
        self.table.delete(*self.table.get_children())
        sel = self._selected()
        for x in self.found:
            state = "läuft" if x["running"] else "geschlossen"
            if x["denied"]:
                state += ", teils gesperrt"
            self.table.insert("", "end", tags=() if x in sel else ("off",),
                              values=(x["b"].name, mb(x["size"]) if x["dirs"] else "–", state))
        if not self.found:
            self.table.insert("", "end", values=("Kein Browser gefunden", "", ""))
        self.go_btn.state(["!disabled"] if sel else ["disabled"])
        has_running = any(x["running"] for x in sel)
        self.cb_restart.state(["!disabled"] if has_running else ["disabled"])

    def run(self):
        sel = self._selected()
        restart = self.restart.get()
        self.go_btn.state(["disabled"])
        self.close_btn.state(["disabled"])
        self.result.configure(text="Leere Cache …")

        def work():
            lines, total = [], 0
            for x in sel:
                b = x["b"]
                was_running = x["running"] and bool(browser_pids(b))
                quit_ok = True
                if was_running and restart:
                    quit_ok = quit_browser(b)
                freed = left = 0
                for d in cache_dirs(b):
                    f, l = clear_dir(d)
                    freed += f
                    left += l
                total += freed
                note = f"{b.name}: {mb(freed)} gelöscht"
                if left:
                    note += (f", {mb(left)} gesperrt (macOS: Python braucht dafür "
                             f"„Festplattenvollzugriff“, oder im Browser selbst leeren)"
                             if MAC and b.name == "Safari" else f", {mb(left)} nicht löschbar")
                if was_running and restart:
                    if not quit_ok:
                        note += " – ließ sich nicht beenden, Cache wirkt erst nach Neustart"
                    elif launch_browser(b):
                        note += ", wieder geöffnet"
                elif was_running:
                    note += " – läuft weiter, wirkt vollständig erst nach Neustart"
                lines.append(note)
            return lines, total

        def done(res):
            lines, total = res
            if self.app.st["running"]:      # DNS-Cache von pyhole und Mac gleich mitleeren
                self.app.bg(lambda: self.app.api.call("/api/cache/clear", {}))
            self.app.say(f"Browser-Cache geleert ({mb(total)})")
            if self.winfo_exists():
                self.result.configure(text="\n".join(lines) or "Nichts zu tun.")
                self.close_btn.configure(text="Schließen")
                self.close_btn.state(["!disabled"])

        self.app.bg(work, done)


# --------------------------------------------------------------------------
# Fenster
# --------------------------------------------------------------------------
class App(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("pyhole")
        self.geometry("1120x760")
        self.minsize(900, 600)
        self.api = Api()
        self.jobs: queue.Queue = queue.Queue()
        self.busy_admin = False
        self.refreshing = False
        self.st = {"running": False, "blocking": True, "resume_in": None,
                      "installed": False, "autostart": False}
        self.stats: dict | None = None
        self.resume_deadline: float | None = None
        self.list_file = LISTS[0][0]
        self.list_original = ""
        self.q_kind = tk.StringVar(value="all")
        self.q_live = tk.BooleanVar(value=True)
        self.q_search = tk.StringVar()
        self.autostart = tk.BooleanVar(value=False)
        self.chart_hover: int | None = None

        self._setup_style()
        self._build()
        self.protocol("WM_DELETE_WINDOW", self.on_close)
        self.after(50, self._poll_jobs)
        self.after(100, self.refresh)
        self.after(1000, self._tick)

    # ---- Darstellung -------------------------------------------------------------
    def _color(self, *names: str) -> str:
        for n in names:
            try:
                self.winfo_rgb(n)
                return n
            except tk.TclError:
                pass
        return names[-1]

    def _setup_style(self):
        self.style = ttk.Style(self)
        if not MAC and "clam" in self.style.theme_names():
            self.style.theme_use("clam")
        base = tkfont.nametofont("TkDefaultFont")
        size = base.cget("size") or 13
        size = abs(size)
        self.f_big = base.copy(); self.f_big.configure(size=size + 11, weight="bold")
        self.f_h1 = base.copy(); self.f_h1.configure(size=size + 3, weight="bold")
        self.f_h2 = base.copy(); self.f_h2.configure(size=size + 1, weight="bold")
        self.f_small = base.copy(); self.f_small.configure(size=max(9, size - 2))
        self.f_mono = tkfont.nametofont("TkFixedFont").copy()
        self.f_mono_strike = self.f_mono.copy(); self.f_mono_strike.configure(overstrike=1)

        bg = self.style.lookup("TFrame", "background") or "#eef0f3"
        self.c_bg = self._color("systemWindowBackgroundColor", bg)
        self.c_panel = self._color("systemTextBackgroundColor", "#ffffff")
        self.c_fg = self._color("systemTextColor", "#142033")
        self.c_fg2 = self._color("systemSecondaryLabelColor", "#5b6475")
        self.c_rule = self._color("systemSeparatorColor", "#d5dbe3")
        self.c_allowed = "#257de0"
        self.c_blocked = "#f47230"
        self.c_blocked_text = "#c2410c"
        self.c_good = "#0aac23"
        self.c_warn = "#f2a600"
        self.c_bad = "#dc3c3d"

        self.style.configure("Sub.TLabel", foreground=self.c_fg2)
        self.style.configure("Small.TLabel", foreground=self.c_fg2, font=self.f_small)
        self.style.configure("Big.TLabel", font=self.f_big)
        self.style.configure("H1.TLabel", font=self.f_h1)
        self.style.configure("H2.TLabel", font=self.f_h2)
        self.style.configure("Treeview", rowheight=max(22, int(size * 2)))
        self.style.configure("Banner.TFrame", background=self._color("#fff4d6"))
        self.style.configure("Banner.TLabel", background=self._color("#fff4d6"),
                             foreground="#4a3500")

    def _build(self):
        # Kopfzeile ---------------------------------------------------------------
        head = self.head = ttk.Frame(self, padding=(16, 12, 16, 8))
        head.pack(fill="x")
        ttk.Label(head, text="pyhole", style="H1.TLabel").pack(side="left")
        self.dot = tk.Canvas(head, width=14, height=14, highlightthickness=0, bg=self.c_bg)
        self.dot.pack(side="left", padx=(18, 6))
        self.dot_item = self.dot.create_oval(2, 2, 12, 12, fill=self.c_fg2, outline="")
        self.state_label = ttk.Label(head, text="Verbinde …")
        self.state_label.pack(side="left")

        self.auto_cb = ttk.Checkbutton(head, text="Beim Hochfahren starten",
                                       variable=self.autostart, command=self.on_autostart)
        self.auto_cb.pack(side="right", padx=(14, 0))
        self.start_btn = ttk.Button(head, text="Starten", command=self.on_start_stop, width=10)
        self.start_btn.pack(side="right", padx=(8, 0))
        self.pause_btn = ttk.Menubutton(head, text="Pausieren")
        self.pause_menu = tk.Menu(self.pause_btn, tearoff=False)
        for label, sec in (("30 Sekunden", 30), ("5 Minuten", 300), ("1 Stunde", 3600),
                           ("Bis ich ihn wieder einschalte", 0)):
            self.pause_menu.add_command(label=label, command=lambda s=sec: self.pause(s))
        self.pause_btn["menu"] = self.pause_menu
        self.resume_btn = ttk.Button(head, text="Fortsetzen", command=self.resume)

        # Hinweisleiste (nur bei Bedarf sichtbar) ------------------------------------
        self.banner = ttk.Frame(self, style="Banner.TFrame", padding=(16, 8))
        self.banner_text = ttk.Label(self.banner, style="Banner.TLabel", wraplength=800)
        self.banner_text.pack(side="left", fill="x", expand=True)
        self.banner_btn = ttk.Button(self.banner)
        self.banner_btn.pack(side="right")

        ttk.Separator(self).pack(fill="x")

        # Reiter --------------------------------------------------------------------
        self.nb = ttk.Notebook(self, padding=(12, 10, 12, 0))
        self.nb.pack(fill="both", expand=True)
        self.tab_overview = ttk.Frame(self.nb, padding=12)
        self.tab_queries = ttk.Frame(self.nb, padding=12)
        self.tab_lists = ttk.Frame(self.nb, padding=12)
        self.tab_tools = ttk.Frame(self.nb, padding=12)
        self.nb.add(self.tab_overview, text="Übersicht")
        self.nb.add(self.tab_queries, text="Abfragen")
        self.nb.add(self.tab_lists, text="Listen")
        self.nb.add(self.tab_tools, text="Werkzeuge")
        self.nb.bind("<<NotebookTabChanged>>", lambda e: self.on_tab())
        self._build_overview()
        self._build_queries()
        self._build_lists()
        self._build_tools()

        # Fußzeile -------------------------------------------------------------------
        self.footer = ttk.Label(self, style="Small.TLabel", padding=(16, 6))
        self.footer.pack(fill="x")

    # ---- Übersicht -------------------------------------------------------------------
    def _build_overview(self):
        t = self.tab_overview
        figs = ttk.Frame(t)
        figs.pack(fill="x", pady=(0, 12))
        self.fig = {}
        for i, (key, label) in enumerate((("total", "Anfragen seit Start"),
                                          ("blocked", "Geblockt"),
                                          ("gravity", "Domains auf Blocklisten"),
                                          ("cache", "Einträge im Cache"))):
            f = ttk.Frame(figs, padding=(0 if i == 0 else 20, 0, 20, 0))
            f.grid(row=0, column=i * 2, sticky="w")
            figs.columnconfigure(i * 2, weight=1)
            if i:
                ttk.Separator(figs, orient="vertical").grid(row=0, column=i * 2 - 1, sticky="ns")
            v = ttk.Label(f, text="–", style="Big.TLabel")
            v.pack(anchor="w")
            ttk.Label(f, text=label).pack(anchor="w")
            s = ttk.Label(f, text=" ", style="Small.TLabel")
            s.pack(anchor="w")
            self.fig[key] = (v, s)

        mid = ttk.Frame(t)
        mid.pack(fill="both", expand=True)
        mid.columnconfigure(0, weight=3)
        mid.columnconfigure(1, weight=1, minsize=300)
        mid.rowconfigure(0, weight=1)

        chart_box = ttk.Frame(mid)
        chart_box.grid(row=0, column=0, sticky="nsew", padx=(0, 12))
        hrow = ttk.Frame(chart_box)
        hrow.pack(fill="x")
        ttk.Label(hrow, text="Anfragen der letzten 24 Stunden", style="H2.TLabel").pack(side="left")
        self.chart_info = ttk.Label(hrow, text="je 10 Minuten", style="Small.TLabel")
        self.chart_info.pack(side="right")
        self.chart = tk.Canvas(chart_box, height=220, highlightthickness=1,
                               highlightbackground=self.c_rule, bg=self.c_panel)
        self.chart.pack(fill="both", expand=True, pady=(6, 0))
        self.chart.bind("<Configure>", lambda e: self.draw_chart())
        self.chart.bind("<Motion>", self.on_chart_motion)
        self.chart.bind("<Leave>", lambda e: self.on_chart_motion(None))

        feed_box = ttk.Frame(mid)
        feed_box.grid(row=0, column=1, sticky="nsew")
        ttk.Label(feed_box, text="Gerade eben", style="H2.TLabel").pack(anchor="w")
        self.feed = tk.Text(feed_box, height=10, width=34, wrap="none", relief="flat",
                            highlightthickness=1, highlightbackground=self.c_rule,
                            bg=self.c_panel, fg=self.c_fg, padx=10, pady=8, cursor="arrow")
        self.feed.pack(fill="both", expand=True, pady=(6, 0))
        self.feed.tag_configure("dom", font=self.f_mono)
        self.feed.tag_configure("blocked", font=self.f_mono_strike, foreground=self.c_blocked_text)
        self.feed.tag_configure("meta", font=self.f_small, foreground=self.c_fg2,
                                spacing3=6)
        self.feed.configure(state="disabled")

        bottom = ttk.Frame(t)
        bottom.pack(fill="x", pady=(14, 0))
        self.tops = {}
        for i, (key, title, col) in enumerate((("top_blocked", "Am häufigsten geblockt", "Domain"),
                                               ("top_allowed", "Am häufigsten erlaubt", "Domain"),
                                               ("top_clients", "Aktivste Geräte", "Gerät"))):
            f = ttk.Frame(bottom)
            f.grid(row=0, column=i, sticky="nsew", padx=(0 if i == 0 else 12, 0))
            bottom.columnconfigure(i, weight=1)
            ttk.Label(f, text=title, style="H2.TLabel").pack(anchor="w", pady=(0, 4))
            tv = ttk.Treeview(f, columns=("name", "count"), show="headings", height=6,
                              selectmode="none")
            tv.heading("name", text=col, anchor="w")
            tv.heading("count", text="Anzahl", anchor="e")
            tv.column("name", anchor="w", width=220)
            tv.column("count", anchor="e", width=70, stretch=False)
            tv.pack(fill="x")
            self.tops[key] = tv

    def draw_chart(self):
        c = self.chart
        c.delete("all")
        W, H = c.winfo_width(), c.winfo_height()
        if W < 50:
            return
        hist = (self.stats or {}).get("history") or []
        if not self.st["running"]:
            c.create_text(W / 2, H / 2, text="pyhole ist gestoppt.", fill=self.c_fg2)
            return
        peak = max((b["allowed"] + b["blocked"] for b in hist), default=0)
        if not peak:
            c.create_text(W / 2, H / 2, fill=self.c_fg2, width=W - 40, justify="center",
                          text="Noch keine Anfragen. Der Verlauf erscheint, sobald Geräte "
                               "pyhole als DNS-Server nutzen.")
            return
        ml, mr, mt, mb = 48, 10, 30, 24
        pw, ph = W - ml - mr, H - mt - mb
        maxy = self._nice(peak)
        # Legende
        x = ml
        for name, color in (("Erlaubt", self.c_allowed), ("Geblockt", self.c_blocked)):
            c.create_rectangle(x, 10, x + 10, 20, fill=color, outline="")
            item = c.create_text(x + 15, 15, text=name, anchor="w", fill=self.c_fg2,
                                 font=self.f_small)
            x = c.bbox(item)[2] + 16
        for i in range(5):
            v = maxy * i / 4
            y = mt + ph - ph * i / 4
            c.create_line(ml, y, W - mr, y, fill=self.c_rule)
            c.create_text(ml - 6, y, text=fmt(v), anchor="e", fill=self.c_fg2, font=self.f_small)
        n = len(hist)
        slot = pw / n
        gap = 2 if slot > 6 else 1
        bw = max(1, slot - gap)
        every = 18 if slot * 18 >= 60 else 36
        base = mt + ph
        for i, b in enumerate(hist):
            x0 = ml + i * slot + gap / 2
            if i == self.chart_hover:
                c.create_rectangle(ml + i * slot, mt, ml + (i + 1) * slot, base,
                                   fill=self.c_rule, outline="")
            ha = ph * b["allowed"] / maxy
            hb = ph * b["blocked"] / maxy
            if ha > 0:
                c.create_rectangle(x0, base - ha, x0 + bw, base, fill=self.c_allowed, outline="")
            if hb > 0:
                g = 2 if ha > 0 and hb > 3 else 0
                c.create_rectangle(x0, base - ha - hb, x0 + bw, base - ha - g,
                                   fill=self.c_blocked, outline="")
            if i % every == 0:
                c.create_text(x0, H - 10, text=clock(b["t"], False), anchor="w",
                              fill=self.c_fg2, font=self.f_small)

    @staticmethod
    def _nice(v: float) -> float:
        if v <= 4:
            return 4
        import math
        p = 10 ** math.floor(math.log10(v))
        f = v / p
        return (1 if f <= 1 else 2 if f <= 2 else 2.5 if f <= 2.5 else 5 if f <= 5 else 10) * p

    def on_chart_motion(self, e):
        hist = (self.stats or {}).get("history") or []
        idx = None
        if e is not None and hist:
            pw = self.chart.winfo_width() - 58
            i = int((e.x - 48) / (pw / len(hist)))
            if 0 <= i < len(hist):
                idx = i
        if idx != self.chart_hover:
            self.chart_hover = idx
            if idx is None:
                self.chart_info.configure(text="je 10 Minuten")
            else:
                b = hist[idx]
                step = (self.stats or {}).get("bucket_seconds", 600)
                self.chart_info.configure(
                    text=f"{clock(b['t'], False)}–{clock(b['t'] + step, False)}: "
                         f"{fmt(b['allowed'])} erlaubt, {fmt(b['blocked'])} geblockt")
            self.draw_chart()

    def render_overview(self, s: dict | None, feed: list | None):
        if not s:
            for v, sub in self.fig.values():
                v.configure(text="–")
                sub.configure(text=" ")
            for tv in self.tops.values():
                tv.delete(*tv.get_children())
            self._set_feed([])
            self.draw_chart()
            return
        self.fig["total"][0].configure(text=fmt(s["queries_total"]))
        self.fig["total"][1].configure(text=f"läuft seit {duration(s['uptime_seconds'])}")
        self.fig["blocked"][0].configure(text=fmt(s["queries_blocked"]))
        self.fig["blocked"][1].configure(text=f"{pct(s['percent_blocked'])} % aller Anfragen")
        self.fig["gravity"][0].configure(text=fmt(s["gravity_domains"]))
        self.fig["gravity"][1].configure(text="werden automatisch aktualisiert"
                                         if s["gravity_domains"] else "Listen werden geladen")
        self.fig["cache"][0].configure(text=fmt(s["cache_entries"]))
        nc = len(s["top_clients"])
        self.fig["cache"][1].configure(text=f"{nc} {'Gerät' if nc == 1 else 'Geräte'} aktiv"
                                       if nc else " ")
        for key, tv in self.tops.items():
            tv.delete(*tv.get_children())
            for name, count in s[key][:8]:
                tv.insert("", "end", values=(name, fmt(count)))
        if feed is not None:
            self._set_feed(feed)
        self.draw_chart()

    def _set_feed(self, items: list):
        t = self.feed
        t.configure(state="normal")
        t.delete("1.0", "end")
        if not items:
            t.insert("end", "Noch keine Anfragen." if self.st["running"]
                     else "pyhole ist gestoppt.", "meta")
        for q in items:
            blocked, text = describe(q["status"])
            t.insert("end", q["domain"] + "\n", ("blocked" if blocked else "dom",))
            t.insert("end", f"{text}, {q['client']}, {clock(q['t'])}\n", ("meta",))
        t.configure(state="disabled")

    # ---- Abfragen ----------------------------------------------------------------------
    def _build_queries(self):
        t = self.tab_queries
        bar = ttk.Frame(t)
        bar.pack(fill="x", pady=(0, 10))
        ttk.Label(bar, text="Suchen:").pack(side="left")
        e = ttk.Entry(bar, textvariable=self.q_search, width=34)
        e.pack(side="left", padx=(6, 16))
        self.q_search.trace_add("write", lambda *a: self.after(300, self.load_queries))
        for val, label in (("all", "Alle"), ("blocked", "Geblockt"), ("allowed", "Erlaubt")):
            ttk.Radiobutton(bar, text=label, value=val, variable=self.q_kind,
                            command=self.load_queries).pack(side="left", padx=(0, 8))
        ttk.Checkbutton(bar, text="Live aktualisieren", variable=self.q_live).pack(side="right")

        box = ttk.Frame(t)
        box.pack(fill="both", expand=True)
        cols = (("time", "Zeit", 80, "w"), ("client", "Gerät", 120, "w"), ("type", "Typ", 60, "w"),
                ("domain", "Domain", 320, "w"), ("result", "Ergebnis", 220, "w"),
                ("ms", "Dauer", 80, "e"))
        self.qtree = ttk.Treeview(box, columns=[c[0] for c in cols], show="headings")
        for key, label, w, anchor in cols:
            self.qtree.heading(key, text=label, anchor=anchor)
            self.qtree.column(key, width=w, anchor=anchor, stretch=key in ("domain", "result"))
        self.qtree.tag_configure("blocked", foreground=self.c_blocked_text)
        sb = ttk.Scrollbar(box, orient="vertical", command=self.qtree.yview)
        self.qtree.configure(yscrollcommand=sb.set)
        self.qtree.pack(side="left", fill="both", expand=True)
        sb.pack(side="right", fill="y")
        self.qtree.bind("<<TreeviewSelect>>", lambda e: self._update_q_buttons())
        self.qtree.bind("<Button-3>" if not MAC else "<Button-2>", self.on_q_context)
        if MAC:
            self.qtree.bind("<Control-Button-1>", self.on_q_context)
        self.qrows: dict[str, dict] = {}

        act = ttk.Frame(t)
        act.pack(fill="x", pady=(10, 0))
        self.q_hint = ttk.Label(act, style="Small.TLabel",
                                text="Zeile auswählen, dann erlauben oder sperren. "
                                     "Rechtsklick geht auch.")
        self.q_hint.pack(side="left")
        self.q_block = ttk.Button(act, text="Sperren", command=lambda: self.q_action("block"))
        self.q_block.pack(side="right")
        self.q_allow = ttk.Button(act, text="Erlauben", command=lambda: self.q_action("allow"))
        self.q_allow.pack(side="right", padx=(0, 8))
        self.q_menu = tk.Menu(self, tearoff=False)
        self._update_q_buttons()

    def _selected_query(self) -> dict | None:
        sel = self.qtree.selection()
        return self.qrows.get(sel[0]) if sel else None

    def _update_q_buttons(self):
        q = self._selected_query()
        blocked = bool(q) and q["status"].startswith("blocked")
        can_block = bool(q) and not blocked and "." in q["domain"] and \
            not q["domain"].endswith(".arpa") and q["status"] not in ("local", "local-nx", "special")
        self.q_allow.state(["!disabled"] if blocked else ["disabled"])
        self.q_block.state(["!disabled"] if can_block else ["disabled"])

    def on_q_context(self, e):
        row = self.qtree.identify_row(e.y)
        if not row:
            return
        self.qtree.selection_set(row)
        q = self.qrows.get(row)
        if not q:
            return
        self.q_menu.delete(0, "end")
        if q["status"].startswith("blocked"):
            self.q_menu.add_command(label=f"{q['domain']} erlauben",
                                    command=lambda: self.q_action("allow"))
        elif "." in q["domain"]:
            self.q_menu.add_command(label=f"{q['domain']} sperren",
                                    command=lambda: self.q_action("block"))
        self.q_menu.add_command(label="Domain kopieren", command=lambda: (
            self.clipboard_clear(), self.clipboard_append(q["domain"])))
        self.q_menu.tk_popup(e.x_root, e.y_root)

    def q_action(self, what: str):
        q = self._selected_query()
        if not q:
            return
        lst, verb = ("whitelist.txt", "erlaubt") if what == "allow" else ("blacklist.txt", "gesperrt")
        self.bg(lambda: self.api.call(f"/api/lists/{lst}/add", {"entry": q["domain"]}),
                lambda r: (self.say(f"{q['domain']} {verb}"), self.refresh()))

    def load_queries(self):
        if not self.st["running"]:
            return
        params = urllib.parse.urlencode({"n": 500, "kind": self.q_kind.get(),
                                         "search": self.q_search.get().strip()})
        self.bg(lambda: self.api.call(f"/api/queries?{params}")["queries"], self.render_queries)

    def render_queries(self, items: list):
        sel = self.qtree.selection()
        keep = sel[0] if sel else None
        y = self.qtree.yview()[0]
        self.qtree.delete(*self.qtree.get_children())
        self.qrows.clear()
        for q in items:
            iid = f"{q['t']:.6f}|{q['client']}|{q['type']}|{q['domain']}"
            n = 1
            while iid in self.qrows:
                n += 1
                iid = f"{iid}#{n}"
            blocked, text = describe(q["status"])
            ms = "< 0,1 ms" if q["ms"] < 0.1 else f"{pct(q['ms'])} ms"
            self.qtree.insert("", "end", iid=iid, tags=("blocked",) if blocked else (),
                              values=(clock(q["t"]), q["client"], q["type"], q["domain"], text, ms))
            self.qrows[iid] = q
        if keep in self.qrows:
            self.qtree.selection_set(keep)
        self.qtree.yview_moveto(y)
        self._update_q_buttons()

    # ---- Listen ------------------------------------------------------------------------
    def _build_lists(self):
        t = self.tab_lists
        t.columnconfigure(1, weight=1)
        t.rowconfigure(0, weight=1)
        nav = ttk.Frame(t)
        nav.grid(row=0, column=0, sticky="ns", padx=(0, 16))
        self.list_tree = ttk.Treeview(nav, show="tree", selectmode="browse", height=8)
        self.list_tree.column("#0", width=200)
        for file, title, *_ in LISTS:
            self.list_tree.insert("", "end", iid=file, text=title)
        self.list_tree.pack(fill="y", expand=True)
        self.list_tree.selection_set(self.list_file)
        self.list_tree.bind("<<TreeviewSelect>>", self.on_list_select)

        ed = ttk.Frame(t)
        ed.grid(row=0, column=1, sticky="nsew")
        ed.columnconfigure(0, weight=1)
        ed.rowconfigure(3, weight=1)
        self.list_title = ttk.Label(ed, style="H2.TLabel")
        self.list_title.grid(row=0, column=0, sticky="w")
        self.list_desc = ttk.Label(ed, style="Sub.TLabel", wraplength=640)
        self.list_desc.grid(row=1, column=0, sticky="w", pady=(2, 10))
        add = ttk.Frame(ed)
        add.grid(row=2, column=0, sticky="ew", pady=(0, 8))
        self.list_entry = ttk.Entry(add, font=self.f_mono)
        self.list_entry.pack(side="left", fill="x", expand=True)
        self.list_entry.bind("<Return>", lambda e: self.list_add())
        ttk.Button(add, text="Hinzufügen", command=self.list_add).pack(side="left", padx=(8, 0))
        tf = ttk.Frame(ed)
        tf.grid(row=3, column=0, sticky="nsew")
        self.list_text = tk.Text(tf, font=self.f_mono, undo=True, wrap="none",
                                 bg=self.c_panel, fg=self.c_fg, insertbackground=self.c_fg,
                                 relief="flat", highlightthickness=1,
                                 highlightbackground=self.c_rule, padx=10, pady=8)
        sb = ttk.Scrollbar(tf, orient="vertical", command=self.list_text.yview)
        self.list_text.configure(yscrollcommand=sb.set)
        self.list_text.pack(side="left", fill="both", expand=True)
        sb.pack(side="right", fill="y")
        self.list_text.bind("<<Modified>>", self.on_list_modified)
        mod = "Command" if MAC else "Control"
        self.list_text.bind(f"<{mod}-s>", lambda e: (self.list_save(), "break")[1])
        btns = ttk.Frame(ed)
        btns.grid(row=4, column=0, sticky="ew", pady=(10, 0))
        ttk.Button(btns, text="Speichern", command=self.list_save).pack(side="left")
        ttk.Button(btns, text="Änderungen verwerfen", command=self.list_revert).pack(
            side="left", padx=(8, 0))
        self.list_dirty = ttk.Label(btns, style="Small.TLabel", text="")
        self.list_dirty.pack(side="left", padx=(12, 0))
        self._show_list_meta()

    def _show_list_meta(self):
        file, title, desc, ph = next(l for l in LISTS if l[0] == self.list_file)
        self.list_title.configure(text=title)
        self.list_desc.configure(text=f"{desc}\nBeispiel: {ph}    Datei: {file}")

    def _list_is_dirty(self) -> bool:
        return self.list_text.get("1.0", "end-1c") != self.list_original

    def on_list_modified(self, e=None):
        self.list_text.edit_modified(False)
        self.list_dirty.configure(text="Ungespeicherte Änderungen" if self._list_is_dirty() else "")

    def on_list_select(self, e=None):
        sel = self.list_tree.selection()
        if not sel or sel[0] == self.list_file:
            return
        if self._list_is_dirty() and not messagebox.askyesno(
                "Ungespeicherte Änderungen", "Änderungen an dieser Liste verwerfen?", parent=self):
            self.list_tree.selection_set(self.list_file)
            return
        self.list_file = sel[0]
        self._show_list_meta()
        self.load_list()

    def load_list(self):
        if not self.st["running"]:
            self._set_list_text("# Starte pyhole, um die Listen zu bearbeiten.\n", editable=False)
            return
        file = self.list_file
        self.bg(lambda: self.api.call(f"/api/lists/{file}")["content"],
                lambda content: file == self.list_file and self._set_list_text(content))

    def _set_list_text(self, content: str, editable: bool = True):
        self.list_text.configure(state="normal")
        self.list_text.delete("1.0", "end")
        self.list_text.insert("1.0", content)
        self.list_text.edit_reset()
        self.list_original = content if editable else self.list_text.get("1.0", "end-1c")
        self.list_text.configure(state="normal" if editable else "disabled")
        self.on_list_modified()

    def list_save(self):
        content, file = self.list_text.get("1.0", "end-1c"), self.list_file
        def done(r):
            self.list_original = content
            self.on_list_modified()
            self.say(f"{next(l[1] for l in LISTS if l[0] == file)} gespeichert")
            bad = (r or {}).get("ignored") or []
            if bad:
                more = f"\n… und {len(bad) - 10} weitere" if len(bad) > 10 else ""
                messagebox.showwarning(
                    "Zeilen nicht erkannt",
                    f"Gespeichert, aber diese {len(bad)} Zeile(n) versteht pyhole nicht und "
                    f"ignoriert sie:\n\n" + "\n".join(bad[:10]) + more +
                    "\n\nErwartet wird eine Domain pro Zeile, z. B. ads.example.com",
                    parent=self)
        self.bg(lambda: self.api.call(f"/api/lists/{file}", {"content": content}), done)

    def list_revert(self):
        self._set_list_text(self.list_original)

    def list_add(self):
        entry = self.list_entry.get().strip()
        if not entry:
            return
        if self._list_is_dirty() and not messagebox.askyesno(
                "Ungespeicherte Änderungen",
                "Ungespeicherte Änderungen im Textfeld gehen dabei verloren. Trotzdem hinzufügen?",
                parent=self):
            return
        file = self.list_file
        def done(_):
            self.list_entry.delete(0, "end")
            self.say(f"{entry} hinzugefügt")
            self.load_list()
        self.bg(lambda: self.api.call(f"/api/lists/{file}/add", {"entry": entry}), done)

    # ---- Werkzeuge -----------------------------------------------------------------------
    def _build_tools(self):
        t = self.tab_tools
        t.columnconfigure(0, weight=1, uniform="c")
        t.columnconfigure(1, weight=1, uniform="c")

        chk = ttk.LabelFrame(t, text="Domain prüfen", padding=12)
        chk.grid(row=0, column=0, sticky="nsew", padx=(0, 8), pady=(0, 12))
        ttk.Label(chk, text="Zeigt, ob pyhole eine Domain blocken würde und welche Regel greift.",
                  style="Sub.TLabel", wraplength=420).pack(anchor="w")
        row = ttk.Frame(chk)
        row.pack(fill="x", pady=(8, 6))
        self.check_entry = ttk.Entry(row, font=self.f_mono)
        self.check_entry.pack(side="left", fill="x", expand=True)
        self.check_entry.bind("<Return>", lambda e: self.check_domain())
        ttk.Button(row, text="Prüfen", command=self.check_domain).pack(side="left", padx=(8, 0))
        self.check_result = ttk.Label(chk, text="", wraplength=420)
        self.check_result.pack(anchor="w")

        upd = ttk.LabelFrame(t, text="Blocklisten und Cache", padding=12)
        upd.grid(row=0, column=1, sticky="nsew", padx=(8, 0), pady=(0, 12))
        ttk.Label(upd, text="Lädt alle Quellen sofort neu, statt auf die automatische "
                            "Aktualisierung zu warten.", style="Sub.TLabel",
                  wraplength=420).pack(anchor="w")
        ttk.Button(upd, text="Blocklisten jetzt aktualisieren", command=lambda: self.bg(
            lambda: self.api.call("/api/reload", {"download": True}),
            lambda r: self.say("Blocklisten werden heruntergeladen"))).pack(anchor="w", pady=(8, 14))
        ttk.Label(upd, text="Hilft, wenn sich eine Domain gerade geändert hat und Geräte noch "
                            "die alte Antwort bekommen.", style="Sub.TLabel",
                  wraplength=420).pack(anchor="w")
        ttk.Button(upd, text="Cache leeren", command=lambda: self.bg(
            lambda: self.api.call("/api/cache/clear", {}),
            lambda r: (self.say("Cache geleert"), self.refresh()))).pack(anchor="w", pady=(8, 0))

        bc = ttk.LabelFrame(t, text="Browser-Cache", padding=12)
        bc.grid(row=1, column=0, columnspan=2, sticky="nsew", pady=(0, 12))
        ttk.Label(bc, text="Hat ein Browser eine gesperrte Seite noch gespeichert, lädt er sie "
                           "aus seinem Cache, ohne pyhole zu fragen. Hier leerst du den Cache "
                           "aller Browser oder nur der laufenden.", style="Sub.TLabel",
                  wraplength=860).pack(anchor="w")
        ttk.Button(bc, text="Browser-Cache leeren …",
                   command=lambda: BrowserCacheDialog(self)).pack(anchor="w", pady=(8, 0))

        sysf = ttk.LabelFrame(t, text="System", padding=12)
        sysf.grid(row=2, column=0, sticky="nsew", padx=(0, 8))
        self.sysinfo = ttk.Frame(sysf)
        self.sysinfo.pack(fill="x")

        svc = ttk.LabelFrame(t, text="Dienst", padding=12)
        svc.grid(row=2, column=1, sticky="nsew", padx=(8, 0))
        ttk.Label(svc, text="pyhole läuft als Hintergrunddienst weiter, auch wenn dieses "
                            "Fenster geschlossen ist.", style="Sub.TLabel",
                  wraplength=420).pack(anchor="w")
        b = ttk.Frame(svc)
        b.pack(anchor="w", pady=(8, 0))
        ttk.Button(b, text="Protokoll anzeigen", command=self.show_log).pack(side="left")
        ttk.Button(b, text="Dienst entfernen …", command=self.uninstall).pack(side="left", padx=(8, 0))

    def render_tools(self, s: dict | None):
        for w in self.sysinfo.winfo_children():
            w.destroy()
        st = self.st
        rows = [("Dienst", ("läuft" if st["running"] else "gestoppt")
                 + (", startet beim Hochfahren" if st["autostart"] else ""))]
        if s:
            i = s["info"]
            ups = i.get("upstream_status") or [{"server": u, "ok": True, "fallback": False}
                                               for u in i["upstreams"]]
            up_text = "\n".join(f"{u['server']}{' (DNS des Netzes)' if u['fallback'] else ''}: "
                                 f"{'antwortet' if u['ok'] else 'antwortet nicht'}" for u in ups)
            rows += [("Version", i["version"]), ("DNS-Server", up_text),
                     ("System-DNS", i.get("system_dns") or "nicht umgestellt"),
                     ("Blockmodus", "0.0.0.0 / ::" if i["block_mode"] == "null" else "NXDOMAIN"),
                     ("Laufzeit", duration(s["uptime_seconds"]))]
        for r, (k, v) in enumerate(rows):
            ttk.Label(self.sysinfo, text=k, style="Sub.TLabel").grid(row=r, column=0, sticky="w",
                                                                    padx=(0, 16), pady=2)
            ttk.Label(self.sysinfo, text=v, wraplength=420).grid(row=r, column=1, sticky="w", pady=2)

    def check_domain(self):
        d = self.check_entry.get().strip().lower()
        if not d:
            return
        def done(r):
            if r["verdict"] == "block":
                self.check_result.configure(
                    text=f"{r['domain']} wird geblockt ({REASON.get(r['reason'], r['reason'])}).",
                    foreground=self.c_blocked_text)
            elif r["verdict"] == "allow":
                self.check_result.configure(text=f"{r['domain']} ist ausdrücklich erlaubt "
                                                 f"(Ausnahmeliste).", foreground=self.c_fg)
            else:
                self.check_result.configure(text=f"{r['domain']} wird nicht geblockt.",
                                            foreground=self.c_fg)
        self.bg(lambda: self.api.call("/api/check?" + urllib.parse.urlencode({"domain": d})), done)

    def show_log(self):
        def read():
            if MAC:
                p = pyhole.service_data() / "pyhole.log"
                try:
                    return "\n".join(p.read_text(errors="replace").splitlines()[-400:])
                except OSError as e:
                    return f"Protokoll nicht lesbar: {e}"
            r = subprocess.run(["journalctl", "-u", "pyhole", "-n", "400", "--no-pager"],
                               capture_output=True, text=True)
            return r.stdout or r.stderr or "Kein Protokoll gefunden."
        def show(text):
            w = tk.Toplevel(self)
            w.title("pyhole – Protokoll")
            w.geometry("900x500")
            txt = tk.Text(w, font=self.f_mono, wrap="none", bg=self.c_panel, fg=self.c_fg)
            sb = ttk.Scrollbar(w, orient="vertical", command=txt.yview)
            txt.configure(yscrollcommand=sb.set)
            sb.pack(side="right", fill="y")
            txt.pack(fill="both", expand=True)
            txt.insert("1.0", text)
            txt.see("end")
            txt.configure(state="disabled")
        self.bg(read, show)

    def uninstall(self):
        if not messagebox.askyesno(
                "Dienst entfernen",
                "pyhole wird gestoppt und nicht mehr als Dienst eingerichtet. Dein DNS wird "
                "zurückgesetzt. Listen und Einstellungen bleiben erhalten.\n\nFortfahren?",
                parent=self):
            return
        self.admin(["--service", "uninstall"], "pyhole möchte den Hintergrunddienst entfernen.",
                   "Dienst entfernt")

    # ---- Dienst steuern ----------------------------------------------------------------
    def admin(self, args: list[str], prompt: str, success: str, on_fail=None):
        if self.busy_admin:
            return
        self.busy_admin = True
        self._apply_controls()
        self.say("Warte auf Bestätigung …")
        def done(result):
            ok, out = result
            self.busy_admin = False
            if ok:
                self.say(success)
            else:
                if on_fail:
                    on_fail()
                if out:
                    messagebox.showerror("pyhole", last_error(out), parent=self)
                    self.say("Fehlgeschlagen")
                else:
                    self.say("Abgebrochen")
            self.refresh()
        self.bg(lambda: run_admin(args, prompt), done)

    def on_start_stop(self):
        if self.st["running"]:
            self.admin(["--service", "stop"], "pyhole möchte den DNS-Filter stoppen.",
                       "pyhole gestoppt, DNS zurückgesetzt")
        else:
            self.admin(["--service", "start"], "pyhole möchte den DNS-Filter starten.",
                       "pyhole gestartet")

    def on_autostart(self):
        on = self.autostart.get()
        self.admin(["--service", "autostart-on" if on else "autostart-off"],
                   "pyhole möchte den Autostart beim Hochfahren "
                   + ("einschalten." if on else "ausschalten."),
                   "Autostart " + ("eingeschaltet" if on else "ausgeschaltet"),
                   on_fail=lambda: self.autostart.set(not on))

    def pause(self, seconds: int):
        self.bg(lambda: self.api.call("/api/blocking", {"enabled": False, "seconds": seconds}),
                lambda r: (self.say("Filter pausiert"), self.refresh()))

    def resume(self):
        self.bg(lambda: self.api.call("/api/blocking", {"enabled": True}),
                lambda r: (self.say("Filter fortgesetzt"), self.refresh()))

    def on_close(self):
        if self.st["running"] and not self.st["autostart"]:
            ans = messagebox.askyesnocancel(
                "pyhole schließen",
                "Soll der Filter im Hintergrund weiterlaufen?\n\n"
                "Ja: Filter läuft weiter, nur das Fenster schließt sich.\n"
                "Nein: Filter wird gestoppt und dein DNS zurückgesetzt.", parent=self)
            if ans is None:
                return
            if ans is False:
                ok, out = run_admin(["--service", "stop"], "pyhole möchte den DNS-Filter stoppen.")
                if not ok and out:
                    messagebox.showerror("pyhole", last_error(out), parent=self)
                    return
        self.destroy()

    # ---- Aktualisieren -------------------------------------------------------------------
    def refresh(self):
        if self.refreshing:
            return
        self.refreshing = True
        tab = self.nb.index(self.nb.select())

        def work():
            res = {"svc": None, "stats": None, "feed": None, "error": None}
            try:
                res["svc"] = pyhole.service_status()
            except Exception:
                res["svc"] = {"installed": False, "autostart": False}
            try:
                res["stats"] = self.api.call("/api/stats")
                if tab == 0:
                    res["feed"] = self.api.call("/api/queries?n=10")["queries"]
            except Offline:
                pass
            except AuthError:
                res["error"] = "auth"
            try:
                res["dns_left"] = (pyhole.service_data() / "dns_backup.json").exists()
            except RuntimeError:
                res["dns_left"] = False
            return res

        def done(res):
            self.refreshing = False
            self.apply_refresh(res, tab)
            self.after(REFRESH_MS, self.refresh)

        def fail(e):
            self.refreshing = False
            self.after(REFRESH_MS, self.refresh)

        self.bg(work, done, fail)

    def apply_refresh(self, res: dict, tab: int):
        s = res["stats"]
        svc = res["svc"]
        was_running = self.st["running"]
        self.st.update(running=s is not None, installed=svc["installed"],
                          autostart=svc["autostart"])
        if not self.busy_admin:
            self.autostart.set(svc["autostart"])
        self.stats = s
        if s:
            self.st.update(blocking=s["blocking"], resume_in=s.get("resume_in"))
            self.resume_deadline = (time.monotonic() + s["resume_in"]
                                    if s.get("resume_in") is not None else None)
        self._apply_controls()

        # Hinweisleiste
        if res["error"] == "auth" or (self.api.token_denied and not s):
            self.show_banner("pyhole läuft, aber dieses Fenster darf den Zugangsschlüssel nicht "
                             "lesen.", "Zugriff erlauben",
                             lambda: self.admin(["--service", "grant"],
                                                "pyhole möchte diesem Fenster Zugriff geben.",
                                                "Zugriff erlaubt"))
        elif s and s.get("info", {}).get("dns_suspended"):
            self.show_banner("pyhole erreicht gerade keinen DNS-Server. Damit dein Internet "
                             "weiter funktioniert, ist dein DNS vorübergehend zurückgesetzt, "
                             "es wird also nichts gefiltert. pyhole schaltet sich automatisch "
                             "wieder ein.", "Protokoll anzeigen", self.show_log)
        elif not s and res.get("dns_left"):
            self.show_banner("pyhole wurde nicht sauber beendet, dein DNS zeigt noch auf pyhole. "
                             "Ohne laufenden Filter funktioniert das Internet so nicht.",
                             "DNS zurücksetzen",
                             lambda: self.admin(["--data-dir", str(pyhole.service_data()),
                                                 "--restore-dns"],
                                                "pyhole möchte deine DNS-Einstellungen "
                                                "zurücksetzen.", "DNS zurückgesetzt"))
        else:
            self.banner.pack_forget()

        if tab == 0:
            self.render_overview(s, res["feed"])
        elif tab == 1 and s and (self.q_live.get() or not self.qtree.get_children()):
            self.load_queries()
        elif tab == 3:
            self.render_tools(s)
        if tab == 2 and s and not was_running:
            self.load_list()
        if not s and was_running:
            self.render_overview(None, None)
            self.qtree.delete(*self.qtree.get_children())

    def show_banner(self, text: str, button: str, command):
        self.banner_text.configure(text=text)
        self.banner_btn.configure(text=button, command=command)
        if not self.banner.winfo_ismapped():
            self.banner.pack(fill="x", after=self.head)

    def _apply_controls(self):
        st = self.st
        busy = self.busy_admin
        self.start_btn.configure(text="Stoppen" if st["running"] else "Starten")
        self.start_btn.state(["disabled"] if busy else ["!disabled"])
        self.auto_cb.state(["disabled"] if busy else ["!disabled"])
        if st["running"] and st["blocking"]:
            self.resume_btn.pack_forget()
            if not self.pause_btn.winfo_ismapped():
                self.pause_btn.pack(side="right", padx=(0, 8), after=self.start_btn)
        elif st["running"]:
            self.pause_btn.pack_forget()
            if not self.resume_btn.winfo_ismapped():
                self.resume_btn.pack(side="right", padx=(0, 8), after=self.start_btn)
        else:
            self.pause_btn.pack_forget()
            self.resume_btn.pack_forget()
        self._render_state_label()

    def _render_state_label(self):
        st = self.st
        if self.busy_admin:
            color, text = self.c_fg2, "Bitte warten …"
        elif not st["running"]:
            color, text = self.c_fg2, "Gestoppt"
        elif ((self.stats or {}).get("info") or {}).get("dns_suspended"):
            color, text = self.c_warn, "Ausgesetzt, kein DNS-Server erreichbar"
        elif st["blocking"]:
            color, text = self.c_good, "Filter aktiv"
        else:
            color = self.c_warn
            if self.resume_deadline:
                left = max(0, int(self.resume_deadline - time.monotonic()))
                text = f"Pausiert, noch {left // 60}:{left % 60:02d}"
            else:
                text = "Pausiert"
        self.dot.itemconfigure(self.dot_item, fill=color)
        self.state_label.configure(text=text)
        hint = ("Der Filter läuft im Hintergrund weiter, wenn du dieses Fenster schließt."
                if st["running"] else
                "Starten fragt nach deinem Admin-Passwort. pyhole stellt dabei den DNS deines "
                "WLANs um und beim Stoppen wieder zurück.")
        if not self.footer.cget("text").startswith("✓"):
            self.footer.configure(text=hint)
        self._hint = hint

    def _tick(self):
        if self.st["running"] and not self.st["blocking"]:
            self._render_state_label()
        self.after(1000, self._tick)

    def on_tab(self):
        tab = self.nb.index(self.nb.select())
        if tab == 1:
            self.load_queries()
        elif tab == 2:
            self.load_list()
        elif tab == 3:
            self.render_tools(self.stats)
        elif tab == 0:
            self.render_overview(self.stats, None)

    def say(self, msg: str):
        self.footer.configure(text=f"✓ {msg}")
        self.after(4000, lambda: self.footer.cget("text") == f"✓ {msg}" and
                   self.footer.configure(text=getattr(self, "_hint", "")))

    # ---- Hintergrundarbeit -------------------------------------------------------------
    def bg(self, fn, done=None, fail=None):
        """fn im Hintergrund ausführen, done/fail danach im GUI-Thread."""
        def run():
            try:
                self.jobs.put((done, fn(), None))
            except Exception as e:
                self.jobs.put((done, None, e if fail is None else (fail, e)))
        threading.Thread(target=run, daemon=True).start()

    def _poll_jobs(self):
        try:
            while True:
                done, result, err = self.jobs.get_nowait()
                if err is None:
                    if done:
                        done(result)
                elif isinstance(err, tuple):
                    err[0](err[1])
                elif isinstance(err, Offline):
                    self.say("pyhole ist nicht erreichbar")
                elif isinstance(err, AuthError):
                    self.say("Kein Zugriff auf pyhole")
                else:
                    messagebox.showerror("pyhole", str(err), parent=self)
        except queue.Empty:
            pass
        self.after(50, self._poll_jobs)


def main():
    try:
        app = App()
    except tk.TclError as e:
        sys.exit(f"Kein Fenster möglich: {e}")
    app.mainloop()


if __name__ == "__main__":
    main()