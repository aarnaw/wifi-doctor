"""WiFi Doctor 3: why is the internet slow? (Windows, standard library only)"""
import csv
import ctypes
import io
import json
import os
import queue
import re
import socket
import subprocess
import sys
import tempfile
import threading
import time
import secrets
import traceback
import webbrowser
import urllib.request
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PINGS = 10
SAMPLE_SECONDS = 10
NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)
HISTORY = os.path.join(os.environ.get("APPDATA", os.path.expanduser("~")),
                       "WiFiDoctor", "history.json")
SEND_IDS = {10, 26, 42, 58}   # TCP/UDP send, IPv4 and IPv6
RECV_IDS = {11, 27, 43, 59}   # TCP/UDP receive


def run(cmd):
    try:
        return subprocess.run(cmd, capture_output=True, text=True, errors="ignore",
                              timeout=120, creationflags=NO_WINDOW).stdout
    except (OSError, subprocess.TimeoutExpired):
        return ""


# ---------- measurements ----------
def wifi_info():
    """Signal % and channel of the current Wi-Fi connection."""
    out = run(["netsh", "wlan", "show", "interfaces"])
    signal = re.search(r"Signal\s*:\s*(\d+)\s*%", out)
    channel = re.search(r"^\s*Channel\s*:\s*(\d+)", out, re.M)
    return (int(signal.group(1)) if signal else None,
            int(channel.group(1)) if channel else None)


def neighbours_on(channel):
    """Other access points seen on the same channel."""
    if channel is None:
        return None
    out = run(["netsh", "wlan", "show", "networks", "mode=bssid"])
    found = [int(c) for c in re.findall(r"^\s*Channel\s*:\s*(\d+)", out, re.M)]
    return max(found.count(channel) - 1, 0) if found else None


def router_address():
    cmd = "(Get-NetRoute -DestinationPrefix '0.0.0.0/0').NextHop"
    for item in run(["powershell", "-NoProfile", "-Command", cmd]).split():
        if item not in ("0.0.0.0", "::"):
            return item
    return None


def ping(host):
    """(average ms or None, lost pings)"""
    out = run(["ping", "-n", str(PINGS), host])
    times = [int(t) for t in re.findall(r"time[=<](\d+)\s*ms", out)]
    return (round(sum(times) / len(times)) if times else None), PINGS - len(times)


def dns_time():
    start = time.perf_counter()
    try:
        socket.getaddrinfo("www.wikipedia.org", 443)
    except OSError:
        return None
    return round((time.perf_counter() - start) * 1000)


def download_speed(seconds=8, limit=10_000_000):
    """Mbps from Cloudflare's test server using at most 10 MB, or None."""
    request = urllib.request.Request(f"https://speed.cloudflare.com/__down?bytes={limit}",
                                     headers={"User-Agent": "Mozilla/5.0 WiFiDoctor"})
    total, start = 0, time.perf_counter()
    try:
        with urllib.request.urlopen(request, timeout=10) as reply:
            while total < limit and time.perf_counter() - start < seconds:
                chunk = reply.read(min(65536, limit - total))
                if not chunk:
                    break
                total += len(chunk)
    except OSError:
        pass
    if not total:
        return None
    return round(total * 8 / (time.perf_counter() - start) / 1e6, 1)


# ---------- devices on the same network ----------
def parse_arp(text, prefix):
    """[(ip, mac)] for real devices whose address starts with prefix."""
    found = []
    for ip, mac in re.findall(r"(\d+\.\d+\.\d+\.\d+)\s+((?:[0-9a-fA-F]{2}-){5}[0-9a-fA-F]{2})", text):
        if (ip.startswith(prefix) and not ip.endswith(".255")
                and mac.lower() != "ff-ff-ff-ff-ff-ff"):
            found.append((ip, mac.lower()))
    return found


def devices():
    """Other devices that answer on this network (sleeping ones may be missed)."""
    router = router_address()
    if not router or "." not in router:
        return None
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.connect((router, 9))              # sends nothing; finds our own address
        own = s.getsockname()[0]
    prefix = own.rsplit(".", 1)[0] + "."
    with ThreadPoolExecutor(48) as pool:
        list(pool.map(lambda n: run(["ping", "-n", "1", "-w", "500", f"{prefix}{n}"]),
                      range(1, 255)))

    def describe(entry):
        ip = entry[0]
        if ip == router:
            return f"{ip}   (your router)"
        try:
            return f"{ip}   {socket.gethostbyaddr(ip)[0]}"
        except OSError:
            return f"{ip}   unnamed device"

    entries = [e for e in parse_arp(run(["arp", "-a"]), prefix) if e[0] != own]
    with ThreadPoolExecutor(16) as pool:
        return list(pool.map(describe, entries))


# ---------- per-app usage (needs administrator) ----------
def is_admin():
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except (AttributeError, OSError):
        return False


def is_local(address):
    """True for traffic that never leaves this computer."""
    address = (address or "").strip()
    if address.isdigit():                     # IPv4 written as a number
        return int(address) & 0xFF == 127
    return address.startswith("127.") or address == "::1"


def parse_trace(source):
    """Add up bytes per process ID from tracerpt's XML."""
    usage = {}
    for _, node in ET.iterparse(source):
        if node.tag.split("}")[-1] != "Event":
            continue
        event_id, data = None, {}
        for child in node.iter():
            tag = child.tag.split("}")[-1]
            if tag == "EventID":
                event_id = int(child.text)
            elif tag == "Data":
                data[child.get("Name")] = (child.text or "").strip()
        node.clear()
        if event_id not in SEND_IDS | RECV_IDS or is_local(data.get("daddr")):
            continue
        try:
            pid, size = int(data["PID"]), int(data["size"])
        except (KeyError, ValueError):
            continue
        totals = usage.setdefault(pid, [0, 0])   # [down, up]
        totals[1 if event_id in SEND_IDS else 0] += size
    return usage


def process_names():
    rows = csv.reader(io.StringIO(run(["tasklist", "/fo", "csv", "/nh"])))
    return {int(r[1]): r[0] for r in rows if len(r) > 1 and r[1].isdigit()}


def app_usage(seconds=SAMPLE_SECONDS):
    """[(app, down bytes, up bytes)] biggest first, or None if it can't measure."""
    if not is_admin():
        return None
    name = "WiFiDoctorTrace"
    with tempfile.TemporaryDirectory() as folder:
        etl, xml = os.path.join(folder, "t.etl"), os.path.join(folder, "t.xml")
        run(["logman", "stop", name, "-ets"])       # leftover from a crash
        run(["logman", "start", name, "-p", "Microsoft-Windows-Kernel-Network",
             "0x30", "-o", etl, "-ets"])
        try:
            time.sleep(seconds)
        finally:
            run(["logman", "stop", name, "-ets"])
        run(["tracerpt", etl, "-o", xml, "-of", "XML", "-y"])
        if not os.path.exists(xml):
            return None
        usage = parse_trace(xml)
    names, apps = process_names(), {}
    for pid, (down, up) in usage.items():
        if pid == os.getpid():
            continue
        app = names.get(pid, f"Process {pid}")
        old = apps.get(app, (0, 0))
        apps[app] = (old[0] + down, old[1] + up)
    return sorted(((a, d, u) for a, (d, u) in apps.items()),
                  key=lambda row: row[1] + row[2], reverse=True)[:5]


def mbps(byte_count, seconds=SAMPLE_SECONDS):
    return byte_count * 8 / seconds / 1e6


# ---------- diagnosis ----------
def diagnose(r):
    """Return (level, title, advice). Level is good, warn or bad."""
    router_ms, router_lost = r["router"]
    net_ms, net_lost = r["internet"]
    signal = r["signal"]
    top = r["apps"][0] if r["apps"] else None
    if net_ms is None and router_ms is None:
        return "bad", "No connection found", "Check that Wi-Fi is on, then restart the router."
    if net_ms is None:
        return "bad", "Router answers, internet does not", "Restart the router, then call your provider."
    if top and mbps(top[1] + top[2]) >= 5:
        return ("warn", f"{top[0]} is using a lot",
                f"It moved {mbps(top[1] + top[2]):.1f} Mbps just now. Pause or close it, then check again.")
    if signal is not None and signal < 50:
        return "bad", "Weak Wi-Fi signal", "Move closer to the router."
    if router_ms is not None and (router_ms > 20 or router_lost > 1):
        advice = "The delay is between you and the router. Move closer or restart it."
        if (r["neighbours"] or 0) >= 4:
            advice = "Your channel is crowded. Try 5 GHz or change the router's channel."
        return "warn", "Likely a Wi-Fi problem", advice
    if net_ms > 100 or net_lost > 1:
        return "warn", "Provider or a busy network", "Pause downloads and streams on other devices."
    if r["dns"] is None or r["dns"] > 300:
        return "warn", "Slow website lookups", "Restart the router, or ask your provider about DNS."
    if r["speed"] is not None and r["speed"] < 5:
        return "warn", "Low download speed", "Compare with your plan and contact your provider."
    return "good", "Connection looks fine", "If one site or app is slow, the problem is likely on its side."


def check(progress=lambda text: None, speed_test=False):
    r = {}
    progress("Watching which apps use the internet...")
    r["apps"] = app_usage()          # first, before our own tests add traffic
    progress("Checking Wi-Fi signal...")
    r["signal"], r["channel"] = wifi_info()
    r["neighbours"] = neighbours_on(r["channel"])
    progress("Pinging router and internet...")
    address = router_address()
    r["router"] = ping(address) if address else (None, PINGS)
    r["internet"] = ping("1.1.1.1")
    r["dns"] = dns_time()
    r["speed"] = None
    if speed_test:
        progress("Testing download speed...")
        r["speed"] = download_speed()     # last, so it doesn't disturb the pings
    return r


# ---------- history ----------
def load_history():
    try:
        with open(HISTORY, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return []


def save_history(entry):
    entries = (load_history() + [entry])[-20:]
    try:
        os.makedirs(os.path.dirname(HISTORY), exist_ok=True)
        with open(HISTORY, "w", encoding="utf-8") as f:
            json.dump(entries, f)
    except OSError:
        pass
    return entries


def compare(before, r):
    """One line showing what changed, to test whether a fix worked."""
    parts = []
    for label, old, new, unit in [("Ping", before.get("ping"), r["internet"][0], " ms"),
                                  ("Download", before.get("speed"), r["speed"], " Mbps")]:
        if old is not None and new is not None:
            parts.append(f"{label} {old} → {new}{unit}")
    return "Since last check: " + ", ".join(parts) if parts else ""


# ---------- score ----------
def score(r):
    """A rough 0-100 health score from the measurements."""
    if r["internet"][0] is None:
        return 0
    points = 100
    points -= min(max(r["internet"][0] - 30, 0) / 5, 30)
    points -= r["internet"][1] * 5
    if r["router"][0] is not None:
        points -= min(max(r["router"][0] - 5, 0), 20)
    if r["signal"] is not None:
        points -= max(70 - r["signal"], 0) / 2
    if r["dns"] is None or r["dns"] > 300:
        points -= 10
    if r["speed"] is not None and r["speed"] < 10:
        points -= 15
    if r["apps"] and mbps(r["apps"][0][1] + r["apps"][0][2]) >= 5:
        points -= 15
    return max(min(round(points), 100), 0)


def result_for_page(r):
    level, title, advice = diagnose(r)
    past = load_history()
    change = compare(past[-1], r) if past else ""
    entries = save_history({"time": datetime.now().strftime("%d %b %H:%M"), "title": title,
                            "speed": r["speed"], "ping": r["internet"][0], "score": score(r)})
    apps = None if r["apps"] is None else [
        {"name": a, "mbps": round(mbps(d + u), 2)} for a, d, u in r["apps"]]
    return {"level": level, "title": title, "advice": advice, "change": change,
            "score": score(r), "signal": r["signal"], "speed": r["speed"],
            "ping": r["internet"][0], "router": r["router"][0], "dns": r["dns"],
            "channel": r["channel"], "neighbours": r["neighbours"], "apps": apps,
            "history": entries[-8:]}


# ---------- local web page ----------
class State:
    def __init__(self):
        self.lock = threading.Lock()
        self.busy, self.step, self.result, self.error = False, "", None, ""
        self.seen = time.time()

    def start(self, speed_test):
        with self.lock:
            if self.busy:
                return
            self.busy, self.error, self.step = True, "", "Starting..."

        def work():
            try:
                self.result = result_for_page(
                    check(lambda t: setattr(self, "step", t), speed_test))
            except Exception as error:
                self.error = str(error)
            self.busy = False

        threading.Thread(target=work, daemon=True).start()


def live_ping():
    out = run(["ping", "-n", "1", "-w", "1500", "1.1.1.1"])
    found = re.search(r"time[=<](\d+)\s*ms", out)
    return int(found.group(1)) if found else None


def make_server(state, token):
    with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "ui.html"),
              encoding="utf-8") as f:
        page = f.read().replace("__TOKEN__", token)

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass                      # pythonw has no console to write to

        def reply(self, body, kind="application/json", code=200):
            data = (body if isinstance(body, str) else json.dumps(body)).encode()
            self.send_response(code)
            self.send_header("Content-Type", kind + "; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(data)

        def allowed(self):
            # Only this computer, and only the window we opened ourselves.
            host = self.headers.get("Host", "").split(":")[0]
            return host == "127.0.0.1"

        def do_GET(self):
            if not self.allowed():
                return self.reply({}, code=403)
            if self.path == f"/?t={token}":
                return self.reply(page, "text/html")
            if self.headers.get("X-Token") != token:
                return self.reply({}, code=403)
            state.seen = time.time()
            if self.path == "/state":
                return self.reply({"busy": state.busy, "step": state.step, "error": state.error,
                                   "result": state.result, "admin": is_admin(),
                                   "history": load_history()[-8:]})
            if self.path == "/live":
                return self.reply({"ping": None if state.busy else live_ping(), "busy": state.busy})
            if self.path == "/devices":
                return self.reply({"devices": devices()})
            self.reply({}, code=404)

        def do_POST(self):
            if not self.allowed() or self.headers.get("X-Token") != token:
                return self.reply({}, code=403)
            if self.path in ("/check", "/check?speed=1"):
                state.start(self.path.endswith("speed=1"))
                return self.reply({})
            if self.path == "/elevate":
                ok = elevate()
                self.reply({"ok": ok})
                if ok:
                    threading.Thread(target=self.server.shutdown, daemon=True).start()
                return
            self.reply({}, code=404)

    return ThreadingHTTPServer(("127.0.0.1", 0), Handler)


def elevate():
    args = subprocess.list2cmdline([os.path.abspath(__file__)])
    return ctypes.windll.shell32.ShellExecuteW(None, "runas", sys.executable, args, None, 1) > 32


def open_window(url):
    """Use Edge or Chrome as a clean app window; fall back to the default browser."""
    for base in ("PROGRAMFILES(X86)", "PROGRAMFILES", "LOCALAPPDATA"):
        for tail in (r"Microsoft\Edge\Application\msedge.exe",
                     r"Google\Chrome\Application\chrome.exe"):
            path = os.path.join(os.environ.get(base, ""), tail)
            if os.path.isfile(path):
                subprocess.Popen([path, f"--app={url}", "--window-size=1120,860"])
                return
    webbrowser.open(url)


def main():
    state, token = State(), secrets.token_urlsafe(16)
    server = make_server(state, token)

    def quit_when_closed():
        # The page calls in every few seconds; hidden windows may slow to once a minute.
        while time.time() - state.seen < 180 or state.busy:
            time.sleep(5)
        server.shutdown()

    threading.Thread(target=quit_when_closed, daemon=True).start()
    open_window(f"http://127.0.0.1:{server.server_port}/?t={token}")
    server.serve_forever()


if __name__ == "__main__":
    try:
        main()
    except Exception:
        # A windowed app fails silently, so save the reason and show it.
        log = os.path.join(tempfile.gettempdir(), "WiFiDoctor_error.txt")
        with open(log, "w", encoding="utf-8") as f:
            f.write(traceback.format_exc())
        if os.name == "nt":
            ctypes.windll.user32.MessageBoxW(None, f"Details saved to {log}",
                                             "WiFi Doctor could not start", 0x10)
        raise
