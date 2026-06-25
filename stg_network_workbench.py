#!/usr/bin/env python3
"""
STG Defensive Network Workbench
StaticTechGroup / STG concept build

Defensive local-network visibility UI:
- Tabbed workbench layout
- Resizable dock-style panels using PanedWindow
- Undockable/floating panels
- Blue ForgeStudio-style dark theme
- nmap-backed LAN discovery + port/service scanning
- Safe inert HTTP crawl
- Wireshark-style packet capture
- Packet live feed
- Condensed packet flow list with duplicate suppression
- Detected IP panel
- Plain-text packet filter view

Security model:
- Does NOT execute remote code.
- Does NOT run JavaScript.
- Does NOT load images, iframes, CSS, plugins, or embedded resources.
- Does NOT run nmap NSE scripts.
- Does NOT exploit or bypass authentication.
- HTTP crawl fetches pages as inert text/bytes only.
- Packet contents are never executed.
- Public/non-local HTTP crawl is blocked by default unless explicitly enabled.

Use only on networks and systems you own or have permission to assess.
"""

from __future__ import annotations

import csv
import html.parser
import ipaddress
import queue
import re
import shutil
import socket
import ssl
import string
import subprocess
import threading
import time
import tkinter as tk
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from collections import Counter
from dataclasses import dataclass, field
from tkinter import filedialog, messagebox, scrolledtext, ttk
from typing import Callable, Dict, List, Optional, Set, Tuple

APP_NAME = "STG Defensive Network Workbench"
SAFE_USER_AGENT = "STG-DefensiveWorkbench/0.5 (+authorized-defensive-scan)"
DEFAULT_PORTS = "22,53,80,139,443,445,554,1883,3306,3389,5000,5353,5432,5900,8000,8080,8443,9000"
LOW_IMPACT_NMAP_ARGS = ["-T2", "--max-retries", "2", "--host-timeout", "45s", "--version-light"]
ALLOWED_HTTP_SCHEMES = {"http", "https"}
MAX_FETCH_BYTES = 512 * 1024
MAX_CRAWL_PAGES = 16
MAX_LINKS_PER_PAGE = 40
HTTP_TIMEOUT_SECONDS = 8
MAX_PACKET_ROWS = 2500
MAX_PLAINTEXT_ROWS = 1000

COLORS = {
    "bg": "#07111f",
    "surface": "#0d1b2f",
    "surface2": "#102542",
    "surface3": "#15345d",
    "panel": "#0b1729",
    "accent": "#2f81f7",
    "accent2": "#38bdf8",
    "text": "#dbeafe",
    "muted": "#8ea7c8",
    "good": "#38d39f",
    "shadow": "#020617",
}


@dataclass
class Service:
    port: int
    protocol: str
    state: str
    name: str = ""
    product: str = ""
    version: str = ""
    extrainfo: str = ""

    @property
    def summary(self) -> str:
        parts = [self.name, self.product, self.version]
        if self.extrainfo:
            parts.append(f"({self.extrainfo})")
        return " ".join(p for p in parts if p).strip()


@dataclass
class Device:
    ip: str
    hostname: str = ""
    mac: str = ""
    vendor: str = ""
    status: str = "unknown"
    services: List[Service] = field(default_factory=list)


@dataclass
class FetchResult:
    url: str
    final_url: str
    status: int
    content_type: str
    bytes_read: int
    title: str
    links: List[str]
    warnings: List[str]


class LinkAndTitleParser(html.parser.HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.links: List[str] = []
        self.title_parts: List[str] = []
        self._in_title = False

    def handle_starttag(self, tag: str, attrs):
        tag = tag.lower()
        attr_map = {k.lower(): v for k, v in attrs if k and v}
        if tag == "title":
            self._in_title = True
        if tag == "a" and "href" in attr_map:
            self.links.append(attr_map["href"])

    def handle_endtag(self, tag: str):
        if tag.lower() == "title":
            self._in_title = False

    def handle_data(self, data: str):
        if self._in_title:
            clean = data.strip()
            if clean:
                self.title_parts.append(clean)

    @property
    def title(self) -> str:
        return " ".join(self.title_parts).strip()


def guess_local_cidr() -> str:
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(0.2)
        sock.connect(("8.8.8.8", 80))
        local_ip = sock.getsockname()[0]
        sock.close()
        return str(ipaddress.ip_network(f"{local_ip}/24", strict=False))
    except Exception:
        return "192.168.1.0/24"


def require_nmap() -> str:
    nmap_path = shutil.which("nmap")
    if not nmap_path:
        raise RuntimeError("nmap was not found in PATH. Install Nmap first, then reopen this app.")
    return nmap_path


def run_command(args: List[str], timeout: int = 180) -> str:
    proc = subprocess.run(args, capture_output=True, text=True, timeout=timeout, encoding="utf-8", errors="replace")
    if proc.returncode not in (0, 1):
        raise RuntimeError(proc.stderr.strip() or f"Command failed: {' '.join(args)}")
    return proc.stdout


def parse_nmap_hosts(xml_text: str) -> Dict[str, Device]:
    devices: Dict[str, Device] = {}
    root = ET.fromstring(xml_text)
    for host in root.findall("host"):
        status_el = host.find("status")
        status = status_el.get("state", "unknown") if status_el is not None else "unknown"
        ip = ""
        mac = ""
        vendor = ""
        for addr in host.findall("address"):
            addr_type = addr.get("addrtype")
            if addr_type == "ipv4":
                ip = addr.get("addr", "")
            elif addr_type == "mac":
                mac = addr.get("addr", "")
                vendor = addr.get("vendor", "")
        if not ip:
            continue
        hostname = ""
        hostnames_el = host.find("hostnames")
        if hostnames_el is not None:
            hostname_el = hostnames_el.find("hostname")
            if hostname_el is not None:
                hostname = hostname_el.get("name", "")
        device = Device(ip=ip, hostname=hostname, mac=mac, vendor=vendor, status=status)
        ports_el = host.find("ports")
        if ports_el is not None:
            for port_el in ports_el.findall("port"):
                try:
                    port_num = int(port_el.get("portid", "0"))
                except ValueError:
                    continue
                proto = port_el.get("protocol", "")
                state_el = port_el.find("state")
                state = state_el.get("state", "") if state_el is not None else ""
                svc = Service(port=port_num, protocol=proto, state=state)
                service_el = port_el.find("service")
                if service_el is not None:
                    svc.name = service_el.get("name", "")
                    svc.product = service_el.get("product", "")
                    svc.version = service_el.get("version", "")
                    svc.extrainfo = service_el.get("extrainfo", "")
                device.services.append(svc)
        devices[ip] = device
    return devices


def is_private_or_local_host(hostname: str) -> bool:
    hostname = (hostname or "").strip().lower().strip("[]")
    if not hostname:
        return False
    if hostname == "localhost" or hostname.endswith((".local", ".lan", ".home")):
        return True
    try:
        ip = ipaddress.ip_address(hostname)
        return ip.is_private or ip.is_loopback or ip.is_link_local
    except Exception:
        pass
    try:
        infos = socket.getaddrinfo(hostname, None)
        return any(ipaddress.ip_address(info[4][0]).is_private for info in infos)
    except Exception:
        return False


def normalize_url(url: str) -> str:
    url = (url or "").strip()
    if not url:
        raise ValueError("URL cannot be blank.")
    parsed = urllib.parse.urlparse(url)
    if not parsed.scheme:
        url = "http://" + url
        parsed = urllib.parse.urlparse(url)
    if parsed.scheme.lower() not in ALLOWED_HTTP_SCHEMES:
        raise ValueError(f"Blocked unsupported URL scheme: {parsed.scheme}")
    if not parsed.netloc:
        raise ValueError("URL must include a host.")
    return urllib.parse.urlunparse(parsed._replace(fragment=""))


def same_origin(a: str, b: str) -> bool:
    pa = urllib.parse.urlparse(a)
    pb = urllib.parse.urlparse(b)
    def port(p):
        return p.port or (443 if p.scheme.lower() == "https" else 80)
    return (pa.scheme.lower(), (pa.hostname or "").lower(), port(pa)) == (pb.scheme.lower(), (pb.hostname or "").lower(), port(pb))


def safe_join_url(base_url: str, maybe_link: str) -> Optional[str]:
    raw = (maybe_link or "").strip()
    if not raw:
        return None
    parsed = urllib.parse.urlparse(raw)
    if parsed.scheme and parsed.scheme.lower() not in ALLOWED_HTTP_SCHEMES:
        return None
    try:
        return normalize_url(urllib.parse.urljoin(base_url, raw))
    except Exception:
        return None


def fetch_inert_html(url: str, allow_public_hosts: bool = False) -> FetchResult:
    start_url = normalize_url(url)
    start_host = urllib.parse.urlparse(start_url).hostname or ""
    if not allow_public_hosts and not is_private_or_local_host(start_host):
        raise RuntimeError(f"Blocked public/non-local host by default: {start_host}")
    req = urllib.request.Request(
        start_url,
        method="GET",
        headers={
            "User-Agent": SAFE_USER_AGENT,
            "Accept": "text/html,text/plain,application/xhtml+xml;q=0.9,*/*;q=0.1",
            "Accept-Encoding": "identity",
            "DNT": "1",
            "Connection": "close",
        },
    )
    warnings: List[str] = []
    context = ssl.create_default_context()
    with urllib.request.urlopen(req, timeout=HTTP_TIMEOUT_SECONDS, context=context) as resp:
        final_url = resp.geturl()
        final_host = urllib.parse.urlparse(final_url).hostname or ""
        if not allow_public_hosts and not is_private_or_local_host(final_host):
            raise RuntimeError(f"Blocked redirect to public/non-local host: {final_host}")
        status = getattr(resp, "status", 0) or 0
        content_type = resp.headers.get("Content-Type", "")
        lower_ct = content_type.lower()
        if not ("text/html" in lower_ct or "text/plain" in lower_ct or "application/xhtml+xml" in lower_ct or lower_ct == ""):
            warnings.append(f"Unexpected content type: {content_type}")
        data = resp.read(MAX_FETCH_BYTES + 1)
        if len(data) > MAX_FETCH_BYTES:
            data = data[:MAX_FETCH_BYTES]
            warnings.append(f"Response truncated at {MAX_FETCH_BYTES} bytes.")
        charset = "utf-8"
        match = re.search(r"charset=([^;]+)", content_type, re.I)
        if match:
            charset = match.group(1).strip()
        text = data.decode(charset, errors="replace")
        title = ""
        links: List[str] = []
        if "html" in lower_ct or "<html" in text[:4096].lower():
            parser = LinkAndTitleParser()
            try:
                parser.feed(text)
                title = parser.title
                seen: Set[str] = set()
                for raw_link in parser.links[:MAX_LINKS_PER_PAGE * 2]:
                    joined = safe_join_url(final_url, raw_link)
                    if joined and same_origin(final_url, joined) and joined not in seen:
                        seen.add(joined)
                        links.append(joined)
                        if len(links) >= MAX_LINKS_PER_PAGE:
                            break
            except Exception as exc:
                warnings.append(f"HTML parse warning: {exc}")
        return FetchResult(start_url, final_url, status, content_type, len(data), title, links, warnings)


def printable_preview(payload: bytes, max_len: int = 96) -> str:
    if not payload:
        return ""
    trimmed = payload[:max_len]
    decoded = trimmed.decode("utf-8", errors="replace")
    cleaned = "".join(ch if ch in string.printable and ch not in "\x0b\x0c" else "." for ch in decoded)
    cleaned = re.sub(r"\s+", " ", cleaned).strip()
    printable_chars = sum(1 for b in trimmed if 32 <= b <= 126 or b in (9, 10, 13))
    if printable_chars / max(1, len(trimmed)) < 0.70 or len(cleaned) < 4:
        return ""
    return cleaned


class PacketCapture:
    def __init__(self, out_q: queue.Queue[dict]):
        self.out_q = out_q
        self._thread: Optional[threading.Thread] = None
        self._stop_flag = threading.Event()

    @staticmethod
    def scapy_available() -> Tuple[bool, str]:
        try:
            import scapy.all as _scapy  # noqa
            return True, "Scapy available"
        except Exception as exc:
            return False, str(exc)

    def start(self, iface: str = "", bpf_filter: str = "", limit: int = 0, show_payload_hex: bool = False, plaintext_only: bool = False):
        ok, reason = self.scapy_available()
        if not ok:
            raise RuntimeError(f"Scapy is not available. Install with: pip install scapy\n\nDetails: {reason}")
        if self._thread and self._thread.is_alive():
            raise RuntimeError("Packet capture is already running.")
        self._stop_flag.clear()
        def worker():
            try:
                from scapy.all import ARP, ICMP, IP, TCP, UDP, Raw, sniff
                self.out_q.put({"kind": "status", "message": "[capture] Started. Packet bytes are inert data only."})
                def handle(pkt):
                    if self._stop_flag.is_set():
                        return True
                    ts = time.strftime("%H:%M:%S")
                    proto = "OTHER"; src = ""; dst = ""; sport = ""; dport = ""; info = pkt.summary(); length = len(pkt)
                    payload_hex = ""; text_preview = ""
                    if ARP in pkt:
                        proto = "ARP"; src = pkt[ARP].psrc; dst = pkt[ARP].pdst; info = f"ARP op={pkt[ARP].op}"
                    elif IP in pkt:
                        src = pkt[IP].src; dst = pkt[IP].dst
                        if TCP in pkt:
                            proto = "TCP"; sport = str(pkt[TCP].sport); dport = str(pkt[TCP].dport); info = f"flags={pkt[TCP].flags}"
                        elif UDP in pkt:
                            proto = "UDP"; sport = str(pkt[UDP].sport); dport = str(pkt[UDP].dport); info = "UDP datagram"
                        elif ICMP in pkt:
                            proto = "ICMP"; info = f"type={pkt[ICMP].type} code={pkt[ICMP].code}"
                        else:
                            proto = f"IP/{pkt[IP].proto}"
                    if Raw in pkt:
                        raw = bytes(pkt[Raw].load)
                        text_preview = printable_preview(raw)
                        if show_payload_hex:
                            payload_hex = raw[:64].hex(" ")
                    if plaintext_only and not text_preview:
                        return None
                    flow_key = "|".join([src, dst, sport, dport, proto])
                    self.out_q.put({
                        "kind": "packet", "time": ts, "src": src, "dst": dst, "sport": sport, "dport": dport,
                        "proto": proto, "length": str(length), "info": info, "payload_hex": payload_hex,
                        "text_preview": text_preview, "flow_key": flow_key,
                    })
                    return None
                kwargs = {"prn": handle, "store": False, "stop_filter": lambda _pkt: self._stop_flag.is_set()}
                if iface.strip(): kwargs["iface"] = iface.strip()
                if bpf_filter.strip(): kwargs["filter"] = bpf_filter.strip()
                if limit > 0: kwargs["count"] = limit
                sniff(**kwargs)
                self.out_q.put({"kind": "status", "message": "[capture] Stopped."})
            except PermissionError:
                self.out_q.put({"kind": "status", "message": "[capture:error] Permission denied. Run as admin/root or install Npcap."})
            except Exception as exc:
                self.out_q.put({"kind": "status", "message": f"[capture:error] {exc}"})
        self._thread = threading.Thread(target=worker, daemon=True)
        self._thread.start()

    def stop(self):
        self._stop_flag.set()


class DockPanel(ttk.Frame):
    def __init__(self, parent, title: str, build_content: Callable[[ttk.Frame], None]):
        super().__init__(parent, style="Shadow.TFrame")
        self.title = title
        self._original_parent = parent
        self._floating: Optional[tk.Toplevel] = None
        self.shadow = ttk.Frame(self, style="Shadow.TFrame")
        self.shadow.pack(fill="both", expand=True, padx=(0, 3), pady=(0, 3))
        self.card = ttk.Frame(self.shadow, style="Card.TFrame")
        self.card.pack(fill="both", expand=True, padx=(0, 2), pady=(0, 2))
        header = ttk.Frame(self.card, style="Card.TFrame")
        header.pack(fill="x", padx=10, pady=(8, 4))
        ttk.Label(header, text=title, style="CardTitle.TLabel").pack(side="left")
        self.float_btn = ttk.Button(header, text="Undock", style="Tiny.TButton", command=self.undock)
        self.float_btn.pack(side="right")
        self.content = ttk.Frame(self.card, style="Card.TFrame")
        self.content.pack(fill="both", expand=True, padx=10, pady=(0, 10))
        build_content(self.content)

    def undock(self):
        if self._floating is not None:
            self._floating.lift(); return
        try:
            self.master.forget(self)
        except Exception:
            try: self.pack_forget()
            except Exception: pass
        top = tk.Toplevel(self)
        top.title(self.title); top.geometry("800x520"); top.configure(bg=COLORS["bg"])
        self._floating = top
        holder = ttk.Frame(top, style="Root.TFrame")
        holder.pack(fill="both", expand=True, padx=12, pady=12)
        self.pack(in_=holder, fill="both", expand=True)
        self.float_btn.configure(text="Dock", command=self.dock_back)
        top.protocol("WM_DELETE_WINDOW", self.dock_back)

    def dock_back(self):
        if self._floating is not None:
            try: self.pack_forget()
            except Exception: pass
            try: self._original_parent.add(self, weight=1)
            except Exception: self.pack(in_=self._original_parent, fill="both", expand=True)
            try: self._floating.destroy()
            except Exception: pass
            self._floating = None
        self.float_btn.configure(text="Undock", command=self.undock)


class NetworkWorkbench(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title(APP_NAME); self.geometry("1440x900"); self.minsize(1120, 720)
        self.devices: Dict[str, Device] = {}
        self.scan_q: queue.Queue[str] = queue.Queue(); self.crawl_q: queue.Queue[str] = queue.Queue(); self.packet_q: queue.Queue[dict] = queue.Queue()
        self.capture = PacketCapture(self.packet_q)
        self.packet_rows: List[dict] = []; self.flow_counts: Counter[str] = Counter(); self.flow_last: Dict[str, dict] = {}
        self.detected_ip_counts: Counter[str] = Counter(); self.detected_ip_last_seen: Dict[str, str] = {}; self.plaintext_rows: List[dict] = []
        self.device_trees = []; self.service_trees = []; self.flow_trees = []; self.ip_trees = []
        self._setup_style(); self._build_ui(); self._poll_queues()

    def _setup_style(self):
        self.configure(bg=COLORS["bg"])
        style = ttk.Style(self)
        try: style.theme_use("clam")
        except Exception: pass
        style.configure(".", background=COLORS["bg"], foreground=COLORS["text"], fieldbackground=COLORS["surface"])
        for name, bg in [("Root.TFrame", COLORS["bg"]), ("Shadow.TFrame", COLORS["shadow"]), ("Card.TFrame", COLORS["panel"]), ("Topbar.TFrame", COLORS["surface"] )]:
            style.configure(name, background=bg, borderwidth=0)
        style.configure("TLabel", background=COLORS["bg"], foreground=COLORS["text"])
        style.configure("Card.TLabel", background=COLORS["panel"], foreground=COLORS["text"])
        style.configure("CardTitle.TLabel", background=COLORS["panel"], foreground=COLORS["accent2"], font=("Segoe UI", 11, "bold"))
        style.configure("CardMuted.TLabel", background=COLORS["panel"], foreground=COLORS["muted"])
        style.configure("TButton", background=COLORS["surface3"], foreground=COLORS["text"], padding=(10, 6), relief="flat", borderwidth=0)
        style.configure("Tiny.TButton", background=COLORS["surface2"], foreground=COLORS["text"], padding=(7, 3), relief="flat", borderwidth=0)
        style.map("TButton", background=[("active", COLORS["accent"])]); style.map("Tiny.TButton", background=[("active", COLORS["accent"])])
        style.configure("Card.TCheckbutton", background=COLORS["panel"], foreground=COLORS["text"])
        style.configure("TNotebook", background=COLORS["bg"], borderwidth=0)
        style.configure("TNotebook.Tab", background=COLORS["surface"], foreground=COLORS["text"], padding=(16, 9), borderwidth=0)
        style.map("TNotebook.Tab", background=[("selected", COLORS["surface3"])])
        style.configure("TPanedwindow", background=COLORS["bg"], borderwidth=0, sashwidth=10)
        style.configure("Treeview", background=COLORS["surface"], foreground=COLORS["text"], fieldbackground=COLORS["surface"], rowheight=26, borderwidth=0)
        style.configure("Treeview.Heading", background=COLORS["surface2"], foreground=COLORS["text"], borderwidth=0)
        style.map("Treeview", background=[("selected", COLORS["surface3"])])

    def _entry(self, parent, variable, width=20):
        return tk.Entry(parent, textvariable=variable, width=width, bg=COLORS["surface"], fg=COLORS["text"], insertbackground=COLORS["text"], relief="flat", highlightthickness=1, highlightbackground=COLORS["surface3"], highlightcolor=COLORS["accent"])

    def _log(self, parent, height=8):
        return scrolledtext.ScrolledText(parent, height=height, bg="#020617", fg=COLORS["text"], insertbackground=COLORS["text"], relief="flat", wrap="word", borderwidth=0, highlightthickness=1, highlightbackground=COLORS["surface2"], highlightcolor=COLORS["accent"])

    def _build_ui(self):
        topbar = ttk.Frame(self, style="Topbar.TFrame"); topbar.pack(fill="x", padx=14, pady=(14, 8))
        ttk.Label(topbar, text=APP_NAME, background=COLORS["surface"], foreground=COLORS["accent2"], font=("Segoe UI", 19, "bold")).pack(side="left", padx=10, pady=8)
        ttk.Label(topbar, text="Dockable defensive scanner • privacy-first crawling • packet intelligence", background=COLORS["surface"], foreground=COLORS["muted"]).pack(side="left", padx=10)
        self.status_var = tk.StringVar(value="Ready")
        ttk.Label(topbar, textvariable=self.status_var, background=COLORS["surface"], foreground=COLORS["good"], font=("Segoe UI", 10, "bold")).pack(side="right", padx=12)
        self.notebook = ttk.Notebook(self); self.notebook.pack(fill="both", expand=True, padx=14, pady=(0, 14))
        self.dashboard_tab = ttk.Frame(self.notebook, style="Root.TFrame"); self.scan_tab = ttk.Frame(self.notebook, style="Root.TFrame")
        self.packet_tab = ttk.Frame(self.notebook, style="Root.TFrame"); self.crawl_tab = ttk.Frame(self.notebook, style="Root.TFrame"); self.guide_tab = ttk.Frame(self.notebook, style="Root.TFrame")
        for tab, name in [(self.dashboard_tab,"Dashboard"),(self.scan_tab,"Devices + Ports"),(self.packet_tab,"Packet Workbench"),(self.crawl_tab,"Safe HTTP Crawl"),(self.guide_tab,"Security Guide")]: self.notebook.add(tab, text=name)
        self._build_dashboard_tab(); self._build_scan_tab(); self._build_packet_tab(); self._build_crawl_tab(); self._build_guide_tab()

    def _build_dashboard_tab(self):
        outer = ttk.PanedWindow(self.dashboard_tab, orient="horizontal"); outer.pack(fill="both", expand=True, padx=4, pady=4)
        left = ttk.PanedWindow(outer, orient="vertical"); right = ttk.PanedWindow(outer, orient="vertical"); outer.add(left, weight=2); outer.add(right, weight=1)
        left.add(DockPanel(left, "Detected Devices", self._device_panel_content), weight=2); left.add(DockPanel(left, "Open Services", self._service_panel_content), weight=1)
        right.add(DockPanel(right, "Detected IPs from Packets", self._detected_ips_content), weight=1); right.add(DockPanel(right, "Condensed Packet Flows", self._flow_panel_content), weight=1)

    def _build_scan_tab(self):
        outer = ttk.PanedWindow(self.scan_tab, orient="vertical"); outer.pack(fill="both", expand=True, padx=4, pady=4)
        mid = ttk.PanedWindow(outer, orient="horizontal")
        outer.add(DockPanel(outer, "Scan Controls", self._scan_controls_content), weight=0); outer.add(mid, weight=4); outer.add(DockPanel(outer, "Scan Log", self._scan_log_content), weight=1)
        mid.add(DockPanel(mid, "Devices", self._device_panel_content), weight=3); mid.add(DockPanel(mid, "Services", self._service_panel_content), weight=2)

    def _build_packet_tab(self):
        outer = ttk.PanedWindow(self.packet_tab, orient="vertical"); outer.pack(fill="both", expand=True, padx=4, pady=4)
        main = ttk.PanedWindow(outer, orient="horizontal"); lower = ttk.PanedWindow(outer, orient="horizontal")
        outer.add(DockPanel(outer, "Capture Controls", self._packet_controls_content), weight=0); outer.add(main, weight=4); outer.add(lower, weight=2)
        main.add(DockPanel(main, "Live Packet Feed", self._live_packet_content), weight=4); main.add(DockPanel(main, "Detected IPs", self._detected_ips_content), weight=1)
        lower.add(DockPanel(lower, "Condensed / Deduped Flows", self._flow_panel_content), weight=2); lower.add(DockPanel(lower, "Plain Text Filter", self._plaintext_panel_content), weight=2); lower.add(DockPanel(lower, "Capture Log", self._packet_log_content), weight=1)

    def _build_crawl_tab(self):
        outer = ttk.PanedWindow(self.crawl_tab, orient="vertical"); outer.pack(fill="both", expand=True, padx=4, pady=4)
        outer.add(DockPanel(outer, "Safe HTTP Crawl Controls", self._crawl_controls_content), weight=0); outer.add(DockPanel(outer, "Crawl Output", self._crawl_log_content), weight=4)

    def _build_guide_tab(self):
        panel = DockPanel(self.guide_tab, "Security Guide", self._guide_content); panel.pack(fill="both", expand=True, padx=4, pady=4)

    def _scan_controls_content(self, parent):
        row1 = ttk.Frame(parent, style="Card.TFrame"); row1.pack(fill="x", pady=4)
        ttk.Label(row1, text="CIDR:", style="Card.TLabel").pack(side="left"); self.cidr_var = tk.StringVar(value=guess_local_cidr()); self._entry(row1, self.cidr_var, 22).pack(side="left", padx=(6, 14))
        ttk.Label(row1, text="Ports:", style="Card.TLabel").pack(side="left"); self.ports_var = tk.StringVar(value=DEFAULT_PORTS); self._entry(row1, self.ports_var, 58).pack(side="left", padx=(6, 14), fill="x", expand=True)
        self.scan_services_var = tk.BooleanVar(value=True); ttk.Checkbutton(row1, text="Service detect", variable=self.scan_services_var, style="Card.TCheckbutton").pack(side="left", padx=10)
        row2 = ttk.Frame(parent, style="Card.TFrame"); row2.pack(fill="x", pady=4)
        for text, cmd in [("Discover", self.discover_devices), ("Scan Selected", self.scan_selected), ("Scan All Found", self.scan_all_found), ("Crawl Selected HTTP", self.crawl_selected_http)]: ttk.Button(row2, text=text, command=cmd).pack(side="left", padx=4)
        ttk.Label(row2, text="No NSE scripts • light probing • authorized networks only", style="CardMuted.TLabel").pack(side="left", padx=14)

    def _packet_controls_content(self, parent):
        row1 = ttk.Frame(parent, style="Card.TFrame"); row1.pack(fill="x", pady=4)
        ttk.Label(row1, text="Interface:", style="Card.TLabel").pack(side="left"); self.iface_var = tk.StringVar(value=""); self._entry(row1, self.iface_var, 18).pack(side="left", padx=(6, 14))
        ttk.Label(row1, text="BPF:", style="Card.TLabel").pack(side="left"); self.bpf_var = tk.StringVar(value="arp or icmp or tcp or udp"); self._entry(row1, self.bpf_var, 44).pack(side="left", padx=(6, 14), fill="x", expand=True)
        ttk.Label(row1, text="Limit:", style="Card.TLabel").pack(side="left"); self.packet_limit_var = tk.StringVar(value="0"); self._entry(row1, self.packet_limit_var, 8).pack(side="left", padx=(6, 14))
        row2 = ttk.Frame(parent, style="Card.TFrame"); row2.pack(fill="x", pady=4)
        self.payload_hex_var = tk.BooleanVar(value=False); self.plaintext_capture_only_var = tk.BooleanVar(value=False); self.auto_scroll_packets_var = tk.BooleanVar(value=True)
        for text, var in [("Payload hex", self.payload_hex_var),("Capture plaintext only", self.plaintext_capture_only_var),("Auto-scroll", self.auto_scroll_packets_var)]: ttk.Checkbutton(row2, text=text, variable=var, style="Card.TCheckbutton").pack(side="left", padx=6)
        for text, cmd in [("Start Capture", self.start_capture),("Stop", self.stop_capture),("Clear", self.clear_packets),("Export CSV", self.export_packets_csv)]: ttk.Button(row2, text=text, command=cmd).pack(side="left", padx=4)
        ttk.Label(row2, text="Filters: host 192.168.1.10 • port 80 • tcp • udp • arp", style="CardMuted.TLabel").pack(side="left", padx=14)

    def _crawl_controls_content(self, parent):
        row1 = ttk.Frame(parent, style="Card.TFrame"); row1.pack(fill="x", pady=4)
        ttk.Label(row1, text="Start URL:", style="Card.TLabel").pack(side="left"); self.crawl_url_var = tk.StringVar(value="http://192.168.1.1/"); self._entry(row1, self.crawl_url_var, 54).pack(side="left", padx=(6, 14), fill="x", expand=True)
        self.allow_public_var = tk.BooleanVar(value=False); ttk.Checkbutton(row1, text="Allow public hosts", variable=self.allow_public_var, style="Card.TCheckbutton").pack(side="left", padx=8)
        row2 = ttk.Frame(parent, style="Card.TFrame"); row2.pack(fill="x", pady=4)
        for text, cmd in [("Fetch One Page", self.fetch_one_page),("Safe Crawl Same-Origin", self.safe_crawl),("Clear", lambda: self.crawl_log.delete("1.0", "end"))]: ttk.Button(row2, text=text, command=cmd).pack(side="left", padx=4)
        ttk.Label(row2, text="Inert text fetch: no JS, no cookies, no iframes/assets, no code execution", style="CardMuted.TLabel").pack(side="left", padx=14)

    def _device_panel_content(self, parent):
        tree = ttk.Treeview(parent, columns=("ip","hostname","mac","vendor","status","ports"), show="headings", selectmode="browse")
        for col, width in [("ip",120),("hostname",180),("mac",145),("vendor",180),("status",80),("ports",140)]: tree.heading(col, text=col.upper()); tree.column(col, width=width, anchor="w")
        tree.pack(fill="both", expand=True); tree.bind("<<TreeviewSelect>>", lambda _e, t=tree: self.refresh_service_tree_from(t))
        self.device_trees.append(tree); self.device_tree = tree

    def _service_panel_content(self, parent):
        tree = ttk.Treeview(parent, columns=("port","proto","state","service","details"), show="headings")
        for col, width in [("port",80),("proto",70),("state",80),("service",130),("details",420)]: tree.heading(col, text=col.upper()); tree.column(col, width=width, anchor="w")
        tree.pack(fill="both", expand=True); self.service_trees.append(tree); self.service_tree = tree

    def _live_packet_content(self, parent):
        self.packet_tree = ttk.Treeview(parent, columns=("time","src","dst","sport","dport","proto","len","info","text","hex"), show="headings")
        for col, label, width in [("time","TIME",80),("src","SOURCE",150),("dst","DESTINATION",150),("sport","S-PORT",80),("dport","D-PORT",80),("proto","PROTO",80),("len","LEN",70),("info","INFO",220),("text","TEXT PREVIEW",260),("hex","HEX PREVIEW",220)]: self.packet_tree.heading(col, text=label); self.packet_tree.column(col, width=width, anchor="w")
        self.packet_tree.pack(fill="both", expand=True)

    def _flow_panel_content(self, parent):
        tree = ttk.Treeview(parent, columns=("count","src","dst","sport","dport","proto","last","info"), show="headings")
        for col, label, width in [("count","COUNT",70),("src","SOURCE",140),("dst","DEST",140),("sport","S-PORT",70),("dport","D-PORT",70),("proto","PROTO",70),("last","LAST",80),("info","INFO",220)]: tree.heading(col, text=label); tree.column(col, width=width, anchor="w")
        tree.pack(fill="both", expand=True); self.flow_trees.append(tree)

    def _detected_ips_content(self, parent):
        tree = ttk.Treeview(parent, columns=("ip","count","last","type"), show="headings")
        for col, label, width in [("ip","IP",150),("count","PACKETS",80),("last","LAST",80),("type","TYPE",110)]: tree.heading(col, text=label); tree.column(col, width=width, anchor="w")
        tree.pack(fill="both", expand=True); self.ip_trees.append(tree)

    def _plaintext_panel_content(self, parent):
        row = ttk.Frame(parent, style="Card.TFrame"); row.pack(fill="x", pady=(0, 6))
        ttk.Label(row, text="Contains:", style="Card.TLabel").pack(side="left"); self.plaintext_filter_var = tk.StringVar(value=""); self._entry(row, self.plaintext_filter_var, 28).pack(side="left", padx=8, fill="x", expand=True)
        ttk.Button(row, text="Apply", style="Tiny.TButton", command=self.refresh_plaintext_tree).pack(side="left", padx=4); ttk.Button(row, text="Clear", style="Tiny.TButton", command=self.clear_plaintext_filter).pack(side="left", padx=4)
        self.plaintext_tree = ttk.Treeview(parent, columns=("time","src","dst","proto","ports","text"), show="headings")
        for col, label, width in [("time","TIME",70),("src","SOURCE",130),("dst","DEST",130),("proto","PROTO",70),("ports","PORTS",100),("text","PLAINTEXT PREVIEW",460)]: self.plaintext_tree.heading(col, text=label); self.plaintext_tree.column(col, width=width, anchor="w")
        self.plaintext_tree.pack(fill="both", expand=True)

    def _packet_log_content(self, parent): self.packet_status_log = self._log(parent, height=8); self.packet_status_log.pack(fill="both", expand=True)
    def _scan_log_content(self, parent): self.scan_log = self._log(parent, height=8); self.scan_log.pack(fill="both", expand=True)
    def _crawl_log_content(self, parent): self.crawl_log = self._log(parent, height=20); self.crawl_log.pack(fill="both", expand=True)

    def _guide_content(self, parent):
        self.guide_log = self._log(parent, height=30); self.guide_log.pack(fill="both", expand=True)
        self.guide_log.insert("1.0", """STG Defensive Network Workbench

UI model
- Tabs separate Dashboard, Devices + Ports, Packet Workbench, Safe HTTP Crawl, and Security Guide.
- Panels are dock-style cards inside resizable pane groups.
- Drag pane handles to resize panels freely.
- Use Undock on any panel to float it in a separate resizable window.
- Close or Dock the floating window to return it.

Security model
- No remote code execution.
- No JavaScript execution.
- No embedded browser engine.
- No image/script/CSS/plugin/iframe loading.
- No nmap NSE scripts.
- HTTP crawl uses inert urllib fetch + HTMLParser only.
- Packet bytes are displayed as data only and are never executed.

Packet Workbench
- Live Packet Feed: Wireshark-style table of packets.
- Condensed / Deduped Flows: groups duplicate packet flows into counts.
- Detected IPs: tracks IPs observed in packet traffic.
- Plain Text Filter: shows packets with printable payload previews.
- Capture plaintext only: only records packets with likely printable payload.
- Payload hex: displays inert hex preview of payload bytes.
- Export CSV: saves current packet table.

Plain-text filtering examples
- Filter contains: GET
- Filter contains: HTTP
- Filter contains: MQTT
- BPF filter: host 192.168.1.50
- BPF filter: tcp port 80

Remote processes note
Network scanning cannot reliably list remote OS processes. It can infer services from open ports and banners. Real process lists require authorized access such as SSH, RDP, SNMP, local login, or a trusted endpoint agent.
""")
        self.guide_log.configure(state="disabled")

    def _poll_queues(self):
        while True:
            try:
                msg = self.scan_q.get_nowait(); self.scan_log.insert("end", msg + "\n"); self.scan_log.see("end")
            except queue.Empty: break
            except Exception: break
        while True:
            try:
                msg = self.crawl_q.get_nowait(); self.crawl_log.insert("end", msg + "\n"); self.crawl_log.see("end")
            except queue.Empty: break
            except Exception: break
        flows_changed = ips_changed = plaintext_changed = False
        while True:
            try: item = self.packet_q.get_nowait()
            except queue.Empty: break
            if item.get("kind") == "packet":
                self._handle_packet_item(item); flows_changed = ips_changed = True
                if item.get("text_preview"): plaintext_changed = True
            else:
                try: self.packet_status_log.insert("end", item.get("message", str(item)) + "\n"); self.packet_status_log.see("end")
                except Exception: pass
        if flows_changed: self.refresh_flow_tree()
        if ips_changed: self.refresh_ip_tree()
        if plaintext_changed: self.refresh_plaintext_tree()
        self.after(120, self._poll_queues)

    def _handle_packet_item(self, item: dict):
        self.packet_rows.append(item); self.packet_rows = self.packet_rows[-MAX_PACKET_ROWS:]
        if hasattr(self, "packet_tree"):
            self.packet_tree.insert("", "end", values=(item.get("time",""), item.get("src",""), item.get("dst",""), item.get("sport",""), item.get("dport",""), item.get("proto",""), item.get("length",""), item.get("info",""), item.get("text_preview",""), item.get("payload_hex","")))
            children = self.packet_tree.get_children()
            while len(children) > MAX_PACKET_ROWS:
                self.packet_tree.delete(children[0]); children = self.packet_tree.get_children()
            if self.auto_scroll_packets_var.get() and self.packet_tree.get_children(): self.packet_tree.see(self.packet_tree.get_children()[-1])
        key = item.get("flow_key", "")
        if key: self.flow_counts[key] += 1; self.flow_last[key] = item
        for ip in [item.get("src", ""), item.get("dst", "")]:
            if ip: self.detected_ip_counts[ip] += 1; self.detected_ip_last_seen[ip] = item.get("time", "")
        if item.get("text_preview"):
            self.plaintext_rows.append(item); self.plaintext_rows = self.plaintext_rows[-MAX_PLAINTEXT_ROWS:]

    def refresh_flow_tree(self):
        for tree in self.flow_trees:
            for item in tree.get_children(): tree.delete(item)
            for key, count in self.flow_counts.most_common(500):
                pkt = self.flow_last.get(key, {})
                tree.insert("", "end", values=(count, pkt.get("src",""), pkt.get("dst",""), pkt.get("sport",""), pkt.get("dport",""), pkt.get("proto",""), pkt.get("time",""), pkt.get("info","")))

    def refresh_ip_tree(self):
        for tree in self.ip_trees:
            for item in tree.get_children(): tree.delete(item)
            for ip, count in self.detected_ip_counts.most_common(500):
                ip_type = "local/private" if is_private_or_local_host(ip) else "public"
                tree.insert("", "end", values=(ip, count, self.detected_ip_last_seen.get(ip, ""), ip_type))

    def refresh_plaintext_tree(self):
        if not hasattr(self, "plaintext_tree"): return
        needle = self.plaintext_filter_var.get().strip().lower()
        for item in self.plaintext_tree.get_children(): self.plaintext_tree.delete(item)
        for pkt in self.plaintext_rows[-MAX_PLAINTEXT_ROWS:]:
            preview = pkt.get("text_preview", "")
            if needle and needle not in preview.lower(): continue
            ports = f"{pkt.get('sport','')} → {pkt.get('dport','')}" if pkt.get("sport") or pkt.get("dport") else ""
            self.plaintext_tree.insert("", "end", values=(pkt.get("time",""), pkt.get("src",""), pkt.get("dst",""), pkt.get("proto",""), ports, preview))

    def clear_plaintext_filter(self): self.plaintext_filter_var.set(""); self.refresh_plaintext_tree()

    def selected_ip_from_tree(self, tree) -> Optional[str]:
        sel = tree.selection()
        if not sel: return None
        values = tree.item(sel[0], "values")
        return str(values[0]) if values else None

    def selected_ip(self) -> Optional[str]:
        for tree in self.device_trees:
            ip = self.selected_ip_from_tree(tree)
            if ip: return ip
        return None

    def validate_cidr(self) -> str:
        cidr = self.cidr_var.get().strip()
        ipaddress.ip_network(cidr, strict=False)
        return cidr

    def discover_devices(self):
        def worker():
            try:
                self.status_var.set("Discovering..."); nmap = require_nmap(); cidr = self.validate_cidr(); self.scan_q.put(f"[discover] Starting local discovery: {cidr}")
                found = parse_nmap_hosts(run_command([nmap, "-sn", "-oX", "-", cidr], timeout=180)); self.devices.update(found)
                self.scan_q.put(f"[discover] Found {len(found)} device(s)."); self.after(0, self.refresh_device_tree); self.status_var.set("Ready")
            except Exception as exc:
                self.scan_q.put(f"[discover:error] {exc}"); self.status_var.set("Error"); self.after(0, lambda: messagebox.showerror(APP_NAME, str(exc)))
        threading.Thread(target=worker, daemon=True).start()

    def scan_selected(self):
        ip = self.selected_ip()
        if not ip: messagebox.showinfo(APP_NAME, "Select a device first."); return
        self.scan_hosts([ip])

    def scan_all_found(self):
        if not self.devices: messagebox.showinfo(APP_NAME, "Run discovery first."); return
        self.scan_hosts(sorted(self.devices.keys(), key=lambda value: tuple(int(part) for part in value.split("."))))

    def scan_hosts(self, hosts: List[str]):
        def worker():
            try:
                self.status_var.set("Scanning..."); nmap = require_nmap(); ports = self.ports_var.get().strip() or DEFAULT_PORTS; service_scan = self.scan_services_var.get()
                for host in hosts:
                    self.scan_q.put(f"[scan] {host} ports={ports} service_scan={service_scan}")
                    args = [nmap, "-oX", "-", "-p", ports] + (["-sV"] + LOW_IMPACT_NMAP_ARGS if service_scan else ["-sT", "-T2", "--max-retries", "2"]) + [host]
                    parsed = parse_nmap_hosts(run_command(args, timeout=180))
                    if host in parsed:
                        existing = self.devices.get(host, Device(ip=host)); updated = parsed[host]
                        existing.hostname = updated.hostname or existing.hostname; existing.mac = updated.mac or existing.mac; existing.vendor = updated.vendor or existing.vendor; existing.status = updated.status or existing.status; existing.services = updated.services; self.devices[host] = existing
                        self.scan_q.put(f"[scan] {host}: {len([svc for svc in existing.services if svc.state == 'open'])} open service(s).")
                    else: self.scan_q.put(f"[scan] {host}: no parsed result.")
                    self.after(0, self.refresh_device_tree); self.after(0, self.refresh_all_service_trees)
                self.status_var.set("Ready")
            except Exception as exc:
                self.scan_q.put(f"[scan:error] {exc}"); self.status_var.set("Error"); self.after(0, lambda: messagebox.showerror(APP_NAME, str(exc)))
        threading.Thread(target=worker, daemon=True).start()

    def refresh_device_tree(self):
        def ip_key(ip):
            try: return tuple(int(part) for part in ip.split("."))
            except Exception: return (999,999,999,999)
        for tree in self.device_trees:
            for item in tree.get_children(): tree.delete(item)
            for ip, dev in sorted(self.devices.items(), key=lambda pair: ip_key(pair[0])):
                open_ports = ",".join(str(svc.port) for svc in dev.services if svc.state == "open")
                tree.insert("", "end", values=(dev.ip, dev.hostname, dev.mac, dev.vendor, dev.status, open_ports))

    def refresh_service_tree_from(self, device_tree):
        ip = self.selected_ip_from_tree(device_tree)
        for tree in self.service_trees:
            for item in tree.get_children(): tree.delete(item)
            if not ip or ip not in self.devices: continue
            for svc in sorted(self.devices[ip].services, key=lambda s: (s.port, s.protocol)):
                tree.insert("", "end", values=(svc.port, svc.protocol, svc.state, svc.name, svc.summary))

    def refresh_all_service_trees(self):
        ip = self.selected_ip()
        for tree in self.service_trees:
            for item in tree.get_children(): tree.delete(item)
            if ip and ip in self.devices:
                for svc in sorted(self.devices[ip].services, key=lambda s: (s.port, s.protocol)):
                    tree.insert("", "end", values=(svc.port, svc.protocol, svc.state, svc.name, svc.summary))

    def crawl_selected_http(self):
        ip = self.selected_ip()
        if not ip: messagebox.showinfo(APP_NAME, "Select a device first."); return
        dev = self.devices.get(ip); ports = []
        if dev:
            ports = [svc.port for svc in dev.services if svc.state == "open" and svc.port in {80,443,8000,8080,8443,9000,5000}]
        port = ports[0] if ports else 80; scheme = "https" if port in {443,8443} else "http"; url = f"{scheme}://{ip}/" if port in {80,443} else f"{scheme}://{ip}:{port}/"
        self.crawl_url_var.set(url); self.notebook.select(self.crawl_tab); self.fetch_one_page()

    def fetch_one_page(self):
        url = self.crawl_url_var.get().strip(); allow_public = self.allow_public_var.get()
        def worker():
            try: self.status_var.set("Fetching..."); self.crawl_q.put(f"[fetch] {url}"); self._print_fetch_result(fetch_inert_html(url, allow_public_hosts=allow_public)); self.status_var.set("Ready")
            except Exception as exc: self.crawl_q.put(f"[fetch:error] {exc}"); self.status_var.set("Error")
        threading.Thread(target=worker, daemon=True).start()

    def safe_crawl(self):
        start_url = self.crawl_url_var.get().strip(); allow_public = self.allow_public_var.get()
        def worker():
            try:
                self.status_var.set("Crawling..."); start = normalize_url(start_url); seen: Set[str] = set(); urls = [start]
                self.crawl_q.put(f"[crawl] Starting safe same-origin crawl: {start}"); self.crawl_q.put("[crawl] JS/assets/iframes/plugins are not executed or fetched.")
                while urls and len(seen) < MAX_CRAWL_PAGES:
                    url = urls.pop(0)
                    if url in seen: continue
                    seen.add(url)
                    try:
                        result = fetch_inert_html(url, allow_public_hosts=allow_public); self._print_fetch_result(result)
                        for link in result.links:
                            if link not in seen and same_origin(start, link): urls.append(link)
                    except Exception as page_exc: self.crawl_q.put(f"[crawl:page-error] {url}: {page_exc}")
                self.crawl_q.put(f"[crawl] Done. Visited {len(seen)} page(s)."); self.status_var.set("Ready")
            except Exception as exc: self.crawl_q.put(f"[crawl:error] {exc}"); self.status_var.set("Error")
        threading.Thread(target=worker, daemon=True).start()

    def _print_fetch_result(self, result: FetchResult):
        for line in ["─"*88, f"URL:        {result.url}", f"Final URL:  {result.final_url}", f"Status:     {result.status}", f"Type:       {result.content_type}", f"Bytes:      {result.bytes_read}", f"Title:      {result.title or '(none)'}"]: self.crawl_q.put(line)
        for warning in result.warnings: self.crawl_q.put(f"Warning:    {warning}")
        if result.links:
            self.crawl_q.put("Links:")
            for link in result.links[:MAX_LINKS_PER_PAGE]: self.crawl_q.put(f"  - {link}")
        else: self.crawl_q.put("Links:      (none found or not HTML)")

    def start_capture(self):
        try:
            limit_raw = self.packet_limit_var.get().strip(); limit = int(limit_raw) if limit_raw else 0
            self.capture.start(iface=self.iface_var.get(), bpf_filter=self.bpf_var.get(), limit=limit, show_payload_hex=self.payload_hex_var.get(), plaintext_only=self.plaintext_capture_only_var.get())
            self.status_var.set("Capturing...")
        except Exception as exc: messagebox.showerror(APP_NAME, str(exc)); self.status_var.set("Error")

    def stop_capture(self): self.capture.stop(); self.packet_q.put({"kind":"status","message":"[capture] Stop requested."}); self.status_var.set("Ready")

    def clear_packets(self):
        self.packet_rows.clear(); self.flow_counts.clear(); self.flow_last.clear(); self.detected_ip_counts.clear(); self.detected_ip_last_seen.clear(); self.plaintext_rows.clear()
        for tree_list in [getattr(self, "flow_trees", []), getattr(self, "ip_trees", [])]:
            for tree in tree_list:
                for item in tree.get_children(): tree.delete(item)
        for name in ["packet_tree", "plaintext_tree"]:
            if hasattr(self, name):
                tree = getattr(self, name)
                for item in tree.get_children(): tree.delete(item)
        if hasattr(self, "packet_status_log"): self.packet_status_log.delete("1.0", "end")

    def export_packets_csv(self):
        if not self.packet_rows: messagebox.showinfo(APP_NAME, "No packets to export."); return
        path = filedialog.asksaveasfilename(title="Export packet table", defaultextension=".csv", filetypes=[("CSV files", "*.csv"), ("All files", "*.*")])
        if not path: return
        try:
            with open(path, "w", newline="", encoding="utf-8") as f:
                writer = csv.DictWriter(f, fieldnames=["time","src","dst","sport","dport","proto","length","info","text_preview","payload_hex"]); writer.writeheader()
                for row in self.packet_rows: writer.writerow({k: row.get(k, "") for k in writer.fieldnames})
            messagebox.showinfo(APP_NAME, f"Exported packet table:\n{path}")
        except Exception as exc: messagebox.showerror(APP_NAME, str(exc))


if __name__ == "__main__":
    app = NetworkWorkbench()
    app.mainloop()
