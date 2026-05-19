"""
WiFi Monitor - Passive Network Visibility Tool
============================================
Monitors nearby WiFi networks and connected devices on your own network.
Requires: pip install scapy rich psutil

Usage:
  python wifi_monitor.py              # Scan nearby WiFi networks
  python wifi_monitor.py --devices    # Scan devices on your current network
  python wifi_monitor.py --live       # Live packet counter (monitor mode required)

NOTE: Run with sudo/admin for full functionality.
      Only use on networks you own or have permission to monitor.
"""

import argparse
import subprocess
import socket
import struct
import time
import sys
import os
import shutil
from pathlib import Path
from datetime import datetime

# ── optional rich import for pretty output ──────────────────────────────────
try:
    from rich.console import Console
    from rich.table import Table
    from rich.live import Live
    from rich.panel import Panel
    from rich.text import Text
    from rich import box
    RICH = True
except ImportError:
    RICH = False
    print("[!] Install 'rich' for prettier output: pip install rich")

# ── optional scapy import ───────────────────────────────────────────────────
try:
    from scapy.all import (
        sniff, Dot11, Dot11Beacon, Dot11Elt, Dot11Deauth,
        Dot11ProbeReq, RadioTap, ARP, Ether, srp, conf
    )
    SCAPY = True
except ImportError:
    SCAPY = False

console = Console() if RICH else None


# ════════════════════════════════════════════════════════════════════════════
#  SECTION 1 — WiFi Network Scanner (uses system commands, no root needed)
# ════════════════════════════════════════════════════════════════════════════

def scan_wifi_networks() -> list[dict]:
    """Scan for nearby WiFi networks using OS-level commands."""
    networks = []

    if sys.platform == "win32":
        try:
            result = subprocess.run(
                ["netsh", "wlan", "show", "networks", "mode=bssid"],
                capture_output=True, text=True
            )
            lines = result.stdout.splitlines()
            net = {}
            for line in lines:
                line = line.strip()
                if line.startswith("SSID") and "BSSID" not in line:
                    if net:
                        networks.append(net)
                    net = {"ssid": line.split(":", 1)[1].strip(), "bssid": "", "signal": "", "auth": "", "channel": ""}
                elif line.startswith("BSSID"):
                    net["bssid"] = line.split(":", 1)[1].strip()
                elif line.startswith("Signal"):
                    net["signal"] = line.split(":", 1)[1].strip()
                elif line.startswith("Authentication"):
                    net["auth"] = line.split(":", 1)[1].strip()
                elif line.startswith("Channel"):
                    net["channel"] = line.split(":", 1)[1].strip()
            if net:
                networks.append(net)
        except Exception as e:
            print(f"[!] Error scanning on Windows: {e}")

    elif sys.platform == "darwin":
        try:
            airport_paths = [
                "/System/Library/PrivateFrameworks/Apple80211.framework/Versions/Current/Resources/airport",
                "/usr/sbin/airport",
                "/usr/local/bin/airport",
                "/opt/homebrew/bin/airport",
            ]
            airport = shutil.which("airport") or next(
                (path for path in airport_paths if Path(path).exists()),
                None,
            )
            if not airport:
                raise FileNotFoundError("airport utility not found")

            result = subprocess.run([airport, "-s"], capture_output=True, text=True)
            lines = result.stdout.strip().splitlines()
            for line in lines[1:]:  # skip header
                parts = line.split()
                if len(parts) >= 7:
                    networks.append({
                        "ssid": parts[0],
                        "bssid": parts[1],
                        "signal": parts[2],
                        "channel": parts[3],
                        "auth": " ".join(parts[6:]),
                        "ht": parts[4],
                        "cc": parts[5],
                    })
        except Exception as e:
            print(f"[!] Error scanning on macOS: {e}")

    else:  # Linux
        try:
            result = subprocess.run(
                ["nmcli", "-t", "-f", "SSID,BSSID,SIGNAL,CHAN,SECURITY", "dev", "wifi", "list"],
                capture_output=True, text=True
            )
            for line in result.stdout.strip().splitlines():
                parts = line.split(":")
                if len(parts) >= 5:
                    networks.append({
                        "ssid": parts[0] or "<Hidden>",
                        "bssid": ":".join(parts[1:7]),
                        "signal": parts[7] if len(parts) > 7 else parts[-2],
                        "channel": parts[-2] if len(parts) > 7 else "",
                        "auth": parts[-1],
                    })
        except FileNotFoundError:
            # fallback: iwlist
            try:
                iface = get_wifi_interface_linux()
                result = subprocess.run(
                    ["iwlist", iface, "scan"],
                    capture_output=True, text=True
                )
                net = {}
                for line in result.stdout.splitlines():
                    line = line.strip()
                    if "Cell" in line and "Address" in line:
                        if net:
                            networks.append(net)
                        net = {"ssid": "", "bssid": line.split("Address:")[-1].strip(),
                               "signal": "", "channel": "", "auth": ""}
                    elif "ESSID" in line:
                        net["ssid"] = line.split('"')[1] if '"' in line else ""
                    elif "Signal level" in line:
                        net["signal"] = line.split("Signal level=")[-1].split()[0]
                    elif "Channel:" in line:
                        net["channel"] = line.split("Channel:")[-1].strip()
                    elif "IE: IEEE 802.11i" in line or "WPA" in line:
                        net["auth"] = "WPA/WPA2"
                if net:
                    networks.append(net)
            except Exception as e:
                print(f"[!] iwlist fallback failed: {e}")

    return networks


def get_wifi_interface_linux() -> str:
    """Find the first wireless interface on Linux."""
    try:
        result = subprocess.run(["iw", "dev"], capture_output=True, text=True)
        for line in result.stdout.splitlines():
            if "Interface" in line:
                return line.strip().split()[-1]
    except Exception:
        pass
    return "wlan0"


def print_networks(networks: list[dict]):
    """Display scanned networks in a table."""
    if not networks:
        print("[!] No networks found. Try running with sudo.")
        return

    if RICH:
        table = Table(title="📡 Nearby WiFi Networks", box=box.ROUNDED, border_style="cyan")
        table.add_column("#", style="dim", width=4)
        table.add_column("SSID", style="bold white", min_width=20)
        table.add_column("BSSID", style="yellow")
        table.add_column("Signal", style="green", justify="right")
        table.add_column("Channel", justify="center")
        table.add_column("Security", style="magenta")

        for i, net in enumerate(networks, 1):
            ssid = net.get("ssid") or "<Hidden>"
            signal = net.get("signal", "?")
            auth = net.get("auth", "?")

            # colour-code security
            if "WPA3" in str(auth):
                auth_str = Text(auth, style="bright_green")
            elif "WPA2" in str(auth) or "WPA" in str(auth):
                auth_str = Text(auth, style="green")
            elif "WEP" in str(auth):
                auth_str = Text(auth, style="red")
            else:
                auth_str = Text(str(auth), style="dim")

            table.add_row(
                str(i),
                ssid,
                net.get("bssid", ""),
                str(signal),
                str(net.get("channel", "?")),
                auth_str,
            )
        console.print(table)
        console.print(f"[dim]Scanned at {datetime.now().strftime('%H:%M:%S')} — {len(networks)} network(s) found[/dim]")
    else:
        print(f"\n{'#':<4} {'SSID':<25} {'BSSID':<20} {'Signal':<8} {'Ch':<4} Security")
        print("-" * 80)
        for i, net in enumerate(networks, 1):
            print(f"{i:<4} {net.get('ssid','?'):<25} {net.get('bssid',''):<20} "
                  f"{net.get('signal',''):<8} {net.get('channel',''):<4} {net.get('auth','?')}")


# ════════════════════════════════════════════════════════════════════════════
#  SECTION 2 — Device Scanner (ARP scan on local subnet)
# ════════════════════════════════════════════════════════════════════════════

def get_local_subnet() -> str:
    """Detect the local subnet (e.g. 192.168.1.0/24)."""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        # assume /24
        parts = ip.rsplit(".", 1)
        return parts[0] + ".0/24"
    except Exception:
        return "192.168.1.0/24"


def scan_devices_arp(subnet: str) -> list[dict]:
    """ARP scan the subnet to find active devices."""
    if not SCAPY:
        print("[!] scapy is required for device scanning: pip install scapy")
        return []

    print(f"[*] ARP scanning {subnet} ...")
    try:
        conf.verb = 0
        answered, _ = srp(
            Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=subnet),
            timeout=3, retry=1
        )
        devices = []
        for sent, recv in answered:
            ip = recv.psrc
            mac = recv.hwsrc
            hostname = ""
            try:
                hostname = socket.gethostbyaddr(ip)[0]
            except Exception:
                pass
            devices.append({"ip": ip, "mac": mac, "hostname": hostname})
        return sorted(devices, key=lambda d: [int(x) for x in d["ip"].split(".")])
    except PermissionError:
        print("[!] ARP scan requires root/admin privileges.")
        return []


def print_devices(devices: list[dict], subnet: str):
    """Display scanned devices."""
    if not devices:
        print("[!] No devices found (try running with sudo).")
        return

    if RICH:
        table = Table(title=f"🖥  Devices on {subnet}", box=box.ROUNDED, border_style="green")
        table.add_column("#", style="dim", width=4)
        table.add_column("IP Address", style="bold cyan", min_width=16)
        table.add_column("MAC Address", style="yellow")
        table.add_column("Hostname", style="white")

        for i, dev in enumerate(devices, 1):
            table.add_row(str(i), dev["ip"], dev["mac"], dev.get("hostname") or "—")

        console.print(table)
        console.print(f"[dim]{len(devices)} device(s) found at {datetime.now().strftime('%H:%M:%S')}[/dim]")
    else:
        print(f"\n{'#':<4} {'IP':<18} {'MAC':<20} Hostname")
        print("-" * 65)
        for i, dev in enumerate(devices, 1):
            print(f"{i:<4} {dev['ip']:<18} {dev['mac']:<20} {dev.get('hostname','—')}")


# ════════════════════════════════════════════════════════════════════════════
#  SECTION 3 — Live Packet Counter (monitor mode, passive only)
# ════════════════════════════════════════════════════════════════════════════

packet_stats = {
    "total": 0,
    "beacon": 0,
    "probe_req": 0,
    "deauth_detected": 0,   # detection only — we never send deauths
    "data": 0,
    "other": 0,
    "ssids_seen": set(),
    "macs_seen": set(),
}


def packet_handler(pkt):
    """Classify and count each sniffed packet."""
    packet_stats["total"] += 1

    if pkt.haslayer(Dot11Beacon):
        packet_stats["beacon"] += 1
        ssid_layer = pkt.getlayer(Dot11Elt)
        if ssid_layer and ssid_layer.ID == 0:
            ssid = ssid_layer.info.decode(errors="replace")
            if ssid:
                packet_stats["ssids_seen"].add(ssid)

    elif pkt.haslayer(Dot11ProbeReq):
        packet_stats["probe_req"] += 1
        if pkt.haslayer(Dot11):
            packet_stats["macs_seen"].add(pkt[Dot11].addr2 or "")

    elif pkt.haslayer(Dot11Deauth):
        # We only DETECT deauth frames — never send them
        packet_stats["deauth_detected"] += 1

    elif pkt.haslayer(Dot11):
        fc_type = pkt[Dot11].type
        if fc_type == 2:
            packet_stats["data"] += 1
        else:
            packet_stats["other"] += 1


def build_live_table() -> Table:
    table = Table(box=box.SIMPLE_HEAVY, border_style="cyan", expand=True)
    table.add_column("Metric", style="bold white", min_width=28)
    table.add_column("Count", style="bold green", justify="right")

    table.add_row("Total Packets", str(packet_stats["total"]))
    table.add_row("Beacon Frames", str(packet_stats["beacon"]))
    table.add_row("Probe Requests", str(packet_stats["probe_req"]))
    table.add_row("Data Frames", str(packet_stats["data"]))
    table.add_row("Other 802.11 Frames", str(packet_stats["other"]))
    table.add_row(
        Text("⚠  Deauth Frames Detected", style="bold red"),
        Text(str(packet_stats["deauth_detected"]), style="bold red")
    )
    table.add_row("Unique SSIDs Seen", str(len(packet_stats["ssids_seen"])))
    table.add_row("Unique MACs (probe)", str(len(packet_stats["macs_seen"])))

    ssid_list = ", ".join(sorted(packet_stats["ssids_seen"])[:8])
    if ssid_list:
        table.add_row("[dim]SSIDs[/dim]", f"[dim]{ssid_list}[/dim]")

    return table


def live_packet_monitor(iface: str, duration: int = 0):
    """
    Passively sniff 802.11 frames and display a live stats dashboard.
    Requires the interface to be in monitor mode.

    Put interface in monitor mode first:
      Linux:  sudo ip link set <iface> down
              sudo iw dev <iface> set type monitor
              sudo ip link set <iface> up
      macOS:  Use Wireless Diagnostics > Sniffer
    """
    if not SCAPY:
        print("[!] scapy required: pip install scapy")
        return
    if not RICH:
        print("[!] rich required for live display: pip install rich")
        return

    console.print(Panel(
        f"[bold cyan]Live Packet Monitor[/bold cyan]\n"
        f"Interface: [yellow]{iface}[/yellow]  |  "
        f"Duration: [yellow]{'∞' if duration == 0 else f'{duration}s'}[/yellow]\n"
        f"[dim]Interface must be in monitor mode. Ctrl+C to stop.[/dim]",
        border_style="cyan"
    ))

    try:
        with Live(build_live_table(), refresh_per_second=2, console=console) as live:
            def update_and_handle(pkt):
                packet_handler(pkt)
                live.update(build_live_table())

            sniff(
                iface=iface,
                prn=update_and_handle,
                store=False,
                timeout=duration if duration > 0 else None
            )
    except KeyboardInterrupt:
        console.print("\n[yellow]Stopped by user.[/yellow]")
    except Exception as e:
        console.print(f"[red]Error: {e}[/red]")
        console.print("[dim]Make sure the interface is in monitor mode and you have root/admin.[/dim]")


# ════════════════════════════════════════════════════════════════════════════
#  CLI Entry Point
# ════════════════════════════════════════════════════════════════════════════

def main():
    parser = argparse.ArgumentParser(
        description="WiFi Monitor — Passive network visibility tool",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python wifi_monitor.py                     # Scan nearby WiFi networks
  python wifi_monitor.py --devices           # ARP scan your local subnet
  python wifi_monitor.py --subnet 10.0.0.0/24
  python wifi_monitor.py --live wlan0mon    # Live 802.11 packet counter
  python wifi_monitor.py --live wlan0mon --duration 60
        """
    )
    parser.add_argument("--devices", action="store_true", help="Scan devices on your local network (ARP)")
    parser.add_argument("--subnet", help="Subnet to ARP scan (default: auto-detect, e.g. 192.168.1.0/24)")
    parser.add_argument("--live", metavar="IFACE", help="Live 802.11 packet monitor on given interface (monitor mode required)")
    parser.add_argument("--duration", type=int, default=0, help="Duration in seconds for --live (0 = infinite)")

    args = parser.parse_args()

    if RICH:
        console.print(Panel(
            "[bold cyan]WiFi Monitor[/bold cyan]  [dim]v1.0 — Passive Network Visibility Tool[/dim]",
            border_style="cyan"
        ))
    else:
        print("=" * 50)
        print("  WiFi Monitor v1.0 — Passive Network Visibility")
        print("=" * 50)

    if args.live:
        live_packet_monitor(args.live, args.duration)

    elif args.devices:
        subnet = args.subnet or get_local_subnet()
        devices = scan_devices_arp(subnet)
        print_devices(devices, subnet)

    else:
        if RICH:
            console.print("[cyan]Scanning nearby WiFi networks...[/cyan]")
        else:
            print("Scanning nearby WiFi networks...")
        networks = scan_wifi_networks()
        print_networks(networks)


if __name__ == "__main__":
    main()