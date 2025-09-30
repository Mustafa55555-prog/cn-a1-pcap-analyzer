#!/usr/bin/env python3
# ---------------------------------------------------------------
# Computer Networks — Assignment 1 (Group Submission)
#
# Students:
#   1) Mustafa Shahid         — Qalam ID: 500889 — Class/Section: CS-14B
#   2) Muhammad Bilal Atif    — Qalam ID: 501863 — Class/Section: CS-14B
#
# Program goals
#   1) Read a .pcap file captured in Wireshark.
#   2) Print UNIQUE destination ports observed.
#   3) Print a frequency table of destination ports.
#   4) Print Top-N destination IP:port pairs by count.
#
# Implementation
#   • Python + Scapy (rdpcap) for packet parsing.
#   • Clean, well-spaced console output suitable for a lab report.
#   • Graceful error handling for missing Scapy or file path issues.
# ---------------------------------------------------------------

from __future__ import annotations

import argparse
import csv
import ipaddress
import json
import socket
from collections import Counter
from typing import Iterable, List, Tuple

try:
    # Install once if needed:  pip install scapy
    from scapy.all import rdpcap  # type: ignore
    from scapy.layers.inet import IP, TCP, UDP  # type: ignore
except Exception:
    rdpcap = None  # type: ignore
    IP = TCP = UDP = None  # type: ignore


# --------------------------- Helpers ---------------------------
def try_service_name(port: int) -> str:
    """Return a friendly service label for a port when known (e.g., 443 → https)."""
    try:
        name = socket.getservbyport(port, "tcp")
    except Exception:
        name = ""
    if not name:
        try:
            name = socket.getservbyport(port, "udp")
        except Exception:
            name = ""
    return name


def ip_in_any_cidr(ip_str: str, cidrs: Iterable[str]) -> bool:
    """True if ip_str is inside ANY network in `cidrs`. If empty → accept all."""
    if not cidrs:
        return True
    ip = ipaddress.ip_address(ip_str)
    for c in cidrs:
        try:
            if ip in ipaddress.ip_network(c, strict=False):
                return True
        except ValueError:
            # Ignore malformed entries and continue.
            continue
    return False


# --------------------------- Core Logic ---------------------------
def analyze_packets(packets, protocol: str, cidrs: List[str]):
    """Collect destination ports and destination (IP, port) pairs.

    Args:
        packets: scapy PacketList
        protocol: one of {"tcp", "udp", "all"}
        cidrs: list of destination network filters (e.g., ["10.0.0.0/8"]) 

    Returns:
        unique_ports: sorted list of unique destination ports
        port_counts: Counter of destination ports
        ip_port_counts: Counter of (destination_ip, destination_port) pairs
    """
    ports: List[int] = []
    ip_ports: List[Tuple[str, int]] = []

    for pkt in packets:
        if IP is None:
            break  # scapy not available
        if not pkt.haslayer(IP):
            continue
        dst_ip = pkt[IP].dst

        if (protocol in ("tcp", "all")) and pkt.haslayer(TCP):
            dport = int(pkt[TCP].dport)
            if ip_in_any_cidr(dst_ip, cidrs):
                ports.append(dport)
                ip_ports.append((dst_ip, dport))

        if (protocol in ("udp", "all")) and pkt.haslayer(UDP):
            dport = int(pkt[UDP].dport)
            if ip_in_any_cidr(dst_ip, cidrs):
                ports.append(dport)
                ip_ports.append((dst_ip, dport))

    unique_ports = sorted(set(ports))
    port_counts = Counter(ports)
    ip_port_counts = Counter(ip_ports)
    return unique_ports, port_counts, ip_port_counts


# --------------------------- Formatting ---------------------------
def format_unique_ports(ports: List[int]) -> str:
    if not ports:
        return "=== Unique Destination Ports ===\n(none)"
    return "=== Unique Destination Ports ===\n" + ", ".join(map(str, ports))


def format_port_frequencies(counter: Counter, proto_hint: str, top_n: int) -> str:
    items = counter.most_common(top_n)
    if not items:
        return "(no packets found)"
    lines = [f"=== Port Frequencies ({proto_hint}) ==="]
    for port, count in items:
        svc = try_service_name(int(port))
        svc_str = f"  ({svc})" if svc else ""
        lines.append(f"Port {port:>5} -> {count:>6} packets{svc_str}")
    return "\n".join(lines)


def format_top_ip_ports(counter: Counter, top_n: int) -> str:
    items = counter.most_common(top_n)
    if not items:
        return "(no packets found)"
    lines = [f"=== Top {top_n} Destination IPs + Ports ==="]
    for (ip, port), count in items:
        lines.append(f"{ip}:{port} -> {count} packets")
    return "\n".join(lines)


def export_results(prefix: str, unique_ports, port_counts, ip_port_counts) -> None:
    """Write a text summary, two CSV files, and a JSON file using `prefix`."""
    # Text summary
    with open(f"{prefix}_summary.txt", "w", encoding="utf-8") as f:
        f.write(format_unique_ports(unique_ports) + "\n\n")
        f.write(format_port_frequencies(port_counts, "tcp+udp/tcp/udp (as run)", 999999) + "\n\n")
        f.write(format_top_ip_ports(ip_port_counts, 999999) + "\n")

    # CSV: port frequencies
    with open(f"{prefix}_port_frequencies.csv", "w", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(["port", "count", "service"])
        for port, count in port_counts.most_common():
            svc = try_service_name(int(port))
            writer.writerow([port, count, svc])

    # CSV: top IP:port
    with open(f"{prefix}_top_ip_ports.csv", "w", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(["destination_ip", "port", "count"])
        for (ip, port), count in ip_port_counts.most_common():
            writer.writerow([ip, port, count])

    # JSON (for programmatic checking)
    obj = {
        "unique_ports": unique_ports,
        "port_frequencies": dict(port_counts.most_common()),
        "top_ip_ports": [
            {"ip": ip, "port": port, "count": cnt}
            for (ip, port), cnt in ip_port_counts.most_common()
        ],
    }
    with open(f"{prefix}.json", "w", encoding="utf-8") as f:
        json.dump(obj, f, indent=2)


# --------------------------- Main ---------------------------
def main():
    parser = argparse.ArgumentParser(
        description=(
            "PCAP Analyzer — CN Assignment 1 (Group: Mustafa Shahid 500889, "
            "Muhammad Bilal Atif 501863; CS-14B)"
        )
    )
    parser.add_argument("-i", "--input", default="tests/Myowntest.pcap", help="Path to .pcap file")
    parser.add_argument("-n", "--top", type=int, default=20, help="Top-N rows for frequency tables (default: 20)")
    parser.add_argument("--protocol", choices=["tcp", "udp", "all"], default="all", help="Filter by protocol")
    parser.add_argument("--cidr", action="append", default=[], help="Destination CIDR filter; can be repeated")
    parser.add_argument("--save", metavar="PREFIX", help="Save TXT/CSV/JSON with this prefix")
    args = parser.parse_args()

    if rdpcap is None:
        print("Scapy is not installed. Please run:  pip install scapy")
        return

    try:
        packets = rdpcap(args.input)
    except FileNotFoundError:
        print(f"PCAP file not found: {args.input}")
        return
    except Exception as e:
        print(f"Error reading PCAP: {e}")
        return

    unique_ports, port_counts, ip_port_counts = analyze_packets(
        packets, args.protocol, args.cidr
    )

    # Console report
    pieces = [
        format_unique_ports(unique_ports),
        "",
        format_port_frequencies(port_counts, "tcp+udp" if args.protocol == "all" else args.protocol, args.top),
        "",
        format_top_ip_ports(ip_port_counts, args.top),
    ]
    print("\n".join(pieces))

    if args.save:
        export_results(args.save, unique_ports, port_counts, ip_port_counts)


if __name__ == "__main__":
    main()
