import sys
import time
import argparse
import textwrap
import struct
from datetime import datetime
from collections import defaultdict

try:
    import colorama
    colorama.init(autoreset=True)
    _COLOUR = True
except ImportError:
    _COLOUR = False

class C:
    RESET   = "\033[0m"   if _COLOUR else ""
    BOLD    = "\033[1m"   if _COLOUR else ""
    DIM     = "\033[2m"   if _COLOUR else ""
    RED     = "\033[91m"  if _COLOUR else ""
    GREEN   = "\033[92m"  if _COLOUR else ""
    YELLOW  = "\033[93m"  if _COLOUR else ""
    BLUE    = "\033[94m"  if _COLOUR else ""
    MAGENTA = "\033[95m"  if _COLOUR else ""
    CYAN    = "\033[96m"  if _COLOUR else ""
    WHITE   = "\033[97m"  if _COLOUR else ""


IP_PROTO = {
    1:   ("ICMP",  C.MAGENTA),
    6:   ("TCP",   C.GREEN),
    17:  ("UDP",   C.CYAN),
    41:  ("IPv6",  C.BLUE),
    47:  ("GRE",   C.YELLOW),
    89:  ("OSPF",  C.RED),
    132: ("SCTP",  C.YELLOW),
}

WELL_KNOWN_PORTS = {
    20: "FTP-data", 21: "FTP",   22: "SSH",    23: "Telnet",
    25: "SMTP",    53: "DNS",   67: "DHCP-s", 68: "DHCP-c",
    80: "HTTP",   110: "POP3", 143: "IMAP",  161: "SNMP",
    443:"HTTPS",  465:"SMTPS", 587:"SMTP",   993:"IMAPS",
    995:"POP3S", 3306:"MySQL",3389:"RDP",   5432:"PgSQL",
    6379:"Redis",8080:"HTTP-alt",8443:"HTTPS-alt",27017:"Mongo",
}

ICMP_TYPES = {
    0: "Echo Reply",       3: "Dest Unreachable",
    5: "Redirect",         8: "Echo Request",
    11:"Time Exceeded",   12: "Parameter Problem",
}


class Stats:
    def __init__(self):
        self.total        = 0
        self.by_proto     = defaultdict(int)
        self.by_src_ip    = defaultdict(int)
        self.by_dst_ip    = defaultdict(int)
        self.by_port      = defaultdict(int)
        self.bytes_total  = 0
        self.start_time   = time.time()

    def record(self, proto, src, dst, port, size):
        self.total += 1
        self.bytes_total += size
        self.by_proto[proto] += 1
        self.by_src_ip[src]  += 1
        self.by_dst_ip[dst]  += 1
        if port:
            self.by_port[port] += 1

    def summary(self):
        elapsed = max(time.time() - self.start_time, 0.001)
        w = 62
        lines = [
            f"\n{C.BOLD}{C.WHITE}{'═'*w}{C.RESET}",
            f"{C.BOLD}{C.CYAN}  📊  CAPTURE SUMMARY{C.RESET}",
            f"{C.BOLD}{C.WHITE}{'═'*w}{C.RESET}",
            f"  {'Duration':<24} {elapsed:.1f}s",
            f"  {'Total packets':<24} {self.total:,}",
            f"  {'Total bytes':<24} {fmt_bytes(self.bytes_total)}",
            f"  {'Avg packets/sec':<24} {self.total/elapsed:.1f}",
            f"\n  {C.BOLD}Protocol breakdown:{C.RESET}",
        ]
        for p, n in sorted(self.by_proto.items(), key=lambda x: -x[1]):
            bar = "█" * min(20, int(20 * n / max(self.total, 1)))
            pct = 100 * n / max(self.total, 1)
            lines.append(f"    {p:<8} {bar:<20} {n:>5}  ({pct:.1f}%)")
        lines.append(f"\n  {C.BOLD}Top source IPs:{C.RESET}")
        for ip, n in sorted(self.by_src_ip.items(), key=lambda x: -x[1])[:5]:
            lines.append(f"    {ip:<22} {n:>6} pkts")
        lines.append(f"\n  {C.BOLD}Top ports:{C.RESET}")
        for port, n in sorted(self.by_port.items(), key=lambda x: -x[1])[:5]:
            svc = WELL_KNOWN_PORTS.get(port, "?")
            lines.append(f"    {port:<6} ({svc:<12}) {n:>6} pkts")
        lines.append(f"{C.BOLD}{C.WHITE}{'═'*w}{C.RESET}")
        return "\n".join(lines)


def fmt_bytes(n):
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024:
            return f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} TB"

def fmt_port(port):
    svc = WELL_KNOWN_PORTS.get(port, "")
    return f"{port}" + (f"/{svc}" if svc else "")

def timestamp():
    return datetime.now().strftime("%H:%M:%S.%f")[:-3]

def hex_dump(data, max_bytes=64):
    data = bytes(data[:max_bytes])
    lines = []
    for i in range(0, len(data), 16):
        chunk = data[i:i+16]
        hex_part = " ".join(f"{b:02x}" for b in chunk)
        asc_part = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        lines.append(f"    {i:04x}  {hex_part:<47}  {asc_part}")
    return "\n".join(lines)

def safe_decode(data, max_chars=80):
    try:
        text = bytes(data).decode("utf-8", errors="strict")
        text = text.replace("\r","").replace("\n","↵ ")
        return textwrap.shorten(text, width=max_chars, placeholder="…")
    except Exception:
        return bytes(data[:32]).hex(" ")


def extract_dns_name(payload):
    try:
        payload = bytes(payload)
        if len(payload) < 12:
            return None
        pos, labels = 12, []
        while pos < len(payload):
            length = payload[pos]
            if length == 0:
                break
            pos += 1
            labels.append(payload[pos:pos+length].decode(errors="replace"))
            pos += length
        return ".".join(labels) if labels else None
    except Exception:
        return None


def format_packet(num, src_ip, dst_ip, ttl, proto_name, color,
                  transport, size, verbose=False):
    ts = timestamp()
    line = (
        f"{C.DIM}[{ts}]{C.RESET} "
        f"{C.BOLD}#{num:<5}{C.RESET}"
        f"{color}{C.BOLD}{proto_name:<6}{C.RESET} "
        f"{C.WHITE}{src_ip:<17}{C.RESET}"
        f"{C.DIM}→{C.RESET} "
        f"{C.WHITE}{dst_ip:<17}{C.RESET}"
        f"{C.DIM}TTL={ttl:<3} {fmt_bytes(size)}{C.RESET}"
    )
    details = []

    if proto_name in ("TCP", "UDP") and transport:
        sp = fmt_port(transport["src_port"])
        dp = fmt_port(transport["dst_port"])
        port_line = (
            f"  {C.DIM}Ports :{C.RESET}  "
            f"{color}{sp}{C.RESET} → {color}{dp}{C.RESET}"
        )
        if proto_name == "TCP" and transport.get("flags"):
            flags_str = " ".join(
                f"{C.YELLOW}{f}{C.RESET}" for f in transport["flags"]
            )
            port_line += f"   [{flags_str}]"
            if verbose:
                port_line += (
                    f"   {C.DIM}SEQ={transport['seq']}"
                    f"  ACK={transport['ack']}{C.RESET}"
                )
        details.append(port_line)

        payload = bytes(transport.get("payload", b""))

        if transport.get("dst_port") == 53 or transport.get("src_port") == 53:
            name = extract_dns_name(payload)
            if name:
                details.append(
                    f"  {C.DIM}DNS   :{C.RESET}  {C.CYAN}{name}{C.RESET}"
                )
        elif transport.get("dst_port") in (80, 8080):
            if payload:
                try:
                    first = payload.split(b"\r\n")[0].decode(errors="replace")
                    details.append(
                        f"  {C.DIM}HTTP  :{C.RESET}  {C.GREEN}{first[:80]}{C.RESET}"
                    )
                except Exception:
                    pass
        elif transport.get("src_port") in (80, 8080):
            if payload:
                try:
                    first = payload.split(b"\r\n")[0].decode(errors="replace")
                    details.append(
                        f"  {C.DIM}HTTP  :{C.RESET}  {C.GREEN}{first[:80]}{C.RESET}"
                    )
                except Exception:
                    pass

        if payload and verbose:
            details.append(
                f"  {C.DIM}Payload ({len(payload)} bytes):{C.RESET}"
            )
            details.append(hex_dump(payload, max_bytes=48))

    elif proto_name == "ICMP" and transport:
        details.append(
            f"  {C.DIM}ICMP  :{C.RESET}  "
            f"{color}{transport['type_name']}{C.RESET}"
            f"  code={transport['code']}"
        )

    result = line
    if details:
        result += "\n" + "\n".join(details)
    return result


def list_interfaces():
    try:
        from scapy.all import get_if_list, conf
        print(f"\n{C.BOLD}{C.CYAN}Available interfaces:{C.RESET}")
        ifaces = get_if_list()
        for i, iface in enumerate(ifaces):
            marker = " ◀ (default)" if iface == conf.iface else ""
            print(f"  [{i}] {C.WHITE}{iface}{C.RESET}{C.DIM}{marker}{C.RESET}")
        print()
    except ImportError:
        print(f"{C.RED}Scapy not installed.{C.RESET}  Run:  pip install scapy")


def capture_scapy(interface, count, bpf_filter, verbose, stats):
    try:
        from scapy.all import sniff, IP, IPv6, TCP, UDP, ICMP, DNS
    except ImportError:
        print(f"""
{C.RED}✖  Scapy is not installed.{C.RESET}

Install it by running this in CMD / PowerShell (as Administrator):

    {C.YELLOW}pip install scapy{C.RESET}

Then re-run the script.  Use {C.YELLOW}--demo{C.RESET} to try without installing anything.
""")
        sys.exit(1)

    print(f"\n{C.BOLD}{C.CYAN}  🔍  Live Capture  (Scapy / Npcap){C.RESET}")
    if interface:
        print(f"  Interface : {C.YELLOW}{interface}{C.RESET}")
    else:
        print(f"  Interface : {C.YELLOW}auto (default){C.RESET}")
    print(f"  Filter    : {C.YELLOW}{bpf_filter or 'none (all traffic)'}{C.RESET}")
    print(f"  Limit     : {C.YELLOW}{count if count else '∞'} packets{C.RESET}")
    print(f"  Press {C.RED}Ctrl+C{C.RESET} to stop.\n")
    print("─" * 66)

    pkt_num = [0]

    def handle(pkt):
        if not pkt.haslayer(IP):
            return

        pkt_num[0] += 1
        n   = pkt_num[0]
        ip  = pkt[IP]
        src_ip, dst_ip, ttl = ip.src, ip.dst, ip.ttl
        size = len(pkt)
        transport  = None
        proto_name = "OTHER"
        color      = C.WHITE

        if pkt.haslayer(TCP):
            t = pkt[TCP]
            flag_bits = int(t.flags)
            flags = [name for bit, name in [
                (0x01,"FIN"),(0x02,"SYN"),(0x04,"RST"),
                (0x08,"PSH"),(0x10,"ACK"),(0x20,"URG"),
            ] if flag_bits & bit]
            transport = {
                "src_port": t.sport, "dst_port": t.dport,
                "flags": flags, "seq": t.seq, "ack": t.ack,
                "payload": bytes(t.payload),
            }
            proto_name, color = "TCP", C.GREEN

        elif pkt.haslayer(UDP):
            u = pkt[UDP]
            if pkt.haslayer(DNS):
                try:
                    dns = pkt[DNS]
                    qname = ""
                    if dns.qd:
                        raw_name = dns.qd.qname
                        qname = (raw_name.decode(errors="replace")
                                 if isinstance(raw_name, bytes)
                                 else str(raw_name)).rstrip(".")
                    ts = timestamp()
                    print(
                        f"{C.DIM}[{ts}]{C.RESET} "
                        f"{C.BOLD}#{n:<5}{C.RESET}"
                        f"{C.CYAN}{C.BOLD}DNS   {C.RESET}"
                        f"{C.WHITE}{src_ip:<17}{C.RESET}"
                        f"{C.DIM}→{C.RESET} "
                        f"{C.WHITE}{dst_ip:<17}{C.RESET}"
                        f"{C.DIM}TTL={ttl:<3} {fmt_bytes(size)}{C.RESET}\n"
                        f"  {C.DIM}Query :{C.RESET}  {C.CYAN}{qname}{C.RESET}"
                    )
                    stats.record("DNS", src_ip, dst_ip, 53, size)
                    return
                except Exception:
                    pass
            transport = {
                "src_port": u.sport, "dst_port": u.dport,
                "length": u.len, "payload": bytes(u.payload),
            }
            proto_name, color = "UDP", C.CYAN

        elif pkt.haslayer(ICMP):
            ic = pkt[ICMP]
            transport = {
                "type": ic.type, "code": ic.code,
                "type_name": ICMP_TYPES.get(ic.type, f"Type-{ic.type}"),
                "payload": b"",
            }
            proto_name, color = "ICMP", C.MAGENTA

        else:
            proto_name = IP_PROTO.get(ip.proto, (f"PROTO-{ip.proto}", C.WHITE))[0]
            color      = IP_PROTO.get(ip.proto, ("", C.WHITE))[1]

        top_port = None
        if transport:
            top_port = transport.get("dst_port") or transport.get("src_port")
        stats.record(proto_name, src_ip, dst_ip, top_port, size)

        print(format_packet(n, src_ip, dst_ip, ttl,
                            proto_name, color, transport, size, verbose))

    try:
        kwargs = dict(prn=handle, store=False)
        if count:
            kwargs["count"] = count
        if bpf_filter:
            kwargs["filter"] = bpf_filter
        if interface:
            kwargs["iface"] = interface
        sniff(**kwargs)

    except PermissionError:
        _print_admin_error()
    except OSError as e:
        if "Npcap" in str(e) or "winpcap" in str(e).lower() or "No such device" in str(e):
            _print_npcap_error()
        else:
            print(f"{C.RED}Error: {e}{C.RESET}")
    except Exception as e:
        msg = str(e).lower()
        if "npcap" in msg or "winpcap" in msg or "no such device" in msg:
            _print_npcap_error()
        elif "permission" in msg or "access" in msg:
            _print_admin_error()
        else:
            print(f"{C.RED}Unexpected error: {e}{C.RESET}")
    except KeyboardInterrupt:
        pass


def _print_admin_error():
    print(f"""
{C.RED}✖  Permission denied — Administrator rights required.{C.RESET}

On Windows, right-click CMD or PowerShell → "Run as Administrator",
then run the script again.
""")

def _print_npcap_error():
    print(f"""
{C.RED}✖  Npcap not found.{C.RESET}

Scapy on Windows needs Npcap to capture packets.

  1. Download from  {C.YELLOW}https://npcap.com/#download{C.RESET}
  2. Install it (keep default options, tick "WinPcap compatibility mode")
  3. Reboot, then run this script again as Administrator.
""")


DEMO_PACKETS = [
    dict(src="192.168.1.10", dst="8.8.8.8",      ttl=64,  proto="UDP",  color=C.CYAN,
         size=70,  transport=dict(src_port=52341, dst_port=53, length=28,
             payload=b"\x00\x01\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00"
                     b"\x06google\x03com\x00\x00\x01\x00\x01")),
    dict(src="192.168.1.10", dst="142.250.80.46", ttl=64,  proto="TCP",  color=C.GREEN,
         size=60,  transport=dict(src_port=56780, dst_port=443, flags=["SYN"],
             seq=1234567890, ack=0, payload=b"")),
    dict(src="142.250.80.46",dst="192.168.1.10",  ttl=55,  proto="TCP",  color=C.GREEN,
         size=60,  transport=dict(src_port=443, dst_port=56780, flags=["SYN","ACK"],
             seq=987654321,  ack=1234567891, payload=b"")),
    dict(src="192.168.1.10", dst="93.184.216.34", ttl=64,  proto="TCP",  color=C.GREEN,
         size=98,  transport=dict(src_port=44120, dst_port=80, flags=["PSH","ACK"],
             seq=111111111, ack=222222222,
             payload=b"GET / HTTP/1.1\r\nHost: example.com\r\nAccept: */*\r\n\r\n")),
    dict(src="10.0.0.1",     dst="192.168.1.10",  ttl=128, proto="ICMP", color=C.MAGENTA,
         size=74,  transport=dict(type=8, code=0, type_name="Echo Request", payload=b"")),
    dict(src="192.168.1.10", dst="10.0.0.1",      ttl=64,  proto="ICMP", color=C.MAGENTA,
         size=74,  transport=dict(type=0, code=0, type_name="Echo Reply",  payload=b"")),
    dict(src="192.168.1.10", dst="239.255.255.250",ttl=4,  proto="UDP",  color=C.CYAN,
         size=228, transport=dict(src_port=1900, dst_port=1900, length=200,
             payload=b"M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\n")),
    dict(src="93.184.216.34",dst="192.168.1.10",  ttl=54,  proto="TCP",  color=C.GREEN,
         size=512, transport=dict(src_port=80, dst_port=44120, flags=["PSH","ACK"],
             seq=333333333, ack=444444444,
             payload=b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<html>")),
    dict(src="192.168.1.20", dst="192.168.1.255", ttl=1,   proto="UDP",  color=C.CYAN,
         size=78,  transport=dict(src_port=137, dst_port=137, length=50,
             payload=b"\x00\x01" + b"\x00"*10)),
    dict(src="172.16.0.5",   dst="172.16.0.1",    ttl=64,  proto="TCP",  color=C.GREEN,
         size=92,  transport=dict(src_port=22, dst_port=54321, flags=["ACK"],
             seq=555555555, ack=666666666,
             payload=bytes([0x00,0x00,0x00,0x0c,0x0a]+[0x20]*20))),
]

def run_demo(verbose):
    stats = Stats()
    print(f"\n{C.BOLD}{C.CYAN}  🎭  Demo Mode — Simulated Packets{C.RESET}")
    print(f"  (No admin rights or Npcap needed — great for learning!)\n")
    print("─" * 66)

    for i, p in enumerate(DEMO_PACKETS, 1):
        time.sleep(0.35)
        top_port = (p["transport"].get("dst_port")
                    or p["transport"].get("src_port"))
        stats.record(p["proto"], p["src"], p["dst"], top_port, p["size"])
        print(format_packet(i, p["src"], p["dst"], p["ttl"],
                            p["proto"], p["color"],
                            p["transport"], p["size"], verbose))

    print(stats.summary())


def print_banner():
    print(f"""{C.BOLD}{C.CYAN}
  ╔═══════════════════════════════════════════════════════════╗
  ║         🔬  NETWORK PACKET ANALYZER  🔬                  ║
  ║      Educational Traffic Inspector — Windows / Linux      ║
  ╚═══════════════════════════════════════════════════════════╝{C.RESET}
  Legend: {C.GREEN}■ TCP{C.RESET}  {C.CYAN}■ UDP{C.RESET}  {C.MAGENTA}■ ICMP{C.RESET}  {C.BLUE}■ IPv6{C.RESET}  {C.YELLOW}■ Other{C.RESET}
""")


def main():
    print_banner()

    ap = argparse.ArgumentParser(
        description="Educational network packet analyzer (Windows & Linux)",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=textwrap.dedent("""\
        Examples:
          python packet_analyzer.py --demo
          python packet_analyzer.py --list-interfaces
          python packet_analyzer.py --filter tcp
          python packet_analyzer.py --filter "port 80"
          python packet_analyzer.py --count 100 --verbose
          python packet_analyzer.py --interface "Wi-Fi" --filter udp
        """)
    )
    ap.add_argument("--demo",   "-d", action="store_true",
                    help="Run with simulated packets (no admin / Npcap needed)")
    ap.add_argument("--list-interfaces", "-l", action="store_true",
                    help="List available network interfaces and exit")
    ap.add_argument("--interface", "-i", default=None,
                    help='Interface to capture on (e.g. "Wi-Fi", "Ethernet")')
    ap.add_argument("--count", "-c", type=int, default=0,
                    help="Number of packets to capture (0 = unlimited)")
    ap.add_argument("--filter", "-f", default=None, dest="bpf",
                    help='BPF filter string, e.g. "tcp", "udp", "port 443"')
    ap.add_argument("--verbose", "-v", action="store_true",
                    help="Show hex dumps and sequence numbers")
    args = ap.parse_args()

    if args.list_interfaces:
        list_interfaces()
        return

    if args.demo:
        run_demo(args.verbose)
        return

    stats = Stats()
    try:
        capture_scapy(args.interface, args.count, args.bpf, args.verbose, stats)
    except KeyboardInterrupt:
        pass
    finally:
        print(stats.summary())


if __name__ == "__main__":
    main()