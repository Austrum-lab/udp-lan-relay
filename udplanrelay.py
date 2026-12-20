#!/usr/bin/env python3
"""UDP broadcast/multicast relay for L3 tunnels and other networks without shared L2."""

import argparse
import ctypes
import errno
import ipaddress
import select
import shlex
import signal
import socket
import struct
import subprocess
import sys
import time
from collections import namedtuple
from functools import lru_cache

try:
    import fcntl
except ImportError:
    fcntl = None

LINUX = sys.platform.startswith("linux")
LIMITED_BROADCAST = ipaddress.IPv4Address("255.255.255.255")
MULTICAST = ipaddress.IPv4Network("224.0.0.0/4")
GROUP_CLASSES = {"broadcast", "multicast"}
CATCH_CLASSES = {"broadcast", "multicast", "self", "any"}

# Linux ABI values that the socket module does not export on all supported versions.
ETH_P_ALL, ETH_P_IP = 0x0003, 0x0800
SO_ATTACH_FILTER = 26
SOL_PACKET, PACKET_ADD_MEMBERSHIP, PACKET_MR_ALLMULTI = 263, 1, 2
PACKET_OUTGOING = 4
SIOCGIFFLAGS, SIOCGIFADDR, SIOCGIFNETMASK, SIOCGIFMTU = 0x8913, 0x8915, 0x891B, 0x8921
IFF_UP, IFF_BROADCAST = 0x1, 0x2
IP_MORE_FRAGMENTS, IP_FRAGMENT_MASK = 0x2000, 0x3FFF

# Relayed packets carry MARK + (hops - 1) as their IP identification, which bounds relay loops.
MARK, MAX_HOPS = 0x5A52, 3

REFRESH_INTERVAL = 10
PEER_CACHE_TTL = 5
IDLE_PEER_PAUSE = 30
MAX_SWEEP = 256
MAX_FILTER_RANGES = 1000

PEER_TOOLS = {"wireguard": "wg", "amneziawg": "awg"}
NO_PEER_ERRORS = {getattr(errno, n, None) for n in ("EDESTADDRREQ", "ENOKEY")}

Packet = namedtuple("Packet", "iface src dst sport dport payload hops classes")
Endpoint = namedtuple("Endpoint", "name net")
SocketRule = namedtuple("SocketRule", "ports port_map sources hosts broadcasts")


def log(*args):
    print(time.strftime("%H:%M:%S"), *args, file=sys.stderr, flush=True)


# --- Argument parsing helpers ---

def split_list(values):
    return [x.strip() for v in values or [] for x in v.split(",") if x.strip()]


def parse_network(text):
    try:
        return ipaddress.IPv4Network(text, strict=False)
    except ValueError:
        raise SystemExit("unknown interface or bad IPv4 address: %s" % text)


def parse_ports(values):
    """Return (set of ports or None for all, {port: rewritten port})."""
    specs = split_list(values)
    if not specs:
        raise SystemExit("ports required (use -p all)")
    if "all" in specs:
        return None, {}
    ports, port_map = set(), {}
    for spec in specs:
        span, _, target = spec.partition(">")
        low, _, high = span.partition("-")
        try:
            low, high = int(low), int(high or low)
            target = int(target) if target else None
        except ValueError:
            raise SystemExit("bad port: %s" % spec)
        if not 1 <= low <= high <= 65535 or not 1 <= (target or 1) <= 65535:
            raise SystemExit("bad port: %s" % spec)
        ports.update(range(low, high + 1))
        if target:
            port_map.update(dict.fromkeys(range(low, high + 1), target))
    return ports, port_map


def port_ranges(ports):
    ranges = []
    for port in sorted(ports):
        if ranges and ranges[-1][1] == port - 1:
            ranges[-1][1] = port
        else:
            ranges.append([port, port])
    return ranges


# --- Interfaces and rules (packet backend) ---

class Iface:
    def __init__(self, idx, name):
        self.idx, self.name = idx, name
        request = struct.pack("256s", name.encode())
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            def query(code, size):
                try:
                    return fcntl.ioctl(sock, code, request)[16:16 + size]
                except OSError:
                    return bytes(size)

            flags = struct.unpack("H", query(SIOCGIFFLAGS, 2))[0]
            self.mtu = struct.unpack("i", query(SIOCGIFMTU, 4))[0] or 1500
            addr = query(SIOCGIFADDR, 8)[4:]
            mask = query(SIOCGIFNETMASK, 8)[4:]
        self.up, self.broadcast = bool(flags & IFF_UP), bool(flags & IFF_BROADCAST)
        self.addr = self.net = None
        if any(addr):
            self.addr = ipaddress.IPv4Address(addr)
            self.net = ipaddress.IPv4Network((addr, bin(int.from_bytes(mask, "big")).count("1")),
                                             strict=False)
        self.devtype = None
        try:
            with open("/sys/class/net/%s/uevent" % name) as f:
                self.devtype = dict(x.strip().split("=", 1) for x in f if "=" in x).get("DEVTYPE")
        except OSError:
            pass

    @property
    def kind(self):
        if self.devtype in PEER_TOOLS:
            return self.devtype
        return "broadcast" if self.broadcast else "p2p"

    def __str__(self):
        addr = "%s/%d" % (self.addr, self.net.prefixlen) if self.net else "-"
        return "%-3d %-16s %-20s %-10s mtu %-6d %s" % (
            self.idx, self.name, addr, self.kind, self.mtu, "up" if self.up else "down")


def scan_interfaces():
    return {name: Iface(idx, name) for idx, name in socket.if_nameindex()}


def parse_endpoint(spec, ifaces):
    name, _, cidr = spec.partition(":")
    if spec in ifaces:
        return Endpoint(spec, None)
    if cidr and name in ifaces:
        return Endpoint(name, parse_network(cidr))
    return Endpoint(None, parse_network(spec))


def route_interface(addr, ifaces):
    """Interface the kernel would use to reach addr."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        try:
            sock.connect((str(addr), 9))
        except OSError:
            return None
        local = ipaddress.IPv4Address(sock.getsockname()[0])
    return next((i for i in ifaces.values() if i.addr == local), None)


def with_interface(endpoint, ifaces):
    """Fill in the output interface of an endpoint given only by address."""
    if endpoint.name:
        return endpoint
    owners = [i for i in ifaces.values() if i.net and i.net.overlaps(endpoint.net)]
    owner = max(owners, key=lambda i: i.net.prefixlen, default=None)
    if owner is None and endpoint.net.prefixlen == 32:
        owner = route_interface(endpoint.net.network_address, ifaces)
    if owner is None:
        raise SystemExit("no interface owns %s, use IFACE:CIDR" % endpoint.net)
    return Endpoint(owner.name, endpoint.net)


def parse_target(spec, ifaces):
    endpoint = parse_endpoint(spec, ifaces)
    if endpoint.name or "/" in spec:
        return with_interface(endpoint, ifaces)
    # A bare IP stands for its whole subnet.
    addr = endpoint.net.network_address
    for iface in ifaces.values():
        if iface.net and addr in iface.net:
            return Endpoint(iface.name, None)
    raise SystemExit("no interface network contains %s, use IP/32 or IFACE:CIDR" % spec)


class Rule:
    def __init__(self, args, ifaces, dry_run):
        self.ports, self.port_map = parse_ports(args.ports)
        self.catch = set(split_list(args.catch) or ["broadcast"])
        if self.catch - CATCH_CLASSES:
            raise SystemExit("bad --catch: %s" % ",".join(sorted(self.catch - CATCH_CLASSES)))
        if "any" in self.catch and not dry_run:
            raise SystemExit("--catch any is diagnostic only, use with --dry-run")
        if "self" in self.catch and self.ports is None:
            raise SystemExit("--catch self requires explicit ports")
        self.extra_dsts = [parse_network(x) for x in split_list(args.dst)]
        self.sources = [parse_endpoint(x, ifaces) for x in split_list(args.sources)]
        self.targets = [parse_target(x, ifaces) for x in split_list(args.targets)]
        self.hosts = {parse_network(x).network_address for x in split_list(args.hosts)}
        self.mode, self.echo = args.mode, args.echo
        self.src = args.src
        if self.src not in ("keep", "iface"):
            self.src = parse_network(self.src).network_address

    def reversed(self, ifaces):
        if not self.sources or not self.targets:
            raise SystemExit("--both requires --from and --to")
        if len(set(self.port_map.values())) < len(self.port_map):
            raise SystemExit("--both cannot reverse a many-to-one port rewrite")
        rule = object.__new__(Rule)
        rule.__dict__.update(self.__dict__)
        rule.sources = self.targets
        rule.targets = [with_interface(x, ifaces) for x in self.sources]
        rule.ports = self.ports and {self.port_map.get(p, p) for p in self.ports}
        rule.port_map = {new: old for old, new in self.port_map.items()}
        return rule

    def matches(self, pkt):
        if self.ports is not None and pkt.dport not in self.ports:
            return False
        if not pkt.classes & self.catch and not any(pkt.dst in n for n in self.extra_dsts):
            return False
        return not self.sources or any(
            s.name in (None, pkt.iface.name) and (s.net is None or pkt.src in s.net)
            for s in self.sources)

    def unicast_to(self, out, net):
        if self.mode != "auto":
            return self.mode == "unicast"
        return not out.broadcast or (net or out.net).prefixlen >= 31


def build_rules(rule_args, ifaces, dry_run):
    rules = []
    for args in rule_args:
        rules.append(Rule(args, ifaces, dry_run))
        if args.both:
            rules.append(rules[-1].reversed(ifaces))
    return rules


# --- Packets ---

def checksum(data):
    if len(data) % 2:
        data += b"\0"
    total = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def build_packets(src, dst, sport, dport, payload, ident, mtu):
    """Build the IPv4/UDP packet, fragmented to mtu since raw sockets do not fragment."""
    length = 8 + len(payload)
    pseudo = src.packed + dst.packed + struct.pack("!BBH", 0, socket.IPPROTO_UDP, length)
    header = struct.pack("!HHH", sport, dport, length)
    udp = header + struct.pack("!H", checksum(pseudo + header + b"\0\0" + payload) or 0xFFFF) + payload
    room = mtu - 20
    step = length if length <= room else room & ~7
    packets = []
    for offset in range(0, length, step):
        chunk = udp[offset:offset + step]
        fragment = offset // 8 | (IP_MORE_FRAGMENTS if offset + step < length else 0)
        # The kernel fills in the IP checksum for IP_HDRINCL sockets.
        packets.append(struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(chunk), ident, fragment, 64,
                                   socket.IPPROTO_UDP, 0, src.packed, dst.packed) + chunk)
    return packets


def parse_packet(data, iface, classify):
    """Parse an IPv4/UDP packet; None if malformed or fragmented."""
    if len(data) < 28 or data[0] >> 4 != 4 or data[9] != socket.IPPROTO_UDP:
        return None
    header_len = (data[0] & 15) * 4
    ident, fragment = struct.unpack("!HH", data[4:8])
    if header_len < 20 or len(data) < header_len + 8 or fragment & IP_FRAGMENT_MASK:
        return None
    sport, dport, length = struct.unpack("!HHH", data[header_len:header_len + 6])
    if length < 8 or len(data) < header_len + length:
        return None
    src, dst = ipaddress.IPv4Address(data[12:16]), ipaddress.IPv4Address(data[16:20])
    hops = ident - MARK + 1 if MARK <= ident < MARK + MAX_HOPS else 0
    return Packet(iface, src, dst, sport, dport, data[header_len + 8:header_len + length], hops,
                  classify(dst))


def build_filter(ports, local):
    """Classic BPF program: unfragmented UDP to the given ports (None for all)."""
    ld_w, ld_h, ld_b, ld_h_x, ldx_ihl = 0x20, 0x28, 0x30, 0x48, 0xB1
    jeq, jgt, jge, jset, ret = 0x15, 0x25, 0x35, 0x45, 0x06
    ad_protocol, ad_pkttype = 0xFFFFF000, 0xFFFFF004
    accept, drop = (ret, 0, 0, 0xFFFF), (ret, 0, 0, 0)
    if local:
        program = [(ld_w, 0, 0, ad_protocol), (jeq, 1, 0, ETH_P_IP), drop]
    else:
        program = [(ld_w, 0, 0, ad_pkttype), (jeq, 0, 1, PACKET_OUTGOING), drop]
    program += [(ld_b, 0, 0, 9), (jeq, 1, 0, socket.IPPROTO_UDP), drop,
                (ld_h, 0, 0, 6), (jset, 0, 1, IP_FRAGMENT_MASK), drop]
    ranges = port_ranges(ports or ())
    if ports is None or len(ranges) > MAX_FILTER_RANGES:
        return program + [accept]
    program += [(ldx_ihl, 0, 0, 0), (ld_h_x, 0, 0, 2)]
    for low, high in ranges:
        program += [(jge, 0, 2, low), (jgt, 1, 0, high), accept]
    return program + [drop]


def open_capture(ports, local):
    try:
        sock = socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM,
                             socket.htons(ETH_P_ALL if local else ETH_P_IP))
    except PermissionError:
        raise SystemExit("root or CAP_NET_RAW required")
    program = build_filter(ports, local)
    code = ctypes.create_string_buffer(b"".join(struct.pack("HBBI", *ins) for ins in program))
    sock.setsockopt(socket.SOL_SOCKET, SO_ATTACH_FILTER,
                    struct.pack("HL", len(program), ctypes.addressof(code)))
    return sock


# --- Relaying ---

class Limiter:
    """Duplicate suppression and a token bucket per source and destination port."""

    def __init__(self, dedupe, rate, stats):
        self.dedupe, self.rate, self.stats = dedupe, rate, stats
        self.seen, self.buckets = {}, {}
        self.cleanup_at = 0

    def allow(self, src, sport, dst, dport, payload):
        now = time.monotonic()
        if now >= self.cleanup_at:
            self.cleanup_at = now + 10
            self.seen = {k: t for k, t in self.seen.items() if now - t < self.dedupe}
            self.buckets = {k: b for k, b in self.buckets.items() if now - b[1] < 30}
        if self.dedupe:
            key = (src, sport, dst, dport, payload)
            if now - self.seen.get(key, -self.dedupe) < self.dedupe:
                self.stats["dup"] += 1
                return False
            self.seen[key] = now
        if self.rate:
            key, burst = (src, dport), max(1.0, self.rate * 2)
            tokens, last = self.buckets.get(key, (burst, now))
            tokens = min(burst, tokens + (now - last) * self.rate)
            self.buckets[key] = (tokens - 1 if tokens >= 1 else tokens, now)
            if tokens < 1:
                self.stats["rate"] += 1
                return False
        return True


def new_stats():
    return dict.fromkeys(("rx", "tx", "dup", "rate", "idle", "err"), 0)


def run_tool(*cmd):
    """Output of a helper command, None if it is missing or fails."""
    try:
        return subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                              universal_newlines=True, timeout=3, check=True).stdout
    except (OSError, subprocess.SubprocessError):
        return None


class PacketRelay:
    def __init__(self, args):
        self.dry_run, self.verbose = args.dry_run, args.verbose
        self.stats = new_stats()
        self.senders, self.peer_cache, self.idle_until = {}, {}, {}
        self.warned = set()
        self.refresh()

    def refresh(self):
        self.refreshed_at = time.monotonic()
        self.ifaces = scan_interfaces()
        self.local_addrs = {i.addr for i in self.ifaces.values() if i.addr}
        self.broadcasts = {i.net.broadcast_address for i in self.ifaces.values()
                           if i.net and i.net.prefixlen < 31}
        for idx in set(self.senders) - {i.idx for i in self.ifaces.values()}:
            self.senders.pop(idx).close()

    def refresh_if_older(self, seconds):
        if time.monotonic() - self.refreshed_at >= seconds:
            self.refresh()

    def arrival(self, name):
        """Interface a packet came from, rescanning if it was recreated under the same name."""
        try:
            idx = socket.if_nametoindex(name)
        except OSError:
            return None
        if name not in self.ifaces or self.ifaces[name].idx != idx:
            self.refresh()
        return self.ifaces.get(name)

    def warn_once(self, text):
        if text not in self.warned:
            self.warned.add(text)
            log("warning:", text)

    def classify(self, dst):
        classes = {"any"}
        if dst == LIMITED_BROADCAST or dst in self.broadcasts:
            classes.add("broadcast")
        elif dst in MULTICAST:
            classes.add("multicast")
        elif dst in self.local_addrs:
            classes.add("self")
        return classes

    def sender(self, iface):
        # Keyed by index: a recreated interface keeps its name but needs a new socket.
        if iface.idx not in self.senders:
            sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, iface.name.encode())
            self.senders[iface.idx] = sock
        return self.senders[iface.idx]

    def known_peers(self, iface):
        """Peers from the tunnel configuration or ARP table, None if there is no such list."""
        cached_at, peers = self.peer_cache.get(iface.idx, (None, None))
        if cached_at is not None and time.monotonic() - cached_at < PEER_CACHE_TTL:
            return peers
        peers = None
        if iface.devtype in PEER_TOOLS:
            tool = PEER_TOOLS[iface.devtype]
            output = run_tool(tool, "show", iface.name, "allowed-ips")
            if output is None:
                self.warn_once("'%s show %s' failed, peer list unavailable" % (tool, iface.name))
            else:
                peers = {ipaddress.IPv4Address(x[:-3]) for x in output.split()
                         if x.endswith("/32") and ":" not in x}
        elif iface.broadcast:
            with open("/proc/net/arp") as f:
                rows = [line.split() for line in f][1:]
            peers = {ipaddress.IPv4Address(r[0]) for r in rows if r[5] == iface.name and r[2] != "0x0"}
        self.peer_cache[iface.idx] = (time.monotonic(), peers)
        return peers

    def unicast_hosts(self, rule, out, net):
        if net and net.prefixlen == 32:
            return {net.network_address}
        peers = self.known_peers(out)
        if peers is None and not rule.hosts:
            # No peer list for this tunnel type: address every host of a small subnet.
            subnet = net or out.net
            if 1 < subnet.num_addresses <= MAX_SWEEP:
                peers = set(subnet.hosts())
            else:
                self.warn_once("no recipients known on %s, use -H or -t %s:CIDR (/24 or smaller)"
                               % (out.name, out.name))
        return rule.hosts | {h for h in peers or () if net is None or h in net}

    def destinations(self, rule, pkt, out, net):
        if (net and net.prefixlen == 32) or rule.unicast_to(out, net):
            return sorted(self.unicast_hosts(rule, out, net) - self.local_addrs - {pkt.src})
        if out.idx == pkt.iface.idx and not rule.echo and pkt.classes & GROUP_CLASSES:
            return []
        if pkt.dst == LIMITED_BROADCAST or pkt.dst in MULTICAST:
            return [pkt.dst]
        return [(net or out.net).broadcast_address]

    def forward(self, rule, pkt):
        """Send pkt to the rule's targets, return {interface: [destinations]}."""
        sent = {}
        for name, net in rule.targets or [Endpoint(pkt.iface.name, None)]:
            out = self.ifaces.get(name)
            if not out or not out.up or not out.net:
                continue
            src = {"keep": pkt.src, "iface": out.addr}.get(rule.src, rule.src)
            dport = rule.port_map.get(pkt.dport, pkt.dport)
            for dst in self.destinations(rule, pkt, out, net):
                if self.dry_run or self.send(out, src, dst, dport, pkt):
                    sent.setdefault(name, []).append(dst)
        return sent

    def send(self, out, src, dst, dport, pkt, retry=True):
        key, now = (out.idx, dst), time.monotonic()
        if self.idle_until.get(key, 0) > now:
            self.stats["idle"] += 1
            return False
        try:
            sock = self.sender(out)
            for data in build_packets(src, dst, pkt.sport, dport, pkt.payload,
                                      MARK + pkt.hops, out.mtu):
                sock.sendto(data, (str(dst), 0))
        except OSError as ex:
            if ex.errno in NO_PEER_ERRORS:
                self.stats["idle"] += 1
                self.idle_until[key] = now + IDLE_PEER_PAUSE
                return False
            if retry and ex.errno in (errno.ENODEV, errno.ENXIO):
                self.refresh()
                if out.name in self.ifaces:
                    return self.send(self.ifaces[out.name], src, dst, dport, pkt, retry=False)
            self.stats["err"] += 1
            if self.verbose:
                log("send failed", out.name, dst, ex)
            return False
        self.stats["tx"] += 1
        return True


def describe(sent):
    parts = []
    for name, dsts in sent.items():
        shown = ",".join(map(str, dsts)) if len(dsts) <= 8 else "%d hosts" % len(dsts)
        parts.append("%s>%s" % (name, shown))
    return " ".join(parts) or "-"


def events(socks, args, stats):
    """Yield readable sockets, or None after an idle second, until SIGINT or SIGTERM."""
    stop = []
    signal.signal(signal.SIGINT, lambda *_: stop.append(True))
    signal.signal(signal.SIGTERM, lambda *_: stop.append(True))
    if hasattr(signal, "SIGUSR1"):
        signal.signal(signal.SIGUSR1, lambda *_: log("stats", stats))
    stats_at = time.monotonic() + args.stats
    while not stop:
        yield from select.select(socks, [], [], 1.0)[0] or [None]
        if args.stats and time.monotonic() >= stats_at:
            log("stats", stats)
            stats_at = time.monotonic() + args.stats
    log("stopped", stats)


def receive_multicast(sock, relay, rules, joined):
    """Make NICs pass all multicast; the kernel drops the setting with the interface."""
    for rule in rules:
        if "multicast" not in rule.catch:
            continue
        names = {s.name for s in rule.sources}
        for iface in relay.ifaces.values():
            if iface.idx not in joined and (not names or names & {None, iface.name}):
                joined.add(iface.idx)
                sock.setsockopt(SOL_PACKET, PACKET_ADD_MEMBERSHIP,
                                struct.pack("iHH8x", iface.idx, PACKET_MR_ALLMULTI, 0))


def run_packet(args, rule_args):
    if not LINUX:
        raise SystemExit("packet backend needs Linux, use --backend socket")
    relay = PacketRelay(args)
    rules = build_rules(rule_args, relay.ifaces, args.dry_run)
    if args.doctor:
        return doctor(relay, rules)
    ports = None if any(r.ports is None for r in rules) else set().union(*(r.ports for r in rules))
    sock = open_capture(ports, args.local)
    limiter = Limiter(args.dedupe, args.rate, relay.stats)
    joined = set()
    receive_multicast(sock, relay, rules, joined)
    log("running: %d rule(s), backend packet%s" % (len(rules), ", local capture" if args.local else ""))
    for ready in events([sock], args, relay.stats):
        relay.refresh_if_older(REFRESH_INTERVAL)
        receive_multicast(sock, relay, rules, joined)
        if ready is None:
            continue
        data, (name, _, pkttype, *_) = sock.recvfrom(65535)
        iface = relay.arrival(name)
        pkt = iface and parse_packet(data, iface, relay.classify)
        if not pkt or pkt.hops >= MAX_HOPS or (pkt.hops and pkttype == PACKET_OUTGOING):
            continue
        matched = [r for r in rules if r.matches(pkt)]
        if not matched or not limiter.allow(pkt.src, pkt.sport, pkt.dst, pkt.dport, pkt.payload):
            continue
        relay.stats["rx"] += 1
        line = "%s %s:%d > %s:%d %dB [%s]" % (
            iface.name, pkt.src, pkt.sport, pkt.dst, pkt.dport, len(pkt.payload),
            ",".join(sorted(pkt.classes)))
        if args.sniff:
            log(line)
            continue
        for rule in matched:
            sent = relay.forward(rule, pkt)
            if args.verbose:
                log(line, "=>", describe(sent))
    return 0


def doctor(relay, rules):
    """Check the host setup for the given rules; exit code 1 if something looks wrong."""
    problems = []

    def report(ok, text):
        print("%-5s %s" % ("ok" if ok else "WARN", text))
        if not ok:
            problems.append(text)

    names = {e.name for r in rules for e in r.sources + r.targets if e.name}
    for name in sorted(names):
        iface = relay.ifaces[name]
        report(iface.up and iface.net, "interface %s" % iface)
    for rule in rules:
        for name, net in rule.targets or [Endpoint(s.name, None) for s in rule.sources if s.name]:
            out = relay.ifaces[name]
            if not out.net:
                continue
            if (net and net.prefixlen == 32) or rule.unicast_to(out, net):
                hosts = sorted(relay.unicast_hosts(rule, out, net) - relay.local_addrs)
                report(hosts, "recipients: %s" % describe({name: hosts} if hosts else {}))
            else:
                report(True, "recipients: %s by broadcast" % name)
    with open("/proc/sys/net/ipv4/ip_forward") as f:
        report(f.read().strip() == "1", "net.ipv4.ip_forward=1 (peers reach each other via this host)")
    policy = run_tool("iptables", "-S", "FORWARD")
    if policy is None:
        print("skip  iptables FORWARD policy (iptables unavailable or not permitted)")
    else:
        report("-P FORWARD DROP" not in policy, "iptables FORWARD policy is not DROP")
    route = run_tool("ip", "-o", "route", "get", str(LIMITED_BROADCAST))
    route = route.split(" uid ")[0].strip() if route else "no route"
    print("info  broadcast sent by this host: %s" % route)
    return 1 if problems else 0


# --- Socket backend ---

@lru_cache(maxsize=1024)
def is_local_address(addr):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        try:
            sock.bind((addr, 0))
        except OSError:
            return False
    return True


def parse_socket_rule(args):
    ports, port_map = parse_ports(args.ports)
    if ports is None:
        raise SystemExit("socket backend needs explicit ports")
    if args.both or args.dst or args.catch or args.src != "keep" or args.mode != "auto":
        raise SystemExit("socket backend supports only -p, -f, -t and -H in rules")
    hosts, broadcasts = set(), set()
    for net in map(parse_network, split_list(args.targets) + split_list(args.hosts)):
        if net.prefixlen < 31:
            broadcasts.add(net.broadcast_address)
        elif net.network_address == LIMITED_BROADCAST:
            broadcasts.add(LIMITED_BROADCAST)
        else:
            hosts.update(net)
    if not hosts and not broadcasts:
        raise SystemExit("socket backend needs targets: -t IP/CIDR or -H IP")
    sources = [parse_network(x) for x in split_list(args.sources)]
    return SocketRule(ports, port_map, sources, hosts, broadcasts)


def open_udp(port):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
    if hasattr(socket, "SIO_UDP_CONNRESET"):
        sock.ioctl(socket.SIO_UDP_CONNRESET, False)
    try:
        # No SO_REUSEADDR: a shared port would take unicast packets away from the other program.
        sock.bind(("0.0.0.0", port))
    except OSError as ex:
        raise SystemExit("cannot bind UDP %d: %s (on Linux the packet backend can share the port)"
                         % (port, ex))
    return sock


def run_socket(args, rule_args):
    if args.local or args.sniff or args.doctor:
        raise SystemExit("--local, --sniff and --doctor need the packet backend")
    rules = [parse_socket_rule(x) for x in rule_args]
    ports = {p: open_udp(p) for p in sorted(set().union(*(r.ports for r in rules)))}
    by_sock = {sock: port for port, sock in ports.items()}
    stats = new_stats()
    limiter = Limiter(args.dedupe, args.rate, stats)
    log("running: %d rule(s), backend socket, ports %s" % (len(rules), ",".join(map(str, ports))))
    for sock in events(list(by_sock), args, stats):
        if sock is None:
            continue
        try:
            data, (addr, sport) = sock.recvfrom(65535)
        except OSError:
            continue
        if sport in ports and is_local_address(addr):
            continue  # our own broadcast
        port, src = by_sock[sock], ipaddress.IPv4Address(addr)
        matched = [r for r in rules
                   if port in r.ports and (not r.sources or any(src in n for n in r.sources))]
        if not matched or not limiter.allow(src, sport, None, port, data):
            continue
        stats["rx"] += 1
        sent = []
        for rule in matched:
            for dst in sorted(rule.hosts - {src}) + sorted(rule.broadcasts):
                try:
                    if not args.dry_run:
                        sock.sendto(data, (str(dst), rule.port_map.get(port, port)))
                        stats["tx"] += 1
                    sent.append(str(dst))
                except OSError as ex:
                    stats["err"] += 1
                    if args.verbose:
                        log("send failed", dst, ex)
        if args.verbose:
            log("%s:%d > :%d %dB => %s" % (src, sport, port, len(data), ",".join(sent) or "-"))
    return 0


# --- Command line ---

EXAMPLES = """examples:
  udplanrelay.py --sniff -f wg0
  udplanrelay.py -p 14001 -f wg0 -t wg0
  udplanrelay.py -p 14001 -f wg0 -t wg0 --doctor
  udplanrelay.py -p 14001,7777 -f eth0 -t wg0 -b
  udplanrelay.py -p all -f 10.19.130.0/24 -t eth1
  udplanrelay.py -r '-p 14001 -f wg0' -r '-p 27015 -f eth0 -t wg0'
  udplanrelay.py --local -p 14001 -f wlan0 -t 10.19.130.111/32 -s iface
  udplanrelay.py --backend socket -p 14001 -t 10.19.130.111,10.19.130.112
  udplanrelay.py @/etc/udplanrelay/wg0.conf"""


def rule_parser():
    p = argparse.ArgumentParser(add_help=False)
    p.add_argument("-p", "--ports", action="append", help="PORT, A-B, PORT>NEWPORT, all (comma separated)")
    p.add_argument("-f", "--from", dest="sources", action="append",
                   help="IFACE, CIDR, IP, IFACE:CIDR (default: any)")
    p.add_argument("-t", "--to", dest="targets", action="append",
                   help="IFACE, CIDR, IP (its subnet), IP/32 (host), IFACE:CIDR (default: arrival interface)")
    p.add_argument("-c", "--catch", action="append",
                   help="broadcast (default), multicast, self, any (diagnostic, needs -n)")
    p.add_argument("-d", "--dst", action="append", help="extra destination match, CIDR or IP")
    p.add_argument("-m", "--mode", choices=("auto", "broadcast", "unicast"), default="auto")
    p.add_argument("-s", "--src", default="keep", help="keep, iface or fixed IP")
    p.add_argument("-H", "--hosts", action="append", help="extra unicast recipients")
    p.add_argument("-e", "--echo", action="store_true",
                   help="re-emit on the arrival interface even for broadcasts")
    p.add_argument("-b", "--both", action="store_true", help="also relay in the opposite direction")
    return p


def main_parser(rules):
    p = argparse.ArgumentParser(parents=[rules], description=__doc__, epilog=EXAMPLES,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("-r", "--rule", action="append", default=[], help="additional rule in the same syntax")
    p.add_argument("--backend", choices=("auto", "packet", "socket"), default="auto",
                   help="packet: Linux raw capture, keeps the source address. "
                        "socket: plain UDP sockets, any OS, no root, replaces the source address")
    p.add_argument("-v", "--verbose", action="store_true")
    p.add_argument("--sniff", action="store_true", help="log UDP packets seen on -f interfaces, send nothing")
    p.add_argument("--doctor", action="store_true",
                   help="check interfaces, recipients and forwarding, then exit")
    p.add_argument("--rate", type=float, default=100, help="packets/s per source and port, 0 = off")
    p.add_argument("--dedupe", type=float, default=0.05, help="seconds, 0 = off")
    p.add_argument("--stats", type=float, default=0, help="print counters every N seconds")
    p.add_argument("-l", "--local", action="store_true",
                   help="also capture packets sent by this host (packet backend)")
    p.add_argument("-n", "--dry-run", action="store_true", help="log what would be sent, send nothing")
    p.add_argument("--list", action="store_true", help="show interfaces and exit")
    return p


def expand_args(argv):
    """Inline @FILE arguments and join -r with its value, which argparse would take for options."""
    out, it = [], iter(argv)
    for arg in it:
        if arg in ("-r", "--rule"):
            out.append("--rule=" + next(it, ""))
        elif arg.startswith("@"):
            try:
                with open(arg[1:]) as f:
                    out += expand_args(shlex.split(f.read(), comments=True))
            except (OSError, ValueError) as ex:
                raise SystemExit("cannot read %s: %s" % (arg[1:], ex))
        else:
            out.append(arg)
    return out


def main():
    rules = rule_parser()
    parser = main_parser(rules)
    args = parser.parse_args(expand_args(sys.argv[1:]))
    if args.list:
        if not LINUX:
            raise SystemExit("--list is available on Linux only")
        print("\n".join(str(i) for i in scan_interfaces().values()))
        return 0
    if args.sniff:
        args.ports, args.catch = args.ports or ["all"], ["any"]
        args.dry_run, args.dedupe, args.rate = True, 0, 0
    rule_args = [args] if args.ports else []
    rule_args += [rules.parse_args(shlex.split(r)) for r in args.rule]
    if not rule_args:
        parser.error("at least one rule required (-p, -r or --sniff)")
    backend = args.backend
    if backend == "auto":
        backend = "packet" if LINUX else "socket"
    return (run_packet if backend == "packet" else run_socket)(args, rule_args)


if __name__ == "__main__":
    sys.exit(main())
