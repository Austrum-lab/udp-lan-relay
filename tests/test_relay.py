"""End-to-end tests in a private network namespace. Needs Linux with unprivileged user namespaces.

Run: python3 tests/test_relay.py
"""
import fcntl
import ipaddress
import os
import signal
import socket
import struct
import subprocess
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = os.path.join(ROOT, "udplanrelay.py")
sys.path.insert(0, ROOT)
sys.dont_write_bytecode = True
import udplanrelay as relay  # noqa: E402

TIMEOUT = 5


def ip(args):
    return subprocess.run(["ip"] + args.split(), check=True, stdout=subprocess.PIPE,
                          universal_newlines=True).stdout


def add_pair(name, addr):
    ip("link add %s0 type veth peer name %s1" % (name, name))
    ip("addr add %s brd + dev %s0" % (addr, name))
    ip("link set %s0 up" % name)
    ip("link set %s1 up" % name)


def wire(name):
    sock = socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, socket.htons(relay.ETH_P_IP))
    sock.bind((name, relay.ETH_P_IP))
    sock.settimeout(TIMEOUT)
    return sock


def datagram(payload, src="10.1.0.2", dst="10.1.0.255", dport=14001, ident=1):
    src, dst = ipaddress.IPv4Address(src), ipaddress.IPv4Address(dst)
    return relay.build_packets(src, dst, 5000, dport, payload, ident, 65535)[0]


class RelayTest(unittest.TestCase):
    def setUp(self):
        add_pair("a", "10.1.0.1/24")
        add_pair("b", "10.2.0.1/24")
        self.addCleanup(ip, "link del a0")
        self.addCleanup(ip, "link del b0")
        self.open_wires()

    def open_wires(self):
        self.a, self.b = wire("a1"), wire("b1")
        self.addCleanup(self.a.close)
        self.addCleanup(self.b.close)

    def start(self, args, expect="running:"):
        proc = subprocess.Popen([sys.executable, SCRIPT] + args.split(), stderr=subprocess.PIPE,
                                universal_newlines=True)
        self.addCleanup(proc.stderr.close)
        self.addCleanup(proc.wait)
        self.addCleanup(proc.kill)
        line = proc.stderr.readline()
        self.assertIn(expect, line)
        return proc

    def inject(self, data, sock=None):
        (sock or self.a).sendto(data, ((sock or self.a).getsockname()[0], relay.ETH_P_IP, 0, 0, b"\xff" * 6))

    def receive(self, sock=None):
        while True:
            data, addr = (sock or self.b).recvfrom(65535)
            if addr[2] != relay.PACKET_OUTGOING:
                pkt = relay.parse_packet(data, None, lambda _: {"any"})
                return pkt or data

    def test_keeps_source_and_filters_ports(self):
        self.start("-p 14001,7000-7002 -f a0 -t b0")
        self.inject(datagram(b"other port", dport=7003))
        self.inject(datagram(b"range", dport=7002))
        self.inject(datagram(b"probe"))
        self.assertEqual(self.receive().payload, b"range")
        pkt = self.receive()
        self.assertEqual((str(pkt.src), str(pkt.dst), pkt.sport, pkt.dport, pkt.payload),
                         ("10.1.0.2", "10.2.0.255", 5000, 14001, b"probe"))

    def test_survives_malformed_packets(self):
        self.start("-p all -f a0 -t b0")
        good = datagram(b"x" * 8)
        self.inject(b"\x4f" + good[1:28])
        self.inject(b"\x41" + good[1:])
        self.inject(good[:24] + b"\0\3" + good[26:])
        self.inject(good[:24] + b"\xff\xff" + good[26:])
        self.inject(datagram(b"alive"))
        self.assertEqual(self.receive().payload, b"alive")

    def test_chained_relays_are_bounded(self):
        self.start("-p 14001 -f a0 -t b0")
        for hops in range(1, relay.MAX_HOPS + 1):
            self.inject(datagram(b"hop%d" % hops, ident=relay.MARK + hops - 1))
        self.inject(datagram(b"end"))
        got = [self.receive() for _ in range(relay.MAX_HOPS)]
        self.assertEqual([(p.payload, p.hops) for p in got], [(b"hop1", 2), (b"hop2", 3), (b"end", 1)])

    def test_site_to_site_far_end(self):
        self.start("-p 14001 -f a0 -t b0 -b -c broadcast,self")
        self.inject(datagram(b"from near relay", dst="10.1.0.1", ident=relay.MARK))
        pkt = self.receive()
        self.assertEqual((pkt.payload, str(pkt.src), str(pkt.dst), pkt.hops),
                         (b"from near relay", "10.1.0.2", "10.2.0.255", 2))

    def test_recreated_interfaces(self):
        self.start("-p 14001 -f a0 -t b0")
        self.inject(datagram(b"before"))
        self.assertEqual(self.receive().payload, b"before")
        ip("link del a0")
        ip("link del b0")
        add_pair("a", "10.1.0.1/24")
        add_pair("b", "10.2.0.1/24")
        self.open_wires()
        self.inject(datagram(b"after"))
        self.assertEqual(self.receive().payload, b"after")

    def test_recreated_output_interface(self):
        self.start("-p 14001 -f a0 -t b0")
        self.inject(datagram(b"before"))
        self.assertEqual(self.receive().payload, b"before")
        ip("link del b0")
        add_pair("b", "10.2.0.1/24")
        self.open_wires()
        self.inject(datagram(b"after"))
        self.assertEqual(self.receive().payload, b"after")

    def test_fragments_to_mtu(self):
        ip("link set b0 mtu 1420")
        self.start("-p 14001 -f a0 -t b0")
        payload = os.urandom(1450)
        self.inject(datagram(payload))
        parts = [self.receive() for _ in range(2)]
        self.assertTrue(all(len(p) <= 1420 for p in parts))
        self.assertEqual(b"".join(p[20:] for p in parts)[8:], payload)
        flags = [struct.unpack("!H", p[6:8])[0] for p in parts]
        self.assertEqual(flags, [relay.IP_MORE_FRAGMENTS, 1400 // 8])

    def test_both_reverses_port_rewrite(self):
        self.start("-p 14001>14002 -f 10.1.0.0/24 -t b0 -b")
        self.inject(datagram(b"there"))
        self.assertEqual(self.receive().dport, 14002)
        self.inject(datagram(b"back", "10.2.0.2", "10.2.0.255", 14002), self.b)
        pkt = self.receive(self.a)
        self.assertEqual((pkt.payload, pkt.dport, str(pkt.dst)), (b"back", 14001, "10.1.0.255"))

    def test_tunnel_without_peer_list(self):
        tun = os.open("/dev/net/tun", os.O_RDWR)
        self.addCleanup(os.close, tun)
        fcntl.ioctl(tun, 0x400454CA, struct.pack("16sH22x", b"tun0", 0x1001))
        ip("addr add 10.9.0.1/29 dev tun0")
        ip("link set tun0 up")
        self.start("-p 14001 -f a0 -t tun0")
        self.inject(datagram(b"probe"))
        dsts = set()
        while len(dsts) < 5:
            data = os.read(tun, 2048)
            if data[0] >> 4 == 4:
                dsts.add(str(ipaddress.IPv4Address(data[16:20])))
        self.assertEqual(dsts, {"10.9.0.%d" % i for i in range(2, 7)})

    def test_game_on_this_host(self):
        self.start("--local -p 14001 -f a0 -t b0 -s iface")
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as game:
            game.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
            game.sendto(b"local", ("10.1.0.255", 14001))
        pkt = self.receive()
        self.assertEqual((pkt.payload, str(pkt.src)), (b"local", "10.2.0.1"))

    def test_multicast_reception_enabled(self):
        self.start("-p 5353 -f a0 -t b0 -c multicast")
        self.assertIn("allmulti 1", ip("-d link show a0"))
        self.inject(datagram(b"mdns", dst="224.0.0.251", dport=5353))
        self.assertEqual(str(self.receive().dst), "224.0.0.251")

    def test_socket_backend(self):
        proc = self.start("--backend socket -p 14001 -t 10.1.0.0/24")
        proc.send_signal(signal.SIGUSR1)
        self.assertIn("stats", proc.stderr.readline())
        for addr in ("127.0.0.2", "127.0.0.3"):
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
                client.bind((addr, 5000))
                client.sendto(b"same", ("127.0.0.1", 14001))
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
            client.sendto(b"end", ("127.0.0.1", 14001))
        self.assertEqual([self.receive(self.a).payload for _ in range(3)], [b"same", b"same", b"end"])
        self.start("--backend socket -p 14001 -t 10.1.0.9", expect="cannot bind UDP 14001")


class UnitTest(unittest.TestCase):
    def test_dedupe_window_does_not_slide(self):
        stats = relay.new_stats()
        limiter = relay.Limiter(0.05, 0, stats)
        clock, now = relay.time.monotonic, [100.0]
        relay.time.monotonic = lambda: now[0]
        self.addCleanup(setattr, relay.time, "monotonic", clock)
        passed = 0
        for _ in range(40):
            passed += limiter.allow("a", 1, "b", 2, b"same")
            now[0] += 0.03
        self.assertEqual(passed, 20)

    def test_shipped_config_parses(self):
        config = os.path.join(ROOT, "systemd", "wg0.conf.example")
        args = relay.main_parser(relay.rule_parser()).parse_args(relay.expand_args(["@" + config]))
        self.assertEqual((args.ports, args.sources, args.targets), (["14001"], ["wg0"], ["wg0"]))

    def test_rejects_bad_input(self):
        for ports in ("0", "70000", "9-1", "x", "1>0x"):
            with self.assertRaises(SystemExit):
                relay.parse_ports([ports])


if __name__ == "__main__":
    if os.environ.get("UDPLANRELAY_TEST_NS") is None:
        os.environ["UDPLANRELAY_TEST_NS"] = "1"
        os.execvp("unshare", ["unshare", "-Urn", sys.executable, "-B",
                              os.path.abspath(__file__)] + sys.argv[1:])
    # The relay must see signals even if the parent process blocked them.
    signal.pthread_sigmask(signal.SIG_SETMASK, ())
    ip("link set lo up")
    unittest.main()
