# udp-lan-relay

udp-lan-relay / udplanrelay.py - UDP broadcast/multicast relay and port proxy for networks without L2: WireGuard, tun, and other L3 tunnels.
Single file, Python 3.8+, standard library only. Linux, Windows, macOS (see Backends).

Besides LAN games it fits anything that relies on UDP broadcast: device discovery, Wake-on-LAN, vendor tools that search the local network.

## Why

LAN discovery in many games (Unreal Engine 3 titles such as Borderlands 2 use `255.255.255.255:14001`) relies on broadcast.
WireGuard routes by destination IP and never replicates broadcast, so discovery fails even when peers can reach each other by IP.

Two things are needed:

1. **Get the packet into the tunnel.** A broadcast to `255.255.255.255` leaves through exactly one interface, chosen by the routing table. If that is not the VPN interface, the packet never reaches the tunnel.
2. **Replicate it at the hub.** The relay receives the packet on the hub and forwards it to the other peers.

## Layout

```
client --(255.255.255.255 routed into WG)--> hub: udplanrelay --unicast--> other peers
```

Only the hub runs the relay. Clients need one change in their WireGuard config.

### Client configuration

Add `255.255.255.255/32` to `AllowedIPs` of the hub peer:

```
[Peer]
PublicKey = <hub key>
Endpoint = <hub>:51820
AllowedIPs = 10.19.130.0/24, 255.255.255.255/32
```

This permits sending to that address through the tunnel and installs the route.
Hosts that answer with a broadcast need the same entry, so that their replies reach the hub.

- **Linux (`wg-quick`).** A route is created for every `AllowedIPs` entry, including `255.255.255.255/32`.
- **Windows (official WireGuard client).** Routes from `AllowedIPs` are installed by the client. WireGuard routes normally carry a low metric, so the `/32` route should win over the default one. Verify with `route print | findstr 255.255.255.255`: the WireGuard interface must be listed with the lowest metric.
- **If Windows still sends the broadcast elsewhere:** set the WireGuard adapter metric manually (PowerShell, administrator): `Set-NetIPInterface -InterfaceAlias <name> -AutomaticMetric Disabled -InterfaceMetric 1`. Alternatively, use a tool that copies broadcasts to all interfaces.

The hub needs `net.ipv4.ip_forward=1` and normal peer-to-peer forwarding, as for any traffic between clients.

## Usage on the hub

Diagnostics. `--sniff` shows what arrives on the interface (add `-p` to narrow it down), `--doctor` checks interfaces, recipients, forwarding and the broadcast route for the given rules. Neither sends anything:

```
sudo python3 udplanrelay.py --sniff -f wg0
sudo python3 udplanrelay.py -p 14001 -f wg0 -t wg0 --doctor
```

Working mode:

```
sudo python3 udplanrelay.py -p 14001 -f wg0 -t wg0
```

Persistent service, one instance per config file:

```
sudo install -m 755 udplanrelay.py /usr/local/bin/
sudo install -m 644 systemd/udplanrelay@.service /etc/systemd/system/
sudo install -D -m 644 systemd/wg0.conf.example /etc/udplanrelay/wg0.conf
sudo systemctl daemon-reload
sudo systemctl enable --now udplanrelay@wg0
```

The config file holds ordinary command line options; `udplanrelay.py @FILE` reads it without systemd. The service runs unprivileged with `CAP_NET_RAW` and `CAP_NET_ADMIN`, and keeps retrying until the interface exists.

### Recipients

On an interface with the BROADCAST flag real broadcast is used (with `-m unicast`, the hosts in its ARP table). On tunnels every recipient gets a unicast copy, minus the sender and the hub itself:

| Interface | Recipients |
|---|---|
| WireGuard, AmneziaWG kernel module | `/32` entries of `wg show <iface> allowed-ips` (`awg` for AmneziaWG) |
| Other tunnels, or `wg` not available | `-H` hosts; without `-H`, every address of the subnet if it has at most 256 |

`-t tun0:10.8.0.0/24` sets or narrows the subnet. Peers without a known endpoint (never connected) are skipped for 30 seconds and counted as `idle`, not as errors.

Example log line:

```
wg0 10.19.130.101:14001 > 255.255.255.255:14001 16B [any,broadcast] => wg0>10.19.130.111,10.19.130.112
```

## Other layouts

**Two LANs joined by a tunnel**, a relay on each side. Broadcasts cross the tunnel as unicast to the other relay, hence `self`:

```
udplanrelay.py -p 14001 -f eth0 -t wg0 -b -c broadcast,self
```

The LAN subnets must be routed through the tunnel and listed in `AllowedIPs`, since source addresses are preserved.

**Wake-on-LAN from the tunnel into the LAN:** `udplanrelay.py -p 9 -f wg0 -t eth0`

**The game runs on the hub itself.** Its own broadcast leaves through the default interface (shown by `--doctor`); capture it there:

```
udplanrelay.py --local -p 14001 -f eth0 -t wg0 -s iface
```

## Backends

| | `packet` (default on Linux) | `socket` (default elsewhere) |
|---|---|---|
| Capture | AF_PACKET, any UDP on the interface | plain UDP socket bound to the port |
| Privileges | root or CAP_NET_RAW (plus CAP_NET_ADMIN to read WireGuard peers) | none |
| Ports | any, including `all` | explicit only |
| Source address | preserved | becomes the relay host address |
| Catches | broadcast, multicast, unicast to the hub (`self`), any UDP (`any`) | whatever arrives on the port |
| Platforms | Linux | Linux, Windows, macOS |

The `socket` backend is a fallback for hosts without raw capture. It needs the port for itself: the OS delivers each unicast packet to only one socket, so sharing the port would take packets away from the game. Replies come back to the relay and are fanned out like any other packet.
Raw sockets cannot spoof a source address on Windows, so a transparent mode is unavailable there. A game that takes the host address from the packet source will see the relay host instead of the real one.

```
python3 udplanrelay.py --backend socket -p 14001 -t 10.19.130.111,10.19.130.112
```

## Local mode (Linux)

Runs on the client itself, for a client that cannot change its WireGuard config. The relay captures the client's own outgoing broadcast and forwards it as unicast through the tunnel:

```
sudo python3 udplanrelay.py --local -p 14001 -f wlan0 -t 10.19.130.111/32 -s iface
```

`--local` enables capture of the host's own outgoing packets. `-s iface` rewrites the source to the tunnel address; otherwise the hub drops the packet because the source is not in the peer's `AllowedIPs`.

## Options

| Option | Meaning |
|---|---|
| `-p`, `--ports` | `14001`, `7777-7780`, `14001>14002` (destination port rewrite), `all`, comma-separated list |
| `-f`, `--from` | Source: interface, CIDR, IP, or `iface:CIDR`. An interface limits reception, a CIDR or IP filters the sender. Without `-f` all interfaces are listened on |
| `-t`, `--to` | Target: interface, CIDR, `IP/32` (single host), bare IP (the interface whose subnet contains it), or `iface:CIDR`. Without `-t` the packet is returned to the arrival network |
| `-c`, `--catch` | What to catch: `broadcast` (default), `multicast`, `self` (unicast to this host; do not use it where a game server listens on the same port, its traffic would be copied to all peers), `any` (diagnostics, requires `-n`) |
| `-d`, `--dst` | Additional destination addresses to catch |
| `-m`, `--mode` | `auto`, `broadcast`, `unicast` (fan-out to peers) |
| `-s`, `--src` | Source of forwarded packets: `keep`, `iface` (output interface address), or a fixed IP |
| `-H`, `--hosts` | Extra recipients for `unicast` mode |
| `-e`, `--echo` | Also send broadcasts back out the arrival interface (skipped by default) |
| `-b`, `--both` | Apply the rule in the reverse direction too, including port rewrites |
| `-r`, `--rule` | Additional rule in the same syntax, quoted. May be repeated |
| `-n`, `--dry-run` | Log only, send nothing |
| `-l`, `--local` | Also capture the host's own outgoing packets |
| `--sniff` | Log every matching UDP packet (all ports unless `-p` is given), send nothing |
| `--doctor` | Check the setup for the given rules and exit; status 1 if there are warnings |
| `@FILE` | Read options from a file, `#` starts a comment |
| `--rate` | Packets per second per source and port; default 100, `0` disables |
| `--dedupe` | Duplicate suppression window in seconds; default 0.05 |
| `--backend` | `auto`, `packet`, `socket` |
| `--stats N`, `-v`, `--list` | Periodic counters, verbose log, list interfaces |

`-c self` requires explicit ports so the relay does not intercept all UDP traffic (DNS, for example). The kernel answers such packets with ICMP unreachable; on startup the script prints an `iptables` rule that suppresses this.
`SIGUSR1` prints the counters. Counters: `rx`, `tx`, `dup`, `rate`, `idle`, `err`.

## Internals

- Receive: AF_PACKET with a BPF filter for UDP and the configured ports, so unrelated traffic never reaches Python. Fragmented packets are ignored.
- `-c multicast` switches the source interfaces to all-multicast. A switch with IGMP snooping may still withhold groups nobody joined.
- Send: raw socket with `IP_HDRINCL`, bound to the output interface. Packets larger than its MTU are fragmented.
- Loop protection: relayed packets carry IP identification `0x5A52` to `0x5A54`, which counts hops; after 3 relays a packet is ignored. A broadcast is not sent back out its arrival interface. Duplicates are suppressed and traffic is rate limited per source and port.
- Interface data (address, mask, flags, WireGuard type) is read via `ioctl` and `/sys/class/net`, refreshed every 10 seconds and when an interface is recreated.
- IPv4 only.

## Tests

```
python3 tests/test_relay.py
```

Runs in a private network namespace without root; needs Linux with unprivileged user namespaces and `/dev/net/tun`.

## Troubleshooting

Start with `--doctor`.

| Symptom | Cause |
|---|---|
| Nothing in `--sniff -f wg0` while the game searches | The packet is not entering the tunnel. Check the route and `AllowedIPs` on the client |
| `tcpdump -ni any 'udp and dst port 14001'` on the client shows another interface | The broadcast left through a non-tunnel interface (metric or route) |
| Packet visible on the client's WireGuard interface, absent on the hub | Dropped by WireGuard: source or destination is not in `AllowedIPs` |
| `rx` increases, `tx` stays 0 | No recipients. Run `--doctor`, or pass `-H` |
| Peers receive the packet, the game does not list the host | The host's reply is also a broadcast and must enter the tunnel too (see client configuration) |
| `send failed ... Operation not permitted` | Not root, or a firewall rule on the hub |
| `idle` increases | Peers without a recent endpoint; expected for peers that never connected |

## License

MIT, see `LICENSE`.

