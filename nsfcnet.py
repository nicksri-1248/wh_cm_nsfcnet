#!/usr/bin/env python3
"""
nsfcnet.py — NSFnet 14-node topology with real geographic link delays
IEEE TIFS 2021, Section V.A — "Nsfcnet" from Internet Topology Zoo [ref 18]

Topology: 14 US backbone nodes, 21 links.
Latencies derived from haversine distance / fiber propagation speed (200,000 km/s).
Paper baseline (Table IV): ~31.74 ms for Nsfcnet.

Paper compromised pair (Fig. 6a, circled red): S5 and S7
  → s5 = Boulder, CO   (Paper S1 — catch-all + data-fwd flows)
  → s7 = Champaign, IL (Paper S2 — recovery flow)

Relay host: attached to s6 (Lincoln) — 1 hop from s5 AND 1 hop from s7.
  Satisfies paper Theorem 1: |P(s5→relay)| == |P(relay→s7)| == 1.

Attack hosts:
  h3    → s5  (traffic SOURCE on Paper S1's switch,      10.0.5.3)
  a1    → s5  (LLDP injector on Paper S1,                10.0.5.10)
  h2    → s7  (traffic DESTINATION on Paper S2's switch, 10.0.7.2)
  a2    → s7  (LLDP injector on Paper S2,                10.0.7.11)
  relay → s6  (relay host, 1 hop from s5 AND s7,         10.0.6.12)
  h1,h4,h7..h14 → one per remaining switch (normal backbone hosts)

Topology diagram:
  ◆ = compromised switch (attacker has flow-table write access)
  ★ = relay host

  [s1·Seattle] ──── [s2·PaloAlto] ──── [s3·SanDiego]
       │                 │                    │
       │            [s4·SaltLakeCity]         │
       │                 │              [s14·Houston]
       │            [s5·Boulder ◆]  COMPROMISED (Paper S1)
       │            h3 src·10.0.5.3    │
       │            a1 lldp·10.0.5.10  │
       │                 │─────────────┤
       │            [s6·Lincoln]       │
       │            [★ relay]          │         ← 1 hop from s5 AND s7
       │            10.0.6.12          │
       │                 │─────────────┤
       │            [s7·Champaign ◆]  COMPROMISED (Paper S2)
       │            h2 dst·10.0.7.2    │     [FAKE LINK: s5 ══ s7]
       │            a2 lldp·10.0.7.11  │
       │                 │        │    │
       │            [s8·AnnArbor] │  [s13·Atlanta]
       │                 │        │       │
       │            [s9·Pittsburgh]  [s14·Houston]
       │                 │       │
       │           [s10·Ithaca] [s12·CollegePark]
       │                 │           │
       │           [s11·Princeton] ──┘
       │
       └──────────────────────── [s14·Houston]

  Covert channel path (h3 → h2):
    h3 → s5[catch-all, port2→s6] → s6 → relay[forward] → s6 → s7[recovery] → h2

Usage:
  sudo python3 nsfcnet.py
"""

import math
import time

from mininet.cli import CLI
from mininet.link import TCLink
from mininet.log import setLogLevel
from mininet.net import Mininet
from mininet.node import OVSSwitch, RemoteController
from mininet.topo import Topo


# ── Geographic coordinates (lat, lon) ─────────────────────────────────────────
# Source: Internet Topology Zoo Nsfnet.graphml node attributes.
# Index = switch number - 1  (index 0 → s1, index 4 → s5, index 6 → s7, …)

NODES = [
    # idx  name              lat       lon        switch
    (  0, 'Seattle',       47.606, -122.332),  # s1
    (  1, 'PaloAlto',      37.429, -122.138),  # s2
    (  2, 'SanDiego',      32.715, -117.157),  # s3
    (  3, 'SaltLakeCity',  40.761, -111.891),  # s4
    (  4, 'Boulder',       40.015, -105.270),  # s5  ← COMPROMISED (Paper S1); h3+a1
    (  5, 'Lincoln',       40.813,  -96.703),  # s6  ← relay host here (1 hop from s5 AND s7)
    (  6, 'Champaign',     40.117,  -88.243),  # s7  ← COMPROMISED (Paper S2); h2+a2
    (  7, 'AnnArbor',      42.280,  -83.743),  # s8
    (  8, 'Pittsburgh',    40.440,  -79.995),  # s9
    (  9, 'Ithaca',        42.443,  -76.501),  # s10
    ( 10, 'Princeton',     40.357,  -74.670),  # s11
    ( 11, 'CollegePark',   38.996,  -76.937),  # s12
    ( 12, 'Atlanta',       33.749,  -84.388),  # s13
    ( 13, 'Houston',       29.763,  -95.363),  # s14
]

# NSFnet T3 backbone links (0-indexed).
# Each tuple = (node_a, node_b).
LINKS = [
    ( 0,  1),  # Seattle   — PaloAlto
    ( 0,  3),  # Seattle   — SaltLakeCity
    ( 1,  2),  # PaloAlto  — SanDiego
    ( 1,  3),  # PaloAlto  — SaltLakeCity
    ( 2, 13),  # SanDiego  — Houston
    ( 3,  4),  # SaltLakeCity — Boulder        ← relay (s4) – s5 link (1 hop)
    ( 4,  5),  # Boulder   — Lincoln
    ( 4,  6),  # Boulder   — Champaign         ← fake-link endpoint pair
    ( 5,  6),  # Lincoln   — Champaign
    ( 5,  7),  # Lincoln   — AnnArbor
    ( 6,  7),  # Champaign — AnnArbor
    ( 6,  8),  # Champaign — Pittsburgh
    ( 7,  8),  # AnnArbor  — Pittsburgh
    ( 8,  9),  # Pittsburgh — Ithaca
    ( 8, 11),  # Pittsburgh — CollegePark
    ( 9, 10),  # Ithaca    — Princeton
    (10, 11),  # Princeton — CollegePark
    (11, 12),  # CollegePark — Atlanta
    (12, 13),  # Atlanta   — Houston
    ( 5, 13),  # Lincoln   — Houston
    ( 6, 12),  # Champaign — Atlanta
]

# Paper attack roles
COMP1_IDX  = 4   # Boulder   → s5  (Paper S1)
COMP2_IDX  = 6   # Champaign → s7  (Paper S2)
RELAY_IDX  = 5   # Lincoln   → s6  (1 hop from s5 AND 1 hop from s7)


# ── Haversine delay ───────────────────────────────────────────────────────────

def _delay_ms(idx_a: int, idx_b: int) -> str:
    """One-way fiber propagation delay between two NODES entries."""
    _, _, lat1, lon1 = NODES[idx_a]
    _, _, lat2, lon2 = NODES[idx_b]
    R = 6371.0
    dlat = math.radians(lat2 - lat1)
    dlon = math.radians(lon2 - lon1)
    a = (math.sin(dlat / 2) ** 2 +
         math.cos(math.radians(lat1)) *
         math.cos(math.radians(lat2)) *
         math.sin(dlon / 2) ** 2)
    dist_km = R * 2 * math.asin(math.sqrt(a))
    ms = dist_km / 200_000 * 1000   # fiber: ~200,000 km/s
    return f'{ms:.2f}ms'


# ── Topology ──────────────────────────────────────────────────────────────────

class NsfcnetTopo(Topo):
    """
    NSFnet 14-node topology with real geographic link delays.

    Switch naming: s1…s14  (matches NODES index + 1)
    DPID:          0000000000000001 … 000000000000000e

    Attack hosts on compromised switches:
      h3, a1  → s5  (Boulder,   Paper S1) — h3 is traffic SOURCE
      h2, a2  → s7  (Champaign, Paper S2) — h2 is traffic DESTINATION
      relay   → s6  (Lincoln, 1 hop from s5 AND 1 hop from s7)

    Port layout (derived from addLink order, used by create_mismatch_relay.py):
      s5: port1=s4 port2=s6(uplink→relay) port3=s7(fake-link) port4=h3 port5=a1
      s7: port1=s5 port2=s6 port3=s8 port4=s9 port5=s13 port6=h2 port7=a2
    """

    def build(self):
        # ── Switches ──────────────────────────────────────────────────────────
        switches = []
        for idx, (_, name, _, _) in enumerate(NODES):
            sw = self.addSwitch(
                f's{idx + 1}',
                dpid=f'{idx + 1:016x}',
                protocols='OpenFlow15',
            )
            switches.append(sw)
            print(f'  s{idx + 1:2d} = {name}')

        s5  = switches[COMP1_IDX]   # Boulder   (Paper S1)
        s7  = switches[COMP2_IDX]   # Champaign (Paper S2)
        s6  = switches[RELAY_IDX]   # Lincoln   (relay switch)

        # ── Inter-switch links with haversine delays ───────────────────────
        for a, b in LINKS:
            delay = _delay_ms(a, b)
            self.addLink(
                switches[a], switches[b],
                cls=TCLink,
                delay=delay,
                bw=1000,    # 1 Gbps backbone
                loss=0,
            )

        # ── Normal traffic hosts — one per switch ──────────────────────────
        # Skip COMP1/COMP2 (attack hosts go there) and RELAY_IDX (relay goes there).
        # Skip idx 1 (h2) and idx 2 (h3): names reserved for attack hosts below.
        SKIP = {COMP1_IDX, COMP2_IDX, RELAY_IDX, 1, 2}
        for idx in range(len(NODES)):
            if idx in SKIP:
                continue
            sw   = switches[idx]
            hnum = idx + 1
            ip   = f'10.0.{(hnum >> 8) & 0xFF}.{hnum & 0xFF}/16'
            mac  = f'00:00:00:00:{(hnum >> 8) & 0xFF:02x}:{hnum & 0xFF:02x}'
            h    = self.addHost(f'h{hnum}', ip=ip, mac=mac)
            self.addLink(h, sw)

        # ── Attack hosts on Paper S1 (s5 = Boulder) ───────────────────────
        # h3  : traffic SOURCE (direction h3→h2, matches create_mismatch_relay.py)
        # a1  : LLDP injector for fake link  → s5 port 5
        h3 = self.addHost('h3',    mac='00:00:00:00:00:03', ip='10.0.5.3/16')
        a1 = self.addHost('a1',    mac='00:00:00:00:00:0a', ip='10.0.5.10/16')
        self.addLink(h3, s5)   # s5 port 4 <-> h3-eth0
        self.addLink(a1, s5)   # s5 port 5 <-> a1-eth0  (LLDP injection port)

        # ── Attack hosts on Paper S2 (s7 = Champaign) ─────────────────────
        # h2  : traffic DESTINATION
        # a2  : LLDP injector for fake link  → s7 port 7
        h2 = self.addHost('h2',    mac='00:00:00:00:00:02', ip='10.0.7.2/16')
        a2 = self.addHost('a2',    mac='00:00:00:00:00:0b', ip='10.0.7.11/16')
        self.addLink(h2, s7)   # s7 port 6 <-> h2-eth0
        self.addLink(a2, s7)   # s7 port 7 <-> a2-eth0  (LLDP injection port)

        # ── Relay host on s6 (Lincoln) — 1 hop from s5 AND 1 hop from s7 ───
        relay = self.addHost('relay', mac='00:00:00:00:00:0c', ip='10.0.6.12/16')
        self.addLink(relay, s6)   # s6-ethX <-> relay-eth0


# ── Runner ────────────────────────────────────────────────────────────────────

def run():
    print('+' + '-' * 58 + '+')
    print('|  NSFcnet Topology  —  IEEE TIFS 2021, Section V.A       |')
    print('|  14 nodes, 21 links, haversine link delays               |')
    print('|  Compromised pair: s5 (Boulder) ↔ s7 (Champaign)        |')
    print('|  Relay host on  : s6 (Lincoln) — 1 hop from s5 AND s7  |')
    print('+' + '-' * 58 + '+')
    print()

    topo = NsfcnetTopo()

    net = Mininet(
        topo=topo,
        switch=OVSSwitch,
        controller=None,
        autoSetMacs=False,
        link=TCLink,
    )

    c0 = net.addController(
        'c0',
        controller=RemoteController,
        ip='127.0.0.1',
        port=6653,
    )

    net.start()

    print('\n[*] Waiting for switches to connect to controller...')
    net.waitConnected()

    print('[*] Waiting for LLDP link discovery (10s)...')
    time.sleep(10)

    # Print link delay table
    print('\n[*] Inter-switch link delays (haversine / fiber):')
    for a, b in LINKS:
        na = NODES[a][1]
        nb = NODES[b][1]
        d  = _delay_ms(a, b)
        print(f'    s{a+1:2d}({na:>14s}) ↔ s{b+1:2d}({nb:<14s})  {d}')

    print('\n[*] Topology ready. Controller: 127.0.0.1:6653')
    print('    Paper S1 = s5 (Boulder)       — install catch-all flow here')
    print('    Paper S2 = s7 (Champaign)     — install recovery flow here')
    print('    Relay    = s6 (Lincoln)       — run create_mismatch_relay.py here')

    CLI(net)
    net.stop()


if __name__ == '__main__':
    setLogLevel('info')
    run()