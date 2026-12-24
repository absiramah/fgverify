"""Build the E1 test policy: every exactly modelled feature plus a set of opaque ones.

The output is FortiOS CLI text to paste into the lab unit (FG-30G or
FortiGate-VM).  Interface names differ between models, so they are parameters;
check them with ``show system interface`` before loading.  Load it only on a lab
unit: it replaces nothing, but it adds objects, a zone, a route and ~40 policies.

Address plan (every rule is consistent with it, so that every rule can be
reached by a routed flow; a rule whose destination is routed out of another
interface could never match on the device and would not be tested):

    WAN  (interfaces[0])  default route via --gateway; external objects
                          198.51.100.0/24, 203.0.113.0/25
    LAN  (interfaces[1])  10.10.0.0/16, interface address 10.10.0.1/16
    DMZ  (interfaces[2])  172.20.0.0/16, interface address 172.20.0.1/16
    zone fgv-zone = DMZ only; every rule on the DMZ side names the zone, because FortiOS
    does not let a policy name an interface that belongs to a zone
"""
from __future__ import annotations

import random
from typing import List, Optional, Sequence

LAN_SUBNET = ("10.10.0.1", "255.255.0.0")
DMZ_SUBNET = ("172.20.0.1", "255.255.0.0")


def build(interfaces: Sequence[str] = ("port1", "port2", "port3"), seed: int = 3,
          n_random: int = 24, gateway: Optional[str] = None,
          set_interface_ips: bool = False) -> str:
    if len(interfaces) < 3:
        raise ValueError("need three interfaces: WAN, LAN, DMZ")
    rng = random.Random(seed)
    wan, lan, dmz = interfaces[0], interfaces[1], interfaces[2]
    L: List[str] = []
    a = L.append

    a("# fgverify E1 test policy - LAB UNIT ONLY. Back up the configuration first.")
    a(f"# WAN={wan}  LAN={lan} (10.10.0.0/16)  DMZ={dmz} (172.20.0.0/16)")
    iface = [f'config system interface',
             f'    edit "{lan}"\n        set ip {LAN_SUBNET[0]} {LAN_SUBNET[1]}\n    next',
             f'    edit "{dmz}"\n        set ip {DMZ_SUBNET[0]} {DMZ_SUBNET[1]}\n    next',
             'end']
    if set_interface_ips:
        L.extend(iface)
    else:
        a("# Give LAN and DMZ these addresses (connected routes), or pass --set-interface-ips:")
        for line in "\n".join(iface).splitlines():
            a("#   " + line)

    a("config system zone")
    a(f'    edit "fgv-zone"\n        set interface "{dmz}"\n    next')
    a("end")

    a("config firewall address")
    for k in range(8):                                   # LAN subnets
        a(f'    edit "fgv-net{k}"\n        set subnet 10.10.{k * 16}.0 255.255.255.240\n    next')
    a('    edit "fgv-range1"\n        set type iprange\n        set start-ip 10.10.200.10\n        set end-ip 10.10.200.99\n    next')
    a('    edit "fgv-range2"\n        set type iprange\n        set start-ip 10.10.201.1\n        set end-ip 10.10.201.250\n    next')
    a('    edit "fgv-dmz-a"\n        set subnet 172.20.1.0 255.255.255.0\n    next')
    a('    edit "fgv-dmz-b"\n        set subnet 172.20.2.0 255.255.255.128\n    next')
    a('    edit "fgv-dmz-range"\n        set type iprange\n        set start-ip 172.20.3.5\n        set end-ip 172.20.3.77\n    next')
    a('    edit "fgv-ext-a"\n        set subnet 198.51.100.0 255.255.255.0\n    next')
    a('    edit "fgv-ext-b"\n        set subnet 203.0.113.0 255.255.255.128\n    next')
    a('    edit "fgv-fqdn"\n        set type fqdn\n        set fqdn "example.org"\n    next')
    a("end")
    a("config firewall addrgrp")
    a('    edit "fgv-g1"\n        set member "fgv-net0" "fgv-net1"\n    next')
    a('    edit "fgv-g2"\n        set member "fgv-g1" "fgv-range1"\n    next')
    a('    edit "fgv-g3"\n        set member "fgv-g2" "fgv-net5"\n    next')      # three levels
    a('    edit "fgv-gdmz"\n        set member "fgv-dmz-a" "fgv-dmz-range"\n    next')
    a('    edit "fgv-gext"\n        set member "fgv-ext-a" "fgv-ext-b"\n    next')
    a("end")
    a("config firewall vip")
    a(f'    edit "fgv-vip"\n        set extip 198.51.100.200\n        set mappedip "10.10.250.10"\n        set extintf "{wan}"\n    next')
    a("end")
    a("config firewall service custom")
    a('    edit "fgv-tcp-web"\n        set tcp-portrange 80 443 8080-8090\n    next')
    a('    edit "fgv-udp-dns"\n        set udp-portrange 53\n    next')
    a('    edit "fgv-tcpudp"\n        set tcp-portrange 5000-5100\n        set udp-portrange 5000-5100\n    next')
    a('    edit "fgv-icmp-echo"\n        set protocol ICMP\n        set icmptype 8\n    next')
    a('    edit "fgv-icmp-unreach"\n        set protocol ICMP\n        set icmptype 3\n        set icmpcode 3\n    next')
    a('    edit "fgv-srcport"\n        set tcp-portrange 2000-2010:1024-2048\n    next')
    a("end")
    a("config firewall service group")
    a('    edit "fgv-sg1"\n        set member "fgv-tcp-web" "fgv-udp-dns"\n    next')
    a("end")
    a("config firewall schedule recurring")
    a('    edit "fgv-weekdays"\n        set day monday tuesday wednesday thursday friday\n        set start 08:00\n        set end 17:00\n    next')
    a("end")

    a("config firewall policy")
    pid = 9000

    def pol(name, si, di, src, dst, svc, action, extra="", schedule="always"):
        nonlocal pid
        pid += 1
        return (f'    edit {pid}\n        set name "{name}"\n        set srcintf "{si}"\n        set dstintf "{di}"\n'
                f'        set srcaddr {src}\n        set dstaddr {dst}\n        set action {action}\n'
                f'        set schedule "{schedule}"\n        set service {svc}\n        set logtraffic all\n{extra}    next')

    # exactly modelled features
    a(pol("subnet-web", lan, wan, '"fgv-net0"', '"fgv-ext-a"', '"fgv-tcp-web"', "accept"))
    a(pol("range-dns", lan, wan, '"fgv-range1"', '"all"', '"fgv-udp-dns"', "deny"))
    a(pol("nested-group", wan, lan, '"all"', '"fgv-g3"', '"fgv-sg1"', "accept"))
    a(pol("zone-icmp", "fgv-zone", wan, '"fgv-dmz-b" "fgv-dmz-a"', '"all"', '"fgv-icmp-echo"', "accept"))
    a(pol("icmp-code", wan, dmz, '"fgv-gext"', '"fgv-dmz-b"', '"fgv-icmp-unreach"', "deny"))
    a(pol("tcpudp", dmz, lan, '"fgv-dmz-range"', '"fgv-range2"', '"fgv-tcpudp"', "accept"))
    a(pol("disabled", lan, wan, '"all"', '"all"', '"ALL"', "accept", "        set status disable\n"))
    # opaque features
    a(pol("opaque-fqdn", lan, wan, '"fgv-net4"', '"fgv-fqdn"', '"ALL_TCP"', "accept"))
    a(pol("opaque-schedule", lan, wan, '"fgv-net6"', '"fgv-ext-b"', '"ALL"', "accept", schedule="fgv-weekdays"))
    a(pol("opaque-negate", wan, dmz, '"fgv-ext-b"', '"fgv-dmz-a"', '"ALL_UDP"', "deny", "        set dstaddr-negate enable\n"))
    a(pol("opaque-vip", wan, lan, '"all"', '"fgv-vip"', '"fgv-tcp-web"', "accept"))
    a(pol("opaque-srcport", lan, wan, '"fgv-net1"', '"fgv-ext-a"', '"fgv-srcport"', "accept"))

    # random exact rules over objects consistent with each side: overlaps, shadowing, order
    side = {
        wan: ['"fgv-ext-a"', '"fgv-ext-b"', '"fgv-gext"', '"all"'],
        lan: ['"fgv-net%d"' % k for k in range(8)] + ['"fgv-range1"', '"fgv-range2"', '"fgv-g1"', '"fgv-g2"', '"fgv-g3"'],
        dmz: ['"fgv-dmz-a"', '"fgv-dmz-b"', '"fgv-dmz-range"', '"fgv-gdmz"'],
    }
    side["fgv-zone"] = side[dmz]
    svcs = ['"fgv-tcp-web"', '"fgv-udp-dns"', '"fgv-tcpudp"', '"fgv-icmp-echo"', '"fgv-sg1"', '"ALL_TCP"', '"ALL"']
    pairs = [(lan, wan), (dmz, wan), (wan, lan), (wan, dmz), (lan, dmz), (dmz, lan),
             ("fgv-zone", wan), (wan, "fgv-zone")]
    for k in range(n_random):
        si, di = rng.choice(pairs)
        a(pol(f"rand{k}", si, di, rng.choice(side[si]), rng.choice(side[di]), rng.choice(svcs),
              rng.choice(["accept", "deny"])))
    a("end")

    if gateway:
        a("config router static")
        a(f'    edit 903\n        set dst 0.0.0.0 0.0.0.0\n        set gateway {gateway}\n        set device "{wan}"\n    next')
        a("end")
    else:
        a("# No --gateway given: the WAN side needs a default route (config router static).")
    out = []
    for line in "\n".join(L).splitlines():
        st = line.strip()
        if st.startswith(("set srcintf", "set dstintf")):
            line = line.replace(f'"{dmz}"', '"fgv-zone"')
        out.append(line)
    return "\n".join(out) + "\n"
