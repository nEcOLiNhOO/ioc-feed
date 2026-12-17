"""Utilitários de endereços: parsing tolerante e pesquisa rápida de sobreposições."""
from __future__ import annotations

import bisect
import ipaddress
from typing import Iterable

Network = ipaddress.IPv4Network | ipaddress.IPv6Network


def parse_network(token: str) -> Network | None:
    """Converte '1.2.3.4', '1.2.3.0/24' ou '1.2.3.4:443' numa rede. Devolve None se inválido."""
    token = token.strip().strip('"').strip("'")
    if not token:
        return None
    # IP:porto (ThreatFox). IPv6 com porto vem como [::1]:443.
    if token.startswith("["):
        token = token[1:].split("]", 1)[0]
    elif token.count(":") == 1 and "." in token:
        token = token.split(":", 1)[0]
    try:
        # strict=True: '1.2.3.4/24' com bits de host é rejeitado em vez de alargado em silêncio.
        return ipaddress.ip_network(token, strict=True)
    except ValueError:
        return None


# Espaço de endereços que nunca deve ser bloqueado num feed de Internet.
SPECIAL_RANGES = [
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
    "172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24", "192.168.0.0/16",
    "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4",
    "255.255.255.255/32",
    "::/128", "::1/128", "::ffff:0:0/96", "64:ff9b::/96", "100::/64", "2001::/23",
    "2001:db8::/32", "fc00::/7", "fe80::/10", "ff00::/8",
]


class IntervalSet:
    """Conjunto de redes como intervalos inteiros ordenados, para testar sobreposição em O(log n)."""

    def __init__(self, nets: Iterable[Network] = ()):  # noqa: D107
        self._data: dict[int, tuple[list[int], list[int], list[Network]]] = {}
        by_ver: dict[int, list[Network]] = {4: [], 6: []}
        for n in nets:
            by_ver[n.version].append(n)
        for ver, lst in by_ver.items():
            collapsed = sorted(ipaddress.collapse_addresses(lst), key=lambda x: int(x.network_address))
            starts = [int(n.network_address) for n in collapsed]
            ends = [int(n.broadcast_address) for n in collapsed]
            self._data[ver] = (starts, ends, collapsed)

    def __len__(self) -> int:
        return sum(len(v[0]) for v in self._data.values())

    def overlapping(self, net: Network) -> list[Network]:
        """Redes do conjunto que intersetam `net`."""
        starts, ends, nets = self._data.get(net.version, ([], [], []))
        lo, hi = int(net.network_address), int(net.broadcast_address)
        i = bisect.bisect_right(starts, hi)  # candidatos com start <= hi
        out = []
        j = i - 1
        while j >= 0 and ends[j] >= lo:
            out.append(nets[j])
            j -= 1
        return out

    def covers(self, net: Network) -> bool:
        return any(net.subnet_of(a) for a in self.overlapping(net))


def carve(net: Network, holes: list[Network]) -> list[Network]:
    """Remove `holes` de `net` e devolve as sub-redes que sobram."""
    remaining = [net]
    for h in holes:
        nxt = []
        for r in remaining:
            if r.version != h.version or not r.overlaps(h):
                nxt.append(r)
            elif r.subnet_of(h):
                continue
            else:
                nxt.extend(r.address_exclude(h))
        remaining = nxt
    return sorted(ipaddress.collapse_addresses(remaining), key=lambda x: int(x.network_address))
