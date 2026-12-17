"""Construção da allowlist: endereços especiais, ficheiros locais e ranges oficiais de CDN/SaaS."""
from __future__ import annotations

import ipaddress
import json
import logging
from pathlib import Path

from .config import Allowlist, Settings
from .fetch import fetch
from .netutil import SPECIAL_RANGES, IntervalSet, Network, carve, parse_network
from .parsers import parse_plain

log = logging.getLogger(__name__)


def _aws(text: str, services: list[str]) -> set[Network]:
    data = json.loads(text)
    want = {s.upper() for s in services} or {"CLOUDFRONT"}
    out = {ipaddress.ip_network(p["ip_prefix"]) for p in data.get("prefixes", []) if p.get("service") in want}
    out |= {ipaddress.ip_network(p["ipv6_prefix"]) for p in data.get("ipv6_prefixes", []) if p.get("service") in want}
    return out


def _google(text: str, **_) -> set[Network]:
    data = json.loads(text)
    out = set()
    for p in data.get("prefixes", []):
        n = parse_network(p.get("ipv4Prefix") or p.get("ipv6Prefix") or "")
        if n:
            out.add(n)
    return out


def _m365(text: str, **_) -> set[Network]:
    out = set()
    for svc in json.loads(text):
        for ip in svc.get("ips", []):
            n = parse_network(ip)
            if n:
                out.add(n)
    return out


KINDS = {
    "file": lambda text, **_: parse_plain(text),
    "url_plain": lambda text, **_: parse_plain(text),
    "aws_json": lambda text, services=(), **_: _aws(text, list(services)),
    "google_json": _google,
    "m365_json": _m365,
}


def build(cfg: Settings) -> tuple[IntervalSet, dict[str, int], list[str]]:
    """Devolve (allowlist, contagem por lista, avisos)."""
    nets: set[Network] = {ipaddress.ip_network(r) for r in SPECIAL_RANGES}
    counts = {"special": len(nets)}
    warnings: list[str] = []
    cache = cfg.state_dir / "cache" / "allowlists"
    for al in cfg.allowlists:
        if not al.enabled:
            continue
        try:
            if al.kind == "file":
                text = Path(al.location).read_text(encoding="utf-8")
            else:
                res = fetch(f"allow_{al.name}", al.location, cache, al.refresh_hours * 3600, cfg.user_agent)
                if res.text is None:
                    warnings.append(f"allowlist {al.name}: sem dados ({res.error})")
                    continue
                if res.error:
                    warnings.append(f"allowlist {al.name}: a usar cache ({res.error})")
                text = res.text
            got = KINDS[al.kind](text, services=al.aws_services)
            if al.exclude_location:
                res2 = fetch(f"allow_{al.name}_exclude", al.exclude_location, cache,
                             al.refresh_hours * 3600, cfg.user_agent)
                if res2.text is None:
                    # Sem a lista a subtrair, a allowlist ficaria larga demais (ex.: toda a GCP): ignora-a.
                    warnings.append(f"allowlist {al.name}: sem lista de exclusão ({res2.error}); ignorada")
                    continue
                excl = IntervalSet(KINDS[al.kind](res2.text, services=al.aws_services))
                got = {p for n in got for p in carve(n, excl.overlapping(n))}
        except Exception as e:  # uma allowlist partida não pode impedir as outras
            warnings.append(f"allowlist {al.name}: erro {type(e).__name__}: {e}")
            continue
        counts[al.name] = len(got)
        nets |= got
    return IntervalSet(nets), counts, warnings
