"""Parsers por formato de fonte. Cada um devolve um conjunto de redes."""
from __future__ import annotations

import csv
import io
import json
import logging

from .netutil import Network, parse_network

log = logging.getLogger(__name__)

COMMENT_PREFIXES = ("#", ";", "//")


def parse_plain(text: str, **_) -> set[Network]:
    """Um IP/CIDR por linha; aceita comentários e 'CIDR ; SBL123' (Spamhaus drop.txt)."""
    out, bad = set(), 0
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith(COMMENT_PREFIXES):
            continue
        head = line.split(";", 1)[0].split("#", 1)[0].split()
        if not head:
            continue
        net = parse_network(head[0])
        if net is None:
            bad += 1
            continue
        out.add(net)
    if bad:
        log.debug("parse_plain: %d linhas ignoradas", bad)
    return out


def parse_drop_json(text: str, **_) -> set[Network]:
    """Spamhaus drop_v4.json / drop_v6.json: NDJSON com {"cidr": ...}; a última linha é metadata."""
    out = set()
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue
        net = parse_network(obj.get("cidr", "")) if isinstance(obj, dict) else None
        if net:
            out.add(net)
    return out


def parse_threatfox_csv(text: str, min_confidence: int = 0, **_) -> set[Network]:
    """ThreatFox export CSV (ip:port). Filtra por confidence_level."""
    lines = [l for l in text.splitlines() if l.strip() and not l.lstrip().startswith("#")]
    cols = ["first_seen_utc", "ioc_id", "ioc_value", "ioc_type", "threat_type", "fk_malware",
            "malware_alias", "malware_printable", "last_seen_utc", "confidence_level",
            "reference", "tags", "anonymous", "reporter"]
    out = set()
    for row in csv.reader(io.StringIO("\n".join(lines)), skipinitialspace=True):
        if len(row) < 10:
            continue
        rec = dict(zip(cols, (c.strip().strip('"') for c in row)))
        try:
            conf = int(rec["confidence_level"])
        except ValueError:
            continue
        if conf < min_confidence:
            continue
        net = parse_network(rec["ioc_value"])
        if net:
            out.add(net)
    return out


PARSERS = {"plain": parse_plain, "drop_json": parse_drop_json, "threatfox_csv": parse_threatfox_csv}
