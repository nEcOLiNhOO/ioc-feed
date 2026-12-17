"""Escrita atómica dos ficheiros publicados e arquivo de versões."""
from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import shutil
import time
from pathlib import Path


def _atomic_write(path: Path, text: str) -> None:
    tmp = path.with_name(f".{path.name}.tmp")
    with open(tmp, "w", encoding="utf-8", newline="\n") as f:
        f.write(text)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)  # os gateways nunca leem um ficheiro a meio


def _sorted(nets):
    return sorted(nets, key=lambda s: (ipaddress.ip_network(s).version, int(ipaddress.ip_network(s).network_address),
                                       ipaddress.ip_network(s).prefixlen))


def _lines(items) -> str:
    return "".join(f"{i}\n" for i in items)


def publish(cfg, new: dict, scores: dict, report, now: float) -> None:
    out = cfg.output_dir
    out.mkdir(parents=True, exist_ok=True)
    allnets = _sorted(new)
    hosts = [n for n in allnets if n.endswith("/32") or n.endswith("/128")]
    host_set = set(hosts)
    # Ficheiros "1 IP por linha": hosts sem sufixo /32 para máxima compatibilidade.
    strip = lambda n: n.rsplit("/", 1)[0] if n.endswith(("/32", "/128")) else n  # noqa: E731
    files = {
        "ioc-ip.txt": _lines(strip(n) for n in allnets),
        "ioc-ip-hosts.txt": _lines(strip(n) for n in hosts),
        "ioc-net.txt": _lines(n for n in allnets if n not in host_set),
        "review.txt": _lines(report.held_for_review),
        "allowlist-hits.txt": _lines(report.allowlisted),
    }
    for name, text in files.items():
        _atomic_write(out / name, text)

    by_source: dict[str, int] = {}
    for n in new:
        for s in scores.get(n, (0, []))[1]:
            by_source[s] = by_source.get(s, 0) + 1
    meta = {
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now)),
        "entries": len(new),
        "hosts": len(hosts),
        "networks": len(new) - len(hosts),
        "added": report.added,
        "removed": report.removed,
        "sha256": {k: hashlib.sha256(v.encode()).hexdigest() for k, v in files.items() if k.startswith("ioc-")},
        "entries_by_source": by_source,
        "sources": report.sources,
        "credits": [s.credit for s in cfg.sources if s.enabled and s.credit],
        "allowlists": report.allowlists,
        "held_for_review": len(report.held_for_review),
        "warnings": report.warnings,
    }
    _atomic_write(out / "metadata.json", json.dumps(meta, indent=2, ensure_ascii=False))

    arch = out / "archive" / time.strftime("%Y%m%dT%H%M%SZ", time.gmtime(now))
    arch.mkdir(parents=True, exist_ok=True)
    for name in ("ioc-ip.txt", "metadata.json"):
        shutil.copy2(out / name, arch / name)
    versions = sorted(p for p in (out / "archive").iterdir() if p.is_dir())
    for old in versions[: max(0, len(versions) - cfg.keep_versions)]:
        shutil.rmtree(old)
