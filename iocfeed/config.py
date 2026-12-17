"""Leitura e validação da configuração (TOML)."""
from __future__ import annotations

import tomllib
from dataclasses import dataclass, field
from pathlib import Path


@dataclass
class Source:
    name: str
    url: str
    tier: str                      # "A" ou "B"
    parser: str                    # plain | threatfox_csv | drop_json
    enabled: bool = True
    min_interval_minutes: int = 60  # nunca descarregar mais vezes do que isto
    stale_after_hours: float = 6    # cache mais velha do que isto deixa de "refrescar" os IPs
    expire_on_removal: bool = False  # True: sai do feed logo que a fonte o retira (ex.: DROP)
    min_confidence: int = 0         # só threatfox_csv
    trust_wide_prefixes: bool = False  # True: CIDR largos desta fonte não vão para revisão (até /8)
    headers: dict = field(default_factory=dict)
    credit: str = ""


@dataclass
class Allowlist:
    name: str
    kind: str          # file | url_plain | aws_json | google_json | m365_json
    location: str
    enabled: bool = True
    aws_services: list = field(default_factory=list)
    refresh_hours: float = 24
    exclude_location: str = ""      # ex.: cloud.json da Google, subtraído de goog.json


@dataclass
class Settings:
    state_dir: Path
    output_dir: Path
    weights: dict
    persistence_bonus: int = 20
    persistence_hours: float = 24
    entry_threshold: float = 100
    exit_threshold: float = 60
    half_life_days: float = 3
    ttl_days: float = 7
    max_prefix_v4: int = 16
    max_prefix_v6: int = 32
    max_entries: int = 50000
    max_change_ratio: float = 0.30
    min_size_ratio: float = 0.50
    keep_versions: int = 48
    user_agent: str = "ioc-feed-aggregator/0.1"
    webhook_url: str = ""
    sources: list[Source] = field(default_factory=list)
    allowlists: list[Allowlist] = field(default_factory=list)


def load(path: str | Path) -> Settings:
    path = Path(path)
    raw = tomllib.loads(path.read_text(encoding="utf-8"))
    base = path.parent
    g = raw.get("general", {})
    s = raw.get("scoring", {})
    guard = raw.get("guards", {})

    def rel(p: str) -> Path:
        q = Path(p)
        return q if q.is_absolute() else (base / q).resolve()

    cfg = Settings(
        state_dir=rel(g.get("state_dir", "state")),
        output_dir=rel(g.get("output_dir", "output")),
        weights=s.get("weights", {"A": 100, "B": 40}),
        persistence_bonus=s.get("persistence_bonus", 20),
        persistence_hours=s.get("persistence_hours", 24),
        entry_threshold=s.get("entry_threshold", 100),
        exit_threshold=s.get("exit_threshold", 60),
        half_life_days=s.get("half_life_days", 3),
        ttl_days=s.get("ttl_days", 7),
        max_prefix_v4=guard.get("max_prefix_v4", 16),
        max_prefix_v6=guard.get("max_prefix_v6", 32),
        max_entries=guard.get("max_entries", 50000),
        max_change_ratio=guard.get("max_change_ratio", 0.30),
        min_size_ratio=guard.get("min_size_ratio", 0.50),
        keep_versions=g.get("keep_versions", 48),
        user_agent=g.get("user_agent", "ioc-feed-aggregator/0.1"),
        webhook_url=g.get("webhook_url", ""),
    )
    for name, sc in raw.get("sources", {}).items():
        if sc.get("tier") not in cfg.weights:
            raise ValueError(f"fonte {name}: tier '{sc.get('tier')}' sem peso definido em [scoring.weights]")
        cfg.sources.append(Source(name=name, **sc))
    for name, ac in raw.get("allowlists", {}).items():
        if ac.get("kind") == "file":
            ac = {**ac, "location": str(rel(ac["location"]))}
        cfg.allowlists.append(Allowlist(name=name, **ac))
    if cfg.exit_threshold > cfg.entry_threshold:
        raise ValueError("exit_threshold tem de ser <= entry_threshold")
    return cfg
