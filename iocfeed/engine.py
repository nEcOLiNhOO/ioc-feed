"""Pipeline: recolha -> score -> allowlist e guardas -> publicação."""
from __future__ import annotations

import ipaddress
import json
import logging
import time
import urllib.request
from collections import defaultdict
from dataclasses import dataclass, field

from . import allowlist as allowlist_mod
from .config import Settings
from .fetch import fetch
from .netutil import IntervalSet, Network, carve
from .parsers import PARSERS
from .publish import publish
from .store import Store

log = logging.getLogger(__name__)


@dataclass
class RunReport:
    status: str = "ok"                       # ok | blocked | error
    published: int = 0
    sources: dict = field(default_factory=dict)
    allowlists: dict = field(default_factory=dict)
    held_for_review: list = field(default_factory=list)
    allowlisted: list = field(default_factory=list)
    warnings: list = field(default_factory=list)
    reasons: list = field(default_factory=list)
    added: int = 0
    removed: int = 0


def _decay(age_s: float, half_life_days: float) -> float:
    return 0.5 ** (max(age_s, 0) / 86400 / half_life_days)


def score_all(cfg: Settings, store: Store, now: float) -> dict[str, tuple[float, list[str]]]:
    tiers = {s.name: s.tier for s in cfg.sources}
    grouped: dict[str, list] = defaultdict(list)
    for ind, src, first, last in store.all_obs():
        grouped[ind].append((src, first, last))
    out = {}
    for ind, rows in grouped.items():
        score = sum(cfg.weights[tiers[src]] * _decay(now - last, cfg.half_life_days)
                    for src, _, last in rows if src in tiers)
        span = max(r[2] for r in rows) - min(r[1] for r in rows)
        if span >= cfg.persistence_hours * 3600:
            # O bónus também decai, senão um IP antigo ficava preso acima do limiar de saída.
            score += cfg.persistence_bonus * _decay(now - max(r[2] for r in rows), cfg.half_life_days)
        out[ind] = (round(score, 1), sorted(r[0] for r in rows))
    return out


def collect(cfg: Settings, store: Store, now: float, report: RunReport) -> None:
    cache = cfg.state_dir / "cache" / "sources"
    for src in cfg.sources:
        if not src.enabled:
            continue
        res = fetch(src.name, src.url, cache, src.min_interval_minutes * 60, cfg.user_agent, src.headers, now)
        info = {"fresh": res.fresh, "error": res.error, "fetched_at": res.fetched_at, "count": 0}
        report.sources[src.name] = info
        if res.text is None or res.fetched_at is None:
            report.warnings.append(f"fonte {src.name}: sem dados ({res.error})")
            continue
        if now - res.fetched_at > src.stale_after_hours * 3600:
            report.warnings.append(f"fonte {src.name}: cache com {(now - res.fetched_at) / 3600:.1f} h, "
                                   "não refresca observações (os IPs começam a decair)")
            continue
        nets = PARSERS[src.parser](res.text, min_confidence=src.min_confidence)
        info["count"] = len(nets)
        prev = store.count_source(src.name)
        if not nets:
            report.warnings.append(f"fonte {src.name}: 0 indicadores após parsing; ignorada nesta execução")
            continue
        replace = src.expire_on_removal
        if replace and prev and len(nets) < 0.5 * prev:
            report.warnings.append(f"fonte {src.name}: caiu de {prev} para {len(nets)}; "
                                   "não remove entradas antigas nesta execução")
            replace = False
        removed = store.observe(src.name, {str(n) for n in nets}, now, replace)
        info["removed"] = removed


def select(cfg: Settings, scores: dict, previous: dict, allow: IntervalSet, report: RunReport) -> dict[str, float]:
    chosen: dict[Network, float] = {}
    trusted = {s.name for s in cfg.sources if s.trust_wide_prefixes}
    for ind, (score, srcs) in scores.items():
        keep = score >= cfg.entry_threshold or (ind in previous and score >= cfg.exit_threshold)
        if not keep:
            continue
        net = ipaddress.ip_network(ind)
        limit = cfg.max_prefix_v4 if net.version == 4 else cfg.max_prefix_v6
        if trusted and all(x in trusted for x in srcs):
            limit = 8 if net.version == 4 else 19  # fontes curadas: só retém o absurdamente largo
        if net.prefixlen < limit:
            report.held_for_review.append(f"{ind}  score={score}  fontes={','.join(srcs)}")
            continue
        hits = allow.overlapping(net)
        if hits:
            if any(net.subnet_of(h) for h in hits):
                report.allowlisted.append(f"{ind}  removido (allowlist {', '.join(map(str, hits[:3]))})")
                continue
            parts = carve(net, hits)
            report.allowlisted.append(f"{ind}  recortado em {len(parts)} sub-redes")
            for p in parts:
                chosen[p] = max(chosen.get(p, 0), score)
            continue
        chosen[net] = max(chosen.get(net, 0), score)

    # Remove entradas já cobertas por outra rede publicada (ex.: IP dentro de um CIDR do DROP).
    wide = IntervalSet(n for n in chosen if n.num_addresses > 1)
    final = {n: s for n, s in chosen.items()
             if not any(n != w and n.subnet_of(w) for w in wide.overlapping(n))}

    if len(final) > cfg.max_entries:
        report.warnings.append(f"{len(final)} entradas > max_entries={cfg.max_entries}; cortadas as de menor score")
        final = dict(sorted(final.items(), key=lambda kv: -kv[1])[: cfg.max_entries])
    return {str(n): s for n, s in final.items()}


def guards(cfg: Settings, new: dict, previous: dict, report: RunReport) -> None:
    if not new:
        report.reasons.append("lista vazia")
        return
    if previous:
        prev_n, new_n = len(previous), len(new)
        if new_n < cfg.min_size_ratio * prev_n:
            report.reasons.append(f"tamanho caiu de {prev_n} para {new_n}")
        changed = len(set(new) ^ set(previous))
        if changed > cfg.max_change_ratio * prev_n:
            report.reasons.append(f"variação de {changed} entradas ({changed / prev_n:.0%}) acima de "
                                  f"{cfg.max_change_ratio:.0%}")


def alert(cfg: Settings, text: str) -> None:
    log.error(text)
    if not cfg.webhook_url:
        return
    try:
        req = urllib.request.Request(cfg.webhook_url, data=json.dumps({"text": text}).encode(),
                                     headers={"Content-Type": "application/json"})
        urllib.request.urlopen(req, timeout=15).close()
    except Exception as e:
        log.error("webhook falhou: %s", e)


def run(cfg: Settings, now: float | None = None, force: bool = False, dry_run: bool = False) -> RunReport:
    now = now or time.time()
    report = RunReport()
    store = Store(cfg.state_dir / "state.sqlite")
    store.drop_sources_not_in([s.name for s in cfg.sources if s.enabled])

    collect(cfg, store, now, report)
    store.purge_older_than(now - cfg.ttl_days * 86400)
    allow, report.allowlists, warns = allowlist_mod.build(cfg)
    report.warnings += warns

    scores = score_all(cfg, store, now)
    previous = {k: v[0] for k, v in store.published().items()}
    new = select(cfg, scores, previous, allow, report)
    guards(cfg, new, previous, report)
    report.added = len(set(new) - set(previous))
    report.removed = len(set(previous) - set(new))

    if report.reasons and not force:
        report.status = "blocked"
        alert(cfg, "IOC feed NÃO publicado: " + "; ".join(report.reasons) + ". Mantém-se a versão anterior.")
        store.log_run(now, len(previous), "blocked", "; ".join(report.reasons))
        return report

    report.published = len(new)
    if dry_run:
        report.status = "dry-run"
        return report
    publish(cfg, new, scores, report, now)
    store.set_published(new, now)
    store.log_run(now, len(new), "ok", f"+{report.added} -{report.removed}")
    for w in report.warnings:
        log.warning(w)
    return report


def explain(cfg: Settings, target: str, now: float | None = None) -> str:
    now = now or time.time()
    store = Store(cfg.state_dir / "state.sqlite")
    q = ipaddress.ip_network(target, strict=False)
    lines = []
    scores = score_all(cfg, store, now)
    published = store.published()
    for ind, (score, srcs) in scores.items():
        n = ipaddress.ip_network(ind)
        if n.version == q.version and (q.subnet_of(n) or n.subnet_of(q)):
            lines.append(f"{ind}: score={score} publicado={'sim' if ind in published else 'não'}")
            for src, first, last in store.obs_for(ind):
                lines.append(f"    {src}: primeira vez {time.strftime('%Y-%m-%d %H:%M', time.gmtime(first))} UTC, "
                             f"última {time.strftime('%Y-%m-%d %H:%M', time.gmtime(last))} UTC")
    allow, _, _ = allowlist_mod.build(cfg)
    hits = allow.overlapping(q)
    if hits:
        lines.append(f"allowlist: interseta {', '.join(map(str, hits[:5]))}")
    return "\n".join(lines) or f"{target}: sem observações em nenhuma fonte"
