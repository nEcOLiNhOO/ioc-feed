"""Linha de comandos: run | explain | rollback."""
from __future__ import annotations

import argparse
import logging
import shutil
import sys

from . import config, engine


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="iocfeed", description="Agregador de feeds IOC de IPs maliciosos")
    ap.add_argument("-c", "--config", default="config.toml")
    ap.add_argument("-v", "--verbose", action="store_true")
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run", help="recolhe, calcula e publica")
    r.add_argument("--force", action="store_true", help="publica mesmo que as guardas bloqueiem")
    r.add_argument("--dry-run", action="store_true", help="calcula sem escrever ficheiros")
    e = sub.add_parser("explain", help="porque é que um IP está (ou não) no feed")
    e.add_argument("ip")
    rb = sub.add_parser("rollback", help="repõe ioc-ip.txt de uma versão arquivada")
    rb.add_argument("version", nargs="?", help="pasta em output/archive (omissão: a penúltima)")
    a = ap.parse_args(argv)

    logging.basicConfig(level=logging.DEBUG if a.verbose else (logging.INFO if a.cmd == "run" else logging.WARNING),
                        format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    cfg = config.load(a.config)

    if a.cmd == "explain":
        print(engine.explain(cfg, a.ip))
        return 0
    if a.cmd == "rollback":
        arch = sorted(p for p in (cfg.output_dir / "archive").iterdir() if p.is_dir())
        if not arch:
            print("sem versões arquivadas", file=sys.stderr)
            return 1
        src = (cfg.output_dir / "archive" / a.version) if a.version else arch[-2 if len(arch) > 1 else -1]
        tmp = cfg.output_dir / ".ioc-ip.txt.tmp"
        shutil.copy2(src / "ioc-ip.txt", tmp)
        tmp.replace(cfg.output_dir / "ioc-ip.txt")
        print(f"ioc-ip.txt reposto a partir de {src.name}. Atenção: a próxima execução de 'run' volta a publicar.")
        return 0

    rep = engine.run(cfg, force=a.force, dry_run=a.dry_run)
    print(f"estado={rep.status} publicados={rep.published} +{rep.added} -{rep.removed} "
          f"revisão={len(rep.held_for_review)} allowlist={len(rep.allowlisted)}")
    for name, s in rep.sources.items():
        print(f"  {name:<16} {s['count']:>7} indicadores  {'(rede)' if s['fresh'] else '(cache)'}"
              f"{'  ERRO: ' + s['error'] if s['error'] else ''}")
    for w in rep.warnings:
        print(f"  aviso: {w}")
    for r_ in rep.reasons:
        print(f"  bloqueado: {r_}")
    return {"ok": 0, "dry-run": 0, "blocked": 2}.get(rep.status, 1)
