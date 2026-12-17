"""Download com cache local, pedidos condicionais e respeito pelo intervalo mínimo de cada fonte."""
from __future__ import annotations

import json
import logging
import time
import urllib.request
from pathlib import Path

log = logging.getLogger(__name__)


class FetchResult:
    def __init__(self, text: str | None, fetched_at: float | None, fresh: bool, error: str | None = None):
        self.text = text            # conteúdo (novo ou da cache)
        self.fetched_at = fetched_at  # quando a cache foi obtida com sucesso
        self.fresh = fresh          # True se veio da rede nesta execução
        self.error = error


def fetch(name: str, url: str, cache_dir: Path, min_interval_s: float, user_agent: str,
          headers: dict | None = None, now: float | None = None, timeout: int = 60) -> FetchResult:
    now = now or time.time()
    cache_dir.mkdir(parents=True, exist_ok=True)
    body_p = cache_dir / f"{name}.body"
    meta_p = cache_dir / f"{name}.meta.json"
    meta = json.loads(meta_p.read_text()) if meta_p.exists() else {}
    cached = body_p.read_text(encoding="utf-8", errors="replace") if body_p.exists() else None
    last_ok = meta.get("fetched_at")
    last_try = meta.get("last_attempt", 0)

    # Ficheiros locais (testes / fontes internas).
    if url.startswith("file://"):
        p = Path(url[7:])
        try:
            return FetchResult(p.read_text(encoding="utf-8", errors="replace"), now, True)
        except OSError as e:
            return FetchResult(cached, last_ok, False, str(e))

    if last_try and now - last_try < min_interval_s:
        log.info("%s: dentro do intervalo mínimo, usa cache", name)
        return FetchResult(cached, last_ok, False)

    req = urllib.request.Request(url, headers={"User-Agent": user_agent, **(headers or {})})
    if cached is not None:
        if meta.get("etag"):
            req.add_header("If-None-Match", meta["etag"])
        if meta.get("last_modified"):
            req.add_header("If-Modified-Since", meta["last_modified"])
    meta["last_attempt"] = now
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = resp.read().decode("utf-8", errors="replace")
            body_tmp = body_p.with_suffix(".tmp")
            body_tmp.write_text(data, encoding="utf-8")
            body_tmp.replace(body_p)
            meta.update(fetched_at=now, etag=resp.headers.get("ETag"),
                        last_modified=resp.headers.get("Last-Modified"), error=None)
            meta_p.write_text(json.dumps(meta))
            return FetchResult(data, now, True)
    except urllib.error.HTTPError as e:
        if e.code == 304 and cached is not None:
            meta.update(fetched_at=now, error=None)
            meta_p.write_text(json.dumps(meta))
            return FetchResult(cached, now, True)
        err = f"HTTP {e.code}"
    except Exception as e:  # rede, TLS, timeout
        err = f"{type(e).__name__}: {e}"
    meta["error"] = err
    meta_p.write_text(json.dumps(meta))
    log.warning("%s: falhou (%s); usa cache de %s", name, err, last_ok)
    return FetchResult(cached, last_ok, False, err)
