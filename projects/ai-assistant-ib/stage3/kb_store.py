"""
kb_store.py — подключение к базе знаний (Qdrant в режиме сервера) и
контроль целостности индекса (пп. 7.3.2, 7.2.9, 7.5.6, 7.5.1 СТО–СМИБ–15).

Почему сервер, а не локальный файловый режим: локальный режим Qdrant хранит
точки в формате pickle (qdrant_data/.../storage.sqlite), и подмена этого
файла ведёт к исполнению произвольного кода при открытии базы — прямое
нарушение п. 7.3.2. Сервер Qdrant (контейнер, qdrant/docker-compose.yml)
хранит данные в собственном формате, слушает только 127.0.0.1 и требует
API-ключ — у базы знаний появляется собственная аутентификация (п. 7.5.1).

Ключ хранится в .env.qdrant (права 600, вне git), создаётся командой
    python3 setup_qdrant_key.py

Целостность индекса: отпечаток коллекции — SHA-256 по всем точкам
(идентификатор, полезная нагрузка, вектор). Эталон фиксируется при
переносе (migrate_to_server.py), после переиндексации (ingest.py) и после
восстановления из снимка (backup_kb.py restore); приложение сверяет
индекс с эталоном при запуске и периодически.
"""
from __future__ import annotations

import hashlib
import json
import os
import pathlib
import struct
import time
from typing import Optional

BASE_DIR = pathlib.Path(__file__).parent
ENV_PATH = BASE_DIR / ".env.qdrant"
QDRANT_URL = os.environ.get("QDRANT_URL", "http://127.0.0.1:6333")
COLLECTION = "ib_docs_dev"   # контур разработки (stage3)
INDEX_CHECK_INTERVAL = 600  # секунд между периодическими проверками индекса

_index_cache: dict = {"t": 0.0, "result": None}


def api_key() -> Optional[str]:
    key = os.environ.get("QDRANT_API_KEY")
    if key:
        return key
    if ENV_PATH.exists():
        for line in ENV_PATH.read_text(encoding="utf-8").splitlines():
            if line.startswith("QDRANT__SERVICE__API_KEY="):
                return line.split("=", 1)[1].strip()
    return None


def get_client():
    import warnings
    from qdrant_client import QdrantClient
    key = api_key()
    if not key:
        raise RuntimeError("не найден API-ключ Qdrant (.env.qdrant) — выполните python3 setup_qdrant_key.py")
    with warnings.catch_warnings():
        # Ключ передаётся по HTTP осознанно: сервер слушает только 127.0.0.1,
        # трафик не покидает компьютер. При выносе Qdrant на отдельный хост —
        # только HTTPS (п. 7.5.11).
        warnings.filterwarnings("ignore", message="Api key is used with an insecure connection")
        return QdrantClient(url=QDRANT_URL, api_key=key, timeout=60)


def require_server(client) -> None:
    """Для консольных команд: понятное сообщение вместо трассировки."""
    try:
        client.get_collections()
    except Exception as exc:  # noqa: BLE001
        raise SystemExit(
            f"🚫 Сервер Qdrant недоступен ({QDRANT_URL}): {exc}\n"
            "Проверьте, что запущен Docker Desktop, и выполните в каталоге stage2:\n"
            "  docker compose -f qdrant/docker-compose.yml up -d")


# ---------- Отпечаток индекса ----------

def _vector_bytes(vec) -> bytes:
    if isinstance(vec, dict):  # именованные векторы
        return b"".join(k.encode() + _vector_bytes(v) for k, v in sorted(vec.items()))
    return struct.pack(f"<{len(vec)}f", *vec)


def iter_points(client, collection: str = COLLECTION, with_vectors: bool = True):
    offset = None
    while True:
        points, offset = client.scroll(collection_name=collection, limit=256, offset=offset,
                                       with_payload=True, with_vectors=with_vectors)
        for p in points:
            yield p
        if offset is None:
            break


def point_digest(p) -> str:
    h = hashlib.sha256()
    h.update(str(p.id).encode())
    h.update(json.dumps(p.payload or {}, ensure_ascii=False, sort_keys=True).encode("utf-8"))
    if getattr(p, "vector", None) is not None:
        h.update(_vector_bytes(p.vector))
    return h.hexdigest()


def index_fingerprint(client, collection: str = COLLECTION) -> dict:
    digests = sorted((str(p.id), point_digest(p)) for p in iter_points(client, collection))
    h = hashlib.sha256()
    for pid, d in digests:
        h.update(f"{pid}:{d}\n".encode())
    return {"points": len(digests), "sha256": "sha256:" + h.hexdigest()}


# ---------- Эталон индекса в реестре ----------

def register_index(fp: dict, reason: str, by: str) -> None:
    import integrity
    registry = integrity.load_registry()
    stamp = time.strftime("%Y-%m-%d %H:%M:%S")
    registry["index"] = dict(fp, registered_at=stamp, registered_by=by, reason=reason)
    registry.setdefault("index_history", []).append(
        {"registered_at": stamp, "registered_by": by, "reason": reason, "points": fp["points"]})
    integrity.save_registry(registry)
    _index_cache["t"] = 0.0


def check_index(client) -> dict:
    import integrity
    expected = integrity.load_registry().get("index")
    checked_at = time.strftime("%Y-%m-%d %H:%M:%S")
    if not expected:
        return {"ok": False, "status": "not_registered", "checked_at": checked_at}
    fp = index_fingerprint(client)
    ok = fp["sha256"] == expected["sha256"]
    return {"ok": ok, "status": "verified" if ok else "mismatch", "checked_at": checked_at,
            "points": fp["points"], "expected_points": expected.get("points"),
            "registered_at": expected.get("registered_at", ""), "reason": expected.get("reason", "")}


def check_index_periodic(client, max_age: int = INDEX_CHECK_INTERVAL) -> dict:
    now = time.time()
    cached = _index_cache["result"]
    if cached is not None and cached["ok"] and now - _index_cache["t"] < max_age:
        return cached
    result = check_index(client)
    _index_cache.update(t=now, result=result)
    return result
