"""
migrate_to_server.py — перенос базы знаний из локального файлового режима
Qdrant (qdrant_data, формат pickle) на сервер Qdrant без переиндексации:
векторы и полезная нагрузка копируются как есть (п. 7.3.2 СТО–СМИБ–15).

После переноса: сверка каждой точки (полезная нагрузка — точно, векторы —
с допуском на повторную нормализацию сервером), регистрация эталона
индекса, событие kb_migrated в журнале. Каталог qdrant_data не удаляется —
переименуйте его вручную после проверки работы приложения.

Запуск (сервер Qdrant должен быть запущен, приложение — остановлено):
    python3 migrate_to_server.py
    python3 migrate_to_server.py --replace   # если коллекция на сервере уже есть
"""
import argparse
import getpass
import json
import math
import pathlib
import sys

from qdrant_client import QdrantClient
from qdrant_client.models import PointStruct, VectorParams

import kb_store
import quota

LOCAL_PATH = pathlib.Path(__file__).parent / "qdrant_data"
TOLERANCE = 1e-4


def _normalized(vec):
    # Локальный режим хранит векторы bge-m3 как есть (норма ≈ 25.7), а сервер
    # Qdrant при метрике Cosine нормализует их при записи. Косинусная близость
    # и порядок результатов поиска от этого не меняются, поэтому сверяем с
    # нормализованным исходным вектором (найдено при первом переносе 12.12.2026).
    n = math.sqrt(sum(x * x for x in vec)) or 1.0
    return [x / n for x in vec]


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--replace", action="store_true", help="пересоздать коллекцию на сервере")
    args = ap.parse_args()

    local = QdrantClient(path=str(LOCAL_PATH))
    if not local.collection_exists(kb_store.COLLECTION):
        print(f"В {LOCAL_PATH} нет коллекции {kb_store.COLLECTION}.")
        return 1
    params = local.get_collection(kb_store.COLLECTION).config.params.vectors
    server = kb_store.get_client()
    kb_store.require_server(server)
    if server.collection_exists(kb_store.COLLECTION):
        if not args.replace:
            print("На сервере коллекция уже есть. Повторный перенос — с флагом --replace.")
            return 1
        server.delete_collection(kb_store.COLLECTION)
    server.create_collection(kb_store.COLLECTION,
                             vectors_config=VectorParams(size=params.size, distance=params.distance))

    src = {}
    batch = []
    for p in kb_store.iter_points(local):
        src[str(p.id)] = p
        batch.append(PointStruct(id=p.id, vector=p.vector, payload=p.payload))
        if len(batch) == 256:
            server.upsert(kb_store.COLLECTION, points=batch, wait=True)
            batch = []
    if batch:
        server.upsert(kb_store.COLLECTION, points=batch, wait=True)
    print(f"Перенесено точек: {len(src)}")

    # Сверка
    seen = 0
    problems = []
    for p in kb_store.iter_points(server):
        seen += 1
        s = src.get(str(p.id))
        if s is None:
            problems.append(f"{p.id}: нет в источнике")
            continue
        if json.dumps(s.payload, sort_keys=True, ensure_ascii=False) != json.dumps(p.payload, sort_keys=True, ensure_ascii=False):
            problems.append(f"{p.id}: полезная нагрузка отличается")
        expected_vec = _normalized(s.vector) if str(params.distance).lower().endswith("cosine") else s.vector
        diff = max(abs(a - b) for a, b in zip(expected_vec, p.vector)) if len(s.vector) == len(p.vector) else 1.0
        if diff > TOLERANCE:
            problems.append(f"{p.id}: вектор отличается (max {diff:.2e})")
    if seen != len(src):
        problems.append(f"число точек: источник {len(src)}, сервер {seen}")
    if problems:
        print("🚫 Сверка не пройдена:\n  " + "\n  ".join(problems[:20]))
        return 2

    fp = kb_store.index_fingerprint(server)
    who = getpass.getuser()
    kb_store.register_index(fp, "перенос из локального режима (pickle) на сервер Qdrant", who)
    quota.log_event("kb_migrated", who, points=fp["points"], fingerprint=fp["sha256"][:23])
    print(f"✓ Сверка пройдена: {seen} точек, полезная нагрузка совпадает, векторы в пределах {TOLERANCE}.")
    print(f"✓ Эталон индекса зарегистрирован: {fp['sha256'][:23]}…")
    print(f"\nПосле проверки работы приложения переименуйте старую базу:\n  mv qdrant_data qdrant_data.pickle_backup")
    return 0


if __name__ == "__main__":
    sys.exit(main())
