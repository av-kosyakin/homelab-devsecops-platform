"""
scan_corpus.py — проверка УЖЕ проиндексированной базы знаний на признаки
внедрённых инструкций (п. 7.5.3 СТО–СМИБ–15, угроза № 2а).

Нужен потому, что текущий индекс qdrant_data собран до появления фильтра,
а также на случай изменения индекса в обход ingest.py. Читает все
фрагменты из Qdrant, проверяет каждый content_filter.scan_chunk() и пишет
quarantine_report.json (его сводку показывает сайдбар app.py).

Сам индекс не меняет: найденные фрагменты всё равно не попадут в ответ —
app.py повторно проверяет каждый найденный фрагмент перед сборкой
контекста (screen_results). Чтобы убрать их из индекса совсем, исправьте
исходный документ и переиндексируйте (ingest.py).

Запуск (app.py должен быть остановлен — локальный Qdrant открывается
только одним процессом):
    python3 scan_corpus.py
Код возврата: 0 — чисто, 1 — найдены фрагменты для карантина, 2 — ошибка.
"""
from __future__ import annotations

import pathlib
import sys

from qdrant_client import QdrantClient

import content_filter as cf
import kb_store

QDRANT_PATH = pathlib.Path(__file__).parent / "qdrant_data"
COLLECTION = "ib_docs_dev"   # контур разработки (stage3)


def main() -> int:
    try:
        client = kb_store.get_client()
        client.get_collections()
    except Exception as exc:  # noqa: BLE001
        print(f"Не удалось подключиться к серверу Qdrant {kb_store.QDRANT_URL}: {exc}\n"
              "Запустите его: docker compose -f qdrant/docker-compose.yml up -d")
        return 2
    if not client.collection_exists(COLLECTION):
        print(f"Коллекция {COLLECTION} не найдена — сначала выполните ingest.py")
        return 2

    total = 0
    entries = []
    offset = None
    while True:
        points, offset = client.scroll(collection_name=COLLECTION, limit=256, offset=offset,
                                       with_payload=True, with_vectors=False)
        for p in points:
            total += 1
            payload = p.payload or {}
            verdict = cf.scan_chunk(payload.get("text", ""))
            if verdict.blocked:
                entries.append(cf.quarantine_entry(payload.get("source_file", ""),
                                                   payload.get("label", ""),
                                                   payload.get("citation", ""), verdict))
        if offset is None:
            break

    cf.save_quarantine_report(entries, source="scan_corpus", scanned=total)
    print(f"Проверено фрагментов: {total}. Признаки внедрённых инструкций: {len(entries)}.")
    for e in entries:
        print(f"  🚫 {e['citation']}  [{', '.join(e['rules'])}]\n     {e['excerpt'][:200]}")
    print(f"Отчёт: {cf.QUARANTINE_REPORT_PATH.name}")
    return 1 if entries else 0


if __name__ == "__main__":
    sys.exit(main())
