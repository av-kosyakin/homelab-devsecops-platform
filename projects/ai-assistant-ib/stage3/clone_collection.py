"""
Копия базы знаний контура эксплуатации для контура разработки.

  python3 clone_collection.py            # ib_docs -> ib_docs_dev (если ib_docs_dev нет)
  python3 clone_collection.py --replace  # пересоздать ib_docs_dev

Коллекция ib_docs (stage2) только читается. Копия сверяется по отпечатку индекса:
отпечаток зависит от идентификаторов, полезной нагрузки и векторов, поэтому у точной
копии он совпадает с эталоном контура эксплуатации. Эталон в реестре stage3 — тот же.
"""
import argparse
import sys

from qdrant_client.models import PointStruct, VectorParams

import kb_store
import quota

SOURCE = "ib_docs"
TARGET = kb_store.COLLECTION   # ib_docs_dev


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--replace", action="store_true")
    args = ap.parse_args()
    if TARGET == SOURCE:
        print("Отказ: целевая коллекция совпадает с коллекцией контура эксплуатации.")
        return 1
    client = kb_store.get_client()
    kb_store.require_server(client)
    if not client.collection_exists(SOURCE):
        print(f"Нет исходной коллекции {SOURCE}.")
        return 1
    if client.collection_exists(TARGET):
        if not args.replace:
            print(f"Коллекция {TARGET} уже есть. Пересоздать — с флагом --replace.")
            return 1
        client.delete_collection(TARGET)
    params = client.get_collection(SOURCE).config.params.vectors
    client.create_collection(TARGET, vectors_config=VectorParams(size=params.size, distance=params.distance))
    batch, n = [], 0
    for p in kb_store.iter_points(client, SOURCE):
        batch.append(PointStruct(id=p.id, vector=p.vector, payload=p.payload))
        n += 1
        if len(batch) == 256:
            client.upsert(TARGET, points=batch, wait=True)
            batch = []
    if batch:
        client.upsert(TARGET, points=batch, wait=True)
    src_fp = kb_store.index_fingerprint(client, SOURCE)
    dst_fp = kb_store.index_fingerprint(client, TARGET)
    import integrity
    expected = (integrity.load_registry().get("index") or {}).get("sha256")
    print(f"Скопировано точек: {n}")
    print(f"Отпечаток {SOURCE}: {src_fp['sha256'][:23]}…  {TARGET}: {dst_fp['sha256'][:23]}…  эталон: {str(expected)[:23]}…")
    if dst_fp != src_fp or dst_fp["sha256"] != expected:
        print("🚫 Копия не совпадает с источником или эталоном.")
        return 1
    quota.log_event("kb_cloned_for_dev", "console", source=SOURCE, target=TARGET, points=n, sha256=dst_fp["sha256"])
    print("✓ Копия совпадает с источником и эталоном.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
